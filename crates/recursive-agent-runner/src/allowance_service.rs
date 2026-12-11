//! Process-local allowance campaign verbs (RSI P6 / R08, Codex Business route).
//!
//! Composition over [`AllowanceBudgetBank`]: accounting law (full
//! reservation, once-only begin, immutable settlement, no refund) stays in the
//! policy crate. This module adds only what the bank deliberately does not
//! hold, exactly as the monetary service does:
//!
//! * the daemon-side derivation of the reservation key (callers never supply
//!   a permit id);
//! * closed pre-check denials in front of the owner's generic ones (the same
//!   closed denial set as the monetary route);
//! * a process-local `lease_ref` table, so a lease can never outlive or be
//!   guessed across this process;
//! * startup recovery that gives every crash-orphaned dispatch its single
//!   immutable `Unknown` outcome before any verb is served.
//!
//! The service holds no credential and performs no network call.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use recursive_agent_contracts::{content_digest, ContentDigest};
use recursive_agent_policy::{
    AllowanceBudgetBank, AllowanceBudgetStatusV1, AllowanceCampaignContextV1,
    AllowanceSendRecordV1, AllowanceSendRequestV1, AllowanceSettlementV1, PolicyError,
};

use crate::campaign_inference_service::{
    parse_digest, screen_ref, InferenceAttemptStateV1, InferenceBegunV1, InferenceBindsV1,
    InferenceReserveInputV1, InferenceSettleInputV1, TransportLeaseV1,
};
use crate::{CampaignInferenceDenialV1 as Denial, Clock};

/// Reserve result (resource counters only; no money field exists).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowanceReservedV1 {
    pub reservation_ref: String,
    pub already: bool,
    pub remaining_sends: u64,
    pub remaining_input_tokens: u64,
    pub remaining_output_tokens: u64,
}

/// Settle / readback charge: always the reserved bounds (no refund).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowanceChargeV1 {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Readback result (nonauthorizing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowanceReadV1 {
    pub state: InferenceAttemptStateV1,
    pub charged: AllowanceChargeV1,
}

struct Reservation {
    request: AllowanceSendRequestV1,
    session_ref: String,
}

struct LiveLease {
    permit_id: String,
    expires_at: DateTime<Utc>,
}

#[derive(Default)]
struct ServiceState {
    reservations: BTreeMap<String, Reservation>,
    leases: BTreeMap<String, LiveLease>,
}

/// The allowance campaign verbs over one admitted context and bound bank.
pub struct AllowanceCampaignService {
    bank: AllowanceBudgetBank,
    terms_digest: ContentDigest,
    epoch: ContentDigest,
    recovery_started_at: DateTime<Utc>,
    clock: Arc<dyn Clock>,
    state: Mutex<ServiceState>,
    startup_quarantined: usize,
}

impl std::fmt::Debug for AllowanceCampaignService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllowanceCampaignService")
            .field("startup_quarantined", &self.startup_quarantined)
            .finish_non_exhaustive()
    }
}

fn owner_error(error: &PolicyError) -> Denial {
    match error {
        PolicyError::BudgetOverrun(_) => Denial::Exhausted,
        _ => Denial::OwnerError,
    }
}

impl AllowanceCampaignService {
    /// Admit the context (route and terms first), bind or re-open the bank,
    /// then quarantine crash orphans **before** any verb can be served.
    pub fn start(
        context: &AllowanceCampaignContextV1,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, PolicyError> {
        context.validate()?;
        let now = clock.now();
        if !context.window_open(now) {
            return Err(PolicyError::InvalidLease(
                "allowance campaign: window is not open".into(),
            ));
        }
        let terms_digest = context.terms.computed_digest()?;
        let bank = AllowanceBudgetBank::open_or_bind(context)?;
        let mut service = Self {
            bank,
            terms_digest,
            epoch: content_digest(&serde_json::json!({
                "schema": "recursive-agent.allowance-service-epoch/v1",
                "process_id": std::process::id(),
                "started_at": now,
            }))?,
            recovery_started_at: now,
            clock,
            state: Mutex::new(ServiceState::default()),
            startup_quarantined: 0,
        };
        service.startup_quarantined = service.recover_orphans()?;
        Ok(service)
    }

    /// How many crash-orphaned dispatches startup recovery quarantined.
    #[must_use]
    pub fn startup_quarantined(&self) -> usize {
        self.startup_quarantined
    }

    /// Bound context (read-only).
    #[must_use]
    pub fn context(&self) -> &AllowanceCampaignContextV1 {
        self.bank.context()
    }

    /// Durable counters (read-only).
    pub fn status(&self) -> Result<AllowanceBudgetStatusV1, PolicyError> {
        self.bank.status()
    }

    fn orphan_evidence(&self, record: &AllowanceSendRecordV1) -> Result<String, PolicyError> {
        Ok(content_digest(&serde_json::json!({
            "schema": "recursive-agent.allowance-orphan-evidence/v1",
            "reason": "daemon_restart_lost_lease",
            "restarted_at": self.recovery_started_at,
            "process_id": std::process::id(),
            "permit_id": record.request.permit_id,
            "request_digest": record.request.request_digest,
        }))?
        .hex()
        .to_string())
    }

    fn recover_orphans(&self) -> Result<usize, PolicyError> {
        let orphans = self.bank.orphans()?;
        for record in &orphans {
            let evidence_digest = self.orphan_evidence(record)?;
            self.bank.settle(
                &record.request.permit_id,
                AllowanceSettlementV1::Unknown { evidence_digest },
                self.recovery_started_at,
            )?;
        }
        Ok(orphans.len())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ServiceState>, Denial> {
        self.state.lock().map_err(|_| Denial::OwnerError)
    }

    fn require_window(&self) -> Result<DateTime<Utc>, Denial> {
        let now = self.clock.now();
        if self.context().window_open(now) {
            Ok(now)
        } else {
            Err(Denial::FundingNotCurrent)
        }
    }

    /// Deterministic reservation key: terms digest, generation, session and
    /// the caller's idempotency key. Never supplied by the caller.
    fn derive_permit(&self, session_ref: &str, attempt_key: &str) -> Result<String, Denial> {
        let digest = content_digest(&serde_json::json!({
            "schema": "recursive-agent.allowance-attempt-identity/v1",
            "terms_digest": self.terms_digest,
            "software_generation": self.context().software_generation,
            "session_ref": session_ref,
            "attempt_key": attempt_key,
        }))
        .map_err(|_| Denial::OwnerError)?;
        Ok(format!("allowance:{}", digest.hex()))
    }

    fn remaining(&self) -> Result<(u64, u64, u64), Denial> {
        let status = self.bank.status().map_err(|e| owner_error(&e))?;
        let terms = &self.context().terms;
        Ok((
            terms.max_sends.saturating_sub(status.reserved_sends),
            terms
                .max_total_input_tokens
                .saturating_sub(status.reserved_input_tokens),
            terms
                .max_total_output_tokens
                .saturating_sub(status.reserved_output_tokens),
        ))
    }

    /// Idempotent full reservation for one physical attempt.
    pub fn reserve(
        &self,
        input: &InferenceReserveInputV1<'_>,
    ) -> Result<AllowanceReservedV1, Denial> {
        let mut state = self.lock()?;
        for value in [
            input.session_ref,
            input.attempt_key,
            input.route_id,
            input.model,
            input.api_mode,
        ] {
            screen_ref(value)?;
        }
        let generation = parse_digest(input.software_generation)?;
        let request_digest = parse_digest(input.request_digest)?;
        if input.max_input_tokens == 0 || input.max_output_tokens == 0 {
            return Err(Denial::Malformed);
        }
        let context = self.context();
        let terms = &context.terms;
        if generation.hex() != context.software_generation {
            return Err(Denial::StaleGeneration);
        }
        if input.route_id != context.route_id
            || input.model != terms.model
            || input.api_mode != terms.api_mode
        {
            return Err(Denial::WrongRoute);
        }
        if input.max_input_tokens > terms.max_input_tokens_per_send
            || input.max_output_tokens > terms.max_output_tokens_per_send
        {
            return Err(Denial::BoundsExceeded);
        }
        let now = self.require_window()?;
        let permit_id = self.derive_permit(input.session_ref, input.attempt_key)?;
        let request = AllowanceSendRequestV1 {
            permit_id: permit_id.clone(),
            request_digest: request_digest.hex().to_string(),
            input_tokens_bound: input.max_input_tokens,
            output_tokens_bound: input.max_output_tokens,
        };
        let (_, already) = self
            .bank
            .reserve(&request, now)
            .map_err(|error| match error {
                PolicyError::PermitStateConflict => Denial::RequestMismatch,
                other => owner_error(&other),
            })?;
        let (remaining_sends, remaining_input_tokens, remaining_output_tokens) =
            self.remaining()?;
        state.reservations.insert(
            permit_id.clone(),
            Reservation {
                request,
                session_ref: input.session_ref.to_string(),
            },
        );
        Ok(AllowanceReservedV1 {
            reservation_ref: permit_id,
            already,
            remaining_sends,
            remaining_input_tokens,
            remaining_output_tokens,
        })
    }

    /// Once-only begin. Returns the closed transport lease and its binds.
    pub fn begin(
        &self,
        reservation_ref: &str,
        request_digest: &str,
    ) -> Result<InferenceBegunV1, Denial> {
        let mut state = self.lock()?;
        screen_ref(reservation_ref)?;
        let digest = parse_digest(request_digest)?;
        // A reservation made before a restart is not registered here: the
        // client must re-reserve (idempotent) before it may begin.
        let reservation = state
            .reservations
            .get(reservation_ref)
            .ok_or(Denial::StaleLease)?;
        if reservation.request.request_digest != digest.hex() {
            return Err(Denial::RequestMismatch);
        }
        let request = reservation.request.clone();
        let session_ref = reservation.session_ref.clone();
        let now = self.require_window()?;
        match self
            .bank
            .lookup(&request.permit_id)
            .map_err(|e| owner_error(&e))?
        {
            Some(record) if record.begun_at.is_some() => return Err(Denial::AlreadyDispatched),
            Some(_) => {}
            None => return Err(Denial::OwnerError),
        }
        // Compute the lease window before the once-only begin so an unusable
        // window never burns the attempt.
        let context = self.context();
        let timeout = Duration::milliseconds(
            i64::try_from(context.send_timeout_ms).map_err(|_| Denial::OwnerError)?,
        );
        let expires_at = context.expires_at.min(now + timeout);
        let remaining_ms = (expires_at - now).num_milliseconds();
        let expires_at_unix_ms =
            u64::try_from(expires_at.timestamp_millis()).map_err(|_| Denial::OwnerError)?;
        if remaining_ms <= 0 || expires_at_unix_ms == 0 {
            return Err(Denial::StaleLease);
        }
        let send_timeout_ms = context
            .send_timeout_ms
            .min(u64::try_from(remaining_ms).map_err(|_| Denial::OwnerError)?);
        self.bank
            .begin(&request.permit_id, now)
            .map_err(|error| match error {
                PolicyError::PermitStateConflict => Denial::AlreadyDispatched,
                other => owner_error(&other),
            })?;
        let lease_ref = format!(
            "lease:{}",
            content_digest(&serde_json::json!({
                "schema": "recursive-agent.allowance-lease-ref/v1",
                "epoch": self.epoch,
                "reservation_ref": reservation_ref,
            }))
            .map_err(|_| Denial::OwnerError)?
            .hex()
        );
        state.leases.insert(
            lease_ref.clone(),
            LiveLease {
                permit_id: request.permit_id.clone(),
                expires_at,
            },
        );
        Ok(InferenceBegunV1 {
            lease: TransportLeaseV1 {
                expires_at_unix_ms,
                send_timeout_ms,
                request_bytes_limit: request.input_tokens_bound,
                output_tokens_limit: request.output_tokens_bound,
            },
            lease_ref,
            binds: InferenceBindsV1 {
                reservation_ref: reservation_ref.to_string(),
                request_digest: digest.hex().to_string(),
                route_id: context.route_id.clone(),
                model: context.terms.model.clone(),
                software_generation: context.software_generation.clone(),
                session_ref,
            },
        })
    }

    /// Consume the live lease and record the single immutable outcome.
    pub fn settle(&self, input: &InferenceSettleInputV1<'_>) -> Result<AllowanceChargeV1, Denial> {
        let mut state = self.lock()?;
        screen_ref(input.lease_ref)?;
        let settlement = match (
            input.outcome,
            input.response_digest,
            input.evidence_digest,
            input.input_tokens,
            input.output_tokens,
        ) {
            ("observed", Some(response), None, Some(input_tokens), Some(output_tokens)) => {
                AllowanceSettlementV1::Observed {
                    response_digest: parse_digest(response)?.hex().to_string(),
                    input_tokens,
                    output_tokens,
                }
            }
            ("unknown", None, Some(evidence), None, None) => AllowanceSettlementV1::Unknown {
                evidence_digest: parse_digest(evidence)?.hex().to_string(),
            },
            _ => return Err(Denial::Malformed),
        };
        let live = state
            .leases
            .get(input.lease_ref)
            .ok_or(Denial::StaleLease)?;
        let record = self
            .bank
            .lookup(&live.permit_id)
            .map_err(|e| owner_error(&e))?
            .ok_or(Denial::OwnerError)?;
        let now = self.clock.now();
        if let AllowanceSettlementV1::Observed {
            input_tokens,
            output_tokens,
            ..
        } = &settlement
        {
            if *input_tokens > record.request.input_tokens_bound
                || *output_tokens > record.request.output_tokens_bound
            {
                return Err(Denial::BoundsExceeded);
            }
            // Once the transport window closed an `observed` claim is no
            // longer credible; `unknown` stays accepted.
            if now >= live.expires_at {
                return Err(Denial::StaleLease);
            }
        }
        let permit_id = live.permit_id.clone();
        self.bank
            .settle(&permit_id, settlement, now)
            .map_err(|error| match error {
                PolicyError::PermitStateConflict => Denial::SettlementConflict,
                other => owner_error(&other),
            })?;
        state.leases.remove(input.lease_ref);
        Ok(AllowanceChargeV1 {
            input_tokens: record.request.input_tokens_bound,
            output_tokens: record.request.output_tokens_bound,
        })
    }

    /// Nonauthorizing readback. Never creates a reservation or lease.
    pub fn readback(
        &self,
        session_ref: &str,
        attempt_key: &str,
        request_digest: &str,
    ) -> Result<AllowanceReadV1, Denial> {
        let _state = self.lock()?;
        screen_ref(session_ref)?;
        screen_ref(attempt_key)?;
        let digest = parse_digest(request_digest)?;
        let permit_id = self.derive_permit(session_ref, attempt_key)?;
        let Some(record) = self.bank.lookup(&permit_id).map_err(|e| owner_error(&e))? else {
            return Ok(AllowanceReadV1 {
                state: InferenceAttemptStateV1::Absent,
                charged: AllowanceChargeV1 {
                    input_tokens: 0,
                    output_tokens: 0,
                },
            });
        };
        if record.request.request_digest != digest.hex() {
            return Err(Denial::RequestMismatch);
        }
        let state = match (&record.begun_at, &record.settlement) {
            (None, _) => InferenceAttemptStateV1::Reserved,
            (Some(_), None) => InferenceAttemptStateV1::DispatchedUnsettled,
            (Some(_), Some(AllowanceSettlementV1::Observed { .. })) => {
                InferenceAttemptStateV1::SettledObserved
            }
            (Some(_), Some(AllowanceSettlementV1::Unknown { .. })) => {
                InferenceAttemptStateV1::SettledUnknown
            }
        };
        Ok(AllowanceReadV1 {
            state,
            charged: AllowanceChargeV1 {
                input_tokens: record.request.input_tokens_bound,
                output_tokens: record.request.output_tokens_bound,
            },
        })
    }
}
