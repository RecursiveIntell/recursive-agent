//! Process-local campaign inference verbs (P6 / R08 slice S2).
//!
//! This is composition over the existing campaign monetary owner, not a new
//! owner. Accounting law stays in `recursive-agent-policy`: every reservation
//! is charged its full uniform quote, begin is once-only, settlement is
//! immutable and nothing is ever refunded. This module adds only what the
//! owner deliberately does not hold:
//!
//! * the daemon-side derivation of the reservation key (the caller never
//!   supplies a permit id);
//! * distinct, closed pre-check denials in front of the owner's generic ones;
//! * a process-local `lease_ref -> CampaignInferenceTicketV2` table (tickets
//!   are neither `Clone` nor serde by design, so they cannot outlive the
//!   process);
//! * the closed transport lease handed back by `begin`;
//! * startup recovery that gives crash-orphaned dispatches their single
//!   immutable `Unknown` outcome.
//!
//! The service holds no credential, performs no network call and releases no
//! provider send: a lease is a bound, nonauthorizing description of one
//! attempt that a separate egress owner must still honour.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use recursive_agent_contracts::{
    content_digest, derive_permit_id, ContentDigest, CurrentPermitId, PermitIdentityMaterialV1,
};
use recursive_agent_policy::{
    looks_like_credential_material, CampaignFundingAuthorityV1, CampaignInferenceContextV2,
    CampaignInferenceLookupV1, CampaignInferenceTicketV2, CampaignRouteV1, FamilyAuthorityStore,
    InferenceBudgetTermsV1, InferenceSendRecordV1, InferenceSendRequestV1, InferenceSettlementV1,
    NormalChatEgressGrantStore, NormalChatGrantAuthorityV1, PolicyError,
};

use crate::Clock;

/// Historical route id for the first campaign.
pub use recursive_agent_policy::ANTHROPIC_CAMPAIGN_ROUTE_ID_V1 as CAMPAIGN_ROUTE_ID_V1;
/// Closed transport-lease schema identifier (matches the Ares lease parser).
pub const TRANSPORT_LEASE_SCHEMA_V1: &str = "ares.transport-lease/v1";
/// Upper bound on the configured per-send wall-clock window.
pub const MAX_SEND_TIMEOUT_MS: u64 = 600_000;
/// Reservation identity material needs a non-zero validity. The value is
/// identity input only (it is never a lease or an expiry) and is constant so
/// the same attempt derives the same key across restarts.
const ATTEMPT_IDENTITY_VALIDITY_MS: u64 = 1;
const MAX_REF_BYTES: usize = 128;

/// Closed wire denial. Every variant means: send zero bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignInferenceDenialV1 {
    /// No campaign context was loaded at daemon start.
    OwnerNotConfigured,
    /// Money, send count or token reservation ceiling reached.
    Exhausted,
    /// Route id, model or api mode differs from the bound terms.
    WrongRoute,
    /// The request was built against a different software generation.
    StaleGeneration,
    /// A requested per-send bound exceeds the bound terms.
    BoundsExceeded,
    /// Same attempt key with a different request digest.
    RequestMismatch,
    /// The attempt already began (lost ack, retry, concurrent begin).
    AlreadyDispatched,
    /// Unknown, replayed, expired or process-lost lease/reservation ref.
    StaleLease,
    /// Funding is expired, revoked or its grant head changed.
    FundingNotCurrent,
    /// A different second outcome for an already settled attempt.
    SettlementConflict,
    /// Closed-schema, shape, charset or credential-screen failure.
    Malformed,
    /// Any other owner/IO/history failure; fail closed.
    OwnerError,
}

impl CampaignInferenceDenialV1 {
    /// Stable wire code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::OwnerNotConfigured => "owner_not_configured",
            Self::Exhausted => "exhausted",
            Self::WrongRoute => "wrong_route",
            Self::StaleGeneration => "stale_generation",
            Self::BoundsExceeded => "bounds_exceeded",
            Self::RequestMismatch => "request_mismatch",
            Self::AlreadyDispatched => "already_dispatched",
            Self::StaleLease => "stale_lease",
            Self::FundingNotCurrent => "funding_not_current",
            Self::SettlementConflict => "settlement_conflict",
            Self::Malformed => "malformed",
            Self::OwnerError => "owner_error",
        }
    }

    /// Every closed denial, in a stable order.
    pub const ALL: [Self; 12] = [
        Self::OwnerNotConfigured,
        Self::Exhausted,
        Self::WrongRoute,
        Self::StaleGeneration,
        Self::BoundsExceeded,
        Self::RequestMismatch,
        Self::AlreadyDispatched,
        Self::StaleLease,
        Self::FundingNotCurrent,
        Self::SettlementConflict,
        Self::Malformed,
        Self::OwnerError,
    ];

    /// Parse a wire code back into the closed set; anything else is `None`.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|denial| denial.code() == code)
    }

    /// Fixed, content-free explanation. Never echoes caller input.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::OwnerNotConfigured => "no campaign inference context is configured",
            Self::Exhausted => "campaign reservation ceiling reached",
            Self::WrongRoute => "route, model or api mode does not match the bound terms",
            Self::StaleGeneration => "software generation does not match this daemon",
            Self::BoundsExceeded => "requested bound exceeds the bound terms",
            Self::RequestMismatch => "request does not match the existing attempt",
            Self::AlreadyDispatched => "attempt already began; never resend",
            Self::StaleLease => "lease or reservation is not live in this process",
            Self::FundingNotCurrent => "campaign funding is not current",
            Self::SettlementConflict => "attempt already settled with a different outcome",
            Self::Malformed => "request is malformed",
            Self::OwnerError => "campaign owner state could not be used",
        }
    }
}

/// Reserve request, already decoded from the closed IPC shape.
#[derive(Debug, Clone, Copy)]
pub struct InferenceReserveInputV1<'a> {
    pub session_ref: &'a str,
    pub attempt_key: &'a str,
    pub software_generation: &'a str,
    pub route_id: &'a str,
    pub model: &'a str,
    pub api_mode: &'a str,
    pub request_digest: &'a str,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
}

/// Settle request, already decoded from the closed IPC shape.
#[derive(Debug, Clone, Copy)]
pub struct InferenceSettleInputV1<'a> {
    pub lease_ref: &'a str,
    pub outcome: &'a str,
    pub response_digest: Option<&'a str>,
    pub evidence_digest: Option<&'a str>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

/// Reserve result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceReservedV1 {
    pub reservation_ref: String,
    pub already: bool,
    pub quote_nanodollars: u64,
    pub remaining_nanodollars: u64,
    pub remaining_sends: u64,
}

/// The closed transport lease. Field names are exactly what the Ares lease
/// parser accepts (`schema_version` plus four positive integer bounds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportLeaseV1 {
    pub expires_at_unix_ms: u64,
    pub send_timeout_ms: u64,
    pub request_bytes_limit: u64,
    pub output_tokens_limit: u64,
}

/// What a lease is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceBindsV1 {
    pub reservation_ref: String,
    pub request_digest: String,
    pub route_id: String,
    pub model: String,
    pub software_generation: String,
    pub session_ref: String,
}

/// Begin result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceBegunV1 {
    pub lease: TransportLeaseV1,
    pub lease_ref: String,
    pub binds: InferenceBindsV1,
}

/// Settle result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceSettledV1 {
    pub charged_nanodollars: u64,
}

/// Readback state of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceAttemptStateV1 {
    Absent,
    Reserved,
    DispatchedUnsettled,
    SettledObserved,
    SettledUnknown,
}

impl InferenceAttemptStateV1 {
    /// Stable wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Reserved => "reserved",
            Self::DispatchedUnsettled => "dispatched_unsettled",
            Self::SettledObserved => "settled_observed",
            Self::SettledUnknown => "settled_unknown",
        }
    }
}

/// Readback result (nonauthorizing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceReadV1 {
    pub state: InferenceAttemptStateV1,
    pub charged_nanodollars: u64,
}

/// Everything startup loaded from the operator-owned, already enrolled
/// campaign. Built only by trusted startup, never from IPC.
pub struct CampaignInferenceEnrollmentV1 {
    pub grants: NormalChatEgressGrantStore,
    pub funding: CampaignFundingAuthorityV1,
    pub authority: NormalChatGrantAuthorityV1,
    pub terms: InferenceBudgetTermsV1,
    pub family: FamilyAuthorityStore,
    pub route_id: String,
    pub software_generation: ContentDigest,
    pub send_timeout_ms: u64,
}

struct Reservation {
    request: InferenceSendRequestV1,
    session_ref: String,
}

struct LiveLease {
    ticket: CampaignInferenceTicketV2,
    expires_at: DateTime<Utc>,
}

#[derive(Default)]
struct ServiceState {
    reservations: BTreeMap<String, Reservation>,
    leases: BTreeMap<String, LiveLease>,
}

/// The campaign inference verbs over one enrolled campaign.
pub struct CampaignInferenceService {
    grants: NormalChatEgressGrantStore,
    funding: CampaignFundingAuthorityV1,
    authority: NormalChatGrantAuthorityV1,
    terms: InferenceBudgetTermsV1,
    family: FamilyAuthorityStore,
    route_id: String,
    software_generation: ContentDigest,
    association_digest: ContentDigest,
    /// Identity of this process incarnation. Folded into every `lease_ref`
    /// so a lease can never be valid in, or guessed across, another process.
    epoch: ContentDigest,
    recovery_started_at: DateTime<Utc>,
    send_timeout_ms: u64,
    quote_nanodollars: u64,
    clock: Arc<dyn Clock>,
    state: Mutex<ServiceState>,
    startup_quarantined: usize,
}

fn owner_error(error: &PolicyError) -> CampaignInferenceDenialV1 {
    match error {
        PolicyError::BudgetOverrun(_) => CampaignInferenceDenialV1::Exhausted,
        _ => CampaignInferenceDenialV1::OwnerError,
    }
}

/// Charset for opaque refs: bounded, printable, no whitespace or control, and
/// never credential-shaped (the owner's own screen).
pub(crate) fn screen_ref(value: &str) -> Result<(), CampaignInferenceDenialV1> {
    let ok = !value.is_empty()
        && value.len() <= MAX_REF_BYTES
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
        && !looks_like_credential_material(value);
    if ok {
        Ok(())
    } else {
        Err(CampaignInferenceDenialV1::Malformed)
    }
}

pub(crate) fn parse_digest(value: &str) -> Result<ContentDigest, CampaignInferenceDenialV1> {
    screen_ref(value)?;
    // One spelling per digest: the owner compares digests as strings.
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CampaignInferenceDenialV1::Malformed);
    }
    ContentDigest::from_hex(value).map_err(|_| CampaignInferenceDenialV1::Malformed)
}

impl CampaignInferenceService {
    /// Validate the enrollment, then recover crash-orphaned dispatches
    /// **before** any verb can be served.
    ///
    /// A fresh process has an empty lease table by construction, so every
    /// `dispatched_at`-without-settlement record is an orphan of a previous
    /// process: its ticket can never exist again. Each gets the single
    /// immutable `Unknown` outcome (money stays fully charged).
    pub fn start(
        enrollment: CampaignInferenceEnrollmentV1,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, PolicyError> {
        let CampaignInferenceEnrollmentV1 {
            grants,
            funding,
            authority,
            terms,
            family,
            route_id,
            software_generation,
            send_timeout_ms,
        } = enrollment;
        let invalid = |what: &str| PolicyError::InvalidLease(format!("campaign context: {what}"));
        // This service carries MONETARY terms only. A compute route id
        // selects a different owner (ComputeBudgetBank); it opens nothing here.
        if !matches!(
            CampaignRouteV1::select(&route_id)?,
            CampaignRouteV1::AnthropicOAuthMessages
        ) {
            return Err(invalid("route does not carry monetary campaign terms"));
        }
        if send_timeout_ms == 0 || send_timeout_ms > MAX_SEND_TIMEOUT_MS {
            return Err(invalid("send timeout is outside its bound"));
        }
        let quote_nanodollars = terms.limits.quote_nanodollars()?;
        terms.validate()?;
        grants.check_campaign_inference_terms(&funding, &authority, &terms, || clock.now())?;
        let association = grants.read_campaign_monetary_root()?;
        let association_digest = content_digest(&association)?;
        // The bound bank must already exist and validate; never initialized here.
        family.campaign_inference_status(&grants)?;

        let restarted_at = clock.now();
        let mut service = Self {
            grants,
            funding,
            authority,
            terms,
            family,
            route_id,
            software_generation,
            association_digest,
            epoch: content_digest(&serde_json::json!({
                "schema": "recursive-agent.campaign-service-epoch/v1",
                "process_id": std::process::id(),
                "started_at": restarted_at,
            }))?,
            recovery_started_at: restarted_at,
            send_timeout_ms,
            quote_nanodollars,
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

    /// Evidence digest recorded for one orphaned dispatch. It names the
    /// restart (process id and recovery instant) and the exact attempt, so
    /// two different restarts can never produce the same evidence.
    pub fn orphan_evidence(
        &self,
        request: &InferenceSendRequestV1,
    ) -> Result<ContentDigest, PolicyError> {
        Ok(content_digest(&serde_json::json!({
            "schema": "recursive-agent.campaign-orphan-evidence/v1",
            "reason": "daemon_restart_lost_ticket",
            "restarted_at": self.recovery_started_at,
            "process_id": std::process::id(),
            "permit_id": request.permit_id,
            "request_digest": request.request_digest,
        }))?)
    }

    fn recover_orphans(&self) -> Result<usize, PolicyError> {
        let orphans = self.family.orphaned_campaign_dispatches(&self.grants)?;
        let mut quarantined = 0;
        for request in orphans {
            let evidence = self.orphan_evidence(&request)?;
            self.family
                .quarantine_orphaned_campaign_inference(&self.grants, &request, evidence)?;
            quarantined += 1;
        }
        Ok(quarantined)
    }

    /// The owner reports funding loss and unknown identity with one generic
    /// error. Re-check funding so the wire code stays truthful; anything else
    /// stays a closed `owner_error` (still a denial).
    fn classify_owner_error(&self, error: &PolicyError) -> CampaignInferenceDenialV1 {
        match error {
            PolicyError::InvalidLease(_) if self.require_funding_current().is_err() => {
                CampaignInferenceDenialV1::FundingNotCurrent
            }
            other => owner_error(other),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ServiceState>, CampaignInferenceDenialV1> {
        self.state
            .lock()
            .map_err(|_| CampaignInferenceDenialV1::OwnerError)
    }

    fn require_funding_current(&self) -> Result<(), CampaignInferenceDenialV1> {
        self.grants
            .check_campaign_funding_current(&self.funding, &self.authority, || self.clock.now())
            .map_err(|_| CampaignInferenceDenialV1::FundingNotCurrent)
    }

    /// Daemon-side reservation key: the caller supplies only an idempotency
    /// key, never an authority id.
    fn derive_attempt_permit(
        &self,
        session_ref: &str,
        attempt_key: &str,
    ) -> Result<CurrentPermitId, CampaignInferenceDenialV1> {
        let binding_digest = content_digest(&serde_json::json!({
            "schema": "recursive-agent.campaign-attempt-identity/v1",
            "association_digest": self.association_digest,
            "software_generation": self.software_generation,
            "session_ref": session_ref,
            "attempt_key": attempt_key,
        }))
        .map_err(|_| CampaignInferenceDenialV1::OwnerError)?;
        derive_permit_id(&PermitIdentityMaterialV1 {
            binding_digest,
            requested_not_before_delay_ms: 0,
            requested_validity_ms: ATTEMPT_IDENTITY_VALIDITY_MS,
        })
        .map_err(|_| CampaignInferenceDenialV1::OwnerError)
    }

    fn send_request(
        &self,
        permit_id: CurrentPermitId,
        request_digest: ContentDigest,
    ) -> InferenceSendRequestV1 {
        InferenceSendRequestV1 {
            permit_id,
            request_digest,
            provider: self.terms.provider.clone(),
            model: self.terms.model.clone(),
            reasoning_effort: self.terms.reasoning_effort.clone(),
        }
    }

    fn context(&self) -> CampaignInferenceContextV2<'_> {
        CampaignInferenceContextV2 {
            grants: &self.grants,
            funding: &self.funding,
            authority: &self.authority,
            terms: &self.terms,
        }
    }

    /// Read one attempt. `Ok(None)` means the bank holds no such record; a
    /// same-key different-digest request is a typed mismatch.
    fn read_attempt(
        &self,
        request: &InferenceSendRequestV1,
    ) -> Result<Option<InferenceSendRecordV1>, CampaignInferenceDenialV1> {
        // One locked owner read: history validates first, then a closed
        // lookup. Only a validated bank without this permit reads as absent;
        // every owner failure (I/O, JSON, history, root) fails closed.
        match self
            .family
            .lookup_campaign_inference(&self.grants, request)
            .map_err(|error| owner_error(&error))?
        {
            CampaignInferenceLookupV1::Absent => Ok(None),
            CampaignInferenceLookupV1::Mismatch => Err(CampaignInferenceDenialV1::RequestMismatch),
            CampaignInferenceLookupV1::Found(record) => Ok(Some(*record)),
        }
    }

    /// Idempotent full reservation for one physical attempt.
    pub fn reserve(
        &self,
        input: &InferenceReserveInputV1<'_>,
    ) -> Result<InferenceReservedV1, CampaignInferenceDenialV1> {
        let mut state = self.lock()?;
        screen_ref(input.session_ref)?;
        screen_ref(input.attempt_key)?;
        screen_ref(input.route_id)?;
        screen_ref(input.model)?;
        screen_ref(input.api_mode)?;
        let generation = parse_digest(input.software_generation)?;
        let request_digest = parse_digest(input.request_digest)?;
        if input.max_input_tokens == 0 || input.max_output_tokens == 0 {
            return Err(CampaignInferenceDenialV1::Malformed);
        }
        if generation != self.software_generation {
            return Err(CampaignInferenceDenialV1::StaleGeneration);
        }
        if input.route_id != self.route_id {
            return Err(CampaignInferenceDenialV1::WrongRoute);
        }
        if input.model != self.terms.model {
            return Err(CampaignInferenceDenialV1::WrongRoute);
        }
        if input.api_mode != self.terms.api_mode {
            return Err(CampaignInferenceDenialV1::WrongRoute);
        }
        if input.max_input_tokens > self.terms.limits.max_input_tokens_per_send {
            return Err(CampaignInferenceDenialV1::BoundsExceeded);
        }
        if input.max_output_tokens > self.terms.limits.max_output_tokens_per_send {
            return Err(CampaignInferenceDenialV1::BoundsExceeded);
        }
        self.require_funding_current()?;

        let permit_id = self.derive_attempt_permit(input.session_ref, input.attempt_key)?;
        let request = self.send_request(permit_id, request_digest);
        let existing = self.read_attempt(&request)?;
        self.family
            .reserve_campaign_inference(&self.context(), &request, || self.clock.now())
            .map_err(|error| match error {
                PolicyError::PermitStateConflict => CampaignInferenceDenialV1::RequestMismatch,
                other => self.classify_owner_error(&other),
            })?;
        let status = self
            .family
            .campaign_inference_status(&self.grants)
            .map_err(|error| owner_error(&error))?;
        let limits = &self.terms.limits;
        let reservation_ref = request.permit_id.as_str().to_string();
        state.reservations.insert(
            reservation_ref.clone(),
            Reservation {
                request,
                session_ref: input.session_ref.to_string(),
            },
        );
        Ok(InferenceReservedV1 {
            reservation_ref,
            already: existing.is_some(),
            quote_nanodollars: self.quote_nanodollars,
            remaining_nanodollars: limits
                .max_total_nanodollars
                .saturating_sub(status.reserved_nanodollars),
            remaining_sends: limits.max_sends.saturating_sub(status.reserved_sends),
        })
    }

    /// Once-only begin. Returns the closed transport lease and its binds.
    pub fn begin(
        &self,
        reservation_ref: &str,
        request_digest: &str,
    ) -> Result<InferenceBegunV1, CampaignInferenceDenialV1> {
        let mut state = self.lock()?;
        screen_ref(reservation_ref)?;
        let digest = parse_digest(request_digest)?;
        // A reservation made before a restart is not registered here: the
        // client must re-reserve (idempotent) before it may begin.
        let reservation = state
            .reservations
            .get(reservation_ref)
            .ok_or(CampaignInferenceDenialV1::StaleLease)?;
        if reservation.request.request_digest != digest {
            return Err(CampaignInferenceDenialV1::RequestMismatch);
        }
        let request = reservation.request.clone();
        let session_ref = reservation.session_ref.clone();
        self.require_funding_current()?;
        match self.read_attempt(&request)? {
            Some(record) if record.dispatched_at.is_some() => {
                return Err(CampaignInferenceDenialV1::AlreadyDispatched);
            }
            Some(_) => {}
            None => return Err(CampaignInferenceDenialV1::OwnerError),
        }

        // Compute the lease window before the once-only begin so an
        // unusable window never burns the attempt.
        let now = self.clock.now();
        let send_timeout = Duration::milliseconds(
            i64::try_from(self.send_timeout_ms)
                .map_err(|_| CampaignInferenceDenialV1::OwnerError)?,
        );
        let expires_at = self.funding.grant().expires_at.min(now + send_timeout);
        let remaining_ms = (expires_at - now).num_milliseconds();
        let expires_at_unix_ms = u64::try_from(expires_at.timestamp_millis())
            .map_err(|_| CampaignInferenceDenialV1::OwnerError)?;
        if remaining_ms <= 0 || expires_at_unix_ms == 0 {
            return Err(CampaignInferenceDenialV1::StaleLease);
        }
        let send_timeout_ms = self
            .send_timeout_ms
            .min(u64::try_from(remaining_ms).map_err(|_| CampaignInferenceDenialV1::OwnerError)?);

        let ticket = self
            .family
            .begin_campaign_inference(&self.context(), &request, || self.clock.now())
            .map_err(|error| match error {
                PolicyError::PermitStateConflict => CampaignInferenceDenialV1::AlreadyDispatched,
                other => self.classify_owner_error(&other),
            })?;
        let lease_ref = format!(
            "lease:{}",
            content_digest(&serde_json::json!({
                "schema": "recursive-agent.campaign-lease-ref/v1",
                "epoch": self.epoch,
                "reservation_ref": reservation_ref,
            }))
            .map_err(|_| CampaignInferenceDenialV1::OwnerError)?
            .hex()
        );
        state
            .leases
            .insert(lease_ref.clone(), LiveLease { ticket, expires_at });
        let limits = &self.terms.limits;
        Ok(InferenceBegunV1 {
            lease: TransportLeaseV1 {
                expires_at_unix_ms,
                send_timeout_ms,
                request_bytes_limit: limits.max_input_tokens_per_send,
                output_tokens_limit: limits.max_output_tokens_per_send,
            },
            lease_ref,
            binds: InferenceBindsV1 {
                reservation_ref: reservation_ref.to_string(),
                request_digest: digest.hex().to_string(),
                route_id: self.route_id.clone(),
                model: self.terms.model.clone(),
                software_generation: self.software_generation.hex().to_string(),
                session_ref,
            },
        })
    }

    /// Consume the live ticket and record the single immutable outcome.
    pub fn settle(
        &self,
        input: &InferenceSettleInputV1<'_>,
    ) -> Result<InferenceSettledV1, CampaignInferenceDenialV1> {
        let mut state = self.lock()?;
        screen_ref(input.lease_ref)?;
        let observed = match input.outcome {
            "observed" => true,
            "unknown" => false,
            _ => return Err(CampaignInferenceDenialV1::Malformed),
        };
        let outcome = if observed {
            match (
                input.response_digest,
                input.evidence_digest,
                input.input_tokens,
                input.output_tokens,
            ) {
                (Some(response), None, Some(input_tokens), Some(output_tokens)) => {
                    InferenceSettlementV1::Observed {
                        response_digest: parse_digest(response)?,
                        input_tokens,
                        output_tokens,
                    }
                }
                _ => return Err(CampaignInferenceDenialV1::Malformed),
            }
        } else {
            match (
                input.response_digest,
                input.evidence_digest,
                input.input_tokens,
                input.output_tokens,
            ) {
                (None, Some(evidence), None, None) => InferenceSettlementV1::Unknown {
                    evidence_digest: parse_digest(evidence)?,
                },
                _ => return Err(CampaignInferenceDenialV1::Malformed),
            }
        };
        // Observed usage above the per-send reservation cannot settle (it
        // would break the bank); the client must report `unknown` instead.
        // Both outcomes are charged the same full quote.
        if let InferenceSettlementV1::Observed {
            input_tokens,
            output_tokens,
            ..
        } = &outcome
        {
            let limits = &self.terms.limits;
            if *input_tokens > limits.max_input_tokens_per_send
                || *output_tokens > limits.max_output_tokens_per_send
            {
                return Err(CampaignInferenceDenialV1::BoundsExceeded);
            }
        }
        let live = state
            .leases
            .get(input.lease_ref)
            .ok_or(CampaignInferenceDenialV1::StaleLease)?;
        // Once the transport window closed an `observed` claim is no longer
        // credible; the client must settle `unknown`, which stays accepted
        // (money is charged the same full quote either way).
        if observed && self.clock.now() >= live.expires_at {
            return Err(CampaignInferenceDenialV1::StaleLease);
        }
        self.family
            .settle_campaign_inference(&self.grants, &live.ticket, outcome)
            .map_err(|error| match error {
                PolicyError::PermitStateConflict => CampaignInferenceDenialV1::SettlementConflict,
                other => owner_error(&other),
            })?;
        state.leases.remove(input.lease_ref);
        Ok(InferenceSettledV1 {
            charged_nanodollars: self.quote_nanodollars,
        })
    }

    /// Nonauthorizing readback. Never creates a ticket, lease or reservation.
    pub fn readback(
        &self,
        session_ref: &str,
        attempt_key: &str,
        request_digest: &str,
    ) -> Result<InferenceReadV1, CampaignInferenceDenialV1> {
        let _state = self.lock()?;
        screen_ref(session_ref)?;
        screen_ref(attempt_key)?;
        let digest = parse_digest(request_digest)?;
        let permit_id = self.derive_attempt_permit(session_ref, attempt_key)?;
        let request = self.send_request(permit_id, digest);
        let Some(record) = self.read_attempt(&request)? else {
            return Ok(InferenceReadV1 {
                state: InferenceAttemptStateV1::Absent,
                charged_nanodollars: 0,
            });
        };
        let state = match (&record.dispatched_at, &record.settlement) {
            (None, _) => InferenceAttemptStateV1::Reserved,
            (Some(_), None) => InferenceAttemptStateV1::DispatchedUnsettled,
            (Some(_), Some(InferenceSettlementV1::Observed { .. })) => {
                InferenceAttemptStateV1::SettledObserved
            }
            (Some(_), Some(InferenceSettlementV1::Unknown { .. })) => {
                InferenceAttemptStateV1::SettledUnknown
            }
        };
        Ok(InferenceReadV1 {
            state,
            charged_nanodollars: self.quote_nanodollars,
        })
    }
}
