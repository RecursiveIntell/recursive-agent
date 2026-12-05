//! Typed non-monetary campaign terms for local compute only.
//!
//! This schema has NO money fields at all: its existence is the type-level
//! statement that a local-compute route cannot carry, borrow, or imply a
//! monetary tariff. It is not a bank, a permit, an egress authority or a
//! funding grant: admission proves the terms shape and the pinned transport
//! contract, and grants nothing beyond being a valid terms artifact.
//!
//! Transport is enumerated: loopback-only Ollama with cloud fallback
//! DISABLED. Anything a remote provider could bill is excluded by schema.

use super::looks_like_credential_material;
use crate::PolicyError;
use recursive_agent_contracts::{content_digest, parse_strict_json_value, ContentDigest};

fn invalid() -> PolicyError {
    PolicyError::InvalidLease("compute terms identity, shape or bounds rejected".into())
}

/// The only resource unit the compute schema measures: tokens. The send cap
/// and wall-clock ceilings are bounds, never reservations.
pub const COMPUTE_TERMS_SCHEMA_V1: &str = "recursive-agent.compute-budget-terms/v1";

/// Exact provider identity string for the loopback Ollama transport.
pub const LOCAL_OLLAMA_PROVIDER_V1: &str = "local-ollama-loopback";

/// Closed caps. Kept generous for future models but never unbounded: an
/// unbounded or zero-valued resource cap is indistinguishable from absent
/// accounting, which is what R08 exists to prevent.
const MAX_SENDS_CAP: u64 = 4096;
const MAX_TOKENS_CAP: u64 = 32_000_000;
const MAX_SECONDS_CAP: u64 = 86_400;

/// Immutable local-compute terms. Every field is a bound on physical
/// resource, not a price. Duplicate or unknown fields refuse.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeBudgetTermsV1 {
    pub schema: String,
    /// Must equal LOCAL_OLLAMA_PROVIDER_V1; validated, never trusted.
    pub provider: String,
    pub model_ref: String,
    /// Must equal the pinned transport api_mode ("ollama-generate").
    pub api_mode: String,
    /// sha256:<64hex> of the exact staged model manifest, so terms bind the
    /// same bytes the sealed probe exercised (no silent model substitution).
    pub model_manifest_digest: ContentDigest,
    /// Cloud fallback must be explicitly disabled inside the terms artifact;
    /// an admission-time bool, not an operator promise.
    pub cloud_fallback_disabled: bool,
    pub max_input_tokens_per_send: u64,
    pub max_output_tokens_per_send: u64,
    pub max_total_input_tokens: u64,
    pub max_total_output_tokens: u64,
    pub max_sends: u64,
    pub max_seconds_per_send: u64,
    pub max_seconds_total: u64,
}

impl ComputeBudgetTermsV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != COMPUTE_TERMS_SCHEMA_V1 || !self.cloud_fallback_disabled {
            return Err(invalid());
        }
        if self.provider != LOCAL_OLLAMA_PROVIDER_V1 {
            return Err(invalid());
        }
        if self.api_mode != "ollama-generate" {
            return Err(invalid());
        }
        let model = &self.model_ref;
        if model.is_empty()
            || model.len() > 256
            || model.chars().any(char::is_control)
            || looks_like_credential_material(model)
        {
            return Err(invalid());
        }
        // stack-ids ContentDigest is a bare 64-hex string validated at
        // construction; re-check the shape so a from_hex_unchecked value
        // can never smuggle a non-hex digest through terms admission.
        let manifest = self.model_manifest_digest.hex();
        if manifest.len() != 64 || !manifest.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let bounded = [
            self.max_input_tokens_per_send,
            self.max_output_tokens_per_send,
            self.max_total_input_tokens,
            self.max_total_output_tokens,
        ];
        if bounded.iter().any(|v| *v == 0 || *v > MAX_TOKENS_CAP) {
            return Err(invalid());
        }
        if self.max_input_tokens_per_send > self.max_total_input_tokens
            || self.max_output_tokens_per_send > self.max_total_output_tokens
        {
            return Err(invalid());
        }
        if self.max_sends == 0
            || self.max_sends > MAX_SENDS_CAP
            || self.max_seconds_per_send == 0
            || self.max_seconds_per_send > MAX_SECONDS_CAP
            || self.max_seconds_total < self.max_seconds_per_send
            || self.max_seconds_total > MAX_SECONDS_CAP
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Owner content_digest over the validated terms object, mirroring the
    /// monetary-terms law: no caller-provided digest is ever trusted.
    pub fn computed_digest(&self) -> Result<ContentDigest, PolicyError> {
        self.validate()?;
        Ok(content_digest(self)?)
    }

    /// Bounded strict JSON admission; duplicates, unknown fields and
    /// positional sequences refuse.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() > 65_536 {
            return Err(invalid());
        }
        let value = parse_strict_json_value(bytes).map_err(|_| invalid())?;
        if !value.is_object() {
            return Err(invalid());
        }
        let terms: Self = serde_json::from_value(value)?;
        terms.validate()?;
        Ok(terms)
    }
}

/// Trusted-root-selected local-compute grant for one campaign. Flat fields
/// mirror the monetary grant's shape but the schema contains no rate and no
/// money ceiling: a compute grant structurally cannot reserve value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeBudgetGrantV1 {
    pub schema: String,
    pub root_operation_id: String,
    pub parent_control_permit_id: String,
    pub policy_version: String,
    pub provider: String,
    pub model_ref: String,
    pub api_mode: String,
    pub model_manifest_digest: ContentDigest,
    pub max_input_tokens_per_send: u64,
    pub max_output_tokens_per_send: u64,
    pub max_total_input_tokens: u64,
    pub max_total_output_tokens: u64,
    pub max_sends: u64,
    pub max_seconds_per_send: u64,
    pub max_seconds_total: u64,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

impl ComputeBudgetGrantV1 {
    pub const SCHEMA: &'static str = "recursive-agent.compute-budget-grant/v1";

    /// Re-admits the grant against its terms artifact: identical bounds,
    /// pinned transport and manifest, explicit cloud fallback disabled.
    pub fn admits_terms(&self, terms: &ComputeBudgetTermsV1) -> bool {
        self.schema == Self::SCHEMA
            && terms.validate().is_ok()
            && self.provider == terms.provider
            && self.model_ref == terms.model_ref
            && self.api_mode == terms.api_mode
            && self.model_manifest_digest == terms.model_manifest_digest
            && self.max_input_tokens_per_send == terms.max_input_tokens_per_send
            && self.max_output_tokens_per_send == terms.max_output_tokens_per_send
            && self.max_total_input_tokens == terms.max_total_input_tokens
            && self.max_total_output_tokens == terms.max_total_output_tokens
            && self.max_sends == terms.max_sends
            && self.max_seconds_per_send == terms.max_seconds_per_send
            && self.max_seconds_total == terms.max_seconds_total
    }
}

/// One physical local-compute attempt identity. Not an execution capability:
/// possession of this struct proves nothing; only a reserve in the bank does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeSendRequestV1 {
    pub permit_id: String,
    pub provider: String,
    pub model_ref: String,
    pub api_mode: String,
    /// Exact output-token bound the transport must enforce (Ollama `num_predict`).
    pub output_tokens_bound: u64,
    /// Upper bound on prompt size admitted for this attempt.
    pub input_tokens_bound: u64,
}

/// Terminal physical outcome, recorded once. Unknown outcomes keep the
/// reservation consumed; nothing refunds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeSettlementV1 {
    Completed {
        input_tokens_used: u64,
        output_tokens_used: u64,
        seconds_used: u64,
    },
    Failed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeSendPhaseV1 {
    Reserved,
    Begun,
    Settled,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeSendRecordV1 {
    pub request: ComputeSendRequestV1,
    pub reserved_at: chrono::DateTime<chrono::Utc>,
    pub begun_at: Option<chrono::DateTime<chrono::Utc>>,
    pub settled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub phase: ComputeSendPhaseV1,
    pub settlement: Option<ComputeSettlementV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeBudgetStatusV1 {
    pub reserved_sends: u64,
    pub begun_sends: u64,
    pub settled_sends: u64,
    pub unknown_sends: u64,
    pub reserved_input_tokens: u64,
    pub reserved_output_tokens: u64,
    pub reserved_seconds: u64,
}

/// File-backed compute bank mirroring the monetary owner laws: write-once
/// binding marker (crash between binding and state blocks instead of
/// replenishing), full per-send reservation before any possible transport
/// touch, begin exactly once, terminal settlement immutable, no refunds, no
/// replay. The campaign can authorize local compute through this owner and
/// nowhere else.
pub struct ComputeBudgetBank {
    root: std::path::PathBuf,
}

fn bank_invalid() -> PolicyError {
    PolicyError::InvalidLease("compute budget identity, shape or bounds rejected".into())
}
fn bank_overrun() -> PolicyError {
    PolicyError::BudgetOverrun("local compute reservation ceiling exceeded".into())
}

const BANK_BINDING: &str = "compute-budget.v1.binding";
const BANK_STATE: &str = "compute-budget.v1.state";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BankStateV1 {
    grant: ComputeBudgetGrantV1,
    sends: std::collections::BTreeMap<String, ComputeSendRecordV1>,
}

impl ComputeBudgetBank {
    /// Open (not create) a bank directory. The operator creates the 0700 root;
    /// binding/state appear only through the lifecycle below.
    pub fn open(root: impl Into<std::path::PathBuf>) -> Result<Self, PolicyError> {
        let root = root.into();
        if !root.is_dir() {
            return Err(bank_invalid());
        }
        Ok(Self { root })
    }

    fn binding_path(&self) -> std::path::PathBuf {
        self.root.join(BANK_BINDING)
    }
    fn state_path(&self) -> std::path::PathBuf {
        self.root.join(BANK_STATE)
    }

    fn read_state(&self) -> Result<BankStateV1, PolicyError> {
        let bytes = std::fs::read(self.state_path()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                bank_invalid()
            } else {
                PolicyError::Io(e)
            }
        })?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(bank_invalid());
        }
        let state: BankStateV1 = recursive_agent_contracts::parse_strict_json_value(&bytes)
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(bank_invalid)?;
        Ok(state)
    }

    fn write_state(&self, state: &BankStateV1) -> Result<(), PolicyError> {
        let bytes = serde_json::to_vec(state).map_err(|_| bank_invalid())?;
        let tmp = self.state_path().with_extension("tmp");
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(PolicyError::Io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(PolicyError::Io)?;
            }
            f.write_all(&bytes).map_err(PolicyError::Io)?;
            f.sync_all().map_err(PolicyError::Io)?;
        }
        std::fs::rename(&tmp, self.state_path()).map_err(PolicyError::Io)?;
        Ok(())
    }

    /// Bind one immutable compute grant. Re-binding the identical grant is
    /// idempotent; a different grant conflicts. A binding marker without
    /// state (crash during init) blocks instead of replenishing.
    pub fn bind(&self, grant: &ComputeBudgetGrantV1) -> Result<(), PolicyError> {
        if grant.schema != ComputeBudgetGrantV1::SCHEMA
            || grant.expires_at <= grant.not_before
            || grant.provider != LOCAL_OLLAMA_PROVIDER_V1
        {
            return Err(bank_invalid());
        }
        let terms_probe = ComputeBudgetTermsV1 {
            schema: COMPUTE_TERMS_SCHEMA_V1.into(),
            provider: grant.provider.clone(),
            model_ref: grant.model_ref.clone(),
            api_mode: grant.api_mode.clone(),
            model_manifest_digest: grant.model_manifest_digest.clone(),
            cloud_fallback_disabled: true,
            max_input_tokens_per_send: grant.max_input_tokens_per_send,
            max_output_tokens_per_send: grant.max_output_tokens_per_send,
            max_total_input_tokens: grant.max_total_input_tokens,
            max_total_output_tokens: grant.max_total_output_tokens,
            max_sends: grant.max_sends,
            max_seconds_per_send: grant.max_seconds_per_send,
            max_seconds_total: grant.max_seconds_total,
        };
        terms_probe.validate()?;
        if !grant.admits_terms(&terms_probe) {
            return Err(bank_invalid());
        }
        if self.binding_path().exists() && !self.state_path().exists() {
            return Err(PolicyError::PermitStateConflict);
        }
        if self.state_path().exists() {
            let state = self.read_state()?;
            return if &state.grant == grant {
                Ok(())
            } else {
                Err(PolicyError::PermitStateConflict)
            };
        }
        use std::io::Write;
        let mut marker = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.binding_path())
            .map_err(PolicyError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            marker
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(PolicyError::Io)?;
        }
        marker
            .write_all(grant.model_manifest_digest.hex().as_bytes())
            .map_err(PolicyError::Io)?;
        marker.sync_all().map_err(PolicyError::Io)?;
        drop(marker);
        self.write_state(&BankStateV1 {
            grant: grant.clone(),
            sends: Default::default(),
        })
    }

    fn validate_window(
        grant: &ComputeBudgetGrantV1,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), PolicyError> {
        if now < grant.not_before || now >= grant.expires_at {
            return Err(bank_invalid());
        }
        Ok(())
    }

    /// Reserve the full frozen per-attempt bound before any possible send.
    /// Identical retries return the same reservation.
    pub fn reserve(
        &self,
        request: &ComputeSendRequestV1,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ComputeSendRecordV1, PolicyError> {
        let state = self.read_state()?;
        Self::validate_window(&state.grant, now)?;
        if request.provider != state.grant.provider
            || request.model_ref != state.grant.model_ref
            || request.api_mode != state.grant.api_mode
        {
            return Err(bank_invalid());
        }
        if request.permit_id.is_empty() || request.permit_id.len() > 256 {
            return Err(bank_invalid());
        }
        if let Some(record) = state.sends.get(&request.permit_id) {
            if &record.request == request {
                return Ok(record.clone());
            }
            return Err(PolicyError::PermitStateConflict);
        }
        let grant = &state.grant;
        if request.output_tokens_bound == 0
            || request.output_tokens_bound > grant.max_output_tokens_per_send
            || request.input_tokens_bound == 0
            || request.input_tokens_bound > grant.max_input_tokens_per_send
        {
            return Err(bank_invalid());
        }
        let mut reserved_in = 0u64;
        let mut reserved_out = 0u64;
        let mut reserved_sec = 0u64;
        let mut count = 0u64;
        for record in state.sends.values() {
            count += 1;
            reserved_in = reserved_in
                .checked_add(record.request.input_tokens_bound)
                .ok_or_else(bank_overrun)?;
            reserved_out = reserved_out
                .checked_add(record.request.output_tokens_bound)
                .ok_or_else(bank_overrun)?;
            reserved_sec = reserved_sec
                .checked_add(grant.max_seconds_per_send)
                .ok_or_else(bank_overrun)?;
        }
        if count >= grant.max_sends {
            return Err(bank_overrun());
        }
        if reserved_in
            .checked_add(request.input_tokens_bound)
            .map_or(true, |v| v > grant.max_total_input_tokens)
            || reserved_out
                .checked_add(request.output_tokens_bound)
                .map_or(true, |v| v > grant.max_total_output_tokens)
            || reserved_sec
                .checked_add(grant.max_seconds_per_send)
                .map_or(true, |v| v > grant.max_seconds_total)
        {
            return Err(bank_overrun());
        }
        let record = ComputeSendRecordV1 {
            request: request.clone(),
            reserved_at: now,
            begun_at: None,
            settled_at: None,
            phase: ComputeSendPhaseV1::Reserved,
            settlement: None,
        };
        let mut state = state;
        state.sends.insert(record.permit_key(), record.clone());
        self.write_state(&state)?;
        Ok(record)
    }

    /// Begin exactly one physical attempt for a reservation. A second begin
    /// refuses even if the first crashed (orphan stays begun; settlement
    /// resolves it as unknown/failed, never a second transport touch).
    pub fn begin(
        &self,
        permit_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ComputeSendRecordV1, PolicyError> {
        let mut state = self.read_state()?;
        Self::validate_window(&state.grant, now)?;
        let record = state.sends.get_mut(permit_id).ok_or_else(bank_invalid)?;
        match record.phase {
            ComputeSendPhaseV1::Reserved => {}
            _ => return Err(PolicyError::PermitStateConflict),
        }
        record.phase = ComputeSendPhaseV1::Begun;
        record.begun_at = Some(now);
        let out = record.clone();
        self.write_state(&state)?;
        Ok(out)
    }

    /// Terminal outcome recorded once; immutable afterwards. Failed/Unknown
    /// keep every reservation consumed — no refund, no reset.
    pub fn settle(
        &self,
        permit_id: &str,
        settlement: ComputeSettlementV1,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ComputeSendRecordV1, PolicyError> {
        let mut state = self.read_state()?;
        let record = state.sends.get_mut(permit_id).ok_or_else(bank_invalid)?;
        if record.phase != ComputeSendPhaseV1::Begun {
            return Err(PolicyError::PermitStateConflict);
        }
        let begun = record.begun_at.ok_or_else(bank_invalid)?;
        if now < begun {
            return Err(bank_invalid());
        }
        if let ComputeSettlementV1::Completed {
            output_tokens_used,
            input_tokens_used,
            ..
        } = &settlement
        {
            if *output_tokens_used > record.request.output_tokens_bound
                || *input_tokens_used > record.request.input_tokens_bound
            {
                // Usage beyond the reserved bound is an enforcement failure,
                // not a billing surprise: refuse the record, force Unknown.
                return Err(PolicyError::BudgetOverrun(
                    "settled usage exceeded the reserved bound".into(),
                ));
            }
        }
        record.phase = ComputeSendPhaseV1::Settled;
        record.settled_at = Some(now);
        record.settlement = Some(settlement);
        let out = record.clone();
        self.write_state(&state)?;
        Ok(out)
    }

    pub fn read(&self, permit_id: &str) -> Result<ComputeSendRecordV1, PolicyError> {
        let state = self.read_state()?;
        state.sends.get(permit_id).cloned().ok_or_else(bank_invalid)
    }

    /// Reconcile everything on reopen: crash orphans (begun, unsettled) are
    /// visible as unsettled_dispatches and every reservation stays consumed.
    pub fn status(&self) -> Result<ComputeBudgetStatusV1, PolicyError> {
        let state = self.read_state()?;
        let grant = &state.grant;
        let mut s = ComputeBudgetStatusV1 {
            reserved_sends: 0,
            begun_sends: 0,
            settled_sends: 0,
            unknown_sends: 0,
            reserved_input_tokens: 0,
            reserved_output_tokens: 0,
            reserved_seconds: 0,
        };
        for record in state.sends.values() {
            s.reserved_sends += 1;
            s.reserved_input_tokens += record.request.input_tokens_bound;
            s.reserved_output_tokens += record.request.output_tokens_bound;
            s.reserved_seconds += grant.max_seconds_per_send;
            match record.phase {
                ComputeSendPhaseV1::Reserved => {}
                ComputeSendPhaseV1::Begun => s.begun_sends += 1,
                ComputeSendPhaseV1::Settled => {
                    s.settled_sends += 1;
                    if matches!(record.settlement, Some(ComputeSettlementV1::Unknown)) {
                        s.unknown_sends += 1;
                    }
                }
            }
        }
        Ok(s)
    }
}

impl ComputeSendRecordV1 {
    fn permit_key(&self) -> String {
        self.request.permit_id.clone()
    }
}

/// Startup context admitting ONE local-compute campaign. Route selection
/// happens before any bank is opened: a refused route leaves no binding, no
/// state and no directory effects. Strict + bounded by construction from
/// from_bytes; monetary material is unrepresentable in this schema.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeCampaignContextV1 {
    pub schema: String,
    /// Must be `contract:<sha256hex>`-shaped (same grammar as funding).
    pub mission_contract_ref: String,
    pub kanban_root_task_ref: String,
    /// Resolved via CampaignRouteV1::select; must resolve to the compute route.
    pub route_id: String,
    pub terms: ComputeBudgetTermsV1,
    /// 64-hex Ares build identity this campaign fences on.
    pub software_generation: String,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

pub const COMPUTE_CAMPAIGN_CONTEXT_SCHEMA_V1: &str = "recursive-agent.campaign-compute-context/v1";

/// One admitted compute campaign: context + bound bank + composed grant.
/// The transport is never held here: callers dispatch through the existing
/// loopback client after reserve and settle with measured usage only.
pub struct ComputeCampaignV1 {
    bank: ComputeBudgetBank,
    grant: ComputeBudgetGrantV1,
    context: ComputeCampaignContextV1,
}

impl ComputeCampaignV1 {
    /// Admit a parsed context. Ordering law: validate context shape, select
    /// and admit the ROUTE, only then open/bind the bank. Any refusal after
    /// this point (or before binding) must have created no bank artifacts.
    pub fn start(
        context: &ComputeCampaignContextV1,
        bank_root: &std::path::Path,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, PolicyError> {
        if context.schema != COMPUTE_CAMPAIGN_CONTEXT_SCHEMA_V1
            || context.expires_at <= context.not_before
            || now < context.not_before
            || now >= context.expires_at
        {
            return Err(bank_invalid());
        }
        let mission = context
            .mission_contract_ref
            .strip_prefix("contract:")
            .ok_or_else(bank_invalid)?;
        if mission.len() != 64 || !mission.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(bank_invalid());
        }
        let task = &context.kanban_root_task_ref;
        if task.is_empty() || task.len() > 256 || looks_like_credential_material(task) {
            return Err(bank_invalid());
        }
        if context.software_generation.len() != 64
            || !context
                .software_generation
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        {
            return Err(bank_invalid());
        }
        // Route selection BEFORE any authority or bank is opened.
        let route = crate::CampaignRouteV1::select(&context.route_id)?;
        route.admit_compute_terms(&context.terms)?;
        let terms = &context.terms;
        let grant = ComputeBudgetGrantV1 {
            schema: ComputeBudgetGrantV1::SCHEMA.into(),
            root_operation_id: context.mission_contract_ref.clone(),
            parent_control_permit_id: context.kanban_root_task_ref.clone(),
            policy_version: format!("compute-terms:{}", terms.computed_digest()?.hex()),
            provider: terms.provider.clone(),
            model_ref: terms.model_ref.clone(),
            api_mode: terms.api_mode.clone(),
            model_manifest_digest: terms.model_manifest_digest.clone(),
            max_input_tokens_per_send: terms.max_input_tokens_per_send,
            max_output_tokens_per_send: terms.max_output_tokens_per_send,
            max_total_input_tokens: terms.max_total_input_tokens,
            max_total_output_tokens: terms.max_total_output_tokens,
            max_sends: terms.max_sends,
            max_seconds_per_send: terms.max_seconds_per_send,
            max_seconds_total: terms.max_seconds_total,
            not_before: context.not_before,
            expires_at: context.expires_at,
        };
        let bank = ComputeBudgetBank::open(bank_root)?;
        bank.bind(&grant)?;
        Ok(Self {
            bank,
            grant,
            context: context.clone(),
        })
    }

    pub fn grant(&self) -> &ComputeBudgetGrantV1 {
        &self.grant
    }
    pub fn context(&self) -> &ComputeCampaignContextV1 {
        &self.context
    }
    pub fn terms_digest(&self) -> Result<String, PolicyError> {
        Ok(self.context.terms.computed_digest()?.hex().to_string())
    }
    pub fn reserve(
        &self,
        request: &ComputeSendRequestV1,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ComputeSendRecordV1, PolicyError> {
        self.bank.reserve(request, now)
    }
    pub fn begin(
        &self,
        permit_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ComputeSendRecordV1, PolicyError> {
        self.bank.begin(permit_id, now)
    }
    pub fn settle(
        &self,
        permit_id: &str,
        settlement: ComputeSettlementV1,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ComputeSendRecordV1, PolicyError> {
        self.bank.settle(permit_id, settlement, now)
    }
    pub fn read(&self, permit_id: &str) -> Result<ComputeSendRecordV1, PolicyError> {
        self.bank.read(permit_id)
    }
    pub fn status(&self) -> Result<ComputeBudgetStatusV1, PolicyError> {
        self.bank.status()
    }
}
