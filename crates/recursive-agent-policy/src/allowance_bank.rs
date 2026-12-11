//! File-backed allowance bank for the Codex Business subscription route (R08).
//!
//! The route has no per-token price, so this owner accounts physical resource
//! bounds only (sends, input/output tokens, seconds). It mirrors the monetary
//! owner's laws:
//!
//! * route selection and terms admission happen before the bank is opened;
//! * a write-once binding marker ties the bank to one exact context; a crash
//!   between marker and state blocks instead of replenishing;
//! * one exclusive `flock` per bank, so two owners can never share it;
//! * every reservation charges its full requested bounds before any byte can
//!   be sent, and nothing is ever refunded;
//! * begin is once-only; a settlement is recorded once and is immutable;
//! * a begun-but-unsettled record (crash orphan) can only ever become
//!   `Unknown`, and stays fully charged.
//!
//! The bank holds no credential and performs no network call.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use recursive_agent_contracts::{content_digest, parse_strict_json_value, ContentDigest};
use rustix::fs::FlockOperation;

use crate::{
    looks_like_credential_material, AllowanceBudgetTermsV1, CampaignRouteV1, PolicyError,
    ALLOWANCE_CAMPAIGN_CONTEXT_SCHEMA_V1,
};

const BINDING_FILE: &str = "allowance-budget.v1.binding";
const STATE_FILE: &str = "allowance-budget.v1.state";
const STATE_TMP_FILE: &str = "allowance-budget.v1.state.tmp";
const LOCK_FILE: &str = "allowance-budget.v1.lock";
const STATE_SCHEMA: &str = "recursive-agent.allowance-bank-state/v1";
const MAX_CONTEXT_BYTES: usize = 64 * 1024;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
/// Upper bound on the configured per-send wall-clock window.
pub const MAX_ALLOWANCE_SEND_TIMEOUT_MS: u64 = 300_000;

fn invalid(what: &str) -> PolicyError {
    PolicyError::InvalidLease(format!("allowance campaign: {what}"))
}

fn overrun(what: &str) -> PolicyError {
    PolicyError::BudgetOverrun(format!("allowance ceiling reached: {what}"))
}

fn is_lower_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Startup context admitting exactly one allowance campaign. Read only from an
/// operator-owned file; never from IPC.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceCampaignContextV1 {
    pub schema: String,
    /// `contract:<64 lower hex>`.
    pub mission_contract_ref: String,
    pub kanban_root_task_ref: String,
    pub route_id: String,
    pub terms: AllowanceBudgetTermsV1,
    /// 64 lower-hex Ares build identity this campaign fences on.
    pub software_generation: String,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Existing operator-created 0700 directory holding the bank.
    pub bank_dir: PathBuf,
    pub send_timeout_ms: u64,
}

impl AllowanceCampaignContextV1 {
    /// Shape, route and terms admission. Opens nothing.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != ALLOWANCE_CAMPAIGN_CONTEXT_SCHEMA_V1 {
            return Err(invalid("unsupported context schema"));
        }
        // Route selection and terms admission come first.
        let route = CampaignRouteV1::select(&self.route_id)?;
        route.admit_allowance_terms(&self.terms)?;
        if self.terms.route_id != self.route_id {
            return Err(invalid("terms bind a different route"));
        }
        let mission = self
            .mission_contract_ref
            .strip_prefix("contract:")
            .ok_or_else(|| invalid("mission contract ref"))?;
        if !is_lower_hex64(mission) {
            return Err(invalid("mission contract ref"));
        }
        let task = &self.kanban_root_task_ref;
        if task.is_empty()
            || task.len() > 128
            || task.chars().any(|c| c.is_control() || c.is_whitespace())
            || looks_like_credential_material(task)
        {
            return Err(invalid("kanban root task ref"));
        }
        if !is_lower_hex64(&self.software_generation) {
            return Err(invalid("software generation"));
        }
        if self.expires_at <= self.not_before {
            return Err(invalid("campaign window"));
        }
        if self.send_timeout_ms == 0
            || self.send_timeout_ms > MAX_ALLOWANCE_SEND_TIMEOUT_MS
            || self.send_timeout_ms > self.terms.max_seconds_per_send.saturating_mul(1000)
        {
            return Err(invalid("send timeout"));
        }
        if !self.bank_dir.is_absolute() {
            return Err(invalid("bank dir must be absolute"));
        }
        Ok(())
    }

    /// Bounded strict JSON admission; duplicate or unknown keys refuse.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() > MAX_CONTEXT_BYTES {
            return Err(invalid("context too large"));
        }
        let value =
            parse_strict_json_value(bytes).map_err(|_| invalid("context is not strict JSON"))?;
        if !value.is_object() {
            return Err(invalid("context is not an object"));
        }
        let context: Self = serde_json::from_value(value)?;
        context.validate()?;
        Ok(context)
    }

    /// Owner digest of the exact admitted context; the bank binds to it.
    pub fn binding_digest(&self) -> Result<ContentDigest, PolicyError> {
        self.validate()?;
        Ok(content_digest(self)?)
    }

    /// True while `now` is inside the campaign window.
    #[must_use]
    pub fn window_open(&self, now: DateTime<Utc>) -> bool {
        now >= self.not_before && now < self.expires_at
    }
}

/// One reserved attempt. The permit id is derived by the caller (the daemon
/// service), never supplied by a client.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceSendRequestV1 {
    pub permit_id: String,
    /// 64 lower-hex digest of the exact request body.
    pub request_digest: String,
    pub input_tokens_bound: u64,
    pub output_tokens_bound: u64,
}

/// The single immutable outcome of one begun attempt.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum AllowanceSettlementV1 {
    Observed {
        response_digest: String,
        input_tokens: u64,
        output_tokens: u64,
    },
    Unknown {
        evidence_digest: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceSendRecordV1 {
    pub request: AllowanceSendRequestV1,
    pub reserved_at: DateTime<Utc>,
    pub begun_at: Option<DateTime<Utc>>,
    pub settled_at: Option<DateTime<Utc>>,
    pub settlement: Option<AllowanceSettlementV1>,
}

/// Nonauthorizing counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceBudgetStatusV1 {
    pub reserved_sends: u64,
    pub begun_sends: u64,
    pub settled_sends: u64,
    pub unknown_sends: u64,
    pub unsettled_sends: u64,
    pub reserved_input_tokens: u64,
    pub reserved_output_tokens: u64,
    pub reserved_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BankStateV1 {
    schema: String,
    binding_digest: String,
    records: BTreeMap<String, AllowanceSendRecordV1>,
}

fn check_private_dir(path: &Path) -> Result<(), PolicyError> {
    let meta = fs::symlink_metadata(path).map_err(|_| invalid("bank dir is missing"))?;
    if !meta.file_type().is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(PolicyError::UnsafePermitRoot(
            "allowance bank dir must be an owned 0700 directory".into(),
        ));
    }
    Ok(())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, PolicyError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() > MAX_STATE_BYTES || meta.nlink() != 1 {
        return Err(invalid("bank file is not a bounded regular file"));
    }
    Ok(fs::read(path)?)
}

/// The allowance bank. Holding a value of this type means holding the
/// bank's exclusive lock (released on drop).
pub struct AllowanceBudgetBank {
    root: PathBuf,
    context: AllowanceCampaignContextV1,
    binding_digest: String,
    _lock: File,
}

impl std::fmt::Debug for AllowanceBudgetBank {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllowanceBudgetBank")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl AllowanceBudgetBank {
    /// Admit the context, take the exclusive lock, and bind (first start) or
    /// re-open (identical context) the bank. Nothing is created unless every
    /// admission check has passed.
    pub fn open_or_bind(context: &AllowanceCampaignContextV1) -> Result<Self, PolicyError> {
        context.validate()?;
        let binding_digest = context.binding_digest()?.hex().to_string();
        let root = context.bank_dir.clone();
        check_private_dir(&root)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(root.join(LOCK_FILE))?;
        rustix::fs::flock(lock.as_fd(), FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| PolicyError::PermitStateConflict)?;
        let bank = Self {
            root,
            context: context.clone(),
            binding_digest,
            _lock: lock,
        };
        bank.bind()?;
        Ok(bank)
    }

    fn bind(&self) -> Result<(), PolicyError> {
        let binding = self.root.join(BINDING_FILE);
        let state = self.root.join(STATE_FILE);
        let binding_exists = fs::symlink_metadata(&binding).is_ok();
        let state_exists = fs::symlink_metadata(&state).is_ok();
        match (binding_exists, state_exists) {
            (true, true) => {
                let marker = read_bounded(&binding)?;
                if marker != self.binding_digest.as_bytes() {
                    return Err(PolicyError::PermitStateConflict);
                }
                // Validates the state against the binding.
                self.read_state().map(|_| ())
            }
            // A marker without state is an interrupted bind: block, never
            // replenish. State without a marker is foreign: block.
            (true, false) | (false, true) => Err(PolicyError::PermitStateConflict),
            (false, false) => {
                let mut marker = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&binding)?;
                marker.write_all(self.binding_digest.as_bytes())?;
                marker.sync_all()?;
                drop(marker);
                self.write_state(&BankStateV1 {
                    schema: STATE_SCHEMA.into(),
                    binding_digest: self.binding_digest.clone(),
                    records: BTreeMap::new(),
                })
            }
        }
    }

    fn read_state(&self) -> Result<BankStateV1, PolicyError> {
        read_state_at(&self.root, &self.binding_digest)
    }

    fn write_state(&self, state: &BankStateV1) -> Result<(), PolicyError> {
        let bytes = serde_json::to_vec(state)?;
        let tmp = self.root.join(STATE_TMP_FILE);
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.root.join(STATE_FILE))?;
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }

    /// The admitted context this bank is bound to.
    #[must_use]
    pub fn context(&self) -> &AllowanceCampaignContextV1 {
        &self.context
    }

    /// Full reservation of the requested bounds. Identical retries return the
    /// existing record with `already = true`; a different request under the
    /// same permit id conflicts.
    pub fn reserve(
        &self,
        request: &AllowanceSendRequestV1,
        now: DateTime<Utc>,
    ) -> Result<(AllowanceSendRecordV1, bool), PolicyError> {
        let terms = &self.context.terms;
        if !self.context.window_open(now) {
            return Err(invalid("campaign window is not open"));
        }
        if request.permit_id.is_empty()
            || request.permit_id.len() > 128
            || !is_lower_hex64(&request.request_digest)
        {
            return Err(invalid("malformed reservation"));
        }
        if request.input_tokens_bound == 0
            || request.output_tokens_bound == 0
            || request.input_tokens_bound > terms.max_input_tokens_per_send
            || request.output_tokens_bound > terms.max_output_tokens_per_send
        {
            return Err(invalid("reservation exceeds the per-send bound"));
        }
        let mut state = self.read_state()?;
        if let Some(existing) = state.records.get(&request.permit_id) {
            return if existing.request == *request {
                Ok((existing.clone(), true))
            } else {
                Err(PolicyError::PermitStateConflict)
            };
        }
        let status = status_of(&state, terms);
        if status.reserved_sends >= terms.max_sends {
            return Err(overrun("sends"));
        }
        let fits = |used: u64, add: u64, cap: u64| used.checked_add(add).is_some_and(|v| v <= cap);
        if !fits(
            status.reserved_input_tokens,
            request.input_tokens_bound,
            terms.max_total_input_tokens,
        ) {
            return Err(overrun("input tokens"));
        }
        if !fits(
            status.reserved_output_tokens,
            request.output_tokens_bound,
            terms.max_total_output_tokens,
        ) {
            return Err(overrun("output tokens"));
        }
        if !fits(
            status.reserved_seconds,
            terms.max_seconds_per_send,
            terms.max_seconds_total,
        ) {
            return Err(overrun("seconds"));
        }
        let record = AllowanceSendRecordV1 {
            request: request.clone(),
            reserved_at: now,
            begun_at: None,
            settled_at: None,
            settlement: None,
        };
        state
            .records
            .insert(request.permit_id.clone(), record.clone());
        self.write_state(&state)?;
        Ok((record, false))
    }

    /// Once-only begin. A second begin (lost ack, retry, crash) conflicts.
    pub fn begin(
        &self,
        permit_id: &str,
        now: DateTime<Utc>,
    ) -> Result<AllowanceSendRecordV1, PolicyError> {
        if !self.context.window_open(now) {
            return Err(invalid("campaign window is not open"));
        }
        let mut state = self.read_state()?;
        let record = state
            .records
            .get_mut(permit_id)
            .ok_or_else(|| invalid("unknown reservation"))?;
        if record.begun_at.is_some() {
            return Err(PolicyError::PermitStateConflict);
        }
        record.begun_at = Some(now);
        let out = record.clone();
        self.write_state(&state)?;
        Ok(out)
    }

    /// Record the single immutable outcome of a begun attempt. Settlement is
    /// accepted after the window closes (an outcome is a fact, not a spend).
    pub fn settle(
        &self,
        permit_id: &str,
        settlement: AllowanceSettlementV1,
        now: DateTime<Utc>,
    ) -> Result<AllowanceSendRecordV1, PolicyError> {
        match &settlement {
            AllowanceSettlementV1::Observed {
                response_digest, ..
            } if !is_lower_hex64(response_digest) => {
                return Err(invalid("malformed response digest"));
            }
            AllowanceSettlementV1::Unknown { evidence_digest }
                if !is_lower_hex64(evidence_digest) =>
            {
                return Err(invalid("malformed evidence digest"));
            }
            _ => {}
        }
        let mut state = self.read_state()?;
        let record = state
            .records
            .get_mut(permit_id)
            .ok_or_else(|| invalid("unknown reservation"))?;
        let Some(begun_at) = record.begun_at else {
            return Err(PolicyError::PermitStateConflict);
        };
        if let Some(existing) = &record.settlement {
            return if *existing == settlement {
                Ok(record.clone())
            } else {
                Err(PolicyError::PermitStateConflict)
            };
        }
        if let AllowanceSettlementV1::Observed {
            input_tokens,
            output_tokens,
            ..
        } = &settlement
        {
            if *input_tokens > record.request.input_tokens_bound
                || *output_tokens > record.request.output_tokens_bound
            {
                return Err(PolicyError::BudgetOverrun(
                    "observed usage exceeded the reserved bound".into(),
                ));
            }
        }
        record.settled_at = Some(now.max(begun_at));
        record.settlement = Some(settlement);
        let out = record.clone();
        self.write_state(&state)?;
        Ok(out)
    }

    /// Nonauthorizing lookup.
    pub fn lookup(&self, permit_id: &str) -> Result<Option<AllowanceSendRecordV1>, PolicyError> {
        Ok(self.read_state()?.records.get(permit_id).cloned())
    }

    /// Begun-but-unsettled records (crash orphans when no live lease exists).
    pub fn orphans(&self) -> Result<Vec<AllowanceSendRecordV1>, PolicyError> {
        Ok(self
            .read_state()?
            .records
            .into_values()
            .filter(|r| r.begun_at.is_some() && r.settlement.is_none())
            .collect())
    }

    /// Counters, recomputed from the durable records.
    pub fn status(&self) -> Result<AllowanceBudgetStatusV1, PolicyError> {
        Ok(status_of(&self.read_state()?, &self.context.terms))
    }
}

fn read_state_at(root: &Path, binding_digest: &str) -> Result<BankStateV1, PolicyError> {
    let bytes = read_bounded(&root.join(STATE_FILE))?;
    let value =
        parse_strict_json_value(&bytes).map_err(|_| invalid("bank state is not strict JSON"))?;
    let state: BankStateV1 = serde_json::from_value(value)?;
    if state.schema != STATE_SCHEMA || state.binding_digest != binding_digest {
        return Err(PolicyError::PermitStateConflict);
    }
    for (key, record) in &state.records {
        if *key != record.request.permit_id
            || (record.settlement.is_some() && record.begun_at.is_none())
        {
            return Err(invalid("bank state is inconsistent"));
        }
    }
    Ok(state)
}

fn status_of(state: &BankStateV1, terms: &AllowanceBudgetTermsV1) -> AllowanceBudgetStatusV1 {
    let mut s = AllowanceBudgetStatusV1::default();
    for record in state.records.values() {
        s.reserved_sends += 1;
        s.reserved_input_tokens = s
            .reserved_input_tokens
            .saturating_add(record.request.input_tokens_bound);
        s.reserved_output_tokens = s
            .reserved_output_tokens
            .saturating_add(record.request.output_tokens_bound);
        s.reserved_seconds = s
            .reserved_seconds
            .saturating_add(terms.max_seconds_per_send);
        if record.begun_at.is_some() {
            s.begun_sends += 1;
        }
        match &record.settlement {
            Some(AllowanceSettlementV1::Unknown { .. }) => {
                s.settled_sends += 1;
                s.unknown_sends += 1;
            }
            Some(AllowanceSettlementV1::Observed { .. }) => s.settled_sends += 1,
            None if record.begun_at.is_some() => s.unsettled_sends += 1,
            None => {}
        }
    }
    s
}

/// Read-only status of a bank for the `allowance-status` command. Takes no
/// lock and creates nothing; an unbound bank reports zero counters.
pub fn allowance_bank_status_readonly(
    context: &AllowanceCampaignContextV1,
) -> Result<(bool, AllowanceBudgetStatusV1), PolicyError> {
    context.validate()?;
    check_private_dir(&context.bank_dir)?;
    let binding = context.bank_dir.join(BINDING_FILE);
    let state = context.bank_dir.join(STATE_FILE);
    match (
        fs::symlink_metadata(&binding).is_ok(),
        fs::symlink_metadata(&state).is_ok(),
    ) {
        (false, false) => Ok((false, AllowanceBudgetStatusV1::default())),
        (true, true) => {
            let digest = context.binding_digest()?.hex().to_string();
            if read_bounded(&binding)? != digest.as_bytes() {
                return Err(PolicyError::PermitStateConflict);
            }
            let state = read_state_at(&context.bank_dir, &digest)?;
            Ok((true, status_of(&state, &context.terms)))
        }
        _ => Err(PolicyError::PermitStateConflict),
    }
}
