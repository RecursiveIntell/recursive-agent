//! Forge-specific operator approval witness (R03, version 1).
//!
//! This is a closed, separately versioned authority family. It is not the
//! production `write_file` witness and is never accepted in its place:
//!
//! * signing bytes are `FORGE_APPROVAL_SIGNING_DOMAIN_V1 || JCS(payload)`; a JCS
//!   object always begins with `{`, so no Forge-signed message can equal a
//!   production (undomained JCS) signing message;
//! * the verifier holds a separately enrolled key and derives the permit
//!   binding itself; no caller supplies a binding, actor, effect or digest;
//! * the derived call uses the closed `forge_execute` tool, which no other lane
//!   admits, and carries the complete signed request so the dispatcher can
//!   recompute the action digest from the exact reviewed bytes.
//!
//! A verified witness authorizes nothing by itself. It is input to durable,
//! single-use permit issuance; execution additionally requires the runner to
//! consume that permit and launch the enrolled executor on one critical path.

use chrono::{DateTime, Utc};
use recursive_agent_contracts::{
    content_digest, derive_run_id, derive_step_id, jcs_canonical, parse_strict_json_value,
    ContentDigest, RunSpecV1, StepSpecV1, StrictJsonError, ToolCallSpecV1,
};
use std::time::Instant;

use crate::{ActorPrincipalV1, EffectScopeV1, PermitBindingV1, PermitBudgetV1, PolicyError};

/// Exact schema identifier carried inside every Forge approval request.
pub const FORGE_APPROVAL_REQUEST_SCHEMA_V1: &str = "recursive-agent.forge-approval-request/v1";
/// Domain-separation prefix prepended to the JCS signing payload.
pub const FORGE_APPROVAL_SIGNING_DOMAIN_V1: &[u8] = b"recursive-agent/forge-approval/v1\0";
/// Policy version bound into every Forge permit.
pub const FORGE_APPROVAL_POLICY_VERSION_V1: &str = "forge-approval-v1";
/// Closed tool name of the Forge execution lane.
pub const FORGE_EXECUTE_TOOL: &str = "forge_execute";
/// Fixed actor for interactive Forge approval; never caller-selected.
pub const FORGE_APPROVAL_ACTOR_V1: &str = "ares-desktop:forge-interactive";

/// Maximum approval validity window (5 minutes). This equals the durable
/// store's live-lease ceiling: a longer witness could never be issued, so the
/// verifier refuses it up front instead of failing later at issuance.
pub const FORGE_APPROVAL_MAX_VALIDITY_MS: i64 = 5 * 60 * 1000;
/// Maximum wall time a single Forge execution may request (30 minutes).
pub const FORGE_APPROVAL_MAX_WALL_TIME_MS: u64 = 30 * 60 * 1000;
/// Maximum captured output bytes for a single execution.
pub const FORGE_APPROVAL_MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Maximum artifact bytes for a single execution.
pub const FORGE_APPROVAL_MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of reviewed artifact digests.
pub const FORGE_APPROVAL_MAX_ARTIFACTS: usize = 64;
/// Maximum accepted witness ingress size.
pub const FORGE_APPROVAL_MAX_WITNESS_BYTES: usize = 64 * 1024;

const MAX_IDENTIFIER_BYTES: usize = 256;

/// Closed set of Forge methods admitted by version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeApprovalMethodV1 {
    /// Paired base/candidate patch experiment.
    PairedPatch,
}

/// The exact reviewed request. Every field is part of the signed payload.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgeApprovalRequestV1 {
    pub schema: String,
    pub request_id: String,
    pub mission_id: String,
    pub task_id: String,
    pub source_snapshot_digest: ContentDigest,
    pub policy_version: String,
    pub policy_digest: ContentDigest,
    pub case_id: String,
    pub plan_id: String,
    pub target_id: String,
    pub scope: String,
    pub method: ForgeApprovalMethodV1,
    pub promotion_class: String,
    pub candidate_digest: ContentDigest,
    pub input_digest: ContentDigest,
    pub artifact_digests: Vec<ContentDigest>,
    pub intent_digest: ContentDigest,
    pub budget: PermitBudgetV1,
    pub issued_at: DateTime<Utc>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Signed Forge approval witness.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgeApprovalWitnessV1 {
    pub request: ForgeApprovalRequestV1,
    pub key_id: String,
    pub signature: Vec<u8>,
}

/// In-process capability proving that a Forge witness passed the enrolled
/// verifier. Fields are private so callers cannot synthesize one from a raw
/// `PermitBindingV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedForgeApprovalV1 {
    binding: PermitBindingV1,
    request_id: String,
}

impl VerifiedForgeApprovalV1 {
    pub fn binding(&self) -> &PermitBindingV1 {
        &self.binding
    }
}

/// In-process capability proving a signed Forge approval was bound to the
/// daemon's enrolled filesystem effect. Only this type can be issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledForgeApprovalV1 {
    binding: PermitBindingV1,
    request_id: String,
}

impl EnrolledForgeApprovalV1 {
    pub fn binding(&self) -> &PermitBindingV1 {
        &self.binding
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

#[derive(serde::Serialize)]
struct ForgeApprovalSigningPayloadV1<'a> {
    request: &'a ForgeApprovalRequestV1,
    key_id: &'a str,
}

fn invalid(reason: &str) -> PolicyError {
    PolicyError::InvalidLease(format!("forge approval rejected: {reason}"))
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// `stack_ids::ContentDigest` admits upper-case hex, so one hash has several
/// spellings. Forge requests admit only the canonical lower-case form, so
/// signed bytes, duplicate detection and later re-hash comparison all agree.
fn canonical_digest(digest: &ContentDigest) -> bool {
    digest
        .hex()
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical bytes an approver signs for `request` under `key_id`.
///
/// Public so independent signers (the Electron main process) can prove
/// byte-level parity. Knowing these bytes grants nothing without the key.
pub fn forge_approval_signing_bytes(
    request: &ForgeApprovalRequestV1,
    key_id: &str,
) -> Result<Vec<u8>, PolicyError> {
    let payload = jcs_canonical(&ForgeApprovalSigningPayloadV1 { request, key_id })?;
    let mut bytes = Vec::with_capacity(FORGE_APPROVAL_SIGNING_DOMAIN_V1.len() + payload.len());
    bytes.extend_from_slice(FORGE_APPROVAL_SIGNING_DOMAIN_V1);
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

impl ForgeApprovalRequestV1 {
    /// Structural and temporal validation against the verifier's trusted clock.
    pub fn validate(&self, trusted_now: DateTime<Utc>) -> Result<(), PolicyError> {
        if self.schema != FORGE_APPROVAL_REQUEST_SCHEMA_V1 {
            return Err(invalid("unsupported request schema"));
        }
        for value in [
            &self.request_id,
            &self.mission_id,
            &self.task_id,
            &self.policy_version,
            &self.case_id,
            &self.plan_id,
            &self.target_id,
            &self.scope,
            &self.promotion_class,
        ] {
            if !valid_identifier(value) {
                return Err(invalid("invalid identifier"));
            }
        }
        if self.artifact_digests.is_empty()
            || self.artifact_digests.len() > FORGE_APPROVAL_MAX_ARTIFACTS
        {
            return Err(invalid("artifact digest count out of bounds"));
        }
        if ![
            &self.source_snapshot_digest,
            &self.policy_digest,
            &self.candidate_digest,
            &self.input_digest,
            &self.intent_digest,
        ]
        .into_iter()
        .chain(self.artifact_digests.iter())
        .all(canonical_digest)
        {
            return Err(invalid("non-canonical digest encoding"));
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self
            .artifact_digests
            .iter()
            .all(|digest| seen.insert(digest))
        {
            return Err(invalid("duplicate artifact digest"));
        }
        if self.budget.max_wall_time_ms == 0
            || self.budget.max_wall_time_ms > FORGE_APPROVAL_MAX_WALL_TIME_MS
            || self.budget.max_output_bytes == 0
            || self.budget.max_output_bytes > FORGE_APPROVAL_MAX_OUTPUT_BYTES
            || self.budget.max_artifact_bytes == 0
            || self.budget.max_artifact_bytes > FORGE_APPROVAL_MAX_ARTIFACT_BYTES
        {
            return Err(invalid("budget out of bounds"));
        }
        if self.issued_at > self.not_before
            || self.not_before >= self.expires_at
            || self
                .expires_at
                .signed_duration_since(self.not_before)
                .num_milliseconds()
                > FORGE_APPROVAL_MAX_VALIDITY_MS
        {
            return Err(invalid("invalid validity window"));
        }
        if trusted_now < self.not_before || trusted_now >= self.expires_at {
            return Err(invalid("outside validity window"));
        }
        Ok(())
    }

    /// Content digest of the complete request (the reviewed identity).
    pub fn request_digest(&self) -> Result<ContentDigest, PolicyError> {
        Ok(content_digest(self)?)
    }

    /// The exact closed call the Forge lane dispatches for this request.
    pub fn execute_call(&self) -> Result<ToolCallSpecV1, PolicyError> {
        Ok(ToolCallSpecV1 {
            tool: FORGE_EXECUTE_TOOL.into(),
            args: serde_json::json!({ "forge_approval_request": self }),
            frozen_clock: None,
        })
    }
}

/// Typed ingress failures for Forge witness bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ForgeApprovalIngressError {
    #[error("forge approval witness exceeds {maximum_bytes} bytes")]
    TooLarge { maximum_bytes: usize },
    #[error("forge approval witness contains a duplicate JSON key")]
    DuplicateKey,
    #[error("forge approval witness is malformed or not schema-closed")]
    Malformed,
}

/// Strict ingress: size bound, duplicate-key refusal, closed schema.
pub fn parse_forge_approval_witness(
    input: &[u8],
) -> Result<ForgeApprovalWitnessV1, ForgeApprovalIngressError> {
    if input.len() > FORGE_APPROVAL_MAX_WITNESS_BYTES {
        return Err(ForgeApprovalIngressError::TooLarge {
            maximum_bytes: FORGE_APPROVAL_MAX_WITNESS_BYTES,
        });
    }
    let value = parse_strict_json_value(input).map_err(|error| match error {
        StrictJsonError::DuplicateKey => ForgeApprovalIngressError::DuplicateKey,
        StrictJsonError::Malformed => ForgeApprovalIngressError::Malformed,
    })?;
    serde_json::from_value(value).map_err(|_| ForgeApprovalIngressError::Malformed)
}

/// Daemon-held Forge verifier. Constructed only from explicitly injected key
/// bytes; it shares no key material or enrollment with the production lane.
#[derive(Clone)]
pub struct ForgeApprovalVerifierV1 {
    key_id: String,
    public_key: ed25519_dalek::VerifyingKey,
}

impl ForgeApprovalVerifierV1 {
    pub fn from_public_key_bytes(key_id: String, bytes: [u8; 32]) -> Result<Self, PolicyError> {
        if !valid_identifier(&key_id) {
            return Err(invalid("invalid verifier key id"));
        }
        let public_key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| invalid("invalid Ed25519 verifier public key"))?;
        // A small-order key would let `verify_strict` refuse every witness;
        // refuse it at enrollment so a misconfigured verifier fails at startup.
        if public_key.is_weak() {
            return Err(invalid("weak Ed25519 verifier public key"));
        }
        Ok(Self { key_id, public_key })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key.to_bytes()
    }

    /// Verify the witness and derive the single-use permit binding.
    pub fn verify_and_build_binding(
        &self,
        witness: &ForgeApprovalWitnessV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<VerifiedForgeApprovalV1, PolicyError> {
        witness.request.validate(trusted_now)?;
        if witness.key_id != self.key_id {
            return Err(invalid("key id does not match enrolled verifier"));
        }
        if witness.signature.len() != 64 {
            return Err(invalid("invalid signature length"));
        }
        let signature = ed25519_dalek::Signature::from_slice(&witness.signature)
            .map_err(|_| invalid("invalid Ed25519 signature encoding"))?;
        self.public_key
            .verify_strict(
                &forge_approval_signing_bytes(&witness.request, &witness.key_id)?,
                &signature,
            )
            .map_err(|_| invalid("Ed25519 verification failed"))?;

        let request = &witness.request;
        let call = request.execute_call()?;
        let spec = RunSpecV1 {
            name: request.mission_id.clone(),
            steps: vec![StepSpecV1 {
                name: request.request_id.clone(),
                call: call.clone(),
            }],
            frozen_clock: None,
            policy_version: FORGE_APPROVAL_POLICY_VERSION_V1.into(),
        };
        let run_id = derive_run_id(&spec)?;
        let step_id = derive_step_id(&run_id, 0, &request.request_id, &call)?;
        // Filesystem roots are owned by the daemon's Forge enrollment and the
        // sandbox engine, never by the witness.
        let effect = EffectScopeV1 {
            scope_name: format!("forge-approval:{}", request.request_id),
            read_roots: Vec::new(),
            write_roots: Vec::new(),
            network_allowed: false,
        };
        let binding = PermitBindingV1 {
            actor: ActorPrincipalV1::try_new(FORGE_APPROVAL_ACTOR_V1)?,
            action_digest: content_digest(&call)?,
            effect_digest: content_digest(&effect)?,
            effect,
            budget: request.budget.clone(),
            policy_version: FORGE_APPROVAL_POLICY_VERSION_V1.into(),
            parent_permit_id: None,
            parent_operation_id: None,
            issued_at: request.issued_at,
            not_before: request.not_before,
            expires_at: request.expires_at,
            run_id,
            step_id,
            tool: FORGE_EXECUTE_TOOL.into(),
            args_digest: content_digest(&call.args)?,
        };
        binding.validate()?;
        Ok(VerifiedForgeApprovalV1 {
            binding,
            request_id: request.request_id.clone(),
        })
    }

    /// Replace the witness-neutral effect with the daemon enrollment's closed
    /// filesystem effect. Roots come only from enrollment, never the witness.
    /// The binding must be exactly one this verifier derived (empty effect,
    /// Forge tool and policy, no parent).
    pub fn bind_enrolled_effect(
        &self,
        approval: &VerifiedForgeApprovalV1,
        enrollment: &ForgeEnrollmentEffectV1,
    ) -> Result<EnrolledForgeApprovalV1, PolicyError> {
        let binding = &approval.binding;
        if !is_unbound_forge_binding(binding) {
            return Err(invalid("binding is not an unbound Forge binding"));
        }
        enrollment.validate()?;
        let mut bound = binding.clone();
        bound.effect = EffectScopeV1 {
            scope_name: binding.effect.scope_name.clone(),
            read_roots: enrollment.read_roots(),
            write_roots: vec![enrollment.scratch_root.clone()],
            network_allowed: false,
        };
        bound.effect_digest = content_digest(&bound.effect)?;
        bound.validate()?;
        Ok(EnrolledForgeApprovalV1 {
            binding: bound,
            request_id: approval.request_id.clone(),
        })
    }
}

fn is_unbound_forge_binding(binding: &PermitBindingV1) -> bool {
    binding.tool == FORGE_EXECUTE_TOOL
        && binding.policy_version == FORGE_APPROVAL_POLICY_VERSION_V1
        && binding.parent_permit_id.is_none()
        && binding.parent_operation_id.is_none()
        && binding.actor.as_str() == FORGE_APPROVAL_ACTOR_V1
        && binding.effect.scope_name.starts_with("forge-approval:")
        && binding.effect.read_roots.is_empty()
        && binding.effect.write_roots.is_empty()
        && !binding.effect.network_allowed
}

/// True for any binding in the Forge execution family, bound or not. Generic
/// issuance paths use this to refuse minting Forge permits.
pub fn is_forge_execute_binding(binding: &PermitBindingV1) -> bool {
    binding.tool == FORGE_EXECUTE_TOOL
        || binding.policy_version == FORGE_APPROVAL_POLICY_VERSION_V1
        || binding.effect.scope_name.starts_with("forge-approval:")
}

/// Whether an internal issuance call may mint a Forge-family binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForgeIssuance {
    Allowed,
    Refused,
}

/// Daemon-owned filesystem effect of one Forge enrollment. Every path is an
/// absolute, normalized directory chosen by the operator at enrollment.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgeEnrollmentEffectV1 {
    /// Read-only toolchain sysroot (for example a pinned rustup toolchain).
    pub toolchain_root: String,
    /// Read-only root holding the staged, digest-checked request inputs.
    pub staged_input_root: String,
    /// The single writable scratch root for this execution.
    pub scratch_root: String,
}

impl ForgeEnrollmentEffectV1 {
    fn read_roots(&self) -> Vec<String> {
        let mut roots = vec![self.toolchain_root.clone(), self.staged_input_root.clone()];
        roots.sort();
        roots
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        let roots = [
            &self.toolchain_root,
            &self.staged_input_root,
            &self.scratch_root,
        ];
        for root in roots {
            let path = std::path::Path::new(root);
            if !path.is_absolute()
                || path == std::path::Path::new("/")
                || root.ends_with('/')
                // `Path::components` normalizes `.` and `//`; check the raw
                // spelling so only the canonical enrolled form is accepted.
                || root.contains("//")
                || root.split('/').any(|segment| segment == "." || segment == "..")
                || root.chars().any(|c| c.is_control())
                || path.components().any(|part| {
                    matches!(
                        part,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
            {
                return Err(invalid("invalid enrollment root"));
            }
        }
        for (index, left) in roots.iter().enumerate() {
            for right in &roots[index + 1..] {
                let (a, b) = (std::path::Path::new(left), std::path::Path::new(right));
                if a.starts_with(b) || b.starts_with(a) {
                    return Err(invalid("enrollment roots must be disjoint"));
                }
            }
        }
        Ok(())
    }
}

/// Upper bound on permit records scanned for Forge request uniqueness.
const MAX_FORGE_SCAN_RECORDS: usize = 4096;

/// Durable, closed marker that a consumed Forge root has been claimed for its
/// one permitted launch. A marker is intentionally never removed: after a
/// crash the effect is unknown, so retrying would risk a second execution.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ForgeLaunchClaimRecordV1 {
    schema: String,
    permit_id: recursive_agent_contracts::CurrentPermitId,
    preflight_receipt_digest: ContentDigest,
    claimed_at: DateTime<Utc>,
}

/// Fresh in-process authorization returned only after the durable one-shot
/// launch marker has been committed. It cannot be serialized or cloned.
#[derive(Debug, PartialEq, Eq)]
pub struct ForgeLaunchClaimV1 {
    permit_id: recursive_agent_contracts::CurrentPermitId,
    preflight_receipt_digest: ContentDigest,
    claimed_at: DateTime<Utc>,
    monotonic_deadline: Instant,
}

impl ForgeLaunchClaimV1 {
    pub fn permit_id(&self) -> &recursive_agent_contracts::CurrentPermitId {
        &self.permit_id
    }

    pub fn preflight_receipt_digest(&self) -> &ContentDigest {
        &self.preflight_receipt_digest
    }

    /// Non-serializable deadline captured when the durable launch claim was
    /// issued. Callers cannot extend expiry by supplying a fresh deadline.
    pub fn monotonic_deadline(&self) -> Instant {
        self.monotonic_deadline
    }
}

const FORGE_LAUNCH_CLAIM_SCHEMA_V1: &str = "recursive-agent.forge-launch-claim/v1";

fn forge_launch_claim_name(
    permit_id: &recursive_agent_contracts::CurrentPermitId,
) -> Result<String, PolicyError> {
    Ok(format!(
        ".forge-launch-{}.json",
        content_digest(permit_id)?.hex()
    ))
}

impl crate::DurablePermitStore {
    /// Caller must hold the store lock. Refuses a *new* Forge permit when any
    /// other durable record already carries the same Forge scope (one scope per
    /// `request_id`). A changed time window derives a different permit ID, so
    /// identity-keyed idempotence alone would let one approval mint two
    /// single-use permits.
    pub(crate) fn refuse_duplicate_forge_request_locked(
        &self,
        binding: &PermitBindingV1,
        new_permit_id: &recursive_agent_contracts::CurrentPermitId,
    ) -> Result<(), PolicyError> {
        use rustix::fs::{Mode, OFlags};
        use std::io::Read;
        let entries = rustix::fs::Dir::read_from(std::os::fd::AsFd::as_fd(&*self.root))
            .map_err(std::io::Error::from)?;
        let mut scanned = 0usize;
        for entry in entries {
            let entry = entry.map_err(std::io::Error::from)?;
            let name = entry.file_name().to_bytes();
            if !name.starts_with(b"permit-") || !name.ends_with(b".json") {
                continue;
            }
            scanned += 1;
            if scanned > MAX_FORGE_SCAN_RECORDS {
                return Err(invalid("permit inventory exceeds Forge scan bound"));
            }
            let name = std::str::from_utf8(name).map_err(|_| invalid("invalid record name"))?;
            let fd = crate::secure_open_at(
                &self.root,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )?;
            let mut bytes = Vec::new();
            std::fs::File::from(fd)
                .take(crate::MAX_PERMIT_RECORD_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > crate::MAX_PERMIT_RECORD_BYTES {
                return Err(invalid("permit record exceeds bound"));
            }
            // Fail closed: an unreadable record could be a conflicting Forge
            // permit, so refuse issuance rather than skip it.
            let value = parse_strict_json_value(&bytes)
                .map_err(|_| invalid("unreadable permit record during Forge scan"))?;
            let record: crate::PermitRecordV1 = serde_json::from_value(value)
                .map_err(|_| invalid("unreadable permit record during Forge scan"))?;
            if record.permit.permit_id != *new_permit_id
                && record.permit.binding.effect.scope_name == binding.effect.scope_name
            {
                return Err(invalid("a permit already exists for this Forge request"));
            }
        }
        Ok(())
    }

    /// Root-permit authority check used immediately before a Forge launch.
    /// Replaces the parent-authority check (Forge permits have no parent).
    /// Requires, under the store lock: a Forge-family record, consumed exactly
    /// by the preflight the runner holds, no outcome yet, and not expired.
    pub fn validate_forge_root_authority(
        &self,
        permit_id: &recursive_agent_contracts::CurrentPermitId,
        preflight_receipt_digest: &ContentDigest,
        trusted_clock: impl FnOnce() -> DateTime<Utc>,
    ) -> Result<crate::PermitEvidenceV1, PolicyError> {
        self.with_lock(|| {
            let trusted_now = trusted_clock();
            let record = self.read_record_or_reject(permit_id)?;
            let binding = &record.permit.binding;
            if binding.tool != FORGE_EXECUTE_TOOL
                || binding.policy_version != FORGE_APPROVAL_POLICY_VERSION_V1
                || binding.parent_permit_id.is_some()
            {
                return Err(invalid("not a Forge root permit"));
            }
            let crate::PermitStateV1::Consumed { consumed_at } = record.state else {
                return Err(invalid("Forge permit is not consumed"));
            };
            let preflight = record
                .preflight_receipt
                .as_ref()
                .ok_or_else(|| invalid("Forge permit has no preflight receipt"))?;
            preflight.validate()?;
            if preflight.receipt_digest != *preflight_receipt_digest
                || preflight.recorded_at != consumed_at
            {
                return Err(invalid(
                    "preflight does not match the consumed Forge permit",
                ));
            }
            if record.outcome_receipt.is_some() {
                return Err(invalid("Forge permit already has a recorded outcome"));
            }
            if trusted_now < consumed_at || trusted_now >= binding.expires_at {
                return Err(invalid("Forge permit is outside its validity window"));
            }
            crate::PermitEvidenceV1::from_record(&record)
        })
    }

    /// Atomically and durably claim the sole launch of a consumed Forge root.
    /// The returned capability is process-local. A second call, including
    /// after restart or an ambiguous crash, refuses rather than replaying.
    pub fn claim_forge_launch(
        &self,
        permit_id: &recursive_agent_contracts::CurrentPermitId,
        preflight_receipt_digest: &ContentDigest,
        trusted_clock: impl Fn() -> DateTime<Utc>,
    ) -> Result<ForgeLaunchClaimV1, PolicyError> {
        use std::io::{Read, Write};
        self.with_lock(|| {
            let trusted_now = trusted_clock();
            let record = self.read_record_or_reject(permit_id)?;
            let binding = &record.permit.binding;
            if binding.tool != FORGE_EXECUTE_TOOL
                || binding.policy_version != FORGE_APPROVAL_POLICY_VERSION_V1
                || binding.parent_permit_id.is_some()
                || binding.parent_operation_id.is_some()
            {
                return Err(invalid("not a Forge root permit"));
            }
            let crate::PermitStateV1::Consumed { consumed_at } = record.state else {
                return Err(invalid("Forge permit is not consumed"));
            };
            let preflight = record
                .preflight_receipt
                .as_ref()
                .ok_or_else(|| invalid("Forge permit has no preflight receipt"))?;
            preflight.validate()?;
            if preflight.receipt_digest != *preflight_receipt_digest
                || preflight.recorded_at != consumed_at
            {
                return Err(invalid(
                    "preflight does not match the consumed Forge permit",
                ));
            }
            if record.outcome_receipt.is_some() {
                return Err(invalid("Forge permit already has a recorded outcome"));
            }
            if trusted_now < consumed_at || trusted_now >= binding.expires_at {
                return Err(invalid("Forge permit is outside its validity window"));
            }

            let final_now = trusted_clock();
            if final_now < trusted_now {
                return Err(invalid("trusted clock regressed"));
            }
            if final_now < consumed_at || final_now >= binding.expires_at {
                return Err(invalid("Forge permit is outside its validity window"));
            }
            let remaining = binding
                .expires_at
                .signed_duration_since(final_now)
                .to_std()
                .map_err(|_| invalid("Forge permit is outside its validity window"))?;
            let monotonic_deadline = Instant::now()
                .checked_add(remaining)
                .ok_or_else(|| invalid("Forge monotonic deadline overflow"))?;

            let claim = ForgeLaunchClaimRecordV1 {
                schema: FORGE_LAUNCH_CLAIM_SCHEMA_V1.into(),
                permit_id: permit_id.clone(),
                preflight_receipt_digest: preflight_receipt_digest.clone(),
                claimed_at: final_now,
            };
            let name = forge_launch_claim_name(permit_id)?;
            let fd = crate::secure_open_at(
                &self.root,
                &name,
                rustix::fs::OFlags::WRONLY
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::from_bits_truncate(0o600),
            )
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    invalid("Forge launch was already claimed")
                } else {
                    error.into()
                }
            })?;
            let mut file = std::fs::File::from(fd);
            file.write_all(&jcs_canonical(&claim)?)?;
            file.sync_all()?;
            self.root.sync_all()?;

            let readback_fd = crate::secure_open_at(
                &self.root,
                &name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            )?;
            let mut readback_bytes = Vec::new();
            std::fs::File::from(readback_fd)
                .take(4097)
                .read_to_end(&mut readback_bytes)?;
            if readback_bytes.len() > 4096 {
                return Err(invalid("Forge launch claim record exceeds bound"));
            }
            let readback_value = parse_strict_json_value(&readback_bytes)
                .map_err(|_| invalid("Forge launch claim readback is malformed"))?;
            let readback: ForgeLaunchClaimRecordV1 = serde_json::from_value(readback_value)
                .map_err(|_| invalid("Forge launch claim readback is malformed"))?;
            if readback.schema != FORGE_LAUNCH_CLAIM_SCHEMA_V1
                || readback.permit_id != *permit_id
                || readback.preflight_receipt_digest != *preflight_receipt_digest
                || readback.claimed_at != final_now
                || jcs_canonical(&readback)? != readback_bytes
            {
                return Err(invalid("Forge launch claim readback mismatch"));
            }
            Ok(ForgeLaunchClaimV1 {
                permit_id: permit_id.clone(),
                preflight_receipt_digest: preflight_receipt_digest.clone(),
                claimed_at: final_now,
                monotonic_deadline,
            })
        })
    }
}
