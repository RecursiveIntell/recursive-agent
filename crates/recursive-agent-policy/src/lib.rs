//! Static allowlist and durable, single-use capability leases.

mod allowance_bank;
mod allowance_terms;
mod anthropic_tariff;
mod campaign_route;
mod compute_terms;
mod context_authority;
mod forge_approval;
use forge_approval::ForgeIssuance;
pub use forge_approval::*;
mod inference_budget;
pub use inference_budget::*;
mod normal_chat_attempt_v2;
mod normal_chat_egress;
mod normal_chat_family;
mod normal_chat_interrupted_recovery_v2;
mod normal_chat_ledger_v2;
mod normal_chat_prepared_recovery_evidence_v1;
mod normal_chat_prepared_recovery_v1;
mod normal_chat_recovery_v1;
pub use normal_chat_interrupted_recovery_v2::*;
pub use normal_chat_prepared_recovery_evidence_v1::*;
pub use normal_chat_prepared_recovery_v1::*;
mod normal_chat_session_control;
mod normal_chat_settlement_v2;
mod normal_chat_terminal_metadata_v2;
mod strict_permit_state;
pub use allowance_bank::{
    allowance_bank_status_readonly, AllowanceBudgetBank, AllowanceBudgetStatusV1,
    AllowanceCampaignContextV1, AllowanceSendRecordV1, AllowanceSendRequestV1,
    AllowanceSettlementV1, MAX_ALLOWANCE_SEND_TIMEOUT_MS,
};
pub use allowance_terms::{
    allowance_terms_digest, AllowanceBudgetTermsV1, ALLOWANCE_CAMPAIGN_CONTEXT_SCHEMA_V1,
    ALLOWANCE_TERMS_SCHEMA_V1,
};
pub use anthropic_tariff::*;
pub use campaign_route::{
    CampaignRouteV1, ANTHROPIC_CAMPAIGN_ROUTE_ID_V1, LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1,
    OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1,
};
pub use compute_terms::{
    ComputeBudgetBank, ComputeBudgetGrantV1, ComputeBudgetStatusV1, ComputeBudgetTermsV1,
    ComputeCampaignContextV1, ComputeCampaignV1, ComputeSendPhaseV1, ComputeSendRecordV1,
    ComputeSendRequestV1, ComputeSettlementV1, COMPUTE_CAMPAIGN_CONTEXT_SCHEMA_V1,
    COMPUTE_TERMS_SCHEMA_V1, LOCAL_OLLAMA_PROVIDER_V1,
};
pub use context_authority::*;
pub use normal_chat_attempt_v2::*;
pub use normal_chat_egress::*;
pub use normal_chat_family::*;
pub use normal_chat_ledger_v2::*;
pub use normal_chat_recovery_v1::*;
pub use normal_chat_session_control::*;
pub use normal_chat_settlement_v2::*;
pub use normal_chat_terminal_metadata_v2::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use recursive_agent_contracts::{
    content_digest, derive_permit_id, jcs_canonical, AuthorityLineageEntryV1, ContentDigest,
    ContractError, CurrentPermitId, CurrentRunId, CurrentStepId, LineageOrigin,
    NormalChatAttemptId, NormalChatAttemptV1, PermitIdentityMaterialV1, ProviderEgressBindingV1,
    ReceiptV1, RunSpecV1, ToolCallSpecV1,
};
use rustix::fs::{FlockOperation, Mode, OFlags, ResolveFlags};
use thiserror::Error;

const MAX_PERMIT_RECORD_BYTES: u64 = 1024 * 1024;
const MAX_LIVE_LEASE_MILLISECONDS: i64 = 300_000;
// The Forge verifier window must never exceed what the store can issue.
const _: () = assert!(FORGE_APPROVAL_MAX_VALIDITY_MS <= MAX_LIVE_LEASE_MILLISECONDS);
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct ActorPrincipalV1(String);

impl ActorPrincipalV1 {
    pub fn try_new(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 256
            || !value
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-_.:@/".contains(character))
        {
            return Err(PolicyError::InvalidLease("invalid actor principal".into()));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Closed request for the test-only deterministic echo issue path. No client
/// binding, digest, scope, lineage, or permit identifier is accepted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitApprovalRequestV1 {
    pub call: ToolCallSpecV1,
    pub requested_validity_ms: u64,
}

/// Serialized operator decision authenticated by a verifier-held key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorApprovalWitnessV1 {
    pub operator_case: String,
    pub request_digest: ContentDigest,
    pub authenticator: String,
}

/// Verifier-owned key material. Its constructor is compiled only for the
/// explicit test fixture feature; production therefore fails closed.
#[derive(Clone)]
pub struct OperatorApprovalVerifierV1 {
    key: [u8; 32],
}

impl OperatorApprovalVerifierV1 {
    #[cfg(feature = "test-only-approval-fixture")]
    pub fn from_key(key: [u8; 32]) -> Result<Self, PolicyError> {
        Ok(Self { key })
    }

    #[cfg(feature = "test-only-approval-fixture")]
    pub fn issue_witness(
        &self,
        request: &PermitApprovalRequestV1,
        operator_case: &str,
    ) -> Result<OperatorApprovalWitnessV1, PolicyError> {
        if operator_case.is_empty()
            || operator_case.len() > 256
            || operator_case.chars().any(char::is_control)
        {
            return Err(PolicyError::InvalidLease(
                "invalid operator approval case".into(),
            ));
        }
        let request_digest = content_digest(request)?;
        Ok(OperatorApprovalWitnessV1 {
            authenticator: self.authenticate(&request_digest, operator_case),
            operator_case: operator_case.into(),
            request_digest,
        })
    }

    fn authenticate(&self, digest: &ContentDigest, operator_case: &str) -> String {
        let mut material = digest.hex().as_bytes().to_vec();
        material.push(0);
        material.extend_from_slice(operator_case.as_bytes());
        blake3::keyed_hash(&self.key, &material)
            .to_hex()
            .to_string()
    }

    pub fn verify_and_build_echo_binding(
        &self,
        request: &PermitApprovalRequestV1,
        witness: &OperatorApprovalWitnessV1,
        now: DateTime<Utc>,
    ) -> Result<PermitBindingV1, PolicyError> {
        if request.requested_validity_ms != MAX_LIVE_LEASE_MILLISECONDS as u64
            || request.call.tool != "echo"
            || !request.call.args.is_object()
            || request.call.frozen_clock.is_some()
            || witness.operator_case.is_empty()
            || witness.operator_case.chars().any(char::is_control)
        {
            return Err(PolicyError::InvalidLease(
                "test-only echo approval contract rejected".into(),
            ));
        }
        let request_digest = content_digest(request)?;
        let expected = self.authenticate(&request_digest, &witness.operator_case);
        if request_digest != witness.request_digest
            || !constant_time_eq(expected.as_bytes(), witness.authenticator.as_bytes())
        {
            return Err(PolicyError::InvalidLease(
                "operator approval witness authentication failed".into(),
            ));
        }
        let spec = RunSpecV1 {
            name: "test-only-approved-echo".into(),
            steps: vec![recursive_agent_contracts::StepSpecV1 {
                name: "echo".into(),
                call: request.call.clone(),
            }],
            frozen_clock: None,
            policy_version: "test-only-echo-v1".into(),
        };
        let run_id = recursive_agent_contracts::derive_run_id(&spec)?;
        let step_id = recursive_agent_contracts::derive_step_id(&run_id, 0, "echo", &request.call)?;
        let effect = EffectScopeV1 {
            scope_name: "test-only-deterministic-echo".into(),
            read_roots: Vec::new(),
            write_roots: Vec::new(),
            network_allowed: false,
        };
        Ok(PermitBindingV1 {
            actor: ActorPrincipalV1::try_new("operator:local")?,
            action_digest: content_digest(&request.call)?,
            effect_digest: content_digest(&effect)?,
            effect,
            budget: PermitBudgetV1 {
                max_wall_time_ms: 300_000,
                max_output_bytes: 4_096,
                max_artifact_bytes: 8_192,
            },
            policy_version: "test-only-echo-v1".into(),
            parent_permit_id: None,
            parent_operation_id: None,
            issued_at: now,
            not_before: now,
            expires_at: now + chrono::TimeDelta::milliseconds(MAX_LIVE_LEASE_MILLISECONDS),
            run_id,
            step_id,
            tool: "echo".into(),
            args_digest: content_digest(&request.call.args)?,
        })
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

/// Production production-effect target. A witness may authorize only this root.
pub const PRODUCTION_PERMIT_TARGET_ROOT: &str =
    "/home/sikmindz/work/ares-production-permit-20260830";
pub const PRODUCTION_PERMIT_MAX_VALIDITY_MS: i64 = 300_000;
pub const PRODUCTION_PERMIT_MAX_OUTPUT_BYTES: u64 = 4_096;
pub const PRODUCTION_PERMIT_MAX_ARTIFACT_BYTES: u64 = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryPolicyV1 {
    NoRetry,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationPolicyV1 {
    Forbidden,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomePolicyV1 {
    TerminalQuarantine,
}

/// Closed, serialized decision from the Ares Desktop interactive controller.
/// The signature is Ed25519 over every field except `signature`, encoded as JCS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductionApprovalWitnessV1 {
    pub approval_id: String,
    pub mission_ref: String,
    pub target_ref: String,
    pub call: ToolCallSpecV1,
    pub actor: ActorPrincipalV1,
    pub effect: EffectScopeV1,
    pub budget: PermitBudgetV1,
    pub policy_version: String,
    pub issued_at: DateTime<Utc>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub retry: RetryPolicyV1,
    pub delegation: DelegationPolicyV1,
    pub outcome_policy: OutcomePolicyV1,
    pub key_id: String,
    pub signature: Vec<u8>,
}

#[derive(serde::Serialize)]
struct ProductionApprovalSigningPayload<'a> {
    approval_id: &'a str,
    mission_ref: &'a str,
    target_ref: &'a str,
    call: &'a ToolCallSpecV1,
    actor: &'a ActorPrincipalV1,
    effect: &'a EffectScopeV1,
    budget: &'a PermitBudgetV1,
    policy_version: &'a str,
    issued_at: DateTime<Utc>,
    not_before: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    retry: RetryPolicyV1,
    delegation: DelegationPolicyV1,
    outcome_policy: OutcomePolicyV1,
    key_id: &'a str,
}

impl ProductionApprovalWitnessV1 {
    fn signing_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        Ok(jcs_canonical(&ProductionApprovalSigningPayload {
            approval_id: &self.approval_id,
            mission_ref: &self.mission_ref,
            target_ref: &self.target_ref,
            call: &self.call,
            actor: &self.actor,
            effect: &self.effect,
            budget: &self.budget,
            policy_version: &self.policy_version,
            issued_at: self.issued_at,
            not_before: self.not_before,
            expires_at: self.expires_at,
            retry: self.retry,
            delegation: self.delegation,
            outcome_policy: self.outcome_policy,
            key_id: &self.key_id,
        })?)
    }

    fn validate_contract(
        &self,
        trusted_now: DateTime<Utc>,
        target_root: &str,
    ) -> Result<(), PolicyError> {
        for value in [
            &self.approval_id,
            &self.mission_ref,
            &self.target_ref,
            &self.policy_version,
            &self.key_id,
        ] {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(PolicyError::InvalidLease(
                    "invalid production witness identifier".into(),
                ));
            }
        }
        let args = self.call.args.as_object().ok_or_else(|| {
            PolicyError::InvalidLease(
                "production write_file call arguments must be an object".into(),
            )
        })?;
        if self.target_ref.is_empty()
            || self.target_ref.len() > 256
            || self.target_ref.chars().any(char::is_control)
            || self.call.tool != "write_file"
            || self.call.frozen_clock.is_some()
            || args.len() != 2
            || !args.contains_key("path")
            || !args.contains_key("content")
            || args
                .get("path")
                .and_then(serde_json::Value::as_str)
                .is_none()
            || args
                .get("content")
                .and_then(serde_json::Value::as_str)
                .is_none()
            || self.effect.scope_name != format!("production-per-call:{}", self.approval_id)
            || self.effect.read_roots != Vec::<String>::new()
            || self.effect.write_roots != vec![target_root.to_string()]
            || self.effect.network_allowed
            || self.budget.max_wall_time_ms > PRODUCTION_PERMIT_MAX_VALIDITY_MS as u64
            || self.budget.max_output_bytes > PRODUCTION_PERMIT_MAX_OUTPUT_BYTES
            || self.budget.max_artifact_bytes > PRODUCTION_PERMIT_MAX_ARTIFACT_BYTES
            || self.signature.len() != 64
            || self.issued_at > self.not_before
            || self.not_before >= self.expires_at
            || self
                .expires_at
                .signed_duration_since(self.not_before)
                .num_milliseconds()
                > PRODUCTION_PERMIT_MAX_VALIDITY_MS
            || trusted_now < self.not_before
            || trusted_now >= self.expires_at
        {
            return Err(PolicyError::InvalidLease(
                "production witness contract rejected".into(),
            ));
        }
        let path = self
            .call
            .args
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                PolicyError::InvalidLease("production write_file call lacks path".into())
            })?;
        let target = Path::new(target_root);
        let candidate = Path::new(path);
        if !candidate.is_absolute()
            || !candidate.starts_with(target)
            || candidate == target
            || candidate
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(PolicyError::InvalidLease(
                "production write target escapes approved root".into(),
            ));
        }
        Ok(())
    }
}

/// Daemon-held verification key explicitly injected by its owner. No environment,
/// config file, client field, or ambient key source can construct this verifier.
#[derive(Clone)]
pub struct ProductionApprovalVerifierV1 {
    key_id: String,
    public_key: ed25519_dalek::VerifyingKey,
    target_root: String,
}
impl ProductionApprovalVerifierV1 {
    pub fn from_public_key_bytes(key_id: String, bytes: [u8; 32]) -> Result<Self, PolicyError> {
        Self::from_public_key_bytes_for_target_root(
            key_id,
            bytes,
            PRODUCTION_PERMIT_TARGET_ROOT.to_string(),
        )
    }
    pub fn from_public_key_bytes_for_target_root(
        key_id: String,
        bytes: [u8; 32],
        target_root: String,
    ) -> Result<Self, PolicyError> {
        if key_id.is_empty() || key_id.len() > 256 || key_id.chars().any(char::is_control) {
            return Err(PolicyError::InvalidLease(
                "invalid production verifier key id".into(),
            ));
        }
        let public_key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| PolicyError::InvalidLease("invalid Ed25519 verifier public key".into()))?;
        let target = Path::new(&target_root);
        if !target.is_absolute()
            || target == Path::new("/")
            || target
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(PolicyError::InvalidLease(
                "invalid production verifier target root".into(),
            ));
        }
        Ok(Self {
            key_id,
            public_key,
            target_root,
        })
    }
    pub fn verify_and_build_binding(
        &self,
        witness: &ProductionApprovalWitnessV1,
        now: DateTime<Utc>,
    ) -> Result<PermitBindingV1, PolicyError> {
        use ed25519_dalek::Verifier;
        witness.validate_contract(now, &self.target_root)?;
        if witness.key_id != self.key_id {
            return Err(PolicyError::InvalidLease(
                "production witness key id does not match injected verifier".into(),
            ));
        }
        let signature = ed25519_dalek::Signature::from_slice(&witness.signature)
            .map_err(|_| PolicyError::InvalidLease("invalid Ed25519 signature encoding".into()))?;
        self.public_key
            .verify(&witness.signing_bytes()?, &signature)
            .map_err(|_| {
                PolicyError::InvalidLease("production witness Ed25519 verification failed".into())
            })?;
        let spec = RunSpecV1 {
            name: witness.mission_ref.clone(),
            steps: vec![recursive_agent_contracts::StepSpecV1 {
                name: witness.approval_id.clone(),
                call: witness.call.clone(),
            }],
            frozen_clock: None,
            policy_version: witness.policy_version.clone(),
        };
        let run_id = recursive_agent_contracts::derive_run_id(&spec)?;
        let step_id = recursive_agent_contracts::derive_step_id(
            &run_id,
            0,
            &witness.approval_id,
            &witness.call,
        )?;
        Ok(PermitBindingV1 {
            actor: witness.actor.clone(),
            action_digest: content_digest(&witness.call)?,
            effect_digest: content_digest(&witness.effect)?,
            effect: witness.effect.clone(),
            budget: witness.budget.clone(),
            policy_version: witness.policy_version.clone(),
            parent_permit_id: None,
            parent_operation_id: None,
            issued_at: witness.issued_at,
            not_before: witness.not_before,
            expires_at: witness.expires_at,
            run_id,
            step_id,
            tool: witness.call.tool.clone(),
            args_digest: content_digest(&witness.call.args)?,
        })
    }
}

#[cfg(feature = "test-only-approval-fixture")]
pub struct ProductionApprovalSignerV1 {
    key_id: String,
    signing_key: ed25519_dalek::SigningKey,
}
#[cfg(feature = "test-only-approval-fixture")]
impl ProductionApprovalSignerV1 {
    pub fn from_seed(key_id: String, seed: [u8; 32]) -> Self {
        Self {
            key_id,
            signing_key: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }
    pub fn verifier(&self) -> Result<ProductionApprovalVerifierV1, PolicyError> {
        ProductionApprovalVerifierV1::from_public_key_bytes(
            self.key_id.clone(),
            self.signing_key.verifying_key().to_bytes(),
        )
    }
    pub fn sign(
        &self,
        mut witness: ProductionApprovalWitnessV1,
    ) -> Result<ProductionApprovalWitnessV1, PolicyError> {
        use ed25519_dalek::Signer;
        witness.key_id = self.key_id.clone();
        witness.signature = self
            .signing_key
            .sign(&witness.signing_bytes()?)
            .to_bytes()
            .to_vec();
        Ok(witness)
    }
}

/// Explicit grantor, delegate, audience, and delegation depth for one edge.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationIdentityV1 {
    pub actor: ActorPrincipalV1,
    pub delegate: ActorPrincipalV1,
    pub audience: String,
    pub depth: u32,
}

impl DelegationIdentityV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.audience.is_empty()
            || self.audience.chars().any(char::is_control)
            || self.depth == 0
        {
            return Err(PolicyError::InvalidLease(
                "invalid delegation identity".into(),
            ));
        }
        Ok(())
    }
}

impl<'de> serde::Deserialize<'de> for ActorPrincipalV1 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectScopeV1 {
    pub scope_name: String,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub network_allowed: bool,
}

fn is_closed_normal_chat_effect(tool: &str, effect: &EffectScopeV1) -> bool {
    tool == NORMAL_CHAT_LANE
        && effect.scope_name == NORMAL_CHAT_LANE
        && effect.network_allowed
        && effect.read_roots.is_empty()
        && effect.write_roots.is_empty()
}

fn is_closed_provider_egress_effect(tool: &str, effect: &EffectScopeV1) -> bool {
    tool == SEALED_COMPLETION_LANE
        && effect.scope_name == SEALED_COMPLETION_LANE
        && effect.network_allowed
        && effect.read_roots.is_empty()
        && effect.write_roots.is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitBudgetV1 {
    pub max_wall_time_ms: u64,
    pub max_output_bytes: u64,
    pub max_artifact_bytes: u64,
}

impl PermitBudgetV1 {
    pub fn is_within(&self, authorized: &Self) -> bool {
        self.max_wall_time_ms <= authorized.max_wall_time_ms
            && self.max_output_bytes <= authorized.max_output_bytes
            && self.max_artifact_bytes <= authorized.max_artifact_bytes
    }

    fn checked_add(&self, other: &Self) -> Result<Self, PolicyError> {
        Ok(Self {
            max_wall_time_ms: self
                .max_wall_time_ms
                .checked_add(other.max_wall_time_ms)
                .ok_or_else(|| {
                    PolicyError::BudgetOverrun("wall-time allocation overflow".into())
                })?,
            max_output_bytes: self
                .max_output_bytes
                .checked_add(other.max_output_bytes)
                .ok_or_else(|| PolicyError::BudgetOverrun("output allocation overflow".into()))?,
            max_artifact_bytes: self
                .max_artifact_bytes
                .checked_add(other.max_artifact_bytes)
                .ok_or_else(|| PolicyError::BudgetOverrun("artifact allocation overflow".into()))?,
        })
    }

    fn zero() -> Self {
        Self {
            max_wall_time_ms: 0,
            max_output_bytes: 0,
            max_artifact_bytes: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableAuthorityV1 {
    pub role: String,
    pub path: String,
    pub descriptor_identity: String,
    pub byte_digest: ContentDigest,
    pub byte_length: u64,
    pub owner: u32,
    pub mode: u32,
    pub read_only_filesystem: bool,
}

impl ExecutableAuthorityV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.role.is_empty()
            || !Path::new(&self.path).is_absolute()
            || self.descriptor_identity.is_empty()
            || self.byte_length == 0
            || self.mode & 0o111 == 0
            || self.mode & 0o022 != 0
            || (self.owner != 0 && !self.read_only_filesystem)
        {
            return Err(PolicyError::InvalidLease(
                "executable authority is not a trusted immutable source".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedActionV1 {
    pub tool: String,
    pub action_digest: ContentDigest,
    pub args_digest: ContentDigest,
    pub effect: EffectScopeV1,
    pub effect_digest: ContentDigest,
    pub executable_authority: Vec<ExecutableAuthorityV1>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationTransitionV1 {
    ControlToEffect,
    ControlToControl,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCeilingV1 {
    pub actor: ActorPrincipalV1,
    pub policy_version: String,
    pub run_id: CurrentRunId,
    pub transition: DelegationTransitionV1,
    /// Canonical, closed audience set for the next delegation edge.
    pub audiences: Vec<String>,
    pub actions: Vec<DelegatedActionV1>,
    pub budget: PermitBudgetV1,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl DelegationCeilingV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.policy_version.is_empty()
            || self.actions.is_empty()
            || self.audiences.is_empty()
            || self.not_before >= self.expires_at
            || self.budget.max_wall_time_ms == 0
            || self.budget.max_output_bytes == 0
            || self.budget.max_artifact_bytes == 0
        {
            return Err(PolicyError::InvalidLease(
                "invalid delegation ceiling".into(),
            ));
        }
        let mut prior_audience: Option<&str> = None;
        for audience in &self.audiences {
            if audience.is_empty()
                || audience.chars().any(char::is_control)
                || prior_audience.is_some_and(|prior| prior >= audience.as_str())
            {
                return Err(PolicyError::InvalidLease(
                    "delegation audiences must be nonempty, unique, and sorted".into(),
                ));
            }
            prior_audience = Some(audience);
        }
        let mut prior_action: Option<String> = None;
        for action in &self.actions {
            if action.tool.is_empty()
                || action.effect.scope_name.is_empty()
                || (action.effect.network_allowed
                    && !is_closed_provider_egress_effect(&action.tool, &action.effect)
                    && !is_closed_normal_chat_effect(&action.tool, &action.effect)
                    && !normal_chat_attempt_v2::is_closed_effect_v2(&action.tool, &action.effect))
                || action.effect_digest != content_digest(&action.effect)?
            {
                return Err(PolicyError::InvalidLease(
                    "delegation ceiling contains an invalid action".into(),
                ));
            }
            for executable in &action.executable_authority {
                executable.validate()?;
            }
            let action_key = content_digest(action)?.hex().to_owned();
            if prior_action
                .as_ref()
                .is_some_and(|prior| prior >= &action_key)
            {
                return Err(PolicyError::InvalidLease(
                    "delegation actions must be unique and canonically sorted".into(),
                ));
            }
            prior_action = Some(action_key);
        }
        Ok(())
    }
}

/// Every authority, effect, budget, temporal, lineage, and invocation field
/// that must still match immediately before effect dispatch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitBindingV1 {
    pub actor: ActorPrincipalV1,
    pub action_digest: ContentDigest,
    pub effect: EffectScopeV1,
    pub effect_digest: ContentDigest,
    pub budget: PermitBudgetV1,
    pub policy_version: String,
    pub parent_permit_id: Option<CurrentPermitId>,
    pub parent_operation_id: Option<CurrentRunId>,
    pub issued_at: DateTime<Utc>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub run_id: CurrentRunId,
    pub step_id: CurrentStepId,
    pub tool: String,
    pub args_digest: ContentDigest,
}

impl PermitBindingV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.policy_version.is_empty() || self.tool.is_empty() {
            return Err(PolicyError::InvalidLease(
                "policy version and tool must be nonempty".into(),
            ));
        }
        if self.effect.scope_name.is_empty()
            || self.effect.scope_name.chars().any(char::is_control)
            || self
                .effect
                .read_roots
                .iter()
                .chain(self.effect.write_roots.iter())
                .any(|path| {
                    !Path::new(path).is_absolute()
                        || path.chars().any(char::is_control)
                        || Path::new(path)
                            .components()
                            .any(|component| matches!(component, std::path::Component::ParentDir))
                })
        {
            return Err(PolicyError::InvalidLease("invalid effect scope".into()));
        }
        if self.effect.network_allowed
            && !is_closed_provider_egress_effect(&self.tool, &self.effect)
            && !is_closed_normal_chat_effect(&self.tool, &self.effect)
            && !normal_chat_attempt_v2::is_closed_effect_v2(&self.tool, &self.effect)
        {
            return Err(PolicyError::NetworkUnavailable);
        }
        if self.issued_at > self.not_before || self.not_before >= self.expires_at {
            return Err(PolicyError::InvalidLease(
                "lease times must satisfy issued <= not-before < expiry".into(),
            ));
        }
        if content_digest(&self.effect).map_err(PolicyError::Contract)? != self.effect_digest {
            return Err(PolicyError::InvalidLease(
                "effect digest does not bind the complete effect scope".into(),
            ));
        }
        if self.budget.max_wall_time_ms == 0
            || self.budget.max_output_bytes == 0
            || self.budget.max_artifact_bytes == 0
        {
            return Err(PolicyError::InvalidLease(
                "lease budgets must be nonzero".into(),
            ));
        }
        Ok(())
    }

    pub fn identity_material(&self) -> Result<PermitIdentityMaterialV1, PolicyError> {
        #[derive(serde::Serialize)]
        struct NonTemporalBinding<'a> {
            actor: &'a ActorPrincipalV1,
            action_digest: &'a ContentDigest,
            effect: &'a EffectScopeV1,
            effect_digest: &'a ContentDigest,
            budget: &'a PermitBudgetV1,
            policy_version: &'a str,
            parent_permit_id: &'a Option<CurrentPermitId>,
            parent_operation_id: &'a Option<CurrentRunId>,
            run_id: &'a CurrentRunId,
            step_id: &'a CurrentStepId,
            tool: &'a str,
            args_digest: &'a ContentDigest,
        }
        let delay = self.not_before.signed_duration_since(self.issued_at);
        let validity = self.expires_at.signed_duration_since(self.not_before);
        let requested_not_before_delay_ms = u64::try_from(delay.num_milliseconds())
            .map_err(|_| PolicyError::InvalidLease("negative permit start delay".into()))?;
        let requested_validity_ms = u64::try_from(validity.num_milliseconds())
            .map_err(|_| PolicyError::InvalidLease("negative permit validity".into()))?;
        Ok(PermitIdentityMaterialV1 {
            binding_digest: content_digest(&NonTemporalBinding {
                actor: &self.actor,
                action_digest: &self.action_digest,
                effect: &self.effect,
                effect_digest: &self.effect_digest,
                budget: &self.budget,
                policy_version: &self.policy_version,
                parent_permit_id: &self.parent_permit_id,
                parent_operation_id: &self.parent_operation_id,
                run_id: &self.run_id,
                step_id: &self.step_id,
                tool: &self.tool,
                args_digest: &self.args_digest,
            })?,
            requested_not_before_delay_ms,
            requested_validity_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPermitV1 {
    pub permit_id: CurrentPermitId,
    pub binding: PermitBindingV1,
    pub purpose: PermitPurposeV1,
    pub delegation_ceiling: Option<DelegationCeilingV1>,
    /// Immutable derivation proof for a delegated effect permit.
    pub delegation_identity: Option<DelegationIdentityV1>,
    pub executable_authority: Vec<ExecutableAuthorityV1>,
}

impl ExecutionPermitV1 {
    pub fn control(
        binding: PermitBindingV1,
        delegation_ceiling: DelegationCeilingV1,
    ) -> Result<Self, PolicyError> {
        if binding.parent_permit_id.is_some() {
            return Err(PolicyError::InvalidLease(
                "delegated controls must be issued through DurablePermitStore".into(),
            ));
        }
        delegation_ceiling.validate()?;
        let purpose = PermitPurposeV1::Control;
        let delegation_ceiling = Some(delegation_ceiling);
        let delegation_identity = None;
        let executable_authority = Vec::new();
        let permit_id = derive_permit_id(&execution_identity_material(
            &binding,
            purpose,
            &delegation_ceiling,
            &delegation_identity,
            &executable_authority,
        )?)?;
        Ok(Self {
            permit_id,
            binding,
            purpose,
            delegation_ceiling,
            delegation_identity,
            executable_authority,
        })
    }

    pub fn effect(
        binding: PermitBindingV1,
        executable_authority: Vec<ExecutableAuthorityV1>,
    ) -> Result<Self, PolicyError> {
        if binding.parent_permit_id.is_some() {
            return Err(PolicyError::InvalidLease(
                "delegated effects must be issued through DurablePermitStore".into(),
            ));
        }
        if binding.effect.network_allowed {
            return Err(PolicyError::NetworkUnavailable);
        }
        let purpose = PermitPurposeV1::Effect;
        let delegation_ceiling = None;
        let delegation_identity = None;
        let permit_id = derive_permit_id(&execution_identity_material(
            &binding,
            purpose,
            &delegation_ceiling,
            &delegation_identity,
            &executable_authority,
        )?)?;
        Ok(Self {
            permit_id,
            binding,
            purpose,
            delegation_ceiling,
            delegation_identity,
            executable_authority,
        })
    }

    fn identity_material(&self) -> Result<PermitIdentityMaterialV1, PolicyError> {
        execution_identity_material(
            &self.binding,
            self.purpose,
            &self.delegation_ceiling,
            &self.delegation_identity,
            &self.executable_authority,
        )
    }
}

fn execution_identity_material(
    binding: &PermitBindingV1,
    purpose: PermitPurposeV1,
    delegation_ceiling: &Option<DelegationCeilingV1>,
    delegation_identity: &Option<DelegationIdentityV1>,
    executable_authority: &[ExecutableAuthorityV1],
) -> Result<PermitIdentityMaterialV1, PolicyError> {
    #[derive(serde::Serialize)]
    struct AuthorityMaterial<'a> {
        binding: &'a PermitIdentityMaterialV1,
        purpose: PermitPurposeV1,
        delegation_ceiling: Option<DelegationCeilingIdentity<'a>>,
        delegation_identity: &'a Option<DelegationIdentityV1>,
        executable_authority: &'a [ExecutableAuthorityV1],
    }
    #[derive(serde::Serialize)]
    struct DelegationCeilingIdentity<'a> {
        actor: &'a ActorPrincipalV1,
        policy_version: &'a str,
        run_id: &'a CurrentRunId,
        transition: DelegationTransitionV1,
        audiences: &'a [String],
        actions: &'a [DelegatedActionV1],
        budget: &'a PermitBudgetV1,
        requested_not_before_delay_ms: u64,
        requested_validity_ms: u64,
    }
    let temporal = binding.identity_material()?;
    let ceiling_identity = delegation_ceiling
        .as_ref()
        .map(
            |ceiling| -> Result<DelegationCeilingIdentity<'_>, PolicyError> {
                let delay = ceiling.not_before.signed_duration_since(binding.issued_at);
                let validity = ceiling.expires_at.signed_duration_since(ceiling.not_before);
                Ok(DelegationCeilingIdentity {
                    actor: &ceiling.actor,
                    policy_version: &ceiling.policy_version,
                    run_id: &ceiling.run_id,
                    transition: ceiling.transition,
                    audiences: &ceiling.audiences,
                    actions: &ceiling.actions,
                    budget: &ceiling.budget,
                    requested_not_before_delay_ms: u64::try_from(delay.num_milliseconds())
                        .map_err(|_| {
                            PolicyError::InvalidLease("negative delegation start delay".into())
                        })?,
                    requested_validity_ms: u64::try_from(validity.num_milliseconds()).map_err(
                        |_| PolicyError::InvalidLease("negative delegation validity".into()),
                    )?,
                })
            },
        )
        .transpose()?;
    Ok(PermitIdentityMaterialV1 {
        binding_digest: content_digest(&AuthorityMaterial {
            binding: &temporal,
            purpose,
            delegation_ceiling: ceiling_identity,
            delegation_identity,
            executable_authority,
        })?,
        requested_not_before_delay_ms: temporal.requested_not_before_delay_ms,
        requested_validity_ms: temporal.requested_validity_ms,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermitRevocationReasonV1 {
    Operator,
    ParentRevoked,
    PolicySuperseded,
    OperationCancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PermitStateV1 {
    Issued,
    Consumed {
        consumed_at: DateTime<Utc>,
    },
    Revoked {
        revoked_at: DateTime<Utc>,
        reason: PermitRevocationReasonV1,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitRecordV1 {
    pub permit: ExecutionPermitV1,
    pub state: PermitStateV1,
    #[serde(default)]
    pub child_allocations: std::collections::BTreeMap<CurrentPermitId, PermitBudgetV1>,
    /// Daemon-owned preflight evidence written atomically with consumption.
    #[serde(default)]
    pub preflight_receipt: Option<PermitPreflightReceiptV1>,
    /// Daemon-owned reported outcome, bound to the consumed preflight receipt.
    #[serde(default)]
    pub outcome_receipt: Option<PermitOutcomeReceiptV1>,
    /// Historical correlation material retained atomically at normal-chat consumption.
    /// Not current authorization; absent legacy records are not replay settlements.
    /// Older closed readers reject records containing this additive field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_normal_chat_admission: Option<NormalChatAdmissionRequestV1>,
    /// Immutable native association, not historical access or fresh execution authority.
    /// Older closed readers reject this field; never downgrade by stripping it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_chat_settlement: Option<NormalChatSettlementV1>,
    /// Closed V2 role association; older closed readers reject rather than
    /// stripping it or treating a V2 effect as a legacy V1 consumption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_chat_attempt_v2: Option<NormalChatAttemptRecordV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NormalChatSettlementSchemaV1 {
    #[serde(rename = "recursive-agent.normal-chat-settlement/v1")]
    V1,
}

/// Policy-owned association. Runner validates provider bodies; ledger validates
/// artifact bytes. This is not external confirmation or public replay permission.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalChatSettlementV1 {
    pub schema: NormalChatSettlementSchemaV1,
    pub outcome: PermitOutcomeReceiptV1,
    pub response: recursive_agent_contracts::ArtifactDescriptorV1,
    pub observation: recursive_agent_contracts::ArtifactDescriptorV1,
}

/// Native continuation minted only by successful current-policy consumption.
/// Non-serializable and not reconstructible from a receipt. This confines typed
/// native composition; it is NOT isolation from malicious code or store writers.
/// Loss before settlement leaves consumption unresolved, never retry-authorized.
pub struct NormalChatConsumption {
    permit_id: CurrentPermitId,
    preflight_digest: ContentDigest,
    run_identity: (u64, u64),
    // Keeps the consumed directory inode alive, preventing identity reuse.
    permit_root: Arc<File>,
}

impl PermitRecordV1 {
    /// Check persisted receipt consistency against this record, not merely each
    /// receipt's self-digest. This is not authentication against a store writer.
    fn validate_receipt_bindings(&self) -> Result<(), PolicyError> {
        let corrupt = || {
            rejected(
                &self.permit.permit_id,
                PermitRejectionReasonV1::StateCorrupted,
            )
        };
        let Some(preflight) = &self.preflight_receipt else {
            // Legacy consumption has no receipts; never synthesize one on read.
            return if self.outcome_receipt.is_none() {
                Ok(())
            } else {
                Err(corrupt())
            };
        };
        let PermitStateV1::Consumed { consumed_at } = self.state else {
            return Err(corrupt());
        };
        preflight.validate().map_err(|_| corrupt())?;
        if preflight.permit_id != self.permit.permit_id
            || preflight.recorded_at != consumed_at
            || preflight.evidence != PermitEvidenceV1::from_record(self).map_err(|_| corrupt())?
        {
            return Err(corrupt());
        }
        if let Some(outcome) = &self.outcome_receipt {
            outcome.validate().map_err(|_| corrupt())?;
            if outcome.permit_id != self.permit.permit_id
                || outcome.preflight_receipt_digest != preflight.receipt_digest
                || outcome.recorded_at < preflight.recorded_at
            {
                return Err(corrupt());
            }
        }
        Ok(())
    }
}

/// An Ares-reported effect state. These states record what the executor reports;
/// they do not assert independently confirmed external reality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedEffectStateV1 {
    Succeeded,
    Failed,
    OutcomeAmbiguous,
}

/// Closed, bounded post-effect observation supplied by an external executor.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedEffectOutcomeV1 {
    pub state: ReportedEffectStateV1,
    pub duration_ms: u64,
    pub error_type: Option<String>,
}

impl ReportedEffectOutcomeV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.error_type.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
        }) {
            return Err(PolicyError::InvalidLease(
                "invalid reported effect error type".into(),
            ));
        }
        if matches!(self.state, ReportedEffectStateV1::Succeeded) && self.error_type.is_some() {
            return Err(PolicyError::InvalidLease(
                "successful reported effect must not carry an error type".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitPreflightReceiptV1 {
    pub permit_id: CurrentPermitId,
    pub evidence: PermitEvidenceV1,
    pub recorded_at: DateTime<Utc>,
    pub receipt_digest: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExternalPermitReadbackSchemaV1 {
    #[serde(rename = "recursive-agent.external-permit-readback/v1")]
    V1,
}

/// Read-only reconciliation of one exact external binding. Historical receipts
/// never grant permission to dispatch or replay an effect after an uncertain ACK.
/// Missing receipts remain missing; legacy consumption is not reconstructed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPermitReadbackV1 {
    pub schema: ExternalPermitReadbackSchemaV1,
    pub permit_id: CurrentPermitId,
    pub binding: PermitBindingV1,
    pub state: PermitStateV1,
    pub preflight: Option<PermitPreflightReceiptV1>,
    pub outcome: Option<PermitOutcomeReceiptV1>,
}

impl PermitPreflightReceiptV1 {
    fn create(evidence: PermitEvidenceV1, recorded_at: DateTime<Utc>) -> Result<Self, PolicyError> {
        evidence.validate()?;
        let permit_id = evidence.permit_id.clone();
        let receipt_digest = content_digest(&(&permit_id, &evidence, recorded_at))?;
        Ok(Self {
            permit_id,
            evidence,
            recorded_at,
            receipt_digest,
        })
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        self.evidence.validate()?;
        if self.permit_id != self.evidence.permit_id
            || self.receipt_digest
                != content_digest(&(&self.permit_id, &self.evidence, self.recorded_at))?
        {
            return Err(PolicyError::InvalidLease(
                "invalid permit preflight receipt".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitOutcomeReceiptV1 {
    pub permit_id: CurrentPermitId,
    pub preflight_receipt_digest: ContentDigest,
    pub reported: ReportedEffectOutcomeV1,
    pub recorded_at: DateTime<Utc>,
    pub receipt_digest: ContentDigest,
}

impl PermitOutcomeReceiptV1 {
    fn create(
        permit_id: CurrentPermitId,
        preflight_receipt_digest: ContentDigest,
        reported: ReportedEffectOutcomeV1,
        recorded_at: DateTime<Utc>,
    ) -> Result<Self, PolicyError> {
        reported.validate()?;
        let receipt_digest = content_digest(&(
            &permit_id,
            &preflight_receipt_digest,
            &reported,
            recorded_at,
        ))?;
        Ok(Self {
            permit_id,
            preflight_receipt_digest,
            reported,
            recorded_at,
            receipt_digest,
        })
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        self.reported.validate()?;
        if self.receipt_digest
            != content_digest(&(
                &self.permit_id,
                &self.preflight_receipt_digest,
                &self.reported,
                self.recorded_at,
            ))?
        {
            return Err(PolicyError::InvalidLease(
                "invalid permit outcome receipt".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PermitEvidenceStateV1 {
    Issued,
    Consumed {
        at: DateTime<Utc>,
    },
    Rejected {
        at: DateTime<Utc>,
        reason: PermitRejectionReasonV1,
    },
    Revoked {
        at: DateTime<Utc>,
        reason: PermitRevocationReasonV1,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermitPurposeV1 {
    Effect,
    Control,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitEvidenceV1 {
    pub permit_id: CurrentPermitId,
    pub binding: PermitBindingV1,
    pub binding_digest: ContentDigest,
    pub purpose: PermitPurposeV1,
    pub delegation_ceiling: Option<DelegationCeilingV1>,
    pub delegation_identity: Option<DelegationIdentityV1>,
    pub executable_authority: Vec<ExecutableAuthorityV1>,
    pub child_allocations: std::collections::BTreeMap<CurrentPermitId, PermitBudgetV1>,
    pub state: PermitEvidenceStateV1,
}

impl PermitEvidenceV1 {
    pub fn from_record(record: &PermitRecordV1) -> Result<Self, PolicyError> {
        let state = match &record.state {
            PermitStateV1::Issued => PermitEvidenceStateV1::Issued,
            PermitStateV1::Consumed { consumed_at } => {
                PermitEvidenceStateV1::Consumed { at: *consumed_at }
            }
            PermitStateV1::Revoked { revoked_at, reason } => PermitEvidenceStateV1::Revoked {
                at: *revoked_at,
                reason: reason.clone(),
            },
        };
        let evidence = Self {
            permit_id: record.permit.permit_id.clone(),
            binding: record.permit.binding.clone(),
            binding_digest: content_digest(&record.permit.binding)?,
            purpose: record.permit.purpose,
            delegation_ceiling: record.permit.delegation_ceiling.clone(),
            delegation_identity: record.permit.delegation_identity.clone(),
            executable_authority: record.permit.executable_authority.clone(),
            child_allocations: record.child_allocations.clone(),
            state,
        };
        evidence.validate()?;
        Ok(evidence)
    }

    pub fn rejected(
        permit: &ExecutionPermitV1,
        at: DateTime<Utc>,
        reason: PermitRejectionReasonV1,
    ) -> Result<Self, PolicyError> {
        let evidence = Self {
            permit_id: permit.permit_id.clone(),
            binding: permit.binding.clone(),
            binding_digest: content_digest(&permit.binding)?,
            purpose: permit.purpose,
            delegation_ceiling: permit.delegation_ceiling.clone(),
            delegation_identity: permit.delegation_identity.clone(),
            executable_authority: permit.executable_authority.clone(),
            child_allocations: std::collections::BTreeMap::new(),
            state: PermitEvidenceStateV1::Rejected { at, reason },
        };
        evidence.validate()?;
        Ok(evidence)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        self.binding.validate()?;
        let permit = ExecutionPermitV1 {
            permit_id: self.permit_id.clone(),
            binding: self.binding.clone(),
            purpose: self.purpose,
            delegation_ceiling: self.delegation_ceiling.clone(),
            delegation_identity: self.delegation_identity.clone(),
            executable_authority: self.executable_authority.clone(),
        };
        if self.binding_digest != content_digest(&self.binding)?
            || self.permit_id != derive_permit_id(&permit.identity_material()?)?
        {
            return Err(PolicyError::InvalidLease(
                "permit evidence identity or binding digest mismatch".into(),
            ));
        }
        match self.purpose {
            PermitPurposeV1::Control => {
                let ceiling = self.delegation_ceiling.as_ref().ok_or_else(|| {
                    PolicyError::InvalidLease("control evidence lacks a delegation ceiling".into())
                })?;
                ceiling.validate()?;
                if !self.executable_authority.is_empty()
                    || ceiling.actor != self.binding.actor
                    || ceiling.policy_version != self.binding.policy_version
                    || ceiling.run_id != self.binding.run_id
                    || ceiling.not_before < self.binding.not_before
                    || ceiling.expires_at > self.binding.expires_at
                    || ceiling.budget != self.binding.budget
                {
                    return Err(PolicyError::InvalidLease(
                        "control permit does not bind its delegation ceiling".into(),
                    ));
                }
                match (&self.binding.parent_permit_id, &self.delegation_identity) {
                    (Some(_), Some(identity)) => identity.validate()?,
                    (Some(_), None) => {
                        return Err(PolicyError::InvalidLease(
                            "delegated control permit lacks a derivation proof".into(),
                        ));
                    }
                    (None, Some(_)) => {
                        return Err(PolicyError::InvalidLease(
                            "root control permit carries a delegation proof".into(),
                        ));
                    }
                    (None, None) => {}
                }
            }
            PermitPurposeV1::Effect => {
                if self.delegation_ceiling.is_some() {
                    return Err(PolicyError::InvalidLease(
                        "effect permit carries a control delegation ceiling".into(),
                    ));
                }
                match (&self.binding.parent_permit_id, &self.delegation_identity) {
                    (Some(_), Some(identity)) => identity.validate()?,
                    (Some(_), None) => {
                        return Err(PolicyError::InvalidLease(
                            "delegated effect permit lacks a derivation proof".into(),
                        ));
                    }
                    (None, Some(_)) => {
                        return Err(PolicyError::InvalidLease(
                            "root effect permit carries a delegation proof".into(),
                        ));
                    }
                    (None, None) => {}
                }
                for executable in &self.executable_authority {
                    executable.validate()?;
                }
            }
        }
        match self.state {
            PermitEvidenceStateV1::Issued => {}
            PermitEvidenceStateV1::Consumed { at } => {
                if at < self.binding.issued_at
                    || at < self.binding.not_before
                    || at >= self.binding.expires_at
                {
                    return Err(PolicyError::InvalidLease(
                        "permit consumption time is outside its validity window".into(),
                    ));
                }
            }
            PermitEvidenceStateV1::Rejected { at, .. }
            | PermitEvidenceStateV1::Revoked { at, .. } => {
                if at < self.binding.issued_at {
                    return Err(PolicyError::InvalidLease(
                        "permit terminal evidence precedes issuance".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn validate_consumed_call(&self, call: &ToolCallSpecV1) -> Result<(), PolicyError> {
        self.validate()?;
        if !matches!(self.state, PermitEvidenceStateV1::Consumed { .. }) {
            return Err(rejected(
                &self.permit_id,
                PermitRejectionReasonV1::StateCorrupted,
            ));
        }
        if self.binding.tool != call.tool {
            return Err(rejected(
                &self.permit_id,
                PermitRejectionReasonV1::WrongTool,
            ));
        }
        if self.binding.action_digest != content_digest(call)? {
            return Err(rejected(
                &self.permit_id,
                PermitRejectionReasonV1::WrongAction,
            ));
        }
        if self.binding.args_digest != content_digest(&call.args)? {
            return Err(rejected(
                &self.permit_id,
                PermitRejectionReasonV1::WrongArguments,
            ));
        }
        Ok(())
    }

    pub fn enforce_observation_bounds(
        &self,
        output_bytes: u64,
        artifact_bytes: u64,
    ) -> Result<(), PolicyError> {
        if output_bytes > self.binding.budget.max_output_bytes
            || artifact_bytes > self.binding.budget.max_artifact_bytes
        {
            return Err(PolicyError::BudgetOverrun(
                "authorized output or artifact budget exceeded".into(),
            ));
        }
        Ok(())
    }

    pub fn authorized_context_evidence(&self) -> Result<AuthorizedContextEvidenceV1, PolicyError> {
        self.validate()?;
        Ok(AuthorizedContextEvidenceV1 {
            permit_id: self.permit_id.clone(),
            binding_digest: self.binding_digest.clone(),
            actor: self.binding.actor.clone(),
            run_id: self.binding.run_id.clone(),
            step_id: self.binding.step_id.clone(),
            tool: self.binding.tool.clone(),
            effect_digest: self.binding.effect_digest.clone(),
            budget: self.binding.budget.clone(),
            parent_permit_id: self.binding.parent_permit_id.clone(),
            executable_authority: self.executable_authority.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedContextEvidenceV1 {
    pub permit_id: CurrentPermitId,
    pub binding_digest: ContentDigest,
    pub actor: ActorPrincipalV1,
    pub run_id: CurrentRunId,
    pub step_id: CurrentStepId,
    pub tool: String,
    pub effect_digest: ContentDigest,
    pub budget: PermitBudgetV1,
    pub parent_permit_id: Option<CurrentPermitId>,
    pub executable_authority: Vec<ExecutableAuthorityV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermitRejectionReasonV1 {
    NotIssued,
    AlreadyConsumed,
    Revoked,
    Expired,
    NotYetValid,
    WrongActor,
    WrongAction,
    ChangedEffect,
    BudgetExceeded,
    WrongParent,
    WrongPolicy,
    WrongOperation,
    WrongStep,
    WrongTool,
    WrongArguments,
    StateCorrupted,
}

impl std::fmt::Display for PermitRejectionReasonV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("tool not in allowlist: {0}")]
    ToolNotAllowed(String),
    #[error("args exceed max bytes: {0} > {1}")]
    ArgsTooLarge(usize, usize),
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),
    #[error("tool {0} requires frozen_clock; got None")]
    FrozenClockRequired(String),
    #[error("invalid capability lease: {0}")]
    InvalidLease(String),
    #[error(transparent)]
    NormalChatEgressDenied(#[from] NormalChatEgressDenialV1),
    #[error("permit rejected: {reason}")]
    PermitRejected {
        permit_id: CurrentPermitId,
        reason: PermitRejectionReasonV1,
    },
    #[error("permit state conflicts with an existing durable record")]
    PermitStateConflict,
    #[error(
        "campaign root device changed without an authorized rebind (stored {stored}, live {live})"
    )]
    RootDeviceChanged { stored: u64, live: u64 },
    #[error("permit root is unsafe: {0}")]
    UnsafePermitRoot(String),
    #[error("permit store io: {0}")]
    Io(#[from] std::io::Error),
    #[error("permit store json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("injected permit transition interruption after {0:?}")]
    InjectedInterruption(PermitTransitionStage),
    #[error("execution budget overrun: {0}")]
    BudgetOverrun(String),
    #[error("network effects are unavailable in Phase 1")]
    NetworkUnavailable,
    #[error("submitted policy version {submitted} does not match active version {active}")]
    PolicyVersionMismatch { submitted: String, active: String },
}

const PROVIDER_EGRESS_ADMISSION_SCHEMA: &str = "recursive-agent.provider-egress-admission/v1";
const PROVIDER_EGRESS_ADMISSION_EVIDENCE_SCHEMA: &str =
    "recursive-agent.provider-egress-admission-evidence/v1";
const DEFAULT_PROVIDER_EGRESS_VERIFIER_CONTRACT: &str =
    "recursive-agent.provider-egress-verifier/v1";
const SEALED_COMPLETION_LANE: &str = "sealed_completion";

/// Non-authorizing correlation material for one candidate provider-egress
/// decision. The request is safe to serialize but cannot itself authorize a
/// provider call: a current policy owner must evaluate it through an injected
/// [`ProviderEgressAdmissionVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEgressAdmissionRequestV1 {
    /// Exact schema discriminator for the candidate-only admission request.
    pub schema: String,
    /// Closed native operation lane; this contract admits no generic provider tool.
    pub lane: String,
    /// Native-owned binding over the exact provider request.
    pub binding: ProviderEgressBindingV1,
    /// Repeated request digest, checked against `binding` before a verifier observes it.
    pub request_digest: ContentDigest,
    /// Digest of the exact closed `{binding, request}` tool arguments. The
    /// durable provider-egress permit must bind this same value.
    pub tool_arguments_digest: ContentDigest,
}

impl ProviderEgressAdmissionRequestV1 {
    /// Construct correlation material for the sole candidate egress lane.
    pub fn new(
        lane: impl Into<String>,
        binding: ProviderEgressBindingV1,
        request_digest: ContentDigest,
        tool_arguments_digest: ContentDigest,
    ) -> Result<Self, PolicyError> {
        let request = Self {
            schema: PROVIDER_EGRESS_ADMISSION_SCHEMA.into(),
            lane: lane.into(),
            binding,
            request_digest,
            tool_arguments_digest,
        };
        request.validate_shape()?;
        Ok(request)
    }

    /// Validate the closed request and re-check the native binding at the
    /// verifier-supplied current time. This does not evaluate the external
    /// policy/context references; that authority remains injected, never a
    /// caller-controlled serialized status field.
    pub fn validate_at(&self, now: DateTime<Utc>) -> Result<(), PolicyError> {
        self.validate_shape()?;
        self.binding.validate_at(now)?;
        if self.request_digest != self.binding.request_digest {
            return Err(PolicyError::InvalidLease(
                "provider-egress admission request digest does not match the sealed binding".into(),
            ));
        }
        for (field, value) in [
            ("provider_identity", self.binding.provider_identity.as_str()),
            ("model_ref", self.binding.model_ref.as_str()),
        ] {
            if looks_like_credential_material(value) {
                return Err(PolicyError::InvalidLease(format!(
                    "provider-egress admission {field} contains credential-like material"
                )));
            }
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), PolicyError> {
        if self.schema != PROVIDER_EGRESS_ADMISSION_SCHEMA {
            return Err(PolicyError::InvalidLease(
                "unsupported provider-egress admission schema".into(),
            ));
        }
        if self.lane != SEALED_COMPLETION_LANE {
            return Err(PolicyError::ToolNotAllowed(self.lane.clone()));
        }
        Ok(())
    }
}

/// Current policy authority for candidate provider egress. Implementations are
/// injected by native composition and are intentionally not serializable. A
/// serialized admission request, digest, or UI decision cannot substitute for
/// this check.
pub trait ProviderEgressAdmissionVerifier: Send + Sync {
    /// Stable policy/verifier contract identity persisted with admission evidence.
    fn contract_version(&self) -> &'static str {
        DEFAULT_PROVIDER_EGRESS_VERIFIER_CONTRACT
    }

    /// Authorize a request only after the policy crate has validated its exact
    /// binding at the supplied current time. Implementations cannot construct a
    /// `ValidatedProviderEgressAdmissionV1` from caller-controlled bytes.
    fn authorize(&self, admission: &ValidatedProviderEgressAdmissionV1) -> Result<(), PolicyError>;
}

/// Durable, non-authorizing projection of one successful current-policy check.
/// The live capability remains in-process; this projection exists only for
/// offline receipt verification and cannot be replayed as authority.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEgressAdmissionEvidenceV1 {
    pub schema: String,
    pub verifier_contract: String,
    pub binding: ProviderEgressBindingV1,
    pub request_digest: ContentDigest,
    pub tool_arguments_digest: ContentDigest,
    pub verified_at: DateTime<Utc>,
}

impl ProviderEgressAdmissionEvidenceV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != PROVIDER_EGRESS_ADMISSION_EVIDENCE_SCHEMA
            || self.verifier_contract.is_empty()
            || self.verifier_contract.len() > 4096
            || looks_like_credential_material(&self.verifier_contract)
            || self.request_digest != self.binding.request_digest
            || self.verified_at >= self.binding.not_after
        {
            return Err(PolicyError::InvalidLease(
                "invalid provider-egress admission evidence".into(),
            ));
        }
        self.binding.validate_structure()?;
        Ok(())
    }
}

/// Opaque-to-callers proof that the policy crate checked an exact admission
/// request at one explicit current time. This is an in-process capability, not
/// a serialized cross-owner witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedProviderEgressAdmissionV1 {
    request: ProviderEgressAdmissionRequestV1,
    verified_at: DateTime<Utc>,
    verifier_contract: String,
}

impl ValidatedProviderEgressAdmissionV1 {
    /// Borrow the only supported native operation lane.
    pub fn lane(&self) -> &str {
        &self.request.lane
    }

    /// Borrow the native-owned sealed request binding.
    pub fn binding(&self) -> &ProviderEgressBindingV1 {
        &self.request.binding
    }

    /// Borrow the exact request digest validated against the binding.
    pub fn request_digest(&self) -> &ContentDigest {
        &self.request.request_digest
    }

    /// Borrow the digest of the exact closed tool arguments admitted by policy.
    pub fn tool_arguments_digest(&self) -> &ContentDigest {
        &self.request.tool_arguments_digest
    }

    /// Return the policy-owned validation time supplied by the caller's trusted clock.
    pub fn verified_at(&self) -> DateTime<Utc> {
        self.verified_at
    }

    /// Stable contract identifier supplied by the injected policy owner.
    pub fn verifier_contract(&self) -> &str {
        &self.verifier_contract
    }

    /// Build the durable, non-authorizing evidence projection for the receipt chain.
    pub fn evidence(&self) -> Result<ProviderEgressAdmissionEvidenceV1, PolicyError> {
        let evidence = ProviderEgressAdmissionEvidenceV1 {
            schema: PROVIDER_EGRESS_ADMISSION_EVIDENCE_SCHEMA.into(),
            verifier_contract: self.verifier_contract.clone(),
            binding: self.request.binding.clone(),
            request_digest: self.request.request_digest.clone(),
            tool_arguments_digest: self.request.tool_arguments_digest.clone(),
            verified_at: self.verified_at,
        };
        evidence.validate()?;
        Ok(evidence)
    }
}

/// Validate candidate egress correlation material before it can reach the
/// injected current-policy authority. This gate must be the only policy-side
/// entry point used by later runtime composition.
pub fn authorize_provider_egress(
    verifier: &dyn ProviderEgressAdmissionVerifier,
    request: &ProviderEgressAdmissionRequestV1,
    now: DateTime<Utc>,
) -> Result<ValidatedProviderEgressAdmissionV1, PolicyError> {
    request.validate_at(now)?;
    let verifier_contract = verifier.contract_version();
    if verifier_contract.is_empty()
        || verifier_contract.len() > 4096
        || looks_like_credential_material(verifier_contract)
    {
        return Err(PolicyError::InvalidLease(
            "invalid provider-egress verifier contract identity".into(),
        ));
    }
    let admission = ValidatedProviderEgressAdmissionV1 {
        request: request.clone(),
        verified_at: now,
        verifier_contract: verifier_contract.into(),
    };
    verifier.authorize(&admission)?;
    Ok(admission)
}

/// Default egress posture. Candidate composition must replace this with a
/// current policy owner; it cannot make provider access available implicitly.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyProviderEgressAdmission;

impl ProviderEgressAdmissionVerifier for DenyProviderEgressAdmission {
    fn authorize(
        &self,
        _admission: &ValidatedProviderEgressAdmissionV1,
    ) -> Result<(), PolicyError> {
        Err(PolicyError::NetworkUnavailable)
    }
}

const NORMAL_CHAT_ADMISSION_SCHEMA: &str = "recursive-agent.normal-chat-admission/v1";
const DEFAULT_NORMAL_CHAT_VERIFIER_CONTRACT: &str = "recursive-agent.normal-chat-verifier/v1";
const NORMAL_CHAT_LANE: &str = "normal_chat";
const NORMAL_CHAT_FAMILY_SCHEMA: &str = "recursive-agent.normal-chat-attempt-family/v1";
const NORMAL_CHAT_FAMILY_STATE_NAME: &str = "normal-chat-attempt-family.json";
const NORMAL_CHAT_FAMILY_TEMP_PREFIX: &str = ".normal-chat-attempt-family.tmp";
const MAX_NORMAL_CHAT_FAMILY_STATE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
struct NormalChatFamilyReservationV1 {
    parent_permit_id: CurrentPermitId,
    operation_digest: ContentDigest,
    max_attempts: u32,
    attempt_number: u32,
    attempt_id: NormalChatAttemptId,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NormalChatAttemptReservationV1 {
    attempt_id: NormalChatAttemptId,
    permit_id: CurrentPermitId,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NormalChatFamilyRecordV1 {
    operation_digest: ContentDigest,
    max_attempts: u32,
    attempts: BTreeMap<u32, NormalChatAttemptReservationV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NormalChatFamilyStateV1 {
    schema: String,
    families: BTreeMap<String, NormalChatFamilyRecordV1>,
}

impl NormalChatFamilyStateV1 {
    fn empty() -> Self {
        Self {
            schema: NORMAL_CHAT_FAMILY_SCHEMA.into(),
            families: BTreeMap::new(),
        }
    }

    fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != NORMAL_CHAT_FAMILY_SCHEMA {
            return Err(PolicyError::PermitStateConflict);
        }
        for (family_id, family) in &self.families {
            if family_id.is_empty()
                || family.max_attempts == 0
                || family.attempts.len() > family.max_attempts as usize
            {
                return Err(PolicyError::PermitStateConflict);
            }
            for (number, reservation) in &family.attempts {
                if *number == 0 || *number > family.max_attempts {
                    return Err(PolicyError::PermitStateConflict);
                }
                if reservation.attempt_id.as_str().is_empty()
                    || reservation.permit_id.as_str().is_empty()
                {
                    return Err(PolicyError::PermitStateConflict);
                }
            }
        }
        Ok(())
    }
}

/// Non-authorizing correlation material for a native normal-chat attempt.
/// The attempt remains inert until an injected current policy owner admits it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalChatAdmissionRequestV1 {
    pub schema: String,
    pub lane: String,
    pub attempt: NormalChatAttemptV1,
    pub tool_arguments_digest: ContentDigest,
}

impl NormalChatAdmissionRequestV1 {
    pub fn new(
        lane: impl Into<String>,
        attempt: NormalChatAttemptV1,
        tool_arguments_digest: ContentDigest,
    ) -> Result<Self, PolicyError> {
        let request = Self {
            schema: NORMAL_CHAT_ADMISSION_SCHEMA.into(),
            lane: lane.into(),
            attempt,
            tool_arguments_digest,
        };
        request.validate_shape()?;
        Ok(request)
    }

    /// Structural validation only. Freshness is checked against the live
    /// verifier's returned validity window by authorize_normal_chat.
    pub fn validate_structure(&self) -> Result<(), PolicyError> {
        self.validate_shape()?;
        self.attempt.validate()?;
        for (field, value) in [
            (
                "provider_identity",
                self.attempt.operation.provider_identity.as_str(),
            ),
            ("model_ref", self.attempt.operation.model_ref.as_str()),
        ] {
            if looks_like_credential_material(value) {
                return Err(PolicyError::InvalidLease(format!(
                    "normal-chat admission {field} contains credential-like material"
                )));
            }
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), PolicyError> {
        if self.schema != NORMAL_CHAT_ADMISSION_SCHEMA {
            return Err(PolicyError::InvalidLease(
                "unsupported normal-chat admission schema".into(),
            ));
        }
        if self.lane != NORMAL_CHAT_LANE {
            return Err(PolicyError::ToolNotAllowed(self.lane.clone()));
        }
        Ok(())
    }
}

/// Live verifier result, never deserialized from the caller's request.
/// This is a bounded policy decision, not an execution permit or durable receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalChatPolicyValidityV1 {
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Current policy authority for a normal-chat attempt. Implementations must
/// resolve current owner state on every call and return its validity bounds.
/// The caller may not substitute a stored decision for the injected verifier.
pub trait NormalChatAdmissionVerifier: Send + Sync {
    fn contract_version(&self) -> &'static str {
        DEFAULT_NORMAL_CHAT_VERIFIER_CONTRACT
    }

    fn authorize(
        &self,
        admission: &ValidatedNormalChatAdmissionV1,
    ) -> Result<NormalChatPolicyValidityV1, PolicyError>;
}

/// Opaque-to-callers result of current normal-chat policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedNormalChatAdmissionV1 {
    request: NormalChatAdmissionRequestV1,
    verified_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    verifier_contract: String,
}

impl ValidatedNormalChatAdmissionV1 {
    /// Upper-exclusive policy validity boundary; never a guarantee of a completed effect.
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    pub fn attempt(&self) -> &NormalChatAttemptV1 {
        &self.request.attempt
    }

    pub fn tool_arguments_digest(&self) -> &ContentDigest {
        &self.request.tool_arguments_digest
    }

    pub fn verified_at(&self) -> DateTime<Utc> {
        self.verified_at
    }

    pub fn verifier_contract(&self) -> &str {
        &self.verifier_contract
    }
}

/// Validate the closed attempt before the injected policy verifier observes it.
pub fn authorize_normal_chat(
    verifier: &dyn NormalChatAdmissionVerifier,
    request: &NormalChatAdmissionRequestV1,
    now: DateTime<Utc>,
) -> Result<ValidatedNormalChatAdmissionV1, PolicyError> {
    request.validate_structure()?;
    let verifier_contract = verifier.contract_version();
    if verifier_contract.is_empty()
        || verifier_contract.len() > 4096
        || looks_like_credential_material(verifier_contract)
    {
        return Err(PolicyError::InvalidLease(
            "invalid normal-chat verifier contract identity".into(),
        ));
    }
    let mut admission = ValidatedNormalChatAdmissionV1 {
        request: request.clone(),
        verified_at: now,
        // Provisional value is already expired until live policy succeeds.
        expires_at: now,
        verifier_contract: verifier_contract.into(),
    };
    let validity = verifier.authorize(&admission)?;
    if validity.not_before > now
        || validity.not_after <= now
        || validity.not_after <= validity.not_before
        || validity
            .not_after
            .signed_duration_since(validity.not_before)
            > chrono::Duration::milliseconds(MAX_LIVE_LEASE_MILLISECONDS)
    {
        return Err(PolicyError::InvalidLease(
            "normal-chat policy validity window rejected".into(),
        ));
    }
    admission.expires_at = validity.not_after;
    Ok(admission)
}

/// Recheck the exact admitted request against the current verifier immediately
/// before a future native effect. Does not consume a permit, send, or renew an
/// expired admission. Runtime composition must bind verifier identity/clock and
/// couple this check to its permit and dispatch lifecycle.
pub fn reauthorize_normal_chat(
    verifier: &dyn NormalChatAdmissionVerifier,
    previous: &ValidatedNormalChatAdmissionV1,
    request: &NormalChatAdmissionRequestV1,
    now: DateTime<Utc>,
) -> Result<ValidatedNormalChatAdmissionV1, PolicyError> {
    if now < previous.verified_at || now >= previous.expires_at {
        return Err(PolicyError::InvalidLease(
            "normal-chat admission expired or clock moved backward".into(),
        ));
    }
    if request != &previous.request || verifier.contract_version() != previous.verifier_contract {
        return Err(PolicyError::InvalidLease(
            "normal-chat reauthorization binding changed".into(),
        ));
    }
    let mut current = authorize_normal_chat(verifier, request, now)?;
    current.expires_at = current.expires_at.min(previous.expires_at);
    Ok(current)
}

/// Default posture: normal-chat access is denied unless native composition
/// injects an explicit current-policy owner.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyNormalChatAdmission;

impl NormalChatAdmissionVerifier for DenyNormalChatAdmission {
    fn authorize(
        &self,
        _admission: &ValidatedNormalChatAdmissionV1,
    ) -> Result<NormalChatPolicyValidityV1, PolicyError> {
        Err(PolicyError::NetworkUnavailable)
    }
}

fn validate_normal_chat_permit_binding(
    binding: &PermitBindingV1,
    current: &ValidatedNormalChatAdmissionV1,
    call: &ToolCallSpecV1,
) -> Result<(), PolicyError> {
    if binding.run_id != current.attempt().run_id()? {
        return Err(PolicyError::InvalidLease(
            "normal-chat permit run identity differs from admitted attempt".into(),
        ));
    }
    let args = call
        .args
        .as_object()
        .ok_or_else(|| PolicyError::InvalidLease("normal-chat dispatch binding mismatch".into()))?;
    if call.tool != NORMAL_CHAT_LANE
        || call.frozen_clock.is_some()
        || args.len() != 2
        || args.get("attempt") != Some(&serde_json::to_value(current.attempt())?)
        || !args
            .get("request")
            .is_some_and(serde_json::Value::is_object)
        || content_digest(&call.args)? != *current.tool_arguments_digest()
        || content_digest(&args["request"])? != current.attempt().provider_request_digest
        || binding.action_digest != content_digest(call)?
        || binding.step_id
            != recursive_agent_contracts::derive_step_id(
                &binding.run_id,
                0,
                NORMAL_CHAT_LANE,
                call,
            )?
    {
        return Err(PolicyError::InvalidLease(
            "normal-chat dispatch binding mismatch".into(),
        ));
    }
    if binding.parent_permit_id.is_none()
        || !is_closed_normal_chat_effect(&binding.tool, &binding.effect)
        || binding.args_digest != *current.tool_arguments_digest()
        || binding.expires_at > current.expires_at()
        || binding.budget.max_wall_time_ms > current.attempt().operation.budget.max_wall_time_ms
    {
        return Err(PolicyError::InvalidLease(
            "normal-chat permit does not bind current admission".into(),
        ));
    }
    Ok(())
}

/// The owner's single credential-shape screen for route and identity strings.
/// Exported so daemon wire fields use this predicate instead of a copy.
pub fn looks_like_credential_material(value: &str) -> bool {
    let normalized = value.to_ascii_lowercase();
    value.contains('@')
        || value.contains('?')
        || value.contains('#')
        || normalized.contains("token")
        || normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("credential")
}

const FAMILY_STATE_NAME: &str = "family-authority.json";
const FAMILY_LOCK_NAME: &str = ".family-authority.lock";
const MAX_FAMILY_STATE_BYTES: u64 = 1024 * 1024;

/// The child-control power held by one admitted root operation. It is distinct
/// from the root's normal effect ceiling: allocating a child must not spend or
/// widen the parent's independent effect budget.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildRunCeilingV1 {
    pub max_depth: u32,
    pub max_children: u32,
    pub family_budget: PermitBudgetV1,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ChildRunCeilingV1 {
    fn validate(&self) -> Result<(), PolicyError> {
        if self.max_depth == 0
            || self.max_children == 0
            || self.not_before >= self.expires_at
            || self.family_budget.max_wall_time_ms == 0
            || self.family_budget.max_output_bytes == 0
            || self.family_budget.max_artifact_bytes == 0
        {
            return Err(PolicyError::InvalidLease(
                "invalid child-run family ceiling".into(),
            ));
        }
        Ok(())
    }
}

/// The one root-family grant material owned by the family authority store.
/// `parent_control_permit_id` is an already-admitted parent authority reference;
/// Phase 7.2B verifies its ledger/permit evidence before opening this store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyRootGrantV1 {
    pub root_operation_id: CurrentRunId,
    pub parent_control_permit_id: CurrentPermitId,
    pub actor: ActorPrincipalV1,
    pub policy_version: String,
    pub effect_budget: PermitBudgetV1,
    pub child_run_ceiling: ChildRunCeilingV1,
}

impl FamilyRootGrantV1 {
    fn validate(&self) -> Result<(), PolicyError> {
        if self.policy_version.is_empty()
            || self.effect_budget.max_wall_time_ms == 0
            || self.effect_budget.max_output_bytes == 0
            || self.effect_budget.max_artifact_bytes == 0
        {
            return Err(PolicyError::InvalidLease(
                "invalid root family control grant".into(),
            ));
        }
        self.child_run_ceiling.validate()
    }
}

/// The exact child proposal that may receive one family-scoped child-control
/// permit. The parent receipt ID is deliberately opaque here: the policy store
/// prevents budget/lineage widening, while the runner/ledger owner must verify
/// that referenced receipt before this request reaches the store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyChildRequestV1 {
    pub child_run_id: CurrentRunId,
    pub parent_operation_id: CurrentRunId,
    pub root_operation_id: CurrentRunId,
    pub parent_control_permit_id: CurrentPermitId,
    pub parent_admission_receipt_id: recursive_agent_contracts::CurrentReceiptId,
    pub requested_budget: PermitBudgetV1,
    pub child_operation_digest: ContentDigest,
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FamilyChildPermitStateV1 {
    Issued,
    Revoked {
        revoked_at: DateTime<Utc>,
        reason: PermitRevocationReasonV1,
    },
}

/// Persisted child-control permit. It is intentionally not an
/// `ExecutionPermitV1`: existing V1 permits are single-run and must never be
/// widened into cross-run authority.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyChildControlPermitV1 {
    pub child_control_permit_id: CurrentPermitId,
    pub request: FamilyChildRequestV1,
    pub state: FamilyChildPermitStateV1,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FamilyAuthorityStateV1 {
    grant: FamilyRootGrantV1,
    parent_revoked_at: Option<DateTime<Utc>>,
    children: std::collections::BTreeMap<CurrentRunId, FamilyChildControlPermitV1>,
    /// Closed governed-session accounting. Older closed readers reject this
    /// additive lane rather than dropping its authority and reservations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    normal_chat_session: Option<normal_chat_family::NormalChatSessionBudgetV1>,
}

/// Descriptor-rooted authoritative allocation store for one causal family.
/// This is deliberately separate from `DurablePermitStore`, whose one-run
/// binding must remain fail-closed for child-run proposals.
#[derive(Debug, Clone)]
pub struct FamilyAuthorityStore {
    root: Arc<File>,
    lock: Arc<File>,
    gate: Arc<Mutex<()>>,
    root_device: u64,
    root_inode: u64,
}

impl FamilyAuthorityStore {
    /// Open or atomically initialize a store rooted at the runtime-selected
    /// deterministic family directory. A conflicting root grant is rejected;
    /// callers cannot overwrite authority after initialization.
    pub fn from_dir_fd(root: &File, grant: FamilyRootGrantV1) -> Result<Self, PolicyError> {
        Self::open_family_store(root, grant, true)
    }

    /// Require canonical existing family authority. Missing state/lock is never
    /// initialized, even after a history-bearing directory has been replaced.
    pub fn require_existing_from_dir_fd(
        root: &File,
        grant: FamilyRootGrantV1,
    ) -> Result<Self, PolicyError> {
        Self::open_family_store(root, grant, false)
    }

    fn open_family_store(
        root: &File,
        grant: FamilyRootGrantV1,
        create: bool,
    ) -> Result<Self, PolicyError> {
        grant.validate()?;
        let identity = directory_identity(root)?;
        let root = Arc::new(root.try_clone()?);
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let lock = File::from(secure_open_at(
            &root,
            FAMILY_LOCK_NAME,
            if create {
                flags | OFlags::CREATE
            } else {
                flags
            },
            if create {
                Mode::RUSR | Mode::WUSR
            } else {
                Mode::empty()
            },
        )?);
        if !lock.metadata()?.is_file() {
            return Err(PolicyError::UnsafePermitRoot(
                "family authority lock must be a regular file".into(),
            ));
        }
        let store = Self {
            root,
            lock: Arc::new(lock),
            gate: Arc::new(Mutex::new(())),
            root_device: identity.0,
            root_inode: identity.1,
        };
        store.with_lock(|| match store.read_state() {
            Ok(existing) if existing.grant == grant => Ok(()),
            Ok(_) => Err(PolicyError::PermitStateConflict),
            Err(PolicyError::Io(error))
                if create && error.kind() == std::io::ErrorKind::NotFound =>
            {
                store.write_state(&FamilyAuthorityStateV1 {
                    grant,
                    parent_revoked_at: None,
                    children: std::collections::BTreeMap::new(),
                    normal_chat_session: None,
                })
            }
            Err(error) => Err(error),
        })?;
        Ok(store)
    }

    /// Atomically reserve exactly one attenuated child-control allocation.
    /// Repeating the identical request returns the original permit without
    /// double-counting. A conflicting request for the same child run rejects.
    pub fn reserve_child(
        &self,
        request: &FamilyChildRequestV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<FamilyChildControlPermitV1, PolicyError> {
        self.with_lock(|| {
            let mut state = self.read_state()?;
            if state.normal_chat_session.is_some()
                || state.grant.policy_version.starts_with("normal-chat-grant:")
            {
                return Err(PolicyError::InvalidLease(
                    "governed normal-chat families require the typed reservation API".into(),
                ));
            }
            let permit = reserve_family_child(&mut state, request, trusted_now)?;
            self.write_state(&state)?;
            Ok(permit)
        })
    }

    /// Record parent cancellation/revocation before dispatch. Existing permits
    /// are preserved as evidence but all future reservations fail closed.
    pub fn revoke_parent(&self, trusted_now: DateTime<Utc>) -> Result<(), PolicyError> {
        self.with_lock(|| {
            let mut state = self.read_state()?;
            if state.parent_revoked_at.is_none() {
                state.parent_revoked_at = Some(trusted_now);
                self.write_state(&state)?;
            }
            Ok(())
        })
    }

    /// Check the family authority immediately around one child effect.
    ///
    /// This deliberately reads the durable family state for both checks: a
    /// cancellation that races an already-reserved child must prevent a later
    /// dispatch, and must also prevent that effect from being reported as a
    /// success after it returns.
    pub fn guard_child_dispatch(
        &self,
        child_run_id: &CurrentRunId,
        child_control_permit_id: &CurrentPermitId,
        trusted_now: DateTime<Utc>,
    ) -> Result<(), PolicyError> {
        self.with_lock(|| {
            let state = self.read_state()?;
            let ceiling = &state.grant.child_run_ceiling;
            let child = state.children.get(child_run_id).ok_or_else(|| {
                PolicyError::InvalidLease("child dispatch has no family reservation".into())
            })?;
            if state.parent_revoked_at.is_some()
                || trusted_now < ceiling.not_before
                || trusted_now >= ceiling.expires_at
                || !matches!(child.state, FamilyChildPermitStateV1::Issued)
                || child.child_control_permit_id != *child_control_permit_id
                || state
                    .normal_chat_session
                    .as_ref()
                    .is_some_and(|session| !session.allows_dispatch_at(trusted_now))
            {
                return Err(PolicyError::InvalidLease(
                    "child dispatch is no longer authorized by its family".into(),
                ));
            }
            Ok(())
        })
    }

    /// Whether this family has been durably revoked by its live parent.
    pub fn parent_is_revoked(&self) -> Result<bool, PolicyError> {
        self.with_lock(|| Ok(self.read_state()?.parent_revoked_at.is_some()))
    }

    /// The root effect power is immutable and separate from child reservations.
    pub fn effect_budget(&self) -> Result<PermitBudgetV1, PolicyError> {
        self.with_lock(|| Ok(self.read_state()?.grant.effect_budget))
    }

    /// Sum of durable child allocations, not an inferred scheduler projection.
    pub fn reserved_budget(&self) -> Result<PermitBudgetV1, PolicyError> {
        self.with_lock(|| {
            self.read_state()?
                .children
                .values()
                .try_fold(PermitBudgetV1::zero(), |total, child| {
                    total.checked_add(&child.request.requested_budget)
                })
        })
    }

    pub fn root_identity(&self) -> (u64, u64) {
        (self.root_device, self.root_inode)
    }

    fn with_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T, PolicyError>,
    ) -> Result<T, PolicyError> {
        let _thread_guard = self
            .gate
            .lock()
            .map_err(|_| PolicyError::PermitStateConflict)?;
        rustix::fs::flock(self.lock.as_fd(), FlockOperation::LockExclusive)
            .map_err(std::io::Error::from)?;
        let result = operation();
        let unlock = rustix::fs::flock(self.lock.as_fd(), FlockOperation::Unlock);
        match (result, unlock) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(PolicyError::Io(error.into())),
        }
    }

    fn read_state(&self) -> Result<FamilyAuthorityStateV1, PolicyError> {
        let root = directory_identity(&self.root)?;
        let lock = File::from(secure_open_at(
            &self.root,
            FAMILY_LOCK_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        let observed = lock.metadata()?;
        let pinned = self.lock.metadata()?;
        if (root.0, root.1) != self.root_identity()
            || !observed.is_file()
            || observed.dev() != pinned.dev()
            || observed.ino() != pinned.ino()
            || observed.nlink() != 1
            || observed.mode() & 0o777 != 0o600
            || observed.uid() != rustix::process::getuid().as_raw()
        {
            return Err(PolicyError::PermitStateConflict);
        }
        let fd = secure_open_at(
            &self.root,
            FAMILY_STATE_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_FAMILY_STATE_BYTES {
            return Err(PolicyError::UnsafePermitRoot(
                "family authority state is not a bounded regular file".into(),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_FAMILY_STATE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FAMILY_STATE_BYTES {
            return Err(PolicyError::UnsafePermitRoot(
                "family authority state exceeds its byte limit".into(),
            ));
        }
        let value = recursive_agent_contracts::parse_strict_json_value(&bytes)
            .map_err(|_| PolicyError::PermitStateConflict)?;
        let state: FamilyAuthorityStateV1 = serde_json::from_value(value)?;
        state.grant.validate()?;
        if let Some(session) = &state.normal_chat_session {
            session.validate(&state)?;
            if jcs_canonical(&state)? != bytes {
                return Err(PolicyError::PermitStateConflict);
            }
        }
        Ok(state)
    }

    fn write_state(&self, state: &FamilyAuthorityStateV1) -> Result<(), PolicyError> {
        self.write_state_with_interruption(state, None)
    }

    fn write_state_with_interruption(
        &self,
        state: &FamilyAuthorityStateV1,
        interrupt_after: Option<PermitTransitionStage>,
    ) -> Result<(), PolicyError> {
        let bytes = jcs_canonical(state)?;
        if bytes.len() as u64 > MAX_FAMILY_STATE_BYTES {
            return Err(PolicyError::BudgetOverrun(
                "family authority state exceeds its byte ceiling".into(),
            ));
        }
        let (temp_name, mut file) = create_unique_temp(&self.root, ".family-authority.tmp")?;
        let check_stage = |stage| {
            if interrupt_after == Some(stage) {
                Err(PolicyError::InjectedInterruption(stage))
            } else {
                Ok(())
            }
        };
        let result = (|| {
            file.write_all(&bytes)?;
            check_stage(PermitTransitionStage::TempWrite)?;
            file.sync_all()?;
            check_stage(PermitTransitionStage::TempFsync)?;
            rustix::fs::renameat(
                self.root.as_fd(),
                &temp_name,
                self.root.as_fd(),
                FAMILY_STATE_NAME,
            )
            .map_err(std::io::Error::from)?;
            check_stage(PermitTransitionStage::Rename)?;
            self.root.sync_all()?;
            check_stage(PermitTransitionStage::DirectoryFsync)
        })();
        if result.is_err() {
            // A post-rename error cannot be rolled back. Preserve the new
            // authoritative state; remove only a leftover unpublished temp.
            let _ =
                rustix::fs::unlinkat(self.root.as_fd(), &temp_name, rustix::fs::AtFlags::empty());
        }
        result
    }
}

fn reserve_family_child(
    state: &mut FamilyAuthorityStateV1,
    request: &FamilyChildRequestV1,
    trusted_now: DateTime<Utc>,
) -> Result<FamilyChildControlPermitV1, PolicyError> {
    validate_family_request(state, request, trusted_now)?;
    if let Some(existing) = state.children.get(&request.child_run_id) {
        if existing.request == *request
            && matches!(existing.state, FamilyChildPermitStateV1::Issued)
        {
            return Ok(existing.clone());
        }
        return Err(PolicyError::PermitStateConflict);
    }
    let max_children = usize::try_from(state.grant.child_run_ceiling.max_children)
        .map_err(|_| PolicyError::InvalidLease("family child count does not fit usize".into()))?;
    if state.children.len() >= max_children {
        return Err(PolicyError::BudgetOverrun(
            "child allocation exceeds family child-count ceiling".into(),
        ));
    }
    let allocated = state
        .children
        .values()
        .try_fold(PermitBudgetV1::zero(), |total, child| {
            total.checked_add(&child.request.requested_budget)
        })?
        .checked_add(&request.requested_budget)?;
    if !allocated.is_within(&state.grant.child_run_ceiling.family_budget) {
        return Err(PolicyError::BudgetOverrun(
            "child allocation exceeds cumulative family budget".into(),
        ));
    }
    let permit = FamilyChildControlPermitV1 {
        child_control_permit_id: derive_family_child_permit_id(request, &state.grant)?,
        request: request.clone(),
        state: FamilyChildPermitStateV1::Issued,
    };
    state
        .children
        .insert(request.child_run_id.clone(), permit.clone());
    Ok(permit)
}

fn validate_family_request(
    state: &FamilyAuthorityStateV1,
    request: &FamilyChildRequestV1,
    trusted_now: DateTime<Utc>,
) -> Result<(), PolicyError> {
    let ceiling = &state.grant.child_run_ceiling;
    if state.parent_revoked_at.is_some()
        || trusted_now < ceiling.not_before
        || trusted_now >= ceiling.expires_at
        || request.root_operation_id != state.grant.root_operation_id
        || request.child_run_id == request.parent_operation_id
        || request.child_run_id == request.root_operation_id
        || request.depth == 0
        || request.depth > ceiling.max_depth
        || !request.requested_budget.is_within(&ceiling.family_budget)
    {
        return Err(PolicyError::InvalidLease(
            "child request violates family authority or attenuation".into(),
        ));
    }
    if request.parent_operation_id == state.grant.root_operation_id {
        if request.parent_control_permit_id != state.grant.parent_control_permit_id
            || request.depth != 1
        {
            return Err(PolicyError::InvalidLease(
                "child request does not bind the root parent control grant".into(),
            ));
        }
        return Ok(());
    }
    let parent = state
        .children
        .get(&request.parent_operation_id)
        .ok_or_else(|| {
            PolicyError::InvalidLease("child request parent is not an admitted family child".into())
        })?;
    let expected_depth = parent
        .request
        .depth
        .checked_add(1)
        .ok_or_else(|| PolicyError::InvalidLease("family depth overflow".into()))?;
    if !matches!(parent.state, FamilyChildPermitStateV1::Issued)
        || request.parent_control_permit_id != parent.child_control_permit_id
        || request.depth != expected_depth
    {
        return Err(PolicyError::InvalidLease(
            "child request does not attenuate from its admitted parent child-control permit".into(),
        ));
    }
    Ok(())
}

fn derive_family_child_permit_id(
    request: &FamilyChildRequestV1,
    grant: &FamilyRootGrantV1,
) -> Result<CurrentPermitId, PolicyError> {
    let validity = grant
        .child_run_ceiling
        .expires_at
        .signed_duration_since(grant.child_run_ceiling.not_before);
    let requested_validity_ms = u64::try_from(validity.num_milliseconds())
        .map_err(|_| PolicyError::InvalidLease("negative family child validity".into()))?;
    derive_permit_id(&PermitIdentityMaterialV1 {
        binding_digest: content_digest(request)?,
        requested_not_before_delay_ms: 0,
        requested_validity_ms,
    })
    .map_err(PolicyError::Contract)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitTransitionStage {
    TempWrite,
    TempFsync,
    Rename,
    DirectoryFsync,
}

#[derive(Debug, Clone)]
pub struct DurablePermitStore {
    root: Arc<File>,
    // Keep the admitted run inode alive and allow V2 to recheck the permit
    // directory's descriptor-relative locator before releasing a continuation.
    run_root: Arc<File>,
    lock: Arc<File>,
    gate: Arc<Mutex<()>>,
    run_root_device: u64,
    run_root_inode: u64,
    permit_root_device: u64,
    permit_root_inode: u64,
}

impl DurablePermitStore {
    pub fn from_run_root_fd(run_root: &File) -> Result<Self, PolicyError> {
        Self::open_run_root(run_root, true)
    }

    pub fn require_existing_from_run_root_fd(run_root: &File) -> Result<Self, PolicyError> {
        Self::open_run_root(run_root, false)
    }

    fn open_run_root(run_root: &File, create: bool) -> Result<Self, PolicyError> {
        let run_identity = directory_identity(run_root)?;
        let permit_root = if create {
            open_permit_child(run_root)?
        } else {
            File::from(secure_open_at(
                run_root,
                "permits",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?)
        };
        let permit_identity = directory_identity(&permit_root)?;
        if permit_identity.2 != run_identity.2 {
            return Err(PolicyError::UnsafePermitRoot(
                "permit root owner differs from pinned run root".into(),
            ));
        }
        Self::from_root_file(
            permit_root,
            run_root.try_clone()?,
            run_identity,
            permit_identity,
            create,
        )
    }

    pub fn from_dir_fd(root: &File) -> Result<Self, PolicyError> {
        let identity = directory_identity(root)?;
        Self::from_root_file(
            root.try_clone()?,
            root.try_clone()?,
            identity,
            identity,
            true,
        )
    }

    fn from_root_file(
        root_file: File,
        run_root: File,
        run_identity: (u64, u64, u32),
        permit_identity: (u64, u64, u32),
        create: bool,
    ) -> Result<Self, PolicyError> {
        let root_file = Arc::new(root_file);
        let lock_fd = secure_open_at(
            &root_file,
            ".permit.lock",
            OFlags::RDWR
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK
                | if create {
                    OFlags::CREATE
                } else {
                    OFlags::empty()
                },
            if create {
                Mode::RUSR | Mode::WUSR
            } else {
                Mode::empty()
            },
        )?;
        let lock_file = File::from(lock_fd);
        if !lock_file.metadata()?.is_file() {
            return Err(PolicyError::UnsafePermitRoot(
                "permit lock must be a regular file".into(),
            ));
        }
        Ok(Self {
            root: root_file,
            run_root: Arc::new(run_root),
            lock: Arc::new(lock_file),
            gate: Arc::new(Mutex::new(())),
            run_root_device: run_identity.0,
            run_root_inode: run_identity.1,
            permit_root_device: permit_identity.0,
            permit_root_inode: permit_identity.1,
        })
    }

    pub fn issue(
        &self,
        binding: &PermitBindingV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        if binding.parent_permit_id.is_some() {
            return Err(PolicyError::InvalidLease(
                "child effect issuance requires explicit executable authority".into(),
            ));
        }
        if binding.effect.network_allowed {
            return Err(PolicyError::NetworkUnavailable);
        }
        self.issue_authority(
            binding,
            PermitPurposeV1::Effect,
            None,
            Vec::new(),
            trusted_now,
            None,
        )
    }

    pub fn issue_control(
        &self,
        binding: &PermitBindingV1,
        ceiling: DelegationCeilingV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        self.issue_authority(
            binding,
            PermitPurposeV1::Control,
            Some(ceiling),
            Vec::new(),
            trusted_now,
            None,
        )
    }

    pub fn issue_effect(
        &self,
        binding: &PermitBindingV1,
        executable_authority: Vec<ExecutableAuthorityV1>,
        trusted_now: DateTime<Utc>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        if binding.parent_permit_id.is_none() {
            return Err(PolicyError::InvalidLease(
                "delegated effect permit requires a control parent".into(),
            ));
        }
        if binding.effect.network_allowed {
            return Err(PolicyError::NetworkUnavailable);
        }
        self.issue_authority(
            binding,
            PermitPurposeV1::Effect,
            None,
            executable_authority,
            trusted_now,
            None,
        )
    }

    /// Issue the sole candidate network-capable effect only from a current,
    /// in-process policy admission capability. Generic effect issuance remains
    /// network-denying and cannot call this path implicitly.
    pub fn issue_provider_egress(
        &self,
        binding: &PermitBindingV1,
        admission: &ValidatedProviderEgressAdmissionV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        if trusted_now < admission.verified_at() {
            return Err(PolicyError::InvalidLease(
                "provider-egress permit clock precedes the current sealed admission".into(),
            ));
        }
        // Clocks normally advance between policy evaluation and durable issue.
        // Revalidate the sealed binding at issue time instead of requiring an
        // impossible timestamp equality that only frozen-clock tests satisfy.
        admission.request.validate_at(trusted_now)?;
        if binding.parent_permit_id.is_none()
            || !is_closed_provider_egress_effect(&binding.tool, &binding.effect)
            || admission.lane() != SEALED_COMPLETION_LANE
            || binding.args_digest != *admission.tool_arguments_digest()
            || binding.expires_at > admission.binding().not_after
        {
            return Err(PolicyError::InvalidLease(
                "provider-egress permit does not bind the current sealed admission".into(),
            ));
        }
        self.issue_authority(
            binding,
            PermitPurposeV1::Effect,
            None,
            Vec::new(),
            trusted_now,
            None,
        )
    }

    /// Issue a normal-chat network effect only under a durable control parent
    /// and a freshly rechecked normal-chat policy decision. Generic issuance
    /// stays network-denying; V3 admission cannot substitute for this capability.
    pub fn issue_normal_chat(
        &self,
        binding: &PermitBindingV1,
        admission: &ValidatedNormalChatAdmissionV1,
        call: &ToolCallSpecV1,
        verifier: &dyn NormalChatAdmissionVerifier,
        trusted_now: DateTime<Utc>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        let current =
            reauthorize_normal_chat(verifier, admission, &admission.request, trusted_now)?;
        validate_normal_chat_permit_binding(binding, &current, call)?;
        let parent_permit_id = binding.parent_permit_id.clone().ok_or_else(|| {
            PolicyError::InvalidLease("normal-chat permit requires a control parent".into())
        })?;
        let family = NormalChatFamilyReservationV1 {
            parent_permit_id,
            operation_digest: content_digest(&current.attempt().operation)?,
            max_attempts: current.attempt().operation.budget.max_attempts,
            attempt_number: current.attempt().attempt_number,
            attempt_id: current.attempt().attempt_id.clone(),
        };
        self.issue_authority(
            binding,
            PermitPurposeV1::Effect,
            None,
            Vec::new(),
            trusted_now,
            Some(family),
        )
    }

    /// Issue the sole root permit of the Forge execution family. The binding
    /// must come from `ForgeApprovalVerifierV1::bind_enrolled_effect`, and the
    /// executor plus its trampolines must be bound as executable authority so
    /// the sandbox can refuse a swapped binary. No other issuance path may
    /// mint a Forge binding (see the fence in `issue_authority`).
    pub fn issue_forge(
        &self,
        approval: &EnrolledForgeApprovalV1,
        executable_authority: Vec<ExecutableAuthorityV1>,
        trusted_now: DateTime<Utc>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        let binding = approval.binding();
        if binding.tool != FORGE_EXECUTE_TOOL
            || binding.policy_version != FORGE_APPROVAL_POLICY_VERSION_V1
            || binding.effect.scope_name != format!("forge-approval:{}", approval.request_id())
            || binding.parent_permit_id.is_some()
            || binding.parent_operation_id.is_some()
            || binding.effect.network_allowed
            || binding.effect.write_roots.len() != 1
            || binding.effect.read_roots.is_empty()
            || executable_authority.is_empty()
        {
            return Err(PolicyError::InvalidLease(
                "forge permit requires an enrolled Forge binding and executable authority".into(),
            ));
        }
        self.issue_authority_checked(
            binding,
            PermitPurposeV1::Effect,
            None,
            executable_authority,
            trusted_now,
            None,
            ForgeIssuance::Allowed,
        )
    }

    fn issue_authority(
        &self,
        binding: &PermitBindingV1,
        purpose: PermitPurposeV1,
        delegation_ceiling: Option<DelegationCeilingV1>,
        executable_authority: Vec<ExecutableAuthorityV1>,
        trusted_now: DateTime<Utc>,
        normal_chat_family: Option<NormalChatFamilyReservationV1>,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        self.issue_authority_checked(
            binding,
            purpose,
            delegation_ceiling,
            executable_authority,
            trusted_now,
            normal_chat_family,
            ForgeIssuance::Refused,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_authority_checked(
        &self,
        binding: &PermitBindingV1,
        purpose: PermitPurposeV1,
        delegation_ceiling: Option<DelegationCeilingV1>,
        executable_authority: Vec<ExecutableAuthorityV1>,
        trusted_now: DateTime<Utc>,
        normal_chat_family: Option<NormalChatFamilyReservationV1>,
        forge: ForgeIssuance,
    ) -> Result<ExecutionPermitV1, PolicyError> {
        // Single fence for every issuance path: only `issue_forge` may mint a
        // binding in the Forge family (tool, policy version or scope name).
        if forge == ForgeIssuance::Refused && is_forge_execute_binding(binding) {
            return Err(PolicyError::InvalidLease(
                "forge execution permits are issued only through issue_forge".into(),
            ));
        }
        binding.validate()?;
        if let Some(ceiling) = &delegation_ceiling {
            ceiling.validate()?;
        }
        for executable in &executable_authority {
            executable.validate()?;
        }
        // A signer necessarily creates the witness before the daemon receives it.
        // The daemon remains authoritative for current validity and the maximum
        // expiry; it must reject future-dated tokens, not require millisecond
        // equality with a token created in another process.
        if binding.issued_at > trusted_now {
            return Err(PolicyError::InvalidLease(
                "issued_at must not be in the future of the trusted clock".into(),
            ));
        }
        let maximum_expiry = trusted_now
            .checked_add_signed(chrono::TimeDelta::milliseconds(MAX_LIVE_LEASE_MILLISECONDS))
            .ok_or_else(|| PolicyError::InvalidLease("lease maximum overflow".into()))?;
        if binding.not_before > trusted_now
            || binding.expires_at <= trusted_now
            || binding.expires_at > maximum_expiry
        {
            return Err(PolicyError::InvalidLease(
                "requested permit validity is outside the trusted policy window".into(),
            ));
        }
        self.with_lock(|| {
            self.reject_legacy_context_admission()?;
            let parent = binding
                .parent_permit_id
                .as_ref()
                .map(|parent_id| {
                    self.read_record(parent_id)
                        .map_err(|_| rejected(parent_id, PermitRejectionReasonV1::WrongParent))
                })
                .transpose()?;
            let delegation_identity = parent
                .as_ref()
                .map(|parent| derive_delegation_identity(&parent.permit, binding))
                .transpose()?;
            let permit_id = derive_permit_id(&execution_identity_material(
                binding,
                purpose,
                &delegation_ceiling,
                &delegation_identity,
                &executable_authority,
            )?)?;
            let permit = ExecutionPermitV1 {
                permit_id,
                binding: binding.clone(),
                purpose,
                delegation_ceiling: delegation_ceiling.clone(),
                delegation_identity,
                executable_authority: executable_authority.clone(),
            };
            PermitEvidenceV1::from_record(&PermitRecordV1 {
                permit: permit.clone(),
                state: PermitStateV1::Issued,
                child_allocations: std::collections::BTreeMap::new(),
                preflight_receipt: None,
                outcome_receipt: None,
                retained_normal_chat_admission: None,
                normal_chat_settlement: None,
                normal_chat_attempt_v2: None,
            })?;
            let record = PermitRecordV1 {
                permit: permit.clone(),
                state: PermitStateV1::Issued,
                child_allocations: std::collections::BTreeMap::new(),
                preflight_receipt: None,
                outcome_receipt: None,
                retained_normal_chat_admission: None,
                normal_chat_settlement: None,
                normal_chat_attempt_v2: None,
            };
            let existing_child = match self.read_record(&permit.permit_id) {
                Ok(existing) if existing == record => Some(existing),
                Ok(_) => return Err(PolicyError::PermitStateConflict),
                Err(PolicyError::Io(ref error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    None
                }
                Err(error) => return Err(error),
            };
            if let Some(mut parent) = parent {
                validate_parent_binding_with_normal_chat_family(
                    &permit,
                    &parent,
                    trusted_now,
                    normal_chat_family.as_ref(),
                )?;

                // Treat the parent allocation map as the durable reservation
                // journal. Replacing the same child id is idempotent, so a
                // crash after reserving parent budget but before writing the
                // child record can be retried without double-counting.
                if let Some(previous) = parent
                    .child_allocations
                    .insert(permit.permit_id.clone(), binding.budget.clone())
                {
                    if previous != binding.budget {
                        return Err(PolicyError::PermitStateConflict);
                    }
                }
                let allocated = parent
                    .child_allocations
                    .values()
                    .try_fold(PermitBudgetV1::zero(), |total, budget| {
                        total.checked_add(budget)
                    })?;
                let ceiling = parent.permit.delegation_ceiling.as_ref().ok_or_else(|| {
                    rejected(&permit.permit_id, PermitRejectionReasonV1::WrongParent)
                })?;
                if !allocated.is_within(&ceiling.budget) {
                    return Err(rejected(
                        &permit.permit_id,
                        PermitRejectionReasonV1::BudgetExceeded,
                    ));
                }
                if let Some(family) = normal_chat_family.as_ref() {
                    self.reserve_normal_chat_attempt(family, &permit.permit_id)?;
                }
                self.replace_record(&parent, None)?;
            }
            if existing_child.is_some() {
                return Ok(permit);
            }
            if forge == ForgeIssuance::Allowed {
                self.refuse_duplicate_forge_request_locked(binding, &permit.permit_id)?;
            }
            self.replace_record(&record, None)?;
            Ok(permit)
        })
    }

    fn reserve_normal_chat_attempt(
        &self,
        reservation: &NormalChatFamilyReservationV1,
        permit_id: &CurrentPermitId,
    ) -> Result<(), PolicyError> {
        self.validate_normal_chat_permit_directory()?;
        if reservation.attempt_number == 0
            || reservation.attempt_number > reservation.max_attempts
            || reservation.max_attempts == 0
        {
            return Err(PolicyError::BudgetOverrun(
                "normal-chat attempt exceeds its family ceiling".into(),
            ));
        }
        let mut state = self.read_normal_chat_family_state()?;
        let family_id = reservation.parent_permit_id.to_string();
        let family = state
            .families
            .entry(family_id)
            .or_insert_with(|| NormalChatFamilyRecordV1 {
                operation_digest: reservation.operation_digest.clone(),
                max_attempts: reservation.max_attempts,
                attempts: BTreeMap::new(),
            });
        if family.operation_digest != reservation.operation_digest
            || family.max_attempts != reservation.max_attempts
        {
            return Err(PolicyError::InvalidLease(
                "normal-chat attempt family binding changed".into(),
            ));
        }
        if let Some(existing) = family.attempts.get(&reservation.attempt_number) {
            if existing.attempt_id == reservation.attempt_id && existing.permit_id == *permit_id {
                return Ok(());
            }
            return Err(PolicyError::InvalidLease(
                "normal-chat attempt already has an effect permit".into(),
            ));
        }
        if family.attempts.len() >= family.max_attempts as usize {
            return Err(PolicyError::BudgetOverrun(
                "normal-chat attempt family ceiling exceeded".into(),
            ));
        }
        family.attempts.insert(
            reservation.attempt_number,
            NormalChatAttemptReservationV1 {
                attempt_id: reservation.attempt_id.clone(),
                permit_id: permit_id.clone(),
            },
        );
        state.validate()?;
        self.write_normal_chat_family_state(&state)
    }

    fn read_normal_chat_family_state(&self) -> Result<NormalChatFamilyStateV1, PolicyError> {
        let fd = match secure_open_at(
            &self.root,
            NORMAL_CHAT_FAMILY_STATE_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(NormalChatFamilyStateV1::empty());
            }
            Err(error) => return Err(error.into()),
        };
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_NORMAL_CHAT_FAMILY_STATE_BYTES {
            return Err(PolicyError::PermitStateConflict);
        }
        let mut bytes = Vec::new();
        file.take(MAX_NORMAL_CHAT_FAMILY_STATE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_NORMAL_CHAT_FAMILY_STATE_BYTES {
            return Err(PolicyError::PermitStateConflict);
        }
        let state: NormalChatFamilyStateV1 = serde_json::from_slice(&bytes)?;
        state.validate()?;
        Ok(state)
    }

    fn write_normal_chat_family_state(
        &self,
        state: &NormalChatFamilyStateV1,
    ) -> Result<(), PolicyError> {
        let (temp_name, mut file) = create_unique_temp(&self.root, NORMAL_CHAT_FAMILY_TEMP_PREFIX)?;
        file.write_all(&jcs_canonical(state)?)?;
        file.sync_all()?;
        rustix::fs::renameat(
            self.root.as_fd(),
            &temp_name,
            self.root.as_fd(),
            NORMAL_CHAT_FAMILY_STATE_NAME,
        )
        .map_err(std::io::Error::from)?;
        self.root.sync_all()?;
        Ok(())
    }

    /// Validate permit records under the existing bounded scan policy without
    /// imposing the old one-normal-chat-per-run restriction.
    fn validate_normal_chat_permit_directory(&self) -> Result<(), PolicyError> {
        let entries =
            rustix::fs::Dir::read_from(self.root.as_fd()).map_err(std::io::Error::from)?;
        for (index, entry) in entries.enumerate() {
            if index >= 4096 {
                return Err(PolicyError::InvalidLease(
                    "normal-chat permit directory scan limit exceeded".into(),
                ));
            }
            let entry = entry.map_err(std::io::Error::from)?;
            let bytes = entry.file_name().to_bytes();
            if !bytes.starts_with(b"permit-") || !bytes.ends_with(b".json") {
                continue;
            }
            let name = std::str::from_utf8(bytes).map_err(|_| PolicyError::PermitStateConflict)?;
            let fd = secure_open_at(
                &self.root,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )?;
            let file = File::from(fd);
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() > MAX_PERMIT_RECORD_BYTES {
                return Err(PolicyError::PermitStateConflict);
            }
            let mut raw = Vec::new();
            file.take(MAX_PERMIT_RECORD_BYTES + 1)
                .read_to_end(&mut raw)?;
            if raw.len() as u64 > MAX_PERMIT_RECORD_BYTES {
                return Err(PolicyError::PermitStateConflict);
            }
            let record: PermitRecordV1 = serde_json::from_slice(&raw)?;
            self.validate_record_bindings(&record)?;
            if state_name(&record.permit.permit_id)? != name
                || derive_permit_id(&record.permit.identity_material()?)? != record.permit.permit_id
            {
                return Err(PolicyError::PermitStateConflict);
            }
        }
        Ok(())
    }

    /// Read back the exact native preflight persisted by normal-chat consumption.
    pub fn normal_chat_preflight(
        &self,
        permit_id: &CurrentPermitId,
    ) -> Result<PermitPreflightReceiptV1, PolicyError> {
        self.with_lock(|| {
            let record = self.read_record_or_reject(permit_id)?;
            if record.permit.binding.tool != NORMAL_CHAT_LANE {
                return Err(PolicyError::InvalidLease("not a normal-chat permit".into()));
            }
            let receipt = record
                .preflight_receipt
                .ok_or(PolicyError::PermitStateConflict)?;
            receipt.validate()?;
            Ok(receipt)
        })
    }

    /// Consume only after current normal-chat policy and exact call checks.
    /// The policy callback runs under the local permit lock and must not reenter
    /// this store. This serializes local revoke/consume; external owner changes
    /// still require an owner lease/fence in runtime composition.
    pub fn consume_normal_chat(
        &self,
        permit_id: &CurrentPermitId,
        admission: &ValidatedNormalChatAdmissionV1,
        call: &ToolCallSpecV1,
        verifier: &dyn NormalChatAdmissionVerifier,
        trusted_clock: impl FnMut() -> DateTime<Utc>,
    ) -> Result<PermitEvidenceV1, PolicyError> {
        self.consume_normal_chat_for_execution(permit_id, admission, call, verifier, trusted_clock)
            .map(|(evidence, _continuation)| evidence)
    }

    /// Continue the successful consumption into native outcome association.
    /// The trusted native executor must validate published bodies before settling;
    /// callers cannot recover this handle from legacy consumption or disk.
    pub fn consume_normal_chat_for_execution(
        &self,
        permit_id: &CurrentPermitId,
        admission: &ValidatedNormalChatAdmissionV1,
        call: &ToolCallSpecV1,
        verifier: &dyn NormalChatAdmissionVerifier,
        mut trusted_clock: impl FnMut() -> DateTime<Utc>,
    ) -> Result<(PermitEvidenceV1, NormalChatConsumption), PolicyError> {
        self.with_lock(|| {
            self.reject_legacy_context_admission()?;
            // Waiting for the process/thread lock may outlive admission validity.
            // Sample inside the critical section, never reuse a pre-wait instant.
            let trusted_now = trusted_clock();
            let mut record = self.read_record_or_reject(permit_id)?;
            let binding = &record.permit.binding;
            validate_dispatch(permit_id, &record, binding, trusted_now)?;
            let current =
                reauthorize_normal_chat(verifier, admission, &admission.request, trusted_now)?;
            validate_normal_chat_permit_binding(binding, &current, call)?;
            if record.permit.purpose != PermitPurposeV1::Effect {
                return Err(PolicyError::InvalidLease(
                    "normal-chat requires an effect permit".into(),
                ));
            }
            let parent = binding
                .parent_permit_id
                .as_ref()
                .map(|parent_id| self.read_record_or_reject(parent_id))
                .transpose()?;
            let normal_chat_family = binding
                .parent_permit_id
                .as_ref()
                .map(|parent_permit_id| {
                    Ok::<NormalChatFamilyReservationV1, PolicyError>(
                        NormalChatFamilyReservationV1 {
                            parent_permit_id: parent_permit_id.clone(),
                            operation_digest: content_digest(&current.attempt().operation)?,
                            max_attempts: current.attempt().operation.budget.max_attempts,
                            attempt_number: current.attempt().attempt_number,
                            attempt_id: current.attempt().attempt_id.clone(),
                        },
                    )
                })
                .transpose()?;
            // Recheck after potentially slow verifier and record reads. A denied
            // transition leaves the durable record unchanged; do not renew here.
            let final_now = trusted_clock();
            if final_now < trusted_now || final_now >= current.expires_at() {
                return Err(PolicyError::InvalidLease(
                    "normal-chat validity changed during consumption checks".into(),
                ));
            }
            validate_dispatch(permit_id, &record, binding, final_now)?;
            if let Some(parent) = &parent {
                validate_parent_binding_with_normal_chat_family(
                    &record.permit,
                    parent,
                    final_now,
                    normal_chat_family.as_ref(),
                )?;
            }
            record.state = PermitStateV1::Consumed {
                consumed_at: final_now,
            };
            let evidence = PermitEvidenceV1::from_record(&record)?;
            record.preflight_receipt = Some(PermitPreflightReceiptV1::create(
                evidence.clone(),
                final_now,
            )?);
            record.retained_normal_chat_admission = Some(current.request.clone());
            let continuation = NormalChatConsumption {
                permit_id: permit_id.clone(),
                preflight_digest: record
                    .preflight_receipt
                    .as_ref()
                    .ok_or(PolicyError::PermitStateConflict)?
                    .receipt_digest
                    .clone(),
                run_identity: self.run_root_identity(),
                permit_root: Arc::clone(&self.root),
            };
            self.replace_record(&record, None)?;
            Ok((evidence, continuation))
        })
    }

    pub fn consume(
        &self,
        permit_id: &CurrentPermitId,
        dispatch: &PermitBindingV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<PermitEvidenceV1, PolicyError> {
        let record = self.consume_with_interruption(permit_id, dispatch, trusted_now, None)?;
        PermitEvidenceV1::from_record(&record)
    }

    pub fn consume_with_preflight(
        &self,
        permit_id: &CurrentPermitId,
        dispatch: &PermitBindingV1,
        clock: impl Fn() -> DateTime<Utc>,
    ) -> Result<PermitPreflightReceiptV1, PolicyError> {
        dispatch.validate()?;
        self.with_lock(|| {
            self.reject_legacy_context_admission()?;
            // The caller must supply its trusted clock, not a timestamp taken
            // before waiting on another process's permit-store lock.
            let trusted_now = clock();
            let mut record = self.read_record_or_reject(permit_id)?;
            if record.permit.binding.tool == NORMAL_CHAT_LANE
                || normal_chat_attempt_v2::is_v2_attempt_tool(&record.permit.binding.tool)
            {
                return Err(PolicyError::InvalidLease(
                    "normal-chat requires current-policy consumption".into(),
                ));
            }
            validate_dispatch(permit_id, &record, dispatch, trusted_now)?;
            if let Some(parent_id) = &record.permit.binding.parent_permit_id {
                let parent = self
                    .read_record(parent_id)
                    .map_err(|_| rejected(permit_id, PermitRejectionReasonV1::WrongParent))?;
                validate_parent_binding(&record.permit, &parent, trusted_now)?;
            }
            let final_now = clock();
            if final_now < trusted_now {
                return Err(PolicyError::InvalidLease("trusted clock regressed".into()));
            }
            validate_dispatch(permit_id, &record, dispatch, final_now)?;
            if let Some(parent_id) = &record.permit.binding.parent_permit_id {
                let parent = self.read_record(parent_id)?;
                validate_parent_binding(&record.permit, &parent, final_now)?;
            }
            record.state = PermitStateV1::Consumed {
                consumed_at: final_now,
            };
            let receipt = PermitPreflightReceiptV1::create(
                PermitEvidenceV1::from_record(&record)?,
                final_now,
            )?;
            record.preflight_receipt = Some(receipt.clone());
            self.replace_record(&record, None)?;
            Ok(receipt)
        })
    }

    /// Associate the trusted native executor's validated publication exactly once.
    /// This does not inspect artifact bytes or authorize historical disclosure.
    /// Idempotence returns the persisted record (not bytes) with no new timestamp.
    pub fn settle_normal_chat(
        &self,
        continuation: &NormalChatConsumption,
        response: &recursive_agent_contracts::ArtifactDescriptorV1,
        observation: &recursive_agent_contracts::ArtifactDescriptorV1,
    ) -> Result<NormalChatSettlementV1, PolicyError> {
        let held = directory_identity(&continuation.permit_root)?;
        if continuation.run_identity != self.run_root_identity()
            || (held.0, held.1) != (self.permit_root_device, self.permit_root_inode)
        {
            return Err(PolicyError::PermitStateConflict);
        }
        self.with_lock(|| {
            let mut record = self.read_record_or_reject(&continuation.permit_id)?;
            let preflight = record
                .preflight_receipt
                .as_ref()
                .ok_or(PolicyError::PermitStateConflict)?;
            if preflight.receipt_digest != continuation.preflight_digest {
                return Err(PolicyError::PermitStateConflict);
            }
            let proposed = NormalChatSettlementV1 {
                schema: NormalChatSettlementSchemaV1::V1,
                outcome: record
                    .outcome_receipt
                    .clone()
                    .ok_or(PolicyError::PermitStateConflict)?,
                response: response.clone(),
                observation: observation.clone(),
            };
            if let Some(existing) = &record.normal_chat_settlement {
                return if *existing == proposed {
                    Ok(existing.clone())
                } else {
                    Err(PolicyError::PermitStateConflict)
                };
            }
            record.normal_chat_settlement = Some(proposed.clone());
            self.replace_record(&record, None)?;
            Ok(proposed)
        })
    }

    pub fn record_reported_outcome(
        &self,
        permit_id: &CurrentPermitId,
        preflight_receipt_digest: &ContentDigest,
        reported: ReportedEffectOutcomeV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<PermitOutcomeReceiptV1, PolicyError> {
        reported.validate()?;
        self.with_lock(|| {
            let mut record = self.read_record_or_reject(permit_id)?;
            if normal_chat_attempt_v2::is_v2_attempt_tool(&record.permit.binding.tool) {
                return Err(PolicyError::InvalidLease(
                    "V2 normal-chat requires its typed settlement boundary".into(),
                ));
            }
            let preflight = record
                .preflight_receipt
                .as_ref()
                .ok_or_else(|| rejected(permit_id, PermitRejectionReasonV1::StateCorrupted))?;
            preflight.validate()?;
            if preflight.receipt_digest != *preflight_receipt_digest {
                return Err(rejected(permit_id, PermitRejectionReasonV1::WrongAction));
            }
            if trusted_now < preflight.recorded_at {
                return Err(PolicyError::InvalidLease(
                    "reported outcome precedes permit consumption".into(),
                ));
            }
            if let Some(existing) = &record.outcome_receipt {
                existing.validate()?;
                // Identity is the exact semantic report bound to this consumed
                // preflight. An ACK retry must return the persisted timestamp
                // and digest, never mint a new receipt or overwrite ambiguity.
                if existing.reported == reported {
                    return Ok(existing.clone());
                }
                return Err(PolicyError::PermitStateConflict);
            }
            let receipt = PermitOutcomeReceiptV1::create(
                permit_id.clone(),
                preflight_receipt_digest.clone(),
                reported,
                trusted_now,
            )?;
            record.outcome_receipt = Some(receipt.clone());
            self.replace_record(&record, None)?;
            Ok(receipt)
        })
    }

    pub fn consume_with_interruption(
        &self,
        permit_id: &CurrentPermitId,
        dispatch: &PermitBindingV1,
        trusted_now: DateTime<Utc>,
        interrupt_after: Option<PermitTransitionStage>,
    ) -> Result<PermitRecordV1, PolicyError> {
        dispatch.validate()?;
        self.with_lock(|| {
            self.reject_legacy_context_admission()?;
            let mut record = self.read_record_or_reject(permit_id)?;
            if record.permit.binding.tool == NORMAL_CHAT_LANE
                || normal_chat_attempt_v2::is_v2_attempt_tool(&record.permit.binding.tool)
            {
                return Err(PolicyError::InvalidLease(
                    "normal-chat requires current-policy consumption".into(),
                ));
            }
            validate_dispatch(permit_id, &record, dispatch, trusted_now)?;
            if let Some(parent_id) = &record.permit.binding.parent_permit_id {
                let parent = self
                    .read_record(parent_id)
                    .map_err(|_| rejected(permit_id, PermitRejectionReasonV1::WrongParent))?;
                validate_parent_binding(&record.permit, &parent, trusted_now)?;
            }
            record.state = PermitStateV1::Consumed {
                consumed_at: trusted_now,
            };
            self.replace_record(&record, interrupt_after)?;
            Ok(record)
        })
    }

    pub fn revoke(
        &self,
        permit_id: &CurrentPermitId,
        reason: PermitRevocationReasonV1,
        trusted_now: DateTime<Utc>,
    ) -> Result<PermitRecordV1, PolicyError> {
        self.revoke_with_interruption(permit_id, reason, trusted_now, None)
    }

    pub fn revoke_with_interruption(
        &self,
        permit_id: &CurrentPermitId,
        reason: PermitRevocationReasonV1,
        trusted_now: DateTime<Utc>,
        interrupt_after: Option<PermitTransitionStage>,
    ) -> Result<PermitRecordV1, PolicyError> {
        self.with_lock(|| {
            let mut record = self.read_record_or_reject(permit_id)?;
            if trusted_now < record.permit.binding.issued_at {
                return Err(rejected(permit_id, PermitRejectionReasonV1::NotYetValid));
            }
            match record.state {
                PermitStateV1::Issued => {}
                PermitStateV1::Consumed { .. } => {
                    return Err(rejected(
                        permit_id,
                        PermitRejectionReasonV1::AlreadyConsumed,
                    ));
                }
                PermitStateV1::Revoked { .. } => {
                    return Err(rejected(permit_id, PermitRejectionReasonV1::Revoked));
                }
            }
            record.state = PermitStateV1::Revoked {
                revoked_at: trusted_now,
                reason,
            };
            self.replace_record(&record, interrupt_after)?;
            Ok(record)
        })
    }

    pub fn state(&self, permit_id: &CurrentPermitId) -> Result<PermitRecordV1, PolicyError> {
        self.with_lock(|| self.read_record_or_reject(permit_id))
    }

    pub fn read_external_permit(
        &self,
        permit_id: &CurrentPermitId,
        expected_binding: &PermitBindingV1,
        expected_preflight: Option<&ContentDigest>,
    ) -> Result<ExternalPermitReadbackV1, PolicyError> {
        expected_binding.validate()?;
        self.with_lock(|| {
            let record = self.read_record_or_reject(permit_id)?;
            if record.permit.binding != *expected_binding
                || record.permit.binding.tool == NORMAL_CHAT_LANE
                || normal_chat_attempt_v2::is_v2_attempt_tool(&record.permit.binding.tool)
                || expected_preflight.is_some_and(|digest| {
                    record
                        .preflight_receipt
                        .as_ref()
                        .map(|receipt| &receipt.receipt_digest)
                        != Some(digest)
                })
            {
                return Err(rejected(permit_id, PermitRejectionReasonV1::WrongAction));
            }
            Ok(ExternalPermitReadbackV1 {
                schema: ExternalPermitReadbackSchemaV1::V1,
                permit_id: permit_id.clone(),
                binding: record.permit.binding,
                state: record.state,
                preflight: record.preflight_receipt,
                outcome: record.outcome_receipt,
            })
        })
    }

    pub fn validate_parent_authority(
        &self,
        child_permit_id: &CurrentPermitId,
        trusted_now: DateTime<Utc>,
    ) -> Result<PermitEvidenceV1, PolicyError> {
        self.with_lock(|| {
            let child = self.read_record_or_reject(child_permit_id)?;
            let parent_id = child
                .permit
                .binding
                .parent_permit_id
                .as_ref()
                .ok_or_else(|| rejected(child_permit_id, PermitRejectionReasonV1::WrongParent))?;
            let parent = self
                .read_record(parent_id)
                .map_err(|_| rejected(child_permit_id, PermitRejectionReasonV1::WrongParent))?;
            validate_parent_binding(&child.permit, &parent, trusted_now)?;
            PermitEvidenceV1::from_record(&parent)
        })
    }

    fn with_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T, PolicyError>,
    ) -> Result<T, PolicyError> {
        let _thread_guard = self
            .gate
            .lock()
            .map_err(|_| PolicyError::PermitStateConflict)?;
        rustix::fs::flock(self.lock.as_fd(), FlockOperation::LockExclusive)
            .map_err(std::io::Error::from)?;
        let result = operation();
        let unlock = rustix::fs::flock(self.lock.as_fd(), FlockOperation::Unlock);
        match (result, unlock) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(PolicyError::Io(error.into())),
        }
    }

    fn read_record_or_reject(
        &self,
        permit_id: &CurrentPermitId,
    ) -> Result<PermitRecordV1, PolicyError> {
        self.read_record(permit_id).map_err(|error| match error {
            PolicyError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound => {
                rejected(permit_id, PermitRejectionReasonV1::NotIssued)
            }
            other => other,
        })
    }

    fn read_record(&self, permit_id: &CurrentPermitId) -> Result<PermitRecordV1, PolicyError> {
        let record = self.read_record_material(permit_id)?;
        self.validate_record_bindings(&record)?;
        Ok(record)
    }

    // Identity-checked material only. V2 must demand Control role before
    // following a parent so hostile Effect cycles cannot recurse.
    fn read_record_material(
        &self,
        permit_id: &CurrentPermitId,
    ) -> Result<PermitRecordV1, PolicyError> {
        let name = state_name(permit_id)?;
        let fd = secure_open_at(
            &self.root,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_PERMIT_RECORD_BYTES {
            return Err(rejected(permit_id, PermitRejectionReasonV1::StateCorrupted));
        }
        let mut bytes = Vec::new();
        file.take(MAX_PERMIT_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_PERMIT_RECORD_BYTES {
            return Err(rejected(permit_id, PermitRejectionReasonV1::StateCorrupted));
        }
        let value = recursive_agent_contracts::parse_strict_json_value(&bytes)
            .map_err(|_| rejected(permit_id, PermitRejectionReasonV1::StateCorrupted))?;
        let record: PermitRecordV1 = serde_json::from_value(value)?;
        normal_chat_ledger_v2::validate_governed_record_wire(&bytes, &record)?;
        if record.permit.permit_id != *permit_id
            || derive_permit_id(&record.permit.identity_material()?)? != *permit_id
        {
            return Err(rejected(permit_id, PermitRejectionReasonV1::StateCorrupted));
        }
        Ok(record)
    }

    /// Retained normal-chat identity must agree with both the consumed record
    /// and the existing issuance journal. No current policy is inferred here.
    fn validate_record_bindings(&self, record: &PermitRecordV1) -> Result<(), PolicyError> {
        record.validate_receipt_bindings()?;
        if record.normal_chat_attempt_v2.is_some()
            || normal_chat_attempt_v2::is_v2_attempt_tool(&record.permit.binding.tool)
        {
            return self.validate_normal_chat_attempt_record_v2(record);
        }
        let Some(admission) = &record.retained_normal_chat_admission else {
            // Legacy records remain readable, never settlement/replay eligible.
            return if record.normal_chat_settlement.is_none() {
                Ok(())
            } else {
                Err(rejected(
                    &record.permit.permit_id,
                    PermitRejectionReasonV1::StateCorrupted,
                ))
            };
        };
        let corrupt = || {
            rejected(
                &record.permit.permit_id,
                PermitRejectionReasonV1::StateCorrupted,
            )
        };
        admission.validate_structure().map_err(|_| corrupt())?;
        let binding = &record.permit.binding;
        let attempt = &admission.attempt;
        let PermitStateV1::Consumed { consumed_at } = record.state else {
            return Err(corrupt());
        };
        if record.preflight_receipt.is_none()
            || record.permit.purpose != PermitPurposeV1::Effect
            || !is_closed_normal_chat_effect(&binding.tool, &binding.effect)
            || binding.run_id != attempt.run_id().map_err(|_| corrupt())?
            || binding.args_digest != admission.tool_arguments_digest
            || binding.budget.max_wall_time_ms > attempt.operation.budget.max_wall_time_ms
            || consumed_at < binding.issued_at
            || consumed_at < binding.not_before
            || consumed_at >= binding.expires_at
        {
            return Err(corrupt());
        }
        let parent = binding.parent_permit_id.as_ref().ok_or_else(corrupt)?;
        let state = self
            .read_normal_chat_family_state()
            .map_err(|_| corrupt())?;
        let family = state
            .families
            .get(&parent.to_string())
            .ok_or_else(corrupt)?;
        let reservation = family
            .attempts
            .get(&attempt.attempt_number)
            .ok_or_else(corrupt)?;
        if let Some(settlement) = &record.normal_chat_settlement {
            let outcome = record.outcome_receipt.as_ref().ok_or_else(corrupt)?;
            if settlement.outcome != *outcome
                || outcome.reported.state != ReportedEffectStateV1::Succeeded
                || outcome.reported.duration_ms > binding.budget.max_wall_time_ms
            {
                return Err(corrupt());
            }
            for descriptor in [&settlement.response, &settlement.observation] {
                descriptor.validate().map_err(|_| corrupt())?;
                if descriptor.media_type != "application/json"
                    || descriptor.encoding.is_some()
                    || descriptor.byte_length == 0
                {
                    return Err(corrupt());
                }
            }
            if settlement
                .response
                .byte_length
                .checked_add(settlement.observation.byte_length)
                .map_or(true, |bytes| bytes > binding.budget.max_artifact_bytes)
            {
                return Err(corrupt());
            }
        }
        if family.operation_digest != content_digest(&attempt.operation).map_err(|_| corrupt())?
            || family.max_attempts != attempt.operation.budget.max_attempts
            || reservation.attempt_id != attempt.attempt_id
            || reservation.permit_id != record.permit.permit_id
        {
            return Err(corrupt());
        }
        Ok(())
    }

    fn replace_record(
        &self,
        record: &PermitRecordV1,
        interrupt_after: Option<PermitTransitionStage>,
    ) -> Result<(), PolicyError> {
        self.validate_record_bindings(record)?;
        let bytes = jcs_canonical(record)?;
        if bytes.len() as u64 > MAX_PERMIT_RECORD_BYTES {
            return Err(PolicyError::BudgetOverrun(
                "permit record exceeds its byte limit".into(),
            ));
        }
        let (temp_name, mut file) = create_unique_temp(&self.root, ".permit.tmp")?;
        file.write_all(&bytes)?;
        if interrupt_after == Some(PermitTransitionStage::TempWrite) {
            return Err(PolicyError::InjectedInterruption(
                PermitTransitionStage::TempWrite,
            ));
        }
        file.sync_all()?;
        if interrupt_after == Some(PermitTransitionStage::TempFsync) {
            return Err(PolicyError::InjectedInterruption(
                PermitTransitionStage::TempFsync,
            ));
        }
        rustix::fs::renameat(
            self.root.as_fd(),
            &temp_name,
            self.root.as_fd(),
            state_name(&record.permit.permit_id)?,
        )
        .map_err(std::io::Error::from)?;
        if interrupt_after == Some(PermitTransitionStage::Rename) {
            return Err(PolicyError::InjectedInterruption(
                PermitTransitionStage::Rename,
            ));
        }
        self.root.sync_all()?;
        if interrupt_after == Some(PermitTransitionStage::DirectoryFsync) {
            return Err(PolicyError::InjectedInterruption(
                PermitTransitionStage::DirectoryFsync,
            ));
        }
        Ok(())
    }

    pub fn run_root_identity(&self) -> (u64, u64) {
        (self.run_root_device, self.run_root_inode)
    }

    pub fn permit_root_identity(&self) -> (u64, u64) {
        (self.permit_root_device, self.permit_root_inode)
    }
}

fn open_permit_child(run_root: &File) -> Result<File, PolicyError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match secure_open_at(run_root, "permits", flags, Mode::empty()) {
        Ok(fd) => Ok(File::from(fd)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match rustix::fs::mkdirat(
                run_root.as_fd(),
                "permits",
                Mode::RUSR | Mode::WUSR | Mode::XUSR,
            ) {
                Ok(()) => {}
                Err(error)
                    if std::io::Error::from(error).kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(std::io::Error::from(error).into()),
            }
            Ok(File::from(secure_open_at(
                run_root,
                "permits",
                flags,
                Mode::empty(),
            )?))
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn directory_identity(directory: &File) -> Result<(u64, u64, u32), PolicyError> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.mode() & 0o022 != 0 {
        return Err(PolicyError::UnsafePermitRoot(
            "permit directory must be a non-group/world-writable directory".into(),
        ));
    }
    Ok((metadata.dev(), metadata.ino(), metadata.uid()))
}

fn validate_dispatch(
    permit_id: &CurrentPermitId,
    record: &PermitRecordV1,
    dispatch: &PermitBindingV1,
    now: DateTime<Utc>,
) -> Result<(), PolicyError> {
    match record.state {
        PermitStateV1::Consumed { .. } => {
            return Err(rejected(
                permit_id,
                PermitRejectionReasonV1::AlreadyConsumed,
            ));
        }
        PermitStateV1::Revoked { .. } => {
            return Err(rejected(permit_id, PermitRejectionReasonV1::Revoked));
        }
        PermitStateV1::Issued => {}
    }
    let authorized = &record.permit.binding;
    if now < authorized.not_before {
        return Err(rejected(permit_id, PermitRejectionReasonV1::NotYetValid));
    }
    if now >= authorized.expires_at {
        return Err(rejected(permit_id, PermitRejectionReasonV1::Expired));
    }
    macro_rules! same {
        ($field:ident, $reason:ident) => {
            if dispatch.$field != authorized.$field {
                return Err(rejected(permit_id, PermitRejectionReasonV1::$reason));
            }
        };
    }
    same!(actor, WrongActor);
    same!(action_digest, WrongAction);
    if dispatch.effect != authorized.effect || dispatch.effect_digest != authorized.effect_digest {
        return Err(rejected(permit_id, PermitRejectionReasonV1::ChangedEffect));
    }
    if !dispatch.budget.is_within(&authorized.budget) {
        return Err(rejected(permit_id, PermitRejectionReasonV1::BudgetExceeded));
    }
    same!(parent_permit_id, WrongParent);
    same!(parent_operation_id, WrongParent);
    same!(policy_version, WrongPolicy);
    same!(run_id, WrongOperation);
    same!(step_id, WrongStep);
    same!(tool, WrongTool);
    same!(args_digest, WrongArguments);
    if dispatch.issued_at != authorized.issued_at
        || dispatch.not_before != authorized.not_before
        || dispatch.expires_at != authorized.expires_at
    {
        return Err(rejected(permit_id, PermitRejectionReasonV1::WrongAction));
    }
    Ok(())
}

fn derive_delegation_identity(
    parent: &ExecutionPermitV1,
    child_binding: &PermitBindingV1,
) -> Result<DelegationIdentityV1, PolicyError> {
    let parent_depth = parent
        .delegation_identity
        .as_ref()
        .map_or(0, |identity| identity.depth);
    let identity = DelegationIdentityV1 {
        actor: parent.binding.actor.clone(),
        delegate: child_binding.actor.clone(),
        audience: child_binding.tool.clone(),
        depth: parent_depth
            .checked_add(1)
            .ok_or_else(|| PolicyError::InvalidLease("delegation depth overflow".into()))?,
    };
    identity.validate()?;
    Ok(identity)
}

fn validate_parent_binding(
    child: &ExecutionPermitV1,
    parent: &PermitRecordV1,
    now: DateTime<Utc>,
) -> Result<(), PolicyError> {
    validate_parent_binding_with_normal_chat_family(child, parent, now, None)
}

fn validate_parent_binding_with_normal_chat_family(
    child: &ExecutionPermitV1,
    parent: &PermitRecordV1,
    now: DateTime<Utc>,
    normal_chat_family: Option<&NormalChatFamilyReservationV1>,
) -> Result<(), PolicyError> {
    validate_parent_permits(
        child,
        &parent.permit,
        matches!(parent.state, PermitStateV1::Issued),
        now,
        normal_chat_family,
    )
}

fn validate_parent_permits(
    child: &ExecutionPermitV1,
    parent: &ExecutionPermitV1,
    parent_is_active: bool,
    now: DateTime<Utc>,
    normal_chat_family: Option<&NormalChatFamilyReservationV1>,
) -> Result<(), PolicyError> {
    let child_id = &child.permit_id;
    let child_binding = &child.binding;
    let parent_binding = &parent.binding;
    let ceiling = parent
        .delegation_ceiling
        .as_ref()
        .ok_or_else(|| rejected(child_id, PermitRejectionReasonV1::WrongParent))?;
    let roots_subset = |child_roots: &[String], parent_roots: &[String]| {
        child_roots.iter().all(|root| parent_roots.contains(root))
    };
    let expected_identity = derive_delegation_identity(parent, child_binding)?;
    if !parent_is_active
        || parent.purpose != PermitPurposeV1::Control
        || child.delegation_identity.as_ref() != Some(&expected_identity)
        || now < parent_binding.not_before
        || now >= parent_binding.expires_at
        || now < ceiling.not_before
        || now >= ceiling.expires_at
        || child_binding.parent_permit_id.as_ref() != Some(&parent.permit_id)
        || child_binding.parent_operation_id.as_ref() != Some(&parent_binding.run_id)
        || child_binding.run_id != parent_binding.run_id
        || child_binding.run_id != ceiling.run_id
        || child_binding.actor != parent_binding.actor
        || child_binding.actor != ceiling.actor
        || child_binding.policy_version != parent_binding.policy_version
        || child_binding.policy_version != ceiling.policy_version
        || child_binding.not_before < parent_binding.not_before
        || child_binding.not_before < ceiling.not_before
        || child_binding.expires_at > parent_binding.expires_at
        || child_binding.expires_at > ceiling.expires_at
        || !child_binding.budget.is_within(&ceiling.budget)
    {
        return Err(rejected(child_id, PermitRejectionReasonV1::WrongParent));
    }
    match child.purpose {
        PermitPurposeV1::Effect => {
            let exact_action = ceiling.actions.iter().find(|action| {
                action.tool == child_binding.tool
                    && action.action_digest == child_binding.action_digest
                    && action.args_digest == child_binding.args_digest
            });
            let family_retry = normal_chat_family.is_some_and(|family| {
                family.parent_permit_id == parent.permit_id
                    && child_binding.tool == NORMAL_CHAT_LANE
                    && is_closed_normal_chat_effect(&child_binding.tool, &child_binding.effect)
            });
            let action = if let Some(action) = exact_action {
                Some(action)
            } else if family_retry {
                ceiling.actions.iter().find(|action| {
                    action.tool == NORMAL_CHAT_LANE
                        && action.effect == child_binding.effect
                        && action.effect_digest == child_binding.effect_digest
                })
            } else {
                None
            };
            let Some(action) = action else {
                return Err(rejected(child_id, PermitRejectionReasonV1::WrongAction));
            };
            if !matches!(ceiling.transition, DelegationTransitionV1::ControlToEffect)
                || child.delegation_ceiling.is_some()
                || !ceiling.audiences.contains(&child_binding.tool)
                || child_binding.effect.scope_name != action.effect.scope_name
                || child_binding.effect.network_allowed != action.effect.network_allowed
                || !roots_subset(&child_binding.effect.read_roots, &action.effect.read_roots)
                || !roots_subset(
                    &child_binding.effect.write_roots,
                    &action.effect.write_roots,
                )
                || child_binding.effect_digest != content_digest(&child_binding.effect)?
                || child.executable_authority != action.executable_authority
            {
                return Err(rejected(child_id, PermitRejectionReasonV1::WrongParent));
            }
        }
        PermitPurposeV1::Control => {
            let child_ceiling = child
                .delegation_ceiling
                .as_ref()
                .ok_or_else(|| rejected(child_id, PermitRejectionReasonV1::WrongParent))?;
            child_ceiling.validate()?;
            let actions_within_parent = child_ceiling.actions.iter().all(|child_action| {
                ceiling.actions.iter().any(|parent_action| {
                    child_action.tool == parent_action.tool
                        && child_action.action_digest == parent_action.action_digest
                        && child_action.args_digest == parent_action.args_digest
                        && child_action.effect == parent_action.effect
                        && child_action.effect_digest == parent_action.effect_digest
                        && child_action.executable_authority == parent_action.executable_authority
                })
            });
            let audiences_within_parent = child_ceiling.audiences.iter().all(|child_audience| {
                ceiling
                    .actions
                    .iter()
                    .any(|parent_action| parent_action.tool == *child_audience)
            });
            let strict_subset = child_ceiling.actions.len() < ceiling.actions.len()
                || child_ceiling.budget != ceiling.budget
                || child_ceiling.not_before > ceiling.not_before
                || child_ceiling.expires_at < ceiling.expires_at;
            if !matches!(ceiling.transition, DelegationTransitionV1::ControlToControl)
                || !ceiling.audiences.contains(&child_binding.tool)
                || child_ceiling.actor != child_binding.actor
                || child_ceiling.policy_version != child_binding.policy_version
                || child_ceiling.run_id != child_binding.run_id
                || child_ceiling.not_before < ceiling.not_before
                || child_ceiling.expires_at > ceiling.expires_at
                || !child_ceiling.budget.is_within(&ceiling.budget)
                || !actions_within_parent
                || !audiences_within_parent
                || !strict_subset
            {
                return Err(rejected(child_id, PermitRejectionReasonV1::WrongParent));
            }
        }
    }
    Ok(())
}

pub fn validate_delegation_evidence(
    parent: &PermitEvidenceV1,
    child: &PermitEvidenceV1,
    at: DateTime<Utc>,
) -> Result<(), PolicyError> {
    parent.validate()?;
    child.validate()?;
    let parent_permit = ExecutionPermitV1 {
        permit_id: parent.permit_id.clone(),
        binding: parent.binding.clone(),
        purpose: parent.purpose,
        delegation_ceiling: parent.delegation_ceiling.clone(),
        delegation_identity: parent.delegation_identity.clone(),
        executable_authority: parent.executable_authority.clone(),
    };
    let child_permit = ExecutionPermitV1 {
        permit_id: child.permit_id.clone(),
        binding: child.binding.clone(),
        purpose: child.purpose,
        delegation_ceiling: child.delegation_ceiling.clone(),
        delegation_identity: child.delegation_identity.clone(),
        executable_authority: child.executable_authority.clone(),
    };
    validate_parent_permits(
        &child_permit,
        &parent_permit,
        matches!(parent.state, PermitEvidenceStateV1::Issued),
        at,
        None,
    )
}

/// Validate one persisted attenuation edge without creating a second authority store.
/// The durable `DurablePermitStore::issue_effect` path derives and records the
/// proof under its lock, so callers cannot supply an alternate identity or depth.
pub fn validate_delegation_attenuation(
    parent: &PermitEvidenceV1,
    child: &PermitEvidenceV1,
    at: DateTime<Utc>,
) -> Result<(), PolicyError> {
    validate_delegation_evidence(parent, child, at)
}

fn rejected(permit_id: &CurrentPermitId, reason: PermitRejectionReasonV1) -> PolicyError {
    PolicyError::PermitRejected {
        permit_id: permit_id.clone(),
        reason,
    }
}

fn state_name(permit_id: &CurrentPermitId) -> Result<String, PolicyError> {
    Ok(format!("permit-{}.json", content_digest(permit_id)?.hex()))
}

fn create_unique_temp(root: &File, prefix: &str) -> Result<(String, File), PolicyError> {
    for _ in 0..1024 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!("{prefix}.{}.{}", std::process::id(), sequence);
        match secure_open_at(
            root,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => return Ok((name, File::from(fd))),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(PolicyError::PermitStateConflict)
}

#[cfg(target_os = "linux")]
fn secure_open_at(
    directory: &File,
    name: &str,
    flags: OFlags,
    mode: Mode,
) -> std::io::Result<std::os::fd::OwnedFd> {
    Ok(rustix::fs::openat2(
        directory.as_fd(),
        name,
        flags,
        mode,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?)
}

#[cfg(not(target_os = "linux"))]
fn secure_open_at(
    directory: &File,
    name: &str,
    flags: OFlags,
    mode: Mode,
) -> std::io::Result<std::os::fd::OwnedFd> {
    if name.contains('/') || name == "." || name == ".." {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "permit file name is not a single component",
        ));
    }
    Ok(rustix::fs::openat(
        directory.as_fd(),
        name,
        flags | OFlags::NOFOLLOW,
        mode,
    )?)
}

#[derive(Debug, Clone)]
pub struct Allowlist {
    pub allowed: BTreeSet<String>,
    pub max_arg_bytes: usize,
    pub policy_version: String,
}

impl Default for Allowlist {
    fn default() -> Self {
        Self {
            allowed: BTreeSet::from([
                "echo".into(),
                "time_now".into(),
                "repo_audit".into(),
                "shell".into(),
            ]),
            max_arg_bytes: 16 * 1024,
            policy_version: "m0-2".into(),
        }
    }
}

impl Allowlist {
    pub fn version(&self) -> &str {
        &self.policy_version
    }

    pub fn validate_policy_version(&self, submitted: &str) -> Result<(), PolicyError> {
        if submitted != self.policy_version {
            return Err(PolicyError::PolicyVersionMismatch {
                submitted: submitted.into(),
                active: self.policy_version.clone(),
            });
        }
        Ok(())
    }

    pub fn validate_phase_one_boundary(&self, spec: &RunSpecV1) -> Result<(), PolicyError> {
        self.validate_policy_version(&spec.policy_version)?;
        if spec.steps.iter().any(|step| {
            step.call
                .args
                .get("allow_network")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        }) {
            return Err(PolicyError::NetworkUnavailable);
        }
        Ok(())
    }

    pub fn authorize(
        &self,
        spec: &RunSpecV1,
        step_name: &str,
        call: &ToolCallSpecV1,
    ) -> Result<(), PolicyError> {
        self.validate_policy_version(&spec.policy_version)?;
        if !self.allowed.contains(&call.tool) {
            return Err(PolicyError::ToolNotAllowed(call.tool.clone()));
        }
        let arg_bytes = serde_json::to_vec(&call.args)
            .map_err(|error| ContractError::Malformed(format!("args: {error}")))?;
        if arg_bytes.len() > self.max_arg_bytes {
            return Err(PolicyError::ArgsTooLarge(
                arg_bytes.len(),
                self.max_arg_bytes,
            ));
        }
        if call.tool == "time_now" && call.frozen_clock.is_none() && spec.frozen_clock.is_none() {
            return Err(PolicyError::FrozenClockRequired(call.tool.clone()));
        }
        if call
            .args
            .get("allow_network")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Err(PolicyError::NetworkUnavailable);
        }
        let _ = step_name;
        Ok(())
    }
}

pub fn build_lineage(
    permit_id: &CurrentPermitId,
    policy_version: &str,
) -> Vec<AuthorityLineageEntryV1> {
    let principal = "recursive-agent".to_string();
    vec![
        AuthorityLineageEntryV1 {
            origin: LineageOrigin::Request,
            principal: principal.clone(),
            permit_id: None,
            policy_version: policy_version.to_string(),
        },
        AuthorityLineageEntryV1 {
            origin: LineageOrigin::Plan,
            principal: principal.clone(),
            permit_id: None,
            policy_version: policy_version.to_string(),
        },
        AuthorityLineageEntryV1 {
            origin: LineageOrigin::Policy,
            principal: principal.clone(),
            permit_id: Some(permit_id.clone()),
            policy_version: policy_version.to_string(),
        },
        AuthorityLineageEntryV1 {
            origin: LineageOrigin::Tool,
            principal: principal.clone(),
            permit_id: Some(permit_id.clone()),
            policy_version: policy_version.to_string(),
        },
        AuthorityLineageEntryV1 {
            origin: LineageOrigin::Effect,
            principal,
            permit_id: Some(permit_id.clone()),
            policy_version: policy_version.to_string(),
        },
    ]
}

pub fn assert_lineage_for_receipt(receipt: &ReceiptV1) -> Result<(), PolicyError> {
    receipt.validate_material().map_err(PolicyError::Contract)
}
