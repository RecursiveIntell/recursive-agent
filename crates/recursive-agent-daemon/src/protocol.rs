//! Bounded native IPC framing.
//!
//! Framing is deliberately separate from payload decoding so an untrusted
//! length prefix is admitted before any payload allocation or JSON parsing.

use recursive_agent_contracts::{
    parse_strict_json_value, CurrentPermitId, OperationEnvelopeV1,
    ProviderEgressOperationEnvelopeV3, StrictJsonError, ToolCallSpecV1,
};
use recursive_agent_policy::{
    ForgeApprovalRequestV1, ForgeApprovalWitnessV1, OperatorApprovalWitnessV1,
    PermitApprovalRequestV1, PermitBindingV1, ProductionApprovalWitnessV1, ReportedEffectOutcomeV1,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Native IPC request schema identifier.
pub const IPC_REQUEST_SCHEMA_V1: &str = "recursive-agent.ipc/request/v1";

/// Only protocol version admitted by this implementation.
pub const IPC_PROTOCOL_VERSION_V1: u16 = 1;

/// Bytes in the fixed-width big-endian frame-length prefix.
pub const FRAME_PREFIX_BYTES: usize = 4;

/// Maximum admitted payload bytes: base64 of the 1 MiB original operation
/// plus 64 KiB for the closed IPC envelope. Admission precedes allocation.
pub const MAX_FRAME_PAYLOAD_BYTES: usize =
    (recursive_agent_contracts::MAX_RUN_SPEC_INPUT_BYTES as usize).div_ceil(3) * 4 + (64 * 1024);

/// Hard per-connection budget of admitted request identifiers. Exceeding this
/// budget is a typed denial; it bounds per-client state before any dispatch.
/// See `ConnectionRequestIds::admit`.
pub const MAX_REQUEST_IDS_PER_CONNECTION: usize = 4096;

/// Typed failures emitted before a frame payload is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameDecodeError {
    /// The input does not yet contain the complete fixed-width prefix.
    IncompletePrefix {
        /// Prefix bytes currently available.
        received: usize,
    },
    /// The untrusted prefix exceeds the hard payload ceiling.
    DeclaredLengthTooLarge {
        /// Length declared by the untrusted prefix.
        declared: usize,
        /// Hard payload ceiling applied before payload access.
        max: usize,
    },
    /// Fewer payload bytes are available than the admitted prefix declares.
    TruncatedPayload {
        /// Length declared by the admitted prefix.
        declared: usize,
        /// Payload bytes currently available after the prefix.
        received: usize,
    },
    /// More payload bytes are present than the admitted prefix declares.
    TrailingBytes {
        /// Length declared by the admitted prefix.
        declared: usize,
        /// Bytes present after the exact declared payload.
        trailing: usize,
    },
}

/// Decode one bounded frame payload from exact input bytes.
///
/// This initial fail-closed surface recognizes only incomplete prefixes. The
/// next framing gate admits checked lengths before exposing payload bytes.
pub fn decode_frame_payload(input: &[u8]) -> Result<&[u8], FrameDecodeError> {
    if input.len() < FRAME_PREFIX_BYTES {
        return Err(FrameDecodeError::IncompletePrefix {
            received: input.len(),
        });
    }
    let declared = usize::try_from(u32::from_be_bytes([input[0], input[1], input[2], input[3]]))
        .map_err(|_| FrameDecodeError::DeclaredLengthTooLarge {
            declared: usize::MAX,
            max: MAX_FRAME_PAYLOAD_BYTES,
        })?;
    if declared > MAX_FRAME_PAYLOAD_BYTES {
        return Err(FrameDecodeError::DeclaredLengthTooLarge {
            declared,
            max: MAX_FRAME_PAYLOAD_BYTES,
        });
    }
    let received = input.len() - FRAME_PREFIX_BYTES;
    if received < declared {
        return Err(FrameDecodeError::TruncatedPayload { declared, received });
    }
    if received == declared {
        return Ok(&input[FRAME_PREFIX_BYTES..]);
    }
    Err(FrameDecodeError::TrailingBytes {
        declared,
        trailing: received - declared,
    })
}

/// Serde treats a missing `Option` field as `None`. The campaign settle verb is
/// closed and every key is required (explicit `null` where a value does not
/// apply), so an absent key must be a decode failure, not a silent `None`.
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Closed request envelope carried inside one admitted frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcRequestEnvelopeV1 {
    /// Exact wire schema identifier.
    pub schema: String,
    /// Wire protocol version selected by the client.
    pub protocol_version: u16,
    /// Client correlation identifier, scoped to one connection.
    pub request_id: String,
    /// Closed request body.
    pub request: IpcRequestV1,
}

/// Native requests exposed by the protocol while runtime dispatch is still
/// fenced behind later Phase 3 gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcRequestV1 {
    /// Version/availability probe that performs no runtime read or effect.
    Ping,
    /// Read ledger-derived status for an authoritative run identifier.
    Status {
        /// Authoritative run identifier.
        run_id: String,
    },
    /// Strictly verify the authoritative receipt/artifact chain for one run.
    /// The client supplies no verification facts; those are computed by the
    /// runtime owner after the request is admitted.
    Verify {
        /// Authoritative run identifier.
        run_id: String,
    },
    /// Request cancellation through the canonical runtime owner.
    Cancel {
        /// Authoritative run identifier.
        run_id: String,
    },
    /// Submit one canonical native V1 operation for execution.
    Submit {
        /// Complete canonical operation envelope.
        operation: Box<OperationEnvelopeV1>,
    },
    /// Consume one pre-issued policy-owned effect permit for the exact call.
    ///
    /// The daemon recomputes canonical action and argument digests from
    /// `call` before it asks the `DurablePermitStore` to consume the permit.
    /// The client cannot supply a policy decision, a consumed state, or receipt
    /// evidence.
    PermitConsume {
        /// Canonical pre-issued effect permit.
        permit_id: CurrentPermitId,
        /// Complete binding previously issued by the policy owner. The daemon
        /// reconstructs action and argument digests from `call` before use.
        binding: Box<PermitBindingV1>,
        /// Exact typed call that Ares is about to dispatch after authorization.
        call: ToolCallSpecV1,
    },
    /// Narrow verifier-bound issuance. Without an explicitly attached verifier
    /// the runtime rejects this before durable state is created.
    PermitIssue {
        request: PermitApprovalRequestV1,
        approval: OperatorApprovalWitnessV1,
    },
    /// Production-only per-call Ed25519 witness. The daemon verifies this
    /// closed witness with its explicitly injected public key, then derives
    /// the binding itself and durably issues one single-use permit.
    PermitIssueProduction {
        witness: Box<ProductionApprovalWitnessV1>,
    },
    /// Separate scoped protocol; never downgraded to legacy permit calls.
    ScopedPermitIssue {
        witness: Box<ProductionApprovalWitnessV1>,
        context: Box<recursive_agent_policy::ContextCallBindingV1>,
    },
    ScopedPermitConsume {
        permit: Box<recursive_agent_policy::ScopedExecutionPermitV1>,
        call: ToolCallSpecV1,
    },
    ScopedPermitReadback {
        permit: Box<recursive_agent_policy::ScopedExecutionPermitV1>,
    },
    ScopedPermitOutcomeRecord {
        permit: Box<recursive_agent_policy::ScopedExecutionPermitV1>,
        preflight_receipt_digest: recursive_agent_contracts::ContentDigest,
        reported: ReportedEffectOutcomeV1,
    },
    ContextAuthorityTransition {
        transition: Box<recursive_agent_policy::ContextTransitionRequestV1>,
    },
    ContextAuthorityReadback {
        incarnation: recursive_agent_contracts::ContentDigest,
        scope: recursive_agent_policy::ContextScopeV1,
    },
    ContextTransitionReadback {
        transition: Box<recursive_agent_policy::ContextTransitionRequestV1>,
    },
    /// Pure canonicalization for an Ares-owned random store nonce. This does
    /// not enroll a scope or authenticate an Ares store association.
    ContextStoreIdentity { nonce: [u8; 32] },
    /// Pure typed signing material. Only the enrolled controller can sign it;
    /// the separate production effect witness is still required at issuance.
    ContextCallPrepare {
        authority: Box<recursive_agent_policy::ContextAuthorityBindingV1>,
        witness: Box<ProductionApprovalWitnessV1>,
    },
    ContextTransitionPrepare {
        authority: Box<recursive_agent_policy::ContextAuthorityBindingV1>,
        transition_ref: String,
        action: recursive_agent_policy::ContextTransitionActionV1,
    },
    /// Record the bounded executor-reported outcome for one consumed preflight.
    PermitOutcomeRecord {
        /// Permit consumed by the paired preflight RPC.
        permit_id: CurrentPermitId,
        /// Digest returned by the paired daemon-owned preflight receipt.
        preflight_receipt_digest: recursive_agent_contracts::ContentDigest,
        /// Bounded result reported after Ares observes a local tool return,
        /// local error, or an ambiguous outcome.
        reported: ReportedEffectOutcomeV1,
    },
    /// Read-only exact-binding reconciliation. A consumed receipt is historical
    /// evidence, never permission to execute after a lost consumption ACK.
    PermitReadback {
        permit_id: CurrentPermitId,
        binding: Box<PermitBindingV1>,
        preflight_receipt_digest: Option<recursive_agent_contracts::ContentDigest>,
    },
    /// Submit one distinct closed V3 provider-egress operation. This variant is
    /// never decoded as or downgraded to the V1 operation family.
    SubmitProviderEgressV3 {
        /// Complete closed provider-egress operation envelope.
        operation: Box<ProviderEgressOperationEnvelopeV3>,
    },
    /// Durable, non-blocking start of one closed V3 provider-egress operation
    /// (Task 3.1). Returns once the run is durably accepted; the provider may
    /// still be in flight. Additive: the blocking submit above is unchanged.
    StartProviderEgressV3 {
        /// Complete closed provider-egress operation envelope.
        operation: Box<ProviderEgressOperationEnvelopeV3>,
    },
    /// Read a recorded provider response under fresh current authorization.
    /// A path handle or run id alone is never sufficient read authority.
    ReadRecordedProviderOutputV3 {
        /// Exact sealed operation that created the recorded response.
        operation: Box<ProviderEgressOperationEnvelopeV3>,
    },
    /// Opaque original operation bytes, encoded only for the JSON IPC carrier.
    /// The contracts owner selects V1 or V3 after strict admission.
    SubmitNativeRaw { operation_json_b64: String },
    /// Opt-in raw carrier: contracts select the operation family from original
    /// bytes. V1 retains synchronous submission; V3 uses the existing bounded
    /// provider-start owner. This carrier grants no additional authority.
    StartNativeRaw { operation_json_b64: String },
    /// Recorded V3 read using the same contracts-owned raw family admission.
    ReadRecordedProviderOutputNativeRaw { operation_json_b64: String },
    /// Verify one Forge witness with the daemon's enrolled Forge key, bind the
    /// enrolled filesystem effect, and issue the sole root permit. Refused
    /// unless the daemon was started with `--forge-enrollment-file`.
    ForgeApprovalIssue {
        witness: Box<ForgeApprovalWitnessV1>,
    },
    /// Read-only Forge permit state. Never grants dispatch or retry.
    ForgeApprovalReadback {
        permit_id: CurrentPermitId,
        request: Box<ForgeApprovalRequestV1>,
    },
    /// Execute one issued Forge permit exactly once inside the sandbox.
    ForgeExecute {
        permit_id: CurrentPermitId,
        request: Box<ForgeApprovalRequestV1>,
    },
    /// Idempotent full reservation of one physical inference attempt against
    /// the enrolled campaign bank. The caller supplies no permit id: the
    /// daemon derives the reservation key from the bound root, the software
    /// generation, the session and the idempotency `attempt_key`. Refused with
    /// `owner_not_configured` unless started with `--campaign-inference-context`.
    InferenceReserve {
        session_ref: String,
        attempt_key: String,
        software_generation: String,
        route_id: String,
        model: String,
        api_mode: String,
        request_digest: String,
        max_input_tokens: u64,
        max_output_tokens: u64,
    },
    /// Once-only begin for a reservation made by this daemon process. Returns
    /// the closed transport lease; a lost acknowledgement is never retriable.
    InferenceBegin {
        reservation_ref: String,
        request_digest: String,
    },
    /// Consume the live lease and record the single immutable outcome. For
    /// `observed` supply `response_digest` and both token counts; for
    /// `unknown` supply only `evidence_digest`.
    InferenceSettle {
        lease_ref: String,
        outcome: String,
        #[serde(deserialize_with = "required_nullable")]
        response_digest: Option<String>,
        #[serde(deserialize_with = "required_nullable")]
        evidence_digest: Option<String>,
        #[serde(deserialize_with = "required_nullable")]
        input_tokens: Option<u64>,
        #[serde(deserialize_with = "required_nullable")]
        output_tokens: Option<u64>,
    },
    /// Non-authorizing readback of one attempt. Never creates a ticket.
    InferenceReadback {
        session_ref: String,
        attempt_key: String,
        request_digest: String,
    },
}

/// Typed failures from exact frame and request-envelope decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcDecodeError {
    /// Framing failed before payload decoding.
    Frame(FrameDecodeError),
    /// A JSON object key was duplicated at any nesting depth.
    DuplicateKey,
    /// JSON shape, closed fields, or schema identifier was invalid.
    Malformed,
    /// The client requested a protocol version this daemon cannot serve.
    UnsupportedProtocolVersion {
        /// Version supplied by the client.
        received: u16,
        /// Version currently supported by the daemon.
        supported: u16,
    },
    /// A request identifier was already admitted on this connection.
    DuplicateRequestId {
        /// Reused request identifier.
        request_id: String,
    },
    /// The per-connection request-id budget was exhausted.
    RequestIdLimitExceeded {
        /// Hard per-connection budget that was exceeded.
        max: usize,
    },
}

impl From<FrameDecodeError> for IpcDecodeError {
    fn from(error: FrameDecodeError) -> Self {
        Self::Frame(error)
    }
}

/// Connection-local registry that prevents request identifier reuse and bounds
/// admitted identifiers to `MAX_REQUEST_IDS_PER_CONNECTION`.
#[derive(Debug, Default)]
pub struct ConnectionRequestIds {
    admitted: BTreeSet<String>,
}

impl ConnectionRequestIds {
    /// Create an empty per-connection registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit a request identifier once for this connection.
    ///
    /// Rejects a reused identifier with [`IpcDecodeError::DuplicateRequestId`]
    /// and an exhausted budget with [`IpcDecodeError::RequestIdLimitExceeded`].
    /// The budget is checked before insertion so an overflow cannot grow the
    /// set beyond the hard ceiling.
    pub fn admit(&mut self, request: &IpcRequestEnvelopeV1) -> Result<(), IpcDecodeError> {
        if self.admitted.contains(&request.request_id) {
            return Err(IpcDecodeError::DuplicateRequestId {
                request_id: request.request_id.clone(),
            });
        }
        if self.admitted.len() >= MAX_REQUEST_IDS_PER_CONNECTION {
            return Err(IpcDecodeError::RequestIdLimitExceeded {
                max: MAX_REQUEST_IDS_PER_CONNECTION,
            });
        }
        self.admitted.insert(request.request_id.clone());
        Ok(())
    }
}

/// Decode one exact framed request without invoking the runtime.
pub fn decode_request_frame(input: &[u8]) -> Result<IpcRequestEnvelopeV1, IpcDecodeError> {
    let payload = decode_frame_payload(input)?;
    let value = parse_strict_json_value(payload).map_err(|error| match error {
        StrictJsonError::DuplicateKey => IpcDecodeError::DuplicateKey,
        StrictJsonError::Malformed => IpcDecodeError::Malformed,
    })?;
    let request: IpcRequestEnvelopeV1 =
        serde_json::from_value(value).map_err(|_| IpcDecodeError::Malformed)?;
    if request.schema != IPC_REQUEST_SCHEMA_V1 {
        return Err(IpcDecodeError::Malformed);
    }
    if request.protocol_version != IPC_PROTOCOL_VERSION_V1 {
        return Err(IpcDecodeError::UnsupportedProtocolVersion {
            received: request.protocol_version,
            supported: IPC_PROTOCOL_VERSION_V1,
        });
    }
    Ok(request)
}
