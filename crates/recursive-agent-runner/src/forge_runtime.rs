//! Native Forge issue / readback / execute (R03 phase B2).
//!
//! A Forge-enrolled `RuntimeService` is a dedicated root: every other effect
//! entrypoint refuses while an enrollment is present, and Forge refuses while
//! any other authority is configured. The witness never owns filesystem roots;
//! they come only from the operator enrollment.
//!
//! Execute critical path (one attempt, never retried or reissued):
//!   1. recompute the closed call from the request and prove it is exactly
//!      the request bound by the stored permit (action + args digests);
//!   2. re-hash staged inputs against the request (consume nothing on drift);
//!   3. pin launcher/trampoline/executor and require byte-identical authority;
//!   4. consume with preflight under the permit-store lock;
//!   5. durably claim the sole launch;
//!   6. re-hash staged inputs again (drift now burns the permit, zero launch);
//!   7. launch once inside bwrap via `sandbox_engine::execute_forge`;
//!   8. record the bounded reported outcome against the preflight receipt.
//!
//! A crash after step 4 leaves the permit consumed with no outcome; readback
//! reports that as `TerminalUnknown` and never grants a retry.

use recursive_agent_contracts::{content_digest, CurrentPermitId, ToolCallSpecV1};
use recursive_agent_policy::{
    is_forge_execute_binding, DurablePermitStore, ExecutionPermitV1, ExternalPermitReadbackV1,
    ForgeApprovalRequestV1, ForgeApprovalVerifierV1, ForgeApprovalWitnessV1,
    ForgeEnrollmentEffectV1, PermitBindingV1, PermitOutcomeReceiptV1, PermitStateV1,
    ReportedEffectOutcomeV1, ReportedEffectStateV1, FORGE_APPROVAL_POLICY_VERSION_V1,
    FORGE_EXECUTE_TOOL,
};
use recursive_agent_sandbox::{EnforcementOutcome, SandboxResult, SandboxSpec};
use serde::Serialize;
use std::path::Path;

use super::{RuntimeService, RuntimeServiceError};
use crate::{forge_staging, sandbox_engine};

const MAX_EXECUTOR_ARGS: usize = 32;
const MAX_EXECUTOR_ARG_BYTES: usize = 4096;

/// Operator-owned startup enrollment for the dedicated Forge root.
#[derive(Clone)]
pub struct ForgeEnrollmentV1 {
    /// Daemon-held verifier for the independent Forge key domain.
    pub verifier: ForgeApprovalVerifierV1,
    /// Closed filesystem effect: toolchain + staged input (ro), scratch (rw).
    pub effect: ForgeEnrollmentEffectV1,
    /// Absolute path of the trusted executor (root-owned or read-only fs).
    pub executor_path: String,
    /// Fixed executor arguments. The runtime appends exactly the staged-input
    /// root and the scratch root; nothing from the witness reaches argv.
    pub executor_args: Vec<String>,
}

impl ForgeEnrollmentV1 {
    fn validate(&self, permit_root: &Path) -> Result<(), RuntimeServiceError> {
        self.effect.validate()?;
        forge_staging::validate_enrollment_roots(&self.effect).map_err(staging)?;
        let executor = Path::new(&self.executor_path);
        if !executor.is_absolute()
            || self.executor_args.len() > MAX_EXECUTOR_ARGS
            || self
                .executor_args
                .iter()
                .any(|arg| arg.len() > MAX_EXECUTOR_ARG_BYTES || arg.contains('\0'))
        {
            return Err(RuntimeServiceError::ForgeEnrollmentInvalid);
        }
        let permit_root = std::fs::canonicalize(permit_root)?;
        for root in [
            &self.effect.toolchain_root,
            &self.effect.staged_input_root,
            &self.effect.scratch_root,
        ] {
            let root = Path::new(root);
            // The executor must not live where a candidate can write, and the
            // permit store must not be reachable from any sandboxed root.
            if (root != Path::new(&self.effect.toolchain_root) && executor.starts_with(root))
                || permit_root.starts_with(root)
                || root.starts_with(&permit_root)
            {
                return Err(RuntimeServiceError::ForgeEnrollmentInvalid);
            }
        }
        Ok(())
    }

    fn sandbox_spec(&self, request: &ForgeApprovalRequestV1) -> SandboxSpec {
        let mut read_roots = vec![
            self.effect.toolchain_root.clone(),
            self.effect.staged_input_root.clone(),
        ];
        read_roots.sort();
        let mut args = self.executor_args.clone();
        args.push(self.effect.staged_input_root.clone());
        args.push(self.effect.scratch_root.clone());
        SandboxSpec {
            command: self.executor_path.clone(),
            args,
            allowed_read_paths: read_roots,
            allowed_write_paths: vec![self.effect.scratch_root.clone()],
            allow_network: false,
            timeout_ms: request.budget.max_wall_time_ms,
            max_output_bytes: request.budget.max_output_bytes,
        }
    }
}

/// Read-only Forge execution state derived from the durable permit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeExecutionStatusV1 {
    Issued,
    /// Consumed with no recorded outcome. Never grants retry or relaunch.
    TerminalUnknown,
    Settled,
    Revoked,
}

/// Readback of one Forge permit. Never grants dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForgeApprovalReadbackV1 {
    pub status: ForgeExecutionStatusV1,
    pub permit: ExternalPermitReadbackV1,
}

/// Bounded result of the single Forge launch attempt.
#[derive(Debug, Clone, Serialize)]
pub struct ForgeExecutionOutcomeV1 {
    pub permit_id: CurrentPermitId,
    pub outcome: PermitOutcomeReceiptV1,
    /// Present only when the sandbox returned a result.
    pub sandbox: Option<SandboxResult>,
}

/// Deterministic interleaving points for tests. Production uses the no-op.
pub(crate) trait ForgeExecutionHook {
    fn after_staged_validation(&self) {}
    fn after_launch_claim(&self) {}
}

struct NoopForgeHook;
impl ForgeExecutionHook for NoopForgeHook {}

fn staging(error: forge_staging::ForgeStagingError) -> RuntimeServiceError {
    RuntimeServiceError::ForgeStagedInputRejected(error.to_string())
}

fn sandbox_error(error: recursive_agent_sandbox::SandboxError) -> RuntimeServiceError {
    RuntimeServiceError::ForgeSandbox(error.to_string())
}

/// Prove `request` is exactly the request bound by `binding`. The args digest
/// covers the complete request, so equality is byte-for-byte identity.
fn require_request_binding(
    binding: &PermitBindingV1,
    request: &ForgeApprovalRequestV1,
) -> Result<ToolCallSpecV1, RuntimeServiceError> {
    let call = request.execute_call()?;
    if binding.tool != FORGE_EXECUTE_TOOL
        || binding.policy_version != FORGE_APPROVAL_POLICY_VERSION_V1
        || !is_forge_execute_binding(binding)
        || binding.parent_permit_id.is_some()
        || binding.parent_operation_id.is_some()
        || binding.effect.scope_name != format!("forge-approval:{}", request.request_id)
        || binding.action_digest != content_digest(&call)?
        || binding.args_digest != content_digest(&call.args)?
        || binding.budget != request.budget
    {
        return Err(RuntimeServiceError::ForgeRequestMismatch);
    }
    Ok(call)
}

fn reported_from_result(result: &SandboxResult) -> ReportedEffectOutcomeV1 {
    // R05: a scope not proven empty means a descendant may still be running,
    // so the effect is ambiguous; an OOM kill is never a success.
    if let Some(scope) = &result.enforcement.resource_scope {
        if !scope.emptiness_proven {
            return ReportedEffectOutcomeV1 {
                state: ReportedEffectStateV1::OutcomeAmbiguous,
                duration_ms: result.wall_time_ms,
                error_type: Some("resource_scope_not_proven_empty".into()),
            };
        }
        match scope.oom_kills {
            None => {
                return ReportedEffectOutcomeV1 {
                    state: ReportedEffectStateV1::OutcomeAmbiguous,
                    duration_ms: result.wall_time_ms,
                    error_type: Some("resource_scope_oom_unobserved".into()),
                }
            }
            Some(kills) if kills > 0 => {
                return ReportedEffectOutcomeV1 {
                    state: ReportedEffectStateV1::Failed,
                    duration_ms: result.wall_time_ms,
                    error_type: Some("oom_killed".into()),
                }
            }
            Some(_) => {}
        }
    }
    let succeeded = result.enforcement.outcome == EnforcementOutcome::Enforced
        && !result.timed_out
        && !result.authority_terminated
        && result.exit_code == Some(0)
        && !result.stdout_truncated
        && !result.stderr_truncated;
    let error_type = if succeeded {
        None
    } else if result.timed_out {
        Some("timed_out".to_owned())
    } else if result.authority_terminated {
        Some("authority_terminated".to_owned())
    } else if result.enforcement.outcome != EnforcementOutcome::Enforced {
        Some("enforcement_not_confirmed".to_owned())
    } else if result.stdout_truncated || result.stderr_truncated {
        Some("output_truncated".to_owned())
    } else {
        Some("executor_nonzero_exit".to_owned())
    };
    ReportedEffectOutcomeV1 {
        state: if succeeded {
            ReportedEffectStateV1::Succeeded
        } else {
            ReportedEffectStateV1::Failed
        },
        duration_ms: result.wall_time_ms,
        error_type,
    }
}

impl RuntimeService {
    /// Install the dedicated Forge enrollment. Refuses if any other effect
    /// authority is configured; once installed, all other effect entrypoints
    /// refuse (`require_open_execution` / `require_closed_command`).
    pub fn with_forge_enrollment(
        mut self,
        enrollment: ForgeEnrollmentV1,
    ) -> Result<Self, RuntimeServiceError> {
        if self.forge.is_some()
            || self.campaign.is_some()
            || self.allowance.is_some()
            || self.has_non_forge_authority()
        {
            return Err(RuntimeServiceError::ForgeEnrollmentConflict);
        }
        enrollment.validate(self.dependencies.output_root())?;
        self.forge = Some(enrollment);
        Ok(self)
    }

    pub(crate) fn has_non_forge_authority(&self) -> bool {
        self.closed_commands.is_some()
            || self.operator_approval_verifier.is_some()
            || self.production_approval_verifier.is_some()
            || self.context_authority.is_some()
    }

    fn require_forge(&self) -> Result<&ForgeEnrollmentV1, RuntimeServiceError> {
        let enrollment = self
            .forge
            .as_ref()
            .ok_or(RuntimeServiceError::ForgeDisabled)?;
        // Builders for other authorities are infallible; re-check exclusivity
        // at every Forge use so a later builder cannot widen this root.
        if self.campaign.is_some() || self.allowance.is_some() || self.has_non_forge_authority() {
            return Err(RuntimeServiceError::ForgeEnrollmentConflict);
        }
        Ok(enrollment)
    }

    fn forge_store(&self) -> Result<DurablePermitStore, RuntimeServiceError> {
        let root = std::fs::File::open(self.dependencies.output_root())?;
        Ok(DurablePermitStore::from_dir_fd(&root)?)
    }

    /// Verify a Forge witness, bind the enrolled effect, pin executable
    /// authority, and issue the sole root permit. Immediate readback must
    /// return `Issued` with the same identity.
    pub fn issue_forge_approval(
        &self,
        witness: &ForgeApprovalWitnessV1,
    ) -> Result<ExecutionPermitV1, RuntimeServiceError> {
        let enrollment = self.require_forge()?;
        let now = self.dependencies.clock().now();
        let verified = enrollment.verifier.verify_and_build_binding(witness, now)?;
        let enrolled = enrollment
            .verifier
            .bind_enrolled_effect(&verified, &enrollment.effect)?;
        forge_staging::validate_staged_inputs(&enrollment.effect, &witness.request)
            .map_err(staging)?;
        let spec = enrollment.sandbox_spec(&witness.request);
        let prepared = sandbox_engine::prepare_forge_authority(&spec).map_err(sandbox_error)?;
        let store = self.forge_store()?;
        let permit = store.issue_forge(&enrolled, prepared.executable_authority(), now)?;
        let record = store.state(&permit.permit_id)?;
        if record.permit != permit || record.state != PermitStateV1::Issued {
            return Err(RuntimeServiceError::ForgeReadbackMismatch);
        }
        Ok(permit)
    }

    /// Read-only Forge permit state. Never grants dispatch or retry.
    pub fn read_forge_approval(
        &self,
        permit_id: &CurrentPermitId,
        request: &ForgeApprovalRequestV1,
    ) -> Result<ForgeApprovalReadbackV1, RuntimeServiceError> {
        self.require_forge()?;
        let store = self.forge_store()?;
        let record = store.state(permit_id)?;
        require_request_binding(&record.permit.binding, request)?;
        let permit = store.read_external_permit(permit_id, &record.permit.binding, None)?;
        let status = match (&permit.state, &permit.outcome) {
            (PermitStateV1::Issued, _) => ForgeExecutionStatusV1::Issued,
            (PermitStateV1::Consumed { .. }, None) => ForgeExecutionStatusV1::TerminalUnknown,
            (PermitStateV1::Consumed { .. }, Some(_)) => ForgeExecutionStatusV1::Settled,
            (PermitStateV1::Revoked { .. }, _) => ForgeExecutionStatusV1::Revoked,
        };
        Ok(ForgeApprovalReadbackV1 { status, permit })
    }

    /// Execute one issued Forge permit exactly once.
    pub fn execute_forge(
        &self,
        permit_id: &CurrentPermitId,
        request: &ForgeApprovalRequestV1,
    ) -> Result<ForgeExecutionOutcomeV1, RuntimeServiceError> {
        self.execute_forge_with_hook(permit_id, request, &NoopForgeHook)
    }

    pub(crate) fn execute_forge_with_hook(
        &self,
        permit_id: &CurrentPermitId,
        request: &ForgeApprovalRequestV1,
        hook: &dyn ForgeExecutionHook,
    ) -> Result<ForgeExecutionOutcomeV1, RuntimeServiceError> {
        let enrollment = self.require_forge()?;
        let store = self.forge_store()?;
        let clock = || self.dependencies.clock().now();

        // 1. exact request identity against the stored permit.
        let record = store.state(permit_id)?;
        let binding = record.permit.binding.clone();
        let call = require_request_binding(&binding, request)?;
        // 2. staged bytes before any consumption.
        forge_staging::validate_staged_inputs(&enrollment.effect, request).map_err(staging)?;
        hook.after_staged_validation();
        // 3. pin executables; identical bytes or nothing is consumed.
        let spec = enrollment.sandbox_spec(request);
        let prepared = sandbox_engine::prepare_forge_authority(&spec).map_err(sandbox_error)?;
        if prepared.executable_authority() != record.permit.executable_authority {
            return Err(RuntimeServiceError::ForgeSandbox(
                "prepared executable bytes differ from issued authority".into(),
            ));
        }
        // 4. consume (single winner under the store lock).
        let preflight = store.consume_with_preflight(permit_id, &binding, clock)?;
        // 5. durable one-shot launch claim.
        let claim = store.claim_forge_launch(permit_id, &preflight.receipt_digest, clock)?;
        hook.after_launch_claim();

        let settle = |reported: ReportedEffectOutcomeV1| {
            store.record_reported_outcome(
                permit_id,
                &preflight.receipt_digest,
                reported,
                self.dependencies.clock().now(),
            )
        };

        // 6. post-claim staged recheck: drift burns the permit, zero launch.
        if let Err(error) = forge_staging::validate_staged_inputs(&enrollment.effect, request) {
            let outcome = settle(ReportedEffectOutcomeV1 {
                state: ReportedEffectStateV1::Failed,
                duration_ms: 0,
                error_type: Some("staged_input_changed_before_launch".into()),
            })?;
            return Err(RuntimeServiceError::ForgeStagedInputChanged {
                detail: error.to_string(),
                outcome: Box::new(outcome),
            });
        }

        // 7. single launch.
        let token = sandbox_engine::DispatchToken::from_forge_claim(
            preflight.evidence.clone(),
            store.clone(),
            claim,
        )
        .map_err(sandbox_error)?;
        let launched = sandbox_engine::execute_forge(&spec, &call, token, prepared);

        // 8. bounded reported outcome; a sandbox error is ambiguous because the
        // child may have started.
        let (reported, sandbox) = match launched {
            Ok(result) => (reported_from_result(&result), Some(result)),
            Err(error) if refused_before_launch(&error) => (
                ReportedEffectOutcomeV1 {
                    state: ReportedEffectStateV1::Failed,
                    duration_ms: 0,
                    error_type: Some("resource_scope_unverified_before_launch".into()),
                },
                None,
            ),
            Err(error) => (
                ReportedEffectOutcomeV1 {
                    state: ReportedEffectStateV1::OutcomeAmbiguous,
                    duration_ms: 0,
                    error_type: Some(format!("sandbox_error:{}", sandbox_error_kind(&error))),
                },
                None,
            ),
        };
        let outcome = settle(reported)?;
        Ok(ForgeExecutionOutcomeV1 {
            permit_id: permit_id.clone(),
            outcome,
            sandbox,
        })
    }
}

/// The in-scope reporter refused before bwrap ran (limits differed from the
/// expected values) and the scope was proven empty: no payload ever started.
fn refused_before_launch(error: &recursive_agent_sandbox::SandboxError) -> bool {
    use recursive_agent_sandbox::{SandboxError, SandboxFailureReason};
    matches!(error, SandboxError::SetupFailed { enforcement }
        if enforcement.reason_code == Some(SandboxFailureReason::ResourceScopeUnverified)
            && enforcement
                .resource_scope
                .as_ref()
                .is_some_and(|scope| !scope.limits_verified && scope.emptiness_proven))
}

fn sandbox_error_kind(error: &recursive_agent_sandbox::SandboxError) -> &'static str {
    use recursive_agent_sandbox::SandboxError;
    match error {
        SandboxError::AuthorizationDenied(_) => "authorization_denied",
        SandboxError::NetworkForbidden => "network_forbidden",
        _ => "other",
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        Clock, RuntimeDependencies, RuntimeLedgerDependencyV1, RuntimePolicyDependencyV1,
        RuntimeProviderDependencyV1, RuntimeSandboxDependencyV1, RuntimeStoreDependencyV1,
    };
    use chrono::{DateTime, Duration as ChronoDuration, Utc};
    use ed25519_dalek::Signer;
    use llm_tool_runtime::{ToolRegistry, ToolRuntime};
    use recursive_agent_contracts::ContentDigest;
    use recursive_agent_policy::{
        forge_approval_signing_bytes, ForgeApprovalMethodV1, PermitBudgetV1,
        FORGE_APPROVAL_REQUEST_SCHEMA_V1,
    };
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const KEY_ID: &str = "forge-runtime-test-key";
    const MARKER: &str = "launch-marker";

    /// Wall clock plus a test-controlled offset (seconds).
    struct OffsetClock(AtomicI64);
    impl Clock for OffsetClock {
        fn now(&self) -> DateTime<Utc> {
            Utc::now() + ChronoDuration::seconds(self.0.load(Ordering::SeqCst))
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        permits: std::path::PathBuf,
        enrollment: ForgeEnrollmentV1,
        clock: Arc<OffsetClock>,
        signing_key: ed25519_dalek::SigningKey,
    }

    impl Fixture {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tempfile::tempdir()?;
            let root = std::fs::canonicalize(dir.path())?;
            for name in ["permits", "toolchain", "stage", "scratch"] {
                std::fs::create_dir(root.join(name))?;
            }
            std::fs::write(root.join("stage/candidate.patch"), b"candidate bytes")?;
            let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11_u8; 32]);
            let verifier = ForgeApprovalVerifierV1::from_public_key_bytes(
                KEY_ID.into(),
                signing_key.verifying_key().to_bytes(),
            )?;
            let path = |name: &str| root.join(name).display().to_string();
            let enrollment = ForgeEnrollmentV1 {
                verifier,
                effect: ForgeEnrollmentEffectV1 {
                    toolchain_root: path("toolchain"),
                    staged_input_root: path("stage"),
                    scratch_root: path("scratch"),
                },
                executor_path: "/usr/bin/bash".into(),
                executor_args: vec![
                    "-c".into(),
                    format!("printf x >> \"$2/{MARKER}\""),
                    "forge-executor".into(),
                ],
            };
            Ok(Self {
                permits: root.join("permits"),
                _dir: dir,
                enrollment,
                clock: Arc::new(OffsetClock(AtomicI64::new(0))),
                signing_key,
            })
        }

        fn service(&self) -> Result<RuntimeService, Box<dyn std::error::Error>> {
            let dependencies = RuntimeDependencies::builder()
                .policy(RuntimePolicyDependencyV1::Native)
                .sandbox(RuntimeSandboxDependencyV1::Native)
                .tool_runtime(Arc::new(ToolRuntime::new(ToolRegistry::new())))
                .provider(RuntimeProviderDependencyV1::Disabled)
                .ledger(RuntimeLedgerDependencyV1::Native)
                .clock(self.clock.clone())
                .store(RuntimeStoreDependencyV1::Native)
                .output_root(&self.permits)
                .build()?;
            Ok(RuntimeService::new(dependencies).with_forge_enrollment(self.enrollment.clone())?)
        }

        fn request(&self) -> Result<ForgeApprovalRequestV1, Box<dyn std::error::Error>> {
            let (input_digest, artifact_digests) =
                forge_staging::forge_staged_input_digests(&self.enrollment.effect)?;
            let now = self.clock.now();
            let digest = |value: &str| ContentDigest::compute(value.as_bytes());
            Ok(ForgeApprovalRequestV1 {
                schema: FORGE_APPROVAL_REQUEST_SCHEMA_V1.into(),
                request_id: "forge-runtime-request".into(),
                mission_id: "forge-runtime-mission".into(),
                task_id: "forge-runtime-task".into(),
                source_snapshot_digest: digest("source"),
                policy_version: "policy-test".into(),
                policy_digest: digest("policy"),
                case_id: "case-test".into(),
                plan_id: "plan-test".into(),
                target_id: "target-test".into(),
                scope: "unit".into(),
                method: ForgeApprovalMethodV1::PairedPatch,
                promotion_class: "development".into(),
                candidate_digest: artifact_digests[0].clone(),
                input_digest,
                artifact_digests,
                intent_digest: digest("intent"),
                budget: PermitBudgetV1 {
                    max_wall_time_ms: 20_000,
                    max_output_bytes: 4096,
                    max_artifact_bytes: 4096,
                },
                issued_at: now,
                not_before: now,
                expires_at: now + ChronoDuration::minutes(2),
            })
        }

        fn witness_with(
            &self,
            request: &ForgeApprovalRequestV1,
            key: &ed25519_dalek::SigningKey,
        ) -> Result<ForgeApprovalWitnessV1, Box<dyn std::error::Error>> {
            let signature = key.sign(&forge_approval_signing_bytes(request, KEY_ID)?);
            Ok(ForgeApprovalWitnessV1 {
                request: request.clone(),
                key_id: KEY_ID.into(),
                signature: signature.to_bytes().to_vec(),
            })
        }

        fn witness(
            &self,
            request: &ForgeApprovalRequestV1,
        ) -> Result<ForgeApprovalWitnessV1, Box<dyn std::error::Error>> {
            self.witness_with(request, &self.signing_key)
        }

        fn launches(&self) -> usize {
            std::fs::read(Path::new(&self.enrollment.effect.scratch_root).join(MARKER))
                .map(|bytes| bytes.len())
                .unwrap_or(0)
        }

        fn stage_file(&self) -> std::path::PathBuf {
            Path::new(&self.enrollment.effect.staged_input_root).join("candidate.patch")
        }
    }

    #[test]
    fn signed_request_issues_reads_back_and_launches_exactly_once() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Issued
        );
        let outcome = service.execute_forge(&permit.permit_id, &request)?;
        assert_eq!(
            outcome.outcome.reported.state,
            ReportedEffectStateV1::Succeeded
        );
        assert_eq!(fixture.launches(), 1);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Settled
        );
        // Duplicate execute is refused and does not relaunch.
        assert!(service.execute_forge(&permit.permit_id, &request).is_err());
        assert_eq!(fixture.launches(), 1);
        Ok(())
    }

    /// Run one Forge launch whose executor is `bash -c <script> forge-executor
    /// <stage> <scratch>`. Returns the outcome and the scratch dir.
    fn run_forge_script(
        script: &str,
    ) -> Result<(ForgeExecutionOutcomeV1, std::path::PathBuf, Fixture), Box<dyn std::error::Error>>
    {
        let mut fixture = Fixture::new()?;
        fixture.enrollment.executor_args =
            vec!["-c".into(), script.into(), "forge-executor".into()];
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        let outcome = service.execute_forge(&permit.permit_id, &request)?;
        let scratch = Path::new(&fixture.enrollment.effect.scratch_root).to_path_buf();
        Ok((outcome, scratch, fixture))
    }

    /// The host's system Python, resolved the same way the canonical
    /// containment tests do. The probes need only the stdlib (any Python 3),
    /// and hosted runners ship a different minor version under /usr/bin.
    fn system_python() -> Result<String, Box<dyn std::error::Error>> {
        let path = std::fs::canonicalize("/usr/bin/python3")?;
        Ok(path
            .to_str()
            .ok_or("canonical system Python path is not UTF-8")?
            .to_owned())
    }

    fn scope_of(
        outcome: &ForgeExecutionOutcomeV1,
    ) -> Result<recursive_agent_sandbox::ResourceScopeEvidenceV1, Box<dyn std::error::Error>> {
        Ok(outcome
            .sandbox
            .as_ref()
            .ok_or("no sandbox result")?
            .enforcement
            .resource_scope
            .clone()
            .ok_or("Forge launch carried no resource scope evidence")?)
    }

    /// R05 outcome mapping: an unproven-empty scope is ambiguous and an OOM kill
    /// is a failure, even when the payload's exit code is 0.
    #[test]
    fn scope_evidence_overrides_success_in_outcome_mapping() -> TestResult {
        let (outcome, _scratch, _fixture) = run_forge_script("exit 0")?;
        let mut result = outcome.sandbox.clone().ok_or("no sandbox result")?;
        assert_eq!(
            reported_from_result(&result).state,
            ReportedEffectStateV1::Succeeded
        );
        let scope = result
            .enforcement
            .resource_scope
            .as_mut()
            .ok_or("no resource scope evidence")?;
        scope.emptiness_proven = false;
        let ambiguous = reported_from_result(&result);
        assert_eq!(ambiguous.state, ReportedEffectStateV1::OutcomeAmbiguous);
        let scope = result
            .enforcement
            .resource_scope
            .as_mut()
            .ok_or("no resource scope evidence")?;
        scope.emptiness_proven = true;
        scope.oom_kills = Some(1);
        let failed = reported_from_result(&result);
        assert_eq!(failed.state, ReportedEffectStateV1::Failed);
        assert_eq!(failed.error_type.as_deref(), Some("oom_killed"));
        let scope = result
            .enforcement
            .resource_scope
            .as_mut()
            .ok_or("no resource scope evidence")?;
        scope.oom_kills = None;
        let unobserved = reported_from_result(&result);
        assert_eq!(unobserved.state, ReportedEffectStateV1::OutcomeAmbiguous);
        assert_eq!(
            unobserved.error_type.as_deref(),
            Some("resource_scope_oom_unobserved")
        );
        Ok(())
    }

    /// Only a setup failure that is provably pre-launch (limits not verified
    /// AND scope proven empty AND the unverified reason) maps to "refused
    /// before launch"; every other combination stays ambiguous.
    #[test]
    fn only_unverified_empty_scope_setup_failure_counts_as_refused_before_launch() -> TestResult {
        use recursive_agent_sandbox::{SandboxError, SandboxFailureReason};
        let (outcome, _scratch, _fixture) = run_forge_script("exit 0")?;
        let base = outcome.sandbox.ok_or("no sandbox result")?.enforcement;
        let case = |reason: SandboxFailureReason, verified: bool, empty: bool| {
            let mut record = base.clone();
            record.reason_code = Some(reason);
            if let Some(scope) = record.resource_scope.as_mut() {
                scope.limits_verified = verified;
                scope.emptiness_proven = empty;
            }
            refused_before_launch(&SandboxError::SetupFailed {
                enforcement: Box::new(record),
            })
        };
        use SandboxFailureReason::{LauncherSetupFailed, ResourceScopeUnverified};
        assert!(case(ResourceScopeUnverified, false, true));
        assert!(
            !case(ResourceScopeUnverified, true, true),
            "verified limits"
        );
        assert!(
            !case(ResourceScopeUnverified, false, false),
            "scope not proven empty"
        );
        assert!(
            !case(LauncherSetupFailed, false, true),
            "other setup failure"
        );
        let mut no_scope = base.clone();
        no_scope.reason_code = Some(ResourceScopeUnverified);
        no_scope.resource_scope = None;
        assert!(!refused_before_launch(&SandboxError::SetupFailed {
            enforcement: Box::new(no_scope),
        }));
        Ok(())
    }

    /// R05 claim 2: limits that differ from the expected values refuse inside
    /// the scope before bwrap runs. The payload marker stays absent, the scope
    /// is proven empty, and the outcome is a failure, never success.
    #[test]
    fn forge_scope_limit_mismatch_refuses_before_payload() -> TestResult {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                sandbox_engine::override_forge_expected_pids_for_test(None);
            }
        }
        let _reset = Reset;
        sandbox_engine::override_forge_expected_pids_for_test(Some(
            sandbox_engine::FORGE_PIDS_MAX + 1,
        ));
        let (outcome, _scratch, fixture) = run_forge_script("printf x >> \"$2/launch-marker\"")?;
        assert_eq!(fixture.launches(), 0, "payload ran with unverified limits");
        assert_eq!(
            outcome.outcome.reported.state,
            ReportedEffectStateV1::Failed
        );
        assert_eq!(
            outcome.outcome.reported.error_type.as_deref(),
            Some("resource_scope_unverified_before_launch")
        );
        Ok(())
    }

    /// R05: every Forge launch runs inside a runner-owned scope whose limits
    /// are read back from the scope's own cgroup, bound into the record, and
    /// the scope is proven empty afterwards. /tmp is a sized tmpfs.
    #[test]
    fn forge_launch_runs_inside_verified_resource_scope() -> TestResult {
        let (outcome, _scratch, _fixture) = run_forge_script("printf x >> \"$2/launch-marker\"")?;
        let sandbox = outcome.sandbox.as_ref().ok_or("no sandbox result")?;
        assert_eq!(
            outcome.outcome.reported.state,
            ReportedEffectStateV1::Succeeded,
            "stderr={}",
            sandbox.stderr
        );
        assert_eq!(sandbox.enforcement.outcome, EnforcementOutcome::Enforced);
        let scope = scope_of(&outcome)?;
        assert_eq!(scope.mechanism, "systemd_user_scope_v1");
        assert!(scope.limits_verified, "{scope:?}");
        assert!(scope.emptiness_proven, "{scope:?}");
        assert_eq!(scope.memory_swap_max_bytes, 0);
        assert!(scope
            .cgroup_path
            .ends_with(&format!("app.slice/{}.scope", scope.unit)));
        assert_eq!(scope.oom_kills, Some(0));
        assert!(scope.pids_peak.is_some_and(|peak| peak >= 1));
        let cg = Path::new("/sys/fs/cgroup").join(scope.cgroup_path.trim_start_matches('/'));
        assert!(
            !cg.exists(),
            "scope cgroup survived the launch: {}",
            cg.display()
        );
        let argv = &sandbox.enforcement.launcher_argv;
        assert!(argv
            .windows(3)
            .any(|w| w[0] == "--size" && w[2] == "--tmpfs"));
        assert!(sandbox
            .enforcement
            .trusted_executables
            .iter()
            .any(|e| e.role == "resource_scope_launcher" && e.path == "/usr/bin/systemd-run"));
        Ok(())
    }

    /// Fork exhaustion is bounded by TasksMax: the payload cannot hold more
    /// tasks than the scope allows. Plain `sleep` children are counted from the
    /// payload's own side (bash cannot fork once the limit is hit).
    #[test]
    fn forge_scope_bounds_task_count() -> TestResult {
        // Built with explicit "\n" + spaces: Rust `\` line continuation would
        // strip the indentation Python needs.
        let program = concat!(
            "import os,signal,sys,time\n",
            "kids=[]\n",
            "try:\n",
            "    for _ in range(400):\n",
            "        p=os.fork()\n",
            "        if p==0:\n",
            "            time.sleep(5)\n",
            "            os._exit(0)\n",
            "        kids.append(p)\n",
            "except OSError:\n",
            "    pass\n",
            "open(sys.argv[1]+'/forked','w').write(str(len(kids)))\n",
            "for k in kids:\n",
            "    os.kill(k,signal.SIGKILL)\n",
        );
        let (outcome, scratch, _fixture) =
            run_forge_script(&format!("{} -c \"{program}\" \"$2\"", system_python()?))?;
        let forked: u64 = std::fs::read_to_string(scratch.join("forked"))?
            .trim()
            .parse()?;
        let scope = scope_of(&outcome)?;
        assert!(forked < 400, "fork bomb not bounded: forked={forked}");
        assert!(
            forked < scope.pids_max,
            "forked={forked} pids_max={}",
            scope.pids_max
        );
        assert!(
            scope.pids_peak.is_some_and(|peak| peak <= scope.pids_max),
            "{scope:?}"
        );
        assert!(scope.emptiness_proven);
        Ok(())
    }

    /// Writing past the scratch tmpfs size fails with ENOSPC inside the payload.
    #[test]
    fn forge_scope_bounds_tmp_scratch() -> TestResult {
        let (outcome, scratch, _fixture) = run_forge_script(
            "if /usr/bin/dd if=/dev/zero of=/tmp/fill bs=1M count=600 2>\"$2/dd.err\"; \
             then echo wrote-all > \"$2/tmpfs\"; \
             elif grep -q 'No space left' \"$2/dd.err\"; then echo enospc > \"$2/tmpfs\"; \
             else echo other-failure > \"$2/tmpfs\"; fi; \
             echo $(( $(stat -c %s /tmp/fill) / 1048576 )) >> \"$2/tmpfs\"",
        )?;
        let report = std::fs::read_to_string(scratch.join("tmpfs"))?;
        let scope = scope_of(&outcome)?;
        let mib: u64 = report
            .lines()
            .nth(1)
            .ok_or("no size line")?
            .trim()
            .parse()?;
        assert!(report.starts_with("enospc"), "{report}");
        assert!(mib <= scope.scratch_tmpfs_bytes / 1_048_576, "{report}");
        Ok(())
    }

    /// A setsid + double-fork escapee does not outlive the launch: the scope is
    /// the kill domain and is proven empty before the outcome is reported.
    #[test]
    fn forge_scope_kills_setsid_escapee() -> TestResult {
        let (outcome, scratch, _fixture) = run_forge_script(
            "/usr/bin/setsid /usr/bin/bash -c '/usr/bin/sleep 60 & echo $! > \"$1/escapee\"' \
             _ \"$2\"; /usr/bin/sleep 0.2; exit 0",
        )?;
        let scope = scope_of(&outcome)?;
        assert!(scratch.join("escapee").exists(), "escapee never started");
        assert!(scope.emptiness_proven, "{scope:?}");
        let cg = Path::new("/sys/fs/cgroup").join(scope.cgroup_path.trim_start_matches('/'));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while cg.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!cg.exists(), "escapee scope still present");
        Ok(())
    }

    /// Memory past MemoryMax is OOM-killed inside the scope and is never
    /// reported as success. Bounded to the fixed 2 GiB ceiling (no swap).
    #[test]
    #[ignore = "allocates up to the 2 GiB Forge ceiling; run explicitly"]
    fn forge_scope_oom_kill_is_never_success() -> TestResult {
        let (outcome, _scratch, _fixture) = run_forge_script(&format!(
            "{} -c 'b=[]\nwhile True: b.append(bytearray(64<<20))'",
            system_python()?
        ))?;
        let scope = scope_of(&outcome)?;
        assert!(scope.oom_kills.is_some_and(|kills| kills >= 1), "{scope:?}");
        // The scope's own ceiling, not a host-wide OOM, stopped the payload.
        assert!(
            scope
                .memory_peak_bytes
                .is_some_and(|peak| peak <= scope.memory_max_bytes),
            "{scope:?}"
        );
        assert_ne!(
            outcome.outcome.reported.state,
            ReportedEffectStateV1::Succeeded
        );
        assert_eq!(
            outcome.outcome.reported.error_type.as_deref(),
            Some("oom_killed")
        );
        assert!(scope.emptiness_proven);
        Ok(())
    }

    /// CPUQuota is enforced, not only configured. Four busy workers for ~2 s
    /// would consume ~4 CPU-seconds per wall second unthrottled on a host with
    /// at least 4 cores; inside the scope the children's total CPU time per
    /// wall second must stay at or under the fixed 200% quota (+10% slack).
    #[test]
    #[ignore = "burns ~4 CPU-seconds and is load-sensitive; run explicitly"]
    fn forge_scope_throttles_cpu_to_quota() -> TestResult {
        let program = concat!(
            "import os,sys,time\n",
            "t0=time.monotonic()\n",
            "kids=[]\n",
            "for _ in range(4):\n",
            "    p=os.fork()\n",
            "    if p==0:\n",
            "        end=time.monotonic()+2.0\n",
            "        while time.monotonic()<end: pass\n",
            "        os._exit(0)\n",
            "    kids.append(p)\n",
            "for k in kids: os.waitpid(k,0)\n",
            "wall=time.monotonic()-t0\n",
            "t=os.times()\n",
            "open(sys.argv[1]+'/cpu','w').write('%f %f' % (t.children_user+t.children_system, wall))\n",
        );
        let (outcome, scratch, _fixture) =
            run_forge_script(&format!("{} -c \"{program}\" \"$2\"", system_python()?))?;
        let scope = scope_of(&outcome)?;
        assert!(scope.limits_verified, "{scope:?}");
        assert_eq!(scope.cpu_max, "200000 100000");
        let report = std::fs::read_to_string(scratch.join("cpu"))?;
        let mut fields = report.split_whitespace().map(str::parse::<f64>);
        let (Some(Ok(cpu)), Some(Ok(wall))) = (fields.next(), fields.next()) else {
            return Err(format!("malformed cpu report: {report:?}").into());
        };
        let ratio = cpu / wall;
        assert!(wall >= 1.9, "workers did not run: wall={wall}");
        assert!(
            ratio <= 2.2,
            "CPU quota not enforced: ratio={ratio} cpu={cpu} wall={wall}"
        );
        assert!(ratio >= 1.0, "workers barely ran: ratio={ratio}");
        assert!(scope.emptiness_proven);
        Ok(())
    }

    /// No reachable user manager: refuse before consumption, zero launch, and
    /// the permit stays issued (no silent fallback to an unscoped bwrap).
    #[test]
    fn forge_without_user_manager_refuses_before_consumption() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        let missing = Path::new(&fixture.enrollment.effect.scratch_root)
            .join("no-user-manager")
            .display()
            .to_string();
        sandbox_engine::override_forge_runtime_dir_for_test(Some(missing));
        let result = service.execute_forge(&permit.permit_id, &request);
        sandbox_engine::override_forge_runtime_dir_for_test(None);
        assert!(
            result.is_err(),
            "launch without a user manager was not refused"
        );
        assert_eq!(fixture.launches(), 0);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Issued
        );
        Ok(())
    }

    /// E-2 witness through the real bwrap launch: a Forge launch gets a
    /// working `/proc/self/exe`, sees only its own PID namespace, cannot see
    /// the host test process, and cannot write `/proc/sys`.
    #[test]
    fn forge_launch_gets_private_procfs_only() -> TestResult {
        let mut fixture = Fixture::new()?;
        let host_pid = std::process::id();
        let python = system_python()?;
        fixture.enrollment.executor_args = vec![
            "-c".into(),
            format!(
                "exe=$(readlink /proc/self/exe) || exe=none\n\
                 n=0; for d in /proc/[0-9]*; do [ -e \"$d\" ] && n=$((n+1)); done\n\
                 if {{ echo x > /proc/sys/kernel/hostname; }} 2>/dev/null; then w=writable; else w=denied; fi\n\
                 if [ -e /proc/{host_pid} ]; then h=visible; else h=hidden; fi\n\
                 netns=$(readlink /proc/self/ns/net)\n\
                 {python} -c \"import os,sys;s='fds='+' '.join(str(n) for n in range(3,1024) if os.path.exists(f'/proc/self/fd/{{n}}'));open(sys.argv[1],'w').write(s)\" \"$2/fd-probe\"\n\
                 u=$(($(wc -l < /proc/net/unix) - 1)); r=$(($(wc -l < /proc/net/route) - 1))\n\
                 printf 'exe=%s\\npids=%s\\nsys=%s\\nhost=%s\\nnetns=%s\\nunix=%s\\nroute=%s\\n' \"$exe\" \"$n\" \"$w\" \"$h\" \"$netns\" \"$u\" \"$r\" > \"$2/procfs-probe\""
            ),
            "forge-executor".into(),
        ];
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        let outcome = service.execute_forge(&permit.permit_id, &request)?;
        let sandbox = outcome.sandbox.as_ref().ok_or("no sandbox result")?;
        assert_eq!(
            outcome.outcome.reported.state,
            ReportedEffectStateV1::Succeeded,
            "stderr={}",
            sandbox.stderr
        );
        let argv = &sandbox.enforcement.launcher_argv;
        assert!(argv.windows(2).any(|w| w[0] == "--proc" && w[1] == "/proc"));
        assert!(!argv.windows(2).any(|w| w[0] == "--dir" && w[1] == "/proc"));
        let probe = std::fs::read_to_string(
            Path::new(&fixture.enrollment.effect.scratch_root).join("procfs-probe"),
        )?;
        assert!(probe.contains("exe=/usr/bin/readlink"), "{probe}");
        assert!(probe.contains("sys=denied"), "{probe}");
        assert!(probe.contains("host=hidden"), "{probe}");
        // Private network namespace: a different inode, and nothing in
        // /proc/net (the host has hundreds of unix sockets and routes).
        let host_netns = std::fs::read_link("/proc/self/ns/net")?;
        assert!(
            !probe.contains(&format!("netns={}", host_netns.display())),
            "{probe}"
        );
        assert!(probe.contains("unix=0"), "{probe}");
        // No inherited descriptor reaches the payload: an fstat-style sweep of
        // fds 3..1023 inside the sandbox finds nothing open (bwrap does not
        // close inherited fds; this proves the init's own closes).
        let fds = std::fs::read_to_string(
            Path::new(&fixture.enrollment.effect.scratch_root).join("fd-probe"),
        )?;
        assert_eq!(
            fds.trim(),
            "fds=",
            "inherited descriptors reached the payload"
        );
        assert!(probe.contains("route=0"), "{probe}");
        assert!(!argv.iter().any(|arg| arg == "--share-net"));
        assert_eq!(
            sandbox.enforcement.network_mechanism.as_deref(),
            Some("private_network_namespace_and_seccomp_socket_denial_v2_af_unix_pair")
        );
        let pids: usize = probe
            .lines()
            .find_map(|line| line.strip_prefix("pids="))
            .ok_or("missing pids")?
            .parse()?;
        assert!((1..=6).contains(&pids), "{probe}");
        Ok(())
    }

    #[test]
    fn forge_requires_enrollment_and_refuses_wrong_key() -> TestResult {
        let fixture = Fixture::new()?;
        let request = fixture.request()?;
        let plain = RuntimeService::new(
            RuntimeDependencies::builder()
                .policy(RuntimePolicyDependencyV1::Native)
                .sandbox(RuntimeSandboxDependencyV1::Native)
                .tool_runtime(Arc::new(ToolRuntime::new(ToolRegistry::new())))
                .provider(RuntimeProviderDependencyV1::Disabled)
                .ledger(RuntimeLedgerDependencyV1::Native)
                .clock(fixture.clock.clone())
                .store(RuntimeStoreDependencyV1::Native)
                .output_root(&fixture.permits)
                .build()?,
        );
        assert!(matches!(
            plain.issue_forge_approval(&fixture.witness(&request)?),
            Err(RuntimeServiceError::ForgeDisabled)
        ));
        let service = fixture.service()?;
        let wrong = ed25519_dalek::SigningKey::from_bytes(&[12_u8; 32]);
        assert!(service
            .issue_forge_approval(&fixture.witness_with(&request, &wrong)?)
            .is_err());
        assert_eq!(fixture.launches(), 0);
        Ok(())
    }

    #[test]
    fn staged_drift_and_request_mismatch_consume_nothing() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;

        let mut changed = request.clone();
        changed.scope = "integration".into();
        assert!(matches!(
            service.execute_forge(&permit.permit_id, &changed),
            Err(RuntimeServiceError::ForgeRequestMismatch)
        ));

        std::fs::write(fixture.stage_file(), b"tampered bytes")?;
        assert!(matches!(
            service.execute_forge(&permit.permit_id, &request),
            Err(RuntimeServiceError::ForgeStagedInputRejected(_))
        ));
        assert_eq!(fixture.launches(), 0);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Issued
        );
        Ok(())
    }

    #[test]
    fn expiry_between_issue_and_execute_refuses_without_launch() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        fixture.clock.0.store(3 * 60, Ordering::SeqCst);
        assert!(service.execute_forge(&permit.permit_id, &request).is_err());
        assert_eq!(fixture.launches(), 0);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Issued
        );
        Ok(())
    }

    #[test]
    fn concurrent_sibling_executes_launch_exactly_once() -> TestResult {
        let fixture = Fixture::new()?;
        let request = fixture.request()?;
        let permit = fixture
            .service()?
            .issue_forge_approval(&fixture.witness(&request)?)?;
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let handles = [0, 1].map(|_| {
                scope.spawn(|| {
                    let service = fixture.service().map_err(|e| e.to_string())?;
                    barrier.wait();
                    service
                        .execute_forge(&permit.permit_id, &request)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
            });
            handles.map(|handle| handle.join().unwrap_or(Err("thread panicked".into())))
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(fixture.launches(), 1);
        Ok(())
    }

    #[test]
    fn restart_after_issue_executes_once_and_after_consume_never_relaunches() -> TestResult {
        let fixture = Fixture::new()?;
        let request = fixture.request()?;
        let permit = fixture
            .service()?
            .issue_forge_approval(&fixture.witness(&request)?)?;
        // Fresh service instance over the same durable root ("restart").
        let restarted = fixture.service()?;
        restarted.execute_forge(&permit.permit_id, &request)?;
        assert_eq!(fixture.launches(), 1);

        // Crash after consume: consumed with no outcome, then restart.
        let second = Fixture::new()?;
        let request = second.request()?;
        let permit = second
            .service()?
            .issue_forge_approval(&second.witness(&request)?)?;
        let store = DurablePermitStore::from_dir_fd(&std::fs::File::open(&second.permits)?)?;
        store.consume_with_preflight(&permit.permit_id, &permit.binding, Utc::now)?;
        let restarted = second.service()?;
        assert!(restarted
            .execute_forge(&permit.permit_id, &request)
            .is_err());
        assert_eq!(second.launches(), 0);
        assert_eq!(
            restarted
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::TerminalUnknown
        );
        Ok(())
    }

    struct MutateStagedAfterValidation(std::path::PathBuf);
    impl ForgeExecutionHook for MutateStagedAfterValidation {
        fn after_staged_validation(&self) {
            let _ = std::fs::write(&self.0, b"swapped after validation");
        }
    }

    #[test]
    fn staged_swap_after_validation_burns_permit_without_launch() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        let hook = MutateStagedAfterValidation(fixture.stage_file());
        assert!(matches!(
            service.execute_forge_with_hook(&permit.permit_id, &request, &hook),
            Err(RuntimeServiceError::ForgeStagedInputChanged { .. })
        ));
        assert_eq!(fixture.launches(), 0);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Settled
        );
        Ok(())
    }

    struct ReenterAfterClaim<'a> {
        service: &'a RuntimeService,
        permit_id: &'a CurrentPermitId,
        request: &'a ForgeApprovalRequestV1,
        reentry_refused: std::cell::Cell<bool>,
    }
    impl ForgeExecutionHook for ReenterAfterClaim<'_> {
        fn after_launch_claim(&self) {
            self.reentry_refused.set(
                self.service
                    .execute_forge(self.permit_id, self.request)
                    .is_err(),
            );
        }
    }

    #[test]
    fn reentry_after_launch_claim_cannot_launch_twice() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        let hook = ReenterAfterClaim {
            service: &service,
            permit_id: &permit.permit_id,
            request: &request,
            reentry_refused: std::cell::Cell::new(false),
        };
        service.execute_forge_with_hook(&permit.permit_id, &request, &hook)?;
        assert!(hook.reentry_refused.get());
        assert_eq!(fixture.launches(), 1);
        Ok(())
    }

    #[test]
    fn changed_request_field_is_refused_before_consumption() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        let permit = service.issue_forge_approval(&fixture.witness(&request)?)?;
        let mut changed = request.clone();
        changed.intent_digest = ContentDigest::compute(b"different reviewed intent");
        assert!(matches!(
            service.execute_forge(&permit.permit_id, &changed),
            Err(RuntimeServiceError::ForgeRequestMismatch)
        ));
        assert_eq!(fixture.launches(), 0);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Issued
        );
        Ok(())
    }

    #[test]
    fn executor_identity_change_after_issue_refuses_before_consumption() -> TestResult {
        let fixture = Fixture::new()?;
        let request = fixture.request()?;
        let permit = fixture
            .service()?
            .issue_forge_approval(&fixture.witness(&request)?)?;
        // Same durable root, but the operator enrollment now names a
        // different trusted executor. Its bytes differ from the issued
        // authority, so execution must refuse while the permit is unspent.
        let mut swapped = fixture.enrollment.clone();
        swapped.executor_path = "/usr/bin/touch".into();
        swapped.executor_args = vec!["--".into()];
        let service = RuntimeService::new(
            RuntimeDependencies::builder()
                .policy(RuntimePolicyDependencyV1::Native)
                .sandbox(RuntimeSandboxDependencyV1::Native)
                .tool_runtime(Arc::new(ToolRuntime::new(ToolRegistry::new())))
                .provider(RuntimeProviderDependencyV1::Disabled)
                .ledger(RuntimeLedgerDependencyV1::Native)
                .clock(fixture.clock.clone())
                .store(RuntimeStoreDependencyV1::Native)
                .output_root(&fixture.permits)
                .build()?,
        )
        .with_forge_enrollment(swapped)?;
        assert!(matches!(
            service.execute_forge(&permit.permit_id, &request),
            Err(RuntimeServiceError::ForgeSandbox(_))
        ));
        assert_eq!(fixture.launches(), 0);
        assert_eq!(
            service
                .read_forge_approval(&permit.permit_id, &request)?
                .status,
            ForgeExecutionStatusV1::Issued,
            "a swapped executor must refuse before the permit is consumed"
        );
        Ok(())
    }

    #[test]
    fn forge_root_is_exclusive_with_every_other_authority() -> TestResult {
        let fixture = Fixture::new()?;
        let service = fixture.service()?;
        let request = fixture.request()?;
        // Forge-enrolled roots refuse the open and closed-command lanes.
        let spec = recursive_agent_contracts::RunSpecV1 {
            name: "forge-exclusive".into(),
            policy_version: "m0-2".into(),
            frozen_clock: None,
            steps: vec![recursive_agent_contracts::StepSpecV1 {
                name: "echo".into(),
                call: ToolCallSpecV1 {
                    tool: "shell".into(),
                    frozen_clock: None,
                    args: serde_json::json!({"command":"/usr/bin/true","timeout_ms":1000}),
                },
            }],
        };
        let operation = crate::operation_from_run_spec(&spec)?;
        assert!(matches!(
            service.submit(&operation),
            Err(RuntimeServiceError::ForgeEnrollmentConflict)
        ));
        let service = service;
        assert!(matches!(
            service.with_closed_commands(vec![operation]),
            Err(RuntimeServiceError::ForgeEnrollmentConflict)
        ));

        // A later infallible builder cannot widen a Forge root.
        let widened = fixture.service()?.with_production_approval_verifier(
            recursive_agent_policy::ProductionApprovalVerifierV1::from_public_key_bytes(
                "production-test-key".into(),
                fixture.signing_key.verifying_key().to_bytes(),
            )?,
        );
        assert!(matches!(
            widened.issue_forge_approval(&fixture.witness(&request)?),
            Err(RuntimeServiceError::ForgeEnrollmentConflict)
        ));
        assert_eq!(fixture.launches(), 0);
        Ok(())
    }
}
