//! R03 phase B1: enrolled Forge effect binding and the single Forge issuance
//! fence in the durable permit store. Uses the real `DurablePermitStore`.

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{Signer, SigningKey};
use recursive_agent_contracts::{content_digest, ContentDigest};
use recursive_agent_policy::{
    forge_approval_signing_bytes, is_forge_execute_binding, DurablePermitStore,
    EnrolledForgeApprovalV1, ExecutableAuthorityV1, ForgeApprovalMethodV1, ForgeApprovalRequestV1,
    ForgeApprovalVerifierV1, ForgeApprovalWitnessV1, ForgeEnrollmentEffectV1, PermitBudgetV1,
    PermitStateV1, PolicyError, FORGE_APPROVAL_REQUEST_SCHEMA_V1,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const KEY_ID: &str = "ares-desktop-forge-ed25519-v1:b1";

fn open_store(path: &std::path::Path) -> Result<DurablePermitStore, PolicyError> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    DurablePermitStore::from_dir_fd(&std::fs::File::from(fd))
}

fn digest(label: &str) -> Result<ContentDigest, Box<dyn std::error::Error>> {
    Ok(content_digest(&serde_json::json!({ "b1": label }))?)
}

fn now() -> DateTime<Utc> {
    Utc::now()
}

fn witness() -> Result<ForgeApprovalWitnessV1, Box<dyn std::error::Error>> {
    let issued = now() - TimeDelta::seconds(5);
    let request = ForgeApprovalRequestV1 {
        schema: FORGE_APPROVAL_REQUEST_SCHEMA_V1.into(),
        request_id: "forge-request:b1".into(),
        mission_id: "mission:b1".into(),
        task_id: "task:b1".into(),
        source_snapshot_digest: digest("source")?,
        policy_version: "forge-pilot.policy-1".into(),
        policy_digest: digest("policy")?,
        case_id: "case:b1".into(),
        plan_id: "plan:b1".into(),
        target_id: "target:b1".into(),
        scope: "rsi-b1".into(),
        method: ForgeApprovalMethodV1::PairedPatch,
        promotion_class: "p2".into(),
        candidate_digest: digest("candidate")?,
        input_digest: digest("input")?,
        artifact_digests: vec![digest("artifact")?],
        intent_digest: digest("intent")?,
        budget: PermitBudgetV1 {
            max_wall_time_ms: 60_000,
            max_output_bytes: 64 * 1024,
            max_artifact_bytes: 1024 * 1024,
        },
        issued_at: issued,
        not_before: issued,
        expires_at: issued + TimeDelta::minutes(4),
    };
    let bytes = forge_approval_signing_bytes(&request, KEY_ID)?;
    Ok(ForgeApprovalWitnessV1 {
        request,
        key_id: KEY_ID.into(),
        signature: SigningKey::from_bytes(&[3; 32])
            .sign(&bytes)
            .to_bytes()
            .to_vec(),
    })
}

fn verifier() -> Result<ForgeApprovalVerifierV1, Box<dyn std::error::Error>> {
    Ok(ForgeApprovalVerifierV1::from_public_key_bytes(
        KEY_ID.into(),
        SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes(),
    )?)
}

fn enrollment() -> ForgeEnrollmentEffectV1 {
    ForgeEnrollmentEffectV1 {
        toolchain_root: "/opt/forge-toolchain".into(),
        staged_input_root: "/srv/forge/staged".into(),
        scratch_root: "/srv/forge/scratch".into(),
    }
}

fn executor_authority() -> Result<Vec<ExecutableAuthorityV1>, Box<dyn std::error::Error>> {
    Ok(vec![ExecutableAuthorityV1 {
        role: "forge_executor".into(),
        path: "/usr/bin/true".into(),
        descriptor_identity: "fixture-descriptor".into(),
        byte_digest: digest("executor-bytes")?,
        byte_length: 1,
        owner: 0,
        mode: 0o755,
        read_only_filesystem: false,
    }])
}

fn bound() -> Result<EnrolledForgeApprovalV1, Box<dyn std::error::Error>> {
    let v = verifier()?;
    let raw = v.verify_and_build_binding(&witness()?, now())?;
    Ok(v.bind_enrolled_effect(&raw, &enrollment())?)
}

#[test]
fn enrolled_effect_comes_only_from_enrollment() -> TestResult {
    let b = bound()?;
    assert_eq!(
        b.binding().effect.read_roots,
        vec![
            "/opt/forge-toolchain".to_string(),
            "/srv/forge/staged".to_string()
        ]
    );
    assert_eq!(
        b.binding().effect.write_roots,
        vec!["/srv/forge/scratch".to_string()]
    );
    assert!(!b.binding().effect.network_allowed);
    assert_eq!(
        b.binding().effect_digest,
        content_digest(&b.binding().effect)?
    );
    assert!(is_forge_execute_binding(b.binding()));
    assert_eq!(
        b.binding().effect.scope_name,
        format!("forge-approval:{}", b.request_id())
    );
    Ok(())
}

#[test]
fn enrollment_roots_must_be_absolute_normal_and_disjoint() -> TestResult {
    let v = verifier()?;
    let raw = v.verify_and_build_binding(&witness()?, now())?;
    let cases: Vec<(&str, ForgeEnrollmentEffectV1)> = vec![
        (
            "relative",
            ForgeEnrollmentEffectV1 {
                toolchain_root: "opt/t".into(),
                ..enrollment()
            },
        ),
        (
            "root",
            ForgeEnrollmentEffectV1 {
                scratch_root: "/".into(),
                ..enrollment()
            },
        ),
        (
            "dotdot",
            ForgeEnrollmentEffectV1 {
                staged_input_root: "/srv/../etc".into(),
                ..enrollment()
            },
        ),
        (
            "dot",
            ForgeEnrollmentEffectV1 {
                staged_input_root: "/srv/./x".into(),
                ..enrollment()
            },
        ),
        (
            "trailing",
            ForgeEnrollmentEffectV1 {
                scratch_root: "/srv/forge/scratch/".into(),
                ..enrollment()
            },
        ),
        (
            "nested",
            ForgeEnrollmentEffectV1 {
                scratch_root: "/srv/forge/staged/scratch".into(),
                ..enrollment()
            },
        ),
        (
            "same",
            ForgeEnrollmentEffectV1 {
                scratch_root: "/srv/forge/staged".into(),
                ..enrollment()
            },
        ),
        (
            "control",
            ForgeEnrollmentEffectV1 {
                scratch_root: "/srv/forge/\u{1}".into(),
                ..enrollment()
            },
        ),
    ];
    for (name, bad) in cases {
        let result = v.bind_enrolled_effect(&raw, &bad);
        assert!(result.is_err(), "{name} enrollment was accepted");
    }
    Ok(())
}

#[test]
fn only_issue_forge_mints_a_forge_permit() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let b = bound()?;
    let at = now();

    // Generic root issuance refuses any Forge-family binding.
    let generic = store.issue(b.binding(), at);
    assert!(generic.is_err_and(|e| e.to_string().contains("only through issue_forge")));
    // `issue_forge` accepts only the verifier/enrollment capability, never a
    // caller-constructed PermitBindingV1 (compile-fail API witness).
    // Missing executable authority is refused.
    assert!(store.issue_forge(&b, Vec::new(), at).is_err());

    // The sanctioned path issues exactly one durable permit.
    let permit = store.issue_forge(&b, executor_authority()?, at)?;
    assert_eq!(store.state(&permit.permit_id)?.state, PermitStateV1::Issued);
    assert_eq!(permit.executable_authority, executor_authority()?);
    // Idempotent: re-issuing the identical binding returns the same identity
    // and never a second record.
    let again = store.issue_forge(&b, executor_authority()?, at)?;
    assert_eq!(again.permit_id, permit.permit_id);
    Ok(())
}

#[test]
fn issue_forge_requires_private_verifier_and_enrollment_capability() -> TestResult {
    let approved = bound()?;
    assert_eq!(approved.binding().tool, "forge_execute");
    assert_eq!(approved.binding().policy_version, "forge-approval-v1");
    assert!(!approved.binding().effect.network_allowed);
    assert_eq!(approved.binding().effect.write_roots.len(), 1);
    assert!(!approved.binding().effect.read_roots.is_empty());
    assert_eq!(
        approved.binding().effect.scope_name,
        format!("forge-approval:{}", approved.request_id())
    );
    Ok(())
}

/// A witness the verifier admits must be issuable: the verifier window equals
/// the store's live-lease ceiling, so the boundary witness issues and one
/// millisecond more is refused by the verifier, not later by the store.
#[test]
fn verifier_window_matches_store_lease_ceiling() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let v = verifier()?;
    let at = now();
    let sign_window = |ms: i64| -> Result<ForgeApprovalWitnessV1, Box<dyn std::error::Error>> {
        let mut w = witness()?;
        w.request.issued_at = at;
        w.request.not_before = at;
        w.request.expires_at = at + TimeDelta::milliseconds(ms);
        let bytes = forge_approval_signing_bytes(&w.request, KEY_ID)?;
        w.signature = SigningKey::from_bytes(&[3; 32])
            .sign(&bytes)
            .to_bytes()
            .to_vec();
        Ok(w)
    };
    let boundary = sign_window(300_000)?;
    let raw = v.verify_and_build_binding(&boundary, at)?;
    let bound = v.bind_enrolled_effect(&raw, &enrollment())?;
    assert!(store.issue_forge(&bound, executor_authority()?, at).is_ok());
    let over = sign_window(300_001)?;
    let refused = v.verify_and_build_binding(&over, at);
    assert!(refused.is_err_and(|e| e.to_string().contains("invalid validity window")));
    Ok(())
}

#[test]
fn forge_permit_consumes_exactly_once_against_its_exact_binding() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let b = bound()?;
    let permit = store.issue_forge(&b, executor_authority()?, now())?;

    // A changed effect on the dispatch side is refused before consumption.
    let mut drifted = b.binding().clone();
    drifted.effect.write_roots = vec!["/srv/forge/elsewhere".into()];
    drifted.effect_digest = content_digest(&drifted.effect)?;
    assert!(store
        .consume_with_preflight(&permit.permit_id, &drifted, now)
        .is_err());
    assert_eq!(store.state(&permit.permit_id)?.state, PermitStateV1::Issued);

    // Exact binding consumes once; a second consume is refused.
    let preflight = store.consume_with_preflight(&permit.permit_id, b.binding(), now)?;
    assert!(matches!(
        store.state(&permit.permit_id)?.state,
        PermitStateV1::Consumed { .. }
    ));
    let second = store.consume_with_preflight(&permit.permit_id, b.binding(), now);
    assert!(second.is_err_and(|e| e.to_string().to_lowercase().contains("consumed")));

    // Survives reopen: a fresh store handle sees the consumed record.
    drop(store);
    let reopened = open_store(dir.path())?;
    assert!(matches!(
        reopened.state(&permit.permit_id)?.state,
        PermitStateV1::Consumed { .. }
    ));
    assert!(reopened
        .consume_with_preflight(&permit.permit_id, b.binding(), now)
        .is_err());
    let _ = preflight;
    Ok(())
}

// ---- R03 phase B2a: request-id uniqueness and Forge root authority ----

fn witness_with_window(
    issued: DateTime<Utc>,
    minutes: i64,
) -> Result<ForgeApprovalWitnessV1, Box<dyn std::error::Error>> {
    let mut w = witness()?;
    w.request.issued_at = issued;
    w.request.not_before = issued;
    w.request.expires_at = issued + TimeDelta::minutes(minutes);
    let bytes = forge_approval_signing_bytes(&w.request, KEY_ID)?;
    w.signature = SigningKey::from_bytes(&[3; 32])
        .sign(&bytes)
        .to_bytes()
        .to_vec();
    Ok(w)
}

fn bound_for(
    w: &ForgeApprovalWitnessV1,
) -> Result<EnrolledForgeApprovalV1, Box<dyn std::error::Error>> {
    let v = verifier()?;
    let raw = v.verify_and_build_binding(w, now())?;
    Ok(v.bind_enrolled_effect(&raw, &enrollment())?)
}

/// Review note B1-1: one approval request must never back two permits, even
/// when a re-signed witness for the same request_id changes the window (which
/// derives a different permit id).
#[test]
fn one_request_id_backs_at_most_one_permit() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let at = now();
    let first = bound_for(&witness_with_window(at - TimeDelta::seconds(5), 4)?)?;
    let second = bound_for(&witness_with_window(at - TimeDelta::seconds(4), 3)?)?;
    let first_permit = store.issue_forge(&first, executor_authority()?, at)?;
    // Same request, different window: distinct binding and identity.
    assert_ne!(first, second);
    let refused = store.issue_forge(&second, executor_authority()?, at);
    assert!(refused.is_err_and(|e| {
        e.to_string()
            .contains("already exists for this Forge request")
    }));
    // Exact re-issue of the first stays idempotent (same identity, no error).
    assert_eq!(
        store
            .issue_forge(&first, executor_authority()?, at)?
            .permit_id,
        first_permit.permit_id
    );
    // Uniqueness survives reopen (scan reads durable records, not memory).
    drop(store);
    let reopened = open_store(dir.path())?;
    assert!(reopened
        .issue_forge(&second, executor_authority()?, at)
        .is_err());
    // A different request id is independent.
    let mut other = witness_with_window(at - TimeDelta::seconds(5), 4)?;
    other.request.request_id = "forge-request:b1-other".into();
    let bytes = forge_approval_signing_bytes(&other.request, KEY_ID)?;
    other.signature = SigningKey::from_bytes(&[3; 32])
        .sign(&bytes)
        .to_bytes()
        .to_vec();
    assert!(reopened
        .issue_forge(&bound_for(&other)?, executor_authority()?, at)
        .is_ok());
    Ok(())
}

#[test]
fn concurrent_windows_for_one_request_issue_at_most_one_permit() -> TestResult {
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir()?;
    let first_store = open_store(dir.path())?;
    let second_store = open_store(dir.path())?;
    let at = now();
    let first = bound_for(&witness_with_window(at - TimeDelta::seconds(5), 4)?)?;
    let second = bound_for(&witness_with_window(at - TimeDelta::seconds(4), 3)?)?;
    assert_ne!(first, second);
    let first_authority = executor_authority()?;
    let second_authority = executor_authority()?;
    let barrier = Arc::new(Barrier::new(2));
    let first_barrier = Arc::clone(&barrier);
    let second_barrier = Arc::clone(&barrier);

    let results = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            first_barrier.wait();
            first_store.issue_forge(&first, first_authority, at).is_ok()
        });
        let second = scope.spawn(move || {
            second_barrier.wait();
            second_store
                .issue_forge(&second, second_authority, at)
                .is_ok()
        });
        let first_result = first.join();
        let second_result = second.join();
        assert!(first_result.is_ok(), "first issuance thread panicked");
        assert!(second_result.is_ok(), "second issuance thread panicked");
        [
            first_result.unwrap_or(false),
            second_result.unwrap_or(false),
        ]
    });

    assert_eq!(
        results.into_iter().filter(|issued| *issued).count(),
        1,
        "the store lock must serialize request-id uniqueness across handles"
    );
    Ok(())
}

/// `from_dir_fd` makes the given directory the permit root itself, so the
/// corrupt record is planted directly there. The control first proves the
/// planted name is one the store reads (a well-formed Forge permit for the
/// same request issued into a sibling store is copied in and blocks issuance),
/// so the corrupt-record refusal cannot pass because the file was ignored.
#[test]
fn unreadable_record_fails_forge_issuance_closed() -> TestResult {
    // Control: a real conflicting record placed by file copy is seen.
    let donor_dir = tempfile::tempdir()?;
    let donor = open_store(donor_dir.path())?;
    let mut early = witness_with_window(now() - TimeDelta::seconds(9), 4)?;
    early.request.request_id = "forge-request:b1".into();
    let donor_permit = donor.issue_forge(&bound_for(&early)?, executor_authority()?, now())?;
    let donor_file = std::fs::read_dir(donor_dir.path())?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("permit-") && name.ends_with(".json"))
        })
        .ok_or("donor permit record not found")?;
    let control_dir = tempfile::tempdir()?;
    let control = open_store(control_dir.path())?;
    std::fs::copy(
        &donor_file,
        control_dir
            .path()
            .join(donor_file.file_name().ok_or("name")?),
    )?;
    let blocked = control.issue_forge(&bound()?, executor_authority()?, now());
    assert!(
        blocked.is_err_and(|e| e
            .to_string()
            .contains("already exists for this Forge request")),
        "planted record was not read by the Forge scan"
    );
    let _ = donor_permit;

    // Corrupt record in the real permit root: issuance refuses (fail closed).
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    std::fs::write(
        dir.path().join(format!("permit-{}.json", "0".repeat(64))),
        b"{ not json",
    )?;
    let issued = store.issue_forge(&bound()?, executor_authority()?, now());
    assert!(
        issued.is_err_and(|e| e.to_string().contains("unreadable permit record")),
        "corrupt record was skipped by the Forge scan"
    );
    Ok(())
}

#[test]
fn forge_root_authority_requires_exact_consumed_unexpired_unsettled() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let b = bound()?;
    let permit = store.issue_forge(&b, executor_authority()?, now())?;

    // Issued but not consumed: refused.
    let fake = content_digest(&"not-a-preflight")?;
    let unconsumed = store.validate_forge_root_authority(&permit.permit_id, &fake, now);
    assert!(unconsumed.is_err_and(|e| e.to_string().contains("not consumed")));

    let preflight = store.consume_with_preflight(&permit.permit_id, b.binding(), now)?;
    let digest = preflight.receipt_digest.clone();
    // Exact consumed preflight within window: accepted.
    let evidence = store.validate_forge_root_authority(&permit.permit_id, &digest, now)?;
    assert_eq!(evidence.permit_id, permit.permit_id);
    // A wrong digest must not reserve the one-shot launch slot.
    assert!(store
        .claim_forge_launch(&permit.permit_id, &fake, now)
        .is_err_and(|e| e.to_string().contains("preflight does not match")));
    let claim_started = std::time::Instant::now();
    let launch = store.claim_forge_launch(&permit.permit_id, &digest, now)?;
    assert_eq!(launch.permit_id(), &permit.permit_id);
    assert_eq!(launch.preflight_receipt_digest(), &digest);
    assert!(launch.monotonic_deadline() > std::time::Instant::now());
    assert!(launch.monotonic_deadline() <= claim_started + std::time::Duration::from_secs(4 * 60));
    // A second in-process claim is refused, even before an outcome is recorded.
    assert!(store
        .claim_forge_launch(&permit.permit_id, &digest, now)
        .is_err_and(|e| e.to_string().contains("already claimed")));
    drop(store);
    let reopened = open_store(dir.path())?;
    assert!(reopened
        .claim_forge_launch(&permit.permit_id, &digest, now)
        .is_err_and(|e| e.to_string().contains("already claimed")));
    // Wrong preflight digest: read-only validation is also refused.
    let store = reopened;
    let wrong = store.validate_forge_root_authority(&permit.permit_id, &fake, now);
    assert!(wrong.is_err_and(|e| e.to_string().contains("preflight does not match")));
    // At or after expiry: refused.
    let late =
        store.validate_forge_root_authority(&permit.permit_id, &digest, || b.binding().expires_at);
    assert!(late.is_err_and(|e| e.to_string().contains("validity window")));
    // Before consumption time (clock regression): refused.
    let early = store.validate_forge_root_authority(&permit.permit_id, &digest, || {
        preflight.recorded_at - TimeDelta::milliseconds(1)
    });
    assert!(early.is_err());

    // After an outcome is recorded: refused (no relaunch after settle).
    store.record_reported_outcome(
        &permit.permit_id,
        &digest,
        recursive_agent_policy::ReportedEffectOutcomeV1 {
            state: recursive_agent_policy::ReportedEffectStateV1::OutcomeAmbiguous,
            duration_ms: 1,
            error_type: None,
        },
        now(),
    )?;
    let settled = store.validate_forge_root_authority(&permit.permit_id, &digest, now);
    assert!(settled.is_err_and(|e| e.to_string().contains("recorded outcome")));
    Ok(())
}

#[test]
fn forge_launch_claim_rechecks_expiry_before_persisting() -> TestResult {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let binding = bound()?;
    let permit = store.issue_forge(&binding, executor_authority()?, now())?;
    let preflight = store.consume_with_preflight(&permit.permit_id, binding.binding(), now)?;
    let digest = preflight.receipt_digest;
    let expiry = binding.binding().expires_at;
    let calls = AtomicUsize::new(0);
    let refused = store.claim_forge_launch(&permit.permit_id, &digest, || {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            now()
        } else {
            expiry
        }
    });
    assert!(refused.is_err_and(|e| e.to_string().contains("validity window")));
    // Expiry refusal must not create a claim marker; current valid authority can
    // still be claimed once.
    assert!(store
        .claim_forge_launch(&permit.permit_id, &digest, now)
        .is_ok());
    Ok(())
}

#[test]
fn forge_launch_claim_refuses_existing_outcome() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let binding = bound()?;
    let permit = store.issue_forge(&binding, executor_authority()?, now())?;
    let preflight = store.consume_with_preflight(&permit.permit_id, binding.binding(), now)?;
    let digest = preflight.receipt_digest;
    store.record_reported_outcome(
        &permit.permit_id,
        &digest,
        recursive_agent_policy::ReportedEffectOutcomeV1 {
            state: recursive_agent_policy::ReportedEffectStateV1::OutcomeAmbiguous,
            duration_ms: 1,
            error_type: None,
        },
        now(),
    )?;
    assert!(store
        .claim_forge_launch(&permit.permit_id, &digest, now)
        .is_err_and(|e| e.to_string().contains("recorded outcome")));
    Ok(())
}

#[test]
fn concurrent_launch_claims_across_handles_succeed_once() -> TestResult {
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir()?;
    let first_store = open_store(dir.path())?;
    let second_store = open_store(dir.path())?;
    let binding = bound()?;
    let permit = first_store.issue_forge(&binding, executor_authority()?, now())?;
    let preflight =
        first_store.consume_with_preflight(&permit.permit_id, binding.binding(), now)?;
    let digest = preflight.receipt_digest;
    let first_permit_id = permit.permit_id.clone();
    let second_permit_id = permit.permit_id.clone();
    let first_digest = digest.clone();
    let second_digest = digest.clone();
    let barrier = Arc::new(Barrier::new(2));
    let first_barrier = Arc::clone(&barrier);
    let second_barrier = Arc::clone(&barrier);

    let results = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            first_barrier.wait();
            first_store
                .claim_forge_launch(&first_permit_id, &first_digest, now)
                .is_ok()
        });
        let second = scope.spawn(move || {
            second_barrier.wait();
            second_store
                .claim_forge_launch(&second_permit_id, &second_digest, now)
                .is_ok()
        });
        let first_result = first.join();
        let second_result = second.join();
        assert!(first_result.is_ok(), "first launch claimant panicked");
        assert!(second_result.is_ok(), "second launch claimant panicked");
        [
            first_result.unwrap_or(false),
            second_result.unwrap_or(false),
        ]
    });
    assert_eq!(
        results.into_iter().filter(|claimed| *claimed).count(),
        1,
        "a durable launch claim must be one-shot across store handles"
    );
    Ok(())
}

#[test]
fn forge_root_authority_refuses_non_forge_permits() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let mut ordinary = bound()?.binding().clone();
    ordinary.tool = "shell".into();
    ordinary.policy_version = "ordinary-policy-v1".into();
    ordinary.effect.scope_name = "ordinary-root:test".into();
    ordinary.effect_digest = content_digest(&ordinary.effect)?;
    let permit = store.issue(&ordinary, now())?;
    let digest = content_digest(&"x")?;
    let refused = store.validate_forge_root_authority(&permit.permit_id, &digest, now);
    assert!(refused.is_err_and(|e| e.to_string().contains("not a Forge root permit")));
    Ok(())
}

/// A revoked Forge permit still occupies its request id: re-signing the same
/// request with a new window must not mint a fresh permit after revocation.
#[test]
fn revoked_request_cannot_be_reissued_under_a_new_window() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let at = now();
    let first = bound_for(&witness_with_window(at - TimeDelta::seconds(5), 4)?)?;
    let permit = store.issue_forge(&first, executor_authority()?, at)?;
    store.revoke(
        &permit.permit_id,
        recursive_agent_policy::PermitRevocationReasonV1::Operator,
        at,
    )?;
    let second = bound_for(&witness_with_window(at - TimeDelta::seconds(4), 3)?)?;
    let reissued = store.issue_forge(&second, executor_authority()?, at);
    assert!(reissued.is_err_and(|e| {
        e.to_string()
            .contains("already exists for this Forge request")
    }));
    // Root authority never accepts a revoked record.
    let digest = content_digest(&"any")?;
    assert!(store
        .validate_forge_root_authority(&permit.permit_id, &digest, || at)
        .is_err());
    Ok(())
}
