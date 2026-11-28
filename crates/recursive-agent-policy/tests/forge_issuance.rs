//! R03 phase B1: enrolled Forge effect binding and the single Forge issuance
//! fence in the durable permit store. Uses the real `DurablePermitStore`.

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{Signer, SigningKey};
use recursive_agent_contracts::{content_digest, ContentDigest};
use recursive_agent_policy::{
    forge_approval_signing_bytes, is_forge_execute_binding, DurablePermitStore,
    ExecutableAuthorityV1, ForgeApprovalMethodV1, ForgeApprovalRequestV1, ForgeApprovalVerifierV1,
    ForgeApprovalWitnessV1, ForgeEnrollmentEffectV1, PermitBindingV1, PermitBudgetV1,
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

fn bound() -> Result<PermitBindingV1, Box<dyn std::error::Error>> {
    let v = verifier()?;
    let raw = v.verify_and_build_binding(&witness()?, now())?;
    Ok(v.bind_enrolled_effect(&raw, &enrollment())?)
}

#[test]
fn enrolled_effect_comes_only_from_enrollment() -> TestResult {
    let b = bound()?;
    assert_eq!(
        b.effect.read_roots,
        vec![
            "/opt/forge-toolchain".to_string(),
            "/srv/forge/staged".to_string()
        ]
    );
    assert_eq!(b.effect.write_roots, vec!["/srv/forge/scratch".to_string()]);
    assert!(!b.effect.network_allowed);
    assert_eq!(b.effect_digest, content_digest(&b.effect)?);
    assert!(is_forge_execute_binding(&b));
    // Binding an already-bound binding is refused (no second rebind).
    let again = verifier()?.bind_enrolled_effect(&b, &enrollment());
    assert!(again.is_err_and(|e| e.to_string().contains("not an unbound Forge binding")));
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
    let generic = store.issue(&b, at);
    assert!(generic.is_err_and(|e| e.to_string().contains("only through issue_forge")));
    // Unbound Forge binding (no roots) is refused by issue_forge.
    let raw = verifier()?.verify_and_build_binding(&witness()?, at)?;
    assert!(store.issue_forge(&raw, executor_authority()?, at).is_err());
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
fn issue_forge_refuses_non_forge_and_widened_bindings() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path())?;
    let at = now();
    type Widen = fn(&mut PermitBindingV1);
    let widenings: Vec<(&str, Widen)> = vec![
        ("tool", |b| b.tool = "shell".into()),
        ("policy", |b| b.policy_version = "policy-v1".into()),
        ("network", |b| b.effect.network_allowed = true),
        ("two write roots", |b| {
            b.effect.write_roots.push("/srv/other".into())
        }),
        ("no read roots", |b| b.effect.read_roots.clear()),
    ];
    for (name, widen) in widenings {
        let mut b = bound()?;
        widen(&mut b);
        b.effect_digest = content_digest(&b.effect)?;
        let issued = store.issue_forge(&b, executor_authority()?, at);
        assert!(issued.is_err(), "{name} widening was issued");
    }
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
    let mut drifted = b.clone();
    drifted.effect.write_roots = vec!["/srv/forge/elsewhere".into()];
    drifted.effect_digest = content_digest(&drifted.effect)?;
    assert!(store
        .consume_with_preflight(&permit.permit_id, &drifted, now)
        .is_err());
    assert_eq!(store.state(&permit.permit_id)?.state, PermitStateV1::Issued);

    // Exact binding consumes once; a second consume is refused.
    let preflight = store.consume_with_preflight(&permit.permit_id, &b, now)?;
    assert!(matches!(
        store.state(&permit.permit_id)?.state,
        PermitStateV1::Consumed { .. }
    ));
    let second = store.consume_with_preflight(&permit.permit_id, &b, now);
    assert!(second.is_err_and(|e| e.to_string().to_lowercase().contains("consumed")));

    // Survives reopen: a fresh store handle sees the consumed record.
    drop(store);
    let reopened = open_store(dir.path())?;
    assert!(matches!(
        reopened.state(&permit.permit_id)?.state,
        PermitStateV1::Consumed { .. }
    ));
    assert!(reopened
        .consume_with_preflight(&permit.permit_id, &b, now)
        .is_err());
    let _ = preflight;
    Ok(())
}
