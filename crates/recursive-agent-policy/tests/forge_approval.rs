//! R03 phase A: Forge approval witness domain, closure and binding derivation.
//!
//! Every negative asserts the exact refusal at verification time; no case here
//! may reach permit issuance. Cross-domain witnesses use the same key bytes on
//! purpose so a refusal can only come from domain separation, not key mismatch.

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{Signer, SigningKey};
use recursive_agent_contracts::{content_digest, ContentDigest, ToolCallSpecV1};
use recursive_agent_policy::{
    forge_approval_signing_bytes, parse_forge_approval_witness, ActorPrincipalV1,
    DelegationPolicyV1, EffectScopeV1, ForgeApprovalIngressError, ForgeApprovalMethodV1,
    ForgeApprovalRequestV1, ForgeApprovalVerifierV1, ForgeApprovalWitnessV1, OutcomePolicyV1,
    PermitBudgetV1, ProductionApprovalVerifierV1, ProductionApprovalWitnessV1, RetryPolicyV1,
    FORGE_APPROVAL_POLICY_VERSION_V1, FORGE_APPROVAL_REQUEST_SCHEMA_V1,
    FORGE_APPROVAL_SIGNING_DOMAIN_V1, FORGE_EXECUTE_TOOL,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEED: [u8; 32] = [7; 32];
const KEY_ID: &str = "ares-desktop-forge-ed25519-v1:test";

fn digest(label: &str) -> Result<ContentDigest, Box<dyn std::error::Error>> {
    Ok(content_digest(&serde_json::json!({ "fixture": label }))?)
}

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-28T12:00:00Z")
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn request() -> Result<ForgeApprovalRequestV1, Box<dyn std::error::Error>> {
    let issued = now() - TimeDelta::minutes(1);
    Ok(ForgeApprovalRequestV1 {
        schema: FORGE_APPROVAL_REQUEST_SCHEMA_V1.into(),
        request_id: "forge-request:test-1".into(),
        mission_id: "mission:test".into(),
        task_id: "task:test".into(),
        source_snapshot_digest: digest("source")?,
        policy_version: "forge-pilot.policy-1".into(),
        policy_digest: digest("policy")?,
        case_id: "case:test".into(),
        plan_id: "plan:test".into(),
        target_id: "target:pagination".into(),
        scope: "rsi-r07".into(),
        method: ForgeApprovalMethodV1::PairedPatch,
        promotion_class: "p2".into(),
        candidate_digest: digest("candidate")?,
        input_digest: digest("input")?,
        artifact_digests: vec![digest("artifact-a")?, digest("artifact-b")?],
        intent_digest: digest("intent")?,
        budget: PermitBudgetV1 {
            max_wall_time_ms: 60_000,
            max_output_bytes: 64 * 1024,
            max_artifact_bytes: 1024 * 1024,
        },
        issued_at: issued,
        not_before: issued,
        expires_at: issued + TimeDelta::minutes(4),
    })
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&SEED)
}

fn sign(
    request: ForgeApprovalRequestV1,
) -> Result<ForgeApprovalWitnessV1, Box<dyn std::error::Error>> {
    let bytes = forge_approval_signing_bytes(&request, KEY_ID)?;
    Ok(ForgeApprovalWitnessV1 {
        request,
        key_id: KEY_ID.into(),
        signature: signing_key().sign(&bytes).to_bytes().to_vec(),
    })
}

fn verifier() -> Result<ForgeApprovalVerifierV1, Box<dyn std::error::Error>> {
    Ok(ForgeApprovalVerifierV1::from_public_key_bytes(
        KEY_ID.into(),
        signing_key().verifying_key().to_bytes(),
    )?)
}

fn refused(witness: &ForgeApprovalWitnessV1) -> Result<String, Box<dyn std::error::Error>> {
    match verifier()?.verify_and_build_binding(witness, now()) {
        Ok(_) => Err("witness unexpectedly verified".into()),
        Err(error) => Ok(error.to_string()),
    }
}

#[test]
fn exact_signed_witness_derives_closed_forge_binding() -> TestResult {
    let witness = sign(request()?)?;
    let verified = verifier()?.verify_and_build_binding(&witness, now())?;
    let binding = verified.binding();
    let call = witness.request.execute_call()?;
    assert_eq!(binding.tool, FORGE_EXECUTE_TOOL);
    assert_eq!(binding.policy_version, FORGE_APPROVAL_POLICY_VERSION_V1);
    assert_eq!(binding.action_digest, content_digest(&call)?);
    assert_eq!(binding.args_digest, content_digest(&call.args)?);
    assert_eq!(binding.budget, witness.request.budget);
    assert_eq!(binding.expires_at, witness.request.expires_at);
    assert!(binding.effect.read_roots.is_empty());
    assert!(binding.effect.write_roots.is_empty());
    assert!(!binding.effect.network_allowed);
    assert_eq!(
        binding.effect.scope_name,
        format!("forge-approval:{}", witness.request.request_id)
    );
    // The call carries the complete reviewed request, so a dispatcher that
    // recomputes the action digest is bound to these exact bytes.
    assert_eq!(
        call.args.get("forge_approval_request"),
        Some(&serde_json::to_value(&witness.request)?)
    );
    // Deterministic: re-verification yields an identical binding.
    assert_eq!(
        verified,
        verifier()?.verify_and_build_binding(&witness, now())?
    );
    Ok(())
}

#[test]
fn signing_bytes_are_domain_prefixed_and_bind_key_id() -> TestResult {
    let request = request()?;
    let bytes = forge_approval_signing_bytes(&request, KEY_ID)?;
    assert!(bytes.starts_with(FORGE_APPROVAL_SIGNING_DOMAIN_V1));
    // Payload after the domain is a JCS object, so it can never collide with
    // an undomained production JCS message (which starts with '{').
    assert_eq!(bytes[FORGE_APPROVAL_SIGNING_DOMAIN_V1.len()], b'{');
    assert_ne!(bytes[0], b'{');
    assert_ne!(bytes, forge_approval_signing_bytes(&request, "other-key")?);
    Ok(())
}

#[test]
fn every_signed_field_mutation_after_signing_is_refused() -> TestResult {
    type Mutation = fn(&mut ForgeApprovalRequestV1) -> TestResult;
    let mutations: Vec<(&str, Mutation)> = vec![
        ("request_id", |r| {
            r.request_id = "forge-request:other".into();
            Ok(())
        }),
        ("mission_id", |r| {
            r.mission_id = "mission:other".into();
            Ok(())
        }),
        ("task_id", |r| {
            r.task_id = "task:other".into();
            Ok(())
        }),
        ("source", |r| {
            r.source_snapshot_digest = digest("source-2")?;
            Ok(())
        }),
        ("policy_version", |r| {
            r.policy_version = "forge-pilot.policy-2".into();
            Ok(())
        }),
        ("policy_digest", |r| {
            r.policy_digest = digest("policy-2")?;
            Ok(())
        }),
        ("case_id", |r| {
            r.case_id = "case:other".into();
            Ok(())
        }),
        ("plan_id", |r| {
            r.plan_id = "plan:other".into();
            Ok(())
        }),
        ("target_id", |r| {
            r.target_id = "target:other".into();
            Ok(())
        }),
        ("scope", |r| {
            r.scope = "rsi-other".into();
            Ok(())
        }),
        ("promotion_class", |r| {
            r.promotion_class = "p3".into();
            Ok(())
        }),
        ("candidate", |r| {
            r.candidate_digest = digest("candidate-2")?;
            Ok(())
        }),
        ("input", |r| {
            r.input_digest = digest("input-2")?;
            Ok(())
        }),
        ("artifact", |r| {
            r.artifact_digests[1] = digest("artifact-c")?;
            Ok(())
        }),
        ("artifact_order", |r| {
            r.artifact_digests.reverse();
            Ok(())
        }),
        ("intent", |r| {
            r.intent_digest = digest("intent-2")?;
            Ok(())
        }),
        ("budget", |r| {
            r.budget.max_wall_time_ms += 1;
            Ok(())
        }),
        ("expiry", |r| {
            r.expires_at += TimeDelta::seconds(1);
            Ok(())
        }),
    ];
    for (name, mutate) in mutations {
        let mut witness = sign(request()?)?;
        mutate(&mut witness.request)?;
        let reason = refused(&witness)?;
        assert!(
            reason.contains("Ed25519 verification failed"),
            "{name}: expected signature refusal, got {reason}"
        );
    }
    Ok(())
}

#[test]
fn key_signature_and_schema_negatives_refuse() -> TestResult {
    let mut wrong_key_id = sign(request()?)?;
    wrong_key_id.key_id = "ares-desktop-forge-ed25519-v1:other".into();
    assert!(refused(&wrong_key_id)?.contains("key id"));

    let mut other_signer = request()?;
    other_signer.request_id = "forge-request:other-signer".into();
    let bytes = forge_approval_signing_bytes(&other_signer, KEY_ID)?;
    let foreign = ForgeApprovalWitnessV1 {
        request: other_signer,
        key_id: KEY_ID.into(),
        signature: SigningKey::from_bytes(&[9; 32])
            .sign(&bytes)
            .to_bytes()
            .to_vec(),
    };
    assert!(refused(&foreign)?.contains("Ed25519 verification failed"));

    let mut short = sign(request()?)?;
    short.signature.truncate(63);
    assert!(refused(&short)?.contains("signature length"));

    let mut flipped = sign(request()?)?;
    flipped.signature[0] ^= 1;
    assert!(refused(&flipped)?.contains("Ed25519 verification failed"));

    let mut schema = request()?;
    schema.schema = "recursive-agent.forge-approval-request/v2".into();
    assert!(refused(&sign(schema)?)?.contains("unsupported request schema"));
    Ok(())
}

#[test]
fn undomained_signature_over_same_payload_is_refused() -> TestResult {
    // An approver key tricked into signing the bare JCS payload (as the
    // production lane does) must not produce a valid Forge witness.
    let request = request()?;
    let domained = forge_approval_signing_bytes(&request, KEY_ID)?;
    let bare = &domained[FORGE_APPROVAL_SIGNING_DOMAIN_V1.len()..];
    let witness = ForgeApprovalWitnessV1 {
        request,
        key_id: KEY_ID.into(),
        signature: signing_key().sign(bare).to_bytes().to_vec(),
    };
    assert!(refused(&witness)?.contains("Ed25519 verification failed"));
    Ok(())
}

#[test]
fn production_witness_signed_by_same_key_is_not_a_forge_witness() -> TestResult {
    // The production verifier and the Forge verifier hold the same key bytes.
    // A production witness must still be refused by Forge ingress, and the
    // Forge witness bytes must still be refused by production ingress.
    let forge = sign(request()?)?;
    let forge_bytes = serde_json::to_vec(&forge)?;
    let production_parse: Result<ProductionApprovalWitnessV1, _> =
        serde_json::from_slice(&forge_bytes);
    assert!(
        production_parse.is_err(),
        "forge bytes decoded as production witness"
    );

    let at = now();
    let production = ProductionApprovalWitnessV1 {
        approval_id: "approval:cross-domain".into(),
        mission_ref: "mission:test".into(),
        target_ref: "target:test".into(),
        call: ToolCallSpecV1 {
            tool: "write_file".into(),
            args: serde_json::json!({ "path": "/tmp/r03-cross/x", "content": "x" }),
            frozen_clock: None,
        },
        actor: ActorPrincipalV1::try_new("ares-desktop:interactive")?,
        effect: EffectScopeV1 {
            scope_name: "production-per-call:approval:cross-domain".into(),
            read_roots: Vec::new(),
            write_roots: vec!["/tmp/r03-cross".into()],
            network_allowed: false,
        },
        budget: PermitBudgetV1 {
            max_wall_time_ms: 60_000,
            max_output_bytes: 1024,
            max_artifact_bytes: 1024,
        },
        policy_version: "production-permit-v1".into(),
        issued_at: at,
        not_before: at,
        expires_at: at + TimeDelta::minutes(5),
        retry: RetryPolicyV1::NoRetry,
        delegation: DelegationPolicyV1::Forbidden,
        outcome_policy: OutcomePolicyV1::TerminalQuarantine,
        key_id: KEY_ID.into(),
        signature: vec![0; 64],
    };
    let production_bytes = serde_json::to_vec(&production)?;
    assert_eq!(
        parse_forge_approval_witness(&production_bytes),
        Err(ForgeApprovalIngressError::Malformed)
    );

    // A Forge signature is never a production signature for the same key.
    let production_verifier = ProductionApprovalVerifierV1::from_public_key_bytes_for_target_root(
        KEY_ID.into(),
        signing_key().verifying_key().to_bytes(),
        "/tmp/r03-cross".into(),
    )?;
    let mut transplanted = production;
    transplanted.signature = forge.signature.clone();
    assert!(production_verifier
        .verify_and_build_binding(&transplanted, at + TimeDelta::seconds(1))
        .is_err());
    Ok(())
}

#[test]
fn temporal_and_structural_bounds_refuse() -> TestResult {
    let expired = sign(request()?)?;
    let after = expired.request.expires_at;
    let expired_refusal = verifier()?.verify_and_build_binding(&expired, after);
    assert!(expired_refusal.is_err_and(|e| e.to_string().contains("outside validity window")));
    let before = expired.request.not_before - TimeDelta::seconds(1);
    assert!(verifier()?
        .verify_and_build_binding(&expired, before)
        .is_err());

    type Mutation = fn(&mut ForgeApprovalRequestV1) -> TestResult;
    let cases: Vec<(&str, &str, Mutation)> = vec![
        ("too long", "invalid validity window", |r| {
            r.expires_at = r.not_before + TimeDelta::milliseconds(5 * 60 * 1000 + 1);
            Ok(())
        }),
        ("inverted", "invalid validity window", |r| {
            r.issued_at = r.not_before + TimeDelta::seconds(1);
            Ok(())
        }),
        ("no artifacts", "artifact digest count", |r| {
            r.artifact_digests.clear();
            Ok(())
        }),
        ("dup artifact", "duplicate artifact digest", |r| {
            r.artifact_digests[1] = r.artifact_digests[0].clone();
            Ok(())
        }),
        ("zero wall", "budget out of bounds", |r| {
            r.budget.max_wall_time_ms = 0;
            Ok(())
        }),
        ("huge wall", "budget out of bounds", |r| {
            r.budget.max_wall_time_ms = 30 * 60 * 1000 + 1;
            Ok(())
        }),
        ("huge output", "budget out of bounds", |r| {
            r.budget.max_output_bytes = 1024 * 1024 + 1;
            Ok(())
        }),
        ("empty id", "invalid identifier", |r| {
            r.case_id.clear();
            Ok(())
        }),
        ("space id", "invalid identifier", |r| {
            r.plan_id = "plan: spaced".into();
            Ok(())
        }),
        ("control id", "invalid identifier", |r| {
            r.target_id = "target\u{7}".into();
            Ok(())
        }),
    ];
    for (name, expected, mutate) in cases {
        let mut req = request()?;
        mutate(&mut req)?;
        let reason = refused(&sign(req)?)?;
        assert!(reason.contains(expected), "{name}: got {reason}");
    }
    Ok(())
}

#[test]
fn strict_ingress_refuses_duplicate_unknown_oversize_and_accepts_exact() -> TestResult {
    let witness = sign(request()?)?;
    let exact = serde_json::to_vec(&witness)?;
    assert_eq!(parse_forge_approval_witness(&exact)?, witness);

    let text = String::from_utf8(exact.clone())?;
    let duplicate = text.replacen("\"key_id\":", "\"key_id\":\"x\",\"key_id\":", 1);
    assert_eq!(
        parse_forge_approval_witness(duplicate.as_bytes()),
        Err(ForgeApprovalIngressError::DuplicateKey)
    );
    let nested_duplicate = text.replacen("\"case_id\":", "\"case_id\":\"x\",\"case_id\":", 1);
    assert_eq!(
        parse_forge_approval_witness(nested_duplicate.as_bytes()),
        Err(ForgeApprovalIngressError::DuplicateKey)
    );
    let unknown_top = text.replacen('{', "{\"approved\":true,", 1);
    assert_eq!(
        parse_forge_approval_witness(unknown_top.as_bytes()),
        Err(ForgeApprovalIngressError::Malformed)
    );
    let unknown_nested = text.replacen("\"case_id\":", "\"consumed\":true,\"case_id\":", 1);
    assert_eq!(
        parse_forge_approval_witness(unknown_nested.as_bytes()),
        Err(ForgeApprovalIngressError::Malformed)
    );
    let bad_method = text.replacen("\"paired_patch\"", "\"host_shell\"", 1);
    assert_eq!(
        parse_forge_approval_witness(bad_method.as_bytes()),
        Err(ForgeApprovalIngressError::Malformed)
    );
    let oversize = vec![b' '; 64 * 1024 + 1];
    assert!(matches!(
        parse_forge_approval_witness(&oversize),
        Err(ForgeApprovalIngressError::TooLarge { .. })
    ));
    assert_eq!(
        parse_forge_approval_witness(b"{} {}"),
        Err(ForgeApprovalIngressError::Malformed)
    );
    Ok(())
}

/// Review finding A01b: `ContentDigest` admits upper-case hex, so the same
/// hash had two spellings and a case variant evaded duplicate detection.
#[test]
fn non_canonical_digest_spellings_are_refused() -> TestResult {
    fn upper(d: &ContentDigest) -> Result<ContentDigest, Box<dyn std::error::Error>> {
        Ok(ContentDigest::from_hex(d.hex().to_ascii_uppercase())?)
    }
    let mut case_dup = request()?;
    case_dup.artifact_digests[1] = upper(&case_dup.artifact_digests[0])?;
    assert!(refused(&sign(case_dup)?)?.contains("non-canonical digest"));

    type Mutation = fn(&mut ForgeApprovalRequestV1) -> TestResult;
    let fields: Vec<(&str, Mutation)> = vec![
        ("source", |r| {
            r.source_snapshot_digest = upper(&r.source_snapshot_digest)?;
            Ok(())
        }),
        ("policy", |r| {
            r.policy_digest = upper(&r.policy_digest)?;
            Ok(())
        }),
        ("candidate", |r| {
            r.candidate_digest = upper(&r.candidate_digest)?;
            Ok(())
        }),
        ("input", |r| {
            r.input_digest = upper(&r.input_digest)?;
            Ok(())
        }),
        ("intent", |r| {
            r.intent_digest = upper(&r.intent_digest)?;
            Ok(())
        }),
        ("artifact", |r| {
            r.artifact_digests[0] = upper(&r.artifact_digests[0])?;
            Ok(())
        }),
    ];
    for (name, mutate) in fields {
        let mut req = request()?;
        mutate(&mut req)?;
        let reason = refused(&sign(req)?)?;
        assert!(reason.contains("non-canonical digest"), "{name}: {reason}");
    }
    // Canonical lower-case fixtures still verify.
    assert!(verifier()?
        .verify_and_build_binding(&sign(request()?)?, now())
        .is_ok());
    Ok(())
}

#[test]
fn verifier_construction_refuses_bad_key_material() {
    assert!(ForgeApprovalVerifierV1::from_public_key_bytes(String::new(), [1; 32]).is_err());
    assert!(ForgeApprovalVerifierV1::from_public_key_bytes("k y".into(), [1; 32]).is_err());
    // Compressed identity point: valid encoding, small order (weak).
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = ForgeApprovalVerifierV1::from_public_key_bytes(KEY_ID.into(), identity);
    assert!(weak.is_err_and(|e| e.to_string().contains("weak")));
    // y = 2 has no square root for x on edwards25519: not a curve point.
    let mut not_a_point = [0u8; 32];
    not_a_point[0] = 2;
    assert!(ForgeApprovalVerifierV1::from_public_key_bytes(KEY_ID.into(), not_a_point).is_err());
    // A real key is accepted.
    assert!(ForgeApprovalVerifierV1::from_public_key_bytes(
        KEY_ID.into(),
        signing_key().verifying_key().to_bytes()
    )
    .is_ok());
}
