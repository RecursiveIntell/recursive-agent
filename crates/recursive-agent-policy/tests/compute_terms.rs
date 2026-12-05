//! Typed non-monetary local-compute terms and the reserve→begin-once→settle
//! bank. No provider is called; nothing here grants effect authority.
use chrono::{DateTime, TimeDelta, Utc};
use recursive_agent_contracts::ContentDigest;
use recursive_agent_policy::{
    ComputeBudgetBank, ComputeBudgetGrantV1, ComputeBudgetTermsV1, ComputeSendPhaseV1,
    ComputeSendRequestV1, ComputeSettlementV1, COMPUTE_TERMS_SCHEMA_V1, LOCAL_OLLAMA_PROVIDER_V1,
};
use std::io::Write;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + TimeDelta::seconds(1_700_000_000)
}
fn digest(label: &str) -> ContentDigest {
    ContentDigest::compute(label.as_bytes())
}
fn terms() -> ComputeBudgetTermsV1 {
    ComputeBudgetTermsV1 {
        schema: COMPUTE_TERMS_SCHEMA_V1.into(),
        provider: LOCAL_OLLAMA_PROVIDER_V1.into(),
        model_ref: "qwen2.5-coder:1.5b".into(),
        api_mode: "ollama-generate".into(),
        model_manifest_digest: digest("model-manifest"),
        cloud_fallback_disabled: true,
        max_input_tokens_per_send: 4096,
        max_output_tokens_per_send: 64,
        max_total_input_tokens: 100_000,
        max_total_output_tokens: 1024,
        max_sends: 4,
        max_seconds_per_send: 60,
        max_seconds_total: 240,
    }
}
fn grant(root: &std::path::Path) -> TestResult<(ComputeBudgetBank, ComputeBudgetGrantV1)> {
    let terms = terms();
    let g = ComputeBudgetGrantV1 {
        schema: ComputeBudgetGrantV1::SCHEMA.into(),
        root_operation_id: "root:compute-test".into(),
        parent_control_permit_id: "permit:compute-test".into(),
        policy_version: "policy:compute-test".into(),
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
        not_before: now() - TimeDelta::seconds(60),
        expires_at: now() + TimeDelta::hours(1),
    };
    let bank = ComputeBudgetBank::open(root)?;
    bank.bind(&g)?;
    Ok((bank, g))
}
fn dir(name: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!("ra-compute-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path)?;
    Ok(path)
}
fn request(permit: &str, out: u64) -> ComputeSendRequestV1 {
    ComputeSendRequestV1 {
        permit_id: permit.into(),
        provider: LOCAL_OLLAMA_PROVIDER_V1.into(),
        model_ref: "qwen2.5-coder:1.5b".into(),
        api_mode: "ollama-generate".into(),
        output_tokens_bound: out,
        input_tokens_bound: 1000,
    }
}

#[test]
fn terms_schema_carries_no_money_fields() -> TestResult {
    // The type-level R08 statement: a compute terms artifact cannot express
    // a rate, a nanodollar ceiling, or a tariff digest.
    let json = serde_json::to_string(&terms())?;
    let value: serde_json::Value = serde_json::from_str(&json)?;
    let obj = value.as_object().ok_or("object expected")?;
    for forbidden in ["nanodollar", "tariff", "price", "rate", "cost", "quote"] {
        assert!(
            !obj.keys().any(|k| k.contains(forbidden)),
            "money-shaped field {forbidden} present in compute terms"
        );
    }
    terms().validate()?;
    Ok(())
}

#[test]
fn terms_reject_substituted_transport_and_enabled_cloud() {
    let mut t = terms();
    t.cloud_fallback_disabled = false;
    assert!(t.validate().is_err());
    let mut t = terms();
    t.provider = "openai-codex".into();
    assert!(t.validate().is_err());
    let mut t = terms();
    t.api_mode = "responses".into();
    assert!(t.validate().is_err());
    let mut t = terms();
    t.max_output_tokens_per_send = 0;
    assert!(t.validate().is_err());
    let mut t = terms();
    t.max_input_tokens_per_send = t.max_total_input_tokens + 1;
    assert!(t.validate().is_err());
    // credential-shaped model refs refuse (owner screen: @ ? # token secret)
    let mut t = terms();
    t.model_ref = "sk-token-abcdef".into();
    assert!(t.validate().is_err());
}

#[test]
fn terms_from_bytes_is_bounded_and_strict() -> TestResult {
    let good = serde_json::to_vec(&terms())?;
    assert_eq!(ComputeBudgetTermsV1::from_bytes(&good)?, terms());
    // unknown field (a money-shaped key must refuse in this schema)
    let mut v: serde_json::Value = serde_json::from_slice(&good)?;
    v.as_object_mut()
        .ok_or("object expected")?
        .insert("max_total_nanodollars".into(), 5.into());
    assert!(ComputeBudgetTermsV1::from_bytes(&serde_json::to_vec(&v)?).is_err());
    // positional sequence
    assert!(ComputeBudgetTermsV1::from_bytes(b"[]").is_err());
    assert!(ComputeBudgetTermsV1::from_bytes(b"null").is_err());
    // oversized
    let mut big = good.clone();
    big.resize(70_000, b' ');
    assert!(ComputeBudgetTermsV1::from_bytes(&big).is_err());
    Ok(())
}

#[test]
fn digest_is_computed_not_trusted() -> TestResult {
    let d1 = terms().computed_digest()?;
    let mut t = terms();
    t.max_sends = 5;
    assert_ne!(d1, t.computed_digest()?);
    Ok(())
}

#[test]
fn bank_rebind_is_idempotent_and_substitution_conflicts() -> TestResult {
    let root = dir("rebind")?;
    let (bank, g) = grant(&root)?;
    bank.bind(&g)?;
    let mut other = g.clone();
    other.max_sends += 1;
    assert!(bank.bind(&other).is_err(), "different grant must conflict");
    Ok(())
}

#[test]
fn binding_marker_without_state_blocks_instead_of_replenishing() -> TestResult {
    let root = dir("crashinit")?;
    let terms = terms();
    let g = ComputeBudgetGrantV1 {
        schema: ComputeBudgetGrantV1::SCHEMA.into(),
        root_operation_id: "r".into(),
        parent_control_permit_id: "p".into(),
        policy_version: "v".into(),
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
        not_before: now() - TimeDelta::seconds(60),
        expires_at: now() + TimeDelta::hours(1),
    };
    // simulate a crash between marker creation and state write
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("compute-budget.v1.binding"))?
        .write_all(b"x")?;
    let bank = ComputeBudgetBank::open(&root)?;
    assert!(
        matches!(
            bank.bind(&g),
            Err(recursive_agent_policy::PolicyError::PermitStateConflict)
        ),
        "crash-between-marker-and-state must block"
    );
    Ok(())
}

#[test]
fn lifecycle_reserve_begin_settle_reopen() -> TestResult {
    let root = dir("lifecycle")?;
    let (bank, _) = grant(&root)?;
    let r = request("permit-1", 64);
    let reserved = bank.reserve(&r, now())?;
    assert_eq!(reserved.phase, ComputeSendPhaseV1::Reserved);
    // identical retry returns same reservation, not a second one
    let again = bank.reserve(&r, now() + TimeDelta::seconds(1))?;
    assert_eq!(reserved, again);
    let same_dir = bank.status()?;
    assert_eq!(
        same_dir.reserved_sends, 1,
        "retry must not consume two slots"
    );
    // begin once
    bank.begin("permit-1", now() + TimeDelta::seconds(2))?;
    assert!(
        bank.begin("permit-1", now() + TimeDelta::seconds(3))
            .is_err(),
        "second begin refuses"
    );
    // settle completed within bound
    bank.settle(
        "permit-1",
        ComputeSettlementV1::Completed {
            input_tokens_used: 54,
            output_tokens_used: 32,
            seconds_used: 3,
        },
        now() + TimeDelta::seconds(5),
    )?;
    // settled is immutable
    assert!(bank
        .settle(
            "permit-1",
            ComputeSettlementV1::Failed,
            now() + TimeDelta::seconds(6)
        )
        .is_err());
    // reopen: cold read from a separate handle reconstructs identical state
    let reopened = ComputeBudgetBank::open(&root)?;
    let rec = reopened.read("permit-1")?;
    assert_eq!(rec, bank.read("permit-1")?);
    let st = reopened.status()?;
    assert_eq!(
        (st.reserved_sends, st.settled_sends, st.begun_sends),
        (1, 1, 0)
    );
    Ok(())
}

#[test]
fn settle_beyond_reserved_bound_refuses_and_orphans_never_refund() -> TestResult {
    let root = dir("overrun")?;
    let (bank, _) = grant(&root)?;
    bank.reserve(&request("permit-a", 64), now())?;
    bank.begin("permit-a", now() + TimeDelta::seconds(1))?;
    assert!(matches!(
        bank.settle(
            "permit-a",
            ComputeSettlementV1::Completed {
                input_tokens_used: 54,
                output_tokens_used: 65, // beyond the 64 reserved bound
                seconds_used: 3,
            },
            now() + TimeDelta::seconds(2),
        ),
        Err(recursive_agent_policy::PolicyError::BudgetOverrun(_))
    ));
    // forced to unknown; the reservation stays consumed
    bank.settle(
        "permit-a",
        ComputeSettlementV1::Unknown,
        now() + TimeDelta::seconds(3),
    )?;
    let st = bank.status()?;
    assert_eq!((st.reserved_sends, st.unknown_sends), (1, 1));
    // a begun-crash orphan (never settled) also keeps its slot consumed
    bank.reserve(&request("permit-b", 64), now() + TimeDelta::seconds(4))?;
    bank.begin("permit-b", now() + TimeDelta::seconds(5))?;
    let st = bank.status()?;
    assert_eq!(
        (st.reserved_sends, st.begun_sends, st.settled_sends),
        (2, 1, 1)
    );
    // and begin-before-reserve / settle-before-begin both refuse
    assert!(bank
        .begin("permit-missing", now() + TimeDelta::seconds(6))
        .is_err());
    assert!(bank
        .settle("permit-missing", ComputeSettlementV1::Failed, now())
        .is_err());
    Ok(())
}

#[test]
fn exhaustion_stop_and_concurrency_replay() -> TestResult {
    let root = dir("exhaust")?;
    let (bank, _) = grant(&root)?; // max_sends = 4, out total 1024, in total 100k, secs 200/60
    for i in 0..4 {
        let p = format!("permit-{i}");
        bank.reserve(&request(&p, 64), now() + TimeDelta::seconds(i))?;
    }
    // 5th send: exhausted even though every earlier one is still open
    assert!(bank
        .reserve(&request("permit-4", 64), now() + TimeDelta::seconds(9))
        .is_err());
    // token ceiling: bounds of 300 each on top of 4x64 reserved output > 1024?
    // out reserved = 4*64=256; another 300 would be 556 <= 1024, but sends cap
    // already binds — instead exercise input ceiling: 4*1000=4000 of 100000 is
    // fine, so use a fresh bank with tight input.
    let root2 = dir("exhaust2")?;
    let mut t = terms();
    t.max_input_tokens_per_send = 2000;
    t.max_total_input_tokens = 2500;
    let g2 = ComputeBudgetGrantV1 {
        schema: ComputeBudgetGrantV1::SCHEMA.into(),
        root_operation_id: "r2".into(),
        parent_control_permit_id: "p2".into(),
        policy_version: "v2".into(),
        provider: t.provider.clone(),
        model_ref: t.model_ref.clone(),
        api_mode: t.api_mode.clone(),
        model_manifest_digest: t.model_manifest_digest.clone(),
        max_input_tokens_per_send: t.max_input_tokens_per_send,
        max_output_tokens_per_send: t.max_output_tokens_per_send,
        max_total_input_tokens: t.max_total_input_tokens,
        max_total_output_tokens: t.max_total_output_tokens,
        max_sends: t.max_sends,
        max_seconds_per_send: t.max_seconds_per_send,
        max_seconds_total: t.max_seconds_total,
        not_before: now() - TimeDelta::seconds(60),
        expires_at: now() + TimeDelta::hours(1),
    };
    let bank2 = ComputeBudgetBank::open(&root2)?;
    bank2.bind(&g2)?;
    for i in 0..2 {
        let p = format!("in-{i}");
        bank2.reserve(&request(&p, 64), now() + TimeDelta::seconds(i))?; // 2000 of 2500
    }
    assert!(
        bank2
            .reserve(&request("in-2", 64), now() + TimeDelta::seconds(2))
            .is_err(),
        "third 1000-token input exceeds the 2500 frozen ceiling"
    );
    // stop authority: after the window closes, nothing new begins even if
    // reservations remain
    let expired = now() + TimeDelta::hours(2);
    assert!(bank.reserve(&request("late", 10), expired).is_err());
    assert!(bank.begin("permit-0", expired).is_err());
    // concurrent sibling replay: same permit id from a "racing" caller maps
    // to the identical record; different bytes under same id conflict
    let r = bank.reserve(&request("permit-0", 64), now() + TimeDelta::seconds(30))?;
    assert_eq!(r.request.permit_id, "permit-0");
    assert!(bank
        .reserve(&request("permit-0", 63), now() + TimeDelta::seconds(31))
        .is_err());
    Ok(())
}

#[test]
fn wrong_route_request_refuses_before_any_reservation() -> TestResult {
    let root = dir("route")?;
    let (bank, _) = grant(&root)?;
    let mut r = request("permit-x", 64);
    r.model_ref = "llama3:8b".into(); // substituted model
    assert!(bank.reserve(&r, now()).is_err());
    let mut r = request("permit-x", 64);
    r.provider = "anthropic-oauth".into(); // substituted route
    assert!(bank.reserve(&r, now()).is_err());
    let st = bank.status()?;
    assert_eq!(st.reserved_sends, 0, "refused requests reserve nothing");
    Ok(())
}

#[test]
fn unexpected_retry_after_unknown_keeps_single_terminal_outcome() -> TestResult {
    let root = dir("retry")?;
    let (bank, _) = grant(&root)?;
    bank.reserve(&request("permit-r", 64), now())?;
    bank.begin("permit-r", now() + TimeDelta::seconds(1))?;
    // transport may have gone out; ack lost -> unknown. Caller must not retry
    // the physical send through this owner: a second begin is refused.
    bank.settle(
        "permit-r",
        ComputeSettlementV1::Unknown,
        now() + TimeDelta::seconds(2),
    )?;
    assert!(bank
        .begin("permit-r", now() + TimeDelta::seconds(3))
        .is_err());
    // a new permit under the same grant is a NEW reservation slot, counted,
    // and only legal while the frozen caps allow it
    bank.reserve(&request("permit-r2", 64), now() + TimeDelta::seconds(4))?;
    let st = bank.status()?;
    assert_eq!((st.reserved_sends, st.unknown_sends), (2, 1));
    Ok(())
}

#[test]
fn routes_cross_refuse_each_others_terms() -> TestResult {
    use recursive_agent_policy::{
        CampaignRouteV1, ANTHROPIC_CAMPAIGN_ROUTE_ID_V1, LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1,
    };
    let compute = CampaignRouteV1::select(LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1)?;
    let anthropic = CampaignRouteV1::select(ANTHROPIC_CAMPAIGN_ROUTE_ID_V1)?;
    assert_eq!(compute, CampaignRouteV1::LocalOllamaCompute);
    compute.admit_compute_terms(&terms())?;
    // Anthropic route cannot open a compute-terms context...
    assert!(anthropic.admit_compute_terms(&terms()).is_err());
    // ...and the compute route cannot accept a monetary tariff shape even
    // if it were tariff-admitted: the match arms are the boundary.
    let monetary = monetary_terms();
    assert!(compute.admit_monetary_terms(&monetary, &["any"]).is_err());
    Ok(())
}

fn monetary_terms() -> recursive_agent_policy::InferenceBudgetTermsV1 {
    recursive_agent_policy::InferenceBudgetTermsV1 {
        schema: "recursive-agent.inference-budget-terms/v1".into(),
        provider: "anthropic-oauth".into(),
        model: "claude-test".into(),
        api_mode: "messages".into(),
        reasoning_effort: "none".into(),
        tariff_digest: digest("anthropic-tariff"),
        limits: recursive_agent_policy::InferenceBudgetLimitsV1 {
            input_nanodollars_per_token: 1,
            output_nanodollars_per_token: 2,
            max_input_tokens_per_send: 1000,
            max_output_tokens_per_send: 100,
            max_total_input_tokens: 100_000,
            max_total_output_tokens: 10_000,
            max_sends: 4,
            max_total_nanodollars: 1_000_000,
        },
    }
}

fn compute_context(route: &str) -> recursive_agent_policy::ComputeCampaignContextV1 {
    recursive_agent_policy::ComputeCampaignContextV1 {
        schema: recursive_agent_policy::COMPUTE_CAMPAIGN_CONTEXT_SCHEMA_V1.into(),
        mission_contract_ref: format!("contract:{}", "b".repeat(64)),
        kanban_root_task_ref: "t_1e0c0d64".into(),
        route_id: route.into(),
        terms: terms(),
        software_generation: "c".repeat(64),
        not_before: now() - TimeDelta::seconds(60),
        expires_at: now() + TimeDelta::hours(1),
    }
}

#[test]
fn compute_campaign_start_refuses_other_routes_before_touching_the_bank() -> TestResult {
    let bank_root = dir("campaign-start")?;
    for route in [
        "anthropic-oauth-messages-v1",
        "openai-codex-business-responses-v1",
        "unknown-route",
    ] {
        let context = compute_context(route);
        let result = recursive_agent_policy::ComputeCampaignV1::start(&context, &bank_root, now());
        assert!(
            result.is_err(),
            "route {route} must not start a compute campaign"
        );
        assert!(
            !bank_root.join("compute-budget.v1.binding").exists()
                && !bank_root.join("compute-budget.v1.state").exists(),
            "a refused start must create no bank artifacts (route {route})"
        );
    }
    // expired window also refuses, still with zero bank artifacts
    let mut late = compute_context(recursive_agent_policy::LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1);
    late.expires_at = now() - TimeDelta::seconds(1);
    assert!(recursive_agent_policy::ComputeCampaignV1::start(&late, &bank_root, now()).is_err());
    assert!(!bank_root.join("compute-budget.v1.state").exists());
    Ok(())
}

#[test]
fn compute_campaign_start_admits_binds_and_runs_the_lifecycle() -> TestResult {
    let bank_root = dir("campaign-ok")?;
    let context = compute_context(recursive_agent_policy::LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1);
    let campaign = recursive_agent_policy::ComputeCampaignV1::start(&context, &bank_root, now())?;
    assert_eq!(campaign.grant().max_sends, 4);
    assert_eq!(
        campaign.grant().root_operation_id,
        context.mission_contract_ref
    );
    assert_eq!(campaign.terms_digest()?, terms().computed_digest()?.hex());
    campaign.reserve(&request("p1", 64), now())?;
    campaign.begin("p1", now() + TimeDelta::seconds(1))?;
    campaign.settle(
        "p1",
        ComputeSettlementV1::Completed {
            input_tokens_used: 54,
            output_tokens_used: 8,
            seconds_used: 2,
        },
        now() + TimeDelta::seconds(2),
    )?;
    let st = campaign.status()?;
    assert_eq!((st.reserved_sends, st.settled_sends), (1, 1));
    // a second process handle sees the identical bound state
    let reopened = ComputeBudgetBank::open(&bank_root)?;
    assert_eq!(reopened.read("p1")?, campaign.read("p1")?);
    // re-starting the same context is idempotent; a substituted terms artifact
    // conflicts instead of silently rebinding
    let again = recursive_agent_policy::ComputeCampaignV1::start(&context, &bank_root, now())?;
    assert_eq!(again.grant(), campaign.grant());
    let mut swapped = compute_context(recursive_agent_policy::LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1);
    swapped.terms.max_sends = 99;
    assert!(recursive_agent_policy::ComputeCampaignV1::start(&swapped, &bank_root, now()).is_err());
    Ok(())
}
