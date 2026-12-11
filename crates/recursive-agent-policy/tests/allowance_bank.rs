//! Allowance bank owner laws (RSI P6 / R08, Codex Business route).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

use chrono::{Duration, Utc};
use recursive_agent_policy::{
    allowance_bank_status_readonly, AllowanceBudgetBank, AllowanceBudgetTermsV1,
    AllowanceCampaignContextV1, AllowanceSendRequestV1, AllowanceSettlementV1, PolicyError,
    ALLOWANCE_CAMPAIGN_CONTEXT_SCHEMA_V1, ALLOWANCE_TERMS_SCHEMA_V1,
    OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1,
};

type R = Result<(), Box<dyn std::error::Error>>;

fn terms(max_sends: u64) -> AllowanceBudgetTermsV1 {
    AllowanceBudgetTermsV1 {
        schema: ALLOWANCE_TERMS_SCHEMA_V1.into(),
        route_id: OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1.into(),
        provider: "openai_compatible:https://chatgpt.com/backend-api/codex/responses".into(),
        model: "gpt-6-luna".into(),
        api_mode: "codex_responses".into(),
        credential_plan: "team".into(),
        paid_credits_disabled: true,
        max_sends,
        max_input_tokens_per_send: 64_000,
        max_output_tokens_per_send: 4_096,
        max_total_input_tokens: 64_000 * max_sends,
        max_total_output_tokens: 4_000 * max_sends,
        max_seconds_per_send: 300,
        max_seconds_total: 300 * max_sends,
    }
}

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn context(bank: &std::path::Path, max_sends: u64) -> AllowanceCampaignContextV1 {
    let now = Utc::now();
    AllowanceCampaignContextV1 {
        schema: ALLOWANCE_CAMPAIGN_CONTEXT_SCHEMA_V1.into(),
        mission_contract_ref: format!("contract:{}", "b".repeat(64)),
        kanban_root_task_ref: "task:t_1".into(),
        route_id: OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1.into(),
        terms: terms(max_sends),
        software_generation: "1".repeat(64),
        not_before: now - Duration::minutes(5),
        expires_at: now + Duration::hours(1),
        bank_dir: bank.to_path_buf(),
        send_timeout_ms: 300_000,
    }
}

fn req(id: &str, digest: char) -> AllowanceSendRequestV1 {
    AllowanceSendRequestV1 {
        permit_id: id.into(),
        request_digest: digest.to_string().repeat(64),
        input_tokens_bound: 10_000,
        output_tokens_bound: 4_000,
    }
}

fn observed(i: u64, o: u64) -> AllowanceSettlementV1 {
    AllowanceSettlementV1::Observed {
        response_digest: "c".repeat(64),
        input_tokens: i,
        output_tokens: o,
    }
}

#[test]
fn reserve_charges_full_bounds_and_retry_is_idempotent() -> R {
    let dir = private_dir();
    let bank = AllowanceBudgetBank::open_or_bind(&context(dir.path(), 3))?;
    let (_, already) = bank.reserve(&req("p1", 'a'), Utc::now())?;
    assert!(!already);
    let (_, already) = bank.reserve(&req("p1", 'a'), Utc::now())?;
    assert!(already);
    assert!(matches!(
        bank.reserve(&req("p1", 'b'), Utc::now()),
        Err(PolicyError::PermitStateConflict)
    ));
    let s = bank.status()?;
    assert_eq!(
        (
            s.reserved_sends,
            s.reserved_input_tokens,
            s.reserved_output_tokens
        ),
        (1, 10_000, 4_000)
    );
    Ok(())
}

#[test]
fn every_ceiling_refuses_before_any_send() -> R {
    let dir = private_dir();
    let bank = AllowanceBudgetBank::open_or_bind(&context(dir.path(), 2))?;
    bank.reserve(&req("p1", 'a'), Utc::now())?;
    bank.reserve(&req("p2", 'a'), Utc::now())?;
    assert!(matches!(
        bank.reserve(&req("p3", 'a'), Utc::now()),
        Err(PolicyError::BudgetOverrun(_))
    ));
    // Per-send bounds.
    let dir2 = private_dir();
    let bank2 = AllowanceBudgetBank::open_or_bind(&context(dir2.path(), 30))?;
    let mut big = req("p1", 'a');
    big.output_tokens_bound = 4_097;
    assert!(bank2.reserve(&big, Utc::now()).is_err());
    big.output_tokens_bound = 4_000;
    big.input_tokens_bound = 64_001;
    assert!(bank2.reserve(&big, Utc::now()).is_err());
    // Total output tokens: 30 * 4,000 = 120,000 leaves no room for a 31st send
    // even before the send count, and a 4,096 reservation pattern exhausts sooner.
    let dir3 = private_dir();
    let bank3 = AllowanceBudgetBank::open_or_bind(&context(dir3.path(), 30))?;
    let mut n = 0;
    loop {
        let mut r = req(&format!("p{n}"), 'a');
        r.output_tokens_bound = 4_096;
        match bank3.reserve(&r, Utc::now()) {
            Ok(_) => n += 1,
            Err(PolicyError::BudgetOverrun(_)) => break,
            Err(e) => return Err(e.into()),
        }
    }
    assert_eq!(n, 29); // 29 * 4,096 = 118,784; the 30th would exceed 120,000
    assert!(bank3.status()?.reserved_output_tokens <= 120_000);
    Ok(())
}

#[test]
fn begin_is_once_only_and_settlement_is_immutable_without_refund() -> R {
    let dir = private_dir();
    let bank = AllowanceBudgetBank::open_or_bind(&context(dir.path(), 3))?;
    bank.reserve(&req("p1", 'a'), Utc::now())?;
    assert!(matches!(
        bank.settle("p1", observed(1, 1), Utc::now()),
        Err(PolicyError::PermitStateConflict)
    ));
    bank.begin("p1", Utc::now())?;
    assert!(matches!(
        bank.begin("p1", Utc::now()),
        Err(PolicyError::PermitStateConflict)
    ));
    assert!(matches!(
        bank.settle("p1", observed(1, 4_001), Utc::now()),
        Err(PolicyError::BudgetOverrun(_))
    ));
    bank.settle("p1", observed(900, 120), Utc::now())?;
    bank.settle("p1", observed(900, 120), Utc::now())?; // identical replay is a no-op
    assert!(matches!(
        bank.settle(
            "p1",
            AllowanceSettlementV1::Unknown {
                evidence_digest: "d".repeat(64)
            },
            Utc::now()
        ),
        Err(PolicyError::PermitStateConflict)
    ));
    let s = bank.status()?;
    // Observed usage never reduces the charge.
    assert_eq!(
        (s.settled_sends, s.reserved_output_tokens, s.unsettled_sends),
        (1, 4_000, 0)
    );
    Ok(())
}

#[test]
fn reopen_keeps_state_orphans_stay_charged_and_a_second_owner_is_refused() -> R {
    let dir = private_dir();
    let ctx = context(dir.path(), 3);
    {
        let bank = AllowanceBudgetBank::open_or_bind(&ctx)?;
        bank.reserve(&req("p1", 'a'), Utc::now())?;
        bank.begin("p1", Utc::now())?;
        // Exclusive lock: a second owner on the same bank is refused.
        assert!(matches!(
            AllowanceBudgetBank::open_or_bind(&ctx),
            Err(PolicyError::PermitStateConflict)
        ));
    }
    let bank = AllowanceBudgetBank::open_or_bind(&ctx)?;
    let orphans = bank.orphans()?;
    assert_eq!(orphans.len(), 1);
    assert_eq!(bank.status()?.unsettled_sends, 1);
    bank.settle(
        "p1",
        AllowanceSettlementV1::Unknown {
            evidence_digest: "e".repeat(64),
        },
        Utc::now(),
    )?;
    let s = bank.status()?;
    assert_eq!(
        (s.unknown_sends, s.unsettled_sends, s.reserved_sends),
        (1, 0, 1)
    );
    Ok(())
}

#[test]
fn a_different_context_or_interrupted_bind_never_replenishes() -> R {
    let dir = private_dir();
    let ctx = context(dir.path(), 3);
    drop(AllowanceBudgetBank::open_or_bind(&ctx)?);
    let mut other = ctx.clone();
    other.terms.max_sends = 4;
    other.terms.max_total_input_tokens = 64_000 * 4;
    other.terms.max_total_output_tokens = 16_000;
    other.terms.max_seconds_total = 1_200;
    assert!(matches!(
        AllowanceBudgetBank::open_or_bind(&other),
        Err(PolicyError::PermitStateConflict)
    ));
    // Marker without state.
    std::fs::remove_file(dir.path().join("allowance-budget.v1.state"))?;
    assert!(matches!(
        AllowanceBudgetBank::open_or_bind(&ctx),
        Err(PolicyError::PermitStateConflict)
    ));
    Ok(())
}

#[test]
fn admission_runs_before_the_bank_is_touched() -> R {
    let dir = private_dir();
    let mut ctx = context(dir.path(), 3);
    ctx.route_id = "anthropic-oauth-messages-v1".into();
    assert!(AllowanceBudgetBank::open_or_bind(&ctx).is_err());
    let mut ctx2 = context(dir.path(), 3);
    ctx2.terms.paid_credits_disabled = false;
    assert!(AllowanceBudgetBank::open_or_bind(&ctx2).is_err());
    let mut ctx3 = context(dir.path(), 3);
    ctx3.send_timeout_ms = 300_001;
    assert!(AllowanceBudgetBank::open_or_bind(&ctx3).is_err());
    assert_eq!(
        std::fs::read_dir(dir.path())?.count(),
        0,
        "a refused context must create nothing"
    );
    // Unsafe bank dir.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
    assert!(AllowanceBudgetBank::open_or_bind(&context(dir.path(), 3)).is_err());
    Ok(())
}

#[test]
fn context_json_is_closed_and_status_readonly_creates_nothing() -> R {
    let dir = private_dir();
    let ctx = context(dir.path(), 3);
    let mut value = serde_json::to_value(&ctx)?;
    assert_eq!(
        AllowanceCampaignContextV1::from_bytes(&serde_json::to_vec(&value)?)?,
        ctx
    );
    value["max_total_nanodollars"] = serde_json::json!(1);
    assert!(AllowanceCampaignContextV1::from_bytes(&serde_json::to_vec(&value)?).is_err());
    let (bound, s) = allowance_bank_status_readonly(&ctx)?;
    assert!(!bound);
    assert_eq!(s.reserved_sends, 0);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
    let bank = AllowanceBudgetBank::open_or_bind(&ctx)?;
    bank.reserve(&req("p1", 'a'), Utc::now())?;
    let (bound, s) = allowance_bank_status_readonly(&ctx)?;
    assert!(bound);
    assert_eq!(s.reserved_sends, 1);
    Ok(())
}

#[test]
fn expired_window_refuses_spend_but_accepts_unknown_settlement() -> R {
    let dir = private_dir();
    let ctx = context(dir.path(), 3);
    let bank = AllowanceBudgetBank::open_or_bind(&ctx)?;
    bank.reserve(&req("p1", 'a'), Utc::now())?;
    bank.begin("p1", Utc::now())?;
    let later = ctx.expires_at + Duration::seconds(1);
    assert!(bank.reserve(&req("p2", 'a'), later).is_err());
    bank.settle(
        "p1",
        AllowanceSettlementV1::Unknown {
            evidence_digest: "e".repeat(64),
        },
        later,
    )?;
    Ok(())
}
