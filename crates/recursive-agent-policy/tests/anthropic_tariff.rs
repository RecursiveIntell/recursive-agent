//! T19: the pinned Anthropic list-price table and terms admission. Pure and
//! offline; admission grants no money, permit or network authority.
use recursive_agent_contracts::content_digest;
use recursive_agent_policy::{
    admit_anthropic_terms, AnthropicListTariffEntryV1, InferenceBudgetLimitsV1,
    InferenceBudgetTermsV1, ANTHROPIC_HAIKU_5_5_TARIFF_ID, ANTHROPIC_LIST_TARIFF_TABLE_V1,
    ANTHROPIC_SONNET_5_5_TARIFF_ID, ANTHROPIC_TARIFF_SOURCE_SHA256,
    ANTHROPIC_TARIFF_VERSION_PREFIX,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Retained snapshot values, copied verbatim from
/// `evidence/p6/ANTHROPIC_TARIFF_SNAPSHOT_20261129.md` (USD per MTok strings).
const SNAPSHOT_SHA256: &str = "0f6deb28aacef431995b73e5eb024c86823df8189750045a86f9846e2dcaa2df";
const SNAPSHOT_HAIKU_USD_PER_MTOK: (&str, &str) = ("0.10", "0.50");
const SNAPSHOT_SONNET_USD_PER_MTOK: (&str, &str) = ("2.00", "10.00");
const ADMIT_BOTH: [&str; 2] = [
    ANTHROPIC_HAIKU_5_5_TARIFF_ID,
    ANTHROPIC_SONNET_5_5_TARIFF_ID,
];

/// Exact decimal USD/MTok -> nanodollars/token (x1000), integers only.
fn usd_per_mtok_to_nd_per_token(text: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let (whole, frac) = text.split_once('.').ok_or("snapshot rate has no point")?;
    if frac.len() != 2 {
        return Err("snapshot rate must carry exactly two decimals".into());
    }
    let cents: u64 = whole.parse::<u64>()? * 100 + frac.parse::<u64>()?;
    // 1 USD/MTok = 1e9 nd / 1e6 tok = 1000 nd/tok; one cent/MTok = 10 nd/tok.
    Ok(cents * 10)
}

fn entry(index: usize) -> Result<&'static AnthropicListTariffEntryV1, Box<dyn std::error::Error>> {
    Ok(ANTHROPIC_LIST_TARIFF_TABLE_V1
        .get(index)
        .ok_or("tariff entry missing")?)
}

fn terms_for(
    index: usize,
    max_in: u64,
    max_out: u64,
) -> Result<InferenceBudgetTermsV1, Box<dyn std::error::Error>> {
    let e = entry(index)?;
    Ok(InferenceBudgetTermsV1 {
        schema: "recursive-agent.inference-budget-terms/v1".into(),
        provider: e.provider_identity.to_string(),
        model: e.model_ref.to_string(),
        api_mode: e.api_mode.to_string(),
        reasoning_effort: "none".into(),
        tariff_digest: e.digest()?,
        limits: InferenceBudgetLimitsV1 {
            input_nanodollars_per_token: e.input_nanodollars_per_token,
            output_nanodollars_per_token: e.output_nanodollars_per_token,
            max_input_tokens_per_send: max_in,
            max_output_tokens_per_send: max_out,
            max_total_input_tokens: max_in * 4,
            max_total_output_tokens: max_out * 4,
            max_sends: 4,
            max_total_nanodollars: 10_000_000_000,
        },
    })
}
fn haiku() -> Result<InferenceBudgetTermsV1, Box<dyn std::error::Error>> {
    terms_for(0, 60_000, 4_096)
}
fn sonnet() -> Result<InferenceBudgetTermsV1, Box<dyn std::error::Error>> {
    terms_for(1, 20_000, 4_096)
}

#[test]
fn table_constants_equal_snapshot_rates_and_source_digest() -> TestResult {
    assert_eq!(ANTHROPIC_TARIFF_SOURCE_SHA256, SNAPSHOT_SHA256);
    let (h_in, h_out) = SNAPSHOT_HAIKU_USD_PER_MTOK;
    let (s_in, s_out) = SNAPSHOT_SONNET_USD_PER_MTOK;
    let haiku = entry(0)?;
    let sonnet = entry(1)?;
    assert_eq!(
        haiku.input_nanodollars_per_token,
        usd_per_mtok_to_nd_per_token(h_in)?
    );
    assert_eq!(
        haiku.output_nanodollars_per_token,
        usd_per_mtok_to_nd_per_token(h_out)?
    );
    assert_eq!(
        sonnet.input_nanodollars_per_token,
        usd_per_mtok_to_nd_per_token(s_in)?
    );
    assert_eq!(
        sonnet.output_nanodollars_per_token,
        usd_per_mtok_to_nd_per_token(s_out)?
    );
    // Literal pin, so a typo in both the conversion and the table cannot agree.
    assert_eq!(
        (
            haiku.input_nanodollars_per_token,
            haiku.output_nanodollars_per_token
        ),
        (100, 500)
    );
    assert_eq!(
        (
            sonnet.input_nanodollars_per_token,
            sonnet.output_nanodollars_per_token
        ),
        (2_000, 10_000)
    );
    assert_eq!(haiku.max_input_tokens_cap, 100_000);
    // Program pin: no entry admits an effectively unbounded per-send input quote.
    assert_eq!(sonnet.max_input_tokens_cap, 100_000);
    for e in &ANTHROPIC_LIST_TARIFF_TABLE_V1 {
        assert_eq!(e.source_sha256, SNAPSHOT_SHA256);
        assert_eq!(e.retrieved_on, "2026-11-29");
        assert!(e.tariff_id.starts_with(ANTHROPIC_TARIFF_VERSION_PREFIX));
        assert_eq!(e.api_mode, "anthropic_messages");
        assert_eq!(e.reasoning_effort, "none");
    }
    assert_eq!(haiku.tariff_id, ANTHROPIC_HAIKU_5_5_TARIFF_ID);
    assert_eq!(sonnet.tariff_id, ANTHROPIC_SONNET_5_5_TARIFF_ID);
    assert_eq!(haiku.model_ref, "claude-haiku-5-5");
    assert_eq!(sonnet.model_ref, "claude-sonnet-5-5");
    Ok(())
}

#[test]
fn entry_digests_are_canonical_distinct_and_edit_sensitive() -> TestResult {
    let haiku = entry(0)?;
    let sonnet = entry(1)?;
    assert_eq!(haiku.digest()?, content_digest(haiku)?);
    assert_ne!(haiku.digest()?, sonnet.digest()?);
    let mut edited = haiku.clone();
    edited.input_nanodollars_per_token += 1;
    assert_ne!(edited.digest()?, haiku.digest()?);
    let mut edited = haiku.clone();
    edited.tariff_id = "anthropic-list-2026-11-29/haiku-5-5b".into();
    assert_ne!(edited.digest()?, haiku.digest()?);
    // Closed wire shape: round-trips, and an unknown field is refused.
    let wire = serde_json::to_value(haiku)?;
    let back: AnthropicListTariffEntryV1 = serde_json::from_value(wire.clone())?;
    assert_eq!(&back, haiku);
    let mut extra = wire;
    extra["surprise"] = serde_json::json!(1);
    assert!(serde_json::from_value::<AnthropicListTariffEntryV1>(extra).is_err());
    Ok(())
}

#[test]
fn valid_terms_pass_and_haiku_quote_matches_contract_arithmetic() -> TestResult {
    let h = haiku()?;
    admit_anthropic_terms(&h, &ADMIT_BOTH)?;
    admit_anthropic_terms(&h, &[ANTHROPIC_HAIKU_5_5_TARIFF_ID])?;
    assert_eq!(h.limits.quote_nanodollars()?, 60_000 * 100 + 4_096 * 500);
    assert_eq!(h.limits.quote_nanodollars()?, 8_048_000);
    let s = sonnet()?;
    admit_anthropic_terms(&s, &ADMIT_BOTH)?;
    assert_eq!(
        s.limits.quote_nanodollars()?,
        20_000 * 2_000 + 4_096 * 10_000
    );
    Ok(())
}

#[test]
fn contract_decision_sizing_fits_the_first_grant() -> TestResult {
    let mut h = haiku()?;
    h.limits.max_sends = 1024;
    h.limits.max_total_input_tokens = 1024 * 60_000;
    h.limits.max_total_output_tokens = 1024 * 4_096;
    h.limits.max_total_nanodollars = 10_000_000_000;
    admit_anthropic_terms(&h, &ADMIT_BOTH)?;
    let worst = h.limits.quote_nanodollars()? * h.limits.max_sends;
    assert_eq!(worst, 8_241_152_000);
    assert!(worst <= 10_000_000_000);
    Ok(())
}

#[test]
fn wrong_input_or_output_rate_refuses() -> TestResult {
    let mut t = haiku()?;
    t.limits.input_nanodollars_per_token += 1;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    let mut t = haiku()?;
    t.limits.input_nanodollars_per_token -= 1;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    let mut t = haiku()?;
    t.limits.output_nanodollars_per_token += 1;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    let mut t = haiku()?;
    t.limits.output_nanodollars_per_token -= 1;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    Ok(())
}

#[test]
fn swapped_model_or_rates_refuse() -> TestResult {
    // Haiku entry digest with the Sonnet model id.
    let mut t = haiku()?;
    t.model = "claude-sonnet-5-5".into();
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    // Haiku entry digest with Sonnet's (more expensive) rates.
    let mut t = haiku()?;
    t.limits.input_nanodollars_per_token = 2_000;
    t.limits.output_nanodollars_per_token = 10_000;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    // Sonnet entry digest with the Haiku model id and Haiku rates.
    let mut t = sonnet()?;
    t.model = "claude-haiku-5-5".into();
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    let mut t = sonnet()?;
    t.limits.input_nanodollars_per_token = 100;
    t.limits.output_nanodollars_per_token = 500;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    // Aliases and dated ids are not the exact model.
    for alias in [
        "claude-haiku-5-5-20261129",
        "claude-haiku-5-5-latest",
        "CLAUDE-HAIKU-5-5",
    ] {
        let mut t = haiku()?;
        t.model = alias.into();
        assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err(), "{alias}");
    }
    Ok(())
}

#[test]
fn provider_and_api_mode_must_match_exactly() -> TestResult {
    let mut t = haiku()?;
    t.provider = "anthropic:https://api.anthropic.com/v1/messages?beta=true".into();
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    let mut t = haiku()?;
    t.provider = "openai-codex".into();
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    let mut t = haiku()?;
    t.api_mode = "responses".into();
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    Ok(())
}

#[test]
fn unknown_or_edited_tariff_digest_refuses() -> TestResult {
    let mut t = haiku()?;
    t.tariff_digest = content_digest(&"not a pinned tariff entry")?;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    // A digest of a Haiku entry whose rate was edited is not in the table.
    let mut edited = entry(0)?.clone();
    edited.input_nanodollars_per_token = 1;
    let mut t = haiku()?;
    t.tariff_digest = edited.digest()?;
    t.limits.input_nanodollars_per_token = 1;
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    Ok(())
}

#[test]
fn reasoning_effort_other_than_none_refuses() -> TestResult {
    for effort in ["low", "medium", "high", "xhigh", "None", ""] {
        let mut t = haiku()?;
        t.reasoning_effort = effort.into();
        assert!(
            admit_anthropic_terms(&t, &ADMIT_BOTH).is_err(),
            "{effort:?}"
        );
    }
    Ok(())
}

#[test]
fn input_bound_cap_is_inclusive_and_enforced() -> TestResult {
    let cap = entry(0)?.max_input_tokens_cap;
    let mut at_cap = haiku()?;
    at_cap.limits.max_input_tokens_per_send = cap;
    at_cap.limits.max_total_input_tokens = cap * 4;
    at_cap.limits.max_total_nanodollars = 10_000_000_000;
    admit_anthropic_terms(&at_cap, &ADMIT_BOTH)?;
    let mut over = haiku()?;
    over.limits.max_input_tokens_per_send = cap + 1;
    over.limits.max_total_input_tokens = (cap + 1) * 4;
    over.validate()?; // well-formed terms: only the tariff cap refuses it
    assert!(admit_anthropic_terms(&over, &ADMIT_BOTH).is_err());
    Ok(())
}

#[test]
fn tariff_id_not_admitted_by_the_caller_refuses() -> TestResult {
    let h = haiku()?;
    assert!(admit_anthropic_terms(&h, &[]).is_err());
    assert!(admit_anthropic_terms(&h, &[ANTHROPIC_SONNET_5_5_TARIFF_ID]).is_err());
    assert!(admit_anthropic_terms(&h, &["anthropic-list-2026-11-29"]).is_err());
    assert!(admit_anthropic_terms(&h, &["anthropic-list-2026-11-29/haiku-5-5 "]).is_err());
    let s = sonnet()?;
    assert!(admit_anthropic_terms(&s, &[ANTHROPIC_HAIKU_5_5_TARIFF_ID]).is_err());
    Ok(())
}

#[test]
fn structurally_invalid_terms_refuse_even_when_every_tariff_field_matches() -> TestResult {
    let mut t = haiku()?;
    t.schema = "recursive-agent.inference-budget-terms/v2".into();
    assert!(t.validate().is_err());
    assert!(admit_anthropic_terms(&t, &ADMIT_BOTH).is_err());
    Ok(())
}
