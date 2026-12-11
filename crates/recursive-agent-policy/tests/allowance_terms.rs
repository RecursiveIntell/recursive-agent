use recursive_agent_policy::{
    AllowanceBudgetTermsV1, CampaignRouteV1, ALLOWANCE_TERMS_SCHEMA_V1,
    OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1,
};

fn terms() -> Result<AllowanceBudgetTermsV1, Box<dyn std::error::Error>> {
    Ok(AllowanceBudgetTermsV1 {
        schema: ALLOWANCE_TERMS_SCHEMA_V1.into(),
        route_id: OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1.into(),
        provider: "openai_compatible:https://chatgpt.com/backend-api/codex/responses".into(),
        model: "gpt-6-luna".into(),
        api_mode: "codex_responses".into(),
        credential_plan: "team".into(),
        paid_credits_disabled: true,
        max_sends: 30,
        max_input_tokens_per_send: 64_000,
        max_output_tokens_per_send: 4_096,
        max_total_input_tokens: 1_920_000,
        max_total_output_tokens: 120_000,
        max_seconds_per_send: 300,
        max_seconds_total: 9_000,
    })
}

#[test]
fn allowance_terms_are_pinned_closed_and_resource_bounded() -> Result<(), Box<dyn std::error::Error>>
{
    let value = terms()?;
    assert!(value.validate().is_ok());
    let encoded = serde_json::to_vec(&value)?;
    assert_eq!(AllowanceBudgetTermsV1::from_bytes(&encoded)?, value);
    let mut wrong_model = value.clone();
    wrong_model.model = "other".into();
    assert!(wrong_model.validate().is_err());
    let mut bad_caps = value.clone();
    bad_caps.max_output_tokens_per_send = 0;
    assert!(bad_caps.validate().is_err());
    let mut paid = value.clone();
    paid.paid_credits_disabled = false;
    assert!(paid.validate().is_err());
    let mut unknown: serde_json::Value = serde_json::from_slice(&encoded)?;
    unknown["money"] = serde_json::json!(1);
    assert!(AllowanceBudgetTermsV1::from_bytes(&serde_json::to_vec(&unknown)?).is_err());
    Ok(())
}

#[test]
fn route_selection_is_exact_and_admission_is_exclusive() -> Result<(), Box<dyn std::error::Error>> {
    let route = CampaignRouteV1::select(OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1)?;
    route.admit_allowance_terms(&terms()?)?;
    assert!(route.admit_allowance_terms(&terms()?).is_ok());
    assert!(route.admit_compute_terms(&compute_terms()?).is_err());
    assert!(CampaignRouteV1::select("openai-codex-business-oauth").is_err());
    assert!(CampaignRouteV1::select("unknown").is_err());
    Ok(())
}

fn compute_terms(
) -> Result<recursive_agent_policy::ComputeBudgetTermsV1, Box<dyn std::error::Error>> {
    use recursive_agent_contracts::ContentDigest;
    Ok(recursive_agent_policy::ComputeBudgetTermsV1 {
        schema: recursive_agent_policy::COMPUTE_TERMS_SCHEMA_V1.into(),
        provider: recursive_agent_policy::LOCAL_OLLAMA_PROVIDER_V1.into(),
        model_ref: "model".into(),
        api_mode: "ollama-generate".into(),
        model_manifest_digest: ContentDigest::from_hex("a".repeat(64))?,
        cloud_fallback_disabled: true,
        max_input_tokens_per_send: 10,
        max_output_tokens_per_send: 10,
        max_total_input_tokens: 10,
        max_total_output_tokens: 10,
        max_sends: 1,
        max_seconds_per_send: 1,
        max_seconds_total: 1,
    })
}
