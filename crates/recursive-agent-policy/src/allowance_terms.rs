//! Closed resource-only terms for the pinned Luna Codex subscription allowance.
use crate::{PolicyError, OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1};
use recursive_agent_contracts::{content_digest, parse_strict_json_value, ContentDigest};

pub const ALLOWANCE_TERMS_SCHEMA_V1: &str = "recursive-agent.allowance-budget-terms/v1";
pub const ALLOWANCE_CAMPAIGN_CONTEXT_SCHEMA_V1: &str =
    "recursive-agent.campaign-allowance-context/v1";
const MAX_SENDS: u64 = 4096;
const MAX_TOKENS: u64 = 32_000_000;
const MAX_SECONDS: u64 = 86_400;

fn invalid() -> PolicyError {
    PolicyError::InvalidLease("allowance terms identity, shape or bounds rejected".into())
}

/// No price, money, or paid-credit field exists in this schema.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceBudgetTermsV1 {
    pub schema: String,
    pub route_id: String,
    /// Exact provider identity string (matches dispatch_route's provider_identity).
    pub provider: String,
    pub model: String,
    pub api_mode: String,
    /// Must equal "team".
    pub credential_plan: String,
    /// Must equal true; a route that enables paid credits is refused at admission.
    pub paid_credits_disabled: bool,
    pub max_sends: u64,
    pub max_input_tokens_per_send: u64,
    pub max_output_tokens_per_send: u64,
    pub max_total_input_tokens: u64,
    pub max_total_output_tokens: u64,
    pub max_seconds_per_send: u64,
    pub max_seconds_total: u64,
}

impl AllowanceBudgetTermsV1 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != ALLOWANCE_TERMS_SCHEMA_V1
            || self.route_id != OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1
            || self.provider != "openai_compatible:https://chatgpt.com/backend-api/codex/responses"
            || self.model != "gpt-6-luna"
            || self.api_mode != "codex_responses"
            || self.credential_plan != "team"
            || !self.paid_credits_disabled
        {
            return Err(invalid());
        }
        let tokens = [
            self.max_input_tokens_per_send,
            self.max_output_tokens_per_send,
            self.max_total_input_tokens,
            self.max_total_output_tokens,
        ];
        if tokens.iter().any(|v| *v == 0 || *v > MAX_TOKENS)
            || self.max_input_tokens_per_send > self.max_total_input_tokens
            || self.max_output_tokens_per_send > self.max_total_output_tokens
            || self.max_sends == 0
            || self.max_sends > MAX_SENDS
            || self.max_seconds_per_send == 0
            || self.max_seconds_per_send > MAX_SECONDS
            || self.max_seconds_total < self.max_seconds_per_send
            || self.max_seconds_total > MAX_SECONDS
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn computed_digest(&self) -> Result<ContentDigest, PolicyError> {
        self.validate()?;
        Ok(content_digest(self)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() > 65_536 {
            return Err(invalid());
        }
        let value = parse_strict_json_value(bytes).map_err(|_| invalid())?;
        if !value.is_object() {
            return Err(invalid());
        }
        let terms: Self = serde_json::from_value(value)?;
        terms.validate()?;
        Ok(terms)
    }
}

/// Schema digest helper for callers that need a string without weakening validation.
pub fn allowance_terms_digest(terms: &AllowanceBudgetTermsV1) -> Result<String, PolicyError> {
    Ok(terms.computed_digest()?.hex().to_string())
}
