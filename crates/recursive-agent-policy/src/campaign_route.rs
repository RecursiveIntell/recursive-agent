//! Native campaign route selection, before any campaign authority is opened.
//!
//! A route id selects a policy; it is not a provider permit or a funding grant.
//! A subscription allowance is not a V1 monetary tariff.

use crate::{
    admit_anthropic_terms, AllowanceBudgetTermsV1, ComputeBudgetTermsV1, InferenceBudgetTermsV1,
    PolicyError,
};

/// Historical Anthropic route id. Keep this spelling for existing receipts.
pub const ANTHROPIC_CAMPAIGN_ROUTE_ID_V1: &str = "anthropic-oauth-messages-v1";

/// Local-compute route id: loopback Ollama only, $0, no provider egress.
/// Enabled at this policy layer ONLY; the daemon's monetary context schema
/// cannot carry compute terms, so no campaign authority opens through this
/// id until a compute context schema exists and is tested.
pub const LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1: &str = "local-ollama-compute-v1";
/// Business OAuth Codex subscription allowance route (never monetary).
pub const OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1: &str = "openai-codex-business-oauth-v1";

/// One of the route policies currently supported by the native owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignRouteV1 {
    AnthropicOAuthMessages,
    LocalOllamaCompute,
    OpenAiCodexBusinessOauth,
}

impl CampaignRouteV1 {
    /// Resolve only exact, enabled route ids. Do not fall back to another policy.
    pub fn select(route_id: &str) -> Result<Self, PolicyError> {
        match route_id {
            ANTHROPIC_CAMPAIGN_ROUTE_ID_V1 => Ok(Self::AnthropicOAuthMessages),
            LOCAL_COMPUTE_CAMPAIGN_ROUTE_ID_V1 => Ok(Self::LocalOllamaCompute),
            OPENAI_CODEX_BUSINESS_OAUTH_ROUTE_ID_V1 => Ok(Self::OpenAiCodexBusinessOauth),
            _ => Err(PolicyError::InvalidLease(
                "campaign context: route id is not the enumerated campaign route".into(),
            )),
        }
    }

    /// Apply the selected route's own terms policy, not another route's tariff.
    /// The compute route admits no monetary terms; the monetary routes admit no
    /// compute terms. A subscription allowance is never expressed as a tariff.
    pub fn admit_monetary_terms(
        self,
        terms: &InferenceBudgetTermsV1,
        admitted_tariff_ids: &[&str],
    ) -> Result<(), PolicyError> {
        match self {
            Self::AnthropicOAuthMessages => admit_anthropic_terms(terms, admitted_tariff_ids),
            Self::LocalOllamaCompute => Err(PolicyError::InvalidLease(
                "campaign context: the local-compute route admits no monetary terms".into(),
            )),
            Self::OpenAiCodexBusinessOauth => Err(PolicyError::InvalidLease(
                "campaign context: the allowance route admits no monetary terms".into(),
            )),
        }
    }

    /// Apply the selected route's own compute policy. Anthropic admits no
    /// compute terms; the compute route validates the pinned transport shape.
    pub fn admit_compute_terms(self, terms: &ComputeBudgetTermsV1) -> Result<(), PolicyError> {
        match self {
            Self::LocalOllamaCompute => {
                terms.validate()?;
                Ok(())
            }
            Self::OpenAiCodexBusinessOauth | Self::AnthropicOAuthMessages => {
                Err(PolicyError::InvalidLease(
                    "campaign context: only the local-compute route admits compute terms".into(),
                ))
            }
        }
    }

    /// Apply the Codex subscription allowance's pinned route and resource terms.
    pub fn admit_allowance_terms(self, terms: &AllowanceBudgetTermsV1) -> Result<(), PolicyError> {
        match self {
            Self::OpenAiCodexBusinessOauth => terms.validate(),
            _ => Err(PolicyError::InvalidLease(
                "campaign context: only the Codex allowance route admits allowance terms".into(),
            )),
        }
    }
}
