//! Pinned Anthropic list-price tariff table and terms admission.
//!
//! This is data plus a pure check. It is not a bank, a provider permit, a
//! tariff oracle or any egress capability: it only decides whether an already
//! well-formed [`InferenceBudgetTermsV1`] carries exactly one of the reviewed,
//! dated, digest-pinned entries below. The owner never looks a price up at
//! runtime; a price change is a new entry, a new `tariff_id`, a new digest, a
//! new terms digest and therefore a new campaign bank. Accounting law stays in
//! the existing owner: every send is charged its full per-send quote.
use crate::{InferenceBudgetTermsV1, PolicyError};
use recursive_agent_contracts::{content_digest, ContentDigest};
use std::borrow::Cow;

/// Provider identity string every Anthropic entry is pinned to.
///
/// PLACEHOLDER: this is the INFERRED resolved route string
/// (`"anthropic:" + endpoint`) from the P6/R08 contract §2.3. It MUST be
/// re-pinned in slice S4 from a recorded, offline-built Anthropic request
/// builder URL before any campaign is enrolled; changing it changes every
/// entry digest and therefore requires a new tariff id.
pub const ANTHROPIC_PROVIDER_IDENTITY_PLACEHOLDER: &str =
    "anthropic:https://api.anthropic.com/v1/messages";

/// Version prefix shared by every tariff id of the 2026-11-29 snapshot.
pub const ANTHROPIC_TARIFF_VERSION_PREFIX: &str = "anthropic-list-2026-11-29";
/// Tariff id of the Haiku 5.5 entry.
pub const ANTHROPIC_HAIKU_5_5_TARIFF_ID: &str = "anthropic-list-2026-11-29/haiku-5-5";
/// Tariff id of the Sonnet 5.5 entry.
pub const ANTHROPIC_SONNET_5_5_TARIFF_ID: &str = "anthropic-list-2026-11-29/sonnet-5-5";

const SOURCE_URL: &str = "https://platform.claude.com/docs/en/about-claude/pricing";
const RETRIEVED_ON: &str = "2026-11-29";
/// sha256 of the operator-captured pricing page the rates were read from.
pub const ANTHROPIC_TARIFF_SOURCE_SHA256: &str =
    "0f6deb28aacef431995b73e5eb024c86823df8189750045a86f9846e2dcaa2df";

/// One reviewed list-price entry. Closed canonical record; its
/// [`content_digest`] is the only value `terms.tariff_digest` may carry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnthropicListTariffEntryV1 {
    pub tariff_id: Cow<'static, str>,
    pub provider_identity: Cow<'static, str>,
    pub model_ref: Cow<'static, str>,
    pub api_mode: Cow<'static, str>,
    pub reasoning_effort: Cow<'static, str>,
    pub input_nanodollars_per_token: u64,
    pub output_nanodollars_per_token: u64,
    pub max_input_tokens_cap: u64,
    pub source_url: Cow<'static, str>,
    pub retrieved_on: Cow<'static, str>,
    pub source_sha256: Cow<'static, str>,
}

impl AnthropicListTariffEntryV1 {
    /// Canonical digest an admitted terms record must carry as `tariff_digest`.
    pub fn digest(&self) -> Result<ContentDigest, PolicyError> {
        Ok(content_digest(self)?)
    }
}

/// Append-only table. Superseded entries stay so historical banks remain
/// readable; which ids may be newly bound is chosen by the caller of
/// [`admit_anthropic_terms`].
pub const ANTHROPIC_LIST_TARIFF_TABLE_V1: [AnthropicListTariffEntryV1; 2] = [
    AnthropicListTariffEntryV1 {
        tariff_id: Cow::Borrowed(ANTHROPIC_HAIKU_5_5_TARIFF_ID),
        provider_identity: Cow::Borrowed(ANTHROPIC_PROVIDER_IDENTITY_PLACEHOLDER),
        model_ref: Cow::Borrowed("claude-haiku-5-5"),
        api_mode: Cow::Borrowed("anthropic_messages"),
        reasoning_effort: Cow::Borrowed("none"),
        input_nanodollars_per_token: 100,
        output_nanodollars_per_token: 500,
        // The >100k-token 5x tier is never admitted, only refused.
        max_input_tokens_cap: 100_000,
        source_url: Cow::Borrowed(SOURCE_URL),
        retrieved_on: Cow::Borrowed(RETRIEVED_ON),
        source_sha256: Cow::Borrowed(ANTHROPIC_TARIFF_SOURCE_SHA256),
    },
    AnthropicListTariffEntryV1 {
        tariff_id: Cow::Borrowed(ANTHROPIC_SONNET_5_5_TARIFF_ID),
        provider_identity: Cow::Borrowed(ANTHROPIC_PROVIDER_IDENTITY_PLACEHOLDER),
        model_ref: Cow::Borrowed("claude-sonnet-5-5"),
        api_mode: Cow::Borrowed("anthropic_messages"),
        reasoning_effort: Cow::Borrowed("none"),
        input_nanodollars_per_token: 2_000,
        output_nanodollars_per_token: 10_000,
        // The snapshot lists no Sonnet tier boundary. The program still pins a
        // per-send input ceiling (same 100k bound as Haiku) so no Sonnet campaign
        // can be enrolled with an effectively unbounded per-send input quote.
        max_input_tokens_cap: 100_000,
        source_url: Cow::Borrowed(SOURCE_URL),
        retrieved_on: Cow::Borrowed(RETRIEVED_ON),
        source_sha256: Cow::Borrowed(ANTHROPIC_TARIFF_SOURCE_SHA256),
    },
];

fn refuse(reason: &'static str) -> PolicyError {
    PolicyError::InvalidLease(format!("anthropic tariff admission refused: {reason}"))
}

/// Pure admission of campaign terms against the pinned table.
///
/// `admitted_ids` is the operator/startup selection of tariff ids that may be
/// newly bound; an entry that exists in the table but is not listed is
/// refused. Succeeding grants no money, permit or network authority.
pub fn admit_anthropic_terms(
    terms: &InferenceBudgetTermsV1,
    admitted_ids: &[&str],
) -> Result<(), PolicyError> {
    terms.validate()?;
    let mut matched = None;
    for entry in &ANTHROPIC_LIST_TARIFF_TABLE_V1 {
        if entry.digest()? == terms.tariff_digest {
            matched = Some(entry);
            break;
        }
    }
    let entry = matched.ok_or_else(|| refuse("tariff digest is not in the pinned table"))?;
    if !admitted_ids.contains(&entry.tariff_id.as_ref()) {
        return Err(refuse("tariff id is not admitted by the caller"));
    }
    if terms.provider != entry.provider_identity {
        return Err(refuse("provider identity differs from the tariff entry"));
    }
    if terms.model != entry.model_ref {
        return Err(refuse("model differs from the tariff entry"));
    }
    if terms.api_mode != entry.api_mode {
        return Err(refuse("api mode differs from the tariff entry"));
    }
    if terms.reasoning_effort != entry.reasoning_effort {
        return Err(refuse("reasoning effort must be none"));
    }
    if terms.limits.input_nanodollars_per_token != entry.input_nanodollars_per_token {
        return Err(refuse("input rate differs from the tariff entry"));
    }
    if terms.limits.output_nanodollars_per_token != entry.output_nanodollars_per_token {
        return Err(refuse("output rate differs from the tariff entry"));
    }
    if terms.limits.max_input_tokens_per_send > entry.max_input_tokens_cap {
        return Err(refuse("per-send input bound exceeds the tariff cap"));
    }
    Ok(())
}
