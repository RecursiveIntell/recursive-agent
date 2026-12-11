//! Closed wire shapes for the campaign inference verbs.
//!
//! The server builds every response from these exact structs and a client
//! parses with the same structs. All fields are required and unknown fields
//! are rejected, so the response key set is exact. Anything that does not
//! parse exactly (an old daemon's `runtime_error` frame, a missing or extra
//! key, a wrong `contract`, an unknown denial code, a foreign `request_id`) is
//! a denial: the caller sends zero bytes.

use recursive_agent_runner::{CampaignInferenceDenialV1, TRANSPORT_LEASE_SCHEMA_V1};
use serde::{Deserialize, Serialize};

/// Contract tag of the reserve response.
pub const CAMPAIGN_RESERVE_CONTRACT: &str = "recursive-agent.campaign-inference/reserve/v1";
/// Contract tag of the begin response.
pub const CAMPAIGN_BEGIN_CONTRACT: &str = "recursive-agent.campaign-inference/begin/v1";
/// Contract tag of the settle response.
pub const CAMPAIGN_SETTLE_CONTRACT: &str = "recursive-agent.campaign-inference/settle/v1";
/// Contract tag of the readback response.
pub const CAMPAIGN_READBACK_CONTRACT: &str = "recursive-agent.campaign-inference/readback/v1";

const MAX_LEASE_BOUND: u64 = (1 << 63) - 1;

/// Successful reserve response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveResponseV1 {
    pub request_id: String,
    pub contract: String,
    pub reservation_ref: String,
    /// `reserved` or `reserved_already`.
    pub record_state: String,
    pub quote_nanodollars: u64,
    pub remaining_nanodollars: u64,
    pub remaining_sends: u64,
}

/// The closed transport lease (the four bounds plus its schema).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportLeaseWireV1 {
    pub schema: String,
    pub expires_at_unix_ms: u64,
    pub send_timeout_ms: u64,
    pub request_bytes_limit: u64,
    pub output_tokens_limit: u64,
}

/// What a lease is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindsWireV1 {
    pub reservation_ref: String,
    pub request_digest: String,
    pub route_id: String,
    pub model: String,
    pub software_generation: String,
    pub session_ref: String,
}

/// Successful begin response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeginResponseV1 {
    pub request_id: String,
    pub contract: String,
    pub lease: TransportLeaseWireV1,
    pub lease_ref: String,
    pub binds: BindsWireV1,
}

/// Successful settle response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettleResponseV1 {
    pub request_id: String,
    pub contract: String,
    pub settled: bool,
    pub charged_nanodollars: u64,
}

/// Successful readback response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadbackResponseV1 {
    pub request_id: String,
    pub contract: String,
    /// `absent`, `reserved`, `dispatched_unsettled`, `settled_observed` or
    /// `settled_unknown`.
    pub state: String,
    pub charged_nanodollars: u64,
}

/// Denial body: a closed code and a fixed message, never caller input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenialBodyV1 {
    pub code: String,
    pub message: String,
}

/// Denial response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenialResponseV1 {
    pub request_id: String,
    pub error: DenialBodyV1,
}

impl DenialResponseV1 {
    /// Build the typed denial for one request.
    #[must_use]
    pub fn new(request_id: &str, denial: CampaignInferenceDenialV1) -> Self {
        Self {
            request_id: request_id.to_string(),
            error: DenialBodyV1 {
                code: denial.code().to_string(),
                message: denial.message().to_string(),
            },
        }
    }
}

/// Why a client must send zero bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignWireDeny {
    /// The daemon answered with a closed denial code.
    Denied(CampaignInferenceDenialV1),
    /// The reply is not exactly the expected shape (including any reply from
    /// a daemon that predates these verbs).
    Unrecognized,
}

fn deny_frame(value: &serde_json::Value, request_id: &str) -> CampaignWireDeny {
    match serde_json::from_value::<DenialResponseV1>(value.clone()) {
        Ok(frame) if frame.request_id == request_id => {
            match CampaignInferenceDenialV1::from_code(&frame.error.code) {
                Some(denial) if frame.error.message == denial.message() => {
                    CampaignWireDeny::Denied(denial)
                }
                _ => CampaignWireDeny::Unrecognized,
            }
        }
        _ => CampaignWireDeny::Unrecognized,
    }
}

fn exact<T: serde::de::DeserializeOwned>(
    value: &serde_json::Value,
    request_id: &str,
    request_id_of: impl Fn(&T) -> &str,
    contract_of: impl Fn(&T) -> &str,
    contract: &str,
) -> Result<T, CampaignWireDeny> {
    match serde_json::from_value::<T>(value.clone()) {
        Ok(parsed) if request_id_of(&parsed) == request_id && contract_of(&parsed) == contract => {
            Ok(parsed)
        }
        Ok(_) => Err(CampaignWireDeny::Unrecognized),
        Err(_) => Err(deny_frame(value, request_id)),
    }
}

/// Parse a reserve reply or deny.
pub fn parse_reserve_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<ReserveResponseV1, CampaignWireDeny> {
    let parsed: ReserveResponseV1 = exact(
        value,
        request_id,
        |r: &ReserveResponseV1| &r.request_id,
        |r| &r.contract,
        CAMPAIGN_RESERVE_CONTRACT,
    )?;
    if parsed.record_state != "reserved" && parsed.record_state != "reserved_already" {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

/// Parse a begin reply or deny. The lease must satisfy the closed lease
/// grammar the egress owner enforces: known schema and four positive bounds.
pub fn parse_begin_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<BeginResponseV1, CampaignWireDeny> {
    let parsed: BeginResponseV1 = exact(
        value,
        request_id,
        |r: &BeginResponseV1| &r.request_id,
        |r| &r.contract,
        CAMPAIGN_BEGIN_CONTRACT,
    )?;
    let lease = &parsed.lease;
    let bounds = [
        lease.expires_at_unix_ms,
        lease.send_timeout_ms,
        lease.request_bytes_limit,
        lease.output_tokens_limit,
    ];
    if lease.schema != TRANSPORT_LEASE_SCHEMA_V1
        || bounds.iter().any(|b| *b == 0 || *b > MAX_LEASE_BOUND)
    {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

/// Parse a settle reply or deny.
pub fn parse_settle_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<SettleResponseV1, CampaignWireDeny> {
    let parsed: SettleResponseV1 = exact(
        value,
        request_id,
        |r: &SettleResponseV1| &r.request_id,
        |r| &r.contract,
        CAMPAIGN_SETTLE_CONTRACT,
    )?;
    if !parsed.settled {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

/// Parse a readback reply or deny.
pub fn parse_readback_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<ReadbackResponseV1, CampaignWireDeny> {
    let parsed: ReadbackResponseV1 = exact(
        value,
        request_id,
        |r: &ReadbackResponseV1| &r.request_id,
        |r| &r.contract,
        CAMPAIGN_READBACK_CONTRACT,
    )?;
    if !matches!(
        parsed.state.as_str(),
        "absent" | "reserved" | "dispatched_unsettled" | "settled_observed" | "settled_unknown"
    ) {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

// ---- allowance route (Codex Business): resource counters, no money -------

/// Contract tag of the allowance reserve response.
pub const ALLOWANCE_RESERVE_CONTRACT: &str = "recursive-agent.campaign-allowance/reserve/v1";
/// Contract tag of the allowance begin response.
pub const ALLOWANCE_BEGIN_CONTRACT: &str = "recursive-agent.campaign-allowance/begin/v1";
/// Contract tag of the allowance settle response.
pub const ALLOWANCE_SETTLE_CONTRACT: &str = "recursive-agent.campaign-allowance/settle/v1";
/// Contract tag of the allowance readback response.
pub const ALLOWANCE_READBACK_CONTRACT: &str = "recursive-agent.campaign-allowance/readback/v1";

/// Successful allowance reserve response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceReserveResponseV1 {
    pub request_id: String,
    pub contract: String,
    pub reservation_ref: String,
    /// `reserved` or `reserved_already`.
    pub record_state: String,
    pub remaining_sends: u64,
    pub remaining_input_tokens: u64,
    pub remaining_output_tokens: u64,
}

/// Successful allowance settle response. The charge is always the reserved
/// bounds; observed usage never reduces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceSettleResponseV1 {
    pub request_id: String,
    pub contract: String,
    pub settled: bool,
    pub charged_input_tokens: u64,
    pub charged_output_tokens: u64,
}

/// Successful allowance readback response (both charges 0 when absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceReadbackResponseV1 {
    pub request_id: String,
    pub contract: String,
    pub state: String,
    pub charged_input_tokens: u64,
    pub charged_output_tokens: u64,
}

/// Parse an allowance reserve reply or deny.
pub fn parse_allowance_reserve_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<AllowanceReserveResponseV1, CampaignWireDeny> {
    let parsed: AllowanceReserveResponseV1 = exact(
        value,
        request_id,
        |r: &AllowanceReserveResponseV1| &r.request_id,
        |r| &r.contract,
        ALLOWANCE_RESERVE_CONTRACT,
    )?;
    if parsed.record_state != "reserved" && parsed.record_state != "reserved_already" {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

/// Parse an allowance begin reply or deny (same closed lease grammar).
pub fn parse_allowance_begin_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<BeginResponseV1, CampaignWireDeny> {
    let parsed: BeginResponseV1 = exact(
        value,
        request_id,
        |r: &BeginResponseV1| &r.request_id,
        |r| &r.contract,
        ALLOWANCE_BEGIN_CONTRACT,
    )?;
    let lease = &parsed.lease;
    let bounds = [
        lease.expires_at_unix_ms,
        lease.send_timeout_ms,
        lease.request_bytes_limit,
        lease.output_tokens_limit,
    ];
    if lease.schema != TRANSPORT_LEASE_SCHEMA_V1
        || bounds.iter().any(|b| *b == 0 || *b > MAX_LEASE_BOUND)
    {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

/// Parse an allowance settle reply or deny.
pub fn parse_allowance_settle_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<AllowanceSettleResponseV1, CampaignWireDeny> {
    let parsed: AllowanceSettleResponseV1 = exact(
        value,
        request_id,
        |r: &AllowanceSettleResponseV1| &r.request_id,
        |r| &r.contract,
        ALLOWANCE_SETTLE_CONTRACT,
    )?;
    if !parsed.settled {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}

/// Parse an allowance readback reply or deny.
pub fn parse_allowance_readback_response(
    value: &serde_json::Value,
    request_id: &str,
) -> Result<AllowanceReadbackResponseV1, CampaignWireDeny> {
    let parsed: AllowanceReadbackResponseV1 = exact(
        value,
        request_id,
        |r: &AllowanceReadbackResponseV1| &r.request_id,
        |r| &r.contract,
        ALLOWANCE_READBACK_CONTRACT,
    )?;
    if !matches!(
        parsed.state.as_str(),
        "absent" | "reserved" | "dispatched_unsettled" | "settled_observed" | "settled_unknown"
    ) {
        return Err(CampaignWireDeny::Unrecognized);
    }
    Ok(parsed)
}
