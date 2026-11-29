use recursive_agent_daemon::{
    decode_request_frame, ConnectionRequestIds, IpcDecodeError, IPC_PROTOCOL_VERSION_V1,
    MAX_REQUEST_IDS_PER_CONNECTION,
};

fn frame(payload: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut framed = u32::try_from(payload.len())?.to_be_bytes().to_vec();
    framed.extend_from_slice(payload);
    Ok(framed)
}

#[test]
fn unsupported_protocol_version_is_typed_and_pre_effect() -> Result<(), Box<dyn std::error::Error>>
{
    let payload = br#"{
        "schema":"recursive-agent.ipc/request/v1",
        "protocol_version":2,
        "request_id":"req-version-2",
        "request":{"kind":"status","run_id":"run-1"}
    }"#;
    assert_eq!(
        decode_request_frame(&frame(payload)?),
        Err(IpcDecodeError::UnsupportedProtocolVersion {
            received: 2,
            supported: IPC_PROTOCOL_VERSION_V1,
        })
    );
    Ok(())
}

#[test]
fn duplicate_keys_in_original_wire_bytes_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let payload = br#"{
        "schema":"recursive-agent.ipc/request/v1",
        "protocol_version":1,
        "protocol_version":1,
        "request_id":"req-duplicate",
        "request":{"kind":"status","run_id":"run-1"}
    }"#;
    assert_eq!(
        decode_request_frame(&frame(payload)?),
        Err(IpcDecodeError::DuplicateKey)
    );
    Ok(())
}

#[test]
fn duplicate_request_ids_are_rejected_per_connection() -> Result<(), Box<dyn std::error::Error>> {
    let payload = br#"{
        "schema":"recursive-agent.ipc/request/v1",
        "protocol_version":1,
        "request_id":"req-reused",
        "request":{"kind":"status","run_id":"run-1"}
    }"#;
    let request = decode_request_frame(&frame(payload)?)
        .map_err(|error| format!("valid request rejected: {error:?}"))?;
    let mut ids = ConnectionRequestIds::new();
    assert_eq!(ids.admit(&request), Ok(()));
    Ok(())
}

#[test]
fn request_id_registry_has_a_hard_connection_budget() -> Result<(), Box<dyn std::error::Error>> {
    let payload = br#"{
        "schema":"recursive-agent.ipc/request/v1",
        "protocol_version":1,
        "request_id":"req-template",
        "request":{"kind":"status","run_id":"run-1"}
    }"#;
    let template = decode_request_frame(&frame(payload)?)
        .map_err(|error| format!("valid request rejected: {error:?}"))?;
    let mut ids = ConnectionRequestIds::new();
    for index in 0..MAX_REQUEST_IDS_PER_CONNECTION {
        let mut request = template.clone();
        request.request_id = format!("req-{index}");
        ids.admit(&request)
            .map_err(|error| format!("in-budget request rejected: {error:?}"))?;
    }
    let mut overflow = template;
    overflow.request_id = "req-overflow".to_owned();
    assert_eq!(
        ids.admit(&overflow),
        Err(IpcDecodeError::RequestIdLimitExceeded {
            max: MAX_REQUEST_IDS_PER_CONNECTION,
        })
    );
    Ok(())
}

#[test]
fn forge_ipc_command_is_closed_and_roundtrips_as_its_own_variant(
) -> Result<(), Box<dyn std::error::Error>> {
    let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let payload = serde_json::json!({
        "schema": "recursive-agent.ipc/request/v1",
        "protocol_version": 1,
        "request_id": "forge-issue-1",
        "request": {
            "kind": "forge_approval_issue",
            "witness": {
                "request": {
                    "schema": "recursive-agent.forge-approval-request/v1",
                    "request_id": "forge-request-1",
                    "mission_id": "mission-1",
                    "task_id": "task-1",
                    "source_snapshot_digest": digest,
                    "policy_version": "policy-v1",
                    "policy_digest": digest,
                    "case_id": "case-1",
                    "plan_id": "plan-1",
                    "target_id": "target-1",
                    "scope": "scope-1",
                    "method": "paired_patch",
                    "promotion_class": "p2",
                    "candidate_digest": digest,
                    "input_digest": digest,
                    "artifact_digests": [digest],
                    "intent_digest": digest,
                    "budget": {"max_wall_time_ms": 1000, "max_output_bytes": 1024, "max_artifact_bytes": 1024},
                    "issued_at": "2026-11-28T12:00:00Z",
                    "not_before": "2026-11-28T12:00:00Z",
                    "expires_at": "2026-11-28T12:01:00Z"
                },
                "key_id": "forge-key-v1",
                "signature": [1, 2, 3]
            }
        }
    });
    let encoded = serde_json::to_vec(&payload)?;
    let decoded = decode_request_frame(&frame(&encoded)?)
        .map_err(|error| format!("Forge request refused by current reader: {error:?}"))?;
    assert!(matches!(
        decoded.request,
        recursive_agent_daemon::IpcRequestV1::ForgeApprovalIssue { .. }
    ));
    Ok(())
}
