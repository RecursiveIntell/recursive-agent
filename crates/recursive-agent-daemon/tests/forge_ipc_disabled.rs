#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

fn frame_request(
    stream: &mut UnixStream,
    request_id: &str,
    request: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = serde_json::to_vec(&json!({
        "schema":"recursive-agent.ipc/request/v1", "protocol_version":1,
        "request_id":request_id, "request":request
    }))?;
    stream.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    stream.write_all(&bytes)?;
    let mut prefix = [0_u8; 4];
    stream.read_exact(&mut prefix)?;
    let length = usize::try_from(u32::from_be_bytes(prefix))?;
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response)?;
    Ok(serde_json::from_slice(&response)?)
}

#[test]
fn issue_readback_and_execute_are_refused_without_forge_enrollment(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("runs");
    let socket = dir.path().join("ra.sock");
    std::fs::create_dir_all(&root)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_ra-daemon"))
        .arg("serve")
        .arg("--root")
        .arg(&root)
        .arg("--socket")
        .arg(&socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() && Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Err(format!("daemon exited before binding: {status}").into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !socket.exists() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("daemon did not bind socket".into());
    }
    let d = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let request = json!({
        "schema":"recursive-agent.forge-approval-request/v1", "request_id":"forge-request-1",
        "mission_id":"mission-1", "task_id":"task-1", "source_snapshot_digest":d,
        "policy_version":"policy-v1", "policy_digest":d, "case_id":"case-1", "plan_id":"plan-1",
        "target_id":"target-1", "scope":"scope-1", "method":"paired_patch", "promotion_class":"p2",
        "candidate_digest":d, "input_digest":d, "artifact_digests":[d], "intent_digest":d,
        "budget":{"max_wall_time_ms":1000,"max_output_bytes":1024,"max_artifact_bytes":1024},
        "issued_at":"2026-11-28T12:00:00Z", "not_before":"2026-11-28T12:00:00Z",
        "expires_at":"2026-11-28T12:01:00Z"
    });
    let permit_a = "v1:recursive-agent/permit/v1:det:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let permit_b = "v1:recursive-agent/permit/v1:det:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let commands = [
        json!({"kind":"forge_approval_issue","witness":{"request":request,"key_id":"forge-key-v1","signature":[1,2,3]}}),
        json!({"kind":"forge_approval_readback","permit_id":permit_a,"request":request}),
        json!({"kind":"forge_execute","permit_id":permit_b,"request":request}),
    ];
    let outcome = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut stream = UnixStream::connect(&socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        for (i, command) in commands.into_iter().enumerate() {
            let id = format!("forge-disabled-{i}");
            let response = frame_request(&mut stream, &id, command)?;
            assert_eq!(response["request_id"], id);
            assert!(response["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("Forge execution is disabled"));
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    outcome
}
