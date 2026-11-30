#![cfg(unix)]

use std::fs::hard_link;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use recursive_agent_contracts::ContentDigest;
use recursive_agent_policy::{
    forge_approval_signing_bytes, ForgeApprovalMethodV1, ForgeApprovalRequestV1,
    ForgeApprovalWitnessV1, ForgeEnrollmentEffectV1, PermitBudgetV1,
    FORGE_APPROVAL_REQUEST_SCHEMA_V1,
};
use recursive_agent_runner::forge_staged_input_digests;
use serde_json::{json, Value};

fn write_enrollment(
    dir: &std::path::Path,
    mode: u32,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let toolchain = dir.join("toolchain");
    let staged = dir.join("staged");
    let scratch = dir.join("scratch");
    let runs = dir.join("runs");
    for path in [&toolchain, &staged, &scratch, &runs] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(staged.join("candidate.patch"), b"test candidate patch")?;
    let key = SigningKey::from_bytes(&[0x37; 32]);
    let value = json!({
        "schema": "recursive-agent.forge-enrollment/v1",
        "key_id": "test-forge-key-v1",
        "public_key": base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes()),
        "effect": {
            "toolchain_root": toolchain.canonicalize()?.to_string_lossy(),
            "staged_input_root": staged.canonicalize()?.to_string_lossy(),
            "scratch_root": scratch.canonicalize()?.to_string_lossy()
        },
        "executor_path": std::fs::canonicalize("/usr/bin/bash")?,
        "executor_args": ["-c", "printf x >> \"$2/launch-marker\"", "forge-executor"]
    });
    let path = dir.join("forge-enrollment.json");
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok(path)
}

fn daemon_args(dir: &std::path::Path, enrollment: &std::path::Path) -> Vec<String> {
    vec![
        "serve".into(),
        "--root".into(),
        dir.join("runs").display().to_string(),
        "--socket".into(),
        dir.join("ra.sock").display().to_string(),
        "--forge-enrollment-file".into(),
        enrollment.display().to_string(),
        "--max-concurrent".into(),
        "1".into(),
    ]
}

fn frame_request(
    stream: &mut UnixStream,
    request_id: &str,
    request: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = serde_json::to_vec(&json!({
        "schema": "recursive-agent.ipc/request/v1",
        "protocol_version": 1,
        "request_id": request_id,
        "request": request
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

/// The daemon's typed answer to a connection it cannot admit.
const CAPACITY_DENIAL: &str = "daemon at capacity";

/// Send one raw frame on a fresh connection and return the daemon's reply, or
/// `None` when the daemon closes the connection without replying.
///
/// With `--max-concurrent 1` the daemon frees a connection slot only after the
/// previous connection's handler thread exits, which can trail the client's
/// `drop`. A connection that arrives first is answered with the typed
/// `daemon at capacity` frame and closed; depending on timing the client's own
/// write then fails with a broken pipe. That reply is not an outcome of the
/// frame under test, so only that exact reply triggers a reconnect. Every
/// other reply is returned to the caller unchanged.
fn send_on_fresh_connection(
    socket: &std::path::Path,
    frame_bytes: &[u8],
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    for _ in 0..100 {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let written = stream
            .write_all(&u32::try_from(frame_bytes.len())?.to_be_bytes())
            .and_then(|()| stream.write_all(frame_bytes));
        let mut prefix = [0_u8; 4];
        let reply = match stream.read_exact(&mut prefix) {
            Err(_) => None,
            Ok(()) => {
                let mut body = vec![0_u8; usize::try_from(u32::from_be_bytes(prefix))?];
                stream.read_exact(&mut body)?;
                Some(body)
            }
        };
        let at_capacity = reply.as_deref().is_some_and(|body| {
            serde_json::from_slice::<Value>(body)
                .is_ok_and(|value| value["error"] == CAPACITY_DENIAL)
        });
        if at_capacity {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        written?;
        return Ok(reply);
    }
    Err("daemon never admitted a fresh connection".into())
}

/// Run a daemon start that is expected to be refused, with a hard bound. If a
/// regression lets the daemon start and serve, this kills it and returns a
/// *successful* status, so the caller's `!status.success()` assertion fails
/// instead of the test hanging forever.
fn refused_output(
    command: &mut Command,
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(child.wait_with_output()?);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            return Ok(std::process::Output {
                status: std::os::unix::process::ExitStatusExt::from_raw(0),
                stdout: output.stdout,
                stderr: b"daemon still running after 10s: startup was not refused".to_vec(),
            });
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signed_test_request(
    dir: &std::path::Path,
) -> Result<ForgeApprovalRequestV1, Box<dyn std::error::Error>> {
    let root = |name: &str| -> Result<String, Box<dyn std::error::Error>> {
        Ok(dir.join(name).canonicalize()?.display().to_string())
    };
    let effect = ForgeEnrollmentEffectV1 {
        toolchain_root: root("toolchain")?,
        staged_input_root: root("staged")?,
        scratch_root: root("scratch")?,
    };
    let (input_digest, artifact_digests) = forge_staged_input_digests(&effect)?;
    let now = Utc::now();
    let digest = |value: &str| ContentDigest::compute(value.as_bytes());
    Ok(ForgeApprovalRequestV1 {
        schema: FORGE_APPROVAL_REQUEST_SCHEMA_V1.into(),
        request_id: "daemon-forge-request".into(),
        mission_id: "daemon-forge-mission".into(),
        task_id: "daemon-forge-task".into(),
        source_snapshot_digest: digest("source snapshot"),
        policy_version: "policy-v1".into(),
        policy_digest: digest("policy digest"),
        case_id: "case-1".into(),
        plan_id: "plan-1".into(),
        target_id: "target-1".into(),
        scope: "paired-patch-test".into(),
        method: ForgeApprovalMethodV1::PairedPatch,
        promotion_class: "test-only".into(),
        candidate_digest: artifact_digests[0].clone(),
        input_digest,
        artifact_digests,
        intent_digest: digest("reviewed intent"),
        budget: PermitBudgetV1 {
            max_wall_time_ms: 20_000,
            max_output_bytes: 4096,
            max_artifact_bytes: 4096,
        },
        issued_at: now,
        not_before: now,
        expires_at: now + ChronoDuration::minutes(2),
    })
}

fn start_daemon(
    dir: &std::path::Path,
    enrollment: &std::path::Path,
) -> Result<Child, Box<dyn std::error::Error>> {
    let child = Command::new(env!("CARGO_BIN_EXE_ra-daemon"))
        .args(daemon_args(dir, enrollment))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(child)
}

fn wait_for_socket(
    child: &mut Child,
    socket: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("daemon exited before socket bind: {status}").into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err("daemon did not bind its socket within five seconds".into())
}

#[test]
fn signed_forge_request_issues_reads_back_and_executes_once_over_ipc(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    let mut child = start_daemon(dir.path(), &enrollment)?;
    let socket = dir.path().join("ra.sock");
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        wait_for_socket(&mut child, &socket)?;
        let request = signed_test_request(dir.path())?;
        let key_id = "test-forge-key-v1";
        let signing_key = SigningKey::from_bytes(&[0x37; 32]);
        let signature = signing_key
            .sign(&forge_approval_signing_bytes(&request, key_id)?)
            .to_bytes()
            .to_vec();
        let witness = ForgeApprovalWitnessV1 {
            request: request.clone(),
            key_id: key_id.into(),
            signature,
        };
        let request_value = serde_json::to_value(&request)?;
        let mut stream = UnixStream::connect(&socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let issued = frame_request(
            &mut stream,
            "forge-ipc-issue",
            json!({ "kind": "forge_approval_issue", "witness": witness }),
        )?;
        assert!(issued.get("error").is_none(), "issue failed: {issued}");
        assert_eq!(issued["request_id"], "forge-ipc-issue");
        let permit_id = issued["permit_id"]
            .as_str()
            .ok_or("issue response omitted permit_id")?;
        let readback = frame_request(
            &mut stream,
            "forge-ipc-readback",
            json!({
                "kind": "forge_approval_readback",
                "permit_id": permit_id,
                "request": request_value
            }),
        )?;
        assert!(
            readback.get("error").is_none(),
            "readback failed: {readback}"
        );
        assert_eq!(readback["readback"]["status"], "issued");
        let executed = frame_request(
            &mut stream,
            "forge-ipc-execute",
            json!({
                "kind": "forge_execute",
                "permit_id": permit_id,
                "request": serde_json::to_value(&request)?
            }),
        )?;
        assert!(
            executed.get("error").is_none(),
            "execute failed: {executed}"
        );
        assert_eq!(
            executed["outcome"]["outcome"]["reported"]["state"],
            "succeeded"
        );
        assert_eq!(
            std::fs::read(dir.path().join("scratch/launch-marker"))?,
            b"x"
        );
        let settled = frame_request(
            &mut stream,
            "forge-ipc-settled-readback",
            json!({
                "kind": "forge_approval_readback",
                "permit_id": permit_id,
                "request": serde_json::to_value(&request)?
            }),
        )?;
        assert_eq!(settled["readback"]["status"], "settled");
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[test]
fn forge_enrollment_starts_only_as_single_connection_dedicated_root(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    let mut child = start_daemon(dir.path(), &enrollment)?;
    let socket = dir.path().join("ra.sock");
    let result = wait_for_socket(&mut child, &socket);
    let _ = child.kill();
    let _ = child.wait();
    result?;
    assert!(socket.exists());
    Ok(())
}

#[test]
fn forge_enrollment_refuses_multiple_concurrent_connections(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    let mut args = daemon_args(dir.path(), &enrollment);
    let max = args
        .iter()
        .position(|value| value == "--max-concurrent")
        .ok_or("missing max arg")?;
    args[max + 1] = "2".into();
    let output = refused_output(Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(args))?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Forge enrollment requires one connection"));
    assert!(!dir.path().join("ra.sock").exists());
    Ok(())
}

#[test]
fn forge_enrollment_refuses_permissive_mode_and_multiple_hardlinks(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let permissive = write_enrollment(dir.path(), 0o644)?;
    let output = refused_output(
        Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(daemon_args(dir.path(), &permissive)),
    )?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("mode 0600"));

    // Exactly 0600, not merely "no group/other bits": owner-only modes that
    // differ from 0600 are refused too.
    for mode in [0o400, 0o700] {
        std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(mode))?;
        let output = refused_output(
            Command::new(env!("CARGO_BIN_EXE_ra-daemon"))
                .args(daemon_args(dir.path(), &permissive)),
        )?;
        assert!(!output.status.success(), "mode {mode:o} was accepted");
        assert!(String::from_utf8_lossy(&output.stderr).contains("mode 0600"));
    }

    std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o600))?;
    let second_link = dir.path().join("forge-enrollment-link.json");
    hard_link(&permissive, second_link)?;
    let output = refused_output(
        Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(daemon_args(dir.path(), &permissive)),
    )?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("single-link"));
    Ok(())
}

#[test]
fn forge_enrollment_refuses_symlink_and_oversized_file() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    let symlink = dir.path().join("forge-enrollment-symlink.json");
    std::os::unix::fs::symlink(&enrollment, &symlink)?;
    let output = refused_output(
        Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(daemon_args(dir.path(), &symlink)),
    )?;
    assert!(!output.status.success());
    assert!(!dir.path().join("ra.sock").exists());

    let oversized = dir.path().join("forge-enrollment-oversized.json");
    std::fs::write(&oversized, vec![b' '; 16 * 1024 + 1])?;
    std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600))?;
    let output = refused_output(
        Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(daemon_args(dir.path(), &oversized)),
    )?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("bounded regular file"));
    assert!(!dir.path().join("ra.sock").exists());
    Ok(())
}

#[test]
fn forge_enrollment_refuses_daemon_state_inside_forge_roots(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    for (label, root, socket) in [
        (
            "socket in scratch",
            dir.path().join("runs"),
            dir.path().join("scratch/ra.sock"),
        ),
        (
            "socket in staged",
            dir.path().join("runs"),
            dir.path().join("staged/ra.sock"),
        ),
        (
            "run root in scratch",
            dir.path().join("scratch/runs"),
            dir.path().join("ra.sock"),
        ),
    ] {
        let output = refused_output(Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args([
            "serve".to_string(),
            "--root".into(),
            root.display().to_string(),
            "--socket".into(),
            socket.display().to_string(),
            "--forge-enrollment-file".into(),
            enrollment.display().to_string(),
            "--max-concurrent".into(),
            "1".into(),
        ]))?;
        assert!(!output.status.success(), "{label}: daemon started");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("overlaps the daemon"),
            "{label}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!socket.exists(), "{label}: socket was bound");
        assert_eq!(
            std::fs::read_dir(dir.path().join("scratch"))?.count(),
            0,
            "{label}: refused startup left entries in scratch"
        );
    }

    // Enrollment file stored inside the staged root is refused as well.
    let inside = dir.path().join("staged/forge-enrollment.json");
    std::fs::copy(&enrollment, &inside)?;
    std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(0o600))?;
    let output = refused_output(
        Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(daemon_args(dir.path(), &inside)),
    )?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("overlaps the daemon enrollment file"));
    assert!(!dir.path().join("ra.sock").exists());
    Ok(())
}

#[test]
fn forge_enrollment_refuses_every_other_effect_enrollment_flag(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    // The referenced files need not exist: exclusivity is decided on flag
    // presence before any other enrollment is parsed.
    let missing = dir.path().join("does-not-exist").display().to_string();
    for (label, extra, expected) in [
        (
            "production verifier",
            vec!["--production-verifier-file", missing.as_str()],
            "Forge enrollment requires one connection",
        ),
        (
            "production write root",
            vec!["--production-write-root", missing.as_str()],
            "Forge enrollment requires one connection",
        ),
        (
            "context authority",
            vec!["--context-authority-file", missing.as_str()],
            "Forge enrollment requires one connection",
        ),
        (
            "closed commands",
            vec!["--closed-commands-file", missing.as_str()],
            "closed commands require one connection",
        ),
    ] {
        let mut args = daemon_args(dir.path(), &enrollment);
        // Point the run root at a fresh path the fixture never created, so
        // "no run root created" is a real assertion about the daemon.
        let fresh_root = dir
            .path()
            .join(format!("fresh-root-{}", label.replace(' ', "-")));
        let root_index = args
            .iter()
            .position(|value| value == "--root")
            .ok_or("missing --root")?;
        args[root_index + 1] = fresh_root.display().to_string();
        args.extend(extra.iter().map(|value| value.to_string()));
        let output = refused_output(Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(args))?;
        assert!(!output.status.success(), "{label}: daemon started");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{label}: {stderr}");
        assert!(
            !dir.path().join("ra.sock").exists(),
            "{label}: socket bound"
        );
        assert!(!fresh_root.exists(), "{label}: run root created");
    }
    Ok(())
}

#[test]
fn forge_ipc_refuses_wrong_key_changed_request_and_unknown_fields(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    let mut child = start_daemon(dir.path(), &enrollment)?;
    let socket = dir.path().join("ra.sock");
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        wait_for_socket(&mut child, &socket)?;
        let request = signed_test_request(dir.path())?;
        let key_id = "test-forge-key-v1";
        let witness_for = |key: &SigningKey| -> Result<Value, Box<dyn std::error::Error>> {
            let signature = key
                .sign(&forge_approval_signing_bytes(&request, key_id)?)
                .to_bytes()
                .to_vec();
            Ok(serde_json::to_value(ForgeApprovalWitnessV1 {
                request: request.clone(),
                key_id: key_id.into(),
                signature,
            })?)
        };
        let mut stream = UnixStream::connect(&socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;

        // Wrong key: refused, nothing issued.
        let wrong = frame_request(
            &mut stream,
            "wrong-key",
            json!({"kind": "forge_approval_issue",
                   "witness": witness_for(&SigningKey::from_bytes(&[0x12; 32]))?}),
        )?;
        assert!(wrong.get("error").is_some(), "wrong key issued: {wrong}");

        // Valid issue, then execute with a changed request: refused, no launch,
        // permit still issued.
        let issued = frame_request(
            &mut stream,
            "issue",
            json!({"kind": "forge_approval_issue",
                   "witness": witness_for(&SigningKey::from_bytes(&[0x37; 32]))?}),
        )?;
        assert!(issued.get("error").is_none(), "issue failed: {issued}");
        let permit_id = issued["permit_id"]
            .as_str()
            .ok_or("no permit_id")?
            .to_string();
        let mut changed = serde_json::to_value(&request)?;
        changed["scope"] = json!("a-different-scope");
        let mismatched = frame_request(
            &mut stream,
            "changed-request",
            json!({"kind": "forge_execute", "permit_id": permit_id, "request": changed}),
        )?;
        assert!(
            mismatched.get("error").is_some(),
            "changed request executed: {mismatched}"
        );
        assert!(!dir.path().join("scratch/launch-marker").exists());
        let readback = frame_request(
            &mut stream,
            "readback",
            json!({"kind": "forge_approval_readback", "permit_id": permit_id,
                   "request": serde_json::to_value(&request)?}),
        )?;
        assert_eq!(readback["readback"]["status"], "issued");
        drop(stream);

        // Unknown field inside a Forge frame: the closed decoder refuses the
        // frame and the connection closes without a response or dispatch.
        let bytes = serde_json::to_vec(&json!({
            "schema": "recursive-agent.ipc/request/v1",
            "protocol_version": 1,
            "request_id": "unknown-field",
            "request": {"kind": "forge_execute", "permit_id": permit_id,
                        "request": serde_json::to_value(&request)?,
                        "smuggled": true}
        }))?;
        let reply = send_on_fresh_connection(&socket, &bytes)?;
        assert!(
            reply.is_none(),
            "unknown-field frame received a response: {:?}",
            reply.map(|body| String::from_utf8_lossy(&body).into_owned())
        );
        assert!(!dir.path().join("scratch/launch-marker").exists());
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[test]
fn forge_enrollment_refuses_conflicting_effect_enrollment() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let enrollment = write_enrollment(dir.path(), 0o600)?;
    let mut args = daemon_args(dir.path(), &enrollment);
    args.extend([
        "--audit-root".into(),
        dir.path().join("toolchain").display().to_string(),
    ]);
    let output = refused_output(Command::new(env!("CARGO_BIN_EXE_ra-daemon")).args(args))?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Forge enrollment requires one connection"));
    assert!(!dir.path().join("ra.sock").exists());
    Ok(())
}
