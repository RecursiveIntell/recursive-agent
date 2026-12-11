//! RSI P6 / R08 — allowance campaign (Codex Business route) over a real
//! `ra-daemon` on a real private socket. No provider, network or credential.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod campaign_support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use campaign_support::{envelope, frame, Boxed, TestResult};
use recursive_agent_daemon::campaign_wire::{
    parse_allowance_begin_response, parse_allowance_readback_response,
    parse_allowance_reserve_response, parse_allowance_settle_response,
};
use serde_json::{json, Value};

const ROUTE: &str = "openai-codex-business-oauth-v1";
const GEN: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ra-daemon")
}

struct Fixture {
    dir: tempfile::TempDir,
    context: PathBuf,
}

fn terms(max_sends: u64) -> Value {
    json!({
        "schema": "recursive-agent.allowance-budget-terms/v1",
        "route_id": ROUTE,
        "provider": "openai_compatible:https://chatgpt.com/backend-api/codex/responses",
        "model": "gpt-6-luna",
        "api_mode": "codex_responses",
        "credential_plan": "team",
        "paid_credits_disabled": true,
        "max_sends": max_sends,
        "max_input_tokens_per_send": 64_000,
        "max_output_tokens_per_send": 4_096,
        "max_total_input_tokens": 64_000 * max_sends,
        "max_total_output_tokens": 4_000 * max_sends,
        "max_seconds_per_send": 300,
        "max_seconds_total": 300 * max_sends,
    })
}

impl Fixture {
    fn new(max_sends: u64) -> Result<Self, Boxed> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let bank = dir.path().join("bank");
        std::fs::create_dir(&bank)?;
        std::fs::set_permissions(&bank, std::fs::Permissions::from_mode(0o700))?;
        let now = chrono::Utc::now();
        let ctx = json!({
            "schema": "recursive-agent.campaign-allowance-context/v1",
            "mission_contract_ref": format!("contract:{}", "b".repeat(64)),
            "kanban_root_task_ref": "task:t_1",
            "route_id": ROUTE,
            "terms": terms(max_sends),
            "software_generation": GEN,
            "not_before": now - chrono::Duration::minutes(5),
            "expires_at": now + chrono::Duration::hours(1),
            "bank_dir": bank,
            "send_timeout_ms": 300_000,
        });
        let context = dir.path().join("allowance-context.json");
        std::fs::write(&context, serde_json::to_vec(&ctx)?)?;
        std::fs::set_permissions(&context, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { dir, context })
    }

    fn status(&self) -> Result<Value, Boxed> {
        let out = Command::new(bin())
            .args(["allowance-status", "--context"])
            .arg(&self.context)
            .output()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    }
}

struct Daemon {
    child: std::process::Child,
    socket: PathBuf,
    counter: u64,
    stderr_path: PathBuf,
}

impl Daemon {
    fn start(fx: &Fixture, tag: &str) -> Result<Self, Boxed> {
        let socket = fx.dir.path().join(format!("{tag}.sock"));
        let stderr_path = fx.dir.path().join(format!("{tag}.stderr"));
        let child = Command::new(bin())
            .arg("serve")
            .arg("--root")
            .arg(fx.dir.path().join(format!("runs-{tag}")))
            .arg("--socket")
            .arg(&socket)
            .args(["--max-concurrent", "1", "--campaign-allowance-context"])
            .arg(&fx.context)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&stderr_path)?)
            .spawn()?;
        let mut daemon = Self {
            child,
            socket,
            counter: 0,
            stderr_path,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while std::os::unix::net::UnixStream::connect(&daemon.socket).is_err() {
            if let Some(status) = daemon.child.try_wait()? {
                return Err(format!("daemon exited {status}: {}", daemon.stderr()).into());
            }
            if std::time::Instant::now() > deadline {
                return Err("daemon not serving".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        Ok(daemon)
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    fn call(&mut self, request: Value) -> Result<(String, Value), Boxed> {
        use std::io::{Read, Write};
        self.counter += 1;
        let id = format!("req-{}", self.counter);
        let bytes = frame(&envelope(&id, request))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let mut stream = std::os::unix::net::UnixStream::connect(&self.socket)?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
            if stream.write_all(&bytes).is_err() {
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            }
            let mut prefix = [0_u8; 4];
            stream.read_exact(&mut prefix)?;
            let mut body = vec![0_u8; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut body)?;
            let value: Value = serde_json::from_slice(&body)?;
            if value.get("error") == Some(&json!("daemon at capacity"))
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            }
            return Ok((id, value));
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill();
    }
}

fn reserve(session: &str, key: &str, digest: char, out: u64) -> Value {
    json!({
        "kind": "inference_reserve", "session_ref": session, "attempt_key": key,
        "software_generation": GEN, "route_id": ROUTE, "model": "gpt-6-luna",
        "api_mode": "codex_responses", "request_digest": digest.to_string().repeat(64),
        "max_input_tokens": 20_000, "max_output_tokens": out,
    })
}

fn begin(reservation_ref: &str, digest: char) -> Value {
    json!({"kind": "inference_begin", "reservation_ref": reservation_ref,
           "request_digest": digest.to_string().repeat(64)})
}

fn settle_observed(lease: &str, i: u64, o: u64) -> Value {
    json!({"kind": "inference_settle", "lease_ref": lease, "outcome": "observed",
           "response_digest": "c".repeat(64), "evidence_digest": null,
           "input_tokens": i, "output_tokens": o})
}

fn readback(session: &str, key: &str, digest: char) -> Value {
    json!({"kind": "inference_readback", "session_ref": session, "attempt_key": key,
           "request_digest": digest.to_string().repeat(64)})
}

fn code(v: &Value) -> Option<&str> {
    v.get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
}

#[test]
fn full_sequence_charges_reserved_bounds_and_status_agrees() -> TestResult {
    let fx = Fixture::new(3)?;
    assert_eq!(fx.status()?["bound"], json!(false));
    let mut d = Daemon::start(&fx, "a")?;
    let (id, r) = d.call(reserve("s1", "k1", 'a', 4_000))?;
    let reserved = parse_allowance_reserve_response(&r, &id).map_err(|e| format!("{e:?}: {r}"))?;
    assert_eq!(reserved.record_state, "reserved");
    assert_eq!(reserved.remaining_sends, 2);
    assert_eq!(reserved.remaining_output_tokens, 8_000);
    let (id, r) = d.call(reserve("s1", "k1", 'a', 4_000))?;
    assert_eq!(
        parse_allowance_reserve_response(&r, &id)
            .map_err(|e| format!("{e:?}"))?
            .record_state,
        "reserved_already"
    );
    let (_, r) = d.call(reserve("s1", "k1", 'b', 4_000))?;
    assert_eq!(code(&r), Some("request_mismatch"));
    let (id, r) = d.call(begin(&reserved.reservation_ref, 'a'))?;
    let begun = parse_allowance_begin_response(&r, &id).map_err(|e| format!("{e:?}: {r}"))?;
    assert_eq!(begun.lease.output_tokens_limit, 4_000);
    assert_eq!(begun.lease.request_bytes_limit, 20_000);
    assert!(begun.lease.send_timeout_ms <= 300_000);
    assert_eq!(begun.binds.route_id, ROUTE);
    let (_, r) = d.call(begin(&reserved.reservation_ref, 'a'))?;
    assert_eq!(code(&r), Some("already_dispatched"));
    let (_, r) = d.call(settle_observed(&begun.lease_ref, 1, 4_001))?;
    assert_eq!(code(&r), Some("bounds_exceeded"));
    let (id, r) = d.call(settle_observed(&begun.lease_ref, 900, 120))?;
    let settled = parse_allowance_settle_response(&r, &id).map_err(|e| format!("{e:?}: {r}"))?;
    assert_eq!(
        (settled.charged_input_tokens, settled.charged_output_tokens),
        (20_000, 4_000)
    );
    let (_, r) = d.call(settle_observed(&begun.lease_ref, 900, 120))?;
    assert_eq!(code(&r), Some("stale_lease"));
    let (id, r) = d.call(readback("s1", "k1", 'a'))?;
    let rb = parse_allowance_readback_response(&r, &id).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        (rb.state.as_str(), rb.charged_output_tokens),
        ("settled_observed", 4_000)
    );
    let (id, r) = d.call(readback("s1", "nope", 'a'))?;
    assert_eq!(
        parse_allowance_readback_response(&r, &id)
            .map_err(|e| format!("{e:?}"))?
            .state,
        "absent"
    );
    let status = fx.status()?;
    assert_eq!(status["bound"], json!(true));
    assert_eq!(status["status"]["reserved_sends"], json!(1));
    assert_eq!(status["status"]["settled_sends"], json!(1));
    assert_eq!(status["status"]["reserved_output_tokens"], json!(4_000));
    assert_eq!(status["caps"]["max_sends"], json!(3));
    assert!(status
        .get("terms_digest")
        .and_then(Value::as_str)
        .is_some_and(|s| s.len() == 64));
    Ok(())
}

#[test]
fn caps_route_generation_and_bounds_deny_with_closed_codes() -> TestResult {
    let fx = Fixture::new(2)?;
    let mut d = Daemon::start(&fx, "b")?;
    let mut wrong = reserve("s", "k", 'a', 4_000);
    wrong["route_id"] = json!("anthropic-oauth-messages-v1");
    assert_eq!(code(&d.call(wrong)?.1), Some("wrong_route"));
    let mut wrong = reserve("s", "k", 'a', 4_000);
    wrong["model"] = json!("gpt-5");
    assert_eq!(code(&d.call(wrong)?.1), Some("wrong_route"));
    let mut stale = reserve("s", "k", 'a', 4_000);
    stale["software_generation"] = json!("2".repeat(64));
    assert_eq!(code(&d.call(stale)?.1), Some("stale_generation"));
    assert_eq!(
        code(&d.call(reserve("s", "k", 'a', 4_097))?.1),
        Some("bounds_exceeded")
    );
    assert!(code(&d.call(reserve("s", "k1", 'a', 4_000))?.1).is_none());
    assert!(code(&d.call(reserve("s", "k2", 'a', 4_000))?.1).is_none());
    assert_eq!(
        code(&d.call(reserve("s", "k3", 'a', 4_000))?.1),
        Some("exhausted")
    );
    assert_eq!(
        code(&d.call(begin("allowance:nope", 'a'))?.1),
        Some("stale_lease")
    );
    Ok(())
}

#[test]
fn restart_quarantines_orphans_before_serving_and_stale_reservations_must_rereserve() -> TestResult
{
    let fx = Fixture::new(3)?;
    let mut d = Daemon::start(&fx, "c1")?;
    let (id, r) = d.call(reserve("s", "orphan", 'a', 4_000))?;
    let orphan = parse_allowance_reserve_response(&r, &id).map_err(|e| format!("{e:?}"))?;
    d.call(begin(&orphan.reservation_ref, 'a'))?;
    let (id, r) = d.call(reserve("s", "pending", 'b', 4_000))?;
    let pending = parse_allowance_reserve_response(&r, &id).map_err(|e| format!("{e:?}"))?;
    assert_eq!(fx.status()?["status"]["unsettled_sends"], json!(1));
    d.kill();
    drop(d);
    let mut d2 = Daemon::start(&fx, "c2")?;
    assert!(
        d2.stderr().contains("quarantined 1 orphaned dispatch"),
        "{}",
        d2.stderr()
    );
    let (id, r) = d2.call(readback("s", "orphan", 'a'))?;
    assert_eq!(
        parse_allowance_readback_response(&r, &id)
            .map_err(|e| format!("{e:?}"))?
            .state,
        "settled_unknown"
    );
    // A reservation from the previous process cannot begin until re-reserved.
    assert_eq!(
        code(&d2.call(begin(&pending.reservation_ref, 'b'))?.1),
        Some("stale_lease")
    );
    let (id, r) = d2.call(reserve("s", "pending", 'b', 4_000))?;
    let again = parse_allowance_reserve_response(&r, &id).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        (again.record_state.as_str(), again.reservation_ref.as_str()),
        ("reserved_already", pending.reservation_ref.as_str())
    );
    assert!(code(&d2.call(begin(&again.reservation_ref, 'b'))?.1).is_none());
    let s = fx.status()?;
    // Nothing refunded: both reservations remain charged.
    assert_eq!(s["status"]["reserved_sends"], json!(2));
    assert_eq!(s["status"]["unknown_sends"], json!(1));
    Ok(())
}

fn refuse(fx: &Fixture, extra: &[&str], context: Option<&Path>) -> Result<String, Boxed> {
    let mut cmd = Command::new(bin());
    cmd.arg("serve")
        .arg("--root")
        .arg(fx.dir.path().join("runs-r"))
        .arg("--socket")
        .arg(fx.dir.path().join("r.sock"))
        .args(extra);
    if let Some(ctx) = context {
        cmd.arg("--campaign-allowance-context").arg(ctx);
    }
    let out = cmd.stdin(Stdio::null()).output()?;
    assert!(!out.status.success(), "start must refuse");
    assert!(
        !fx.dir.path().join("r.sock").exists(),
        "a refused start must not serve"
    );
    Ok(String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn startup_is_exclusive_and_refuses_unsafe_or_wrong_contexts() -> TestResult {
    let fx = Fixture::new(3)?;
    // Needs exactly one connection.
    refuse(&fx, &[], Some(&fx.context))?;
    // Exclusive with the monetary campaign context.
    let err = refuse(
        &fx,
        &[
            "--max-concurrent",
            "1",
            "--campaign-inference-context",
            "/nonexistent",
            "--admitted-tariff-id",
            "x",
        ],
        Some(&fx.context),
    )?;
    assert!(err.contains("no other enrollment"), "{err}");
    // Mode must be exactly 0600.
    std::fs::set_permissions(&fx.context, std::fs::Permissions::from_mode(0o644))?;
    refuse(&fx, &["--max-concurrent", "1"], Some(&fx.context))?;
    std::fs::set_permissions(&fx.context, std::fs::Permissions::from_mode(0o600))?;
    // A monetary field, or a wrong route, is refused before the bank is touched.
    let mut v: Value = serde_json::from_slice(&std::fs::read(&fx.context)?)?;
    v["terms"]["max_total_nanodollars"] = json!(1);
    std::fs::write(&fx.context, serde_json::to_vec(&v)?)?;
    refuse(&fx, &["--max-concurrent", "1"], Some(&fx.context))?;
    v["terms"]
        .as_object_mut()
        .unwrap()
        .remove("max_total_nanodollars");
    v["route_id"] = json!("anthropic-oauth-messages-v1");
    std::fs::write(&fx.context, serde_json::to_vec(&v)?)?;
    refuse(&fx, &["--max-concurrent", "1"], Some(&fx.context))?;
    assert_eq!(
        std::fs::read_dir(fx.dir.path().join("bank"))?.count(),
        0,
        "refusals must not touch the bank"
    );
    Ok(())
}

#[test]
fn monetary_verbs_on_an_unconfigured_daemon_still_deny() -> TestResult {
    // Without any campaign context the verbs deny owner_not_configured.
    let fx = Fixture::new(1)?;
    let socket = fx.dir.path().join("plain.sock");
    let mut child = Command::new(bin())
        .arg("serve")
        .arg("--root")
        .arg(fx.dir.path().join("runs-p"))
        .arg("--socket")
        .arg(&socket)
        .args(["--max-concurrent", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(std::time::Instant::now() < deadline, "daemon not serving");
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let mut d = Daemon {
        child: Command::new("true").spawn()?,
        socket,
        counter: 0,
        stderr_path: fx.dir.path().join("none"),
    };
    let (_, r) = d.call(reserve("s", "k", 'a', 4_000))?;
    assert_eq!(code(&r), Some("owner_not_configured"));
    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}
