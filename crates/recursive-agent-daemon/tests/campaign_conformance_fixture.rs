//! P6 / R08 slice S6 — cross-repository conformance fixture server.
//!
//! This is TEST-ONLY support for the Ares-side conformance module
//! (`tests/ares_runtime/test_campaign_conformance_s6.py` in the Ares repo). It
//! is not a product surface and has no production caller.
//!
//! When `RA_CAMPAIGN_CONFORMANCE_FIXTURE=1` is set, the test below turns into
//! a line-oriented control server: one JSON request per stdin line, one reply
//! per stdout line prefixed `FIXTURE `. It builds REAL enrolled+rooted+bound
//! campaigns (the very `campaign_support::Campaign` the Rust IPC tests use) in
//! temp directories and starts the REAL `ra-daemon` binary on a real private
//! socket for each. Python then talks to that socket through the real Ares
//! egress client. The fixture ends (killing every daemon, removing every temp
//! directory) when stdin closes.
//!
//! Without the env var the server test is inert (it returns immediately), so
//! plain `cargo test` is unaffected. No provider, network or credential is
//! involved anywhere.
//!
//! Ops (all replies are `{"ok": true, ...}` or `{"ok": false, "error": ...}`):
//! * `hello` — binary path, generation ids, tariff ids, quote, digests.
//! * `new_campaign {max_sends, send_timeout_ms?}` — enrolled campaign.
//! * `start {campaign, context: bool}` — start (or restart) its daemon.
//! * `kill {campaign}` — SIGKILL the daemon (stale socket path stays).
//! * `status {campaign}` — ground-truth bank status read from disk.
//! * `bank_sha {campaign}` — sha256-free byte fingerprint of the bank file.
//! * `bank_contains {campaign, needle}` — does any file under the campaign's
//!   directories contain `needle`.
//! * `stderr {campaign}` — the daemon's captured stderr.
//! * `quit`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod campaign_support;

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use campaign_support::*;
use serde_json::{json, Value};

struct Entry {
    campaign: Campaign,
    daemon: Option<Daemon>,
}

#[derive(Default)]
struct Server {
    entries: BTreeMap<String, Entry>,
    next: u64,
}

fn fail(error: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": error.to_string()})
}

fn str_arg<'a>(request: &'a Value, name: &str) -> Result<&'a str, Boxed> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {name}").into())
}

fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(read) = std::fs::read_dir(dir) {
        for item in read.flatten() {
            let path = item.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
}

impl Server {
    fn entry(&mut self, request: &Value) -> Result<&mut Entry, Boxed> {
        let id = str_arg(request, "campaign")?.to_string();
        self.entries
            .get_mut(&id)
            .ok_or_else(|| format!("unknown campaign {id}").into())
    }

    fn handle(&mut self, request: &Value) -> Result<Value, Boxed> {
        match str_arg(request, "op")? {
            "hello" => {
                let campaign = Campaign::new(1)?;
                Ok(json!({
                    "ok": true,
                    "daemon_bin": env!("CARGO_BIN_EXE_ra-daemon"),
                    "generation": GENERATION,
                    "other_generation": OTHER_GENERATION,
                    "quote_nanodollars": HAIKU_QUOTE_ND,
                    "tariff_ids": ALL_TARIFF_IDS,
                    "terms_digest": campaign.terms.computed_digest()?.hex().to_string(),
                    "tariff_digest": campaign.terms.tariff_digest.clone(),
                    "provider_identity": campaign.terms.provider.clone(),
                    "model": campaign.terms.model.clone(),
                    "api_mode": campaign.terms.api_mode.clone(),
                }))
            }
            "new_campaign" => {
                let sends = request
                    .get("max_sends")
                    .and_then(Value::as_u64)
                    .ok_or("missing max_sends")?;
                let timeout = request
                    .get("send_timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(60_000);
                let campaign = Campaign::with_options(
                    haiku_terms(sends),
                    chrono::TimeDelta::hours(1),
                    timeout,
                )?;
                self.next += 1;
                let id = format!("c{}", self.next);
                let reply = json!({
                    "ok": true,
                    "campaign": id,
                    "context_path": campaign.context_path,
                    "family_dir": campaign.family_dir.path(),
                    "authority_dir": campaign.dir.path(),
                    "max_sends": sends,
                });
                self.entries.insert(
                    id,
                    Entry {
                        campaign,
                        daemon: None,
                    },
                );
                Ok(reply)
            }
            "start" => {
                let with_context = request
                    .get("context")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let entry = self.entry(request)?;
                let context = with_context.then(|| entry.campaign.context_path.clone());
                // `--admitted-tariff-id` requires the context flag, so a start
                // without a context carries neither.
                let tariffs: &[&str] = if with_context { &ALL_TARIFF_IDS } else { &[] };
                match entry.daemon.as_mut() {
                    Some(daemon) => daemon.respawn(context.as_deref(), tariffs)?,
                    None => {
                        entry.daemon = Some(Daemon::start(context.as_deref(), tariffs)?);
                    }
                }
                let daemon = entry.daemon.as_ref().ok_or("daemon missing")?;
                Ok(json!({"ok": true, "socket": daemon.socket}))
            }
            "kill" => {
                let entry = self.entry(request)?;
                let daemon = entry.daemon.as_mut().ok_or("no daemon")?;
                let _ = daemon.child.kill();
                let _ = daemon.child.wait();
                Ok(json!({"ok": true}))
            }
            "status" => {
                let status = self.entry(request)?.campaign.status()?;
                Ok(json!({
                    "ok": true,
                    "reserved_sends": status.reserved_sends,
                    "reserved_input_tokens": status.reserved_input_tokens,
                    "reserved_output_tokens": status.reserved_output_tokens,
                    "reserved_nanodollars": status.reserved_nanodollars,
                    "settled_sends": status.settled_sends,
                    "unknown_sends": status.unknown_sends,
                    "unsettled_dispatches": status.unsettled_dispatches,
                }))
            }
            "bank_fingerprint" => {
                let bytes = self.entry(request)?.campaign.bank_bytes()?;
                let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                for byte in &bytes {
                    hash ^= u64::from(*byte);
                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                }
                Ok(json!({"ok": true, "len": bytes.len(), "fnv64": format!("{hash:016x}")}))
            }
            "bank_contains" => {
                let needle = str_arg(request, "needle")?.to_string();
                let entry = self.entry(request)?;
                let mut files = Vec::new();
                walk(entry.campaign.dir.path(), &mut files);
                walk(entry.campaign.family_dir.path(), &mut files);
                if let Some(daemon) = &entry.daemon {
                    walk(daemon.dir.path(), &mut files);
                }
                let hits: Vec<_> = files
                    .iter()
                    .filter(|path| {
                        std::fs::read(path)
                            .map(|bytes| {
                                bytes
                                    .windows(needle.len())
                                    .any(|window| window == needle.as_bytes())
                            })
                            .unwrap_or(false)
                    })
                    .collect();
                Ok(json!({"ok": true, "scanned": files.len(), "hits": hits}))
            }
            "stderr" => {
                let entry = self.entry(request)?;
                let text = entry
                    .daemon
                    .as_ref()
                    .map(Daemon::stderr_text)
                    .unwrap_or_default();
                Ok(json!({"ok": true, "stderr": text}))
            }
            other => Err(format!("unknown op {other}").into()),
        }
    }

    fn handle_line(&mut self, line: &str) -> (Value, bool) {
        let request: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(error) => return (fail(error), false),
        };
        if request.get("op").and_then(Value::as_str) == Some("quit") {
            return (json!({"ok": true}), true);
        }
        match self.handle(&request) {
            Ok(value) => (value, false),
            Err(error) => (fail(error), false),
        }
    }
}

/// The control server. Inert unless the harness env var is present.
#[test]
fn conformance_fixture_server_is_inert_without_the_harness_env() -> TestResult {
    if std::env::var("RA_CAMPAIGN_CONFORMANCE_FIXTURE").as_deref() != Ok("1") {
        return Ok(());
    }
    let mut server = Server::default();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    writeln!(stdout, "FIXTURE {}", json!({"ok": true, "ready": true}))?;
    stdout.flush()?;
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let (reply, quit) = server.handle_line(&line);
        writeln!(stdout, "FIXTURE {reply}")?;
        stdout.flush()?;
        if quit {
            break;
        }
    }
    // Dropping `server` kills every daemon and removes every temp directory.
    Ok(())
}

/// The ops themselves are exercised against a real daemon even in plain
/// `cargo test`, so the fixture cannot rot unobserved.
#[test]
fn conformance_fixture_ops_drive_a_real_enrolled_campaign() -> TestResult {
    let mut server = Server::default();
    let (hello, _) = server.handle_line(r#"{"op":"hello"}"#);
    assert_eq!(hello["ok"], true, "{hello}");
    assert_eq!(hello["quote_nanodollars"], HAIKU_QUOTE_ND);
    let (created, _) = server.handle_line(r#"{"op":"new_campaign","max_sends":2}"#);
    assert_eq!(created["ok"], true, "{created}");
    let id = created["campaign"].as_str().unwrap().to_string();
    let (started, _) = server.handle_line(&format!(r#"{{"op":"start","campaign":"{id}"}}"#));
    assert_eq!(started["ok"], true, "{started}");
    let (status, _) = server.handle_line(&format!(r#"{{"op":"status","campaign":"{id}"}}"#));
    assert_eq!(status["reserved_sends"], 0, "{status}");
    let (killed, _) = server.handle_line(&format!(r#"{{"op":"kill","campaign":"{id}"}}"#));
    assert_eq!(killed["ok"], true, "{killed}");
    let (restarted, _) = server.handle_line(&format!(r#"{{"op":"start","campaign":"{id}"}}"#));
    assert_eq!(restarted["ok"], true, "{restarted}");
    let (bad, _) = server.handle_line(r#"{"op":"nope"}"#);
    assert_eq!(bad["ok"], false);
    let (quit, done) = server.handle_line(r#"{"op":"quit"}"#);
    assert!(done && quit["ok"] == true);
    Ok(())
}
