//! P6 / R08 slice S2 — daemon startup admission and orphan recovery.
//!
//! A real `ra-daemon` binary is started (or refused) over a real temp,
//! enrolled+rooted+bound Anthropic-terms campaign. No provider, network or
//! credential is involved.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod campaign_support;

use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::time::{Duration, Instant};

use campaign_support::*;
use chrono::TimeDelta;
use recursive_agent_daemon::campaign_wire::{parse_readback_response, parse_reserve_response};
use recursive_agent_policy::{ANTHROPIC_HAIKU_5_5_TARIFF_ID, ANTHROPIC_SONNET_5_5_TARIFF_ID};
use serde_json::json;

type Edit = Box<dyn Fn(&mut serde_json::Value)>;

/// Run a start that must be refused, with a hard bound: if a regression lets
/// the daemon start and serve, kill it and report a *successful* status so the
/// caller's assertion fails instead of hanging.
fn refused(mut command: std::process::Command) -> Result<Output, Boxed> {
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(child.wait_with_output()?);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            return Ok(Output {
                status: std::os::unix::process::ExitStatusExt::from_raw(0),
                stdout: output.stdout,
                stderr: b"daemon still running after 20s: startup was not refused".to_vec(),
            });
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_refused(
    campaign_dir: &std::path::Path,
    context: &std::path::Path,
    ids: &[&str],
    extra: &[&str],
    needle: &str,
) -> TestResult {
    let scratch = tempfile::tempdir()?;
    std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))?;
    let output = refused(daemon_command(scratch.path(), Some(context), ids, extra))?;
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "start must be refused: {stderr}");
    assert!(stderr.contains(needle), "expected {needle:?} in: {stderr}");
    assert!(
        !scratch.path().join("ra.sock").exists(),
        "a refused start must not bind a socket"
    );
    assert!(
        !scratch.path().join("runs").exists(),
        "a refused start must leave no run root"
    );
    let _ = campaign_dir;
    Ok(())
}

#[test]
fn startup_refuses_non_admitted_tariff_id() -> TestResult {
    let campaign = Campaign::new(4)?;
    // The bound terms are Haiku; only the Sonnet id is admitted this start.
    assert_refused(
        campaign.dir.path(),
        &campaign.context_path,
        &[ANTHROPIC_SONNET_5_5_TARIFF_ID],
        &["--max-concurrent", "1"],
        "tariff id is not admitted",
    )?;
    // An id outside the pinned table admits nothing at all.
    assert_refused(
        campaign.dir.path(),
        &campaign.context_path,
        &["anthropic-list-2026-11-29/opus-9"],
        &["--max-concurrent", "1"],
        "tariff id is not admitted",
    )
}

#[test]
fn startup_checks_route_before_opening_campaign_authority() -> TestResult {
    let campaign = Campaign::new(4)?;
    let ids = [ANTHROPIC_HAIKU_5_5_TARIFF_ID];
    let extra = ["--max-concurrent", "1"];
    for (route, diagnostic) in [
        (
            "openai-codex-business-responses-v1 ",
            "route id is not the enumerated campaign route",
        ),
        (
            "local-ollama-compute-v1",
            "the local-compute route admits no monetary terms",
        ),
        ("anthropic-oauth-messages-v1", "No such file"),
    ] {
        let variant = campaign.rewrite_context(|v| {
            v["route_id"] = json!(route);
            // Keep real Haiku terms and allowlist. Neither authorizes another route.
            v["authority_dir"] = json!(campaign.dir.path().join("absent-authority"));
        })?;
        assert_refused(campaign.dir.path(), &variant, &ids, &extra, diagnostic)?;
    }
    assert_eq!(campaign.status()?.reserved_sends, 0);
    Ok(())
}

#[test]
fn startup_refuses_terms_that_fail_admission() -> TestResult {
    let campaign = Campaign::new(4)?;
    let ids = [ANTHROPIC_HAIKU_5_5_TARIFF_ID];
    let extra = ["--max-concurrent", "1"];
    // Each edit keeps the terms structurally valid but not the pinned ones.
    let edits: [(&str, Edit); 6] = [
        (
            "input rate differs",
            Box::new(|v| v["terms"]["limits"]["input_nanodollars_per_token"] = json!(1)),
        ),
        (
            "output rate differs",
            Box::new(|v| v["terms"]["limits"]["output_nanodollars_per_token"] = json!(1)),
        ),
        (
            "model differs",
            Box::new(|v| v["terms"]["model"] = json!("claude-sonnet-5-5")),
        ),
        (
            "reasoning effort",
            Box::new(|v| v["terms"]["reasoning_effort"] = json!("high")),
        ),
        (
            "per-send input bound exceeds",
            Box::new(|v| v["terms"]["limits"]["max_input_tokens_per_send"] = json!(100_001)),
        ),
        (
            "tariff digest is not in the pinned table",
            Box::new(|v| {
                v["terms"]["tariff_digest"] = json!(digest_of("an unreviewed tariff"));
            }),
        ),
    ];
    for (needle, edit) in edits {
        let variant = campaign.rewrite_context(|value| edit(value))?;
        let scratch = tempfile::tempdir()?;
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))?;
        let output = refused(daemon_command(scratch.path(), Some(&variant), &ids, &extra))?;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(!output.status.success(), "{needle}: must refuse: {stderr}");
        assert!(
            stderr.to_lowercase().contains(&needle.to_lowercase())
                || stderr.contains("anthropic tariff admission refused")
                || stderr.contains("invalid capability lease"),
            "{needle}: unexpected refusal text: {stderr}"
        );
        assert!(!scratch.path().join("ra.sock").exists(), "{needle}");
    }
    // The bank was never opened by any refused start.
    assert_eq!(campaign.status()?.reserved_sends, 0);
    Ok(())
}

#[test]
fn startup_flag_contract_and_exclusivity() -> TestResult {
    let campaign = Campaign::new(4)?;
    let ids = [ANTHROPIC_HAIKU_5_5_TARIFF_ID];
    // No admitted id at all: refused by argument parsing.
    assert_refused(
        campaign.dir.path(),
        &campaign.context_path,
        &[],
        &["--max-concurrent", "1"],
        "--admitted-tariff-id",
    )?;
    // An admitted id without a context is meaningless and refused.
    let scratch = tempfile::tempdir()?;
    std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))?;
    let output = refused(daemon_command(
        scratch.path(),
        None,
        &ids,
        &["--max-concurrent", "1"],
    ))?;
    assert!(!output.status.success());
    // Requires exactly one connection (as Forge does).
    assert_refused(
        campaign.dir.path(),
        &campaign.context_path,
        &ids,
        &["--max-concurrent", "4"],
        "campaign inference context requires one connection",
    )?;
    assert_refused(
        campaign.dir.path(),
        &campaign.context_path,
        &ids,
        &[],
        "campaign inference context requires one connection",
    )?;
    // Exclusive with every other enrollment root.
    let forge = campaign.dir.path().join("forge.json");
    for other in [
        vec!["--forge-enrollment-file", forge.to_str().unwrap()],
        vec!["--audit-root", campaign.dir.path().to_str().unwrap()],
        vec!["--closed-commands-file", forge.to_str().unwrap()],
        vec![
            "--production-write-root",
            campaign.dir.path().to_str().unwrap(),
        ],
        vec!["--context-authority-file", forge.to_str().unwrap()],
    ] {
        let mut extra = vec!["--max-concurrent", "1"];
        extra.extend(other.iter().copied());
        assert_refused(
            campaign.dir.path(),
            &campaign.context_path,
            &ids,
            &extra,
            "campaign inference context requires one connection and no other enrollment",
        )?;
    }
    Ok(())
}

#[test]
fn startup_refuses_unsafe_or_wrong_context_files() -> TestResult {
    let campaign = Campaign::new(4)?;
    let ids = [ANTHROPIC_HAIKU_5_5_TARIFF_ID];
    let extra = ["--max-concurrent", "1"];
    // Not 0600.
    let loose = campaign.rewrite_context(|_| {})?;
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644))?;
    assert_refused(campaign.dir.path(), &loose, &ids, &extra, "mode 0600")?;
    // Exactly 0600 is required: a stricter mode and a hard link are refused too.
    let strict = campaign.rewrite_context(|_| {})?;
    std::fs::set_permissions(&strict, std::fs::Permissions::from_mode(0o400))?;
    assert_refused(campaign.dir.path(), &strict, &ids, &extra, "mode 0600")?;
    let linked = campaign.rewrite_context(|_| {})?;
    let alias = campaign.dir.path().join("campaign-context-alias.json");
    std::fs::hard_link(&linked, &alias)?;
    assert_refused(campaign.dir.path(), &linked, &ids, &extra, "single-link")?;
    // Unknown field, wrong schema, bad generation, wrong route, bad timeout.
    let cases: [(&str, Edit); 5] = [
        ("unknown field", Box::new(|v| v["permit_id"] = json!("x"))),
        (
            "unsupported campaign inference context schema",
            Box::new(|v| v["schema"] = json!("recursive-agent.campaign-inference-context/v2")),
        ),
        (
            "software generation must be a 64-hex digest",
            Box::new(|v| v["software_generation"] = json!("zz")),
        ),
        (
            "route id is not the enumerated campaign route",
            Box::new(|v| v["route_id"] = json!("another-route")),
        ),
        (
            "send timeout is outside its bound",
            Box::new(|v| v["send_timeout_ms"] = json!(0)),
        ),
    ];
    for (needle, edit) in cases {
        let variant = campaign.rewrite_context(|value| edit(value))?;
        assert_refused(campaign.dir.path(), &variant, &ids, &extra, needle)?;
    }
    // A missing file.
    assert_refused(
        campaign.dir.path(),
        &campaign.dir.path().join("absent.json"),
        &ids,
        &extra,
        "No such file",
    )?;
    assert_eq!(campaign.status()?.reserved_sends, 0);
    Ok(())
}

#[test]
fn startup_refuses_when_funding_is_not_current() -> TestResult {
    let campaign = Campaign::with_options(haiku_terms(4), TimeDelta::seconds(3), 60_000)?;
    std::thread::sleep(Duration::from_millis(3_500));
    assert_refused(
        campaign.dir.path(),
        &campaign.context_path,
        &[ANTHROPIC_HAIKU_5_5_TARIFF_ID],
        &["--max-concurrent", "1"],
        "campaign funding",
    )
}

#[test]
fn orphan_from_a_previous_process_is_quarantined_exactly_once_before_serving() -> TestResult {
    let campaign = Campaign::new(4)?;
    let digest = digest_of("orphan");

    // Previous process: reserve + begin, then crash (kill, no settle).
    let daemon = Daemon::start(Some(&campaign.context_path), &ALL_TARIFF_IDS)?;
    let (id, response) = daemon.call(reserve_req("session-a", "attempt-1", &digest))?;
    let reserved = parse_reserve_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    let (_, response) = daemon.call(begin_req(&reserved.reservation_ref, &digest))?;
    assert!(response.get("lease_ref").is_some(), "{response}");
    // A second, never-begun reservation must not be touched by recovery.
    let digest_b = digest_of("only-reserved");
    daemon.call(reserve_req("session-a", "attempt-2", &digest_b))?;
    drop(daemon); // killed
    let before = campaign.status()?;
    assert_eq!((before.reserved_sends, before.unsettled_dispatches), (2, 1));
    assert_eq!(before.unknown_sends, 0);
    let charged = before.reserved_nanodollars;
    assert_eq!(charged, 2 * HAIKU_QUOTE_ND);

    // New process: recovery runs before the socket exists.
    let daemon = Daemon::start(Some(&campaign.context_path), &ALL_TARIFF_IDS)?;
    assert!(
        daemon
            .stderr_text()
            .contains("campaign inference recovery quarantined 1 orphaned dispatch(es)"),
        "{}",
        daemon.stderr_text()
    );
    let after = campaign.status()?;
    assert_eq!(after.unsettled_dispatches, 0);
    assert_eq!(after.unknown_sends, 1);
    assert_eq!(
        after.reserved_nanodollars, charged,
        "recovery never frees money"
    );
    assert_eq!(after.reserved_sends, 2);
    // The first verb the new daemon ever serves already sees the outcome.
    let (id, response) = daemon.call(readback_req("session-a", "attempt-1", &digest))?;
    assert_eq!(
        parse_readback_response(&response, &id)
            .map_err(|d| format!("{d:?}"))?
            .state,
        "settled_unknown"
    );
    // The never-begun reservation is untouched and still re-begin-able.
    let (id, response) = daemon.call(readback_req("session-a", "attempt-2", &digest_b))?;
    assert_eq!(
        parse_readback_response(&response, &id)
            .map_err(|d| format!("{d:?}"))?
            .state,
        "reserved"
    );
    // The orphan can never be begun again.
    let (_, response) = daemon.call(reserve_req("session-a", "attempt-1", &digest))?;
    let reservation = response["reservation_ref"].as_str().unwrap().to_string();
    assert_eq!(response["record_state"], "reserved_already");
    let (_, response) = daemon.call(begin_req(&reservation, &digest))?;
    assert_eq!(code(&response).as_deref(), Some("already_dispatched"));
    drop(daemon);

    // Exactly once: a third process finds nothing to quarantine and writes
    // nothing.
    let bank = campaign.bank_bytes()?;
    let daemon = Daemon::start(Some(&campaign.context_path), &ALL_TARIFF_IDS)?;
    assert!(
        daemon
            .stderr_text()
            .contains("campaign inference recovery quarantined 0 orphaned dispatch(es)"),
        "{}",
        daemon.stderr_text()
    );
    assert_eq!(campaign.bank_bytes()?, bank);
    Ok(())
}

#[test]
fn recovery_evidence_names_the_restart_and_is_not_forgeable_from_ipc() -> TestResult {
    let campaign = Campaign::new(4)?;
    let digest = digest_of("orphan");
    {
        let service = campaign.service()?;
        assert_eq!(service.startup_quarantined(), 0);
        let reserved = service
            .reserve(&recursive_agent_runner::InferenceReserveInputV1 {
                session_ref: "session-a",
                attempt_key: "attempt-1",
                software_generation: GENERATION,
                route_id: "anthropic-oauth-messages-v1",
                model: "claude-haiku-5-5",
                api_mode: "anthropic_messages",
                request_digest: &digest,
                max_input_tokens: 60_000,
                max_output_tokens: 4_096,
            })
            .map_err(|d| format!("{d:?}"))?;
        service
            .begin(&reserved.reservation_ref, &digest)
            .map_err(|d| format!("{d:?}"))?;
        // Dropping the service drops its ticket table: the in-process "crash".
    }
    let first = campaign.service()?;
    assert_eq!(first.startup_quarantined(), 1);
    let bank: serde_json::Value = serde_json::from_slice(&campaign.bank_bytes()?)?;
    let settlement =
        bank["sends"].as_object().unwrap().values().next().unwrap()["settlement"].clone();
    assert_eq!(settlement["outcome"], "unknown");
    let evidence = settlement["evidence_digest"].as_str().unwrap().to_string();
    drop(first);
    // A later start does not rewrite or add evidence.
    let second = campaign.service()?;
    assert_eq!(second.startup_quarantined(), 0);
    let bank: serde_json::Value = serde_json::from_slice(&campaign.bank_bytes()?)?;
    let again = bank["sends"].as_object().unwrap().values().next().unwrap()["settlement"]
        ["evidence_digest"]
        .as_str()
        .unwrap();
    assert_eq!(again, evidence);
    // No IPC verb can reach quarantine: the closed enum has none, and an
    // attempt to name one is refused at decode.
    assert!(
        recursive_agent_daemon::decode_request_frame(&frame(&envelope(
            "q",
            json!({"kind": "inference_quarantine", "lease_ref": "x"})
        ))?)
        .is_err()
    );
    Ok(())
}
