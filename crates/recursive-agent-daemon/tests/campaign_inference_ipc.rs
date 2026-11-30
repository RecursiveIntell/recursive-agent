//! P6 / R08 slice S2 — campaign inference verbs over a real temp socket.
//!
//! Every test drives the real `ra-daemon` binary started with
//! `--campaign-inference-context` over a real, temp, enrolled+rooted+bound
//! Anthropic-terms campaign. No provider, network or credential is involved:
//! the verbs only account and describe a bound transport lease.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod campaign_support;

use campaign_support::*;
use chrono::TimeDelta;
use recursive_agent_daemon::campaign_wire::{
    parse_begin_response, parse_readback_response, parse_reserve_response, parse_settle_response,
    CampaignWireDeny,
};
use recursive_agent_daemon::{decode_request_frame, IpcDecodeError};
use recursive_agent_runner::CampaignInferenceDenialV1 as Denial;
use serde_json::{json, Value};
use std::fs;

fn start(campaign: &Campaign) -> Result<Daemon, Boxed> {
    Daemon::start(Some(&campaign.context_path), &ALL_TARIFF_IDS)
}

fn reserve_ok(daemon: &Daemon, session: &str, key: &str, digest: &str) -> Result<Value, Boxed> {
    let (id, response) = daemon.call(reserve_req(session, key, digest))?;
    let parsed = parse_reserve_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    Ok(json!({"ref": parsed.reservation_ref, "state": parsed.record_state}))
}

fn begin_ok(
    daemon: &Daemon,
    reservation_ref: &str,
    digest: &str,
) -> Result<recursive_agent_daemon::campaign_wire::BeginResponseV1, Boxed> {
    let (id, response) = daemon.call(begin_req(reservation_ref, digest))?;
    parse_begin_response(&response, &id).map_err(|d| format!("{d:?}").into())
}

fn denial_code(daemon: &Daemon, request: Value) -> Result<String, Boxed> {
    let (id, response) = daemon.call(request)?;
    assert_eq!(response["request_id"], id);
    code(&response).ok_or_else(|| format!("expected a denial, got {response}").into())
}

fn readback_state(
    daemon: &Daemon,
    session: &str,
    key: &str,
    digest: &str,
) -> Result<String, Boxed> {
    let (id, response) = daemon.call(readback_req(session, key, digest))?;
    Ok(parse_readback_response(&response, &id)
        .map_err(|d| format!("{d:?}"))?
        .state)
}

// ---- happy path + lease shape -------------------------------------------------

#[test]
fn reserve_begin_settle_readback_roundtrip_with_closed_lease() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("request-1");

    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "absent"
    );

    let (id, response) = daemon.call(reserve_req("session-a", "attempt-1", &digest))?;
    let reserved = parse_reserve_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    assert_eq!(reserved.record_state, "reserved");
    assert_eq!(reserved.quote_nanodollars, HAIKU_QUOTE_ND);
    assert_eq!(reserved.remaining_sends, 3);
    assert_eq!(
        reserved.remaining_nanodollars,
        3 * HAIKU_QUOTE_ND,
        "the full uniform quote is charged at reserve"
    );
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "reserved"
    );

    let begun = begin_ok(&daemon, &reserved.reservation_ref, &digest)?;
    assert_eq!(begun.lease.schema, "ares.transport-lease/v1");
    assert_eq!(begun.lease.request_bytes_limit, 60_000);
    assert_eq!(begun.lease.output_tokens_limit, 4_096);
    assert_eq!(begun.lease.send_timeout_ms, 60_000);
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis())?;
    assert!(begun.lease.expires_at_unix_ms > now_ms);
    assert!(begun.lease.expires_at_unix_ms <= now_ms + 60_000);
    assert_eq!(begun.binds.reservation_ref, reserved.reservation_ref);
    assert_eq!(begun.binds.request_digest, digest);
    assert_eq!(begun.binds.route_id, "anthropic-oauth-messages-v1");
    assert_eq!(begun.binds.model, "claude-haiku-5-5");
    assert_eq!(begun.binds.software_generation, GENERATION);
    assert_eq!(begun.binds.session_ref, "session-a");
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "dispatched_unsettled"
    );

    // The raw begin frame carries exactly the closed key set, nothing else.
    let raw: Value = serde_json::to_value(&begun)?;
    let keys: std::collections::BTreeSet<_> = raw.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        ["request_id", "contract", "lease", "lease_ref", "binds"]
            .into_iter()
            .map(String::from)
            .collect()
    );

    let (id, response) = daemon.call(settle_observed_req(
        &begun.lease_ref,
        &digest_of("response"),
        120,
        30,
    ))?;
    let settled = parse_settle_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    assert_eq!(
        settled.charged_nanodollars, HAIKU_QUOTE_ND,
        "usage is evidence only; no refund"
    );
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "settled_observed"
    );
    let status = campaign.status()?;
    assert_eq!(status.reserved_nanodollars, HAIKU_QUOTE_ND);
    assert_eq!((status.reserved_sends, status.settled_sends), (1, 1));
    Ok(())
}

// ---- absent context -----------------------------------------------------------

#[test]
fn absent_context_answers_owner_not_configured_for_every_verb() -> TestResult {
    let daemon = Daemon::start(None, &[])?;
    let digest = digest_of("x");
    for request in [
        reserve_req("session-a", "attempt-1", &digest),
        begin_req("ref", &digest),
        settle_unknown_req("lease:x", &digest),
        readback_req("session-a", "attempt-1", &digest),
    ] {
        let (id, response) = daemon.call(request)?;
        assert_eq!(response["request_id"], id);
        assert_eq!(code(&response).as_deref(), Some("owner_not_configured"));
        // The new client reads it as a denial, never as a lease.
        assert_eq!(
            parse_begin_response(&response, &id),
            Err(CampaignWireDeny::Denied(Denial::OwnerNotConfigured))
        );
    }
    Ok(())
}

// ---- T06 funding -----------------------------------------------------------------

#[test]
fn t06_expired_funding_denies_new_work_but_history_stays_readable() -> TestResult {
    let mut campaign = Campaign::with_options(haiku_terms(4), TimeDelta::seconds(4), 60_000)?;
    campaign.funding_ttl = TimeDelta::seconds(4);
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let reserved = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    let reservation = reserved["ref"].as_str().unwrap().to_string();
    let begun = begin_ok(&daemon, &reservation, &digest)?;

    std::thread::sleep(std::time::Duration::from_millis(4_600));

    assert_eq!(
        denial_code(
            &daemon,
            reserve_req("session-a", "attempt-2", &digest_of("r2"))
        )?,
        "funding_not_current"
    );
    assert_eq!(
        denial_code(&daemon, begin_req(&reservation, &digest))?,
        "funding_not_current"
    );
    let before = campaign.bank_bytes()?;
    // History and the settlement of an in-flight attempt stay available.
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "dispatched_unsettled"
    );
    let (id, response) = daemon.call(settle_unknown_req(&begun.lease_ref, &digest_of("late")))?;
    parse_settle_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    assert_ne!(
        campaign.bank_bytes()?,
        before,
        "the settlement was recorded"
    );
    assert_eq!(campaign.status()?.reserved_nanodollars, HAIKU_QUOTE_ND);
    Ok(())
}

#[test]
fn t06_grant_head_change_makes_funding_not_current() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    campaign.advance_grant_head()?;
    assert_eq!(
        denial_code(
            &daemon,
            reserve_req("session-a", "attempt-1", &digest_of("r"))
        )?,
        "funding_not_current"
    );
    assert_eq!(campaign.status()?.reserved_sends, 0);
    Ok(())
}

// ---- pre-checks (distinct wire codes, no state written) -----------------------

#[test]
fn prechecks_return_distinct_codes_and_never_touch_the_bank() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let before = campaign.bank_bytes()?;
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut with = |field: &str, value: Value, expected: &'static str| {
        let mut request = reserve_req("session-a", "attempt-1", &digest);
        request[field] = value;
        cases.push((expected, request));
    };
    with("model", json!("claude-sonnet-5-5"), "wrong_route");
    with("model", json!("claude-opus-4-1"), "wrong_route");
    with("api_mode", json!("chat_completions"), "wrong_route");
    with("route_id", json!("other-route-v1"), "wrong_route");
    with(
        "software_generation",
        json!(OTHER_GENERATION),
        "stale_generation",
    );
    with("max_input_tokens", json!(60_001), "bounds_exceeded");
    with("max_output_tokens", json!(4_097), "bounds_exceeded");
    with("max_input_tokens", json!(0), "malformed");
    with("request_digest", json!("sha256:abc"), "malformed");
    with("request_digest", json!(digest.to_uppercase()), "malformed");
    with("software_generation", json!("not-a-digest"), "malformed");
    for (expected, request) in cases {
        assert_eq!(
            denial_code(&daemon, request.clone())?,
            expected,
            "{request}"
        );
    }
    assert_eq!(campaign.bank_bytes()?, before);
    assert_eq!(campaign.status()?.reserved_sends, 0);
    Ok(())
}

#[test]
fn every_string_field_is_credential_screened_and_never_echoed() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let before = campaign.bank_bytes()?;
    let hostile = [
        "Bearer-abcdef-TOKEN",
        "my-secret-value",
        "password1",
        "credential-x",
        "a@b",
        "q?x=1",
        "frag#ment",
        "has space",
        "line\nbreak",
        "",
    ];
    for value in hostile {
        for field in [
            "session_ref",
            "attempt_key",
            "route_id",
            "model",
            "api_mode",
        ] {
            let mut request = reserve_req("session-a", "attempt-1", &digest);
            request[field] = json!(value);
            let (id, response) = daemon.call(request)?;
            let denial = code(&response).unwrap_or_default();
            assert!(
                matches!(denial.as_str(), "malformed" | "wrong_route"),
                "{field}={value:?} must be refused, got {denial:?}"
            );
            assert!(
                !response.to_string().contains(value) || value.is_empty(),
                "denials must not echo caller input"
            );
            assert_eq!(response["request_id"], id);
        }
        let (_, response) = daemon.call(begin_req(value, &digest))?;
        assert_eq!(code(&response).as_deref(), Some("malformed"), "{value:?}");
        let (_, response) = daemon.call(settle_unknown_req(value, &digest))?;
        assert_eq!(code(&response).as_deref(), Some("malformed"), "{value:?}");
        let (_, response) = daemon.call(readback_req(value, "attempt-1", &digest))?;
        assert_eq!(code(&response).as_deref(), Some("malformed"), "{value:?}");
        let (_, response) = daemon.call(readback_req("session-a", value, &digest))?;
        assert_eq!(code(&response).as_deref(), Some("malformed"), "{value:?}");
    }
    assert_eq!(campaign.bank_bytes()?, before);
    Ok(())
}

// ---- T09 -------------------------------------------------------------------------

#[test]
fn t09_one_reserve_per_attempt_is_idempotent_and_mismatch_is_typed() -> TestResult {
    let campaign = Campaign::new(8)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");

    let first = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    assert_eq!(first["state"], "reserved");
    let again = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    assert_eq!(again["state"], "reserved_already");
    assert_eq!(
        again["ref"], first["ref"],
        "the daemon-derived key is stable"
    );
    assert_eq!(campaign.status()?.reserved_sends, 1);
    assert_eq!(campaign.status()?.reserved_nanodollars, HAIKU_QUOTE_ND);

    // Same key, different digest: typed mismatch, nothing written.
    let before = campaign.bank_bytes()?;
    assert_eq!(
        denial_code(
            &daemon,
            reserve_req("session-a", "attempt-1", &digest_of("other"))
        )?,
        "request_mismatch"
    );
    assert_eq!(campaign.bank_bytes()?, before);
    // The mismatch is also what readback reports for that key.
    assert_eq!(
        denial_code(
            &daemon,
            readback_req("session-a", "attempt-1", &digest_of("other"))
        )?,
        "request_mismatch"
    );

    // N distinct attempts are N records, each a full reservation.
    for n in 2..=4 {
        reserve_ok(&daemon, "session-a", &format!("attempt-{n}"), &digest)?;
    }
    // A different session with the same key is a different attempt.
    let other = reserve_ok(&daemon, "session-b", "attempt-1", &digest)?;
    assert_ne!(other["ref"], first["ref"]);
    let status = campaign.status()?;
    assert_eq!(status.reserved_sends, 5);
    assert_eq!(status.reserved_nanodollars, 5 * HAIKU_QUOTE_ND);
    Ok(())
}

#[test]
fn exhaustion_is_typed_and_leaves_the_bank_byte_identical() -> TestResult {
    let campaign = Campaign::new(2)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    reserve_ok(&daemon, "session-a", "attempt-2", &digest)?;
    let before = campaign.bank_bytes()?;
    assert_eq!(
        denial_code(&daemon, reserve_req("session-a", "attempt-3", &digest))?,
        "exhausted"
    );
    assert_eq!(campaign.bank_bytes()?, before);
    // An already-reserved key still answers idempotently at the ceiling.
    assert_eq!(
        reserve_ok(&daemon, "session-a", "attempt-2", &digest)?["state"],
        "reserved_already"
    );
    Ok(())
}

// ---- begin-once / settlement ---------------------------------------------------

#[test]
fn begin_is_once_only_and_binds_the_request_digest() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let reservation = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        denial_code(&daemon, begin_req(&reservation, &digest_of("other")))?,
        "request_mismatch"
    );
    assert_eq!(
        denial_code(&daemon, begin_req("v1:never-reserved", &digest))?,
        "stale_lease"
    );
    let begun = begin_ok(&daemon, &reservation, &digest)?;
    // A second begin never yields a second lease.
    assert_eq!(
        denial_code(&daemon, begin_req(&reservation, &digest))?,
        "already_dispatched"
    );
    // After a terminal outcome, begin stays refused.
    let (id, response) = daemon.call(settle_unknown_req(&begun.lease_ref, &digest_of("e")))?;
    parse_settle_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    assert_eq!(
        denial_code(&daemon, begin_req(&reservation, &digest))?,
        "already_dispatched"
    );
    assert_eq!(campaign.status()?.reserved_sends, 1);
    Ok(())
}

#[test]
fn settlement_is_single_immutable_and_overbound_usage_is_typed() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let reservation = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun = begin_ok(&daemon, &reservation, &digest)?;

    // Over-bound observed usage cannot settle; the client reports `unknown`.
    assert_eq!(
        denial_code(
            &daemon,
            settle_observed_req(&begun.lease_ref, &digest_of("x"), 60_001, 1)
        )?,
        "bounds_exceeded"
    );
    // Closed shapes: wrong field mix is malformed and consumes nothing.
    let mut mixed = settle_unknown_req(&begun.lease_ref, &digest_of("e"));
    mixed["input_tokens"] = json!(5);
    assert_eq!(denial_code(&daemon, mixed)?, "malformed");
    let mut missing = settle_observed_req(&begun.lease_ref, &digest_of("x"), 1, 1);
    missing["output_tokens"] = Value::Null;
    assert_eq!(denial_code(&daemon, missing)?, "malformed");
    let mut bad = settle_unknown_req(&begun.lease_ref, &digest_of("e"));
    bad["outcome"] = json!("maybe");
    assert_eq!(denial_code(&daemon, bad)?, "malformed");
    // `observed` must not smuggle an evidence digest alongside the response.
    let mut both = settle_observed_req(&begun.lease_ref, &digest_of("x"), 1, 1);
    both["evidence_digest"] = json!(digest_of("also"));
    assert_eq!(denial_code(&daemon, both)?, "malformed");
    // Over-long opaque refs are refused everywhere a ref is accepted.
    let long = "a".repeat(129);
    assert_eq!(
        denial_code(&daemon, begin_req(&long, &digest))?,
        "malformed"
    );
    assert_eq!(
        denial_code(&daemon, settle_unknown_req(&long, &digest))?,
        "malformed"
    );
    assert_eq!(
        denial_code(&daemon, readback_req(&long, "attempt-1", &digest))?,
        "malformed"
    );
    assert_eq!(
        denial_code(&daemon, reserve_req("session-a", &long, &digest))?,
        "malformed"
    );
    let at_bound = "a".repeat(128);
    assert_eq!(
        denial_code(&daemon, begin_req(&at_bound, &digest))?,
        "stale_lease",
        "a 128-byte ref is within bounds and is simply unknown"
    );

    let (id, response) = daemon.call(settle_unknown_req(&begun.lease_ref, &digest_of("e")))?;
    parse_settle_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "settled_unknown"
    );
    let status = campaign.status()?;
    assert_eq!((status.unknown_sends, status.settled_sends), (1, 0));
    assert_eq!(status.reserved_nanodollars, HAIKU_QUOTE_ND);
    Ok(())
}

// ---- T03 -------------------------------------------------------------------------

#[test]
fn t03_replayed_expired_and_post_restart_leases_are_stale() -> TestResult {
    let campaign = Campaign::with_options(haiku_terms(4), TimeDelta::hours(1), 1_500)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");

    // Replay: a consumed lease_ref is stale and changes nothing.
    let a = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun_a = begin_ok(&daemon, &a, &digest)?;
    let (id, response) = daemon.call(settle_unknown_req(&begun_a.lease_ref, &digest_of("e")))?;
    parse_settle_response(&response, &id).map_err(|d| format!("{d:?}"))?;
    let after_settle = campaign.bank_bytes()?;
    assert_eq!(
        denial_code(
            &daemon,
            settle_unknown_req(&begun_a.lease_ref, &digest_of("e"))
        )?,
        "stale_lease"
    );
    assert_eq!(
        campaign.bank_bytes()?,
        after_settle,
        "stale settle leaves the charge unchanged"
    );

    // Expired: an `observed` claim after the transport window is stale; the
    // conservative `unknown` outcome is still recordable, charged the same.
    let b = reserve_ok(&daemon, "session-a", "attempt-2", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun_b = begin_ok(&daemon, &b, &digest)?;
    assert!(begun_b.lease.send_timeout_ms <= 1_500);
    std::thread::sleep(std::time::Duration::from_millis(1_800));
    assert_eq!(
        denial_code(
            &daemon,
            settle_observed_req(&begun_b.lease_ref, &digest_of("x"), 1, 1)
        )?,
        "stale_lease"
    );
    let (id, response) = daemon.call(settle_unknown_req(&begun_b.lease_ref, &digest_of("late")))?;
    parse_settle_response(&response, &id).map_err(|d| format!("{d:?}"))?;

    // Restart: the table is process-local. A lease taken before the restart
    // is unknown afterwards, and its dispatch is already quarantined.
    let c = reserve_ok(&daemon, "session-a", "attempt-3", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun_c = begin_ok(&daemon, &c, &digest)?;
    let charged = campaign.status()?.reserved_nanodollars;
    let daemon = daemon.restart(Some(&campaign.context_path), &ALL_TARIFF_IDS)?;
    assert_eq!(
        denial_code(
            &daemon,
            settle_unknown_req(&begun_c.lease_ref, &digest_of("e"))
        )?,
        "stale_lease"
    );
    assert_eq!(
        denial_code(
            &daemon,
            settle_observed_req(&begun_c.lease_ref, &digest_of("x"), 1, 1)
        )?,
        "stale_lease"
    );
    // The pre-restart reservation_ref is not registered in the new process
    // either: begin needs an idempotent re-reserve first.
    assert_eq!(denial_code(&daemon, begin_req(&c, &digest))?, "stale_lease");
    let again = reserve_ok(&daemon, "session-a", "attempt-3", &digest)?;
    assert_eq!(again["state"], "reserved_already");
    assert_eq!(
        denial_code(&daemon, begin_req(again["ref"].as_str().unwrap(), &digest))?,
        "already_dispatched"
    );
    assert_eq!(
        campaign.status()?.reserved_nanodollars,
        charged,
        "no refund, no extra charge"
    );
    Ok(())
}

// ---- T12 lost acknowledgements --------------------------------------------------

#[test]
fn t12_lost_ack_per_verb_never_double_charges_or_leases_twice() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");

    // reserve: ack lost, client retries and is told it already exists.
    daemon.call_and_lose_ack(reserve_req("session-a", "attempt-1", &digest))?;
    let retry = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    assert_eq!(retry["state"], "reserved_already");
    assert_eq!(campaign.status()?.reserved_sends, 1);
    assert_eq!(campaign.status()?.reserved_nanodollars, HAIKU_QUOTE_ND);

    // begin: ack lost. The retry is NOT served a lease; the client must treat
    // the attempt as unknown and never resend.
    let reservation = retry["ref"].as_str().unwrap().to_string();
    daemon.call_and_lose_ack(begin_req(&reservation, &digest))?;
    assert_eq!(
        denial_code(&daemon, begin_req(&reservation, &digest))?,
        "already_dispatched"
    );
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "dispatched_unsettled",
        "readback tells the client exactly what happened"
    );

    // settle: a second attempt's settle ack is lost; the retry sees a consumed
    // lease and readback shows the single outcome.
    let b = reserve_ok(&daemon, "session-a", "attempt-2", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun = begin_ok(&daemon, &b, &digest)?;
    daemon.call_and_lose_ack(settle_unknown_req(&begun.lease_ref, &digest_of("e")))?;
    assert_eq!(
        denial_code(
            &daemon,
            settle_unknown_req(&begun.lease_ref, &digest_of("e"))
        )?,
        "stale_lease"
    );
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-2", &digest)?,
        "settled_unknown"
    );
    let status = campaign.status()?;
    assert_eq!((status.reserved_sends, status.unknown_sends), (2, 1));
    assert_eq!(status.reserved_nanodollars, 2 * HAIKU_QUOTE_ND);
    Ok(())
}

// ---- T13 concurrency -------------------------------------------------------------

fn reserve_input<'a>(
    session: &'a str,
    key: &'a str,
    digest: &'a str,
) -> recursive_agent_runner::InferenceReserveInputV1<'a> {
    recursive_agent_runner::InferenceReserveInputV1 {
        session_ref: session,
        attempt_key: key,
        software_generation: GENERATION,
        route_id: "anthropic-oauth-messages-v1",
        model: "claude-haiku-5-5",
        api_mode: "anthropic_messages",
        request_digest: digest,
        max_input_tokens: 60_000,
        max_output_tokens: 4_096,
    }
}

#[test]
fn t13_concurrent_distinct_keys_charge_once_each_and_never_pass_max_total() -> TestResult {
    let campaign = Campaign::new(8)?;
    // Two independent owner handle sets (as two processes would hold),
    // contending on the same flock-serialized bank.
    let services = [campaign.service()?, campaign.service()?];
    let digest = digest_of("r");
    let barrier = std::sync::Barrier::new(16);
    let outcomes: Vec<Result<bool, Denial>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|n| {
                let service = &services[n % 2];
                let barrier = &barrier;
                let digest = &digest;
                scope.spawn(move || {
                    let key = format!("attempt-{n}");
                    barrier.wait();
                    service
                        .reserve(&reserve_input("session-a", &key, digest))
                        .map(|reserved| reserved.already)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let granted = outcomes.iter().filter(|o| o.is_ok()).count();
    let exhausted = outcomes
        .iter()
        .filter(|o| matches!(o, Err(Denial::Exhausted)))
        .count();
    assert_eq!((granted, exhausted), (8, 8), "{outcomes:?}");
    assert!(outcomes
        .iter()
        .all(|o| matches!(o, Ok(false) | Err(Denial::Exhausted))));
    let status = campaign.status()?;
    assert_eq!(status.reserved_sends, 8);
    assert_eq!(status.reserved_nanodollars, 8 * HAIKU_QUOTE_ND);
    assert!(status.reserved_nanodollars <= campaign.terms.limits.max_total_nanodollars);
    Ok(())
}

#[test]
fn t13_concurrent_identical_key_is_charged_exactly_once() -> TestResult {
    let campaign = Campaign::new(8)?;
    let services = [campaign.service()?, campaign.service()?];
    let digest = digest_of("r");
    let barrier = std::sync::Barrier::new(12);
    let outcomes: Vec<Result<bool, Denial>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..12)
            .map(|n| {
                let service = &services[n % 2];
                let barrier = &barrier;
                let digest = &digest;
                scope.spawn(move || {
                    barrier.wait();
                    service
                        .reserve(&reserve_input("session-a", "attempt-1", digest))
                        .map(|reserved| reserved.already)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    let status = campaign.status()?;
    assert_eq!(status.reserved_sends, 1);
    assert_eq!(status.reserved_nanodollars, HAIKU_QUOTE_ND);
    Ok(())
}

#[test]
fn t13_concurrent_begins_for_one_attempt_yield_exactly_one_lease() -> TestResult {
    let campaign = Campaign::new(4)?;
    let services = [campaign.service()?, campaign.service()?];
    let digest = digest_of("r");
    let mut refs = Vec::new();
    for service in &services {
        refs.push(
            service
                .reserve(&reserve_input("session-a", "attempt-1", &digest))
                .map_err(|d| format!("{d:?}"))?
                .reservation_ref,
        );
    }
    assert_eq!(refs[0], refs[1]);
    let barrier = std::sync::Barrier::new(8);
    let outcomes: Vec<Result<(), Denial>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|n| {
                let service = &services[n % 2];
                let barrier = &barrier;
                let (reference, digest) = (&refs[0], &digest);
                scope.spawn(move || {
                    barrier.wait();
                    service.begin(reference, digest).map(|_| ())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes
        .iter()
        .filter(|o| o.is_err())
        .all(|o| matches!(o, Err(Denial::AlreadyDispatched))));
    Ok(())
}

// ---- T17 -------------------------------------------------------------------------

fn framed(id: &str, request: Value) -> Result<Vec<u8>, Boxed> {
    frame(&envelope(id, request))
}

#[test]
fn t17_caller_supplied_permit_id_or_extra_field_is_unrepresentable() -> TestResult {
    let digest = digest_of("r");
    // Library level: the closed decoder refuses each, with no decode success.
    let verbs: Vec<Value> = vec![
        reserve_req("session-a", "attempt-1", &digest),
        begin_req("ref", &digest),
        settle_unknown_req("lease:x", &digest),
        readback_req("session-a", "attempt-1", &digest),
    ];
    for verb in &verbs {
        assert!(
            decode_request_frame(&framed("ok", verb.clone())?).is_ok(),
            "baseline shape must decode: {verb}"
        );
        for (field, value) in [
            ("permit_id", json!("v1:recursive-agent/permit/v1:det:aaaa")),
            ("smuggled", json!(true)),
        ] {
            let mut tampered = verb.clone();
            tampered[field] = value;
            assert_eq!(
                decode_request_frame(&framed("bad", tampered)?).unwrap_err(),
                IpcDecodeError::Malformed,
                "{field} on {verb}"
            );
        }
        // A missing required field is equally malformed.
        let mut trimmed = verb.clone();
        let first = trimmed
            .as_object()
            .unwrap()
            .keys()
            .find(|k| *k != "kind")
            .cloned()
            .unwrap();
        trimmed.as_object_mut().unwrap().remove(&first);
        assert_eq!(
            decode_request_frame(&framed("bad", trimmed)?).unwrap_err(),
            IpcDecodeError::Malformed
        );
    }

    // Socket level: the daemon closes without a response and writes nothing.
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let before = campaign.bank_bytes()?;
    let mut with_permit = reserve_req("session-a", "attempt-1", &digest);
    with_permit["permit_id"] = json!("v1:recursive-agent/permit/v1:det:aaaa");
    assert_eq!(daemon.raw_exchange(&envelope("t17", with_permit))?, None);
    let mut extra = reserve_req("session-a", "attempt-1", &digest);
    extra["smuggled"] = json!(1);
    assert_eq!(daemon.raw_exchange(&envelope("t17b", extra))?, None);
    assert_eq!(campaign.bank_bytes()?, before);
    assert_eq!(campaign.status()?.reserved_sends, 0);

    // And the daemon-derived key is deterministic and stable across reopen.
    let first = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    let daemon = daemon.restart(Some(&campaign.context_path), &ALL_TARIFF_IDS)?;
    let second = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?;
    assert_eq!(second["state"], "reserved_already");
    assert_eq!(second["ref"], first["ref"]);
    Ok(())
}

// ---- T23 -------------------------------------------------------------------------

#[test]
fn t23_old_reader_rejects_unknown_kinds_and_new_client_denies_foreign_shapes() -> TestResult {
    // The pre-change decode path is the strict closed enum: an unknown `kind`
    // never reaches dispatch. This is exactly what an old daemon does with
    // the new verbs, shown here with the present decoder and a kind that no
    // build knows.
    for kind in [
        "inference_future_verb",
        "inference_reserve_v2",
        "Inference_Reserve",
    ] {
        assert_eq!(
            decode_request_frame(&framed("old", json!({"kind": kind}))?).unwrap_err(),
            IpcDecodeError::Malformed,
            "{kind}"
        );
    }
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    assert_eq!(
        daemon.raw_exchange(&envelope("old", json!({"kind": "inference_future_verb"})))?,
        None,
        "an unknown kind gets no response frame and no dispatch"
    );

    // New client: every non-matching response shape is a denial (zero bytes).
    let id = "req-1";
    let good_begin = json!({
        "request_id": id, "contract": "recursive-agent.campaign-inference/begin/v1",
        "lease": {"schema": "ares.transport-lease/v1", "expires_at_unix_ms": 10, "send_timeout_ms": 10,
                  "request_bytes_limit": 10, "output_tokens_limit": 10},
        "lease_ref": "lease:x",
        "binds": {"reservation_ref": "r", "request_digest": "d", "route_id": "r", "model": "m",
                  "software_generation": "g", "session_ref": "s"}
    });
    assert!(parse_begin_response(&good_begin, id).is_ok());
    let mut denied: Vec<Value> = Vec::new();
    // an old daemon's reply to an unknown kind, or any runtime error frame
    denied.push(json!({"request_id": id, "error": {"code": "runtime_error", "message": "x"}}));
    // a plain pong, a bare object, a null
    denied.push(json!({"request_id": id, "pong": true}));
    denied.push(json!({}));
    denied.push(Value::Null);
    // missing key
    let mut m = good_begin.clone();
    m.as_object_mut().unwrap().remove("lease_ref");
    denied.push(m);
    // extra key at the top and inside the lease
    let mut e = good_begin.clone();
    e["extra"] = json!(1);
    denied.push(e);
    let mut e = good_begin.clone();
    e["lease"]["extra"] = json!(1);
    denied.push(e);
    // wrong contract, wrong request id, wrong lease schema, zero/overflow bounds
    let mut c = good_begin.clone();
    c["contract"] = json!("recursive-agent.campaign-inference/begin/v2");
    denied.push(c);
    let mut c = good_begin.clone();
    c["request_id"] = json!("someone-else");
    denied.push(c);
    let mut c = good_begin.clone();
    c["lease"]["schema"] = json!("ares.transport-lease/v2");
    denied.push(c);
    for bound in [
        "expires_at_unix_ms",
        "send_timeout_ms",
        "request_bytes_limit",
        "output_tokens_limit",
    ] {
        let mut c = good_begin.clone();
        c["lease"][bound] = json!(0);
        denied.push(c);
        let mut c = good_begin.clone();
        c["lease"][bound] = json!(u64::MAX);
        denied.push(c);
        let mut c = good_begin.clone();
        c["lease"][bound] = json!(-1);
        denied.push(c);
    }
    // an unknown denial code or a message that does not match the closed text
    denied.push(json!({"request_id": id, "error": {"code": "ok_go", "message": "fine"}}));
    denied.push(json!({"request_id": id, "error": {"code": "stale_lease", "message": "custom"}}));
    for value in &denied {
        assert!(
            parse_begin_response(value, id).is_err(),
            "must deny, never parse as a lease: {value}"
        );
        if value["error"]["code"] == json!("stale_lease") {
            // A known code with free-form text is not our daemon's frame.
            assert_eq!(
                parse_begin_response(value, id),
                Err(CampaignWireDeny::Unrecognized)
            );
        }
        assert!(parse_reserve_response(value, id).is_err());
        assert!(parse_settle_response(value, id).is_err());
        assert!(parse_readback_response(value, id).is_err());
    }
    // A genuine closed denial is classified, anything else is Unrecognized.
    let closed = json!({"request_id": id, "error": {"code": "stale_lease",
        "message": Denial::StaleLease.message()}});
    assert_eq!(
        parse_begin_response(&closed, id),
        Err(CampaignWireDeny::Denied(Denial::StaleLease))
    );
    assert_eq!(
        parse_begin_response(&denied[0], id),
        Err(CampaignWireDeny::Unrecognized)
    );
    // Readback of a state outside the closed set is a denial too.
    let bad_state = json!({"request_id": id, "contract": "recursive-agent.campaign-inference/readback/v1",
        "state": "maybe_settled", "charged_nanodollars": 1});
    assert!(parse_readback_response(&bad_state, id).is_err());
    let not_settled = json!({"request_id": id, "contract": "recursive-agent.campaign-inference/settle/v1",
        "settled": false, "charged_nanodollars": 1});
    assert!(parse_settle_response(&not_settled, id).is_err());
    Ok(())
}

#[test]
fn readback_is_nonauthorizing_and_never_creates_state() -> TestResult {
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let before = campaign.bank_bytes()?;
    for _ in 0..3 {
        assert_eq!(
            readback_state(&daemon, "session-a", "attempt-1", &digest)?,
            "absent"
        );
    }
    assert_eq!(campaign.bank_bytes()?, before);
    // Readback cannot be turned into a lease: begin still needs a reservation.
    assert_eq!(
        denial_code(&daemon, begin_req("lease:guess", &digest))?,
        "stale_lease"
    );
    assert_eq!(campaign.status()?.reserved_sends, 0);
    Ok(())
}

#[test]
fn readback_fails_closed_when_the_bank_cannot_be_read() -> TestResult {
    // "absent" must mean only "a validated bank has no record for this
    // attempt". A bank the owner cannot read must never be reported as absent.
    let campaign = Campaign::new(4)?;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "absent"
    );
    let bank = campaign.family_dir.path().join("inference-budget.v2.json");
    let original = fs::read(&bank)?;
    let mut corrupted = original.clone();
    let last = corrupted.len() - 1;
    corrupted[last] = b' ';
    fs::write(&bank, &corrupted)?;
    let (id, response) = daemon.call(readback_req("session-a", "attempt-1", &digest))?;
    assert_eq!(response["request_id"], id);
    assert_eq!(
        code(&response).as_deref(),
        Some("owner_error"),
        "{response}"
    );
    // Restoring the exact bytes restores the nonauthorizing absent reading.
    fs::write(&bank, &original)?;
    assert_eq!(
        readback_state(&daemon, "session-a", "attempt-1", &digest)?,
        "absent"
    );
    Ok(())
}

#[test]
fn reservation_identity_is_bound_to_campaign_session_generation_and_key() -> TestResult {
    let a = Campaign::new(8)?;
    let b = Campaign::new(8)?;
    let digest = digest_of("r");
    let reserve = |service: &recursive_agent_runner::CampaignInferenceService,
                   session: &str,
                   key: &str,
                   generation: &str| {
        let mut input = reserve_input(session, key, &digest);
        input.software_generation = generation;
        service
            .reserve(&input)
            .map(|reserved| reserved.reservation_ref)
            .map_err(|d| format!("{d:?}"))
    };
    let service_a = a.service()?;
    let base = reserve(&service_a, "session-a", "attempt-1", GENERATION)?;
    // Same inputs, same campaign: the same derived key.
    assert_eq!(
        base,
        reserve(&service_a, "session-a", "attempt-1", GENERATION)?
    );
    // Each input the contract names changes the key.
    assert_ne!(
        base,
        reserve(&service_a, "session-b", "attempt-1", GENERATION)?
    );
    assert_ne!(
        base,
        reserve(&service_a, "session-a", "attempt-2", GENERATION)?
    );
    let other_generation = a.service_with_generation(OTHER_GENERATION)?;
    assert_ne!(
        base,
        reserve(
            &other_generation,
            "session-a",
            "attempt-1",
            OTHER_GENERATION
        )?
    );
    // The bound root (association digest) is part of the identity too.
    assert_ne!(
        base,
        reserve(&b.service()?, "session-a", "attempt-1", GENERATION)?
    );
    Ok(())
}

#[test]
fn lease_window_never_outlives_funding_or_the_send_timeout() -> TestResult {
    let campaign = Campaign::with_options(haiku_terms(4), TimeDelta::seconds(8), 60_000)?;
    let funding_ends_ms = chrono::Utc::now().timestamp_millis() + 8_000;
    let daemon = start(&campaign)?;
    let digest = digest_of("r");
    let reservation = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun = begin_ok(&daemon, &reservation, &digest)?;
    assert!(
        i64::try_from(begun.lease.expires_at_unix_ms)? <= funding_ends_ms,
        "a lease must not outlive the funding grant"
    );
    assert!(begun.lease.send_timeout_ms <= 8_000);
    // A short configured timeout is the other clamp.
    let short = Campaign::with_options(haiku_terms(4), TimeDelta::hours(1), 2_000)?;
    let daemon = start(&short)?;
    let reservation = reserve_ok(&daemon, "session-a", "attempt-1", &digest)?["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let begun = begin_ok(&daemon, &reservation, &digest)?;
    assert_eq!(begun.lease.send_timeout_ms, 2_000);
    assert!(
        i64::try_from(begun.lease.expires_at_unix_ms)?
            <= chrono::Utc::now().timestamp_millis() + 2_000
    );
    Ok(())
}

#[test]
fn startup_rechecks_funding_even_after_the_capability_was_loaded() -> TestResult {
    let campaign = Campaign::new(4)?;
    // The grant head moves after funding was loaded and before start: the
    // owner's current-head check inside `start` must refuse it.
    let started = campaign.service_with(GENERATION, || campaign.advance_grant_head());
    assert!(
        started.is_err(),
        "start must not accept a funding capability that is no longer current"
    );
    Ok(())
}

#[test]
fn recovery_evidence_differs_per_restart() -> TestResult {
    let campaign = Campaign::new(4)?;
    let digest = digest_of("r");
    let first = campaign.service()?;
    let reserved = first
        .reserve(&reserve_input("session-a", "attempt-1", &digest))
        .map_err(|d| format!("{d:?}"))?;
    first
        .begin(&reserved.reservation_ref, &digest)
        .map_err(|d| format!("{d:?}"))?;
    drop(first);
    // Two different restarts name the very same orphan differently.
    let one = campaign.with_owner(|family, grants| family.orphaned_campaign_dispatches(grants))?;
    assert_eq!(one.len(), 1);
    let second_restart = campaign.service()?;
    assert_eq!(second_restart.startup_quarantined(), 1);
    let evidence_two = second_restart.orphan_evidence(&one[0])?;
    std::thread::sleep(std::time::Duration::from_millis(5));
    let third = campaign.service()?;
    assert_eq!(third.startup_quarantined(), 0);
    let evidence_three = third.orphan_evidence(&one[0])?;
    assert_ne!(
        evidence_two, evidence_three,
        "evidence must name its restart"
    );
    // And the one actually recorded is the first restart's.
    let bank: serde_json::Value = serde_json::from_slice(&campaign.bank_bytes()?)?;
    let recorded = bank["sends"].as_object().unwrap().values().next().unwrap()["settlement"]
        ["evidence_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(recorded, evidence_two.hex());
    Ok(())
}
