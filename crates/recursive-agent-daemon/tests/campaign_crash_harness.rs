//! P6 / R08 slice S3 — crash, lost-ack, concurrency and stop harness
//! (acceptance tests T11, T12, T13, T14).
//!
//! Every test drives REAL `ra-daemon` processes over a real private socket
//! and a real, enrolled+rooted+bound Anthropic-terms campaign in a temp
//! directory. Daemons are killed with real SIGKILL / SIGTERM at each phase.
//! No provider, network or credential is involved; the "send" is a counter
//! that a client may only touch after the daemon granted a lease.
//!
//! No in-daemon test hook is used or needed: the owner writes the persisted
//! bank (atomic rename + fsync) BEFORE it answers a verb, so a test that has
//! observed the bank on disk has observed a committed state and can kill the
//! daemon at exactly that point. A hook would add a code path that exists
//! only under test, which is precisely what this harness must not trust.
//!
//! Already covered elsewhere (extended here, not duplicated):
//! `campaign_inference_startup.rs` (one orphan quarantined once, in-process
//! restart evidence), `campaign_inference_ipc.rs` (per-verb lost ack against
//! a live daemon, in-process owner contention, expiry-based funding loss).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod campaign_crash_support;
mod campaign_support;

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use campaign_crash_support::*;
use campaign_support::*;
use rustix::process::Signal;
use serde_json::{json, Value};

const QUOTE: u64 = HAIKU_QUOTE_ND;

fn request_digest() -> String {
    digest_of("request-1")
}

/// One campaign plus the daemon serving it, a client, and the send counter.
struct Rig {
    campaign: Campaign,
    daemon: Daemon,
    client: Client,
    wire: Wire,
}

impl Rig {
    fn new(max_sends: u64) -> Result<Self, Boxed> {
        Self::over(Campaign::new(max_sends)?)
    }

    fn over(campaign: Campaign) -> Result<Self, Boxed> {
        let daemon = Daemon::start(Some(&campaign.context_path), &ALL_TARIFF_IDS)?;
        let client = Client::of(&daemon);
        Ok(Self {
            campaign,
            daemon,
            client,
            wire: Wire::default(),
        })
    }

    fn restart(&mut self) -> TestResult {
        restart(&mut self.daemon, &self.campaign)
    }

    fn bank(&self) -> Result<Vec<u8>, Boxed> {
        self.campaign.bank_bytes()
    }
}

fn denied<T: std::fmt::Debug>(reply: Reply<T>) -> String {
    reply.expect_err("expected a denial, but the verb was granted")
}

fn bank_json(campaign: &Campaign) -> Result<Value, Boxed> {
    Ok(serde_json::from_slice(&campaign.bank_bytes()?)?)
}

/// The bank with every settlement removed: what must NOT change when recovery
/// only fills an empty settlement.
fn without_settlements(mut bank: Value) -> Value {
    if let Some(sends) = bank["sends"].as_object_mut() {
        for record in sends.values_mut() {
            if let Some(map) = record.as_object_mut() {
                map.remove("settlement");
            }
        }
    }
    bank
}

// =====================================================================
// T11 — crash / reopen
// =====================================================================

#[test]
fn t11_sigkill_after_reserve_keeps_the_charge_and_requires_an_explicit_rebegin() -> TestResult {
    let mut rig = Rig::new(4)?;
    let digest = request_digest();
    let reservation = rig.client.reserved_ref("attempt-1", &digest)?;
    assert_eq!(phases(&rig.campaign)?, ["reserved"]);
    let committed = rig.bank()?;

    sigkill(&mut rig.daemon)?;
    assert_eq!(rig.bank()?, committed, "a kill must not alter the bank");
    rig.restart()?;
    wait_quarantined(&rig.daemon, 0)?;

    assert_eq!(rig.bank()?, committed, "nothing to recover: byte-identical");
    assert_charged(&rig.campaign, 1)?;
    let read = rig.client.readback_full("attempt-1", &digest)?;
    assert_eq!(
        (read.state.as_str(), read.charged_nanodollars),
        ("reserved", QUOTE)
    );

    // The new process has no lease table: the old reference is stale and the
    // daemon never resumes the attempt on its own.
    assert_eq!(
        denied(rig.client.begin(&reservation, &digest)?),
        "stale_lease"
    );
    assert_eq!(rig.bank()?, committed);

    // Explicit client re-reserve is idempotent (no second charge) and the
    // never-begun attempt may then be begun exactly once.
    let again = rig.client.reserve("attempt-1", &digest)??;
    assert_eq!(again.record_state, "reserved_already");
    assert_eq!(again.reservation_ref, reservation);
    assert_charged(&rig.campaign, 1)?;
    let lease = rig
        .client
        .begin(&again.reservation_ref, &digest)??
        .lease_ref;
    rig.wire.send();
    assert_eq!(
        denied(rig.client.begin(&again.reservation_ref, &digest)?),
        "already_dispatched"
    );
    rig.client.settle_unknown(&lease, &digest_of("e"))??;
    assert_eq!(phases(&rig.campaign)?, ["unknown"]);
    assert_charged(&rig.campaign, 1)?;
    assert_eq!(rig.wire.sends(), 1);
    Ok(())
}

/// SIGKILL once a dispatch exists and before it settled. `sent` is whether
/// the (simulated) provider send already happened; the owner cannot tell and
/// must behave identically.
fn crash_with_unsettled_dispatch(sent: bool) -> TestResult {
    let mut rig = Rig::new(4)?;
    let digest = request_digest();
    let lease = rig.client.begun_lease("attempt-1", &digest)?;
    if sent {
        rig.wire.send();
    }
    let before = bank_json(&rig.campaign)?;
    let bytes_before = rig.bank()?;
    assert_eq!(phases(&rig.campaign)?, ["dispatched"]);

    sigkill(&mut rig.daemon)?;
    assert_eq!(rig.bank()?, bytes_before);
    rig.restart()?;
    wait_quarantined(&rig.daemon, 1)?;

    // Exactly one Unknown; nothing else about the record changed; charge kept.
    let after = bank_json(&rig.campaign)?;
    assert_eq!(phases(&rig.campaign)?, ["unknown"]);
    assert_eq!(
        without_settlements(before),
        without_settlements(after.clone()),
        "recovery only fills the empty settlement"
    );
    assert_charged(&rig.campaign, 1)?;
    let read = rig.client.readback_full("attempt-1", &digest)?;
    assert_eq!(
        (read.state.as_str(), read.charged_nanodollars),
        ("settled_unknown", QUOTE),
        "readback reflects the true state"
    );
    let quarantined = rig.bank()?;

    // The dead process's lease can never settle again, whatever it claims.
    assert_eq!(
        denied(rig.client.settle_unknown(&lease, &digest_of("late"))?),
        "stale_lease"
    );
    assert_eq!(
        denied(rig.client.settle_observed(&lease, &digest_of("late"))?),
        "stale_lease"
    );

    // No replay and no second begin: the client re-reserves (idempotent) and
    // begin is refused, so the wire is never touched again.
    let again = rig.client.reserve("attempt-1", &digest)??;
    assert_eq!(again.record_state, "reserved_already");
    assert_eq!(
        denied(rig.client.begin(&again.reservation_ref, &digest)?),
        "already_dispatched"
    );
    let replay = client_attempt(&rig.client, &rig.wire, "attempt-1", &digest)?;
    assert_eq!(denied(replay), "already_dispatched");
    assert_eq!(rig.wire.sends(), u64::from(sent), "no replay");
    assert_eq!(rig.bank()?, quarantined, "refusals never write");

    // A further crash and restart finds nothing and writes nothing.
    sigkill(&mut rig.daemon)?;
    rig.restart()?;
    wait_quarantined(&rig.daemon, 0)?;
    assert_eq!(rig.bank()?, quarantined);
    assert_charged(&rig.campaign, 1)
}

#[test]
fn t11_sigkill_after_begin_before_the_send_quarantines_one_unknown() -> TestResult {
    crash_with_unsettled_dispatch(false)
}

#[test]
fn t11_sigkill_after_the_simulated_send_quarantines_one_unknown() -> TestResult {
    crash_with_unsettled_dispatch(true)
}

fn crash_after_settle(observed: bool) -> TestResult {
    let mut rig = Rig::new(4)?;
    let digest = request_digest();
    let lease = rig.client.begun_lease("attempt-1", &digest)?;
    rig.wire.send();
    let settled = if observed {
        rig.client.settle_observed(&lease, &digest_of("response"))?
    } else {
        rig.client.settle_unknown(&lease, &digest_of("evidence"))?
    };
    assert_eq!(settled?.charged_nanodollars, QUOTE);
    let expected_phase = if observed { "observed" } else { "unknown" };
    assert_eq!(phases(&rig.campaign)?, [expected_phase]);
    let committed = rig.bank()?;

    sigkill(&mut rig.daemon)?;
    rig.restart()?;
    wait_quarantined(&rig.daemon, 0)?;

    assert_eq!(
        rig.bank()?,
        committed,
        "a settled attempt is never rewritten"
    );
    assert_charged(&rig.campaign, 1)?;
    let read = rig.client.readback_full("attempt-1", &digest)?;
    assert_eq!(
        (read.state.as_str(), read.charged_nanodollars),
        (
            if observed {
                "settled_observed"
            } else {
                "settled_unknown"
            },
            QUOTE
        )
    );
    assert_eq!(
        denied(rig.client.settle_unknown(&lease, &digest_of("again"))?),
        "stale_lease"
    );
    let again = rig.client.reserve("attempt-1", &digest)??;
    assert_eq!(again.record_state, "reserved_already");
    assert_eq!(
        denied(rig.client.begin(&again.reservation_ref, &digest)?),
        "already_dispatched"
    );
    assert_eq!(rig.wire.sends(), 1, "no replay");
    assert_eq!(rig.bank()?, committed);
    Ok(())
}

#[test]
fn t11_sigkill_after_observed_settle_keeps_the_outcome() -> TestResult {
    crash_after_settle(true)
}

#[test]
fn t11_sigkill_after_unknown_settle_keeps_the_outcome() -> TestResult {
    crash_after_settle(false)
}

#[test]
fn t11_sigkill_the_instant_begin_commits_with_the_ack_in_flight() -> TestResult {
    let mut rig = Rig::new(4)?;
    let digest = request_digest();
    let reservation = rig.client.reserved_ref("attempt-1", &digest)?;
    // Wait for the committed begin (observed on disk), keep the connection
    // open, and kill before the client reads anything.
    let (committed, stream) = submit_without_reading(
        &rig.daemon.socket,
        &rig.campaign,
        begin_req(&reservation, &digest),
        true,
    )?;
    sigkill(&mut rig.daemon)?;
    drop(stream); // the lease reply (if it was even written) is never consumed
    assert_eq!(rig.bank()?, committed);
    assert_eq!(phases(&rig.campaign)?, ["dispatched"]);

    rig.restart()?;
    wait_quarantined(&rig.daemon, 1)?;
    assert_eq!(phases(&rig.campaign)?, ["unknown"]);
    assert_charged(&rig.campaign, 1)?;
    // The client never saw a lease, so it can never send: begin is refused.
    let retry = client_attempt(&rig.client, &rig.wire, "attempt-1", &digest)?;
    assert_eq!(denied(retry), "already_dispatched");
    assert_eq!(rig.wire.sends(), 0);
    Ok(())
}

#[test]
fn t11_sigkill_during_a_reserve_storm_never_corrupts_or_double_charges() -> TestResult {
    const KEYS: usize = 60;
    let mut rig = Rig::new(64)?;
    let digest = request_digest();
    let socket = rig.daemon.socket.clone();
    let stop_flag = AtomicBool::new(false);
    std::thread::scope(|scope| -> TestResult {
        let writer = scope.spawn(|| {
            let client = Client::at(&socket);
            for n in 0..KEYS {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                if client.reserve(&format!("storm-{n}"), &digest).is_err() {
                    break; // the daemon was killed under us
                }
            }
        });
        // Kill at an arbitrary committed point: after a few records landed.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if phases(&rig.campaign)?.len() >= 3 {
                break;
            }
            if std::time::Instant::now() >= deadline {
                stop_flag.store(true, Ordering::SeqCst);
                return Err("the storm never committed three reservations".into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        sigkill(&mut rig.daemon)?;
        stop_flag.store(true, Ordering::SeqCst);
        writer.join().map_err(|_| "writer thread panicked")?;
        Ok(())
    })?;

    // The bank is intact and holds exactly the committed prefix.
    let committed = phases(&rig.campaign)?;
    let n = committed.len();
    assert!(n >= 3, "{n}");
    assert!(committed.iter().all(|p| p == "reserved"));
    assert_charged(&rig.campaign, u64::try_from(n)?)?;

    rig.restart()?;
    wait_quarantined(&rig.daemon, 0)?;
    // The client re-reserves everything: the committed prefix is answered
    // idempotently, the rest is newly charged, and the total is exactly one
    // quote per distinct key.
    let mut already = 0;
    for key in 0..KEYS {
        let reserved = rig.client.reserve(&format!("storm-{key}"), &digest)??;
        if reserved.record_state == "reserved_already" {
            already += 1;
        }
    }
    assert_eq!(already, n);
    assert_charged(&rig.campaign, u64::try_from(KEYS)?)
}

// =====================================================================
// T12 — lost acknowledgements
// =====================================================================

#[test]
fn t12_lost_reserve_ack_retry_is_byte_identical_and_charged_once() -> TestResult {
    let rig = Rig::new(4)?;
    let digest = request_digest();
    let (committed, _) = submit_without_reading(
        &rig.daemon.socket,
        &rig.campaign,
        reserve_req(SESSION, "attempt-1", &digest),
        false,
    )?;
    assert_charged(&rig.campaign, 1)?;
    for _ in 0..3 {
        let retry = rig.client.reserve("attempt-1", &digest)??;
        assert_eq!(retry.record_state, "reserved_already");
        assert_eq!(rig.bank()?, committed, "a retry writes nothing");
    }
    assert_charged(&rig.campaign, 1)?;
    assert_eq!(rig.client.readback("attempt-1", &digest)?, "reserved");
    Ok(())
}

#[test]
fn t12_lost_reserve_ack_then_daemon_crash_still_charges_once() -> TestResult {
    let mut rig = Rig::new(4)?;
    let digest = request_digest();
    let (committed, _) = submit_without_reading(
        &rig.daemon.socket,
        &rig.campaign,
        reserve_req(SESSION, "attempt-1", &digest),
        false,
    )?;
    sigkill(&mut rig.daemon)?;
    rig.restart()?;
    wait_quarantined(&rig.daemon, 0)?;
    let retry = rig.client.reserve("attempt-1", &digest)??;
    assert_eq!(retry.record_state, "reserved_already");
    assert_eq!(rig.bank()?, committed);
    assert_charged(&rig.campaign, 1)
}

#[test]
fn t12_lost_begin_ack_never_yields_a_second_begin_or_send_and_ends_unknown() -> TestResult {
    let mut rig = Rig::new(4)?;
    let digest = request_digest();
    let reservation = rig.client.reserved_ref("attempt-1", &digest)?;
    let (committed, _) = submit_without_reading(
        &rig.daemon.socket,
        &rig.campaign,
        begin_req(&reservation, &digest),
        false,
    )?;
    assert_eq!(phases(&rig.campaign)?, ["dispatched"]);

    // Whatever the client retries, it never gets a lease, so never sends.
    for _ in 0..3 {
        assert_eq!(
            denied(rig.client.begin(&reservation, &digest)?),
            "already_dispatched"
        );
        assert_eq!(rig.bank()?, committed, "a retried begin writes nothing");
    }
    let attempt = client_attempt(&rig.client, &rig.wire, "attempt-1", &digest)?;
    assert_eq!(denied(attempt), "already_dispatched");
    assert_eq!(rig.wire.sends(), 0, "unknown means never resend");
    assert_eq!(
        rig.client.readback("attempt-1", &digest)?,
        "dispatched_unsettled"
    );
    assert_charged(&rig.campaign, 1)?;

    // The orphaned dispatch is closed by the next process, still charged once.
    sigkill(&mut rig.daemon)?;
    rig.restart()?;
    wait_quarantined(&rig.daemon, 1)?;
    assert_eq!(phases(&rig.campaign)?, ["unknown"]);
    assert_eq!(
        rig.client.readback("attempt-1", &digest)?,
        "settled_unknown"
    );
    assert_eq!(rig.wire.sends(), 0);
    assert_charged(&rig.campaign, 1)
}

#[test]
fn t12_lost_settle_ack_retry_never_changes_the_single_immutable_outcome() -> TestResult {
    let rig = Rig::new(4)?;
    let digest = request_digest();
    let socket = rig.daemon.socket.clone();

    // Observed outcome, ack lost; every retry (same or different) is refused.
    let lease_a = rig.client.begun_lease("attempt-1", &digest)?;
    rig.wire.send();
    let (committed, _) = submit_without_reading(
        &socket,
        &rig.campaign,
        settle_observed_req(&lease_a, &digest_of("response"), 100, 20),
        false,
    )?;
    assert_eq!(phases(&rig.campaign)?, ["observed"]);
    assert_eq!(
        denied(
            rig.client
                .settle_observed(&lease_a, &digest_of("response"))?
        ),
        "stale_lease"
    );
    assert_eq!(
        denied(rig.client.settle_unknown(&lease_a, &digest_of("other"))?),
        "stale_lease"
    );
    assert_eq!(rig.bank()?, committed);
    assert_eq!(
        rig.client.readback("attempt-1", &digest)?,
        "settled_observed"
    );

    // Unknown outcome, ack lost.
    let lease_b = rig.client.begun_lease("attempt-2", &digest)?;
    rig.wire.send();
    let (committed, _) = submit_without_reading(
        &socket,
        &rig.campaign,
        settle_unknown_req(&lease_b, &digest_of("evidence")),
        false,
    )?;
    assert_eq!(
        denied(
            rig.client
                .settle_unknown(&lease_b, &digest_of("evidence"))?
        ),
        "stale_lease"
    );
    assert_eq!(rig.bank()?, committed);
    assert_eq!(phases(&rig.campaign)?, ["observed", "unknown"]);
    assert_charged(&rig.campaign, 2)?;
    assert_eq!(rig.wire.sends(), 2);
    Ok(())
}

#[test]
fn t12_whole_attempt_retried_many_times_sends_exactly_once() -> TestResult {
    let rig = Rig::new(4)?;
    let digest = request_digest();
    let mut granted = 0;
    let mut refusals = BTreeSet::new();
    for _ in 0..6 {
        match client_attempt(&rig.client, &rig.wire, "attempt-1", &digest)? {
            Ok(_lease) => granted += 1,
            Err(code) => {
                refusals.insert(code);
            }
        }
    }
    assert_eq!(granted, 1);
    assert_eq!(refusals, BTreeSet::from(["already_dispatched".to_string()]));
    assert_eq!(rig.wire.sends(), 1);
    assert_charged(&rig.campaign, 1)
}

// =====================================================================
// T13 — concurrent siblings
// =====================================================================

/// Raises its flag on drop, so a panicking `work` still releases the watcher
/// (otherwise the scope would wait on it forever).
struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Poll the owner's status while `work` runs; the reserved money may never
/// pass `max_total`, at any observed instant.
fn with_ceiling_watch<T>(
    campaign: &Campaign,
    work: impl FnOnce() -> Result<T, Boxed>,
) -> Result<T, Boxed> {
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| -> Result<u64, String> {
            let max = campaign.terms.limits.max_total_nanodollars;
            let mut polls = 0;
            while !done.load(Ordering::SeqCst) {
                let status = campaign.status().map_err(|e| e.to_string())?;
                if status.reserved_nanodollars > max {
                    return Err(format!("ceiling passed: {status:?}"));
                }
                polls += 1;
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(polls)
        });
        let result = {
            let _release = SetOnDrop(&done);
            work()
        };
        watcher.join().map_err(|_| "watcher panicked")??;
        result
    })
}

/// One client thread per key, all released together.
fn run_threads(
    socket: &std::path::Path,
    wire: &Wire,
    digest: &str,
    keys: &[String],
) -> Result<Vec<Reply<String>>, Boxed> {
    let barrier = std::sync::Barrier::new(keys.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = keys
            .iter()
            .map(|key| {
                let barrier = &barrier;
                scope.spawn(move || -> Result<Reply<String>, String> {
                    let client = Client::at(socket);
                    barrier.wait();
                    client_attempt(&client, wire, key, digest).map_err(|e| e.to_string())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| Ok(h.join().map_err(|_| "client panicked")??))
            .collect()
    })
}

#[test]
fn t13_threads_distinct_keys_never_pass_the_money_ceiling() -> TestResult {
    // 16 sends are allowed but only 5 quotes of money: money must bind.
    let rig = Rig::over(money_bound(16, 5)?)?;
    let digest = request_digest();
    let keys: Vec<String> = (0..12).map(|n| format!("attempt-{n}")).collect();
    let outcomes = with_ceiling_watch(&rig.campaign, || {
        run_threads(&rig.daemon.socket, &rig.wire, &digest, &keys)
    })?;
    let granted = outcomes.iter().filter(|o| o.is_ok()).count();
    assert_eq!(granted, 5, "{outcomes:?}");
    assert!(outcomes
        .iter()
        .filter_map(|o| o.as_ref().err())
        .all(|code| code == "exhausted"));
    assert_eq!(rig.wire.sends(), 5);
    assert_eq!(phases(&rig.campaign)?, vec!["dispatched"; 5]);
    assert_charged(&rig.campaign, 5)?;
    assert_eq!(
        rig.campaign.status()?.reserved_nanodollars,
        rig.campaign.terms.limits.max_total_nanodollars,
        "the ceiling is reached exactly, never passed"
    );
    Ok(())
}

#[test]
fn t13_threads_distinct_keys_below_the_ceiling_charge_exactly_one_quote_each() -> TestResult {
    let rig = Rig::over(money_bound(16, 16)?)?;
    let digest = request_digest();
    let keys: Vec<String> = (0..10).map(|n| format!("attempt-{n}")).collect();
    let outcomes = with_ceiling_watch(&rig.campaign, || {
        run_threads(&rig.daemon.socket, &rig.wire, &digest, &keys)
    })?;
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(rig.wire.sends(), 10);
    assert_charged(&rig.campaign, 10)
}

#[test]
fn t13_threads_identical_key_yield_exactly_one_lease_one_send_one_charge() -> TestResult {
    let rig = Rig::new(8)?;
    let digest = request_digest();
    let keys = vec!["attempt-1".to_string(); 12];
    let outcomes = with_ceiling_watch(&rig.campaign, || {
        run_threads(&rig.daemon.socket, &rig.wire, &digest, &keys)
    })?;
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes
        .iter()
        .filter_map(|o| o.as_ref().err())
        .all(|code| code == "already_dispatched"));
    assert_eq!(rig.wire.sends(), 1);
    assert_charged(&rig.campaign, 1)
}

#[test]
fn t13_threads_mixed_identical_and_distinct_keys_charge_distinct_keys_only() -> TestResult {
    let rig = Rig::over(money_bound(16, 16)?)?;
    let digest = request_digest();
    // 8 clients on "shared", plus 4 distinct keys each used by 2 clients.
    let mut keys: Vec<String> = vec!["shared".to_string(); 8];
    for n in 0..4 {
        keys.push(format!("own-{n}"));
        keys.push(format!("own-{n}"));
    }
    let outcomes = with_ceiling_watch(&rig.campaign, || {
        run_threads(&rig.daemon.socket, &rig.wire, &digest, &keys)
    })?;
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        5,
        "{outcomes:?}"
    );
    assert_eq!(rig.wire.sends(), 5);
    assert_charged(&rig.campaign, 5)?;
    assert_eq!(phases(&rig.campaign)?, vec!["dispatched"; 5]);
    Ok(())
}

const WORKER_ENV: &str = "RA_S3_T13_WORKER_SPEC";

/// Child-process entry point. It only does work when the parent test
/// re-executes this very test binary with the spec in the environment; in a
/// normal run it is a no-op.
#[test]
fn t13_worker_entrypoint_is_inert_without_a_spec() -> TestResult {
    let Ok(raw) = std::env::var(WORKER_ENV) else {
        return Ok(());
    };
    let spec: Value = serde_json::from_str(&raw)?;
    let socket = std::path::PathBuf::from(spec["socket"].as_str().ok_or("socket")?);
    let digest = spec["digest"].as_str().ok_or("digest")?.to_string();
    let client = Client::at(&socket);
    let wire = Wire::default();
    let mut sent = Vec::new();
    let mut denied_keys = Vec::new();
    for key in spec["keys"].as_array().ok_or("keys")? {
        let key = key.as_str().ok_or("key")?;
        match client_attempt(&client, &wire, key, &digest)? {
            Ok(_) => sent.push(key.to_string()),
            Err(code) => denied_keys.push(json!([key, code])),
        }
    }
    println!("S3_RESULT {}", json!({"sent": sent, "denied": denied_keys}));
    Ok(())
}

struct WorkerResult {
    sent: Vec<String>,
    denied: Vec<(String, String)>,
}

fn run_processes(
    socket: &std::path::Path,
    digest: &str,
    key_sets: &[Vec<String>],
) -> Result<Vec<WorkerResult>, Boxed> {
    let exe = std::env::current_exe()?;
    let mut children = Vec::new();
    for keys in key_sets {
        let spec = json!({"socket": socket, "digest": digest, "keys": keys});
        children.push(
            Command::new(&exe)
                .args([
                    "--exact",
                    "t13_worker_entrypoint_is_inert_without_a_spec",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(WORKER_ENV, spec.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
    }
    let mut results = Vec::new();
    for child in children {
        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            output.status.success(),
            "worker failed: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let line = stdout
            .lines()
            .find_map(|l| l.split_once("S3_RESULT ").map(|(_, rest)| rest))
            .ok_or_else(|| format!("worker printed no result: {stdout}"))?;
        let value: Value = serde_json::from_str(line)?;
        results.push(WorkerResult {
            sent: value["sent"]
                .as_array()
                .ok_or("sent")?
                .iter()
                .map(|k| k.as_str().unwrap_or_default().to_string())
                .collect(),
            denied: value["denied"]
                .as_array()
                .ok_or("denied")?
                .iter()
                .map(|p| {
                    (
                        p[0].as_str().unwrap_or_default().to_string(),
                        p[1].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect(),
        });
    }
    Ok(results)
}

/// Four client PROCESSES, each with its own distinct keys plus one key they
/// all share.
fn process_key_sets() -> Vec<Vec<String>> {
    (0..4)
        .map(|p| {
            let mut keys = vec!["shared".to_string()];
            keys.extend((0..3).map(|i| format!("p{p}-{i}")));
            keys
        })
        .collect()
}

#[test]
fn t13_processes_below_the_ceiling_charge_each_distinct_key_once() -> TestResult {
    let rig = Rig::over(money_bound(32, 16)?)?;
    let digest = request_digest();
    let results = with_ceiling_watch(&rig.campaign, || {
        run_processes(&rig.daemon.socket, &digest, &process_key_sets())
    })?;
    // 1 shared key + 12 own keys = 13 distinct keys.
    let sent: usize = results.iter().map(|r| r.sent.len()).sum();
    assert_eq!(sent, 13);
    let shared_sends = results
        .iter()
        .flat_map(|r| r.sent.iter())
        .filter(|k| *k == "shared")
        .count();
    assert_eq!(shared_sends, 1, "the shared key begins exactly once");
    assert!(results
        .iter()
        .flat_map(|r| r.denied.iter())
        .all(|(key, code)| key == "shared" && code == "already_dispatched"));
    assert_eq!(phases(&rig.campaign)?, vec!["dispatched"; 13]);
    assert_charged(&rig.campaign, 13)
}

#[test]
fn t13_processes_at_the_ceiling_never_overspend_and_sends_match_the_bank() -> TestResult {
    // 13 distinct keys compete for 9 quotes of money.
    let rig = Rig::over(money_bound(32, 9)?)?;
    let digest = request_digest();
    let results = with_ceiling_watch(&rig.campaign, || {
        run_processes(&rig.daemon.socket, &digest, &process_key_sets())
    })?;
    let sent: usize = results.iter().map(|r| r.sent.len()).sum();
    assert_eq!(sent, 9);
    assert!(results
        .iter()
        .flat_map(|r| r.denied.iter())
        .all(|(_, code)| code == "exhausted" || code == "already_dispatched"));
    assert_eq!(
        phases(&rig.campaign)?,
        vec!["dispatched"; 9],
        "every send any process made is a dispatched record, and only those"
    );
    assert_charged(&rig.campaign, 9)?;
    assert_eq!(
        rig.campaign.status()?.reserved_nanodollars,
        rig.campaign.terms.limits.max_total_nanodollars
    );
    Ok(())
}

// =====================================================================
// T14 — stop / cancel / revoke
// =====================================================================

/// Stop the daemon mid-flight with a real signal and prove nothing resumes.
fn stop_midflight(signal: Signal, expected_signal: i32) -> TestResult {
    let mut rig = Rig::new(8)?;
    let digest = request_digest();
    // key-1: dispatched, send in progress (unsettled)
    // key-2: reserved only
    // key-3: dispatched and settled observed
    let lease_1 = rig.client.begun_lease("key-1", &digest)?;
    rig.wire.send();
    let reservation_2 = rig.client.reserved_ref("key-2", &digest)?;
    let lease_3 = rig.client.begun_lease("key-3", &digest)?;
    rig.wire.send();
    rig.client
        .settle_observed(&lease_3, &digest_of("response-3"))??;
    assert_eq!(
        phases(&rig.campaign)?,
        ["dispatched", "observed", "reserved"]
    );
    let committed = rig.bank()?;

    let status = stop(&mut rig.daemon, signal)?;
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(expected_signal), "{status:?}");
    }
    assert_eq!(rig.bank()?, committed, "a stop never edits the bank");

    rig.restart()?;
    wait_quarantined(&rig.daemon, 1)?;
    assert_eq!(phases(&rig.campaign)?, ["observed", "reserved", "unknown"]);
    assert_charged(&rig.campaign, 3)?;
    assert_eq!(rig.client.readback("key-1", &digest)?, "settled_unknown");
    assert_eq!(rig.client.readback("key-2", &digest)?, "reserved");
    assert_eq!(rig.client.readback("key-3", &digest)?, "settled_observed");
    let recovered = rig.bank()?;

    // No automatic resume: nothing began, settled or re-sent on its own, and
    // every old handle is dead.
    assert_eq!(
        denied(rig.client.settle_unknown(&lease_1, &digest_of("late"))?),
        "stale_lease"
    );
    assert_eq!(
        denied(rig.client.begin(&reservation_2, &digest)?),
        "stale_lease"
    );
    assert_eq!(
        denied(rig.client.begin("v1:never", &digest)?),
        "stale_lease"
    );
    assert_eq!(rig.wire.sends(), 2, "the daemon sends nothing by itself");
    assert_eq!(rig.bank()?, recovered, "denials write nothing");
    assert_eq!(rig.client.readback("key-2", &digest)?, "reserved");
    Ok(())
}

#[test]
fn t14_sigterm_midflight_keeps_every_charge_and_resumes_nothing() -> TestResult {
    stop_midflight(Signal::TERM, SIGTERM)
}

#[test]
fn t14_sigkill_midflight_keeps_every_charge_and_resumes_nothing() -> TestResult {
    stop_midflight(Signal::KILL, SIGKILL)
}

#[test]
fn t14_revoked_funding_refuses_new_work_records_inflight_settlement_and_never_resumes() -> TestResult
{
    let mut rig = Rig::new(8)?;
    let digest = request_digest();
    let lease_1 = rig.client.begun_lease("key-1", &digest)?; // in flight
    rig.wire.send();
    let reservation_2 = rig.client.reserved_ref("key-2", &digest)?; // reserved
    let lease_4 = rig.client.begun_lease("key-4", &digest)?; // in flight, stays unsettled
    rig.wire.send();
    assert_charged(&rig.campaign, 3)?;

    // Revoke: a newer grant head makes the pinned funding no longer current.
    rig.campaign.advance_grant_head()?;
    let revoked = rig.bank()?;
    assert_eq!(
        denied(rig.client.reserve("key-3", &digest)?),
        "funding_not_current"
    );
    assert_eq!(
        denied(rig.client.begin(&reservation_2, &digest)?),
        "funding_not_current"
    );
    assert_eq!(rig.bank()?, revoked, "refused work writes nothing");
    assert_charged(&rig.campaign, 3)?;

    // The in-flight attempt's outcome is still recorded (history path), and
    // nothing is refunded.
    let settled = rig
        .client
        .settle_observed(&lease_1, &digest_of("response-1"))??;
    assert_eq!(settled.charged_nanodollars, QUOTE);
    assert_ne!(rig.bank()?, revoked, "the settlement was recorded");
    assert_eq!(
        phases(&rig.campaign)?,
        ["dispatched", "observed", "reserved"]
    );
    assert_charged(&rig.campaign, 3)?;
    assert_eq!(rig.client.readback("key-1", &digest)?, "settled_observed");
    assert_eq!(
        rig.client.readback("key-4", &digest)?,
        "dispatched_unsettled"
    );

    // Crash while key-4 is still in flight: the daemon will not come back up
    // under revoked funding, so nothing resumes and nothing is recovered.
    sigkill(&mut rig.daemon)?;
    let before_restart = rig.bank()?;
    let restarted = rig
        .daemon
        .respawn(Some(&rig.campaign.context_path), &ALL_TARIFF_IDS);
    let error = restarted.expect_err("a daemon must refuse to start under revoked funding");
    assert!(
        error.to_string().contains("exited early"),
        "unexpected failure: {error}"
    );
    assert!(
        rig.daemon
            .stderr_text()
            .contains("grant revision rollback or conflict"),
        "{}",
        rig.daemon.stderr_text()
    );
    assert_eq!(
        rig.bank()?,
        before_restart,
        "a refused start writes nothing"
    );
    let status = rig.campaign.status()?;
    assert_eq!(
        status.unsettled_dispatches, 1,
        "the orphan stays unrecovered"
    );
    assert_eq!(status.reserved_nanodollars, 3 * QUOTE, "and fully charged");
    let _ = lease_4;
    Ok(())
}
