//! Shared client, signal and observation helpers for the S3 crash,
//! concurrency and stop harness (P6 / R08 acceptance T11-T14).
//!
//! Everything here drives the REAL `ra-daemon` binary over its real socket.
//! The only synchronization with the daemon is the persisted bank on disk:
//! the owner writes the bank (atomic rename) before it answers a verb, so a
//! test that waits for the bank bytes to change has observed a committed
//! state and may kill the daemon at exactly that point without any in-daemon
//! test hook.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::campaign_support::*;
use recursive_agent_daemon::campaign_wire::{
    parse_begin_response, parse_readback_response, parse_reserve_response, parse_settle_response,
    BeginResponseV1, CampaignWireDeny, ReadbackResponseV1, ReserveResponseV1, SettleResponseV1,
};
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Value};

pub const SESSION: &str = "session-a";
pub const CAPACITY_DENIAL: &str = "daemon at capacity";

/// A verb outcome: the typed reply, or the closed denial code.
pub type Reply<T> = Result<T, String>;

fn deny_code(deny: CampaignWireDeny) -> String {
    match deny {
        CampaignWireDeny::Denied(denial) => denial.code().to_string(),
        CampaignWireDeny::Unrecognized => "UNRECOGNIZED".to_string(),
    }
}

/// A stateless client of one daemon socket path. It survives daemon
/// restarts (the path is reused), exactly like a real campaign worker.
pub struct Client {
    pub socket: PathBuf,
    counter: AtomicU64,
}

impl Client {
    pub fn at(socket: &Path) -> Self {
        Self {
            socket: socket.to_path_buf(),
            counter: AtomicU64::new(0),
        }
    }

    pub fn of(daemon: &Daemon) -> Self {
        Self::at(&daemon.socket)
    }

    /// One verb on a fresh connection. The ONLY retry is on the exact typed
    /// reply `daemon at capacity` (the single connection slot is released
    /// only after the previous handler thread exits, which can trail the
    /// previous client's drop); the denial is read before any write error is
    /// judged, and every other reply or failure is returned unchanged.
    pub fn call(&self, request: Value) -> Result<(String, Value), Boxed> {
        let id = format!("c-{}", self.counter.fetch_add(1, Ordering::SeqCst));
        let bytes = frame(&envelope(&id, request))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut stream = UnixStream::connect(&self.socket)?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            let written = stream.write_all(&bytes);
            let mut prefix = [0_u8; 4];
            let reply: Option<Value> = match stream.read_exact(&mut prefix) {
                Err(_) => None,
                Ok(()) => {
                    let mut body = vec![0_u8; usize::try_from(u32::from_be_bytes(prefix))?];
                    stream.read_exact(&mut body)?;
                    Some(serde_json::from_slice(&body)?)
                }
            };
            match reply {
                Some(value) if value.get("error") == Some(&json!(CAPACITY_DENIAL)) => {
                    if Instant::now() >= deadline {
                        return Err("daemon stayed at capacity".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Some(value) => {
                    written?;
                    return Ok((id, value));
                }
                None => return Err(format!("no response (write: {written:?})").into()),
            }
        }
    }

    pub fn reserve(&self, key: &str, digest: &str) -> Result<Reply<ReserveResponseV1>, Boxed> {
        let (id, response) = self.call(reserve_req(SESSION, key, digest))?;
        Ok(parse_reserve_response(&response, &id).map_err(deny_code))
    }

    pub fn begin(
        &self,
        reservation_ref: &str,
        digest: &str,
    ) -> Result<Reply<BeginResponseV1>, Boxed> {
        let (id, response) = self.call(begin_req(reservation_ref, digest))?;
        Ok(parse_begin_response(&response, &id).map_err(deny_code))
    }

    pub fn settle_observed(
        &self,
        lease_ref: &str,
        response_digest: &str,
    ) -> Result<Reply<SettleResponseV1>, Boxed> {
        let (id, response) = self.call(settle_observed_req(lease_ref, response_digest, 100, 20))?;
        Ok(parse_settle_response(&response, &id).map_err(deny_code))
    }

    pub fn settle_unknown(
        &self,
        lease_ref: &str,
        evidence: &str,
    ) -> Result<Reply<SettleResponseV1>, Boxed> {
        let (id, response) = self.call(settle_unknown_req(lease_ref, evidence))?;
        Ok(parse_settle_response(&response, &id).map_err(deny_code))
    }

    pub fn readback_full(&self, key: &str, digest: &str) -> Result<ReadbackResponseV1, Boxed> {
        let (id, response) = self.call(readback_req(SESSION, key, digest))?;
        parse_readback_response(&response, &id).map_err(|d| format!("{d:?}").into())
    }

    pub fn readback(&self, key: &str, digest: &str) -> Result<String, Boxed> {
        Ok(self.readback_full(key, digest)?.state)
    }

    /// Reserve and return the reservation reference (must be granted).
    pub fn reserved_ref(&self, key: &str, digest: &str) -> Result<String, Boxed> {
        Ok(self
            .reserve(key, digest)?
            .map_err(|code| format!("reserve denied: {code}"))?
            .reservation_ref)
    }

    /// Reserve and begin (both must be granted); returns the lease reference.
    pub fn begun_lease(&self, key: &str, digest: &str) -> Result<String, Boxed> {
        let reservation = self.reserved_ref(key, digest)?;
        Ok(self
            .begin(&reservation, digest)?
            .map_err(|code| format!("begin denied: {code}"))?
            .lease_ref)
    }
}

/// The simulated provider wire. A client may touch it only after the daemon
/// granted a lease, so its counter is the number of physical sends.
#[derive(Default)]
pub struct Wire(AtomicU64);

impl Wire {
    pub fn send(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    pub fn sends(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The campaign client protocol: reserve, begin, and ONLY on a granted lease
/// perform the (simulated) send. `Err(code)` means zero bytes were sent.
pub fn client_attempt(
    client: &Client,
    wire: &Wire,
    key: &str,
    digest: &str,
) -> Result<Reply<String>, Boxed> {
    let reservation = match client.reserve(key, digest)? {
        Ok(reserved) => reserved.reservation_ref,
        Err(code) => return Ok(Err(code)),
    };
    match client.begin(&reservation, digest)? {
        Ok(begun) => {
            wire.send();
            Ok(Ok(begun.lease_ref))
        }
        Err(code) => Ok(Err(code)),
    }
}

// ---- process control -------------------------------------------------------

pub const SIGKILL: i32 = 9;
pub const SIGTERM: i32 = 15;

/// Send a real signal to the daemon process and wait (bounded) until it
/// exited. SIGKILL cannot be handled; SIGTERM is the stop a supervisor sends.
pub fn stop(daemon: &mut Daemon, signal: Signal) -> Result<ExitStatus, Boxed> {
    let pid = Pid::from_raw(i32::try_from(daemon.child.id())?).ok_or("daemon pid")?;
    kill_process(pid, signal).map_err(std::io::Error::from)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = daemon.child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err("daemon did not exit after the signal".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn sigkill(daemon: &mut Daemon) -> TestResult {
    let status = stop(daemon, Signal::KILL)?;
    assert_eq!(status.signal(), Some(SIGKILL), "{status:?}");
    Ok(())
}

/// Restart over the same campaign: a brand-new process with an empty lease
/// table, meeting the stale socket path the dead one left behind.
pub fn restart(daemon: &mut Daemon, campaign: &Campaign) -> TestResult {
    daemon.respawn(Some(&campaign.context_path), &ALL_TARIFF_IDS)
}

/// Stderr is read by a pump thread, so poll for the (already written)
/// recovery line instead of reading it once.
pub fn wait_stderr(daemon: &Daemon, needle: &str) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if daemon.stderr_text().contains(needle) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "stderr never contained {needle:?}: {}",
                daemon.stderr_text()
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn wait_quarantined(daemon: &Daemon, count: usize) -> TestResult {
    wait_stderr(
        daemon,
        &format!("campaign inference recovery quarantined {count} orphaned dispatch(es)"),
    )
}

// ---- disk observation ------------------------------------------------------

/// Submit one verb and drop the connection WITHOUT reading the reply (a lost
/// ack), after the daemon committed it (observed as a change of the
/// persisted bank). Returns the committed bank bytes.
///
/// If the single slot was still held the daemon answers the typed capacity
/// denial instead (peeked, never consumed as a verb reply); only that exact
/// reply triggers a fresh attempt. When `keep_open` is set the still-open
/// stream is returned so the caller can kill the daemon before any reply is
/// read.
pub fn submit_without_reading(
    socket: &Path,
    campaign: &Campaign,
    request: Value,
    keep_open: bool,
) -> Result<(Vec<u8>, Option<UnixStream>), Boxed> {
    let before = campaign.bank_bytes()?;
    let bytes = frame(&envelope("lost-ack", request))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        // A capacity denial closes before reading, so this write may fail;
        // the denial frame (if any) is still peekable below.
        let _ = stream.write_all(&bytes);
        stream.set_nonblocking(true)?;
        let attempt_deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let now = campaign.bank_bytes()?;
            if now != before {
                return Ok((now, keep_open.then_some(stream)));
            }
            let mut peeked = [0_u8; 256];
            if let Ok(n) = peek(&stream, &mut peeked) {
                if n > 0 && String::from_utf8_lossy(&peeked[..n]).contains(CAPACITY_DENIAL) {
                    break;
                }
            }
            if Instant::now() >= attempt_deadline {
                return Err("verb was neither committed nor capacity-denied".into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(stream);
        if Instant::now() >= deadline {
            return Err("daemon stayed at capacity".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn peek(stream: &UnixStream, buffer: &mut [u8]) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    nix::sys::socket::recv(
        stream.as_raw_fd(),
        buffer,
        nix::sys::socket::MsgFlags::MSG_PEEK | nix::sys::socket::MsgFlags::MSG_DONTWAIT,
    )
    .map_err(std::io::Error::from)
}

/// Compact per-record phase list read straight from the bank file:
/// `reserved`, `dispatched`, `observed` or `unknown`, sorted.
pub fn phases(campaign: &Campaign) -> Result<Vec<String>, Boxed> {
    let bank: Value = serde_json::from_slice(&campaign.bank_bytes()?)?;
    let mut out = Vec::new();
    for record in bank["sends"]
        .as_object()
        .ok_or("bank has no sends map")?
        .values()
    {
        let phase = match (
            record["dispatched_at"].is_null(),
            record["settlement"].as_object(),
        ) {
            (true, None) => "reserved".to_string(),
            (false, None) => "dispatched".to_string(),
            (_, Some(settlement)) => settlement["outcome"]
                .as_str()
                .ok_or("settlement has no outcome")?
                .to_string(),
        };
        out.push(phase);
    }
    out.sort();
    Ok(out)
}

/// A campaign whose money (not its send count) is the binding ceiling:
/// `sends` sends and their token totals are allowed, but only `quotes` full
/// quotes of money.
pub fn money_bound(sends: u64, quotes: u64) -> Result<Campaign, Boxed> {
    let mut terms = haiku_terms(sends);
    terms.limits.max_total_nanodollars = HAIKU_QUOTE_ND * quotes;
    Campaign::with_options(terms, chrono::TimeDelta::hours(1), 60_000)
}

pub fn assert_charged(campaign: &Campaign, attempts: u64) -> TestResult {
    let status = campaign.status()?;
    assert_eq!(status.reserved_sends, attempts, "{status:?}");
    assert_eq!(
        status.reserved_nanodollars,
        attempts * HAIKU_QUOTE_ND,
        "every attempt is charged its full quote and nothing is ever refunded: {status:?}"
    );
    assert!(status.reserved_nanodollars <= campaign.terms.limits.max_total_nanodollars);
    Ok(())
}
