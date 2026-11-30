//! Shared offline fixture for the campaign inference IPC tests (P6 / R08 S2).
//!
//! The policy crate keeps its enrollment helpers test-private (and must stay
//! so), so the minimal equivalents are copied here: a real temp authority
//! directory, a real enrolled+rooted+bound Anthropic-terms campaign, a real
//! `ra-daemon` binary on a real private socket. No provider, no network, no
//! credential of any kind.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use recursive_agent_contracts::ContentDigest;
use recursive_agent_policy::{
    admit_anthropic_terms, CampaignFundingExpectationV1, CampaignFundingGrantV1,
    CampaignInferenceContextV2, DurablePermitStore, FamilyAuthorityStore, InferenceBudgetLimitsV1,
    InferenceBudgetTermsV1, NormalChatEgressGrantStore, NormalChatEgressGrantV1,
    ANTHROPIC_HAIKU_5_5_TARIFF_ID, ANTHROPIC_LIST_TARIFF_TABLE_V1, ANTHROPIC_SONNET_5_5_TARIFF_ID,
};
use recursive_agent_runner::{
    CampaignInferenceEnrollmentV1, CampaignInferenceService, SystemClock, CAMPAIGN_ROUTE_ID_V1,
};
use serde_json::{json, Value};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub type Boxed = Box<dyn std::error::Error>;

pub const HOME: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const MISSION: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const HAIKU_QUOTE_ND: u64 = 60_000 * 100 + 4_096 * 500;
pub const GENERATION: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const OTHER_GENERATION: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";
pub const ALL_TARIFF_IDS: [&str; 2] = [
    ANTHROPIC_HAIKU_5_5_TARIFF_ID,
    ANTHROPIC_SONNET_5_5_TARIFF_ID,
];

pub fn digest_of(mark: &str) -> String {
    ContentDigest::compute(mark.as_bytes()).hex().to_string()
}

pub fn haiku_terms(max_sends: u64) -> InferenceBudgetTermsV1 {
    let entry = &ANTHROPIC_LIST_TARIFF_TABLE_V1[0];
    InferenceBudgetTermsV1 {
        schema: "recursive-agent.inference-budget-terms/v1".into(),
        provider: entry.provider_identity.to_string(),
        model: entry.model_ref.to_string(),
        api_mode: entry.api_mode.to_string(),
        reasoning_effort: "none".into(),
        tariff_digest: entry.digest().unwrap(),
        limits: InferenceBudgetLimitsV1 {
            input_nanodollars_per_token: entry.input_nanodollars_per_token,
            output_nanodollars_per_token: entry.output_nanodollars_per_token,
            max_input_tokens_per_send: 60_000,
            max_output_tokens_per_send: 4_096,
            max_total_input_tokens: 60_000 * max_sends,
            max_total_output_tokens: 4_096 * max_sends,
            max_sends,
            max_total_nanodollars: HAIKU_QUOTE_ND * max_sends,
        },
    }
}

/// A real, enrolled, rooted and bank-bound campaign in a temp directory.
pub struct Campaign {
    pub dir: tempfile::TempDir,
    pub family_dir: tempfile::TempDir,
    pub terms: InferenceBudgetTermsV1,
    pub funding_path: PathBuf,
    pub grant_path: PathBuf,
    pub context_path: PathBuf,
    pub funding_ttl: TimeDelta,
    pub send_timeout_ms: u64,
}

fn secure_dir() -> Result<tempfile::TempDir, Boxed> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn write_0600(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

impl Campaign {
    pub fn new(max_sends: u64) -> Result<Self, Boxed> {
        Self::with_options(haiku_terms(max_sends), TimeDelta::hours(1), 60_000)
    }

    pub fn with_options(
        terms: InferenceBudgetTermsV1,
        funding_ttl: TimeDelta,
        send_timeout_ms: u64,
    ) -> Result<Self, Boxed> {
        // Admission runs first, exactly as daemon startup does.
        admit_anthropic_terms(&terms, &ALL_TARIFF_IDS)?;
        let dir = secure_dir()?;
        let family_dir = secure_dir()?;
        let grant_path = dir.path().join("egress.json");
        let funding_path = dir.path().join("funding.json");
        let now = Utc::now();
        let mut egress: NormalChatEgressGrantV1 = serde_json::from_value(json!({
            "schema":"recursive-agent.normal-chat-egress-grant/v1","revision":1,
            "ares_home_digest":HOME,"mode":"enforce","any_route":false,
            "routes":[{"provider_identity":terms.provider,"model_ref":terms.model,"api_mode":terms.api_mode}],
            "caps":{"max_attempts":4,"max_output_tokens":4096,"max_wall_time_ms":1000,"max_request_bytes":60000},
            "expires_at":now+TimeDelta::hours(2),"content_retention":"digest_only","policy_digest":HOME
        }))?;
        egress.policy_digest = egress.computed_policy_digest()?;
        write_0600(&grant_path, &serde_json::to_vec(&egress)?)?;
        let grants = NormalChatEgressGrantStore::from_dir_fd(&File::open(dir.path())?)?;
        let authority = grants.load_from_path(&grant_path, HOME, now)?;
        let expected = expectation(&terms)?;
        let mut funding: CampaignFundingGrantV1 = serde_json::from_value(json!({
            "schema":"recursive-agent.campaign-funding-grant/v1",
            "mission_contract_ref":expected.mission_contract_ref,"mission_contract_digest":MISSION,
            "kanban_root_task_ref":expected.kanban_root_task_ref,"ares_home_digest":HOME,
            "egress_policy_digest":authority.grant().policy_digest,
            "provider_identity":terms.provider,"model_ref":terms.model,"api_mode":terms.api_mode,
            "reasoning_effort":terms.reasoning_effort,
            "budget_terms_digest":expected.budget_terms_digest,
            "max_total_nanodollars":terms.limits.max_total_nanodollars,
            "not_before":now-TimeDelta::seconds(30),"expires_at":now+funding_ttl,"policy_digest":HOME
        }))?;
        funding.policy_digest = funding.computed_policy_digest()?;
        write_0600(&funding_path, &serde_json::to_vec(&funding)?)?;
        grants.initialize_campaign_funding_from_path(
            &funding_path,
            &authority,
            &expected,
            Utc::now,
        )?;
        // Real native-issued normal-chat control and family, as the policy
        // tests build them.
        let fd = File::open(family_dir.path())?;
        let permits = DurablePermitStore::from_run_root_fd(&fd)?;
        let control = permits.open_normal_chat_session_control(
            &authority,
            "conversation:daemon-campaign",
            None,
            Utc::now,
        )?;
        let controlled = FamilyAuthorityStore::from_normal_chat_session_control(
            &fd,
            &authority,
            &control,
            Utc::now,
        )?;
        let loaded = grants.load_campaign_funding_from_path(
            &funding_path,
            &authority,
            &expected,
            Utc::now,
        )?;
        grants.bind_campaign_monetary_root(&loaded, &authority, &terms, &controlled, Utc::now)?;
        let association = grants.read_campaign_monetary_root()?;
        let family = FamilyAuthorityStore::require_existing_from_dir_fd(
            &File::open(family_dir.path())?,
            association.root.family_grant,
        )?;
        family.bind_campaign_inference_budget(
            &CampaignInferenceContextV2 {
                grants: &grants,
                funding: &loaded,
                authority: &authority,
                terms: &terms,
            },
            Utc::now,
        )?;
        let context_path = dir.path().join("campaign-context.json");
        let value = Self::context_json(&dir, &family_dir, &terms, send_timeout_ms, GENERATION)?;
        write_0600(&context_path, &serde_json::to_vec(&value)?)?;
        Ok(Self {
            dir,
            family_dir,
            terms,
            funding_path,
            grant_path,
            context_path,
            funding_ttl,
            send_timeout_ms,
        })
    }

    fn context_json(
        dir: &tempfile::TempDir,
        family_dir: &tempfile::TempDir,
        terms: &InferenceBudgetTermsV1,
        send_timeout_ms: u64,
        generation: &str,
    ) -> Result<Value, Boxed> {
        let expected = expectation(terms)?;
        Ok(json!({
            "schema": "recursive-agent.campaign-inference-context/v1",
            "authority_dir": dir.path(),
            "normal_chat_grant_file": dir.path().join("egress.json"),
            "ares_home_digest": HOME,
            "funding_file": dir.path().join("funding.json"),
            "mission_contract_ref": expected.mission_contract_ref,
            "kanban_root_task_ref": expected.kanban_root_task_ref,
            "terms": terms,
            "family_dir": family_dir.path(),
            "route_id": CAMPAIGN_ROUTE_ID_V1,
            "software_generation": generation,
            "send_timeout_ms": send_timeout_ms,
        }))
    }

    /// Rewrite the context file with a modified JSON value (0600).
    pub fn rewrite_context(&self, edit: impl FnOnce(&mut Value)) -> Result<PathBuf, Boxed> {
        let mut value = Self::context_json(
            &self.dir,
            &self.family_dir,
            &self.terms,
            self.send_timeout_ms,
            GENERATION,
        )?;
        edit(&mut value);
        let path = self.dir.path().join("campaign-context-variant.json");
        // A previous variant may be read-only or hard-linked: replace the
        // directory entry rather than writing through it.
        let _ = fs::remove_file(&path);
        write_0600(&path, &serde_json::to_vec(&value)?)?;
        Ok(path)
    }

    pub fn grants(&self) -> Result<NormalChatEgressGrantStore, Boxed> {
        Ok(NormalChatEgressGrantStore::from_dir_fd(&File::open(
            self.dir.path(),
        )?)?)
    }

    /// Run `apply` with a fresh owner context (the same handles the daemon
    /// builds), for reading ground truth directly from the bank.
    pub fn with_owner<T>(
        &self,
        apply: impl FnOnce(
            &FamilyAuthorityStore,
            &NormalChatEgressGrantStore,
        ) -> Result<T, recursive_agent_policy::PolicyError>,
    ) -> Result<T, Boxed> {
        let grants = self.grants()?;
        let association = grants.read_campaign_monetary_root()?;
        let family = FamilyAuthorityStore::require_existing_from_dir_fd(
            &File::open(self.family_dir.path())?,
            association.root.family_grant,
        )?;
        Ok(apply(&family, &grants)?)
    }

    pub fn status(&self) -> Result<recursive_agent_policy::InferenceBudgetStatusV1, Boxed> {
        self.with_owner(|family, grants| family.campaign_inference_status(grants))
    }

    pub fn bank_bytes(&self) -> Result<Vec<u8>, Boxed> {
        Ok(fs::read(
            self.family_dir.path().join("inference-budget.v2.json"),
        )?)
    }

    /// Build an in-process service over this campaign from fresh handles —
    /// the very struct the daemon serves — for deterministic concurrency and
    /// startup-recovery tests.
    pub fn service(&self) -> Result<CampaignInferenceService, Boxed> {
        self.service_with_generation(GENERATION)
    }

    pub fn service_with_generation(
        &self,
        generation: &str,
    ) -> Result<CampaignInferenceService, Boxed> {
        self.service_with(generation, || Ok(()))
    }

    /// Like `service`, but runs `between` after the funding capability was
    /// loaded and before the service starts (a race the owner must catch).
    pub fn service_with(
        &self,
        generation: &str,
        between: impl FnOnce() -> TestResult,
    ) -> Result<CampaignInferenceService, Boxed> {
        let grants = self.grants()?;
        let authority = grants.load_from_path(&self.grant_path, HOME, Utc::now())?;
        let expected = expectation(&self.terms)?;
        let funding = grants.load_campaign_funding_from_path(
            &self.funding_path,
            &authority,
            &expected,
            Utc::now,
        )?;
        let association = grants.read_campaign_monetary_root()?;
        let family = FamilyAuthorityStore::require_existing_from_dir_fd(
            &File::open(self.family_dir.path())?,
            association.root.family_grant,
        )?;
        between()?;
        Ok(CampaignInferenceService::start(
            CampaignInferenceEnrollmentV1 {
                grants,
                funding,
                authority,
                terms: self.terms.clone(),
                family,
                route_id: CAMPAIGN_ROUTE_ID_V1.into(),
                software_generation: ContentDigest::from_hex(generation)?,
                send_timeout_ms: self.send_timeout_ms,
            },
            Arc::new(SystemClock),
        )?)
    }

    /// Advance the normal-chat grant head (a newer revision), which makes the
    /// pinned funding no longer current.
    pub fn advance_grant_head(&self) -> TestResult {
        let grants = self.grants()?;
        let mut egress: NormalChatEgressGrantV1 = serde_json::from_value(json!({
            "schema":"recursive-agent.normal-chat-egress-grant/v1","revision":2,
            "ares_home_digest":HOME,"mode":"enforce","any_route":false,
            "routes":[{"provider_identity":self.terms.provider,"model_ref":self.terms.model,"api_mode":self.terms.api_mode}],
            "caps":{"max_attempts":4,"max_output_tokens":4096,"max_wall_time_ms":1000,"max_request_bytes":60000},
            "expires_at":Utc::now()+TimeDelta::hours(2),"content_retention":"digest_only","policy_digest":HOME
        }))?;
        egress.policy_digest = egress.computed_policy_digest()?;
        let newer = self.dir.path().join("egress-r2.json");
        write_0600(&newer, &serde_json::to_vec(&egress)?)?;
        grants.load_from_path(&newer, HOME, Utc::now())?;
        Ok(())
    }
}

pub fn expectation(terms: &InferenceBudgetTermsV1) -> Result<CampaignFundingExpectationV1, Boxed> {
    Ok(CampaignFundingExpectationV1 {
        mission_contract_ref: format!("contract:{}", &MISSION[7..]),
        kanban_root_task_ref: "task:daemon-campaign".into(),
        ares_home_digest: HOME.into(),
        provider_identity: terms.provider.clone(),
        model_ref: terms.model.clone(),
        api_mode: terms.api_mode.clone(),
        reasoning_effort: terms.reasoning_effort.clone(),
        budget_terms_digest: terms.computed_digest()?,
        max_total_nanodollars: terms.limits.max_total_nanodollars,
    })
}

pub fn frame(value: &Value) -> Result<Vec<u8>, Boxed> {
    let bytes = serde_json::to_vec(value)?;
    let mut out = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(&bytes);
    Ok(out)
}

pub fn envelope(request_id: &str, request: Value) -> Value {
    json!({
        "schema": "recursive-agent.ipc/request/v1",
        "protocol_version": 1,
        "request_id": request_id,
        "request": request,
    })
}

/// One daemon process on a real private socket.
pub struct Daemon {
    pub child: Child,
    pub socket: PathBuf,
    pub stderr: Arc<Mutex<String>>,
    pub dir: tempfile::TempDir,
    counter: Mutex<u64>,
}

pub fn daemon_command(
    dir: &Path,
    context: Option<&Path>,
    tariff_ids: &[&str],
    extra: &[&str],
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ra-daemon"));
    command
        .arg("serve")
        .arg("--root")
        .arg(dir.join("runs"))
        .arg("--socket")
        .arg(dir.join("ra.sock"));
    if let Some(context) = context {
        command.arg("--campaign-inference-context").arg(context);
    }
    for id in tariff_ids {
        command.arg("--admitted-tariff-id").arg(id);
    }
    command.args(extra);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

impl Daemon {
    /// Start with the campaign context and wait until it serves.
    pub fn start(context: Option<&Path>, tariff_ids: &[&str]) -> Result<Self, Boxed> {
        let dir = secure_dir()?;
        let (child, stderr) = Self::spawn_in(dir.path(), context, tariff_ids)?;
        let socket = dir.path().join("ra.sock");
        let mut daemon = Self {
            child,
            socket,
            stderr,
            dir,
            counter: Mutex::new(0),
        };
        daemon.wait_ready()?;
        Ok(daemon)
    }

    /// Replace the (already stopped) process with a fresh one over the SAME
    /// private directory, so the successor meets the stale socket path a
    /// crashed daemon leaves behind.
    pub fn respawn(&mut self, context: Option<&Path>, tariff_ids: &[&str]) -> TestResult {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let (child, stderr) = Self::spawn_in(self.dir.path(), context, tariff_ids)?;
        self.child = child;
        self.stderr = stderr;
        self.wait_ready()
    }

    fn spawn_in(
        dir: &Path,
        context: Option<&Path>,
        tariff_ids: &[&str],
    ) -> Result<(Child, Arc<Mutex<String>>), Boxed> {
        let extra: &[&str] = &["--max-concurrent", "1"];
        let mut child = daemon_command(dir, context, tariff_ids, extra).spawn()?;
        let stderr = Arc::new(Mutex::new(String::new()));
        if let Some(mut pipe) = child.stderr.take() {
            let sink = Arc::clone(&stderr);
            std::thread::spawn(move || {
                let mut buffer = [0_u8; 1024];
                while let Ok(n) = pipe.read(&mut buffer) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut text) = sink.lock() {
                        text.push_str(&String::from_utf8_lossy(&buffer[..n]));
                    }
                }
            });
        }
        Ok((child, stderr))
    }

    /// Restart over the same campaign (a new process, a new empty lease table).
    pub fn restart(mut self, context: Option<&Path>, tariff_ids: &[&str]) -> Result<Self, Boxed> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        Self::start(context, tariff_ids)
    }

    pub fn stderr_text(&self) -> String {
        self.stderr.lock().map(|t| t.clone()).unwrap_or_default()
    }

    fn wait_ready(&mut self) -> TestResult {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Err(
                    format!("daemon exited early ({status}): {}", self.stderr_text()).into(),
                );
            }
            if UnixStream::connect(&self.socket).is_ok() {
                // The probe connection occupies the single slot until the
                // server sees EOF; `call` retries on capacity denials.
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("daemon did not start serving".into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn next_id(&self) -> String {
        let mut counter = self.counter.lock().expect("counter");
        *counter += 1;
        format!("req-{counter}")
    }

    fn connect(&self) -> Result<UnixStream, Boxed> {
        let stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        Ok(stream)
    }

    /// Send one raw frame on a fresh connection and read one response frame.
    /// A capacity denial (single slot not yet released) is retried.
    pub fn raw_exchange(&self, request: &Value) -> Result<Option<Value>, Boxed> {
        let bytes = frame(request)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut stream = self.connect()?;
            if stream.write_all(&bytes).is_err() {
                // A capacity denial closes the socket before it reads our
                // frame (single slot still held by the previous peer).
                if Instant::now() >= deadline {
                    return Err("daemon stayed at capacity".into());
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let mut prefix = [0_u8; 4];
            if stream.read_exact(&mut prefix).is_err() {
                return Ok(None);
            }
            let mut body = vec![0_u8; usize::try_from(u32::from_be_bytes(prefix))?];
            stream.read_exact(&mut body)?;
            let value: Value = serde_json::from_slice(&body)?;
            if value.get("error") == Some(&json!("daemon at capacity")) {
                if Instant::now() >= deadline {
                    return Err("daemon stayed at capacity".into());
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            return Ok(Some(value));
        }
    }

    /// One verb call; returns `(request_id, response)`.
    pub fn call(&self, request: Value) -> Result<(String, Value), Boxed> {
        let id = self.next_id();
        let response = self
            .raw_exchange(&envelope(&id, request))?
            .ok_or("connection closed without a response")?;
        Ok((id, response))
    }

    /// Send a verb and drop the connection without reading the reply (a lost
    /// ack). Waits until the daemon released the slot.
    pub fn call_and_lose_ack(&self, request: Value) -> TestResult {
        let id = self.next_id();
        let bytes = frame(&envelope(&id, request))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut stream = self.connect()?;
            if stream.write_all(&bytes).is_err() {
                if Instant::now() >= deadline {
                    return Err("daemon stayed at capacity".into());
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            // If the daemon is at capacity it answers a denial we must not
            // mistake for processing; peek at it.
            stream.set_read_timeout(Some(Duration::from_millis(150)))?;
            let mut prefix = [0_u8; 4];
            match stream.read_exact(&mut prefix) {
                Ok(()) => {
                    let mut body = vec![0_u8; usize::try_from(u32::from_be_bytes(prefix))?];
                    stream.read_exact(&mut body)?;
                    let value: Value = serde_json::from_slice(&body)?;
                    if value.get("error") == Some(&json!("daemon at capacity")) {
                        if Instant::now() >= deadline {
                            return Err("daemon stayed at capacity".into());
                        }
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    // Processed; the reply is intentionally discarded here.
                    return Ok(());
                }
                Err(_) => return Ok(()),
            }
        }
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- verb helpers (requests never carry a permit id) ----------------------

pub fn reserve_req(session: &str, key: &str, digest: &str) -> Value {
    json!({
        "kind": "inference_reserve",
        "session_ref": session,
        "attempt_key": key,
        "software_generation": GENERATION,
        "route_id": CAMPAIGN_ROUTE_ID_V1,
        "model": "claude-haiku-5-5",
        "api_mode": "anthropic_messages",
        "request_digest": digest,
        "max_input_tokens": 60_000,
        "max_output_tokens": 4_096,
    })
}

pub fn begin_req(reservation_ref: &str, digest: &str) -> Value {
    json!({"kind": "inference_begin", "reservation_ref": reservation_ref, "request_digest": digest})
}

pub fn settle_unknown_req(lease_ref: &str, evidence: &str) -> Value {
    json!({
        "kind": "inference_settle", "lease_ref": lease_ref, "outcome": "unknown",
        "response_digest": null, "evidence_digest": evidence,
        "input_tokens": null, "output_tokens": null,
    })
}

pub fn settle_observed_req(lease_ref: &str, response: &str, input: u64, output: u64) -> Value {
    json!({
        "kind": "inference_settle", "lease_ref": lease_ref, "outcome": "observed",
        "response_digest": response, "evidence_digest": null,
        "input_tokens": input, "output_tokens": output,
    })
}

pub fn readback_req(session: &str, key: &str, digest: &str) -> Value {
    json!({"kind": "inference_readback", "session_ref": session, "attempt_key": key, "request_digest": digest})
}

/// The error code of a denial response, if it is one.
pub fn code(response: &Value) -> Option<String> {
    response
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

pub fn now_plus(delta: TimeDelta) -> DateTime<Utc> {
    Utc::now() + delta
}
