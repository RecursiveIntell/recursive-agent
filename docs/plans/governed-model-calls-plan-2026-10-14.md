# Governed Model Calls — Implementation Plan

> **SUPERSEDED (2026-10-14):** Do not implement. Replaced by
> `governed-model-calls-plan-v2-2026-10-14.md`; see its Appendix A for the audit
> of this version.

> **For Ares:** Execute with one controller. Specialist review only at the gates
> named below. No commits, pushes, service replacement, or website publication
> without explicit operator authorization at that gate.

**Goal:** Every model call Ares makes — main loop, auxiliary, subagent — is
bounded before it leaves the process and receipted after, in a tamper-evident
recursive-agent chain, as a modular, opt-in runtime component installed by the
canonical installer (same pattern as memory, Context Governor, Agent Graph).

**Architecture:** Ares keeps executing the provider call (streaming, prompt
caching, credentials, retries, fallback all unchanged). A recursive-agent
plugin registers `llm_execution` middleware that asks the daemon for a
**permit** before each call and **commits** the outcome after it. The daemon
owns budgets, policy, artifacts, and the receipt chain. In `enforce` mode no
permit means no call.

**Tech stack:** Ares core (`hermes_cli/middleware.py`, `agent/`), Python
plugin (`integrations/hermes-native`), Rust daemon/contracts/ledger
(`recursive-agent`), bash installer (`recursiveintell-web/public/ares/install.sh`).

---

## 1. Evidence baseline (observed 2026-10-14, read-only)

| Fact | Evidence | State |
|---|---|---|
| Served installer == local mirror | md5 `389d8a52…` for both `recursiveintell.com/ares/install.sh` and `recursiveintell-web/public/ares/install.sh` | verified |
| Installer only copies the RA plugin; never builds/starts the daemon; skips if plugin dir exists | `install.sh:643-683` | verified |
| Installed plugin is stale vs repo (`__init__.py`, `client.py` differ; repo has `DaemonRunFailure`) | `diff` of `~/.ares/plugins/recursive-agent-native` vs `integrations/hermes-native` | verified |
| Plugin exposes one tool `recursive_agent_execute(envelope_path)`; no model-call surface | `integrations/hermes-native/{__init__,schema}.py` | verified |
| Plugin tests: 12 pass, e2e fails (`target/debug/ra-daemon` not built) | `pytest integrations/hermes-native/tests` | verified |
| Running daemon is an out-of-repo release (`releases/11fefae…`) serving a read-only audit lane with `--audit-root` under `~/Documents/Codex/…` | `systemctl --user cat recursive-agent.service`, `/proc/2138/cmdline` | verified |
| Ares core already has `llm_request` + `llm_execution` middleware; main loop calls `run_llm_execution_middleware(api_kwargs, _perform_api_call, …)` inside the retry loop | `hermes_cli/middleware.py`, `agent/conversation_loop.py:3127-3155` | verified |
| **Middleware is fail-open**: a callback that raises before `next_call` is logged and the provider call proceeds | `middleware.py:303-314` (`return call_at(index + 1, payload)`) | verified |
| No plugin currently registers middleware | grep of `plugins/`, `~/.ares/plugins` | verified |
| Many provider call sites outside the main loop (`auxiliary_client.py` ×30, `chat_completion_helpers.py` ×14, `anthropic_adapter.py` ×7, codex, bedrock, gemini, kanban_decompose, …) | grep `messages.create|chat.completions.create|responses.create|…` | observed; classification **unknown** |
| `auxiliary_client` has public funnels `call_llm` / `async_call_llm` | `auxiliary_client.py:9379, 10272` | observed |
| RA receipt vocabulary already covers this (`StepStarted, PermitIssued/Consumed/Rejected, ArtifactStored, StepCompleted/Failed, ChildLinked/Closed, RunFinalized`) | `recursive-agent-contracts/src/lib.rs:1042` | verified |
| `OperationBudgetV1` has wall time, output bytes, artifact bytes, steps — **no token/call/model ceilings** | `operation.rs:75-84` | verified |
| RA provider crate is prompt-string only, `stream:false`, Ollama/OpenAI-compatible only | `recursive-agent-provider/src/lib.rs` | verified |
| No `../Libraries` path deps found in RA Cargo manifests (internal path deps only) | grep | inferred — confirm in P0 |

**Consequence:** routing provider *execution* through the daemon would require
re-implementing Anthropic/OpenAI/Codex/Bedrock/Gemini transports, streaming,
and cache control in Rust. Rejected (see §3). Governance goes in the
middleware seam that already exists; the one real core gap is fail-open.

## 2. Definition of done ("flawless" made testable)

All of these must hold, each with a named test or receipt:

1. **Coverage.** In `enforce` mode, a census test proves every provider call
   site is either inside governed middleware or explicitly classified
   non-LLM. A fake provider records every HTTP request; the count equals the
   count of `PermitIssued` receipts.
2. **Fail-closed.** Daemon down, socket missing, permit denied, budget
   exhausted, or permit IPC timeout ⇒ the provider receives **zero** requests
   and the user sees a typed error. Test with the fake provider.
3. **Byte transparency.** With governance `off`/`observe`/`enforce`, the
   provider receives byte-identical request bodies. Prompt-cache hit rates on
   a fixed multi-turn transcript are equal across modes.
4. **Chain integrity.** `ra verify` passes on every governed session run;
   tampering with any receipt or artifact is detected with a precise
   divergence. Recorded request/response artifact digests match what was sent
   and received.
5. **Honest outcomes.** Every permit ends in exactly one terminal
   `StepCompleted`/`StepFailed` (ok, failed, cancelled, interrupted,
   timed_out). A crashed Ares process leaves an `abandoned` (Degraded)
   finalization, never `Succeeded`.
6. **Bounded.** Per-session ceilings (calls, input/output tokens, wall time,
   model allowlist) are enforced pre-call; overruns detected post-call are
   recorded and block the next permit.
7. **Lineage.** Subagent runs are linked to the parent run (`ChildLinked`/
   `ChildClosed`).
8. **Overhead.** p95 added latency per call is measured and reported (target
   proposed: < 25 ms local; to be confirmed by benchmark, not assumed).
9. **Installer.** A clean `--home /tmp/x` install builds the pinned daemon,
   installs a fresh plugin, starts a per-home daemon, runs a governed smoke
   call, verifies the chain, and records all of it in the install receipt.
   Rerun is idempotent; `ares rollback` restores the previous state.
10. **Off is off.** With the plugin disabled, no middleware is registered and
    Ares behavior is unchanged (regression suite green).

## 3. Design decisions

### D1 — Witness-and-permit, not proxy-execute (chosen)

| Option | Verdict | Why |
|---|---|---|
| A. Daemon executes all calls (HTTP proxy / Rust transports) | rejected | Re-implements 5+ transports, streaming, cache-control, OAuth; doubles failure surface; breaks Ares's cache invariant risk; huge scope |
| B. `register_transport` plugin slot | rejected | Transports normalize shapes, they don't own the call; would still need execution in plugin |
| **C. `llm_execution` middleware + daemon permit/commit** | **chosen** | Seam exists, inside retry loop, sees exact kwargs and response; Ares keeps execution; daemon owns authority and truth |
| D. Observe-only hooks (`pre/post_api_request`) | rejected as primary | Cannot block → no guarantees; kept only as a cross-check |

Receipts must state `execution_owner: "ares"` so a witnessed call is never
confused with a daemon-executed `llm` tool step.

### D2 — Fail-closed requires one generic core change

Add a typed `ExecutionDenied` exception to `hermes_cli/middleware.py` that the
execution chain re-raises instead of falling through. Generic (any plugin can
use it), not RA-specific. Without this, `enforce` mode is not real.

### D3 — Modes: `off` | `observe` | `enforce`

Config (not env vars — repo rule): `recursive_agent.governance.mode`.
`observe` never blocks but writes every unwitnessed call to
`$ARES_HOME/recursive-agent/unwitnessed.ndjson` and surfaces the count in
`ares doctor`. Default after install: `observe` (operator decision Q2).

### D4 — Granularity: one governed run per agent session

`on_session_start` opens a run; each call is a step; `on_session_end/finalize`
closes it. Session rotation/compression closes and opens a new run linked by
causality. Subagents get child runs. Long-lived gateway sessions rotate runs
at a configurable step ceiling.

### D5 — Content recording

The request is recorded as a canonical JSON projection of `api_kwargs`;
non-JSON members are recorded by type name and flagged in the receipt (never
dropped silently). Responses are recorded from the SDK object's
`model_dump()` (or assembled stream). Content storage is configurable:
`full` (artifacts) or `digest` (hashes + sizes only) — operator decision Q3,
because full recording stores every prompt and response on disk.

### D6 — Per-home isolation

Socket and runs live under `$ARES_HOME/recursive-agent/{run,runs}`; daemon unit
is per-home. The existing `recursive-agent.service` (read-only audit lane) is
not modified by this work.

## 4. IPC contract (protocol v2, v1 kept for `Submit/Status/Verify/Cancel`)

```
GovernedRunOpen   { session_id, parent_run_id?, actor, budget: LlmBudgetV1, policy_ref }
                → { run_id } | Denied{reason}
LlmPermit         { run_id, call_id, call_class: "main"|"auxiliary:<task>"|"subagent",
                    provider, model, api_mode, attempt, fallback_index,
                    request_digest, request_bytes, declared_max_output_tokens }
                → { permit_id, expires_at } | Denied{code, reason}
ArtifactPut       { run_id, digest, chunk_index, chunk_count, bytes_b64 }   # daemon re-hashes
                → { stored: bool }
LlmCommit         { permit_id, outcome: ok|failed|cancelled|interrupted|timed_out,
                    response_digest?, usage{input,output,cache_read,cache_write}?,
                    error_class?, duration_ms }
                → { chain_digest }
GovernedRunClose  { run_id, reason } → { final_chain_digest, terminal_state }
```

`LlmBudgetV1 { max_calls, max_input_tokens, max_output_tokens, max_wall_time_ms,
allowed_models: [{provider, model}], max_artifact_bytes }` — new type, closed
(`deny_unknown_fields`), separate from `OperationBudgetV1` so the existing
operation contract does not widen.

Receipt mapping (existing kinds only): Permit ⇒ `StepStarted`+`PermitIssued`
or `PermitRejected`; ArtifactPut ⇒ `ArtifactStored`; Commit ⇒
`PermitConsumed`+`StepCompleted|StepFailed`; Close ⇒ `RunFinalized`; daemon
TTL reaper ⇒ `RunFinalized` with `Degraded{reason:"abandoned"}`.

Governed runs are passive (no daemon execution) and use a separate concurrency
limit from `--max-concurrent`.

## 5. Phases

Sizes are relative (S/M/L). No time estimates — no historical baseline.

### P0 — Baseline and census (read-only + local build; S)

- **T0.1** Build `ra-daemon` into `target/` (no service change); rerun
  `pytest integrations/hermes-native/tests` → expect 13/13. Run
  `cargo test --workspace` and `cargo clippy -D warnings`. Record results.
- **T0.2** Confirm RA dependency resolution from a clean clone
  (`cargo metadata --format-version 1` in `/tmp` clone) — closes the
  inferred Libraries-path question.
- **T0.3** Provider call-site census: classify every hit from the grep in §1
  as (a) inside main-loop middleware, (b) LLM bypass to route, (c) not an
  LLM call. Output `docs/plans/governed-calls-census.json`.
- **T0.4** Verify the streaming path (`interruptible_streaming_api_call`)
  returns an assembled response object to the middleware caller, and that
  interruption surfaces as an exception the middleware can observe.
- **T0.5** Confirm `retry_count`/`fallback_index` are available in middleware
  context; if not, note for T1.3.
**Gate:** census complete; all sites classified; baseline test results recorded.

### P1 — Contract (RA repo; M)

- **T1.1** RED: contract tests for `LlmBudgetV1`, the five IPC messages,
  unknown-field rejection, oversize rejection, duplicate-key rejection.
- **T1.2** GREEN: types in `recursive-agent-contracts`; protocol v2 in
  `recursive-agent-daemon/src/protocol.rs`; v1 compatibility test.
- **T1.3** Ledger mapping tests: permit/commit sequences produce the receipt
  sequence in §4; double-commit, commit-without-permit, expired permit are
  typed rejections.
**Gate:** `cargo test --workspace`, `clippy -D warnings`, contract review by
`longmemeval-bench` (lineage/receipts) and `statistician` only if budget
semantics are disputed.

### P2 — Daemon governed-run engine (RA repo; L)

- **T2.1** Run open/close, permit issue with budget + allowlist checks, commit,
  chunked artifact ingest with daemon-side re-hash.
- **T2.2** TTL reaper for abandoned runs → Degraded finalization.
- **T2.3** Crash-restart test: kill daemon mid-run; on restart, open runs are
  recovered or finalized as Degraded; chain still verifies.
- **T2.4** Tamper tests: edit a receipt / swap an artifact → `ra verify` names
  the first divergence.
- **T2.5** Latency benchmark: permit+commit round trip p50/p95 with and
  without `full` artifact recording.
**Gate:** all tests green; benchmark recorded; `ra verify` passes on a
synthetic 1,000-call run.

### P3 — Ares core: fail-closed middleware (Ares repo; S, upstream-shaped)

- **T3.1** RED: test that a callback raising `ExecutionDenied` before
  `next_call` results in zero downstream calls and the exception reaching
  the caller. Current code fails this (falls through).
- **T3.2** GREEN: add `ExecutionDenied` to `middleware.py`; re-raise it in
  `_run_execution_chain` ahead of the generic handler. Ensure the agent loop
  surfaces it as a non-retryable typed error (no retry storm, no fallback
  provider bypass).
- **T3.3** Route class-(b) bypass sites from T0.3 through
  `run_llm_execution_middleware` — at minimum `auxiliary_client.call_llm` /
  `async_call_llm` funnels — with `call_class` context.
- **T3.4** Full Ares test suite; byte-identity test with a no-op middleware.
**Gate:** Ares suite green; diff reviewed against `AGENTS.md` rubric (generic,
no RA-specific code in core). Upstream PR is a separate operator decision.

### P4 — Plugin: governed middleware (RA repo `integrations/hermes-native`; M)

- **T4.1** Client methods for the v2 messages (reuse framing/size checks).
- **T4.2** `register_middleware("llm_execution", governed_llm_execution)` +
  session hooks for run open/close + subagent hooks for child runs.
- **T4.3** Mode handling (`off`/`observe`/`enforce`) from `config.yaml`;
  `observe` writes the unwitnessed ledger.
- **T4.4** Tests against the real built daemon and a fake provider HTTP server:
  coverage count, fail-closed matrix (down/denied/exhausted/timeout),
  byte-identity across modes, interrupted stream ⇒ `interrupted` commit,
  retries ⇒ one permit per attempt.
- **T4.5** Keep `recursive_agent_execute` tool unchanged.
**Gate:** plugin + daemon e2e green; `ra verify` on every test run.

### P5 — Installer (recursiveintell-web; M)

- **T5.1** Pin recursive-agent to a commit (recorded in
  `install-receipts`, like `Libraries`/`agent-graph-mcp`); clone to
  `$SOURCE_ROOT/recursive-agent`.
- **T5.2** `cargo install --locked --path …/recursive-agent-daemon --root
  "$ENHANCEMENTS"` alongside the other Rust tools.
- **T5.3** Replace "skip if plugin exists" with manifest-checked reconcile:
  untouched installed copy ⇒ replace; customized ⇒ preserve and fail loudly
  (same policy as `semantic-memory-mcp`).
- **T5.4** Per-home systemd unit (Linux) / foreground note (macOS, WSL);
  configure `recursive_agent.governance.mode`.
- **T5.5** Post-install smoke: governed call against a local stub provider,
  `ra verify` the run, add `Recursive Agent governance` to the required
  doctor checks.
- **T5.6** Disposable-home test: `--home /tmp/ares-gov --bin-dir /tmp/ares-gov/bin`
  fresh install, rerun (idempotent), rollback.
- **T5.7** Restore the byte-identity between `Ares/install.sh` and the served
  file, or remove the mirror claim from the header.
**Gate:** disposable-home receipts complete. Website publication only after
`public` profile review and explicit operator approval.

### P6 — Activation on this machine (operator-gated; S)

- **T6.1** Install into the live `~/.ares` in `observe` mode; run real
  sessions; review `unwitnessed.ndjson` (expect empty) and chain verification.
- **T6.2** Switch to `enforce` after a clean observe period the operator
  accepts.
**Gate:** operator sign-off on observe results.

## 6. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Hidden bypass call sites | T0.3 census + coverage-count test in CI |
| Fail-open regression in core | T3.1 test is permanent |
| Prompt-cache breakage | Middleware passes `request` unchanged; byte-identity + cache-hit test |
| Disk growth from full recording | `digest` mode; artifact byte ceiling; retention policy decision |
| Sensitive content at rest | Files `0600`/`UMask=0077`; operator chooses `full` vs `digest` |
| Daemon latency on hot path | P2 benchmark gate; local socket only |
| Long gateway sessions | Run rotation at step ceiling |
| Usage numbers are provider-reported | Receipts label usage as `provider_reported`, not verified |

## 7. Rollback

- Mode `off` or `ares plugins disable recursive-agent-native` ⇒ no middleware.
- Core change is additive (new exception type); revert is one commit.
- Installer change: previous runtime via `ares rollback`; daemon unit is
  per-home and removable without touching the existing audit-lane service.

## 8. Hard no

- No silent fallback to an unwitnessed call in `enforce`.
- No new `HERMES_*`/`ARES_*` env vars for behavior; config only.
- No RA-specific code in Ares core.
- No changes to the existing `recursive-agent.service` without approval.
- No claim of "every model call is receipted" until the coverage test passes
  in `enforce` mode.
- No commit, push, or website publish without explicit approval.

## 9. Operator decisions needed

- **Q1** Approve the generic fail-closed core change (D2)? Keep it local or
  also propose upstream?
- **Q2** Default mode after install: `observe` (recommended) or `enforce`?
- **Q3** Content recording: `full` (prompts + responses on disk) or `digest`?
- **Q4** Default per-session budgets (calls, tokens, wall time, model allowlist)?
- **Q5** Retire, keep, or merge the existing read-only audit-lane
  `recursive-agent.service`?
