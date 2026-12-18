# Governed Model Calls — Implementation Plan v2 (audited)

> **Status:** v2 supersedes `governed-model-calls-plan-2026-10-14.md` (v1).
> v1 was audited against `origin/main` of every repo it touches; its defects are
> listed in Appendix A. Do not implement v1.
>
> **For the implementing agent:** Read this whole file before any action. Execute
> phases in order. Every task ends at a *Done when* check and a *Stop if* list.
> A stop condition means: stop, write the phase report (§13), and wait for the
> operator. Never improvise around a stop.

---

## 0. Goal, scope, non-goals

**Goal.** Every LLM completion request *dispatched inside the Ares application
process* (main turns, in-process auxiliary/tool/CLI calls, and delegated
subagents using the same runtime) is
(1) checked against an operator-owned grant **before** it leaves the process,
(2) recorded **after** it settles, in a tamper-evident Recursive Agent (RA)
receipt chain that `ra verify` accepts, and (3) in `enforce` mode, never sent at
all if (1) cannot be completed.

**In scope.** Ares main conversation loop (all api_modes); every in-process
auxiliary, tool, plugin and CLI helper that makes an LLM completion
(compression, titles, MoA, `ctx.llm`, kanban/profile/goals helpers, …);
subagents (they run the same Ares runtime); the RA daemon/contract/plugin work
needed; and the canonical installer. Census every discovered call site and
mark the exact invocation/session identity.

**Non-goals (do not build).**
- Routing provider execution through the RA daemon (daemon stays
  `RestrictAddressFamilies=AF_UNIX`, no network).
- Calls made by *other processes*: MCP servers, Codex/Claude CLI lanes, external
  tools. These are out of scope and must be listed as such in every claim.
- Standalone evaluation/benchmark scripts, `mini_swe_runner.py`, optional-skill
  scripts, and offline trajectory-dataset utilities are not the canonical live
  agent runtime. Mark each `out_of_scope_standalone` in the census; do not imply
  they are governed. If the operator later wants those covered, that is a
  separate scope/architecture gate, not an implicit expansion of this plan.
- Recording full prompt/response content (default is digest-only; `full` is a
  later operator decision).
- Replaying/re-executing model calls. Replay remains recorded-response-only.
- Any change to the currently running `recursive-agent.service`
  (read-only audit lane).

---

## 1. Pinned source snapshot (use these exact commits)

| Repo | Local clone | Pinned commit (`origin/main` on 2026-10-14) |
|---|---|---|
| Ares | `~/Coding/Ares` | `56caa3efc0854a527b125ba34c964ebce437b8ad` |
| recursive-agent | `~/Coding/recursive-agent` | `88e121e479e48accfbf361ad9d392042ef4d7eda` |
| Libraries | `~/Coding/Libraries` | `3d32dd9ddb57d80d9c04b3089403dcb0d39782e5` |
| recursiveintell-web | `~/Coding/recursiveintell-web` | `origin/main` at T0.1 (record the SHA); `public/ares/install.sh` md5 must be `389d8a522d5f64529a137783c2e172f2` (= the live file at recursiveintell.com/ares/install.sh) |

**Never** work in the main clones above: they are on unrelated dirty branches
(Ares: `skills/profile-collaboration-job-scout`, 29 dirty files; RA:
`remediation/recursive-agent-20260822` at `9613ec0`, 10+ commits behind main;
Libraries: `remediation/libraries-observability-20260822`, 201 dirty files).
All work happens in new worktrees (T0.1).

---

## 2. Existing owners you MUST reuse (do not create parallel versions)

| Concern | Existing owner (path at pinned SHA) | Rule |
|---|---|---|
| Physical provider dispatch point (main loop, all api_modes) | `ares_runtime/continuity/runtime.py` → `ContextDispatchPhysicalScope.call` and `context_dispatch_physical_call` | Govern **here**. The main loop comment says: *"Record at the physical callback, not the middleware or Relay return: either layer can substitute a response."* |
| Auxiliary provider calls | `agent/auxiliary_client.py` → `_relay_sync_completion`, `_relay_async_completion`, `_relay_sync_stream` | Govern here (including their `route is None` branches). |
| Per-attempt context admission receipts | Ares `SessionDB` context-dispatch records (`record_context_dispatch_discard`, `settle_context_dispatch_response`) | Do not modify. Cross-link only by attempt id. |
| Managed-call lineage envelope | `ares_runtime/managed_calls.py` → `ManagedCallContextV1` | Reuse its `purpose` vocabulary for call classes; do not invent a second lineage schema. |
| Normal-chat identity/accounting contract | RA `crates/recursive-agent-contracts/src/normal_chat_operation.rs` → `NormalChatOperationV1`, `NormalChatBudgetV1`, `NormalChatAttemptId` | This is the request identity sent to the daemon. |
| Permit lifecycle receipts | RA `crates/recursive-agent-policy/src/lib.rs` → `PermitPreflightReceiptV1`, `PermitOutcomeReceiptV1`, `ReportedEffectOutcomeV1`, `ExternalPermitReadbackV1` | Reuse for begin/settle/readback. Outcomes are **reported**, not independently confirmed. |
| Receipt chain | RA `crates/recursive-agent-ledger` → `ChainHandle::append`, `verify_directory_bound`; CLI `ra verify --run <dir>` | Only append via the ledger owner. |
| Operator authority pattern | RA `docs/context-authority-v1.md` (`ContextAuthorityConfigurationV1`, `serve --context-authority-file`) | Grants are operator-owned files, mode 0600. **No IPC request may enroll or widen a grant.** |
| Plugin config access | Ares `PluginContext.get_config(key)` → reads `plugins.entries.<plugin_id>.settings.<key>` | Use this. (`ctx.config` does not exist.) |
| Hook semantics | `on_session_start` = brand-new sessions only; `on_session_end` = **end of every `run_conversation` call (every turn)**; `on_session_finalize` / `on_session_reset` = real session boundaries (CLI, TUI gateway, gateway); `subagent_start(parent_session_id, child_session_id, …)` | Do not close a run on `on_session_end`. |
| Test runners | Ares: `scripts/run_tests.sh` (never bare pytest). RA Rust: `scripts/guarded-cargo.sh`. RA plugin: `scripts/verify-hermes-native.sh` | Use exactly these. |

---

## 3. Target design (one paragraph + flow)

A new generic Ares core seam, **`llm_dispatch` governors**, runs at the physical
dispatch points in §2. A governor is a plugin callback that returns a
**ticket** before the SDK call and must **settle** that ticket afterwards. Core
semantics are strict and fail-closed: any governor error before the call means
the SDK is **not** called. The RA plugin implements the governor: it asks the
per-home RA daemon to admit one normal-chat attempt under the operator grant,
then reports the outcome. The daemon checks the grant, writes the receipts and
owns the chain. Plugin modes: `off` (no governor registered), `observe` (never
blocks; logs anything unwitnessed), `enforce` (blocks).

```
Ares physical dispatch point
  └─ begin_llm_dispatch(payload, ctx) ──► RA plugin governor ──IPC──► ra-daemon
        │ (denied ⇒ EgressDispatchDenied, SDK NOT called)               │ grant check
        ▼                                                                │ PermitIssued / PermitRejected
  SDK call (unchanged bytes, streaming, cache, retries)                  │
        ▼                                                                ▼
  settle_llm_dispatch(tickets, outcome, response) ──IPC──► outcome receipt
        └─ settle failure after send ⇒ EgressOutcomeUnrecorded; discard response, never retry
```

---

## 4. Operator decisions (pre-filled defaults; operator signs before P2)

| ID | Decision | Default | Consequence if changed |
|---|---|---|---|
| D1 | Govern at physical dispatch + aux funnels via new core `llm_dispatch` seam | approve | Rejecting = no fail-closed coverage possible |
| D2 | Authority = operator-owned grant file loaded by daemon; no IPC enrollment | approve | — |
| D3 | Mode written by installer | `observe` | `enforce` blocks all calls whenever daemon is down |
| D4 | Content recording | `digest` proposed (hashes + sizes only), **blocked on P1 contract choice** | Existing `NativeNormalChatExecutor`/`NormalChatSettlementV1` requires a response artifact; digest-only cannot claim recorded-response replay without a versioned digest-only settlement/replay state |
| D5 | Default grant routes | observe: any route; enforce: explicit allowlist required | — |
| D6 | Existing `recursive-agent.service` | untouched; new per-home daemon | — |
| D7 | Upstream PR of the core seam to NousResearch | no (later decision) | — |
| D8 | Installer header claims byte-identity with `Ares/install.sh` (false) | edit header to state the web file is canonical | alternative: sync `Ares/install.sh` |
| D9 | Scope of "every model call" | all in-process LLM completion and inference-probe requests, including auxiliary/tool/CLI helpers (recommended) | image/video generation and TTS/STT are separate modality APIs; standalone evaluator/benchmark and optional-script processes need separate transport lanes and census |
| D10 | Auxiliary call with no active `session_id` | create a one-call governed run from an owner-issued request id, or deny in `enforce` (ADR must choose) | never silently bypass governance because the session id is absent |

**Unresolved guarantee boundary (must be decided in P1 ADR; do not code past it).**
The current core callback is one Ares/SDK invocation, not necessarily one
HTTP-level attempt. Primary OpenAI clients and Anthropic clients explicitly set
`max_retries=0`, and the common auxiliary OpenAI factory also defaults to zero;
however, provider-specific constructors and the AWS Bedrock boto3 client need
separate inspection, and Bedrock has an explicit stream-to-nonstream retry
inside one adapter call. Gemini uses direct HTTP and RiPipeline hides its
request inside a Rust binding. The plan may claim **one permit per logical Ares
provider invocation** only if the operator accepts that boundary and every
nested retry/fallback is either disabled, separately observed, or explicitly
reported as an aggregate. It may claim **one permit per network attempt** only
after every client path exposes a tested per-attempt hook. If neither can be
proved, stop and narrow the goal; do not call the result “every model call.”

---

## 5. Definition of done (all must hold; each maps to a named test)

| # | Condition | Proof |
|---|---|---|
| 1 | **Census:** every SDK call site in Ares source is classified; zero `unrouted` | `tests/ares_runtime/test_provider_call_census.py` (T3.7) |
| 2 | **Coverage:** every P0 live-scope census path (main, auxiliary, diagnostic, summary, MoA, subagent, Gemini native, RiPipeline) has a named test; at the ADR-approved attempt boundary `provider_attempts == tickets_begun == tickets_settled` (or the approved aggregate outcome is explicitly marked) | `tests/ares_runtime/test_governed_dispatch_coverage.py` (T5.1) |
| 3 | **Fail-closed:** in `enforce`, each failure in the matrix (§9) yields `sdk_calls == 0` and a typed `egress_denied` turn result, no retry, no fallback egress | T5.2 |
| 4 | **Byte identity:** payload reaching the SDK fake is deep-equal across `off` and `enforce` | T5.3 |
| 5 | **Chain integrity:** `ra verify --run` passes for every governed run; `scripts/tamper.py` modification is detected | T5.4 |
| 6 | **Honest terminal states:** every ticket ends in exactly one of `ok, provider_error, interrupted, discarded, abandoned, denied_by_peer`; a killed Ares process leaves a run finalized as degraded, never succeeded | T3.3, T5.5 |
| 7 | **Lineage:** subagent runs link to parent run | T4.4 |
| 8 | **Off is off:** plugin disabled or mode `off` ⇒ no governor registered; Ares full suite has no new failures vs P0 baseline | T3.8 |
| 9 | **Installer:** disposable-home install builds, installs, starts the per-home daemon, runs a governed smoke dispatch, verifies the chain, records it in the install receipt; rerun is idempotent | T6.6 |
| 10 | **Overhead measured and reported** (p50/p95 of begin+settle over 500 calls). No pass/fail threshold until the operator sets one | T5.6 |

---

## 6. Environment setup facts (read before P0)

- `cargo` on PATH is a **cpu-router wrapper** (`~/.local/bin/cargo`) that sends
  `check/test/build` to a remote node. For local builds set
  `export CPU_ROUTER_LOCAL=1` (wrapper then passes through to the real cargo).
  If the operator wants remote builds instead, stop and ask.
- RA `.cargo/config.toml` forces `jobs = 1` and runs test binaries through
  `scripts/guarded-test-runner.sh` (systemd-run memory scope). Always build via
  `scripts/guarded-cargo.sh <cargo args>`.
- RA resolves `boundary-compiler`, `stack-ids`, `bitemporal-runtime`,
  `claim-ledger`, `llm-tool-runtime` by path from **sibling `../Libraries`**.
  Worktrees must be siblings (T0.1 does this).
- Ares tests: `scripts/run_tests.sh` only. Ares test venv is created by
  `uv sync --locked --extra all --extra dev` (`dev` supplies pytest and runner tools).
- RA plugin tests use system `python3` with pytest (observed working).
- Do not create new `HERMES_*`/`ARES_*` env vars for behavior. Plugin settings
  live in `config.yaml` under `plugins.entries.recursive-agent-native.settings`.
  Test-only env vars (e.g. `RA_DAEMON_BIN` for locating a test binary) are allowed
  inside tests.

---

## 7. Phases

Sizes are relative (S/M/L). No time estimates exist; do not invent any.

### P0 — Baseline (S; read-only except new worktrees and build outputs)

**T0.1 Create worktrees at the pins.**
```bash
export GMC=/home/sikmindz/Coding/gmc-20261014
mkdir -p "$GMC"
git -C ~/Coding/Ares fetch origin
git -C ~/Coding/Ares worktree add -b feat/governed-model-calls "$GMC/Ares" 56caa3efc0854a527b125ba34c964ebce437b8ad
git -C ~/Coding/recursive-agent fetch origin
git -C ~/Coding/recursive-agent worktree add -b feat/governed-model-calls "$GMC/recursive-agent" 88e121e479e48accfbf361ad9d392042ef4d7eda
git -C ~/Coding/Libraries fetch origin
git -C ~/Coding/Libraries worktree add --detach "$GMC/Libraries" 3d32dd9ddb57d80d9c04b3089403dcb0d39782e5
git -C ~/Coding/recursiveintell-web fetch origin
git -C ~/Coding/recursiveintell-web worktree add -b feat/governed-model-calls "$GMC/recursiveintell-web" origin/main
md5sum "$GMC/recursiveintell-web/public/ares/install.sh"
```
*Done when:* four `git -C <wt> rev-parse HEAD` values recorded; Ares/RA/Libraries
equal the pins; installer md5 is `389d8a522d5f64529a137783c2e172f2`.
*Stop if:* any md5/SHA differs, or a worktree path already exists.

**T0.2 Build and test RA at the pin.**
```bash
cd "$GMC/recursive-agent"
export CPU_ROUTER_LOCAL=1
mkdir -p "$GMC/reports"
set -o pipefail  # never let tee mask a build/test failure
scripts/guarded-cargo.sh build --locked -p recursive-agent-daemon -p recursive-agent-cli
test -x target/debug/ra-daemon && test -x target/debug/ra && printf 'both binaries executable\n'
scripts/guarded-cargo.sh test --locked --workspace 2>&1 | tee "$GMC/reports/p0-ra-test.log"
test_rc=${PIPESTATUS[0]}; printf 'p0-ra-test exit=%s\n' "$test_rc"
scripts/guarded-cargo.sh clippy --locked --workspace --all-targets -- -D warnings 2>&1 | tee "$GMC/reports/p0-ra-clippy.log"
clippy_rc=${PIPESTATUS[0]}; printf 'p0-ra-clippy exit=%s\n' "$clippy_rc"
scripts/verify-hermes-native.sh 2>&1 | tee "$GMC/reports/p0-ra-plugin.log"
plugin_rc=${PIPESTATUS[0]}; printf 'p0-ra-plugin exit=%s\n' "$plugin_rc"
```
*Done when:* both binaries exist; pass/fail counts recorded from each log.
Existing failures are **baseline** — record, do not fix.
*Stop if:* the build fails (likely a Libraries pairing problem). Never edit
`Libraries`.

**T0.3 Ares environment and baseline.**
```bash
cd "$GMC/Ares"
uv sync --locked --extra all --extra dev
set -o pipefail  # preserve the runner's status through tee
scripts/run_tests.sh -j 4 tests/ares_runtime/ tests/run_agent/test_route_transport_witness.py tests/hermes_cli/ -q 2>&1 | tee "$GMC/reports/p0-ares-focused.log"
focused_rc=${PIPESTATUS[0]}; printf 'p0-ares-focused exit=%s\n' "$focused_rc"
scripts/run_tests.sh -j 4 2>&1 | tee "$GMC/reports/p0-ares-full.log"
full_rc=${PIPESTATUS[0]}; printf 'p0-ares-full exit=%s\n' "$full_rc"
```
`dev` is required because `scripts/run_tests.sh` refuses to start without the
declared `pytest` dev extra; `--extra all` alone does not install it.
*Done when:* failing test ids from both logs are saved to
`$GMC/p0-ares-baseline-failures.txt` (sorted).

**T0.4 Provider-call census (draft; do not edit source).** In `$GMC/Ares`, use
the `search_files` tool (not terminal grep) over production `*.py` files for
these patterns: `\.chat\.completions\.create\(`,
`\.completions\.create\(`, `\.responses\.(create|stream)\(`,
`\.messages\.(create|stream)\(`, `\.converse(_stream)?\(`,
`generate_content`, `generateContent`, `relay_llm\.(execute|execute_current|stream_current)`,
and direct provider HTTP in `agent/gemini_native_adapter.py` (`httpx.Client.post`,
`_http.post`, `:generateContent`). Exclude tests and text-only matches after
checking the enclosing function. Separately find every in-process caller of
`agent.auxiliary_client.call_llm` / `async_call_llm` and record whether the
callsite passes an explicit session id, relies on ambient Relay context, or has
no session identity at all; do not infer propagation from the function name.
This finds tool, plugin, CLI and no-session paths that do not contain SDK
method names locally. Write those rows to
`$GMC/reports/aux-callsite-census-draft.json`. If ambient session ownership
cannot be proven from the source path, label it `unknown_until_runtime_test`.
Also inspect Bedrock
`probe_bedrock_context_length` and every call site of it: it contacts a model
endpoint even though it is a context-size diagnostic.

For each hit, read the enclosing function and assign exactly one class:
`main_physical` (main loop, reaches the physical SDK boundary),
`auxiliary_live` (in-process auxiliary call during a live Ares turn),
`diagnostic_live` (model-endpoint diagnostics executed by the live runtime),
`standalone_runtime` (separate runner/benchmark/dataset process),
`external_process` (MCP, Codex/Claude CLI, optional script/tool child),
`provider_metadata_only` (no inference/model endpoint),
`duplicate_wrapper_evidence` (callback expression already counted at its
single physical call site), `not_llm` (one-line reason), or
`docstring_or_comment`. `unrouted` is reserved for a live in-scope provider
request that reaches the network without the planned governor. Record
`{"file", "function", "line", "pattern", "class", "scope", "reason"}` in
`$GMC/reports/provider-call-census-draft.json`; this P0 report artifact is not a
source change. Key the eventual regression fixture by file/function/pattern,
not line number.

*Done when:* every hit has one classification and reason; every live class is
identified for a later owner-correct routing change. No live call is silently
excluded because it is a probe or a callback wrapper.
*Known items to check explicitly:* `agent/codex_runtime.py`, the iteration-limit
summary path in `agent/chat_completion_helpers.py:handle_max_iterations` (direct
SDK calls outside the physical scope), the Codex auxiliary direct-stream path
at `agent/auxiliary_client.py:_call_llm_impl`, the Rust-native `RiPipeline.call`
path, all four Bedrock
paths in `agent/bedrock_adapter.py` (including the size probe),
`agent/gemini_native_adapter.py` (raw HTTP), Anthropic's physical stream,
`agent/moa_loop.py` (uses `call_llm`), `agent/plugin_llm.py`, and the auxiliary
sync/async/stream funnels. Classify `mini_swe_runner.py`, `trajectory_compressor.py`,
evaluation runners and optional scripts as standalone only after confirming
they do not run inside the canonical live agent runtime.

**T0.5 Phase report** (§13). *Stop:* P0 ends with an operator checkpoint.

### P1 — ADR for the RA side (M; documentation only)

**T1.1** Write `$GMC/recursive-agent/docs/adr/0002-governed-model-dispatch.md`
containing exactly these sections:
0. **Current owner status and decision.** State that `NormalChatOperationV1`
   and `NormalChatAttemptV1` are nonauthorizing contracts; the default
   `DenyNormalChatAdmission` rejects; `DurablePermitStore.issue_normal_chat`
   requires a durable control parent and current verifier; the daemon protocol
   has no normal-chat IPC; `NativeNormalChatExecutor` is not registered with the
   daemon/host and explicitly does not create a full terminal run chain. Show
   which exact existing policy/artifact/ledger owners are reused and what new
   daemon composition is required. No claim of deployed execution.
1. **Grant.** Recommend a distinct closed, operator-owned normal-chat egress
   grant loaded at daemon startup, feeding a real
   `NormalChatAdmissionVerifier`; do not extend `ContextAuthorityConfigurationV1`
   unless a source-backed owner argument justifies that coupling. Justify the
   choice against `docs/context-authority-v1.md` and its unrelated context-scope
   semantics. Fields at minimum: schema, monotonic revision, Ares-home digest,
   mode (`observe|enforce`), routes (`provider_identity`, `model_ref`, `api_mode`)
   or `any_route` (forbidden when mode=`enforce`), per-session caps
   (`max_attempts`, `max_input_tokens`, `max_output_tokens`, `max_wall_time_ms`),
   `expires_at`, content retention mode and policy digest. Loaded by
   `ra-daemon serve --egress-grant-file <path>`; file must be mode 0600 and owned
   by the daemon user, else the daemon refuses to start. No IPC enrollment or
   grant widening.
2. **Field mapping table** from an Ares dispatch to `NormalChatOperationV1`, one
   row per field, with an example value that passes that type's strict
   validators. Read the validators in `normal_chat_operation.rs` first; do not
   guess digest/reference formats. Required mappings: `conversation_ref` ←
   Ares session id; `parent_run_id` ← parent session's RA run (subagents) or
   null; `policy_basis_ref/digest` ← grant revision/digest; `route_class` ←
   call class (`ManagedCallContextV1` purposes + `auxiliary:<task>`);
   `provider_identity`, `model_ref` ← dispatched provider/model; `request_digest`
   ← digest of the final payload projection (§8.3); `replay` ←
   `recorded_response_only`. If a required field cannot be filled from an
   existing canonical owner (notably `materialization_ref`, `conversation_ref`
   for no-session calls, or current source revision), mark the mapping
   **blocked** and propose the owner/API/schema version needed. Do not use a
   sentinel, fabricated reference, or adapter-owned truth to make the example
   validate.
3. **Attempt unit and retry accounting.** Choose logical SDK invocation or
   individual network attempt, then map every nested retry, fallback and
   diagnostic tier probe to permits/receipts. Required cases: Bedrock
   `converse_stream` IAM fallback to `converse`; `_create_with_progress`
   streamed-request rejection then plain retry; provider SDK retry settings for
   every primary/auxiliary constructor; Gemini direct `httpx`; RiPipeline native
   call. A source-level default is not proof of runtime behavior.
4. **IPC variants** (new, never downgraded to existing ones):
   `NormalChatAttemptBegin`, `NormalChatAttemptSettle`,
   `NormalChatAttemptReadback`, `NormalChatRunClose`. For each: request fields,
   success response, typed denial codes, which existing receipt types are
   appended (`StepStarted`, `PermitIssued`/`PermitRejected`, `PermitConsumed`,
   `StepCompleted`/`StepFailed`, `RunFinalized`), and the idempotency rule.
5. **Run lifecycle.** Do not assume one run per Ares session: in the current
   contract `NormalChatAttemptV1::run_id()` is derived from the complete logical
   operation, so retries of one operation share a run while distinct calls
   derive distinct runs. Choose and justify either a typed session-root run with
   per-call operation child runs (using `parent_run_id`) or a versioned
   session-run contract. Define exactly how subagents and no-session one-call
   roots link, how cumulative session limits are durably charged, close/TTL
   behavior, and restart reconciliation. Missing `session_id` is never
   interpreted as permission to call without a permit.
6. **Denial codes** (closed list): `GRANT_MISSING`, `GRANT_EXPIRED`,
   `ROUTE_NOT_ALLOWED`, `CAP_EXHAUSTED_<CAP>`, `RUN_CLOSED`, `MALFORMED`,
   `DAEMON_OVERLOADED`.
7. **What receipts do and do not prove** (reported outcome; provider-reported
   usage; content retention). Resolve the contract conflict explicitly:
   `NativeNormalChatExecutor` writes the full observed response as an artifact
   and `NormalChatSettlementV1` requires that response descriptor, while D4
   proposes digest-only. Choose either (a) full response artifact retention with
   explicit at-rest privacy controls, or (b) a new closed versioned digest-only
   settlement/replay state that stores response digest/size and makes replay
   unavailable. Do not silently omit the response artifact while retaining the
   current settlement or replay claim. Prompt retention is a separate field;
   never infer that full-response mode also stores prompts.
*Done when:* ADR complete and the example JSON for every type is included.
*Stop:* operator approval required. Also route to the `longmemeval-bench`
profile (receipts/lineage lane) for review. Do not start P2 without approval.

### P2 — RA implementation (L; RA worktree only)

TDD for every task: write the test, run it and see it fail for the expected
reason, implement, run it and see it pass. Commands:
`scripts/guarded-cargo.sh test --locked -p <crate> --test <file stem>`.

- **T2.1** Contracts: types from the ADR. Test file
  `crates/recursive-agent-contracts/tests/governed_dispatch_v1.rs`: valid example
  parses; unknown field, duplicate key, oversize input, wrong schema tag are typed
  rejections.
- **T2.2** Grant loader in policy. Test
  `crates/recursive-agent-policy/tests/egress_grant.rs`: mode 0644 rejected;
  expired rejected; `any_route` with `enforce` rejected; revision decrease
  rejected; caps enforced.
- **T2.3** Daemon IPC + run manager. Test
  `crates/recursive-agent-daemon/tests/governed_dispatch_ipc.rs`: begin→settle
  writes the ADR receipt sequence; double settle rejected; settle of unknown
  permit rejected; cap exhaustion denies the next begin; route not allowed
  denies; readback after lost ACK returns the recorded state; close finalizes;
  TTL finalizes degraded; daemon kill+restart mid-run then `ra verify` passes.
- **T2.4** `serve --egress-grant-file` flag; default socket stays as today.
- **T2.5** Tamper: run `scripts/tamper.py` against a governed run dir; `ra verify`
  must name the first divergence.
*Gate:* full `guarded-cargo.sh test --locked --workspace`, clippy `-D warnings`,
and `scripts/verify-hermes-native.sh`: no new failures vs T0.2 baseline.

### P3 — Ares core seam (M; Ares worktree only)

- **T3.1 RED** `tests/hermes_cli/test_llm_dispatch_governor.py`:
  (a) no governor ⇒ `begin_llm_dispatch` returns `[]`, callback runs once;
  (b) governor raises `EgressDispatchDenied` ⇒ propagates, callback runs 0 times;
  (c) governor raises any other exception before dispatch ⇒ converted to
  `EgressDispatchDenied(code="DISPATCH_GOVERNOR_ERROR")`, callback 0 times;
  (d) two governors, second denies ⇒ first ticket settled `denied_by_peer`;
  (e) in `enforce`, a ticket's `settle` raising after callback success ⇒
  `EgressOutcomeUnrecorded(code="DISPATCH_OUTCOME_UNRECORDED")`, callback exactly
  once and response withheld; this is not a pre-dispatch denial. In `observe`,
  the RA ticket catches settlement failure, writes an `unwitnessed` degraded
  record, and returns the actual provider response (observe never blocks).
- **T3.2 GREEN** in `hermes_cli/middleware.py` add, without changing existing
  functions:
  - `LLM_DISPATCH_MIDDLEWARE = "llm_dispatch"` and add it to `VALID_MIDDLEWARE`.
  - `class EgressDispatchDenied(RuntimeError)` with attributes `code: str`,
    `retryable: bool = False`; used only before the provider callback begins.
  - `class EgressOutcomeUnrecorded(RuntimeError)` with attributes `code: str`,
    `provider_attempted: bool = True`, `retryable: bool = False`; used only
    after provider dispatch when ticket settlement/readback is unproven.
  - `begin_llm_dispatch(payload, **context) -> list` — callbacks from
    `_get_middleware_callbacks(LLM_DISPATCH_MIDDLEWARE)` in registration order,
    each called as `cb(payload=_safe_copy(payload), **middleware_payload(**context))`;
    a non-`None` return value is a ticket. Error rules exactly as T3.1.
  - `settle_llm_dispatch(tickets, *, outcome, response=None, error=None)` —
    calls `ticket.settle(outcome=..., response=..., error=...)` for each ticket;
    a settle/readback failure becomes `EgressOutcomeUnrecorded`, not
    `EgressDispatchDenied`. Outcome must be one of the six values in §5 row 6.
  - These are dedicated strict `llm_dispatch` helpers; do not route them through
    generic `_run_execution_chain` fail-open behavior. Test that distinction.
- **T3.3 RED** `tests/ares_runtime/test_physical_dispatch_governor.py` for
  `ContextDispatchPhysicalScope` and `context_dispatch_physical_call`:
  begin happens before the callback with the **final** payload; `settle()` ⇒
  `ok`; `discard()` ⇒ `discarded`; callback raises `InterruptedError` or
  `KeyboardInterrupt` ⇒ `interrupted`; other exception ⇒ `provider_error`;
  scope `__exit__` with a pending ticket ⇒ `abandoned`; a second physical attempt
  in the same scope settles the first ticket `discarded` before a new begin;
  snapshot-`None` path also governed; no-scope path: non-stream ⇒ settled `ok`
  after return, stream ⇒ wrapped in `GovernedStreamProxy` (T3.5).
- **T3.4 GREEN** in `ares_runtime/continuity/runtime.py`: store tickets on the
  scope; change `settle(self)` to `settle(self, response=None)` and update its
  call sites (find them with `git grep -n "_physical.settle()" agent ares_runtime`;
  two observed in `agent/conversation_loop.py` — pass the response object).
- **T3.5** Aux funnels in `agent/auxiliary_client.py`: wrap the physical
  `callback` **before** the `route is None` branch in all three funnels, so both
  branches are governed. Async funnel: run begin/settle via
  `await asyncio.to_thread(...)`. Stream funnel: return `GovernedStreamProxy`
  (new, in `hermes_cli/middleware.py`) that delegates attribute access,
  iteration, context-manager use and `close()`, and settles `ok` on exhaustion,
  `provider_error` on exception, `abandoned` on `close()`/finalization before
  exhaustion. RED tests first in `tests/agent/test_auxiliary_dispatch_governor.py`.
  Also route `_call_llm_impl`'s Codex direct-stream branch (currently it skips
  `_relay_sync_stream`), and ensure `_create_with_progress`'s stream rejection
  fallback emits a distinct attempt or matches the ADR-approved aggregate rule.
- **T3.5b Auxiliary denial propagation.** In `call_llm`, `async_call_llm`, and
  the stream helpers, catch `EgressDispatchDenied` before every broad provider
  retry/fallback handler and re-raise unchanged. A policy/daemon denial is
  terminal for that dispatch: it must not advance to another provider, retry
  the same provider, or be rewritten as an ordinary `RuntimeError`. Add RED
  tests with two configured providers: deny the first permit and assert the
  second provider factory and every SDK callback have call count zero. Add the
  async and streamed variants, plus a no-session CLI call in `enforce`. In
  `enforce`, `EgressOutcomeUnrecorded` must also bypass retries/fallback; in
  `observe`, the governor records degradation and returns normally.
- **T3.6 Main-loop denial handling.** In `agent/conversation_loop.py`, in the
  `except Exception as api_error:` block, directly after the existing
  `ContextDispatchError` branch, add an `EgressDispatchDenied` branch that mirrors
  it: the provider was not attempted, so refund `api_call_count` and the iteration
  budget; persist the session; return a failed result with
 `failure_reason="egress_denied"`, `failure_retryable=False`, and an error text
 of `"<code>: model call blocked by governance — <recovery hint>"`. It must run
 **before** `classify_api_error`, so no retry, credential rotation or fallback
 happens. RED test: denial ⇒ 0 SDK calls, no fallback activation, one result.
 Add a separate `EgressOutcomeUnrecorded` branch: the provider was attempted,
 so do not refund call/token budgets; in `enforce`, persist the session, discard
 the returned model response, return a failed non-retryable result, and do not
 classify, retry, rotate credentials, or activate fallback. `observe` must
 not raise this exception to the agent loop; it writes a degraded/unwitnessed
 diagnostic and returns the provider response.
- **T3.7** `tests/ares_runtime/test_provider_call_census.py`: re-run the T0.4
  search using AST to find enclosing functions; fail if any live-scope hit is
  missing from the fixture or classified `unrouted`. Standalone, external,
  metadata-only and duplicate-wrapper rows remain classified but do not count
  as governed live egress. Route every live `unrouted` site through T3.4/T3.5,
  or call `begin_llm_dispatch`/`settle_llm_dispatch` directly (`governed_direct`).
- **T3.8 Gate:** `scripts/run_tests.sh` full suite; failing ids must be a subset
  of `$GMC/p0-ares-baseline-failures.txt`.
*Stop if:* routing a site requires changing request bytes, or the census finds a
call path you cannot route without a design change.

### P4 — RA plugin governor (M; RA worktree `integrations/hermes-native`)

- **T4.0 Fix the socket config bug.** `_resolve_socket` reads `ctx.config`, which
  does not exist on `PluginContext`, and the wrong key path, so it always uses
  the default socket. Replace it with `ctx.get_config("socket_path")`. RED test
  with a fake ctx exposing `get_config`.
- **T4.1** Client methods for the four ADR IPC variants (reuse existing framing
  and size checks in `client.py`).
- **T4.2** New module `governor.py`: `register_governor(ctx)` registers
  `ctx.register_middleware("llm_dispatch", govern)` only when mode ≠ `off`.
  Session map keyed by session id (thread-safe lock). Hooks:
  `on_session_finalize` and `on_session_reset` ⇒ `NormalChatRunClose`;
  `subagent_start` ⇒ remember `child_session_id → parent_session_id`. **Do not**
  use `on_session_end` to close runs.
- **T4.3 Modes** from `ctx.get_config("governance_mode")`: missing ⇒ `off`;
  `observe` ⇒ never raise; on any daemon error or would-deny, append
  `{ts, session_id, call_class, code}` to
  `$HERMES_HOME/recursive-agent/unwitnessed.ndjson` (mode 0600); `enforce` ⇒ raise
  `EgressDispatchDenied(code, message)` where the message names the recovery
  (`systemctl --user start <unit>` or set mode `observe`); any other value ⇒
  enforce-deny with code `GOVERNANCE_MODE_INVALID`.
- **T4.4 Ticket.** Request projection = JSON of the final payload with sorted
  keys and compact separators; non-JSON values replaced by
  `{"__type__": "<name>"}` and the projection flagged `lossy: true`. Label the
  digest algorithm `ares-json-sorted-v1+sha256` (this is **not** RFC 8785 — do
  not call it JCS). Usage from the response object is labelled
  `provider_reported`. Child runs carry the parent's RA run id.
- **T4.5** `plugin.yaml`: add a `config_schema` for `socket_path` (string) and
  `governance_mode` (enum). Before editing, read `class PluginManifest` in Ares
  `hermes_cli/plugins.py` to see whether middleware must be declared in the
  manifest, and follow that.
- **T4.6** Tests: unit tests against a fake socket server, then e2e against
  `target/debug/ra-daemon`. Gate: `scripts/verify-hermes-native.sh` all green.

### P5 — Cross-repo verification (M; tests live in the Ares worktree)

Tests locate the daemon through the test-only env var `RA_DAEMON_BIN` and skip
with an explicit reason when it is unset. Reuse existing fake-provider patterns
first (`tests/hermes_cli/test_goal_fake_provider_e2e.py`,
`tests/run_agent/test_route_transport_witness.py`).

- **T5.1 Coverage** `tests/ares_runtime/test_governed_dispatch_coverage.py`:
  monkeypatch the lowest SDK methods (OpenAI `chat.completions.create`,
  `responses.create/stream`, Anthropic `messages.create/stream`, boto3
  `converse/converse_stream`, Gemini native HTTP, and the native RiPipeline
  binding at the ADR-approved boundary. Run one main-loop turn per api_mode
  (stream and non-stream), each auxiliary funnel, both iteration-summary paths,
  one subagent, one MoA aggregation, the Bedrock stream IAM fallback, and the
  auxiliary Codex stream exception, and one no-session CLI/tool auxiliary call.
  Assert provider attempts and ticket/receipt
  counts match at the chosen attempt boundary; do not count only the outer
  wrapper invocation when an inner fallback made a second request.
- **T5.2 Fail-closed matrix** (§9) in `enforce`.
  Run every row through both a main-loop call and an auxiliary `call_llm` call
  with configured fallback providers; denial must produce zero SDK/network
  sends for both, and no retry/fallback provider may be constructed or called.
- **T5.3 Byte identity:** SDK fake receives deep-equal payloads with mode `off`
  and mode `enforce`.
- **T5.4 Chain:** `target/debug/ra verify --run <dir>` passes for every run
  created by T5.1–T5.3; one tampered copy fails.
- **T5.5 Crash:** run a turn in a subprocess, kill it mid-stream, advance the
  daemon TTL (test configuration), assert the run is finalized degraded and
  verifies.
- **T5.6 Overhead:** 500 begin+settle round trips; report p50/p95. Report only.

### P6 — Installer (M; recursiveintell-web worktree)

All edits in `$GMC/recursiveintell-web/public/ares/install.sh`.
- **T6.1** Clone RA as a **sibling of Libraries**: inside the `EXTRAS` block add
  `checkout recursive-agent "$SOURCE_ROOT/recursive-agent"`. The current code
  clones to `$ARES_HOME/recursive-agent-src`, which is not a sibling of
  `$SOURCE_ROOT/Libraries`, so a daemon build would fail. Do not delete an
  existing `recursive-agent-src`; log that it is no longer used.
- **T6.2** Build: add
  `cargo install --locked --path "$SOURCE_ROOT/recursive-agent/crates/recursive-agent-daemon" --root "$ENHANCEMENTS"`
  and the same for `crates/recursive-agent-cli` (binary `ra`). Add `ra-daemon`
  and `ra` to the `tools` list in the managed-runtime probe. First find how
  `$ENHANCEMENTS/bin` reaches the release venv:
  `git grep -n enhancements ares_runtime/local_runtime.py` in the Ares worktree.
  Add `recursive-agent` to the recorded `source_revisions`.
- **T6.3 Plugin payload reconcile.** Write a sha256 manifest
  (`recursive-agent-native.manifest.json`: `{file: sha256}`). Rules: absent ⇒
  install; present and all hashes match the previous JSON manifest ⇒ replace;
  legacy names-only manifest ⇒ back up to
  `$ARES_HOME/backups/recursive-agent-native-<UTC timestamp>` then replace;
  hashes mismatch ⇒ preserve and `die` with the exact path to reconcile.
  Then run `agent_cli plugins enable recursive-agent-native --no-allow-tool-override`
  (the current installer never enables this plugin).
- **T6.4 Config and grant** (Python block, same style as the existing config
  edits): set `plugins.entries.recursive-agent-native.settings.socket_path` and
  `governance_mode: observe` **only if absent** (never downgrade an existing
  `enforce`). Write the default observe grant (any_route, digest) to
  `$ARES_HOME/recursive-agent/egress-grant.json` (0600) **only if absent**.
- **T6.5 Daemon unit** (Linux + systemd user session only): generate
  `ares-recursive-agent-<sha256(resolved ARES_HOME)>.service`, following the
  gateway unit naming code, with ExecStart
  `$ARES_HOME/runtime/current/.venv/bin/ra-daemon serve --root $ARES_HOME/recursive-agent/runs --socket $ARES_HOME/recursive-agent/run/ra.sock --egress-grant-file $ARES_HOME/recursive-agent/egress-grant.json`,
  and the same hardening as the existing service (`UMask=0077`,
  `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
  `ProtectHome=read-only`, `ReadWritePaths=` the two dirs,
  `RestrictAddressFamilies=AF_UNIX`). Enable and start it. Without systemd,
  macOS, WSL, `--minimal` or `--no-recursive-agent`: set mode `off` and record
  the reason in the install receipt. Note: after `ares rollback` the daemon must
  be restarted.
- **T6.6 Smoke + receipt:** after start, use the plugin client to Begin and
  Settle one synthetic dispatch (no provider call), run `ra verify --run` on it,
  and record `recursive_agent_governance: {state, mode, unit, run_dir, verified}`
  in `install-receipts/latest.json`. Do **not** add to the doctor required-check
  set. Add a governance line to `--plan` output. Fix the header per D8.
- **T6.7 Disposable-home test:**
  `bash install.sh --home /tmp/gmc-home --bin-dir /tmp/gmc-home/bin --skip-setup --no-path --no-desktop`;
  run it twice (idempotent), then check the receipt. Clean up the unit:
  `systemctl --user disable --now <unit>`.
*Stop if:* the RA main + Libraries main pairing fails to build in the installer
(the RA README says this pairing is not certified).

### P7 — Activation on this machine (S; operator-gated)

Installer run against the live `~/.ares` in `observe`; real sessions; review
`unwitnessed.ndjson` (target: empty) and `ra verify` on live runs; the operator
decides on `enforce`.

---

## 8. Specifications referenced above

### 8.1 Call classes
`conversation` (main loop), `subagent`, `auxiliary:<task>` (task from
`_relay_auxiliary_metadata`), `moa`, `plugin_llm`. These are a superset of the
`ManagedCallContextV1` purposes; map onto those purposes where an exact match
exists.

### 8.2 Outcomes
`ok`, `provider_error`, `interrupted`, `discarded`, `abandoned`,
`denied_by_peer`. Any other value is a programming error (assert in tests).

### 8.3 Request digest
`sha256` over the UTF-8 bytes of
`json.dumps(projection, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
Label: `ares-json-sorted-v1+sha256`.

---

## 9. Fail-closed matrix (enforce mode; each row is one test in T5.2)

| Condition | Expected code | SDK calls |
|---|---|---|
| daemon not running | `DAEMON_UNREACHABLE` (plugin) | 0 |
| wrong socket path | `DAEMON_UNREACHABLE` | 0 |
| daemon hung (SIGSTOP) | `DAEMON_TIMEOUT` (plugin, 2s default) | 0 |
| grant missing / expired | `GRANT_MISSING` / `GRANT_EXPIRED` | 0 |
| model not in grant | `ROUTE_NOT_ALLOWED` | 0 |
| cap exhausted | `CAP_EXHAUSTED_<CAP>` | 0 |
| invalid mode value | `GOVERNANCE_MODE_INVALID` | 0 |
| governor raises unexpected error | `DISPATCH_GOVERNOR_ERROR` (core) | 0 |
| settle fails after a successful call in `enforce` | `DISPATCH_OUTCOME_UNRECORDED`; response discarded; terminal non-retryable ambiguous outcome | 1 (already sent; no retry/refund) |
| settle fails after a successful call in `observe` | return provider response; write degraded/unwitnessed local event; receipt remains incomplete | 1 (already sent; no retry) |

---

## 10. Claim boundary

| After | May claim | May NOT claim |
|---|---|---|
| P2 | RA daemon can admit and receipt reported normal-chat attempts under an operator grant | Anything about Ares |
| P3–P5 | In-process Ares model calls on census-qualified paths are governed; enforce mode blocks when governance is unavailable (tested matrix) | "Every model call" without naming the census scope; independently confirmed outcomes; RFC 8785 digests |
| P6 | The installer builds and smoke-tests governance on Linux/systemd | macOS/WSL governance |
| P7 | Live observe-mode results as measured | Production readiness |

Public wording needs a `public` profile review before publication.

---

## 11. Rollback

- P0–P5: delete the worktrees (`git worktree remove <path>`) and branches;
  no main clone or live home is touched.
- P6: `git revert` in the web worktree; nothing is published without approval.
- P7: `hermes config set plugins.entries.recursive-agent-native.settings.governance_mode off`
  (or `ares plugins disable recursive-agent-native`), then
  `systemctl --user disable --now ares-recursive-agent-<hash>.service`;
  `ares rollback` for the runtime.

---

## 12. Hard no

- No commits to main, pushes, PRs or website publication without explicit
  operator approval for that action.
- No edits to `~/Coding/Libraries`, the main clones, `~/.ares`, or the existing
  `recursive-agent.service` before P7.
- No silent fallback to an ungoverned call in `enforce`.
- No IPC path that creates or widens a grant.
- No new behavioural env vars.
- No change to request bytes sent to providers.
- No claim that outcomes are independently confirmed, or that digests are JCS.
- Do not fix unrelated baseline test failures.

---

## 13. Phase report template (write one per phase to `$GMC/reports/P<n>.md`)

```
Phase: P<n>  Date (UTC):
Worktree SHAs (before/after):
Files changed (git diff --stat):
Commands run (exact) and exit codes:
Tests: passed / failed / skipped (+ new failures vs baseline):
Done-when checks: each with evidence
Stop conditions hit:
Open questions for the operator:
Rollback for this phase:
```

---

## Appendix A — Audit of v1 (2026-10-14)

| # | Severity | v1 defect | Evidence | v2 fix |
|---|---|---|---|---|
| A1 | critical | Governed at `llm_execution` middleware, which sits above Relay and per-transport physical dispatch; Relay can substitute a response, and Codex/Bedrock admit in their canonical factories | `conversation_loop.py` comment "Record at the physical callback, not the middleware or Relay return"; `ContextDispatchPhysicalScope` | Govern at the physical dispatch and aux funnels (§2, P3) |
| A2 | critical | Invented `LlmBudgetV1` / `GovernedRunOpen` / `LlmPermit` alongside existing owners | RA main: `NormalChatOperationV1`, permit preflight/outcome receipts, `ExternalPermitReadbackV1`; Ares: `ManagedCallContextV1`, SessionDB dispatch records | Reuse map (§2); ADR maps onto existing types (P1) |
| A3 | critical | Client-opened runs self-authorized their own budgets | `docs/context-authority-v1.md`: "No IPC request enrolls a scope, approves a grant" | Operator-owned grant file (D2, P1) |
| A4 | high | Evidence taken from dirty, stale local branches | RA local `9613ec0` vs main `88e121e` (includes `2297e94` scoped authority); Ares and Libraries dirty | Pinned SHAs and worktrees (§1, T0.1) |
| A5 | high | Build prerequisites ignored | RA README: sibling `../Libraries`; `cargo` is the cpu-router wrapper; guarded runners; plugin tests need `ra-daemon` + `ra` | §6, T0.2 |
| A6 | high | Installer clone location breaks the RA build | `install.sh` clones to `$ARES_HOME/recursive-agent-src`, not a sibling of `$SOURCE_ROOT/Libraries` | T6.1 |
| A7 | high | Plugin socket config never read | `_resolve_socket` uses `ctx.config` (absent) and `entries.<id>.socket_path` instead of `.settings` | T4.0 |
| A8 | high | Run lifecycle on the wrong hooks | `on_session_end` fires every turn; `on_session_start` only for new sessions | Lazy open, close on finalize/reset + TTL (T4.2, P1 §4) |
| A9 | high | A denial would be classified as an API error, so retries and fallback | `classify_api_error` path in the `except` block | Early branch before classification (T3.6) |
| A10 | medium | v1 used generic LLM execution middleware whose `_run_execution_chain` can swallow an error after `next_call` succeeds | `middleware.py` `if next_succeeded: return next_result` | v2 uses a dedicated strict begin/settle seam, separate `EgressOutcomeUnrecorded`, and tests that it is not routed through the generic chain (T3.1/T3.2) |
| A11 | medium | Cache-hit-equality acceptance test is nondeterministic | provider-dependent | Byte identity at the SDK boundary (T5.3) |
| A12 | medium | `< 25 ms` overhead gate had no baseline | — | Measure and report only (T5.6) |
| A13 | medium | `full` content recording was a live option by default | privacy | Digest default (D4) |
| A14 | medium | No behavior for macOS/WSL/minimal installs | — | Mode `off` + recorded reason (T6.5) |
| A15 | low | Referenced a nonexistent `ra-daemon health` | `ra-daemon` subcommands | Ping/smoke via IPC (T6.6) |
| A16 | low | Census had no format and no regression guard | — | JSON fixture + AST test (T0.4, T3.7) |
| A17 | low | Stale-plugin reconcile impossible with a names-only manifest | current manifest lists names only | sha256 manifest (T6.3) |
| A18 | medium | Not noticed: the installer never enables `recursive-agent-native` | `install.sh` enables only `semantic-memory-mcp` and `ares-full-stack` | T6.3 |
