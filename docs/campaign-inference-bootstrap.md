# Campaign inference bootstrap (P6 / R08, slice S7)

Operator runbook for enrolling the **first** positive-tariff campaign: Anthropic
`claude-haiku-5-5`, funding grant ≤ USD 10, served by `ra-daemon` and consumed
by the Ares campaign-worker subprocess in *required mode*.

> **This runbook sends nothing.** Every step below is local, offline and
> reversible only by creating a new enrollment. Following it does **not**
> activate the route, does **not** make a provider call, and does **not**
> authorize one. Activation (starting the campaign worker against the real
> endpoint with a real credential) is a separate, explicit operator decision
> made after the qualification receipt (`tools/p6/s7/`) is reviewed.

Authority and design: `P6_R08_OWNER_CONTRACT.md` §3, §4, §9 (decisions
2026-11-29). Tariff: `anthropic-list-2026-11-29/haiku-5-5`.

## 0. What the operator is deciding

| Item | First-grant value (contract §9) |
|---|---|
| Provider identity (terms.provider) | `anthropic:https://api.anthropic.com/v1/messages` |
| Model / api mode | `claude-haiku-5-5` / `anthropic_messages` |
| Reasoning effort | `none` (thinking disabled) |
| Rates | 100 nd/input token, 500 nd/output token (list price) |
| Per-send bounds | `max_input_tokens_per_send` = 60 000 **body bytes**; `max_output_tokens_per_send` = 4 096 |
| Per-send quote | 60 000 × 100 + 4 096 × 500 = **8 048 000 nd** (USD 0.008048) |
| `max_sends` | 1 024 |
| Funding / bank ceiling | 1 024 × 8 048 000 = **8 241 152 000 nd = USD 8.241152** (< USD 10) |
| Every send is charged | the full quote, observed or unknown, no refund |
| Aux / delegate / MoA | disabled for this round |

Cumulative program cap is USD 20; the sum of all grants ever enrolled must stay
≤ USD 20, and this first grant ≤ USD 10 (nanodollars: 10 000 000 000). Exhausting
it is the structural stop that forces the mandatory operator report.

Every enrolment is **one model per bank and one enrolment per authority
directory** (`initialize_campaign_funding_from_path` refuses a second). A
Sonnet campaign is a separately enrolled bank in its own directories.

## 1. Preconditions

1. Daemon built from the reviewed recursive-agent revision; record its sha256:
   `sha256sum target/release/ra-daemon`.
2. A private working area that only the operator account can enter, e.g.
   `~/.ares/campaigns/haiku-1/` (`chmod 0700`). Create two subdirectories, both
   `0700`: `authority/` (egress + funding authority) and `family/` (the
   normal-chat family and the bound bank).
3. **No credential is involved anywhere in this runbook.** None of the files
   below may contain a token, key or bearer value; the owner screens every ref
   it receives and refuses credential-shaped strings. The OAuth token stays
   where Ares already keeps it and is never given to the daemon.
4. Pick `ares_home_digest` (64-hex sha256 of the Ares home identity the
   operator already uses for normal-chat grants) and the mission refs
   (`mission_contract_ref = contract:<hex>`, `kanban_root_task_ref = task:<id>`).
5. Decide `software_generation`: **sha256 of the ASCII Ares git revision of the
   installed worker source** (`git -C <ares> rev-parse HEAD | tr -d '\n' | sha256sum`).
   The identical 64-hex value goes into the context file *and* into the Ares
   worker config. If either side is updated mid-campaign, new reservations are
   fenced with `stale_generation`; in-flight attempts still settle.

## 2. Enrolment steps

There is **no operator-facing enrolment CLI** in this revision. The enrolment
operations are the owner's library calls in `recursive-agent-policy`; the
reference sequence is `Campaign::with_options` in
`crates/recursive-agent-daemon/tests/campaign_support/mod.rs` (exercised by
every campaign test and by the S6 conformance run). An operator runs those
calls from a small purpose-built program (or, for rehearsal, the S6 fixture)
under the operator account. Do the steps strictly in this order.

### 2.1 Admit the terms (offline, before anything is written)

Build the terms object and run `admit_anthropic_terms(&terms, &[HAIKU_TARIFF_ID])`.
Terms are exactly (JSON):

```json
{
  "schema": "recursive-agent.inference-budget-terms/v1",
  "provider": "anthropic:https://api.anthropic.com/v1/messages",
  "model": "claude-haiku-5-5",
  "api_mode": "anthropic_messages",
  "reasoning_effort": "none",
  "tariff_digest": "<content digest of ANTHROPIC_LIST_TARIFF_TABLE_V1[0]>",
  "limits": {
    "input_nanodollars_per_token": 100, "output_nanodollars_per_token": 500,
    "max_input_tokens_per_send": 60000, "max_output_tokens_per_send": 4096,
    "max_total_input_tokens": 61440000, "max_total_output_tokens": 4194304,
    "max_sends": 1024, "max_total_nanodollars": 8241152000
  }
}
```

`tariff_digest` is `ANTHROPIC_LIST_TARIFF_TABLE_V1[0].digest()`; never type it
by hand. Record `terms.computed_digest()`. A price change is a *new* tariff id,
digest and bank; it can never rewrite this one.

### 2.2 Enroll the normal-chat egress grant for the Haiku route

Write `authority/egress.json` (mode `0600`): a `recursive-agent.normal-chat-egress-grant/v1`
with `mode: "enforce"`, `any_route: false`, exactly one route
`{provider_identity: terms.provider, model_ref: terms.model, api_mode: terms.api_mode}`,
caps `{max_attempts, max_output_tokens: 4096, max_wall_time_ms, max_request_bytes: 60000}`,
`content_retention: "digest_only"`, an `expires_at` later than the funding
expiry, and `policy_digest` = `computed_policy_digest()`. Load it through
`NormalChatEgressGrantStore::from_dir_fd(authority/)` →
`load_from_path(egress.json, ares_home_digest, now)`; this is the
`NormalChatGrantAuthorityV1` used below.

### 2.3 Enroll the funding grant (≤ USD 10)

Write `authority/funding.json` (mode `0600`): a
`recursive-agent.campaign-funding-grant/v1` carrying the mission refs,
`egress_policy_digest` = the loaded egress grant's `policy_digest`,
provider/model/api_mode/effort identical to the terms,
`budget_terms_digest = terms.computed_digest()`,
`max_total_nanodollars = terms.limits.max_total_nanodollars` (**8 241 152 000**,
and in any case ≤ 10 000 000 000), `not_before`, `expires_at` ≤ the egress
grant's expiry, and `policy_digest`. Enroll it **once**:
`initialize_campaign_funding_from_path(funding.json, &authority, &expected, now)`.
A second call fails closed (`PermitStateConflict`).

### 2.4 Bind the monetary root

Open the normal-chat session control and controlled family under `family/`
(`DurablePermitStore::open_normal_chat_session_control`,
`FamilyAuthorityStore::from_normal_chat_session_control`), load the enrolled
funding (`load_campaign_funding_from_path`), then
`bind_campaign_monetary_root(&funding, &authority, &terms, &controlled_family, now)`.

### 2.5 Bind the bank

`FamilyAuthorityStore::require_existing_from_dir_fd(family/, root.family_grant)`
→ `bind_campaign_inference_budget(&CampaignInferenceContextV2{grants, funding,
authority, terms}, now)`. This initializes the V2 bank
(`inference-budget.v2.json`) and its exclusive binding marker; V1/V2 are
mutually exclusive.

### 2.6 Write the context file (mode `0600`, single link)

`authority/campaign-context.json`, schema `recursive-agent.campaign-inference-context/v1`:

```json
{
  "schema": "recursive-agent.campaign-inference-context/v1",
  "authority_dir": ".../authority",
  "normal_chat_grant_file": ".../authority/egress.json",
  "ares_home_digest": "<64-hex>",
  "funding_file": ".../authority/funding.json",
  "mission_contract_ref": "contract:<hex>",
  "kanban_root_task_ref": "task:<id>",
  "terms": { "...the exact terms object from 2.1..." },
  "family_dir": ".../family",
  "route_id": "anthropic-oauth-messages-v1",
  "software_generation": "<64-hex from §1.5>",
  "send_timeout_ms": 60000
}
```

Max size 64 KiB; the daemon refuses a file that is not exactly mode `0600`,
has more than one link, is not strict JSON, or carries any unknown member.
The context file **names** the enrollment; it enrolls and binds nothing.

## 3. Start the daemon

```
ra-daemon serve \
  --root  ~/.ares/campaigns/haiku-1/runs \
  --socket ~/.ares/campaigns/haiku-1/ra.sock \
  --max-concurrent 1 \
  --campaign-inference-context ~/.ares/campaigns/haiku-1/authority/campaign-context.json \
  --admitted-tariff-id anthropic-list-2026-11-29/haiku-5-5
```

* `--max-concurrent 1` is mandatory (the daemon refuses any other value with a
  campaign context). It serves one connection at a time and answers a connection
  that arrives while the slot is held with the typed
  `{"error":"daemon at capacity"}` frame; the Ares client reconnects **only** on
  that exact frame.
* `--campaign-inference-context` is dedicated: it is refused together with any
  other enrollment flag (Forge, closed commands, production verifier, context
  authority).
* At start the daemon re-admits the terms against the pinned table, re-checks
  funding currency and, **before it creates the socket**, quarantines every
  `dispatched_at`-without-settlement record from a previous process as one
  `Unknown` (charge unchanged, never freed) and prints
  `ra-daemon: campaign inference recovery quarantined N orphaned dispatch(es)`.
* Without the flag every inference verb answers `owner_not_configured` and the
  Ares side sends nothing.
* The socket path must be owner-private (`0700` parent, socket not
  group/world-writable); the Ares client refuses anything else.

Verify, still without any send (read-only, non-authorizing):

```
python - <<'PY'   # from the Ares checkout; uses only the local socket
from ares_runtime import campaign_egress as ce
c = ce._OwnerClient(ce.CampaignEgressConfig(
    socket_path="<sock>", model="claude-haiku-5-5", max_input_bytes=60000,
    max_output_tokens=4096, software_generation="<64-hex>"))
print(c.readback(session_ref="campaign-probe", attempt_key="0"*64, request_digest="0"*64))
# -> {'state': 'absent', 'charged_nanodollars': 0}
PY
```

## 4. How the Ares campaign worker enables required mode

Required mode is a **process-wide, set-once flag** and the interactive Ares
process never sets it (contract §9 Q7). The dedicated campaign-worker
subprocess calls, once, at bootstrap — before any model client is built:

```python
from ares_runtime import campaign_egress as ce
ce.enable_required_mode(ce.CampaignEgressConfig(
    socket_path="<ra.sock>",
    model="claude-haiku-5-5",
    max_input_bytes=60_000,          # = terms.max_input_tokens_per_send (body bytes)
    max_output_tokens=4_096,         # = terms.max_output_tokens_per_send
    software_generation="<64-hex>",  # identical to the context file
))
```

`enable_required_mode` performs a handshake (`inference_readback` of a probe
key that must answer `absent`); an absent, unconfigured or foreign owner leaves
the flag **unset** and raises, so the worker must exit without sending. After a
successful enable, every physical send must pass reserve → begin (once) →
exactly one send → settle; every denial is raised before a byte reaches the
inner transport. Nothing in `config.yaml`, plugin config, or
`dispatch_governor.mode` can set or clear the flag. The default endpoint is the
module constant `PINNED_ENDPOINT`; production code never takes it from config
(the `endpoint` field of `CampaignEgressConfig` exists for the offline
conformance harness only and the worker bootstrap must not pass it).

Worker prerequisites (contract §9 Q6): aux tasks, compression, title
generation, `delegate_task` and MoA disabled; thinking disabled; a main-loop
`/v1/messages` call per attempt; no `cache_control`, batch, geo, `service_tier`
or price-changing `anthropic-beta` values.

## 5. What this runbook does NOT do

* It **sends no request** to any provider and holds **no credential**.
* It does **not** activate the route, start a campaign worker against
  `api.anthropic.com`, or authorize the first send. Activation is a separate
  operator step, gated on a reviewed `QUALIFICATION_RECEIPT.json` and on the
  P9/P10 worker being in place.
* It does not touch installed releases, systemd units, or Ares/Hermes config.
* It does not enroll Sonnet, raise any ceiling, or create a second grant.
* It does not claim OAuth billing equals list price: the owner meters **list
  price** conservatively and cannot observe actual billing.
* It does not provide an enrolment CLI. Until one exists, steps 2.1–2.6 are
  performed by a reviewed, purpose-built program using the library calls named
  above (open item: ship a small operator tool so steps 2.2–2.6 are a single
  audited command).

## 6. Offline qualification

`tools/p6/s7/qualification_receipt.sh` (plans repo) runs the full S6
cross-repository conformance matrix **offline** (loopback-only network
namespace, fake inner transport), runs the guard-mutation report, and writes
`evidence/p6/s7/QUALIFICATION_RECEIPT.json` with the recursive-agent / Ares /
Libraries revisions, the daemon binary sha256, the terms and tariff digests,
the per-test conformance results, the mutation results and the explicit
statement that **no provider call was made**.
