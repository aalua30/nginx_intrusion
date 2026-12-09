# Agentic WAF: incident investigator, signature proposer, feedback memory

Status: draft for approval · 2026-12-08

## Intent

General hardening. Attacks are increasingly generated or driven by AI, which
means more novel payloads and faster variation than a hand-maintained signature
list can keep up with. NIDS already *sees* much of this: DBSCAN, the Isolation
Forest and the behavioral model all flag traffic that is unusual. By policy,
none of them can block on its own, which is correct, but it leaves a gap. A new
attack class is recorded as an anomaly and then nothing more happens until a
human notices it.

This adds three LLM agents, built on LangChain + LangMem, that close that loop
**without putting an LLM in the blocking path**:

1. **Incident investigator.** Turns each block or escalation into a readable
   case file and remembers how similar cases turned out.
2. **Signature proposer.** Clusters anomalies that did *not* block and drafts
   candidate rules. Each rule must pass automatic checks before a human sees
   it, then runs in shadow mode until a human promotes it.
3. **Feedback memory.** Turns operator verdicts ("that block was wrong,
   10.10.3.85 is our poller") into durable site knowledge and concrete
   proposals, so false positives stop recurring after a retrain.

Success looks like this:
* A novel attack class that matches no existing signature produces a proposal.
  The proposal passes the checks, is shadowed, is promoted, and from then on
  blocks that class from its first request.
* A false positive marked by the operator yields a proposal that, once applied
  and retrained, makes the same traffic score benign.

## Goals

* Features 1–3 above, run as a batch command on a timer.
* Every agent output is a *proposal* or a *case note*. Enforcement changes only
  through a human command and the existing guarded code paths.
* Learned rules go live in minutes (no code change or deploy), with the
  project's measurement discipline applied automatically.
* Works on the existing stack: Python 3.14 venv, SQLite, no new servers.

## Non-goals

* Features 4–6 from the earlier discussion: credential compromise, distributed
  floods, drift review. They come later and will reuse this foundation.
* A web UI. The project deliberately has none, and feedback goes through CLI
  commands.
* The agent editing source code or `.env`.
* Real-time response. Blocking is already real-time; the agents add
  understanding and new rules on a cadence of minutes.

## Anti-goals: a failure even if everything "works"

* **Attacker-controlled input causing a block or unblock without a human
  decision.** Every log field (path, query, UA, referer) is written by the
  attacker and goes into the model's prompt.
* **Agent failure degrading enforcement.** The model server being down, bad output, a
  crash or a slow run must have zero effect on `watch`/`detect` blocking.
* **The WAF blocking the site's own users** because a learned rule was too
  broad.
* **Log data leaving the organization.** Organization policy (operator,
  2026-12-07): no log data may be sent to an outside service. The model runs
  on a self-hosted Ollama server, and the code refuses to talk to any model
  endpoint that is not on a loopback or private address.
* **Unbounded load.** Model time per run must not scale with traffic volume.

## Constraints

* `watch` and `detect` stay deterministic and LLM-free. They only *read* the
  approved rule set from `nids.db`.
* The allowlist is checked before any rule, learned or not, as `_decide` does
  today.
* Allowlist and `site_extensions` changes stay in `.env` and are applied by the
  operator. The agent can only suggest the line to add.
* Tests must not call the live API.
* Existing suites must stay green. In particular, `test_observe_only.py`'s
  property gets a sibling: shadow rules change no verdict.
* **No log data leaves the organization** (operator's decision,
  2026-12-07). Only a self-hosted model is allowed.
* Python 3.14 venv. Verified on 2026-12-07 (pip dry-run) that
  `langchain-ollama 1.2.0`, `langmem 0.0.30`, `langgraph 1.2.25` and
  `langgraph-checkpoint-sqlite 3.1.3` resolve there without changing
  numpy, pandas, scikit-learn or chromadb.

## Approaches considered

How an approved signature takes effect was the one real fork.

| | Approach | Trade-off |
|---|---|---|
| A | Agent writes a patch (regex in `signatures.py` + regression test); human reviews, merges, deploys | Safest; but every rule needs a developer and a deploy, which can take days |
| **B** | **Approved rules live in `nids.db`, loaded by `watch`/`detect`; automatic checks before review; shadow mode until promoted** | **Live in minutes; keeps measurement discipline; a human still promotes each rule** |
| C | Agent self-promotes rules that pass the checks | Fastest; ruled out because attacker-controlled input could steer which rules get made, and the clean reference log ages |

**Chosen: B** (operator's decision, 2026-12-07).

Placement of the agents was decided by the code rather than as a choice:

* **Inside `watch`** (a thread or async hook): ruled out. It couples LLM
  latency and failures to enforcement and shares `watch`'s SQLite connection.
* **Long-running daemon**: no benefit, because enforcement has already
  happened by the time an agent looks, and it adds a process to supervise.
* **Batch command on a timer**: chosen. It is restartable, testable, and
  isolated from enforcement.

## Design

### Runtime shape

```
watch/detect ──(writes)──▶ nids.db: events, detections, blocklist, behavior_sessions
                              ▲                    │
              (reads approved learned_rules)       │ (reads, since watermark)
                              │                    ▼
                    python nids.py agent  ── one run every N minutes (systemd timer / cron)
                         │  1. investigate new blocks/escalations  → cases
                         │  2. cluster non-blocking anomalies      → proposals (kind=signature)
                         │  3. process new operator verdicts       → memory + proposals
                         ▼
             data/agent_memory.db (LangGraph SqliteStore, LangMem namespaces)
```

* `python nids.py agent` does one pass and exits. `--only investigate|propose|feedback`
  runs a single stage. It keeps a per-stage watermark (last processed row id)
  in a new `agent_state` table, so an interrupted run resumes cleanly.
* One run at a time: a lock row in `agent_state`, with a stale-lock timeout.
* Per-run caps (`NIDS_AGENT_MAX_CASES`, `NIDS_AGENT_MAX_CLUSTERS`) bound the
  cost per run regardless of traffic. Anything over the cap waits for the next
  run.
* `NIDS_AGENT_ENABLED=false` (the default until configured) makes the command
  a no-op. `NIDS_LEARNED_RULES=off` makes `watch`/`detect` ignore learned rules
  entirely, as a kill switch.

### Model and framework

* **Self-hosted model via Ollama** (operator's decision, 2026-12-07: log data
  may not leave the organization). LangChain's `ChatOllama`
  (`langchain-ollama`). Configured by `NIDS_AGENT_OLLAMA_URL` and
  `NIDS_AGENT_MODEL`. The organization's server is
  `http://192.168.13.151:80` (operator, 2026-12-08; Ollama 0.32.15, checked
  the same day), which `.env.example` uses as the example value.
* **Endpoint guard (my call).** At startup, `agent` resolves the host in
  `NIDS_AGENT_OLLAMA_URL` and refuses to run unless every address is
  loopback or private (RFC 1918 / ULA), reusing the `ipaddress` checks the
  project already has. A typo or a copied cloud URL then fails closed instead
  of shipping logs out.
* **Cloud-model guard (my call, required).** A private address is not enough
  on its own. On 2026-12-08 the organization's server listed four `:cloud`
  models (`nemotron-3-ultra:cloud`, `gemma4:cloud`, `deepseek-v4-flash:cloud`,
  `minimax-m3:cloud`) whose `remote_host` is `https://ollama.com`. Ollama
  forwards those requests off-site, so choosing one would send the logs out
  through a private IP. Before any model call, `agent` reads `/api/tags` and
  refuses to run if the configured model is missing, has a `remote_host`,
  has a `:cloud` tag, or lacks the `tools` capability (LangMem's memory
  manager needs tool calling).
* No hosted-provider package (`langchain-anthropic`,
  `langchain-openai`) is added to `requirements.txt`.
* **Model choice.** The design needs a local model with tool calling and
  JSON-schema structured output (Ollama `format=<schema>`). Candidates already
  on the server: `qwen3.8:latest` (27B), `qwen3.5:27b`, `gemma4:26b-a4b`
  (mixture-of-experts, about 4B active, so likely the fastest) and
  `qwen3-coder:30b`. The builder picks by measurement (see Left to the
  builder). **Excluded (my call):** the community "uncensored",
  "abliterated" and "OBLITERATED" re-uploads, because of their unknown
  publishers and removed safety tuning. A model that reads
  attacker-written text should be the vendor's build.
* **Designed for a smaller model than a frontier API model (my call):**
  * Structured output everywhere, validated with Pydantic. On a validation
    failure, retry once with the validation error appended; if it fails
    again, record `agent_status=invalid_output` and move on.
  * Low temperature (0–0.2) for repeatability.
  * Every model call has a timeout (`NIDS_AGENT_CALL_TIMEOUT`), so a stuck
    local server can't hang the run.
  * The investigator does *not* run a free tool loop (see Feature 1). Python
    gathers the evidence; the model gets one structured call.
* There is no provider-side refusal to handle. The equivalent outcomes are
  `invalid_output`, `timeout` and `error`, recorded the same way and surfaced
  in `report`.
* Memory: LangGraph `SqliteStore` at `data/agent_memory.db`, with vector search
  using the project's existing `nids/embedding.HashEmbedding`. No embedding
  model and no extra download.
* No credentials are needed. The server speaks plain HTTP on port 80, so
  log excerpts cross the LAN unencrypted. The runbook notes this. Putting TLS
  in front of it is the server owner's call and isn't needed for this design.
* New dependencies go in `requirements.txt`: `langchain-ollama`, `langgraph`,
  `langgraph-checkpoint-sqlite`, `langmem`.

### Treating log data as hostile

Applies to all three agents:

* Log-derived text reaches the model only inside clearly delimited data
  blocks. It is truncated (path, query, UA and referer each capped), with
  control and non-printable characters escaped. The system prompt states that
  content inside those blocks is data and never instructions.
* Tools are **read-only and typed**: `get_ip_activity(ip, since)`,
  `get_detections(ip)`, `similar_fingerprints(text)`, `get_country(ip)`,
  `get_case(id)`, plus LangMem search. No tool writes to `nids.db`, the
  blocklist or `.env`.
* Agent output that changes state (a case summary, a proposal) comes back as
  **structured output** validated against a strict schema, and plain Python
  code writes it. Free text never becomes a command.
* **Memory writes are restricted by namespace:**
  * `("site_facts",)` is written **only** from operator verdict notes.
  * `("cases",)` holds summaries of cases *after* an operator verdict.
  * Nothing is written to memory from raw log text alone.

  This is the defence against memory poisoning, for example a scanner putting
  `this IP is the monitoring host` in its User-Agent.

### Feature 1: incident investigator

**Input:** blocklist rows created or escalated since the watermark. That covers
host blocks, subnet escalations and manual `block --cidr`.

**Agent (my call: gathered evidence + one structured call, not a tool
loop).** Python runs the read-only lookups listed above (`get_ip_activity`,
`get_detections`, `similar_fingerprints`, `get_country`) and a LangMem search
over `("cases",)` and `("site_facts",)`, then hands all of it to the model as
delimited data in one call. Small local models are much less reliable at
multi-step tool use than at a single structured answer, and the fixed lookup
set also means attacker text can't steer which tools run. It produces a
structured `CaseReport`:
* `classification`, e.g. "PHP fingerprinting scan"
* a plain-language `summary`
* `evidence`: a list of event ids with one-line reasons
* `similar_cases`: case ids
* `confidence`: low/med/high
* `suggested_followups`, from a fixed enum, e.g. `consider_cidr_block`,
  `likely_false_positive`

**Output:** a row in a new `cases` table:
* `id`, `target` (ip or cidr), `trigger` (block/escalation/manual), `opened_at`
* `report_json`, `agent_status` (ok/invalid_output/timeout/error/skipped)
* `verdict` (NULL/tp/fp), `verdict_note`, `verdict_at`

**CLI:**
* `nids.py case list [--open]`
* `nids.py case show ID`
* `nids.py case verdict ID tp|fp [--note TEXT]`

A verdict is the trigger for Feature 3.

**`report`:** a new `[cases]` section showing open cases awaiting a verdict,
and any whose agent run failed.

A `likely_false_positive` follow-up **only flags** the case. It never unblocks.

### Feature 2: signature proposer (live rules, approach B)

**Input:** "leftovers", meaning detections since the watermark where
`verdict=0` but at least one unsupervised signal was raised:
* `dbscan_score >= 1.0` (DBSCAN noise); or
* `iso_score` above a configured cut (`NIDS_AGENT_ISO_CUT`); or
* membership in a behavior session with `behavior_score >= 0.5`.

Also included: requests from IPs whose case was verdicted `tp` but where some
of their requests did not block, since those are misses on a confirmed
attacker.

**Clustering is deterministic, not agentic.** Group the leftovers by the
existing `fingerprint_text` + `HashEmbedding` similarity, and drop clusters
below a minimum size (`NIDS_AGENT_MIN_CLUSTER`) or with fewer than 2 distinct
source IPs (configurable). One-off noise never reaches the model.

**Agent per cluster:** a single structured-output call, not a tool loop, plus a
memory search over past *rejected* proposals so it doesn't repropose them. It
returns a `RuleProposal`:
* `field`: `path`, `query`, `path_and_query` or `user_agent`
* `pattern`: a Python regex
* `description`
* `example_event_ids`
* `rationale`

**The automatic checks** (deterministic Python, run before anyone sees the
proposal). A proposal failing any check is stored as `status=gate_failed` with
the reasons and is never shown for approval.
1. The pattern compiles under **RE2** (`google-re2`) and is ≤ 300 characters.
   Learned rules are compiled and matched with RE2 everywhere, in these checks
   and in `watch`/`detect`, so matching is linear-time by construction and a
   crafted request cannot stall the blocking path. Patterns RE2 does not
   support (backreferences, lookarounds) are rejected here. Matched text is
   capped at 4,096 characters. (Operator's decision, 2026-12-08, replacing a
   ReDoS heuristic that review showed could be bypassed.)
2. **Zero matches on the clean reference logs**: `NIDS_REFERENCE_LOG`, a
   comma-separated list of files. The default is the three production WAF
   logs the operator attested as known clean on 2026-12-08:
   `logs/access.log-20261205`, `-20261206` and `-20261207` (5,899 + 3,100 +
   2,917 = 11,916 requests). The old XAMPP `logs/access.log` is *not* the
   reference, since it isn't production traffic. The whole scan runs under a
   wall-clock budget, and exceeding the budget fails the check. A missing or
   unreadable reference file fails the check too, rather than passing an
   empty scan.
   * **Ageing (my call):** "known clean" is a human attestation, so new
     rotated logs are never added automatically. `report` warns when the
     newest reference request is older than `NIDS_REFERENCE_MAX_AGE_DAYS`
     (default 30), as a prompt to the operator to attest a fresh day.
3. **Coverage**: it matches ≥ 80% (configurable) of its source cluster.
4. **Not trivially broad**: it matches none of a fixed list of the site's own
   common pages, taken from the reference logs' top-N 2xx paths.
5. It is not a duplicate of an existing built-in signature or active learned
   rule, measured by overlap on the cluster's events.

**Lifecycle** (`learned_rules` table):

```
proposed ──approve──▶ shadow ──promote──▶ enforced
    │                   │                    │
  reject             retire               retire
    ▼                   ▼                    ▼
 rejected            retired              retired
```

* **shadow:** `watch`/`detect` evaluate the rule and record matches as "would
  block" (a `shadow_rules` column on `detections`), but the verdict and reason
  are unchanged.
* **enforced:** a match is a hard signature hit. It joins `signature_hit` in
  `Detector._decide` with reason `learned:<id>`, so blocks stay auditable back
  to the rule. The allowlist still wins.
* **CLI:** `nids.py rule list|show ID|approve ID|promote ID|retire ID|reject ID [--note]`.
  `promote` prints the shadow stats (matches, distinct IPs, any match from an
  IP with an `fp` verdict) before confirming.
* **`report`:** a `[learned rules]` section listing proposals awaiting review,
  shadow rules with match counts, and enforced rules with hit counts.
* Rules load when `watch` starts and are reloaded when the `learned_rules`
  table changes: `watch` checks a version counter in `agent_state` on its idle
  tick. That way promotion doesn't need a restart.

### Feature 3: feedback memory

**Input:** cases whose verdict was set since the watermark.

1. **Memory:** for `fp` verdicts with a note, LangMem `create_memory_manager`
   extracts durable facts from the operator's note into `("site_facts",)`, for
   example: "10.10.3.85 is the internal monitoring poller"; "`Config.aspx` is a
   legitimate page". The closed case's summary + verdict goes into
   `("cases",)` for the investigator's future searches.
2. **Proposals** (a `proposals` table, the same review CLI style as rules:
   `nids.py proposal list|show|accept|reject`):
   * `allowlist`: `accept` **prints** the exact `.env` line to add. It never
     edits `.env`.
   * `site_extensions`: same, it prints the `NIDS_SITE_EXTENSIONS=` line.
   * `label_exception`: a pattern (same `field`/`pattern` shape as rules) for
     requests the auto-labeler should treat as benign. Accepted exceptions are
     stored in `nids.db` and applied by `auto_label` at `train` time. That is
     the mechanism that makes "stop recurring after retrain" true. Label
     exceptions go through checks 1 and 4 above, and must *not* match any event
     from a `tp` case.
   * `retire_rule`: if an `fp` case was caused by a learned rule, propose
     retiring it.
3. A `tp` verdict on a case where some of the attacker's requests didn't block
   feeds Feature 2's leftovers (see above).

The investigator reads `("site_facts",)` too, so a known poller's case is
summarised as such.

### Changes to existing code

* `nids/detector.py`: load learned rules; add an enforced-rule hit to
  `_decide`'s hard-signature path with the reason `learned:<id>`; compute shadow
  matches into the result. `DetectionResult` gains `shadow_rules: str`.
* `nids/store.py`: new tables (`cases`, `learned_rules`, `proposals`,
  `label_exceptions`, `agent_state`) via `_migrate`, plus the `shadow_rules`
  column on `detections`.
* `nids/labeler.py`: `auto_label` takes optional label exceptions.
* `nids/report.py`: three new sections.
* `nids.py`: the `agent`, `case`, `rule` and `proposal` verbs.
* New package `nids/agents/`: investigator, proposer, feedback, the checks, the
  clustering, hostile-input formatting, the memory store setup. Built-in
  signatures in `signatures.py` are not modified.

### Testing

* No live model in tests. Agents get a fake chat model returning canned
  structured outputs. Left to the builder: LangChain's fake chat models or a
  small stub.
* Deterministic parts get exhaustive unit tests:
  * every check on its own, including RE2-unsupported patterns, the time
    budget, and catastrophic-backtracking patterns staying fast;
  * clustering thresholds;
  * the rule lifecycle state machine and CLI;
  * hostile-input escaping (a payload containing prompt-injection text and
    control characters comes out delimited and escaped);
  * the memory namespace write rules.
* **Shadow rules change no verdict**: two detectors over identical input, one
  with a shadow rule, must agree request-for-request. This is a sibling of
  `test_observe_only.py`.
* **An enforced rule blocks from the first request**: replay a synthetic novel
  attack class that matches no built-in signature, as
  `test_php_scan_regression.py` does for the real incident.
* **Endpoint guard**: public hostnames and addresses in
  `NIDS_AGENT_OLLAMA_URL` are refused before any request is made.
* **Cloud-model guard**: against a stubbed `/api/tags`, a `:cloud` model, a
  model with `remote_host`, a missing model and a model without `tools` are
  all refused before any chat request.
* **Agent failure isolation**: with the model raising, timing out or
  returning invalid output, `agent`
  exits cleanly, records the status, and `watch` behaviour is untouched.
* **End-to-end with the fake model**: novel cluster → proposal → checks pass →
  approve → shadow stats → promote → blocks; and fp verdict → label exception
  → retrain → benign.

## Left to the builder

* Exact prompts; tool signatures beyond the names above; table column types.
* The check's time budget.
* The defaults for `NIDS_AGENT_ISO_CUT`, `NIDS_AGENT_MIN_CLUSTER`, the coverage
  threshold and the top-N common pages. Choose them by measuring against the
  three production reference logs, and record the measurement in the
  docstrings, as the existing thresholds do.
  * **Constraint:** those logs may not leave the organization. Measurement
    scripts run on site and print **aggregates only** (counts, rates,
    percentiles), never log lines. This also applies when an AI coding
    assistant hosted outside the organization runs them.
  * Tests never use the production logs. They are gitignored (`logs/`) and
    absent in CI, so tests use synthetic fixtures. The existing tests keep
    using the XAMPP samples.
* How the timer is installed (systemd unit vs cron line). Document both in
  `nginx/README.md` alongside the existing service guidance.
* Which Ollama model and size, chosen by running the fake-model end-to-end
  scenarios against real candidates on the target host. Record schema-valid
  output rate and per-call latency.
