# Wazuh SIEM and Shuffle SOAR integration — design

Date: 2026-12-29. Status: approved; built on branch feature/wazuh-shuffle.

## Intent

The SOC works in Wazuh. Today the WAF's blocks, cases and health problems are
visible only in `nids.py report` on the nginx host. The goal is:

1. **Wazuh alerts** on what the WAF does and on WAF health problems.
2. **Shuffle acts** on those alerts: it blocks the attacker on other devices
   (perimeter firewall) and opens a ticket.
3. **Shuffle can block through the WAF too**, for attackers first seen by
   other Wazuh sources (EDR, failed logins), so the web edge closes as well.

Both Wazuh and Shuffle are self-hosted inside the organisation, so WAF events
(client IPs, request paths) may go to them. They go nowhere else.

## Goals

- Every WAF action and health change becomes one JSON event that the Wazuh
  agent on the nginx host reads, with Wazuh rules that turn them into alerts.
- Shuffle receives the alerts through Wazuh's built-in Shuffle integration.
- Shuffle can ask Wazuh to block or unblock an IP in the WAF, through a Wazuh
  active response on the nginx host. Nothing new listens on the network.
- A shipped Shuffle playbook recipe: on a WAF block alert, block at the
  firewall and open a ticket; on another source's alert, block in the WAF.

## Non-goals

- No HTTP API on the WAF.
- No Shuffle apps for the firewall or ticketing system. Those exist in
  Shuffle already; the recipe marks where they go.
- No change to how the WAF decides to block.
- No sending of raw access-log lines. Events carry the fields that explain
  the action, not the traffic around it.

## Anti-goals (failure even if it works)

- **A block loop.** A block Shuffle requested must not come back as a new
  alert that triggers another playbook run.
- **Shuffle blocking the organisation.** A block request for a private,
  loopback or allowlisted address, or a too-wide CIDR, must be refused by the
  WAF, as manual blocks already are.
- **Alert flood.** A scanner sending 500 requests must not mean 500 tickets.

## Approaches considered

- **A. WAF API for Shuffle.** Shuffle calls a new HTTP API on the WAF.
  Rejected: a new authenticated listener to build and secure.
- **B. Events out only.** Shuffle blocks only on other devices. Rejected: the
  WAF could not act on attackers that other sources see first.
- **C. Events out, and WAF blocks via Wazuh active response.** Chosen by the
  operator. Wazuh already has an authenticated channel to its agent on the
  nginx host; Shuffle asks the Wazuh API to run the response there.

## Design

### 1. Event file (WAF side, `nids/siem.py`)

- One JSON object per line, appended to `NIDS_SIEM_LOG` (default
  `logs/nids-events.json`; empty = off). Written atomically per line under a
  lock, so `watch`, `detect`, `agent` and the CLI can all write.
- Size-based rotation by rename (`NIDS_SIEM_LOG_MAX_MB`, default 50, keep 5).
  The Wazuh agent follows the renamed file and then the new one.
- Common fields: `timestamp` (ISO 8601 with offset), `nids.event_type`,
  `nids.host`, `nids.version`, and `nids.origin` (`detector`, `operator`,
  `soar`, `agent`, `health`).
- Event types:
  - `block`: ip or cidr, reason tokens (`signature`, `rf`, `cve:<shape>`,
    `learned:<id>`, …), country, method, path (truncated to 256), status,
    user agent (truncated), scores, ttl or permanent.
  - `block_repeat`: a blocked IP still sending requests. **Rolled up**: one
    event per IP per `NIDS_SIEM_REPEAT_SECONDS` (default 300) with a count,
    not one per request. This is what stops the alert flood.
  - `unblock`: ip or cidr, origin.
  - `block_refused`: a block request refused by the guards (private,
    allowlisted, too wide), with the reason.
  - `cidr_escalation`: member IPs and the CIDR.
  - `case`: case id, target, agent status, classification, confidence.
  - `rule`: learned rule id, field, old and new status (shadow, enforced,
    retired, …).
  - `health`: `watch` and `enforcement` and `reference_logs` status (`ok`,
    `stale`, `not_enforced`, `unavailable`) with their detail.
- The hooks sit where the action already happens (`Blocker`, the case store,
  the rule-status setter), so every path that blocks or changes a rule emits,
  CLI included.

### 2. Health heartbeat

`watch` cannot report its own death. A new `nids.py health --emit` writes one
`health` event with the same checks `report` makes, and exits non-zero when
any is not ok. It runs every 5 minutes from a systemd timer (shipped next to
the agent timer). Wazuh alerts on a non-ok status, and also when no health
event has arrived for 15 minutes (the timer itself died).

### 3. Wazuh content (`integrations/wazuh/`)

- `agent-localfile.xml`: the `<localfile>` block for the agent on the nginx
  host, `log_format` json, location = the event file.
- `nids_rules.xml`: rules in the 100500–100599 range, `decoded_as` json,
  grouped `nids,waf,`. Proposed levels:
  - block by `cve:` reason: 12. Other detector block: 10. block_repeat: 5.
  - block or unblock with origin `soar`: 3 (recorded, not forwarded).
  - block_refused: 8. cidr_escalation: 10.
  - health not ok: 12. missing heartbeat: 10.
  - case opened: 6. rule promoted to enforced: 7.
  - MITRE tags where they fit (T1190 for blocks, T1595 for scans).
- `manager-active-response.xml`: the `<command>` and `<active-response>`
  definitions for `nids-block` (no automatic trigger; run only on request).
- `manager-shuffle.xml`: the `<integration>` block for the Shuffle webhook,
  forwarding `nids` rules at level ≥ 10 plus any other rule IDs the SOC picks.

### 4. Active-response script (`integrations/wazuh/active-response/nids-block`)

- Installed in the agent's `active-response/bin`. Reads Wazuh's JSON on stdin
  (`command` add or delete, `parameters.extra_args`, `parameters.alert`).
- Takes the IP or CIDR from `extra_args`, falling back to the alert's
  `data.srcip`. Validates it with `ipaddress` before running anything.
- Runs `nids.py block` (or `unblock`) as the NIDS service user with
  `--origin soar` and the Wazuh alert or rule id as the note. The CLI guards
  (private, allowlisted, prefix floor) apply unchanged; a refusal is written
  as a `block_refused` event, and the script exits non-zero.
- Logs one line per run to Wazuh's `active-responses.log`.
- `nids.py block` gains `--origin` and `--ttl`. It already accepts a bare IP
  in `--cidr`. Manual blocks get `origin=operator`.
- SOAR blocks expire after `NIDS_SOAR_BLOCK_TTL` (default 24 h) unless the
  request passes another TTL: an IP flagged by another source is weaker
  evidence than one the WAF caught itself. The Wazuh `delete` command unblocks
  early.

### 5. Loop prevention

Events from a SOAR-requested block carry `nids.origin: soar`. The rule for
them has level 3, below the Shuffle forwarding threshold, so they never
reach Shuffle. The recipe's firewall step also checks the origin as a second
guard.

### 6. Shuffle recipe (`integrations/shuffle/README.md` and workflow JSON)

- **Trigger**: Wazuh integration webhook.
- **Path 1, WAF alert** (`rule.groups` contains `nids`): dedupe on IP
  (Shuffle cache, which has no expiry: once per IP until the entry is
  cleared), then firewall block (placeholder app), then ticket (placeholder
  app) with the alert fields.
- **Path 2, other Wazuh alert with a source IP** and level ≥ the SOC's
  threshold: call the Wazuh API `PUT /active-response` with command
  `nids-block` on the nginx host's agent, then ticket.
- The shipped workflow JSON uses Shuffle's HTTP app for the Wazuh API call
  (generic, needs only the Wazuh API URL and credentials as Shuffle
  variables) and marked placeholder nodes for the firewall and ticket apps.

### 7. Docs and tests

- New `integrations/README.md`: install steps for each host, in order, plus
  how to test end to end with `wazuh-logtest` and a test block of a TEST-NET
  address.
- Tests: event shape and rotation; every hook emits exactly once; rollup;
  `--origin` and single-IP block; active-response script parsing, validation,
  refusal, add and delete (with `nids.py` substituted); `nids_rules.xml`
  parses as XML, rule ids unique and in range, every event type has a rule;
  workflow JSON parses and references only defined variables.

## Decided by the operator

- Approach C. Wazuh and Shuffle are self-hosted. Wazuh alerts, Shuffle blocks
  and opens tickets.

## Calls I made (correct any)

- Event file read by the Wazuh agent instead of syslog: no network listener,
  survives a Wazuh outage (the agent catches up), Wazuh decodes JSON natively.
- Active response, not an API (from approach C).
- Rule id range 100500–100599 and the levels above.
- Rollup window 300 s; Shuffle dedupe once per IP until cleared (its cache has
  no expiry; changed from 1 h during the build).
- SOAR-requested WAF blocks expire after 24 h by default; WAF-detected blocks
  keep today's behaviour.
- Path and user agent truncated, no raw log lines.
- Targets Wazuh 4.x (JSON active-response protocol, built-in Shuffle
  integration).

## Left to the builder

- Exact Wazuh XML syntax, checked against the Wazuh 4.x docs and, where a
  Wazuh install is at hand, `wazuh-logtest`.
- Shuffle workflow JSON format, checked against a current Shuffle export.

## Open: theirs

- Which firewall and ticketing system Shuffle should drive (placeholders
  until then).
- Wazuh version, and whether the Wazuh agent runs on the nginx host already.
