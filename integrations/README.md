# Wazuh SIEM and Shuffle SOAR integration

The WAF writes every action and health change to a JSON event file. The Wazuh
agent on the nginx host reads it, Wazuh raises alerts, and Shuffle acts on
them:

```
NIDS (nginx host) --event file--> Wazuh agent --> Wazuh manager --webhook--> Shuffle
       ^                                              |                         |
       +---- nids-block active response <-- Wazuh API <---- "block in WAF" -----+
                                                        firewall block, ticket <-+
```

- **WAF blocks an attacker** → Wazuh alert (level 10, 12 for a CVE shape) →
  Shuffle blocks the IP at the firewall and opens a ticket, once per IP.
- **Another Wazuh source sees an attacker** (level 10+, with a source IP) →
  Shuffle asks the Wazuh API to run `nids-block` on the nginx host → the WAF
  blocks the IP for 24 h → ticket.
- **WAF health problem** (`watch` silent, nginx reload failing, reference logs
  missing, or the health timer itself stopped) → alert → ticket.

Everything stays inside the organisation: Wazuh and Shuffle are self-hosted.
Events carry the fields that explain an action (IP, reason, method, path and
user agent cut to 256 characters), never raw log lines.

Tested for Wazuh 4.x (4.2 or later, for the JSON active-response protocol).

## Files

| File | Goes to |
|---|---|
| `wazuh/agent-localfile.xml` | nginx host: inside `<ossec_config>` of `/var/ossec/etc/ossec.conf` |
| `wazuh/active-response/nids-block` | nginx host: `/var/ossec/active-response/bin/nids-block` |
| `wazuh/active-response/nids-block.conf.example` | nginx host: `/var/ossec/etc/nids-block.conf` |
| `wazuh/nids-heartbeat-check` | stays in the repo on the nginx host (run by the agent) |
| `systemd/nids-health.service`, `.timer` | nginx host: `/etc/systemd/system/` |
| `systemd/nids-watch.service` | nginx host: `/etc/systemd/system/` (runs `watch`; see `nginx/README.md`) |
| `wazuh/nids_rules.xml` | Wazuh manager: `/var/ossec/etc/rules/nids_rules.xml` |
| `wazuh/manager-shuffle.xml` | Wazuh manager: inside `<ossec_config>` of its `ossec.conf` |
| `wazuh/manager-active-response.xml` | Wazuh manager, optional (see step 2) |
| `shuffle/nids-workflow.json` | Shuffle: Workflows → Import |

## Install, in this order

Replace `/path/to/nginx_intrusion` with the checkout on the nginx host and
`oper` with the NIDS service user.

### 1. nginx host

1. Pull this version and restart `watch`. The event file is on by default:
   `data/nids-events.json` (`NIDS_SIEM_LOG`; empty turns it off).
2. Health timer:

   ```sh
   sudo cp integrations/systemd/nids-health.* /etc/systemd/system/
   sudo sed -i 's|/path/to/nginx_intrusion|'"$PWD"'|g' /etc/systemd/system/nids-health.service
   sudoedit /etc/systemd/system/nids-health.service   # User= the NIDS service user
   sudo systemctl daemon-reload && sudo systemctl enable --now nids-health.timer
   .venv/bin/python nids.py health        # the same checks, printed
   ```

3. Wazuh agent: add `agent-localfile.xml` to the agent's `ossec.conf`, with
   the paths fixed. The agent reads the event file as root.
4. Active response:

   ```sh
   sudo cp integrations/wazuh/active-response/nids-block /var/ossec/active-response/bin/
   sudo chown root:wazuh /var/ossec/active-response/bin/nids-block
   sudo chmod 750 /var/ossec/active-response/bin/nids-block
   sudo cp integrations/wazuh/active-response/nids-block.conf.example /var/ossec/etc/nids-block.conf
   sudo chown root:wazuh /var/ossec/etc/nids-block.conf && sudo chmod 640 /var/ossec/etc/nids-block.conf
   sudoedit /var/ossec/etc/nids-block.conf   # python, nids_py, run_as
   sudo systemctl restart wazuh-agent
   ```

   The script runs `nids.py` as `run_as` through `sudo -n -u`; the agent runs
   active responses as root, so no sudoers entry is needed for that step.
   nids.py's own sudo grant for `nginx -t` and reload still applies (see
   `nginx/README.md`).

### 2. Wazuh manager

1. Rules:

   ```sh
   sudo cp nids_rules.xml /var/ossec/etc/rules/
   sudo chown wazuh:wazuh /var/ossec/etc/rules/nids_rules.xml
   sudo chmod 660 /var/ossec/etc/rules/nids_rules.xml
   ```

2. Shuffle forwarding: add `manager-shuffle.xml`, with `hook_url` set to the
   webhook URL from step 3. Level 10 is the threshold the rule levels are built
   around; see the comment in the file before changing it.
3. `manager-active-response.xml` is optional. Shuffle calls the script as
   `!nids-block`, which needs no manager config. There is deliberately no
   `<active-response>` block: Wazuh never runs `nids-block` by itself.
4. `sudo systemctl restart wazuh-manager`.
5. An API user for Shuffle that may only run active responses on the nginx
   host's agent: a role with the action `active-response:command` on resource
   `agent:id:<nginx agent id>`, bound to a dedicated user.

### 3. Shuffle

1. Workflows → Import → `shuffle/nids-workflow.json`.
2. Set the workflow variables: `wazuh_api_url`, `wazuh_api_user`,
   `wazuh_api_password`, `wazuh_verify_tls`, `nginx_agent_id`,
   `soar_block_ttl`.
3. Replace the three placeholder nodes with your apps: **Block at firewall**,
   and the **Open ticket** nodes. Each placeholder's text lists the fields to
   pass.
4. If a node shows as invalid after import, open it and pick the app again
   (Shuffle Tools 1.2.0, HTTP 1.4.0); the parameters stay.
5. Start the Webhook trigger and copy its URL into `manager-shuffle.xml`.

Dedupe: the firewall path remembers each IP it blocked in the Shuffle cache
key `nids_firewall_blocked` (category `nids`). An IP is sent to the firewall
once; to allow it again after a firewall unblock, remove it from that key.

## Test end to end

1. **Rules**, on the manager: `sudo /var/ossec/bin/wazuh-logtest`, paste:

   ```json
   {"timestamp":"2026-12-29T10:00:00-06:00","srcip":"68.155.10.1","nids":{"event_type":"block","origin":"detector","host":"waf01","version":"0.1.0","target":"68.155.10.1","ttl_seconds":0,"method":"GET","path":"/a/..%20/v.aspx","status":404,"user_agent":"x","reason":"cve:nemesiis_multidot","country":"MX"}}
   ```

   Expect rule 100512, level 12. With `"origin":"soar"` and a reason without
   `cve:`, expect 100513, level 3.

2. **Whole chain, without blocking anyone**: from Shuffle (or `curl` against
   the Wazuh API), run the active response for a documentation address, which
   the WAF's guards refuse:

   ```sh
   TOKEN=$(curl -sk -u shuffle:PASSWORD -X POST \
       "https://WAZUH:55000/security/user/authenticate?raw=true")
   curl -sk -X PUT "https://WAZUH:55000/active-response?agents_list=AGENT_ID" \
       -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
       -d '{"command":"!nids-block","arguments":["192.0.2.10"]}'
   ```

   Expect, in order:
   - `/var/ossec/logs/active-responses.log` on the nginx host: `add 192.0.2.10 failed (exit 1)`;
   - a `block_refused` line in `data/nids-events.json`;
   - Wazuh alert 100517 (level 8, not forwarded to Shuffle).

3. **Heartbeat**: `sudo systemctl stop nids-health.timer`; within about 20
   minutes, alert 100541. Start it again.

## Event reference

Every line: `timestamp`, `srcip` (when the target is one host), and `nids.*`
with `event_type`, `origin` (`detector`, `operator`, `soar`, `expiry`,
`agent`, `health`), `host`, `version`.

| `event_type` | Extra fields | Rule (level) |
|---|---|---|
| `block` | `target`, `reason`, `ttl_seconds`; from the detector also `method`, `path`, `status`, `user_agent`, `country`, `scores` | 100511 (10), CVE shape 100512 (12), soar 100513 (3), operator 100514 (5) |
| `block_repeat` | `rule`, `count`, `window_seconds`: a blocked IP still sending, once per `NIDS_SIEM_REPEAT_SECONDS` | 100515 (5) |
| `cidr_escalation` | `target`, `members`, `reason` | 100516 (10) |
| `block_refused` | `target`, `reason`, `refusal` | 100517 (8) |
| `unblock` | `target` | 100518 (3) |
| `case` | `case_id`, `target`, `trigger`, `agent_status`, `classification`, `confidence` | 100520 (6) |
| `rule` | `rule_id`, `field`, `old_status`, `new_status`, `note` | 100525 (3), enforced 100526 (7) |
| `health` | `overall` (`ok`/`problem`), `checks.{watch,enforcement,reference_logs,model}.{status,detail}` | problem 100531 (12) |
| heartbeat check output | `status=ok\|stale\|missing` | stale or missing 100541 (10) |

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `NIDS_SIEM_LOG` | `<data_dir>/nids-events.json` | Event file; empty = off |
| `NIDS_SIEM_LOG_MAX_MB` | `50` | Rotate above this size |
| `NIDS_SIEM_LOG_KEEP` | `5` | Rotated files kept (`.1` … `.5`) |
| `NIDS_SIEM_REPEAT_SECONDS` | `300` | One `block_repeat` per IP per window |
| `NIDS_SOAR_BLOCK_TTL` | `86400` | Lifetime of a Shuffle-requested block; 0 = permanent |

`nids.py block` takes `--origin operator|soar` and `--ttl SECONDS`;
`nids.py unblock` takes `--origin`. `nids.py health [--emit]` prints the
checks and exits 1 on a problem.

## Tests

`tests/test_siem.py`, `test_siem_hooks.py`, `test_health.py`,
`test_ar_nids_block.py` and `test_wazuh_content.py`. The last one produces
events through the real code paths and walks them through a model of Wazuh's
rule tree: every event type reaches its own rule, at most one child rule
matches at each step, rule descriptions only name fields the event has, and
no Shuffle-requested block reaches Shuffle's threshold. It also checks the
workflow's references and its active-response call. Neither Wazuh nor Shuffle
runs in the tests: check the rules once with `wazuh-logtest` (step 1 above).
