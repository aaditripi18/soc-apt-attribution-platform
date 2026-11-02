# ADR-0023 — Wazuh alerts as an input

- **Status:** ACCEPTED (2026-10-12, owner instruction: the internship brief suggests Wazuh for TTP identification;
  let the platform take Wazuh's alerts and add the mapping to threat groups Wazuh does not make).
- **Builds on:** ADR-0002 (sources boundary), ADR-0003 Amendment H (enrich tier), ADR-0007 / ADR-0015 (rule tiers),
  ADR-0021 (profile match), CLAUDE.md ("never fabricate", "reuse mature existing capabilities").

## Context

Wazuh's analysis engine already matches its own rules and writes alerts whose rule declares MITRE ATT&CK ids
(`rule.mitre.id`). The platform's other inputs are raw logs that it detects on itself. A Wazuh deployment is a
second, independent detector whose output can feed the same correlation and attribution.

## Decisions

### D1 — Read the alert, not the event inside it

`sources/wazuh.py` reads one alert (a line of the manager's `alerts.json`, or the same document from a
`wazuh-alerts-*` index) into one Observation: time (`timestamp`, zone required), host (`agent.name`), the rule's id,
level, description, groups and declared ATT&CK ids, the alert id, manager, decoder and location. A Wazuh alert
embeds the event it is about (`data.win…`); the recording pipeline recognises the alert first, so the embedded
event is never also read as a Sysmon or Security event — it would lack fields those readers need, and reading both
would count one event twice.

Three kinds of value Wazuh itself decoded are kept as indicators: file-integrity hashes and path (`syscheck`),
a destination address, a queried domain. A value that is not a well-formed hash or address is left out.

### D2 — The rule's own ATT&CK ids, validated

`wazuh_detections.py` turns an alert into a detection of source `wazuh`, rule `wazuh:<rule id>`. Each declared
id is resolved in the pinned knowledge base, following `revoked-by` as the rule importers do. An id the knowledge
base lacks is **not mapped and not replaced**; the Evidence claim names it. An alert with no resolvable id yields
no Evidence. The platform does not re-evaluate the Wazuh rule and does not claim to know which fields matched: the
match basis is the rule id, level and description.

### D3 — Tiers by level (the platform's policy, not Wazuh's)

Wazuh's rule classification describes levels 0–6 as ignored events, notifications, errors, authorised events and
low-relevance attacks. Alerts of those levels are the enrich tier (Evidence quality `low`, never an activity
cluster on their own), as Elastic's `low` severity rules are. Level 7 and above is the core tier. The Wazuh
documentation publishes no low / medium / high bands that could be cited instead; this cut is stated as ours.

### D4 — Limits, stated

- The alert carries no ruleset version: `rule_version` is `as-alerted`. Two managers with different custom rules
  under one id are indistinguishable.
- Correlation between Wazuh alerts is by host and time only: the alert has no process identifiers the platform
  could link by lineage, so an attack chain from Wazuh alerts is coarser than one from raw Sysmon logs.
- Group-specific identification (ADR-0018) needs raw events; from Wazuh alerts alone a group is identified only
  through an advisory indicator match on a decoded hash or address.
- Only synthetic alerts in the documented shape have been read so far; no alert file from a running Wazuh manager
  has been tested.

## Checks

`tests/test_wazuh_alerts.py`: an alert read as written; malformed alerts refused; indicators kept only when
well-formed; core and enrich tiers; an unknown id not mapped and named; no id, no Evidence; a Wazuh alert file
investigated end to end (techniques, host, indicators). The sample alert is the shape of the Wazuh
documentation's PsExec example.

## Amendment A (2026-11-02) — exercised against a running manager

D4's last bullet said only synthetic alerts had been read and *"no alert file from a running Wazuh manager has
been tested."* That limit is now removed. A **Wazuh manager 4.14.9** was installed natively on WSL2 Ubuntu
(systemd init, JSON alert output on), and real activity on the host was decoded by Wazuh's **own** analysis
engine: repeated invalid-user SSH logins produced rule 5710 (level 5, `T1110.001`/`T1021.004`) and then rule 5712
(level 10, `T1110` Brute Force) once the failures crossed Wazuh's own frequency threshold, plus a PAM-session
`T1078` alert and baseline rootcheck/system-monitor alerts. The manager's real
`/var/ossec/logs/alerts/alerts.json` (184 alerts, SHA-256 `c08b6b0f…`) was fed to the platform unchanged; intake
ACCEPTED it, 53 Evidence items were derived (1 core `T1110` from rule 5712, 52 enrich), and the verdict was **"no
actor can be singled out"** — 18 candidate Groups/Campaigns share Brute Force, none is specific to it (ADR-0018).
The record is `data/validation/lab/wazuh-live/` (dossier, result, run sheet, results).

Two honest notes carry forward: realtime FIM (syscheck) did not fire under WSL2, so no real file-hash indicator
was produced (the indicator path stays validated on synthetic alerts in the checks above); and the endpoint is
agent 000, the manager monitoring its own host, not a separately enrolled agent. The alerts are still the output
of a running manager's analysis engine — the thing D4 had not tested.
