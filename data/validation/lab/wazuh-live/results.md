# Wazuh live integration — real manager alerts

**Date:** 2026-11-02. **Run sheet:** `run-sheet.json`. **Full dossier:** `dossier.md` (the
platform's own attribution report). **Capture:** git-ignored
(`data/cache/lab/runs/wazuh-live/capture/alerts.json`, SHA-256 in `run-sheet.json` and the
dossier); intake ACCEPTED it (184 records, all converted as `wazuh`).

## What this closes

[ADR-0023](../../../docs/architecture/adr/0023-wazuh-alerts-as-input.md) D4 stated a limit:
*"Only synthetic alerts in the documented shape have been read so far; no alert file from a
running Wazuh manager has been tested."* This run removes it. The README's "Integrations:
built versus exercised" note is updated to match.

## What was run

A **Wazuh manager 4.14.9** was installed natively on WSL2 Ubuntu (systemd init), with JSON
alert output enabled. Real activity was generated on the host and decoded by Wazuh's **own**
analysis engine (not by this platform):

- **SSH brute force** — repeated invalid-user logins over OpenSSH produced rule **5710**
  ("Attempt to login using a non-existent user", level 5, `T1110.001`/`T1021.004`) and, once
  the failures crossed Wazuh's own frequency threshold, rule **5712** ("brute force trying to
  get access to the system", level 10, **`T1110` Brute Force**).
- **PAM session** — rule **5501** (level 3, `T1078` Valid Accounts).
- Baseline **rootcheck / system-monitor** alerts (rules 510/531/533/502), no ATT&CK id.

The manager wrote these to `/var/ossec/logs/alerts/alerts.json`; that real file was copied out
and fed to the platform unchanged.

## The result

The platform, given only the real `alerts.json`, returned (quoting `dossier.md`):

> **No actor can be singled out from this evidence. Many Groups are consistent with it, and
> nothing observed is specific to one of them.**

53 Evidence items were derived: **1 core** (`T1110`, from the level-10 rule 5712) and 52
low-level (the level ≤5 MITRE alerts are the enrich tier per ADR-0023 D3, and the level-7
rootcheck alerts carry no ATT&CK id). The core `T1110` formed one unit and was compared with
**18 candidate Groups/Campaigns** that record Brute Force; none was named, because brute force
is not specific to any Group (ADR-0018). The dossier lists the candidates as a fact, not a
score, and names the techniques that would separate them (T1003.001, T1070.004, T1078, T1083,
T1021.001). No observed value matched a pinned advisory indicator.

**This is the honest, expected outcome:** a real running manager's alerts flow end to end
through intake → adapter → detection → correlation → attribution, and the platform declines to
name an actor from generic brute-force evidence — the same discipline the B2 hard-negative lab
run showed, now on live Wazuh telemetry.

## Honest notes

- **Realtime FIM did not fire under WSL2** (inotify / baseline-scan timing), so no real
  file-integrity hash indicator was produced. The adapter's indicator path (syscheck hashes,
  destination address, queried domain) stays validated on synthetic alerts in
  `tests/test_wazuh_alerts.py`.
- The endpoint is **agent 000** — the manager monitoring its own host — not a separately
  enrolled agent. The alerts are still produced by a running manager's analysis engine, which
  is exactly what ADR-0023 D4 had not previously tested.
- Single host, one short window: this exercises the integration, not calibration or a
  multi-host intrusion.
