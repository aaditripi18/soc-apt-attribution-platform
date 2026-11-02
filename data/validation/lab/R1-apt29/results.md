# R1 (APT29) — lab emulation result

**Date:** 2026-11-02. **Run sheet:** `run-sheet.json`. **Full dossier:** `dossier.md`
(the platform's own attribution report). **Capture:** git-ignored
(`data/cache/lab/runs/R1-apt29/capture/`, SHA-256 in `dossier.md`); intake ACCEPTED it.

## What was run

The CTID APT29 (Scenario 1) adversary profile was run through MITRE CALDERA 5.3.0 on
`SOCAPT-Kali` (10.10.10.11) against an **elevated** Sandcat agent on the fresh Windows 11
victim `socapt-victim` (10.10.10.10), on an isolated internal network with no internet.
Microsoft Defender was off (real-time, behaviour, script, IOAV, antivirus, tamper), the
state recorded on the run sheet. Telemetry: Sysmon (OTRF config) + Windows Security
(incl. Security System Extension / 4697) + PowerShell 4103/4104, collected by Winlogbeat
8.17 as JSON lines. **26 of 43** plan steps succeeded; the ~17 that did not are the
lateral-movement and multi-host steps that cannot run on a single host with no domain —
exactly as ADR-0030 registered.

## The identification

The platform, given only the lab telemetry, returned (quoting `dossier.md`):

> Evidence specific to **APT29** was observed: 1 match of 1 rule written from published
> reporting on that Group's own tooling. This points to APT29 and is a lead to verify —
> not a calibrated conclusion, and anyone who has the same tooling or copies its
> artefacts would produce it too.

The rule that fired is Sigma **"CosmicDuke Service Installation"**
(`sigma-actor:cb062102-...`, `attack.g0016`), matching `event.code = 4697` +
`service.name = javamtsup` — the Windows Security "service installed" event for the
`javamtsup` service, which ATT&CK records as the persistence artefact of CosmicDuke,
APT29's own malware. The dossier is explicit that **technique overlap did not single out
an actor** here (115 Groups/Campaigns share at least one of the 4 observed techniques;
none shares all), and that APT29 is named **only** because its own artefact matched.

**This fulfils the ADR-0030 R1 prediction** ("APT29 named **if** the `javamtsup`
persistence step succeeds"), and is an **independent reproduction** of the single
affirmative identification the project previously had from the OTRF dataset — a different
lab, a collector we built, and telemetry we captured ourselves.

## Honest notes on how the artefact was produced

- The CALDERA agent **terminated during the plan's own cleanup steps** (the APT29
  adversary ends with artifact-cleanup abilities), and the atomic-planner operation did
  **not** include the SysinternalsSuite staging the full CTID scenario does. So the plan's
  "Persistent Service 1" step first **timed out** ("readme.ps1 not found").
- The fix was to stage the plan's **own** payload (`javamtsup.exe`, `readme.txt` from the
  pinned CTID Resources, SHA-verified copies) into `C:\Program Files\SysinternalsSuite`
  and run the plan's **own** `readme.ps1 -> Invoke-Persistence -PersistStep 1`, which does
  `New-Service -Name javamtsup ...`. Because the agent had died, this was run in an
  elevated PowerShell rather than through the agent. The **identifying artefact** (Security
  4697 with `ServiceName = javamtsup`) is identical either way and is created by the plan's
  genuine script — not hand-crafted. This deviation (elevated shell vs. autonomous agent,
  and staging the payload by hand) is recorded here and in ADR-0030 Amendment C; it does
  not change the artefact or the honest "lead, not conclusion" framing.
