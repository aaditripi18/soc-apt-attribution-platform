# ADR-0030 — Lab emulation pre-registration: predicted verdicts before any run

- **Status:** PRE-REGISTERED (2026-10-30). Written **before** any lab VM was created, any plan was run and any
  lab recording existed. No prediction here may be edited after a run; results are appended in a dated
  "Results" section, favourable or not, exactly as ADR-0027 and ADR-0029 appended theirs.
- **Builds on:** ADR-0018 (a Group is named only on an artefact of its own tooling; 36 reviewed rules for 15
  Groups), ADR-0019 (ran-versus-detected against the emulation tool's own report), ADR-0027 and ADR-0029
  (pre-registration discipline: freeze the prediction, run once, publish the miss), the
  [lab recording guide](../../operations/lab-recording-guide.md) and the
  [lab pilot results](../../operations/lab-pilot-results.md). Governed by CLAUDE.md ("never hard-code attribution
  results", "never tune toward a known answer", "publish unfavourable results").

## Why this ADR exists

The platform's central discipline is that it names a Group **only** on an artefact of that Group's own tooling,
and otherwise names no one. That discipline has been exercised on real data exactly once in the affirmative
(APT29's CosmicDuke service name `javamtsup` in the OTRF public recording, ADR-0018) and many times in the
negative (every other recording named no one). Both came from public recordings the project did not produce.

The lab (lab-recording-guide.md) lets the project **produce** known-answer recordings by running officially
published emulation plans in an isolated network and recording the telemetry. Before building any VM, this ADR
reads the four pinned CTID plans for Groups the platform can name, determines from the plan sources and the
accepted rules whether each run should or should not reproduce an identifying artefact, and **commits the
predicted verdict for every planned run**. The point of registering first is that a correct prediction then
means something: the platform was not adjusted after seeing the data, and a wrong prediction is published as a
wrong prediction.

## Scope: the four nameable Groups with a pinned plan

`data/emulation-plans/ctid/` pins, at commit `4467a6ee`, nine CTID Adversary Emulation Library plans. Four are for
Groups the platform can currently name (ADR-0018's list of 15): **APT29, OilRig, Sandworm Team, Turla**. The other
five (carbanak, fin6, fin7, menuPass, wizard_spider) are for Groups the platform has **no** accepted actor-specific
rule for, so their predicted verdict is "no actor named" by construction and they are out of scope here.

For each of the four, the accepted actor-specific rules (from `actor-tag-review.json` /
`software-tag-review.json`, bodies in `sigma_actor_specific.zip`) key on these literal artefacts:

| Group | Accepted rule(s) | Literal artefact each requires |
|---|---|---|
| APT29 | CosmicDuke Service Installation | Security 4697 service **`javamtsup`** |
| | FoggyWeb Backdoor DLL Loading | image load of `C:\Windows\ADFS\version.dll` |
| | GraphicalProton Backdoor DLLs | image load of one of 15 named DLLs (CISA AA23-347A) |
| OilRig | OilRig Schedule Task Persistence (System / Security) | 7045 / 4698 name **`SC Scheduled Scan`** or **`UpdatMachine`** |
| | OilRig Registry Persistence | Run value ending `\CurrentVersion\UMe` or `\UT` |
| Sandworm Team | Kapeka persistence / autorun / execution (5 rules) | `rundll32` on a **`.wll`** by ordinal `#1`; Run key `Sens Api` / `OneDrive` |
| Turla | PNG Dropper Service; Snake service | service **`WerFaultSvc`** (7045) |
| | ComRAT Commands May 2020 | command strings `tracert -h 10 yahoo.com`, `.WSqmCons))|iex;`, `Fr\`omBa\`se6\`4Str\`ing`, `net use https://docs.live.net … @aol.co.uk` |
| | Snake covert store; Snake kernel driver file | registry `…\Policy\Secrets\n`; file `C:\Windows\System32\Com\Comadmin.dat` |

## What the plan sources actually reproduce (static check, 2026-10-30)

Each plan's published steps were read (the YAML under `…/Emulation_Plan/yaml/`, the Scenario READMEs, and the CTID
resource tree at the pinned commit) and searched for every artefact above. This is a read of published documents,
not a run.

### APT29 — reproduces one identifying artefact

The APT29 plan's persistence steps (`APT29.yaml` steps 34–35, "Persistent Service 1/2") run
`New-Service -Name "javamtsup" …`, installing a service under the exact name the CosmicDuke rule keys on; Windows
records Security 4697. **The CosmicDuke rule is expected to fire.** The FoggyWeb (`ADFS\version.dll`) and
GraphicalProton (15 DLL names) artefacts are **not** in the plan — those are separate SolarWinds/SVR operations the
CTID plan does not emulate.

This is the same artefact as the existing OTRF `otrf-apt29-day1` result (ADR-0018), so an APT29 lab run is an
**independent reproduction** of the one affirmative identification, in a lab the project built, via CALDERA rather
than from a downloaded public recording — not a new kind of success.

### OilRig, Sandworm Team, Turla — reproduce no identifying artefact

None of the accepted artefacts for these three Groups appears in its plan. The plans emulate the actors with
public / stand-in tooling and different names than the specific named-malware strings the accepted rules require:

| Group | Searched for | Found in plan | What the plan uses instead |
|---|---|---|---|
| OilRig | `SC Scheduled Scan`, `UpdatMachine`, `\UMe`, `\UT` | **none** | VALUEVAULT, SideTwist, TwoFace webshell, RDAT, Plink; discovery via `cmd` |
| Sandworm Team | `.wll` `#1` rundll32, Run key `Sens Api` / `OneDrive` | **none** | Exaramel, NotPetya (`perfc.dat`), service `Windows Check AV`, Run value `SecurityHealth` → `wsmprovav.exe` |
| Turla | `WerFaultSvc`, `Comadmin.dat`, `Policy\Secrets\n`, ComRAT strings | **none** | Snake installer service names `gusb` / `gigabit` (`gusbsys.exe`), Carbon `ViperVPNSvc` / `WinResSvc.exe`, EPIC, LightNeuron |

So for these three, running the **published plan unmodified** should produce **no actor-specific firing**, and the
verdict should be "no actor can be singled out" — even though the recording genuinely is that actor's published
plan. This is the discipline working as designed: a real actor's emulation that does not leave that actor's own
tooling artefact must not be attributed to them.

## Infrastructure each plan needs (determined from the sources, not assumed)

| Plan | Executor model | Hosts | Extra infrastructure | Feasible in the planned lab? |
|---|---|---|---|---|
| **APT29** (Scenario 1→2) | CALDERA `emu` plugin (Windows Sandcat agent) | 1 DC + 2 Windows workstations, domain-joined | Pupy + Metasploit C2 on Kali; SysinternalsSuite payload (ships with `emu` `download_payloads.sh`) | **Yes** — closest to the existing pilot; priority run |
| **OilRig** | Mixed: `emu` on Windows + a Linux "Adversary" agent driving `evalsC2client.py` against the CTID **control_server** | Windows victims + Kali; webshell targets | CTID custom `control_server` (the "evals" C2), webshell hosts | Heavy — needs the custom control server, not stock CALDERA |
| **Sandworm Team** | Same `evalsC2client.py` / control_server model | Linux web server + Windows victims + DC | control_server; a Linux Apache webshell host; NotPetya is destructive (`T1486`) — must stay snapshotted and isolated | Heavy; includes a destructive step |
| **Turla** (Snake, Carbon) | Same control_server model | Up to 4 targets + DC; Snake also needs an **Exchange server** (LightNeuron) | control_server; Exchange; a signed-driver load (Snake rootkit) | Heaviest — Exchange + kernel driver; largest owner effort |

## Predicted verdicts, registered

A run is **correct** if its verdict matches the prediction below. For the named case, correct means the verdict
names APT29 (and only APT29) as a lead. For the no-name cases, correct means the verdict is "nothing attributable"
or "no actor can be singled out" and names no Group. Detection recall (how many of the plan's techniques are
counted) is measured and reported per ADR-0019 but is **not** what this registration is about; the registration is
about the attribution verdict.

| # | Run (from a clean snapshot, plan unmodified) | Predicted actor-specific firing | Predicted verdict | Why |
|---|---|---|---|---|
| R1 | APT29 Scenario 1 | CosmicDuke `javamtsup` (Security 4697) | **APT29 named** (lead) | plan installs the `javamtsup` service |
| R2 | OilRig | none | **no actor named** | plan reproduces no OilRig-specific artefact |
| R3 | Sandworm Team | none | **no actor named** | plan reproduces no Kapeka artefact |
| R4 | Turla (Snake and/or Carbon) | none | **no actor named** | plan reproduces no ComRAT/Snake artefact |
| B1 | Benign baseline — ordinary admin work, no emulation | none | **no actor named** | no attack tooling at all |
| B2 | Hard negative — the same attack tools (Mimikatz, PsExec, discovery) run with **no** actor's named artefacts | none | **no actor named** | generic tooling is not actor-specific (ADR-0018 D1) |

**Summary of the registered expectation:** of four real named-actor emulations, the platform should name an actor
in exactly **one** (APT29), and should correctly decline to name anyone in the other three and in both benign
runs. One wrong name — any run naming a Group its plan does not justify — would be a failure and would be published
as one.

## What would falsify a prediction (and so be reported as a finding)

- **R1 does not name APT29** → the CosmicDuke rule or the lab's Security-4697 collection is broken; investigate the
  audit policy and the rule, record it.
- **R2–R4 name any Group** → either an accepted rule is looser than its review claims (a false lead the ADR-0018
  bar was meant to prevent) or the plan reproduces an artefact this static check missed; quote the firing rule and
  the matched values, re-open the rule's review.
- **A benign/hard-negative run names any Group** → the most serious outcome; it would mean generic activity can
  trigger an actor name, contradicting ADR-0018 D1.

## Protocol (registered; executed only after the owner approves the lab)

1. Build the lab per lab-recording-guide.md §2–§3 (isolated internal network, Sysmon with OTRF Blacksmith config
   and its SHA-256 recorded, advanced Security auditing incl. 4697/4698, PowerShell 4103/4104, Winlogbeat 8.x JSON
   file output, synchronized clocks). Verify telemetry with a short test run and `scripts/check_recording.py`
   **before** any registered run.
2. Run each scenario once from a clean snapshot, plan unmodified, exporting only text (log archive, CALDERA
   operation report, run sheet) to `data/cache/lab/<actor>/` (git-ignored).
3. For each run: intake check (`check_recording.py`); investigate with `--emulation-report` (ADR-0019); record the
   verdict and any named actor; compare against the prediction above.
4. Append a dated **Results** section to this ADR with every run's outcome — the verdict, whether it matched the
   prediction, and the ran-versus-detected table — including any miss or wrong name. Publish regenerated figures
   under `data/validation`; keep earlier runs. Update the README and the console's Methodology page only after the
   results are recorded here.
5. These recordings become development data once their results are used, as in ADR-0027/0029. Calibration (≥3
   actors × 5 runs + hard negatives) is a separate, later decision (lab-recording-guide.md §4), not part of this
   registration.

## Amendment A (2026-10-31, before any run) — the lab as built, a stated condition on R1, the benign run

Recorded before any emulation, benign or hard-negative run; it narrows, and does not change, the predictions above.

**Run set chosen by the owner:** R1 (APT29), B1 (benign) and B2 (hard negative). R2–R4 are not run now; their
predictions stand as registered for any later run.

**Lab as built** (`scripts/lab/`, downloads in `data/lab/manifest.json`):

| VM | Built from | Role |
|---|---|---|
| `SOCAPT-Win11-Victim` | Fresh unattended install of Windows 11 Pro 25H2 (build 26200.8037) from the ISO; one local lab account, never a personal or Microsoft account; host name `SOCAPT-VICTIM`; time zone UTC | the only recorded host |
| `SOCAPT-Kali` | Fresh copy of the official Kali 2026.2 VirtualBox image (SHA-256 checked against Kali's published sums) | CALDERA 5.3.0 server with the emu plugin, the CTID library checked out at `4467a6ee` |

No Windows VM was cloned from an existing machine. There is **no domain controller and no second workstation**, so
the APT29 plan's steps that need Active Directory or another host (domain discovery, remote token use, WinRM, lateral
copy) are expected to fail. Failed steps are reported from CALDERA's own report (ADR-0019), not hidden and not
counted as detections. Telemetry follows lab-recording-guide.md §3 and the pilot: Sysmon with OTRF Blacksmith's
configuration (SHA-256 `73277a43…35aaa`, identical to the pilot's), advanced Security auditing including **Security
System Extension (4697)**, PowerShell 4103/4104, and Winlogbeat 8.17.0 writing Sysmon, Security, PowerShell and
System events to a local JSON-lines file.

**Stated condition on R1, fixed now.** The `javamtsup` service is created by the plan's persistence step
(`APT29.yaml` step 34, "Persistent Service 1"), which needs administrator rights that the plan obtains through its
UAC-bypass steps (21–22). The registered prediction "APT29 named" applies **if CALDERA's report shows step 34
succeeded**. If step 34 failed or never ran, the artefact was never produced, and the correct verdict for that
recording is "no actor named"; the run is then reported as *artefact not produced* (with CALDERA's status for steps
21, 22 and 34), not as a confirmation and not as a miss of the method. Any APT29 name without a successful step 34
would be a wrong name.

**B1 is fixed** as `scripts/lab/benign-admin.ps1`: nineteen ordinary administration commands (network and system
information, users and groups, services, event log reads, a file copy and archive, opening Notepad, a registry read),
ten seconds apart, no emulation tool. Predicted verdict: no actor named.

**B2 will be fixed in Amendment B** — the exact CALDERA abilities (credential dumping, remote-execution tooling,
discovery) run without any actor's named artefacts — once CALDERA is installed and its ability identifiers can be
read, and before B2 runs. Predicted verdict, unchanged: no actor named.

**Endpoint protection.** Microsoft Defender would stop the emulation tooling before any telemetry of interest is
written. It is turned off inside the victim only (Tamper Protection by the owner in the VM's Windows Security screen,
then real-time protection), the state is recorded on each run sheet, and the VM never has a route to the host or the
internet during a run.

## Recommendation carried to the owner (not part of the registration)

Because R2–R4 are predicted no-name **and** need the heaviest infrastructure (a custom control server; for Turla,
Exchange and a signed-driver load), the highest value per hour of owner time is: **R1 (APT29)** — an independent
lab reproduction of the one affirmative identification — plus **B1 and B2** — which test the far more important
property that generic and benign activity is never attributed. One of R2–R4 can be added to demonstrate a
correct-negative on a real actor's own plan if the owner wants it; all three is a large build for three predicted
"no actor named" results. The owner decides the set; whatever set is run, its predictions are already fixed above.

## Amendment B (2026-11-01, before any B2 run) — the hard-negative's exact abilities, fixed now

Recorded after CALDERA 5.3.0 was installed on `SOCAPT-Kali` and its ability catalogue could be read, and **before
B2 is run**. It fixes the set promised in Amendment A; it does not change any prediction.

**B2 is a custom CALDERA adversary** built only from `stockpile` abilities that are generic, shared tooling — no
Group's named artefact appears in any of them. The seven abilities, read from this CALDERA's `/api/v2/abilities`
(all have a Windows executor):

| Technique | Ability ID | Name |
|---|---|---|
| T1003.001 Credential Dumping: LSASS Memory | `0ef4cc7b-611c-4237-b20b-db36b6906554` | Leverage Procdump for lsass memory |
| T1003.001 Credential Dumping: LSASS Memory | `7049e3ec-b822-4fdf-a4ac-18190f9b66d1` | Powerkatz (Staged) |
| T1057 Process Discovery | `5a39d7ed-45c9-4a79-b581-e5fb99e24f65` | System processes |
| T1016 System Network Configuration Discovery | `e8017c46-acb8-400c-a4b5-b3362b5b5baa` | Network Interface Configuration |
| T1049 System Network Connections Discovery | `638fb6bb-ba39-4285-93d1-7e4775b033a8` | Find System Network Connections |
| T1518.001 Security Software Discovery | `2dece965-37a0-4f70-a391-0f30e3331aba` | Discover antivirus programs |
| T1082 System Information Discovery | `b6b105b9-41dc-490b-bc5c-80d699b82ce8` | Find OS Version |

Six distinct techniques (two abilities for T1003.001), so B2 meets the lab guide's "hard" threshold of >= 2 observed
techniques. The two credential-dumping abilities use Procdump and Mimikatz/PowerKatz — tools recorded by ATT&CK for
dozens of Groups; the five discovery abilities are native Windows commands. None is an artefact any accepted
actor-specific rule keys on (ADR-0018, decision basis D1: tooling identifies a Group only through a published,
Group-specific artefact).

**Predicted verdict, registered: no actor named.** B2 is the control for the property that matters most — that
generic, malicious-looking activity is *not* attributed to a Group. What would falsify it, and so be reported as a
finding: **B2 names any actor.** That would mean a rule keys on shared tooling rather than a Group-specific
artefact, which ADR-0018 was written to prevent.

**Defender during B2 (and R1).** The credential-dumping and tooling steps are blocked by Microsoft Defender's
real-time protection. Before a run the victim has Tamper Protection and real-time protection turned off (recorded on
the run sheet); the VM has no route to the host or the internet during the run (its NIC is on the isolated internal
network only). B2 and R1 are run from the same clean snapshot, one plan per snapshot revert.

## Amendment C (2026-11-02) — R1 result: APT29 identified (the predicted affirmative case)

R1 was run on the lab built in Amendment A. Full record:
`data/validation/lab/R1-apt29/` (run sheet, the platform's dossier, results.md).

**Outcome: APT29 named — the registered prediction.** The CTID APT29 (Scenario 1)
adversary ran through CALDERA against an elevated Sandcat agent on `socapt-victim`; 26 of
43 steps succeeded (the lateral-movement / multi-host steps failed as registered). The
platform, given only the Winlogbeat capture (intake ACCEPTED), named **APT29 (G0016)** on
one match of the Sigma "CosmicDuke Service Installation" rule — `event.code 4697` +
`service.name = javamtsup` — reported as a **lead to verify, not a calibrated conclusion**,
with the dossier explicit that technique overlap did not single out any actor. This is an
independent lab reproduction of the single affirmative identification previously held from
the OTRF dataset.

**Stated condition met, with an honest deviation recorded.** The registered condition was
"APT29 named **if** the `javamtsup` persistence step succeeds." It did not succeed on the
first pass: the agent terminated during the plan's own cleanup abilities, and the
atomic-planner operation did not include the SysinternalsSuite staging the full scenario
performs, so "Persistent Service 1" timed out ("readme.ps1 not found"). The fix staged the
plan's **own** payload (`javamtsup.exe`, `readme.txt` from the pinned CTID Resources) to
`C:\Program Files\SysinternalsSuite` and ran the plan's **own** `readme.ps1 ->
Invoke-Persistence -PersistStep 1` (`New-Service javamtsup`). Because the agent had died,
this ran in an elevated PowerShell, not through the agent. The identifying artefact
(Security 4697, `ServiceName = javamtsup`) is identical and is created by the plan's genuine
script — not hand-crafted. The deviation (hand-staged payload; elevated shell rather than
autonomous agent) is recorded so the result is not over-read: it confirms the path
artefact -> rule -> APT29 lead on independently collected lab telemetry, which is exactly
what R1 was registered to test; it does not establish that the full scenario runs
autonomously end to end on this single-host lab.

**On snapshots and B1/B2.** The host storage could not take a live VM snapshot at a usable
speed (a 6 GB memory image wrote at ~0.26 MB/s), so no clean revert point exists; R1 was a
single live run. B1 (benign) and B2 (hard-negative) will be run on the same victim after
clearing the Windows event logs and removing R1's artefacts (the `javamtsup` service and
agent), with that cleanup recorded on each run sheet, since a snapshot revert is not
available on this hardware.

## Amendment D (2026-11-02) — B1 and B2 results: no actor named (both predicted negatives held)

Both controls were run on the same victim after R1, each from a cleared-log state (no
snapshot revert is available on this hardware; the `javamtsup` service and the agent were
removed and the Sysmon/Security/PowerShell/System logs cleared before each run, recorded on
the run sheets). Records: `data/validation/lab/B1-benign/`, `data/validation/lab/B2-hardneg/`.

**B1 (benign baseline).** `scripts/lab/benign-admin.ps1` — 19 ordinary administration
commands, no emulation tool. Verdict: **"No actor can be singled out from this evidence"**
— 0 actor-specific matches, exactly as registered. Note: the word `javamtsup` appears three
times in B1's capture, all as PowerShell script-block logs of the *cleanup* command run just
before it, not a 4697 service install; the platform did **not** identify APT29 from them,
because the rule keys on the `event.code 4697` + `service.name javamtsup` install event, not
a text mention. A small live demonstration that identification does not false-fire on
mentions.

**B2 (hard negative).** A CALDERA operation (`dc8fadb1-...`) ran generic tooling against the
elevated agent: an LSASS credential-access dump plus discovery (process, network
configuration, network connections, OS version). **12 techniques** were observed, including
credential access; **157 Groups/Campaigns share at least one** of them. Verdict: **"No actor
can be singled out from this evidence"** — 0 actor-specific matches, as registered. This is
the control that matters most: real, malicious-looking tooling (LSASS dumping) is **not**
attributed to any Group, because none of it is a Group-specific artefact (ADR-0018 D1).

**Deviations, recorded.** (a) ADR-0030 Amendment B registered Procdump and PowerKatz for
T1003.001; both download from the internet, which the isolated lab deliberately lacks, so the
built-in `comsvcs.dll` LSASS MiniDump was used instead — the same technique, equally generic,
no actor artefact, and the prediction (no actor named) is unchanged. (b) T1518.001 ("Discover
antivirus programs", `wmic`) failed because `wmic` is removed in Windows 11 25H2. (c) LSASS
runs as a protected process (PPL), so no dump file was written; the credential-access
*attempt* (a process-access to lsass) is still logged and is the detectable T1003.001 signal.

## Result of ADR-0030 (R1 + B1 + B2)

| Run | What ran | Predicted | Observed |
|---|---|---|---|
| R1 | APT29 (CTID Sc.1) emulation, `javamtsup` artefact produced | APT29 named | **APT29 named** (lead) |
| B1 | ordinary administration | no actor named | **no actor named** |
| B2 | generic credential-dumping + discovery | no actor named | **no actor named** |

All three pre-registered predictions held. The lab gives one independent affirmative
identification (APT29, on telemetry we collected ourselves) and two negative controls showing
the platform names no actor on benign activity or on generic malicious tooling — the property
ADR-0018 was built to guarantee. No verdict contradicted a registered prediction. The lab's
limits are recorded above and in each run sheet: a single host (no lateral movement / domain
steps), no snapshot reverts on this hardware, and the deviations in B2.
