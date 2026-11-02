# Lab emulation validation (ADR-0030)

Self-built VirtualBox lab (isolated internal network, no internet): a fresh Windows 11 victim
(`socapt-victim`, Sysmon + Windows Security + PowerShell logging → Winlogbeat) and a Kali box
running MITRE CALDERA 5.3.0. Predictions were **pre-registered** in
[ADR-0030](../../../docs/architecture/adr/0030-lab-emulation-pre-registration.md) before any
VM was built; the runs below are reported against them, favourable or not.

| Run | What ran | Predicted | Observed | Record |
|---|---|---|---|---|
| **R1** | CTID APT29 Scenario 1 emulation; its `javamtsup` persistence artefact produced | APT29 named | **APT29 named** (evidence-based lead) | [`R1-apt29/`](R1-apt29/) |
| **B1** | 19 ordinary administration commands | no actor named | **no actor named** | [`B1-benign/`](B1-benign/) |
| **B2** | generic credential-dumping (LSASS) + discovery, no actor artefact | no actor named | **no actor named** | [`B2-hardneg/`](B2-hardneg/) |

Each folder holds the platform's own attribution dossier (`dossier.md`), the result JSON, and
a run sheet. Raw Winlogbeat captures are git-ignored (SHA-256 recorded in each dossier). The
honest deviations (how R1's artefact was produced after a staging timeout; B2's offline
credential-dumping substitution; the single-host limits) are recorded in each run sheet and in
ADR-0030 Amendments C and D.

**What this establishes:** on telemetry collected in our own lab — independent of the OTRF
public datasets — the platform names a Group only on that Group's own artefact (APT29 via the
`javamtsup` CosmicDuke service install), and names **no** actor on benign activity or on
generic malicious tooling. **What it does not:** calibrated confidence, real intrusions (these
are emulations), or multi-host / domain behaviour.
