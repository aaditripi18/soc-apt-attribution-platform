# Attribution report — alerts.json

_Generated from the persisted read model by `attribution_platform.investigation.dossier` (dossier/6). Every statement below is a fact derived from the stored evidence._

## Provenance

- Investigation `investigation::3e962c4a607bdd6a1bad2704a573545a04184e43adb74a176b7cd3b9ab488879`
- Source `alerts.json` (SHA-256 `c08b6b0fa4e0446cbe6720fade23cc3ed5eba2988a4be4bb5d6fe3990fec79b7`)
- ATT&CK `enterprise-attack-19.2`; detection pack `c2ea6bc426990c4a7dd63b17aed3bafc7e7fbd74367f15617d1d8d02225dfac8`
- Methods: contextual_correlation 1.2, investigation 1.10, process_identity 1.1, sequence_engine 1.1, structural_correlation 1.8
- 53 Evidence item(s): 1 in 1 unit(s); 52 low-level item(s) in no unit (no structural link to core Evidence).

## Attribution assessment

**No actor can be singled out from this evidence. Many Groups are consistent with it, and nothing observed is specific to one of them.**

- 18 ATT&CK Groups and Campaigns (16 Groups, 2 Campaigns) have at least one of the 1 observed technique in their recorded profile.
- 18 of them have at least half (1 of 1); 18 have all of them.
- 1 of the 1 observed technique is recorded for more than one Group or Campaign.

What this assessment does not establish:

- Every unit of the investigation is pooled, which treats the source as one intrusion. If it holds unrelated activity, read the units separately.
- A Group's ATT&CK profile is what has been publicly reported about it, not everything it does; absence from a profile is not evidence of absence.
- Only techniques the pinned detection content can observe on this telemetry can appear (see Detection Coverage).

## Unit 1

`corr-group::93e624bc31080b0cefdac459983ef5a9b27d35cc6d63dc0a70bcb1ee4169ff7a`

### 1. What was observed

- 1 observation(s) from 2026-11-02T10:40:32.074000+00:00 to 2026-11-02T10:40:32.074000+00:00 on `Aaditya`.
- 1 behavioural step(s), joined by 0 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

1 core and 0 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T10:40:32.074000+00:00 | T1110 | core | host `Aaditya`; action `sshd: brute force trying to get access to the system. Non existent user.`; source `wazuh.alerts` |

### 3. ATT&CK techniques supported — and why

- **T1110 Brute Force** — 1 Evidence item(s); used by 16 of 176 active ATT&CK Groups (9%; the rarer a technique, the more it separates candidates).
  - rule wazuh:5712 vas-alerted (wazuh) matched: wazuh.rule\_id equals '5712'; wazuh.rule\_level equals '10'; wazuh.rule\_description equals 'sshd: brute force trying to get access to the system. Non existent user.' (maps to T1110: Wazuh rule 5712 'sshd: brute force trying to get access to the system. Non existent user.' (level 10) declares T1110)

### 4. Actors consistent with the evidence

18 candidate(s) — every ATT&CK Group or Campaign whose recorded profile includes at least one observed technique. Listed **alphabetically**; the count is how many of the 1 observed technique(s) the profile includes — a fact, not a score.

- C0025 2016 Ukraine Electric Power Attack — 1 of 1
- G1030 Agrius — 1 of 1
- G0007 APT28 — 1 of 1
- G0082 APT38 — 1 of 1
- G0087 APT39 — 1 of 1
- G0096 APT41 — 1 of 1
- G0105 DarkVishnya — 1 of 1
- G0035 Dragonfly — 1 of 1
- G1003 Ember Bear — 1 of 1
- G0053 FIN5 — 1 of 1
- G0117 Fox Kitten — 1 of 1
- G1001 HEXANE — 1 of 1
- G0049 OilRig — 1 of 1
- C0022 Operation Dream Job — 1 of 1
- G1057 ShinyHunters — 1 of 1
- G1053 Storm-0501 — 1 of 1
- G0010 Turla — 1 of 1
- G1055 VOID MANTICORE — 1 of 1

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- All Evidence here is core detection content.
- For comparison, the same evidence fits "no known Group" with a support of 0.083 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

- **T1003.001 LSASS Memory** — 9 of 18 candidates use T1003.001: observing it is consistent with those 9; finding it adequately absent contradicts them — either answer sets 9 candidate(s) apart; this platform detects it (windows/create_remote_thread, windows/create_stream_hash, windows/file_delete, windows/file_event, windows/image_load, windows/pipe_connected, windows/pipe_created, windows/process_access, windows/process_creation, windows/ps_script, windows/registry_add_delete, windows/registry_event, windows/registry_set, windows/security, windows/system, zeek/smb_files).
  - ATT&CK data components: File Creation, Process Access, Process Creation, User Account Metadata, Windows Registry Key Modification.
- **T1070.004 File Deletion** — 9 of 18 candidates use T1070.004: observing it is consistent with those 9; finding it adequately absent contradicts them — either answer sets 9 candidate(s) apart; this platform detects it (kubernetes/audit, linux/process_creation, windows/create_stream_hash, windows/file_delete, windows/file_event, windows/image_load, windows/pipe_connected, windows/pipe_created, windows/process_creation, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: Command Execution, File Access, File Deletion, File Modification, Process Creation.
- **T1078 Valid Accounts** — 9 of 18 candidates use T1078: observing it is consistent with those 9; finding it adequately absent contradicts them — either answer sets 9 candidate(s) apart; this platform detects it (aws/cloudtrail, azure/activitylogs, azure/auditlogs, azure/riskdetection, azure/signinlogs, kubernetes/audit, m365/audit, macos/process_creation, okta/okta, windows/image_load, windows/process_creation, windows/ps_module, windows/security).
  - ATT&CK data components: Logon Session Creation, Logon Session Metadata, Process Creation, User Account Authentication.
- **T1083 File and Directory Discovery** — 9 of 18 candidates use T1083: observing it is consistent with those 9; finding it adequately absent contradicts them — either answer sets 9 candidate(s) apart; this platform detects it (linux/auditd, linux/process_creation, macos/process_creation, windows/image_load, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Command Execution, File Access, File Creation, Process Creation.
- **T1021.001 Remote Desktop Protocol** — 8 of 18 candidates use T1021.001: observing it is consistent with those 8; finding it adequately absent contradicts them — either answer sets 8 candidate(s) apart; this platform detects it (windows/file_event, windows/image_load, windows/pipe_created, windows/process_creation, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: Logon Session Creation, Logon Session Metadata, Network Connection Creation, Process Creation.

### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.
