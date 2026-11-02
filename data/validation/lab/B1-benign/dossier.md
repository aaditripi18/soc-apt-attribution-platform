# Attribution report — b1-benign.zip

_Generated from the persisted read model by `attribution_platform.investigation.dossier` (dossier/6). Every statement below is a fact derived from the stored evidence._

## Provenance

- Investigation `investigation::d438444e1c618d26ec776a279715051928e42729a1d174300b3d48a3519fc254`
- Source `b1-benign.zip` (SHA-256 `ca7f3dcb7e24330b1a8d124c8fef4bb36e28f4163c9275b629ab50891fe1b679`)
- ATT&CK `enterprise-attack-19.2`; detection pack `c2ea6bc426990c4a7dd63b17aed3bafc7e7fbd74367f15617d1d8d02225dfac8`
- Methods: contextual_correlation 1.2, investigation 1.10, process_identity 1.1, sequence_engine 1.1, structural_correlation 1.8
- 46 Evidence item(s): 46 in 4 unit(s); 0 low-level item(s) in no unit (no structural link to core Evidence).

## Attribution assessment

**No actor can be singled out from this evidence. Many Groups are consistent with it, and nothing observed is specific to one of them.**

- 96 ATT&CK Groups and Campaigns (75 Groups, 21 Campaigns) have at least one of the 4 observed techniques in their recorded profile.
- 42 of them have at least half (2 of 4); none has all of them.
- 4 of the 4 observed techniques are recorded for more than one Group or Campaign.

What this assessment does not establish:

- Every unit of the investigation is pooled, which treats the source as one intrusion. If it holds unrelated activity, read the units separately.
- A Group's ATT&CK profile is what has been publicly reported about it, not everything it does; absence from a profile is not evidence of absence.
- Only techniques the pinned detection content can observe on this telemetry can appear (see Detection Coverage).

## Unit 1

`corr-group::035ed0139d44d8a9307915dc60262167a835e9ad7a6fee5709162eb61f7285cc`

### 1. What was observed

- 16 observation(s) from 2026-11-02T09:23:35.817000+00:00 to 2026-11-02T09:26:33.014000+00:00 on `socapt-victim`.
- 16 behavioural step(s), joined by 60 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

6 core and 22 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T09:23:35.817000+00:00 | T1059.001 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; command `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\benign-admin.ps1` |
| 2026-11-02T09:23:37.402000+00:00 | T1059.001 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T09:23:37.946000+00:00 | T1059.001 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; command `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File C:\lab\benign-admin.ps1` |
| 2026-11-02T09:23:38.273000+00:00 | T1059.001 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T09:23:38.445000+00:00 | T1560.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1560.002 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1560 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1059 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1059.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1098 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1057 | low-level (context) | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:38.445000+00:00 | T1069.001 | low-level (context) | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:23:49.028000+00:00 | T1033 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\whoami.exe`; command `"C:\WINDOWS\system32\whoami.exe"` |
| 2026-11-02T09:23:49.028000+00:00 | T1087.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\whoami.exe`; command `"C:\WINDOWS\system32\whoami.exe"` |
| 2026-11-02T09:23:59.884000+00:00 | T1057 | low-level (context) | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:24:23.782000+00:00 | T1082 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\systeminfo.exe`; command `"C:\WINDOWS\system32\systeminfo.exe"` |
| 2026-11-02T09:24:43.625000+00:00 | T1098 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:24:52.617000+00:00 | T1069.001 | low-level (context) | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:25:45.264000+00:00 | T1059 | core | host `socapt-victim`; user `labadmin`; process `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T09:25:55.283000+00:00 | T1059 | core | host `socapt-victim`; user `labadmin`; process `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T09:25:55.359000+00:00 | T1059 | core | host `socapt-victim`; user `labadmin`; process `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T09:26:05.385000+00:00 | T1560.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:26:05.385000+00:00 | T1560.002 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:26:05.385000+00:00 | T1560 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:26:05.385000+00:00 | T1059 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:26:05.385000+00:00 | T1059.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T09:26:06.543000+00:00 | T1059 | core | host `socapt-victim`; user `labadmin`; process `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T09:26:33.014000+00:00 | T1082 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\reg.exe`; command `"C:\WINDOWS\system32\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName` |

### 3. ATT&CK techniques supported — and why

- **T1033 System Owner/User Discovery** — 0 Evidence item(s); used by 40 of 176 active ATT&CK Groups (23%; the rarer a technique, the more it separates candidates).
- **T1082 System Information Discovery** — 0 Evidence item(s); used by 58 of 176 active ATT&CK Groups (33%; the rarer a technique, the more it separates candidates).
- **T1059 Command and Scripting Interpreter** — 4 Evidence item(s); used by 17 of 176 active ATT&CK Groups (10%; the rarer a technique, the more it separates candidates).
  - rule sigma:1277f594-a7d1-4f28-a2d3-73af5cbeab43:009 vr2026-07-01 (sigma:1277f594-a7d1-4f28-a2d3-73af5cbeab43) matched: event.category has\_element 'file'; event.type has\_element 'creation'; event.action equals 'file\_create'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); process.executable endswith '\\\\powershell.exe' (case-insensitive); file.path startswith 'C:\\\\Users\\\\Public\\\\' (case-insensitive) (maps to T1059: Sigma rule 1277f594-a7d1-4f28-a2d3-73af5cbeab43 'Windows Shell/Scripting Application File Write to Suspicious Folder' (author: Florian Roth (Nextron Systems)) tag attack.t1059) (matched 4 times)
- **T1098 Account Manipulation** — 2 Evidence item(s); used by 5 of 176 active ATT&CK Groups (3%; the rarer a technique, the more it separates candidates).
  - rule sigma:4fdc44df-bfe9-4fcc-b041-68f5a2d3031c:002 vr2026-07-01 (sigma:4fdc44df-bfe9-4fcc-b041-68f5a2d3031c) matched: event.category has\_element 'process'; event.type has\_element 'info'; event.action equals 'powershell\_script\_block'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); powershell.script\_block\_text contains 'Get-LocalUser' (case-insensitive) (maps to T1098: Sigma rule 4fdc44df-bfe9-4fcc-b041-68f5a2d3031c 'Powershell LocalAccount Manipulation' (author: frack113) tag attack.t1098) (matched 2 times)

### 4. Actors consistent with the evidence

96 candidate(s) — every ATT&CK Group or Campaign whose recorded profile includes at least one observed technique. Listed **alphabetically**; the count is how many of the 4 observed technique(s) the profile includes — a fact, not a score.

- C0025 2016 Ukraine Electric Power Attack — 1 of 4
- G0018 admin@338 — 1 of 4
- C0062 Anthropic AI-orchestrated Campaign — 1 of 4
- G0026 APT18 — 1 of 4
- G0073 APT19 — 3 of 4
- G0022 APT3 — 2 of 4
- G0050 APT32 — 3 of 4
- G0067 APT37 — 3 of 4
- G0082 APT38 — 2 of 4
- G0087 APT39 — 2 of 4
- G0096 APT41 — 2 of 4
- G1044 APT42 — 1 of 4
- G0143 Aquatic Panda — 2 of 4
- C0046 ArcaneDoor — 2 of 4
- G1043 BlackByte — 1 of 4
- G0108 Blue Mockingbird — 1 of 4
- C0017 C0017 — 1 of 4
- C0018 C0018 — 1 of 4
- G0114 Chimera — 1 of 4
- G1052 Contagious Interview — 1 of 4
- G1012 CURIUM — 1 of 4
- C0029 Cutting Edge — 2 of 4
- G1034 Daggerfly — 1 of 4
- G0012 Darkhotel — 1 of 4
- G0035 Dragonfly — 2 of 4
- … 71 more (full list in the API).

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- Low-level Evidence is context: it joins the unit but adds no technique to the comparison.
- For comparison, the same evidence fits "no known Group" with a support of 0.093 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

- **T1016 System Network Configuration Discovery** — 49 of 96 candidates use T1016: observing it is consistent with those 49; finding it adequately absent contradicts them — either answer sets 47 candidate(s) apart; this platform detects it (linux/process_creation, windows/dns_query, windows/image_load, windows/network_connection, windows/process_creation, windows/security).
  - ATT&CK data components: Command Execution, Process Creation.
- **T1036.005 Match Legitimate Resource Name or Location** — 47 of 96 candidates use T1036.005: observing it is consistent with those 47; finding it adequately absent contradicts them — either answer sets 47 candidate(s) apart; this platform detects it (kubernetes/application, windows/file_event, windows/image_load, windows/process_creation, windows/security).
  - ATT&CK data components: File Access, File Creation, File Metadata, Image Metadata, Module Load, Process Creation, Process Metadata, Process Modification, Scheduled Job Creation, Service Metadata.
- **T1083 File and Directory Discovery** — 47 of 96 candidates use T1083: observing it is consistent with those 47; finding it adequately absent contradicts them — either answer sets 47 candidate(s) apart; this platform detects it (linux/auditd, linux/process_creation, macos/process_creation, windows/image_load, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Command Execution, File Access, File Creation, Process Creation.
- **T1071.001 Web Protocols** — 50 of 96 candidates use T1071.001: observing it is consistent with those 50; finding it adequately absent contradicts them — either answer sets 46 candidate(s) apart; this platform detects it (linux/process_creation, windows/dns_query, windows/image_load, windows/process_creation, windows/ps_script, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: Command Execution, Network Connection Creation, Network Traffic Content, Network Traffic Flow, Process Creation.
- **T1204.002 Malicious File** — 46 of 96 candidates use T1204.002: observing it is consistent with those 46; finding it adequately absent contradicts them — either answer sets 46 candidate(s) apart; this platform detects it (m365/audit, windows/file_event, windows/image_load, windows/pipe_created, windows/process_access, windows/process_creation, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: File Creation, File Metadata, Process Creation.

### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.


## Unit 2

`corr-group::616958c0bec9985499458455cb5cc07c86f878529f6d8939150bec6fa1d538d3`

### 1. What was observed

- 1 observation(s) from 2026-11-02T09:21:57.443000+00:00 to 2026-11-02T09:21:57.443000+00:00 on `socapt-victim`.
- 1 behavioural step(s), joined by 16 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

2 core and 4 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T09:21:57.443000+00:00 | T1685.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl System` |
| 2026-11-02T09:21:57.443000+00:00 | T1685.005 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl System` |
| 2026-11-02T09:21:57.443000+00:00 | T1070 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl System` |
| 2026-11-02T09:21:57.443000+00:00 | T1685 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl System` |
| 2026-11-02T09:21:57.443000+00:00 | T1685.001 | core; declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl System` |
| 2026-11-02T09:21:57.443000+00:00 | T1685.005 | core; declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl System` |

### 3. ATT&CK techniques supported — and why

No core Evidence maps to an ATT&CK technique; nothing to attribute.


### 4. Actors consistent with the evidence

No ATT&CK Group or Campaign uses any observed technique.

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- Low-level Evidence is context: it joins the unit but adds no technique to the comparison.
- For comparison, the same evidence fits "no known Group" with a support of 0.000 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

No unobserved technique separates these candidates.


### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.


## Unit 3

`corr-group::6991072f2dd58dbdd0bc392c8ec9874f0bc6dfe559e2e4b12cb37d8ac0b0eae9`

### 1. What was observed

- 1 observation(s) from 2026-11-02T09:21:56.796000+00:00 to 2026-11-02T09:21:56.796000+00:00 on `socapt-victim`.
- 1 behavioural step(s), joined by 16 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

2 core and 4 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T09:21:56.796000+00:00 | T1685.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |
| 2026-11-02T09:21:56.796000+00:00 | T1685.005 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |
| 2026-11-02T09:21:56.796000+00:00 | T1070 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |
| 2026-11-02T09:21:56.796000+00:00 | T1685 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |
| 2026-11-02T09:21:56.796000+00:00 | T1685.001 | core; declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |
| 2026-11-02T09:21:56.796000+00:00 | T1685.005 | core; declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |

### 3. ATT&CK techniques supported — and why

No core Evidence maps to an ATT&CK technique; nothing to attribute.


### 4. Actors consistent with the evidence

No ATT&CK Group or Campaign uses any observed technique.

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- Low-level Evidence is context: it joins the unit but adds no technique to the comparison.
- For comparison, the same evidence fits "no known Group" with a support of 0.000 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

No unobserved technique separates these candidates.


### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.


## Unit 4

`corr-group::a885c8ea0b7d0427300a42df6c3ea52cf58db5a91c6d97420e305a1842bca9c0`

### 1. What was observed

- 1 observation(s) from 2026-11-02T09:21:57.243000+00:00 to 2026-11-02T09:21:57.243000+00:00 on `socapt-victim`.
- 1 behavioural step(s), joined by 16 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

2 core and 4 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T09:21:57.243000+00:00 | T1685.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |
| 2026-11-02T09:21:57.243000+00:00 | T1685.005 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |
| 2026-11-02T09:21:57.243000+00:00 | T1070 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |
| 2026-11-02T09:21:57.243000+00:00 | T1685 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |
| 2026-11-02T09:21:57.243000+00:00 | T1685.001 | core; declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |
| 2026-11-02T09:21:57.243000+00:00 | T1685.005 | core; declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\wevtutil.exe`; command `"C:\WINDOWS\system32\wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |

### 3. ATT&CK techniques supported — and why

No core Evidence maps to an ATT&CK technique; nothing to attribute.


### 4. Actors consistent with the evidence

No ATT&CK Group or Campaign uses any observed technique.

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- Low-level Evidence is context: it joins the unit but adds no technique to the comparison.
- For comparison, the same evidence fits "no known Group" with a support of 0.000 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

No unobserved technique separates these candidates.


### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.
