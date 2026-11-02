# Attribution report — r1-apt29.zip

_Generated from the persisted read model by `attribution_platform.investigation.dossier` (dossier/6). Every statement below is a fact derived from the stored evidence._

## Provenance

- Investigation `investigation::ca5e1e67b6fb93bfb0f011e76eb1fbcea49402174ecaccb1b3c529a027cb8c89`
- Source `r1-apt29.zip` (SHA-256 `1fdca4b102cf88b910ed86a3f8304baf267a3b85154c557439eb305b873e159a`)
- ATT&CK `enterprise-attack-19.2`; detection pack `c2ea6bc426990c4a7dd63b17aed3bafc7e7fbd74367f15617d1d8d02225dfac8`
- Methods: contextual_correlation 1.2, investigation 1.10, process_identity 1.1, sequence_engine 1.1, structural_correlation 1.8
- 33 Evidence item(s): 22 in 3 unit(s); 11 low-level item(s) in no unit (no structural link to core Evidence).

## Attribution assessment

**Evidence specific to APT29 was observed: 1 match of 1 rule written from published reporting on that Group's own tooling. This points to APT29 and is a lead to verify — not a calibrated conclusion, and anyone who has the same tooling or copies its artefacts would produce it too.**

- Technique overlap does not single out an actor here (the counts below); the Group is named only because an artefact specific to it matched.
- 115 ATT&CK Groups and Campaigns (93 Groups, 22 Campaigns) have at least one of the 4 observed techniques in their recorded profile.
- 19 of them have at least half (2 of 4); none has all of them.
- 4 of the 4 observed techniques are recorded for more than one Group or Campaign.
- Actor-specific evidence — **APT29** (G0016), unit `corr-group::fe526cc765ed02b1b82ee3bc54c74716465f15f9918e678a3980f8fa1dd16bbd`: rule sigma-actor:cb062102-587e-4414-8efa-dbe3c7bf19c6:000 vr2026-07-01 (sigma-actor:cb062102-587e-4414-8efa-dbe3c7bf19c6) matched: event.dataset equals 'system.security'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); event.code equals '4697'; service.name equals 'javamtsup' (case-insensitive) (maps to G0016: Sigma rule cb062102-587e-4414-8efa-dbe3c7bf19c6 'CosmicDuke Service Installation' (author: Florian Roth (Nextron Systems), Daniil Yugoslavskiy, oscd.community (update)) tag attack.g0016; accepted by the actor review (directory\_software): The service name javamtsup is the persistence artefact ATT&CK itself records for CosmicDuke, malware of APT29's own toolset; the rule has no other branch.)

What this assessment does not establish:

- Every unit of the investigation is pooled, which treats the source as one intrusion. If it holds unrelated activity, read the units separately.
- A Group's ATT&CK profile is what has been publicly reported about it, not everything it does; absence from a profile is not evidence of absence.
- Only techniques the pinned detection content can observe on this telemetry can appear (see Detection Coverage).

## Unit 1

`corr-group::61e3ee2902df417ec1581aed786c34634b072a4084b0f21f77187cf5ea0b24c6`

### 1. What was observed

- 2 observation(s) from 2026-11-02T08:50:00.656000+00:00 to 2026-11-02T08:50:00.687000+00:00 on `socapt-victim`.
- 2 behavioural step(s), joined by 3 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

1 core and 2 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T08:50:00.656000+00:00 | T1033 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\cmd.exe`; command `C:\Windows\System32\cmd.exe cmd /c "mkdir C:\Users\Public\SysinternalsSuite 2>nul & echo made"` |
| 2026-11-02T08:50:00.656000+00:00 | T1087.001 | low-level (context); declared by the rule, not established | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\cmd.exe`; command `C:\Windows\System32\cmd.exe cmd /c "mkdir C:\Users\Public\SysinternalsSuite 2>nul & echo made"` |
| 2026-11-02T08:50:00.687000+00:00 | T1059 | core | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\cmd.exe` |

### 3. ATT&CK techniques supported — and why

- **T1059 Command and Scripting Interpreter** — 1 Evidence item(s); used by 17 of 176 active ATT&CK Groups (10%; the rarer a technique, the more it separates candidates).
  - rule sigma:1277f594-a7d1-4f28-a2d3-73af5cbeab43:003 vr2026-07-01 (sigma:1277f594-a7d1-4f28-a2d3-73af5cbeab43) matched: event.category has\_element 'file'; event.type has\_element 'creation'; event.action equals 'file\_create'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); process.executable endswith '\\\\cmd.exe' (case-insensitive); file.path startswith 'C:\\\\Users\\\\Public\\\\' (case-insensitive) (maps to T1059: Sigma rule 1277f594-a7d1-4f28-a2d3-73af5cbeab43 'Windows Shell/Scripting Application File Write to Suspicious Folder' (author: Florian Roth (Nextron Systems)) tag attack.t1059)

### 4. Actors consistent with the evidence

21 candidate(s) — every ATT&CK Group or Campaign whose recorded profile includes at least one observed technique. Listed **alphabetically**; the count is how many of the 1 observed technique(s) the profile includes — a fact, not a score.

- G0073 APT19 — 1 of 1
- G0050 APT32 — 1 of 1
- G0067 APT37 — 1 of 1
- G0087 APT39 — 1 of 1
- C0046 ArcaneDoor — 1 of 1
- C0029 Cutting Edge — 1 of 1
- G0035 Dragonfly — 1 of 1
- G0053 FIN5 — 1 of 1
- G0037 FIN6 — 1 of 1
- G0046 FIN7 — 1 of 1
- C0053 FLORAHOX Activity — 1 of 1
- G0117 Fox Kitten — 1 of 1
- G0004 Ke3chang — 1 of 1
- G0129 Mustang Panda — 1 of 1
- G0049 OilRig — 1 of 1
- C0005 Operation Spalax — 1 of 1
- G1031 Saint Bear — 1 of 1
- G0038 Stealth Falcon — 1 of 1
- G0107 Whitefly — 1 of 1
- G0124 Windigo — 1 of 1
- G1035 Winter Vivern — 1 of 1

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- Low-level Evidence is context: it joins the unit but adds no technique to the comparison.
- For comparison, the same evidence fits "no known Group" with a support of 0.087 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

- **T1005 Data from Local System** — 11 of 21 candidates use T1005: observing it is consistent with those 11; finding it adequately absent contradicts them — either answer sets 10 candidate(s) apart; this platform detects it (aws/cloudtrail, linux/process_creation, m365/audit, windows/image_load, windows/pipe_created, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Command Execution, File Access, File Creation, Process Creation.
- **T1033 System Owner/User Discovery** — 10 of 21 candidates use T1033: observing it is consistent with those 10; finding it adequately absent contradicts them — either answer sets 10 candidate(s) apart; this platform detects it (aws/cloudtrail, linux/auditd, linux/process_creation, windows/image_load, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Command Execution, OS API Execution, Process Creation.
- **T1053.005 Scheduled Task** — 11 of 21 candidates use T1053.005: observing it is consistent with those 11; finding it adequately absent contradicts them — either answer sets 10 candidate(s) apart; this platform detects it (windows/create_stream_hash, windows/dns_query, windows/file_event, windows/image_load, windows/network_connection, windows/pipe_connected, windows/pipe_created, windows/process_creation, windows/ps_script, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: File Creation, Process Creation, Scheduled Job Creation, Scheduled Job Modification, Windows Registry Key Modification.
- **T1059.003 Windows Command Shell** — 11 of 21 candidates use T1059.003: observing it is consistent with those 11; finding it adequately absent contradicts them — either answer sets 10 candidate(s) apart; this platform detects it (aws/cloudtrail, windows/dns_query, windows/file_event, windows/image_load, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Module Load, Process Creation, Script Execution.
- **T1071.001 Web Protocols** — 10 of 21 candidates use T1071.001: observing it is consistent with those 10; finding it adequately absent contradicts them — either answer sets 10 candidate(s) apart; this platform detects it (linux/process_creation, windows/dns_query, windows/image_load, windows/process_creation, windows/ps_script, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: Command Execution, Network Connection Creation, Network Traffic Content, Network Traffic Flow, Process Creation.

### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.


## Unit 2

`corr-group::f1bd17390b512cb75090d2c4fe036f3d7536cde9bbd0090fd9b24e294639aee2`

### 1. What was observed

- 1 observation(s) from 2026-11-02T08:50:01.163000+00:00 to 2026-11-02T08:50:01.163000+00:00 on `socapt-victim`.
- 1 behavioural step(s), joined by 0 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

1 core and 0 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T08:50:01.163000+00:00 | T1204 | core | host `socapt-victim`; user `labadmin`; process `C:\WINDOWS\System32\VBoxService.exe` |

### 3. ATT&CK techniques supported — and why

- **T1204 User Execution** — 1 Evidence item(s); used by 2 of 176 active ATT&CK Groups (1%; the rarer a technique, the more it separates candidates).
  - rule sigma:b447f7de-1e53-4cbf-bfb4-f1f6d0b04e4e:002 vr2026-07-01 (sigma:b447f7de-1e53-4cbf-bfb4-f1f6d0b04e4e) matched: event.category has\_element 'file'; event.type has\_element 'creation'; event.action equals 'file\_create'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); file.path contains ':\\\\Users\\\\Public\\\\' (case-insensitive); file.path endswith '.exe' (case-insensitive) (maps to T1204: Sigma rule b447f7de-1e53-4cbf-bfb4-f1f6d0b04e4e 'Suspicious Binaries and Scripts in Public Folder' (author: The DFIR Report) tag attack.t1204)

### 4. Actors consistent with the evidence

3 candidate(s) — every ATT&CK Group or Campaign whose recorded profile includes at least one observed technique. Listed **alphabetically**; the count is how many of the 1 observed technique(s) the profile includes — a fact, not a score.

- G1004 LAPSUS$ — 1 of 1
- G1015 Scattered Spider — 1 of 1
- C0037 Water Curupira Pikabot Distribution — 1 of 1

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- All Evidence here is core detection content.
- For comparison, the same evidence fits "no known Group" with a support of 0.011 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

- **T1003.003 NTDS** — 2 of 3 candidates use T1003.003: observing it is consistent with those 2; finding it adequately absent contradicts them — either answer sets 1 candidate(s) apart; this platform detects it (windows/create_stream_hash, windows/file_event, windows/image_load, windows/pipe_connected, windows/pipe_created, windows/process_creation, windows/ps_module, windows/ps_script, windows/security, zeek/smb_files).
  - ATT&CK data components: File Creation, File Modification, Process Creation, Volume Creation.
- **T1003.006 DCSync** — 1 of 3 candidates use T1003.006: observing it is consistent with those 1; finding it adequately absent contradicts them — either answer sets 1 candidate(s) apart; this platform detects it (windows/process_creation, windows/ps_script, windows/security, windows/system).
  - ATT&CK data components: Active Directory Object Access, Active Directory Object Deletion, Network Traffic Content.
- **T1005 Data from Local System** — 1 of 3 candidates use T1005: observing it is consistent with those 1; finding it adequately absent contradicts them — either answer sets 1 candidate(s) apart; this platform detects it (aws/cloudtrail, linux/process_creation, m365/audit, windows/image_load, windows/pipe_created, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Command Execution, File Access, File Creation, Process Creation.
- **T1006 Direct Volume Access** — 1 of 3 candidates use T1006: observing it is consistent with those 1; finding it adequately absent contradicts them — either answer sets 1 candidate(s) apart; this platform detects it (windows/image_load, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Command Execution, Process Access, Process Creation.
- **T1016 System Network Configuration Discovery** — 1 of 3 candidates use T1016: observing it is consistent with those 1; finding it adequately absent contradicts them — either answer sets 1 candidate(s) apart; this platform detects it (linux/process_creation, windows/dns_query, windows/image_load, windows/network_connection, windows/process_creation, windows/security).
  - ATT&CK data components: Command Execution, Process Creation.

### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.


## Unit 3

`corr-group::fe526cc765ed02b1b82ee3bc54c74716465f15f9918e678a3980f8fa1dd16bbd`

### 1. What was observed

- 7 observation(s) from 2026-11-02T08:52:59.307000+00:00 to 2026-11-02T08:54:08.593000+00:00 on `socapt-victim`.
- 7 behavioural step(s), joined by 52 structural link(s) (same process, lineage, injection, same audit event — never a shared host or user alone).

### 2. Evidence extracted

15 core and 3 low-level Evidence item(s). Each is one detection rule matching one observation:

| Time (UTC) | Technique | Tier | Observed |
|---|---|---|---|
| 2026-11-02T08:52:59.307000+00:00 | T1202 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\conhost.exe`; command `\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1` |
| 2026-11-02T08:53:02.628000+00:00 | T1059.001 | low-level (context) | host `socapt-victim`; user `labadmin`; process `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 2026-11-02T08:54:07.808000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.365000+00:00 | T1059 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.365000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.365000+00:00 | T1106 | core; declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.365000+00:00 | T1059 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.365000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.365000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1059 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1106 | core; declared by the rule, not established | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1059 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1059.001 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1033 | low-level (context) | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.366000+00:00 | T1552.004 | core | host `socapt-victim`; user `S-1-5-21-506754123-2564001291-2866596067-1000` |
| 2026-11-02T08:54:08.593000+00:00 | G0016 | core | host `socapt-victim`; user `labadmin`; source `system.security` |

### 3. ATT&CK techniques supported — and why

- **T1552.004 Private Keys** — 1 Evidence item(s); used by 7 of 176 active ATT&CK Groups (4%; the rarer a technique, the more it separates candidates).
  - rule sigma:aa7a3fce-bef5-4311-9cc1-5f04bb8c308c:000 vr2026-07-01 (sigma:aa7a3fce-bef5-4311-9cc1-5f04bb8c308c) matched: event.category has\_element 'process'; event.type has\_element 'info'; event.action equals 'powershell\_script\_block'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); powershell.script\_block\_text contains 'Export-PfxCertificate' (case-insensitive); powershell.script\_block\_text not contains 'CmdletsToExport = @(' (case-insensitive) (maps to T1552.004: Sigma rule aa7a3fce-bef5-4311-9cc1-5f04bb8c308c 'Certificate Exported Via PowerShell - ScriptBlock' (author: Florian Roth (Nextron Systems)) tag attack.t1552.004)
- **T1059 Command and Scripting Interpreter** — 4 Evidence item(s); used by 17 of 176 active ATT&CK Groups (10%; the rarer a technique, the more it separates candidates).
  - rule elastic:2553a9af-52a4-4a05-bb03-85b2a479a0a0:powershell:4104:000 v0@195f15c0bac8 (elastic:2553a9af-52a4-4a05-bb03-85b2a479a0a0) matched: event.category has\_element 'process'; event.action equals 'powershell\_script\_block'; elastic\_powershell.powershell.file.script\_block\_text contains ' mattifestation , josephbialek , harmj0y , ukstufus , securethisshit , matthew graeber , secabstraction , mgeeky , oddvarmoe , am0nsec , obscuresec , sixdub , darkoperator , funoverip , rvrsh3ll , kevin\_robertson , dafthack , r4wd3r , danielhbohannon , onelogicalmyth , cobbr\_io , xorrior , petrmedonos , citronneur , eladshamir , rastamouse , enigma0x3 , fuzzysec , 424f424f , jaredhaight , fullmetalcache , hubbl3 , curi0usjack , cx01n , itm4n , nurfed1 , cfalta , scott sutherland , \_nullbind , \_tmenochet , jaredcatkinson , christruncer , monoxgas , therealwover , splinter\_code , samratashok , leechristensen , nikhil\_mitt '; elastic\_powershell.powershell.file.script\_block\_text not contains ' get-uefidatabasesigner , posh-ssh ' (maps to T1059: Elastic rule 2553a9af-52a4-4a05-bb03-85b2a479a0a0 'Potential PowerShell HackTool Script by Author' (author: Elastic) threat mapping T1059) (matched 2 times)
  - rule elastic:56f2e9b5-4803-4e44-a0a4-a52dc79d57fe:powershell:4104:000 v0@195f15c0bac8 (elastic:56f2e9b5-4803-4e44-a0a4-a52dc79d57fe) matched: event.category has\_element 'process'; event.action equals 'powershell\_script\_block'; elastic\_powershell.powershell.file.script\_block\_text contains ' new-inmemorymodule , add-win32type , reflection typeattributes , reflection emit opcodes , reflection emit customattributebuilder , runtime interopservices dllimportattribute '; elastic\_powershell.user.id not equals 'S-1-5-18' (maps to T1059: Elastic rule 56f2e9b5-4803-4e44-a0a4-a52dc79d57fe 'PowerShell PSReflect Script' (author: Elastic) threat mapping T1059) (matched 2 times)
- **T1059.001 PowerShell** — 7 Evidence item(s); used by 85 of 176 active ATT&CK Groups (48%; the rarer a technique, the more it separates candidates).
  - rule elastic:2553a9af-52a4-4a05-bb03-85b2a479a0a0:powershell:4104:000 v0@195f15c0bac8 (elastic:2553a9af-52a4-4a05-bb03-85b2a479a0a0) matched: event.category has\_element 'process'; event.action equals 'powershell\_script\_block'; elastic\_powershell.powershell.file.script\_block\_text contains ' mattifestation , josephbialek , harmj0y , ukstufus , securethisshit , matthew graeber , secabstraction , mgeeky , oddvarmoe , am0nsec , obscuresec , sixdub , darkoperator , funoverip , rvrsh3ll , kevin\_robertson , dafthack , r4wd3r , danielhbohannon , onelogicalmyth , cobbr\_io , xorrior , petrmedonos , citronneur , eladshamir , rastamouse , enigma0x3 , fuzzysec , 424f424f , jaredhaight , fullmetalcache , hubbl3 , curi0usjack , cx01n , itm4n , nurfed1 , cfalta , scott sutherland , \_nullbind , \_tmenochet , jaredcatkinson , christruncer , monoxgas , therealwover , splinter\_code , samratashok , leechristensen , nikhil\_mitt '; elastic\_powershell.powershell.file.script\_block\_text not contains ' get-uefidatabasesigner , posh-ssh ' (maps to T1059.001: Elastic rule 2553a9af-52a4-4a05-bb03-85b2a479a0a0 'Potential PowerShell HackTool Script by Author' (author: Elastic) threat mapping T1059.001) (matched 2 times)
  - rule elastic:56f2e9b5-4803-4e44-a0a4-a52dc79d57fe:powershell:4104:000 v0@195f15c0bac8 (elastic:56f2e9b5-4803-4e44-a0a4-a52dc79d57fe) matched: event.category has\_element 'process'; event.action equals 'powershell\_script\_block'; elastic\_powershell.powershell.file.script\_block\_text contains ' new-inmemorymodule , add-win32type , reflection typeattributes , reflection emit opcodes , reflection emit customattributebuilder , runtime interopservices dllimportattribute '; elastic\_powershell.user.id not equals 'S-1-5-18' (maps to T1059.001: Elastic rule 56f2e9b5-4803-4e44-a0a4-a52dc79d57fe 'PowerShell PSReflect Script' (author: Elastic) threat mapping T1059.001) (matched 2 times)
  - rule sigma:1f49f2ab-26bc-48b3-96cc-dcffbc93eadf:003 vr2026-07-01 (sigma:1f49f2ab-26bc-48b3-96cc-dcffbc93eadf) matched: event.category has\_element 'process'; event.type has\_element 'info'; event.action equals 'powershell\_script\_block'; host.os\_type not equals 'linux'; host.os\_type not equals 'macos'; cloud.account\_id not exists (field absent); observer.product not exists (field absent); powershell.script\_block\_text contains 'System.Reflection.AssemblyName' (case-insensitive) (maps to T1059.001: Sigma rule 1f49f2ab-26bc-48b3-96cc-dcffbc93eadf 'Potential Suspicious PowerShell Keywords' (author: Florian Roth (Nextron Systems), Perez Diego (@darkquassar), Tuan Le (NCSGroup)) tag attack.t1059.001)
  - … and 2 more rule(s) for the same technique.

### 4. Actors consistent with the evidence

113 candidate(s) — every ATT&CK Group or Campaign whose recorded profile includes at least one observed technique. Listed **alphabetically**; the count is how many of the 3 observed technique(s) the profile includes — a fact, not a score.

- C0025 2016 Ukraine Electric Power Attack — 1 of 3
- C0034 2022 Ukraine Electric Power Attack — 1 of 3
- G1024 Akira — 1 of 3
- G0099 APT-C-36 — 1 of 3
- G0073 APT19 — 2 of 3
- G0007 APT28 — 1 of 3
- C0051 APT28 Nearest Neighbor Campaign — 1 of 3
- G0016 APT29 — 1 of 3
- G0022 APT3 — 1 of 3
- G0050 APT32 — 2 of 3
- G0064 APT33 — 1 of 3
- G0067 APT37 — 1 of 3
- G0082 APT38 — 1 of 3
- G0087 APT39 — 2 of 3
- G0096 APT41 — 1 of 3
- G1044 APT42 — 1 of 3
- G1023 APT5 — 1 of 3
- G0143 Aquatic Panda — 1 of 3
- C0046 ArcaneDoor — 1 of 3
- G1043 BlackByte — 1 of 3
- G0108 Blue Mockingbird — 1 of 3
- G0060 BRONZE BUTLER — 1 of 3
- C0018 C0018 — 1 of 3
- C0021 C0021 — 1 of 3
- C0032 C0032 — 1 of 3
- … 88 more (full list in the API).

### 5. How strong is this — and what remains uncertain

- The candidates above are those whose public ATT&CK profile contains an observed technique. Their behavioural overlap is on the investigation's Attribution view; a group is identified only on evidence specific to it.
- Low-level Evidence is context: it joins the unit but adds no technique to the comparison.
- For comparison, the same evidence fits "no known Group" with a support of 0.115 (0 to 1; a reference point, not a likelihood).

### 6. What additional evidence would help

- **T1053.005 Scheduled Task** — 56 of 113 candidates use T1053.005: observing it is consistent with those 56; finding it adequately absent contradicts them — either answer sets 56 candidate(s) apart; this platform detects it (windows/create_stream_hash, windows/dns_query, windows/file_event, windows/image_load, windows/network_connection, windows/pipe_connected, windows/pipe_created, windows/process_creation, windows/ps_script, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: File Creation, Process Creation, Scheduled Job Creation, Scheduled Job Modification, Windows Registry Key Modification.
- **T1204.002 Malicious File** — 57 of 113 candidates use T1204.002: observing it is consistent with those 57; finding it adequately absent contradicts them — either answer sets 56 candidate(s) apart; this platform detects it (m365/audit, windows/file_event, windows/image_load, windows/pipe_created, windows/process_access, windows/process_creation, windows/registry_add_delete, windows/registry_set, windows/security).
  - ATT&CK data components: File Creation, File Metadata, Process Creation.
- **T1036.005 Match Legitimate Resource Name or Location** — 52 of 113 candidates use T1036.005: observing it is consistent with those 52; finding it adequately absent contradicts them — either answer sets 52 candidate(s) apart; this platform detects it (kubernetes/application, windows/file_event, windows/image_load, windows/process_creation, windows/security).
  - ATT&CK data components: File Access, File Creation, File Metadata, Image Metadata, Module Load, Process Creation, Process Metadata, Process Modification, Scheduled Job Creation, Service Metadata.
- **T1566.001 Spearphishing Attachment** — 52 of 113 candidates use T1566.001: observing it is consistent with those 52; finding it adequately absent contradicts them — either answer sets 52 candidate(s) apart; this platform detects it (m365/audit, macos/process_creation, windows/file_event, windows/image_load, windows/pipe_created, windows/process_creation, windows/registry_event, windows/security).
  - ATT&CK data components: Application Log Content, File Creation, Network Connection Creation, Network Traffic Flow, Process Creation.
- **T1059.003 Windows Command Shell** — 62 of 113 candidates use T1059.003: observing it is consistent with those 62; finding it adequately absent contradicts them — either answer sets 51 candidate(s) apart; this platform detects it (aws/cloudtrail, windows/dns_query, windows/file_event, windows/image_load, windows/process_creation, windows/ps_script, windows/security).
  - ATT&CK data components: Module Load, Process Creation, Script Execution.

### 7. Indicator context (advisories — not part of attribution)

No observed value matches a pinned advisory indicator.
