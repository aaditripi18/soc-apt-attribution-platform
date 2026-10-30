# Configure the SOCAPT lab victim's telemetry (docs/operations/lab-recording-guide.md section 3, ADR-0030).
# Run inside the victim VM as administrator, with the files from data/lab/manifest.json copied to $Staging.
# Writes a verification summary to $Staging\setup-result.json; stops on the first failed check.

param([string]$Staging = "C:\lab")

$ErrorActionPreference = "Stop"
$result = [ordered]@{ started_utc = (Get-Date).ToUniversalTime().ToString("o") }

function Assert-Hash($path, $expected) {
    $got = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLower()
    if ($got -ne $expected) { throw "hash mismatch for ${path}: $got" }
}

# The same files and hashes as data/lab/manifest.json
Assert-Hash "$Staging\Sysmon.zip" "00ecf1b46aec99299d3ae0bca79dc621458bd014b20b509d7c5c8e8c8611aa54"
Assert-Hash "$Staging\sysmon.xml" "73277a432baf2211e56b54cfaecca6974da4b82c9c0c5e46078e5c1c21435aaa"
Assert-Hash "$Staging\winlogbeat-8.17.0-windows-x86_64.zip" "60a47c74366b8969f114dcd93177873ef6cac71b5826af00175ca25ce9427033"

# --- Sysmon: install only if Microsoft's signature is valid ---
Expand-Archive -Force "$Staging\Sysmon.zip" "$Staging\sysmon"
$sig = Get-AuthenticodeSignature "$Staging\sysmon\Sysmon64.exe"
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Microsoft Corporation") {
    throw "Sysmon64.exe signature not valid: $($sig.Status) $($sig.SignerCertificate.Subject)"
}
& "$Staging\sysmon\Sysmon64.exe" -accepteula -i "$Staging\sysmon.xml" | Out-Null
$result.sysmon_version = (Get-Item "$Staging\sysmon\Sysmon64.exe").VersionInfo.FileVersion
$result.sysmon_signer = $sig.SignerCertificate.Subject

# --- Windows Security auditing: subcategories, forced over legacy categories ---
New-ItemProperty -Force -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name SCENoApplyLegacyAuditPolicy -Value 1 -PropertyType DWord | Out-Null
$audit = @(
    "Process Creation", "Process Termination",
    "Logon", "Logoff", "Special Logon", "Other Logon/Logoff Events",
    "Credential Validation", "Kerberos Authentication Service", "Kerberos Service Ticket Operations",
    "Security System Extension",          # 4697 service installed (CosmicDuke rule, ADR-0030 R1)
    "Other Object Access Events",         # 4698-4702 scheduled tasks
    "File Share", "Detailed File Share",
    "User Account Management", "Security Group Management",
    "Sensitive Privilege Use", "Audit Policy Change"
)
foreach ($sub in $audit) {
    auditpol /set /subcategory:"$sub" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $sub" }
}
New-Item -Force -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" | Out-Null
New-ItemProperty -Force -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord | Out-Null
$result.audit_subcategories = $audit

# --- PowerShell module (4103) and script-block (4104) logging ---
$ps = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
New-Item -Force -Path "$ps\ScriptBlockLogging" | Out-Null
New-ItemProperty -Force -Path "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord | Out-Null
New-Item -Force -Path "$ps\ModuleLogging\ModuleNames" | Out-Null
New-ItemProperty -Force -Path "$ps\ModuleLogging" -Name EnableModuleLogging -Value 1 -PropertyType DWord | Out-Null
New-ItemProperty -Force -Path "$ps\ModuleLogging\ModuleNames" -Name "*" -Value "*" -PropertyType String | Out-Null

# --- Event log sizes, so a run is not overwritten ---
wevtutil sl Security /ms:1073741824
wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:1073741824
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:536870912
wevtutil sl System /ms:268435456

# --- Winlogbeat 8.17 as a service, file output only ---
$wlb = "C:\Program Files\Winlogbeat"
Expand-Archive -Force "$Staging\winlogbeat-8.17.0-windows-x86_64.zip" "$Staging\wlb"
if (Test-Path $wlb) { Remove-Item -Recurse -Force $wlb }
Move-Item "$Staging\wlb\winlogbeat-8.17.0-windows-x86_64" $wlb
Copy-Item -Force "$Staging\winlogbeat.yml" "$wlb\winlogbeat.yml"
New-Item -Force -ItemType Directory "C:\ProgramData\socapt-lab\winlogbeat" | Out-Null
& "$wlb\winlogbeat.exe" test config -c "$wlb\winlogbeat.yml" --path.home $wlb
if ($LASTEXITCODE -ne 0) { throw "winlogbeat test config failed" }
& powershell.exe -ExecutionPolicy Bypass -File "$wlb\install-service-winlogbeat.ps1" | Out-Null
Set-Service winlogbeat -StartupType Automatic
Start-Service winlogbeat

# --- Verification ---
Start-Sleep -Seconds 20
$result.sysmon_service = (Get-Service Sysmon64).Status.ToString()
$result.winlogbeat_service = (Get-Service winlogbeat).Status.ToString()
$result.security_system_extension = (auditpol /get /subcategory:"Security System Extension" | Select-String "Security System Extension").ToString().Trim()
$result.process_creation = (auditpol /get /subcategory:"Process Creation" | Select-String "Process Creation").ToString().Trim()
$result.cmdline_in_4688 = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit").ProcessCreationIncludeCmdLine_Enabled
$result.scriptblock_logging = (Get-ItemProperty "$ps\ScriptBlockLogging").EnableScriptBlockLogging
$out = Get-ChildItem "C:\ProgramData\socapt-lab\winlogbeat" -Filter "winlogbeat*" -ErrorAction SilentlyContinue
$result.winlogbeat_output_files = @($out | ForEach-Object { "$($_.Name) $($_.Length)" })
$result.finished_utc = (Get-Date).ToUniversalTime().ToString("o")
$result | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 "$Staging\setup-result.json"
$result | ConvertTo-Json -Depth 4
