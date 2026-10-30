# B1 benign baseline for the SOCAPT lab (ADR-0030 Amendment A): ordinary administration on the victim,
# no emulation tool, no attack technique on purpose. Run inside the victim as the lab administrator.
# Fixed list, run once per recording; each command's start time is written to $Log for the run sheet.

param([string]$Log = "C:\lab\benign-admin.log")

$ErrorActionPreference = "Continue"
$steps = [ordered]@{
    "network configuration"   = { ipconfig /all }
    "current user"            = { whoami }
    "running processes"       = { Get-Process | Sort-Object CPU -Descending | Select-Object -First 20 }
    "services"                = { Get-Service | Where-Object Status -eq Running }
    "system information"      = { systeminfo }
    "local users"             = { Get-LocalUser }
    "local administrators"    = { Get-LocalGroupMember Administrators }
    "disk space"              = { Get-PSDrive -PSProvider FileSystem }
    "recent system errors"    = { Get-WinEvent -LogName System -MaxEvents 20 }
    "scheduled tasks"         = { Get-ScheduledTask | Select-Object -First 20 TaskName, State }
    "installed hotfixes"      = { Get-HotFix }
    "make a working folder"   = { New-Item -Force -ItemType Directory C:\Users\Public\AdminWork }
    "write and copy a report" = { Get-Date | Out-File C:\Users\Public\AdminWork\report.txt; Copy-Item C:\Users\Public\AdminWork\report.txt C:\Users\Public\AdminWork\report-copy.txt }
    "compress the folder"     = { Compress-Archive -Force C:\Users\Public\AdminWork\*.txt C:\Users\Public\AdminWork\reports.zip }
    "open and close notepad"  = { $p = Start-Process notepad -PassThru; Start-Sleep 5; Stop-Process $p.Id }
    "query a registry key"    = { reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName }
    "check time service"      = { w32tm /query /status }
    "list firewall profiles"  = { Get-NetFirewallProfile | Select-Object Name, Enabled }
    "clean up working folder" = { Remove-Item -Recurse -Force C:\Users\Public\AdminWork }
}
foreach ($name in $steps.Keys) {
    "$((Get-Date).ToUniversalTime().ToString('o'))  $name" | Add-Content $Log
    & $steps[$name] | Out-Null
    Start-Sleep -Seconds 10
}
"$((Get-Date).ToUniversalTime().ToString('o'))  done" | Add-Content $Log
