# install-relay-windows.ps1 — registers the relay supervisor as a scheduled task.
#
#   powershell -ExecutionPolicy Bypass -File deploy\install-relay-windows.ps1            install / update
#   powershell -ExecutionPolicy Bypass -File deploy\install-relay-windows.ps1 -Uninstall  remove
#
# Run from an ELEVATED prompt: the task then starts at BOOT as SYSTEM (no login needed) and the firewall rule
# for the relay port is added. Run un-elevated and it falls back to a per-user task that starts when you log on.
# Either way Task Scheduler also restarts the supervisor if it ever dies; the supervisor restarts the relay.

param(
    [string]$RepoDir = (Split-Path -Parent $PSScriptRoot),
    [string]$Ling = "$env:USERPROFILE\.cargo\bin\ling.exe",
    [int]$Port = 4848,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$Name = 'LingMessengerRelay'
$admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Uninstall) {
    Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
    if ($admin) { Remove-NetFirewallRule -DisplayName "Ling Messenger relay ($Port)" -ErrorAction SilentlyContinue }
    Write-Host "removed task $Name"
    exit 0
}

$script = Join-Path $RepoDir 'deploy\relay-supervisor.ps1'
if (-not (Test-Path $script)) { throw "missing $script" }
if (-not (Test-Path $Ling)) { throw "ling not found at $Ling (pass -Ling <path>)" }
$dataDir = Join-Path $RepoDir 'relay-data'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

$arg = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" -RepoDir `"$RepoDir`" -Ling `"$Ling`" -DataDir `"$dataDir`" -Port $Port"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $RepoDir
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

if ($admin) {
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    if (-not (Get-NetFirewallRule -DisplayName "Ling Messenger relay ($Port)" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "Ling Messenger relay ($Port)" -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Any | Out-Null
    }
    Write-Host "installed: starts at boot as SYSTEM; firewall rule added for TCP $Port"
} else {
    $me = "$env:USERDOMAIN\$env:USERNAME"
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
    $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    Write-Host "installed for ${me}: starts when you log on (NOT at boot)."
    Write-Host "For start-at-boot and the firewall rule, re-run this script from an elevated prompt."
}
Start-ScheduledTask -TaskName $Name
Write-Host "task '$Name' started. Logs: $dataDir\logs  (crashes.log has one line per exit/hang/restart)"
