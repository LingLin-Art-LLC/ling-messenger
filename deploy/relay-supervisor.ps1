# relay-supervisor.ps1 — keeps the Ling Messenger relay running.
#
#   * starts `ling run ling/relay.ling` and restarts it whenever it exits, with a growing delay if it keeps dying
#   * watchdog: if the process is alive but TCP <port> has stopped listening, it is killed and restarted
#   * logs: <data>\logs\relay-YYYYMMDD.log (the relay's own output) and <data>\logs\crashes.log (one line per
#     exit/hang/restart, with the exit code and how long it ran); logs older than 14 days are deleted
#   * one supervisor at a time (a named mutex), so a second start is a no-op
#
# Normally started by the scheduled task from install-relay-windows.ps1; it can also be run by hand.

param(
    [string]$RepoDir = (Split-Path -Parent $PSScriptRoot),
    [string]$Ling = "$env:USERPROFILE\.cargo\bin\ling.exe",
    [string]$DataDir = "",
    [int]$Port = 4848,
    [int]$KeepDays = 14
)

$ErrorActionPreference = 'Stop'
if (-not $DataDir) { $DataDir = Join-Path $RepoDir 'relay-data' }
$LogDir = Join-Path $DataDir 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$CrashLog = Join-Path $LogDir 'crashes.log'

function Note([string]$msg) {
    $line = "{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $msg
    Add-Content -Path $CrashLog -Value $line
}

if (-not (Test-Path $Ling)) { Note "FATAL ling not found at $Ling"; exit 2 }
if (-not (Test-Path (Join-Path $RepoDir 'ling\relay.ling'))) { Note "FATAL ling\relay.ling not found under $RepoDir"; exit 2 }

$mutex = New-Object System.Threading.Mutex($false, 'Global\LingMessengerRelaySupervisor')
if (-not $mutex.WaitOne(0)) { exit 0 }

function Listening { return [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) }

Note "supervisor started (pid $PID), repo=$RepoDir data=$DataDir port=$Port"

# a relay left over from a previous supervisor (the task was stopped, the machine woke oddly) would hold the port
Get-CimInstance Win32_Process -Filter "Name='ling.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'relay\.ling' -and $_.CommandLine -like "*$DataDir*" } |
    ForEach-Object { Note "stopping stale relay pid $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

$delay = 0
try {
    while ($true) {
        Get-ChildItem $LogDir -Filter 'relay-*.log*' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$KeepDays) } | Remove-Item -Force -ErrorAction SilentlyContinue

        $stamp = Get-Date -Format 'yyyyMMdd'
        $out = Join-Path $LogDir "relay-$stamp.log"
        $err = Join-Path $LogDir "relay-$stamp.err.log"
        $started = Get-Date
        $p = Start-Process -FilePath $Ling `
            -ArgumentList @('run', 'ling/relay.ling', '--data-dir', $DataDir, '--listen', "0.0.0.0:$Port") `
            -WorkingDirectory $RepoDir -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput $out -RedirectStandardError $err
        $null = $p.Handle   # keep the handle so ExitCode is readable after the process dies
        Note "relay started (pid $($p.Id))"

        $misses = 0
        $hung = $false
        while (-not $p.WaitForExit(30000)) {
            if (((Get-Date) - $started).TotalSeconds -lt 60) { continue }   # give it time to bind
            if (Listening) { $misses = 0 } else { $misses++ }
            if ($misses -ge 3) {
                Note "HUNG pid $($p.Id): alive but nothing listening on $Port for $($misses * 30)s; killing"
                $hung = $true
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                $null = $p.WaitForExit(10000)
                break
            }
        }

        $ran = [int]((Get-Date) - $started).TotalSeconds
        $code = if ($hung) { 'killed (hung)' } else { $p.ExitCode }
        $tail = ''
        if (Test-Path $err) { $tail = (Get-Content $err -Tail 5 -ErrorAction SilentlyContinue) -join ' | ' }
        Note "relay exited: code=$code after ${ran}s. stderr tail: $tail"

        # a run that lasted 2+ minutes was healthy: restart quickly. Rapid crashes back off 5s, 10s, 20s ... 5 min.
        if ($ran -ge 120 -or $delay -eq 0) { $delay = 5 } else { $delay = [Math]::Min($delay * 2, 300) }
        Note "restarting in ${delay}s"
        Start-Sleep -Seconds $delay
    }
}
finally {
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Note "supervisor stopping (pid $PID)"
    $mutex.ReleaseMutex()
}
