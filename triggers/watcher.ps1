<#
watcher.ps1 — near-real-time Event Log trigger watcher.
Polls the configured logs every IntervalSeconds and, on a match, invokes:
    python cli.py diagnose --trigger <name> --source eventlog
Polling is used instead of a WMI event subscription so that no extra
privileges are required (least-privilege posture). Read-only.
#>
param(
  [Parameter(Mandatory = $true)][string]$TriggersJson,
  [int]$IntervalSeconds = 5,
  [int]$MaxEventsPerLog = 100,
  [string]$PythonExe = "python",
  [string]$CliScript = "",
  [switch]$OneShot
)
$ErrorActionPreference = "Stop"

if (-not $CliScript) { $CliScript = Join-Path $PSScriptRoot "..\cli.py" }
$CliScript = (Resolve-Path $CliScript).Path
if (-not (Test-Path $PythonExe)) {
  $resolved = Get-Command $PythonExe -ErrorAction SilentlyContinue
  if ($resolved) { $PythonExe = $resolved.Source } else { Write-Host "Python not found: $PythonExe"; exit 1 }
}

$levelNumbers = @{ Critical = 1; Error = 2; Warning = 3; Information = 4 }

$triggers = Get-Content -Raw -LiteralPath $TriggersJson | ConvertFrom-Json
$evtTriggers = @($triggers.triggers | Where-Object { $_.source -eq 'EventLog' })
if ($evtTriggers.Count -eq 0) { Write-Host "No EventLog triggers found."; exit 0 }
$logNames = @($evtTriggers | ForEach-Object { $_.log_name } | Where-Object { $_ } | Sort-Object -Unique)
$levelFilter = @($evtTriggers | ForEach-Object { $levelNumbers[[string]$_.level] } | Where-Object { $_ } | Sort-Object -Unique)

function Test-TriggerMatch {
  param($Trigger, $Event)
  $lv = $levelNumbers[[string]$Trigger.level]
  if ($lv -and [int]$Event.Level -gt $lv) { return $false }
  if ($Trigger.log_name -and $Trigger.log_name -ne [string]$Event.LogName) { return $false }
  $ids = @($Trigger.event_ids | ForEach-Object { [int]$_ })
  if ($ids.Count -gt 0 -and $ids -notcontains [int]$Event.Id) { return $false }
  return $true
}

function Invoke-CliDiagnose {
  param([string]$TriggerName)
  $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
  Write-Host "[$stamp] trigger matched: $TriggerName -> running diagnose"
  & $PythonExe $CliScript diagnose --trigger $TriggerName --source eventlog
  if ($LASTEXITCODE -eq 0) {
    Write-Host "[$stamp] diagnose completed for $TriggerName"
  } else {
    Write-Host "[$stamp] diagnose FAILED (exit $LASTEXITCODE) for $TriggerName"
  }
}

$cursors = @{}
foreach ($log in $logNames) {
  try {
    $latest = Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop
    $cursors[$log] = [int64]$latest.RecordId
  } catch {
    $cursors[$log] = [int64]0
  }
}

Write-Host "Watcher started. Logs: $($logNames -join ', ') | interval: ${IntervalSeconds}s | one-shot: $OneShot"

do {
  foreach ($log in $logNames) {
    $cursor = [int64]$cursors[$log]
    try {
      $events = Get-WinEvent -FilterHashtable @{ LogName = $log; Level = $levelFilter } -MaxEvents $MaxEventsPerLog -ErrorAction Stop
    } catch {
      continue
    }
    if ($events) {
      $maxRecord = $events | ForEach-Object { [int64]$_.RecordId } | Measure-Object -Maximum
      $cursors[$log] = $maxRecord.Maximum
    }
    foreach ($ev in $events) {
      if ([int64]$ev.RecordId -le $cursor) { continue }
      foreach ($t in $evtTriggers) {
        if ((Test-TriggerMatch -Trigger $t -Event $ev) -and $t.log_name -eq $log) {
          Invoke-CliDiagnose -TriggerName ([string]$t.name)
        }
      }
    }
  }
  if (-not $OneShot) { Start-Sleep -Seconds $IntervalSeconds }
} while (-not $OneShot)

Write-Host "Watcher pass complete."
