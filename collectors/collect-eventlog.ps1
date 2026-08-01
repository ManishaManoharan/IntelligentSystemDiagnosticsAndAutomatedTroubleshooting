<#
collect-eventlog.ps1 — pull the last N Critical/Error events from the
System and Application logs, plus optional Windows Update client events.
Read-only. Outputs a single JSON document on stdout.
#>
param(
  [int]$MaxEvents = 50,
  [switch]$IncludeWindowsUpdate
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$result = @{
  source       = 'eventlog'
  captured_at  = (Get-Date).ToString('o')
  commands     = @()
  events       = @()
  windows_update = @()
  errors       = @()
}

$result.commands = @($PSCommandPath + ($PSBoundParameters.GetEnumerator() | ForEach-Object { " -$($_.Key) $($_.Value)" }) -join '')

try {
  $events = Get-WinEvent -FilterHashtable @{
    LogName = @('System', 'Application')
    Level   = @(1, 2)
  } -MaxEvents $MaxEvents -ErrorAction Stop |
    Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message
  $result.events = @($events)
} catch {
  $result.errors += "Get-WinEvent: $($_.Exception.Message)"
}

if ($IncludeWindowsUpdate) {
  try {
    $wu = Get-WinEvent -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -MaxEvents 20 -ErrorAction SilentlyContinue |
      Select-Object TimeCreated, Id, LevelDisplayName, Message
    $result.windows_update = @($wu)
  } catch {
    $result.errors += "WindowsUpdate: $($_.Exception.Message)"
  }
}

$result | ConvertTo-Json -Depth 4 -Compress
