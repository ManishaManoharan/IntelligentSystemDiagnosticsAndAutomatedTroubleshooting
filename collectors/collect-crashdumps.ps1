<#
collect-crashdumps.ps1 — crash dump / WER report metadata only
(names, timestamps, sizes). Never reads dump contents. Read-only.
#>
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$path = Join-Path $env:LOCALAPPDATA 'CrashDumps'

$result = @{
  source      = 'crash_dumps'
  captured_at = (Get-Date).ToString('o')
  commands    = @("Get-ChildItem -LiteralPath `"$path`" -ErrorAction SilentlyContinue | Select-Object Name, LastWriteTime, Length")
  path        = $path
  dumps       = @()
  errors      = @()
}

try {
  $result.dumps = @(Get-ChildItem -LiteralPath $path -ErrorAction SilentlyContinue | ForEach-Object {
    @{
      name            = [string]$_.Name
      last_write_time = $_.LastWriteTime.ToString('o')
      size_bytes      = [int64]$_.Length
    }
  })
} catch {
  $result.errors += "CrashDumps: $($_.Exception.Message)"
}

$result | ConvertTo-Json -Depth 4 -Compress
