<#
collect-system-snapshot.ps1 — OS/CPU/RAM/disk snapshot + driver errors +
failed automatic services. Read-only. Outputs a single JSON document on stdout.
#>
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$result = @{
  source          = 'system_snapshot'
  captured_at     = (Get-Date).ToString('o')
  commands        = @()
  os              = $null
  cpu             = $null
  memory          = $null
  disks           = @()
  driver_errors   = @()
  failed_services = @()
  errors          = @()
}

try {
  $os = Get-CimInstance Win32_OperatingSystem
  $boot = $os.LastBootUpTime
  $uptime = if ($boot) { [math]::Round(((Get-Date) - $boot).TotalSeconds) } else { $null }
  $result.os = @{
    caption        = [string]$os.Caption
    version        = [string]$os.Version
    build          = [string]$os.BuildNumber
    last_boot      = if ($boot) { $boot.ToString('o') } else { $null }
    uptime_seconds = $uptime
  }
  $result.memory = @{
    free_mb  = [int64]$os.FreePhysicalMemory
    total_mb = [int64]$os.TotalVisibleMemorySize
  }
  $result.commands += "Get-CimInstance Win32_OperatingSystem"
} catch {
  $result.errors += "Win32_OperatingSystem: $($_.Exception.Message)"
}

try {
  $cpu = Get-CimInstance Win32_Processor
  $result.cpu = @{
    name            = [string]$cpu.Name
    load_percentage = if ($null -ne $cpu.LoadPercentage) { [int]$cpu.LoadPercentage } else { $null }
  }
  $result.commands += "Get-CimInstance Win32_Processor"
} catch {
  $result.errors += "Win32_Processor: $($_.Exception.Message)"
}

try {
  $result.disks = @(Get-PSDrive -PSProvider FileSystem | ForEach-Object {
    @{
      name     = [string]$_.Name
      root     = [string]$_.Root
      free_gb  = if ($_.Free -ne $null) { [math]::Round([double]$_.Free / 1GB, 2) } else { $null }
      used_gb  = if ($_.Used -ne $null) { [math]::Round([double]$_.Used / 1GB, 2) } else { $null }
    }
  })
  $result.commands += "Get-PSDrive -PSProvider FileSystem"
} catch {
  $result.errors += "Get-PSDrive: $($_.Exception.Message)"
}

try {
  $result.driver_errors = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | ForEach-Object {
    @{
      name       = [string]$_.Name
      device_id  = [string]$_.DeviceID
      error_code = [int]$_.ConfigManagerErrorCode
    }
  })
  $result.commands += "Get-CimInstance Win32_PnPEntity | Where-Object { ConfigManagerErrorCode -ne 0 }"
} catch {
  $result.errors += "Win32_PnPEntity: $($_.Exception.Message)"
}

try {
  $result.failed_services = @(Get-Service | Where-Object { $_.Status -eq 'Stopped' -and $_.StartType -eq 'Automatic' } | ForEach-Object {
    @{
      name         = [string]$_.Name
      display_name = [string]$_.DisplayName
      status       = [string]$_.Status
      start_type   = [string]$_.StartType
    }
  })
  $result.commands += "Get-Service | Where-Object { Status -eq 'Stopped' -and StartType -eq 'Automatic' }"
} catch {
  $result.errors += "Get-Service: $($_.Exception.Message)"
}

$result | ConvertTo-Json -Depth 4 -Compress
