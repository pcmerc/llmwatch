<#
.SYNOPSIS
  llmwatch egress agent for Windows (e.g. the Ollama GPU host). No installs needed:
  Windows PowerShell 5.1+ built-ins only (Get-NetTCPConnection, Get-CimInstance).

.DESCRIPTION
  Reports outbound TCP connections (Established + SynSent) made by model-server
  processes to llmwatch's report_egress tool. llmwatch holds the allowlist and alerts.
  Inbound client connections (local port the process listens on) are skipped.
  Every -IntervalSeconds it sends the new connections; an empty report is a heartbeat,
  so llmwatch notices if this agent stops.

  NOTE: written for Windows PowerShell 5.1 / PowerShell 7 but not executed in
  llmwatch's test environment (no PowerShell there). Try -Once -DryRun first.

.EXAMPLE
  # See what would be reported:
  powershell -ExecutionPolicy Bypass -File .\llmwatch_egress_agent.ps1 -Once -DryRun

.EXAMPLE
  # Install as a SYSTEM scheduled task that starts at boot and restarts on failure:
  powershell -ExecutionPolicy Bypass -File .\llmwatch_egress_agent.ps1 -Install `
      -Url https://llmwatch.lan/mcp -TokenFile C:\ProgramData\llmwatch\agent.token -Name ollama-host
#>
[CmdletBinding()]
param(
  [string]$Url = $(if ($env:LLMWATCH_URL) { $env:LLMWATCH_URL } else { "http://127.0.0.1:8765/mcp" }),
  [string]$TokenFile,
  [string]$Name = $env:COMPUTERNAME,
  [int]$IntervalSeconds = 15,
  [string[]]$Watch = @('ollama', 'llama[-_.]?server', 'llama\.cpp', 'koboldcpp', 'lm ?studio', 'vllm',
                       'text-generation', 'webui', 'server\.py', 'stable-diffusion', 'comfy', 'python.*(serve|api)'),
  [switch]$Once,
  [switch]$DryRun,
  [switch]$Install
)

$ErrorActionPreference = 'Stop'
$Version = '1.0-win'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($Install) {
  if (-not $TokenFile) { throw '-Install needs -TokenFile (a file holding the agent token)' }
  $dir = 'C:\ProgramData\llmwatch'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $target = Join-Path $dir 'llmwatch_egress_agent.ps1'
  Copy-Item -Force $PSCommandPath $target
  # token file: SYSTEM + Administrators only
  & icacls $TokenFile /inheritance:r /grant:r 'SYSTEM:(R)' 'Administrators:(F)' | Out-Null
  $taskArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$target`" -Url `"$Url`" -TokenFile `"$TokenFile`" -Name `"$Name`" -IntervalSeconds $IntervalSeconds"
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $taskArgs
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
  Register-ScheduledTask -TaskName 'llmwatch egress agent' -Action $action -Trigger $trigger -Principal $principal `
                         -Settings $settings -Force | Out-Null
  Start-ScheduledTask -TaskName 'llmwatch egress agent'
  Write-Host "Installed and started scheduled task 'llmwatch egress agent' (runs as SYSTEM)."
  return
}

$token = ''
if ($TokenFile) { $token = (Get-Content -Raw -Path $TokenFile).Trim() } elseif ($env:LLMWATCH_TOKEN) { $token = $env:LLMWATCH_TOKEN }
if (-not $DryRun -and -not $token) { throw 'Set LLMWATCH_TOKEN or -TokenFile' }
$watchRx = $Watch | ForEach-Object { [regex]::new($_, 'IgnoreCase') }

function Get-ProcInfo([int]$procId, [hashtable]$cache) {
  if ($cache.ContainsKey($procId)) { return $cache[$procId] }
  $p = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
  $info = if ($p) { @{ name = [string]$p.Name; cmd = [string]$p.CommandLine } } else { @{ name = '?'; cmd = '' } }
  $cache[$procId] = $info
  return $info
}

function Get-Watched {
  $listen = @{}
  Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    if (-not $listen.ContainsKey([int]$_.OwningProcess)) { $listen[[int]$_.OwningProcess] = @{} }
    $listen[[int]$_.OwningProcess][[int]$_.LocalPort] = $true
  }
  $cache = @{}
  $out = New-Object System.Collections.ArrayList
  foreach ($c in (Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue)) {
    $procId = [int]$c.OwningProcess
    if ($procId -le 4) { continue }                                   # System / Idle
    $info = Get-ProcInfo $procId $cache
    $hit = $false
    foreach ($rx in $watchRx) { if ($rx.IsMatch($info.name) -or $rx.IsMatch($info.cmd)) { $hit = $true; break } }
    if (-not $hit) { continue }
    if ($listen.ContainsKey($procId) -and $listen[$procId].ContainsKey([int]$c.LocalPort)) { continue }  # inbound
    $state = if ([string]$c.State -eq 'SynSent') { 'SYN_SENT' } else { 'ESTABLISHED' }
    $cmd = $info.cmd
    if ($cmd.Length -gt 200) { $cmd = $cmd.Substring(0, 200) }
    [void]$out.Add([ordered]@{
      pid = $procId; process = $info.name; cmdline = $cmd
      local_ip = [string]$c.LocalAddress; local_port = [int]$c.LocalPort
      remote_ip = [string]$c.RemoteAddress; remote_port = [int]$c.RemotePort; state = $state
    })
  }
  return ,$out
}

function ConvertTo-Payload([string]$hostName, $conns) {
  # Build the JSON by hand: Windows PowerShell 5.1 collapses 1-element arrays in ConvertTo-Json.
  $items = @($conns | ForEach-Object { (New-Object PSObject -Property $_) | ConvertTo-Json -Compress })
  $arr = '[' + ($items -join ',') + ']'
  $hostJson = $hostName | ConvertTo-Json -Compress
  return '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"report_egress","arguments":{"host":' +
         $hostJson + ',"agent_version":"' + $Version + '","connections":' + $arr + '}}}'
}

$last = @{}
while ($true) {
  $conns = Get-Watched
  $now = @{}
  $new = New-Object System.Collections.ArrayList
  foreach ($c in $conns) {
    $k = "$($c.pid)|$($c.remote_ip)|$($c.remote_port)|$($c.local_port)"
    $now[$k] = $true
    if (-not $last.ContainsKey($k)) { [void]$new.Add($c) }
  }
  $last = $now
  $body = ConvertTo-Payload $Name $new
  if ($DryRun) {
    Write-Output $body
  } else {
    try {
      $resp = Invoke-RestMethod -Method Post -Uri $Url -ContentType 'application/json' -TimeoutSec 15 `
              -Headers @{ Authorization = "Bearer $token" } -Body ([Text.Encoding]::UTF8.GetBytes($body))
      $res = $resp.result.structuredContent
      if ($res -and $res.findings -and @($res.findings).Count -gt 0) {
        Write-Warning ("llmwatch: {0} ({1} findings)" -f $res.verdict, @($res.findings).Count)
      }
    } catch {
      Write-Warning "report failed: $($_.Exception.Message)"
      $last = @{}                                                       # resend everything next time
    }
  }
  if ($Once) { break }
  Start-Sleep -Seconds $IntervalSeconds
}
