<#
.SYNOPSIS
  Optional Windows safety daemon (5-second poll) protecting a Windows host from:
  1. Orphaned Microsoft Store MSIX python.exe processes spawned by cancelled solver shell commands
     (Windows MSIX App Execution Aliases escape parent job objects when a parent shell is terminated).
  2. Any runaway solver scratch Python script inside this workspace exceeding configurable RAM limits.

  Strictly scoped to scripts inside `-WorkspaceRoot\workers\solver-*`.
  Never touches unrelated host Python processes or active `lts-fleet` commands.
.EXAMPLE
  .\extras\windows\local_orphan_guard.ps1 -WorkspaceRoot "C:\path\to\lefttosolve-fleet"
#>
param(
  [string]$WorkspaceRoot = '',
  [int]$PollSeconds = 5,
  [int]$MaxWorkingSetMB = 2048,
  [int]$MaxPrivateMB = 4096
)
$ErrorActionPreference = 'Continue'
if (-not $WorkspaceRoot) {
  $WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$WorkspaceRoot = [System.IO.Path]::GetFullPath($WorkspaceRoot).TrimEnd('\', '/')
if (-not $WorkspaceRoot -or $WorkspaceRoot -match '^[A-Za-z]:$') {
  Write-Error "Refusing to start local_orphan_guard on empty or drive-root path: '$WorkspaceRoot'"
  exit 2
}

$wsEscaped = [regex]::Escape($WorkspaceRoot)
$logPath = Join-Path $WorkspaceRoot 'claims\orphan_guard.log'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $logPath) | Out-Null

# Strict entrypoint whitelist (matches lts-fleet/lts_fleet CLI or upstream tools/lint.py, never arbitrary scratch names)
$whitelistRe = '(?i)(?:^|[\s"\\])(?:lts[-_]fleet(?:\.exe)?\b|-m\s+lts_fleet\b|open-math-agents\\tools\\lint\.py\b)'
$solverScopeRe = "(?i)$wsEscaped\\workers\\solver-[^\\\s]+\\"

function Write-GuardLog {
  param([string]$Msg)
  $line = "[{0}] {1}" -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $Msg
  Write-Host $line
  try { Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8 } catch { }
}

Write-GuardLog "Started local_orphan_guard (root=$WorkspaceRoot poll=${PollSeconds}s max_ws=${MaxWorkingSetMB}MB max_priv=${MaxPrivateMB}MB)"

while ($true) {
  try {
    $allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    if ($allProcs) {
      $procCreated = @{}
      foreach ($p in $allProcs) { $procCreated[[int]$p.ProcessId] = $p.CreationDate }

      foreach ($p in $allProcs) {
        if ($p.Name -notmatch '(?i)^python.*\.exe$') { continue }
        $cmdRaw = [string]$p.CommandLine
        if (-not $cmdRaw) { continue }
        $cmdNorm = $cmdRaw -replace '/', '\'
        if ($cmdNorm -match $whitelistRe) { continue }
        if ($cmdNorm -notmatch $solverScopeRe) { continue }

        $pid0 = [int]$p.ProcessId
        $ppid0 = [int]$p.ParentProcessId
        $parentDead = -not $procCreated.ContainsKey($ppid0)
        if (-not $parentDead -and $p.CreationDate -and $procCreated[$ppid0]) {
          # Detect Windows PID reuse: if current holder of PPID started AFTER child, original parent died
          if ($procCreated[$ppid0] -gt $p.CreationDate) {
            $parentDead = $true
          }
        }

        $dotNetP = Get-Process -Id $pid0 -ErrorAction SilentlyContinue
        if (-not $dotNetP) { continue }
        $wsMB = [math]::Round($dotNetP.WorkingSet64 / 1MB, 0)
        $privMB = [math]::Round($dotNetP.PrivateMemorySize64 / 1MB, 0)

        $reason = ''
        if ($wsMB -gt $MaxWorkingSetMB -or $privMB -gt $MaxPrivateMB) {
          $reason = "RUNAWAY_RAM (ws=${wsMB}MB priv=${privMB}MB)"
        } elseif ($parentDead) {
          $ageSec = ((Get-Date) - $dotNetP.StartTime).TotalSeconds
          if ($ageSec -ge 3) {
            $reason = "DEAD_PARENT_ORPHAN (ppid=$ppid0 age=$([math]::Round($ageSec,0))s ws=${wsMB}MB priv=${privMB}MB)"
          }
        }

        if ($reason) {
          $snippet = ($cmdRaw -replace "`r?`n", ' ')
          if ($snippet.Length -gt 140) { $snippet = $snippet.Substring(0, 140) }
          Write-GuardLog "KILLING pid=$pid0 reason=$reason cmd=$snippet"
          $tkRc = 1
          try {
            & taskkill.exe /PID $pid0 /T /F 2>$null | Out-Null
            $tkRc = $LASTEXITCODE
          } catch { $tkRc = 1 }
          if ($tkRc -ne 0) {
            try { Stop-Process -Id $pid0 -Force -ErrorAction SilentlyContinue } catch { }
          }
        }
      }
    }
  } catch { }
  Start-Sleep -Seconds $PollSeconds
}
