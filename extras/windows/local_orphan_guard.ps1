<#
.SYNOPSIS
  Optional Windows safety daemon (5-second poll) protecting a Windows host from:
  1. Orphaned Microsoft Store MSIX python.exe processes spawned by cancelled solver shell commands
     (Windows MSIX App Execution Aliases escape parent job objects when a parent shell is terminated).
  2. Any runaway solver scratch Python script inside this workspace exceeding configurable RAM limits.

  Strictly scoped to Python executables or script entrypoints inside `-WorkspaceRoot\workers\solver-*`.
  Never matches arbitrary CLI arguments and never touches unrelated host Python processes or active
  `lts-fleet` commands.
.EXAMPLE
  .\extras\windows\local_orphan_guard.ps1 -WorkspaceRoot "C:\path\to\lefttosolve-fleet"
#>
param(
  [string]$WorkspaceRoot = '',
  [ValidateRange(1, 3600)][int]$PollSeconds = 5,
  [ValidateRange(1, 1048576)][int]$MaxWorkingSetMB = 2048,
  [ValidateRange(1, 1048576)][int]$MaxPrivateMB = 4096,
  [switch]$DryRun
)
$ErrorActionPreference = 'Continue'
$uncPrefixRe = '^(?i)(?:Microsoft\.PowerShell\.Core\\FileSystem::)?(?:\\\\|//)'
if (-not $WorkspaceRoot) {
  $WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$rawWorkspace = $WorkspaceRoot.Trim()
if ($rawWorkspace -match $uncPrefixRe) {
  Write-Error "Refusing to start local_orphan_guard on UNC/network path: '$WorkspaceRoot'"
  exit 2
}
$WorkspaceRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkspaceRoot)
if ($WorkspaceRoot -match $uncPrefixRe) {
  Write-Error "Refusing to start local_orphan_guard on UNC/network path: '$WorkspaceRoot'"
  exit 2
}
$WorkspaceRoot = $WorkspaceRoot.TrimEnd('\', '/')
if (-not $WorkspaceRoot -or $WorkspaceRoot -match '^[A-Za-z]:$') {
  Write-Error "Refusing to start local_orphan_guard on empty or drive-root path: '$WorkspaceRoot'"
  exit 2
}

$wsCanonLower = $WorkspaceRoot.ToLowerInvariant()
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
  $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($wsCanonLower))
} finally {
  $sha.Dispose()
}
$wsHash = -join ($hashBytes[0..15] | ForEach-Object { $_.ToString('x2') })
$mutexName = "Local\LeftToSolveOrphanGuard_$wsHash"
$createdNew = $false
$guardMutex = New-Object System.Threading.Mutex($false, $mutexName, [ref]$createdNew)
$hasLock = $false
$maxLogBytes = 2097152 # 2 MiB

$wsEscaped = [regex]::Escape($WorkspaceRoot)
$logPath = Join-Path $WorkspaceRoot 'claims\orphan_guard.log'

# Strict entrypoint-only patterns (evaluated ONLY against parsed executable / module / script entrypoint)
$exeWhitelistRe = '(?i)^lts[-_]fleet(?:\.exe)?$'
$modWhitelistRe = '(?i)^lts_fleet(?:\.|$)'
$lintWhitelistRe = "(?i)^$wsEscaped\\workers\\solver-[^\\\s]+\\open-math-agents\\tools\\lint\.py$"
$solverScopeRe = "(?i)^$wsEscaped\\workers\\solver-[^\\\s]+\\"

function Write-GuardLog {
  param([string]$Msg)
  $line = "[{0}] {1}" -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $Msg
  Write-Host $line
  try {
    if (Test-Path -LiteralPath $logPath) {
      $item = Get-Item -LiteralPath $logPath -ErrorAction SilentlyContinue
      if ($item -and $item.Length -ge $maxLogBytes) {
        Move-Item -LiteralPath $logPath -Destination "$logPath.1" -Force -ErrorAction SilentlyContinue
      }
    }
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
  } catch { }
}

function Split-CommandLine {
  param([string]$CommandLine)
  $argsList = New-Object System.Collections.Generic.List[string]
  if ([string]::IsNullOrWhiteSpace($CommandLine)) {
    return @()
  }
  $len = $CommandLine.Length
  $i = 0
  while ($i -lt $len) {
    while ($i -lt $len -and [char]::IsWhiteSpace($CommandLine[$i])) { $i++ }
    if ($i -ge $len) { break }
    $sb = New-Object System.Text.StringBuilder
    $inQuotes = $false
    while ($i -lt $len) {
      $ch = $CommandLine[$i]
      if ($ch -eq '\') {
        $bsCount = 0
        while ($i -lt $len -and $CommandLine[$i] -eq '\') {
          $bsCount++
          $i++
        }
        if ($i -lt $len -and $CommandLine[$i] -eq '"') {
          $pairs = [int][math]::Floor($bsCount / 2)
          if ($pairs -gt 0) { [void]$sb.Append('\', $pairs) }
          if (($bsCount % 2) -eq 1) {
            [void]$sb.Append('"')
          } else {
            $inQuotes = -not $inQuotes
          }
          $i++
        } else {
          [void]$sb.Append('\', $bsCount)
        }
      } elseif ($ch -eq '"') {
        if ($inQuotes -and ($i + 1) -lt $len -and $CommandLine[$i + 1] -eq '"') {
          [void]$sb.Append('"')
          $i += 2
        } else {
          $inQuotes = -not $inQuotes
          $i++
        }
      } elseif (-not $inQuotes -and [char]::IsWhiteSpace($ch)) {
        break
      } else {
        [void]$sb.Append($ch)
        $i++
      }
    }
    $argsList.Add($sb.ToString())
  }
  return $argsList.ToArray()
}

function Resolve-NormalizedPath {
  param([string]$RawPath)
  if ([string]::IsNullOrWhiteSpace($RawPath)) { return '' }
  $p = ($RawPath.Trim() -replace '/', '\')
  try {
    if ([System.IO.Path]::IsPathRooted($p)) {
      return [System.IO.Path]::GetFullPath($p)
    }
  } catch { }
  return $p
}

function Get-PythonEntrypoint {
  param([string]$CommandLine)
  $tokens = @(Split-CommandLine -CommandLine $CommandLine)
  if ($tokens.Count -eq 0) {
    return [pscustomobject]@{
      Executable         = ''
      ExecutableBasename = ''
      Kind               = 'none'
      Module             = ''
      ScriptPath         = ''
    }
  }

  $exeNorm = Resolve-NormalizedPath -RawPath ([string]$tokens[0])
  $exeBase = ''
  try { $exeBase = [System.IO.Path]::GetFileName($exeNorm) } catch { $exeBase = $exeNorm }

  $kind = 'none'
  $moduleName = ''
  $scriptPath = ''

  $i = 1
  while ($i -lt $tokens.Count) {
    $tok = [string]$tokens[$i]
    if ($tok -eq '--') {
      $i++
      if ($i -lt $tokens.Count) {
        $nextTok = [string]$tokens[$i]
        if ($nextTok -eq '-') {
          $kind = 'stdin'
        } else {
          $kind = 'script'
          $scriptPath = Resolve-NormalizedPath -RawPath $nextTok
        }
      }
      break
    }
    if ($tok -eq '-') {
      $kind = 'stdin'
      break
    }
    if (-not $tok.StartsWith('-')) {
      $kind = 'script'
      $scriptPath = Resolve-NormalizedPath -RawPath $tok
      break
    }
    if ($tok.StartsWith('--')) {
      if ($tok -eq '--check-hash-based-pycs') {
        $i += 2
      } else {
        $i += 1
      }
      continue
    }

    # Short Python flags (handles bundled flags like -Iu, -sB, -OO, -X utf8, -W ignore, -m mod, -c code)
    $chars = $tok.Substring(1)
    $consumedNext = $false
    $done = $false
    for ($c = 0; $c -lt $chars.Length; $c++) {
      $ch = $chars[$c]
      if ($ch -ceq 'm') {
        $rest = $chars.Substring($c + 1)
        if ($rest.Length -gt 0) {
          $moduleName = $rest
        } elseif (($i + 1) -lt $tokens.Count) {
          $moduleName = [string]$tokens[$i + 1]
          $consumedNext = $true
        }
        $kind = 'module'
        $done = $true
        break
      } elseif ($ch -ceq 'c') {
        $kind = 'code'
        $done = $true
        break
      } elseif ($ch -ceq 'W' -or $ch -ceq 'X' -or $ch -ceq 'Q') {
        $rest = $chars.Substring($c + 1)
        if ($rest.Length -eq 0) {
          $consumedNext = $true
        }
        break
      }
    }
    if ($done) { break }
    if ($consumedNext) { $i += 2 } else { $i += 1 }
  }

  return [pscustomobject]@{
    Executable         = $exeNorm
    ExecutableBasename = $exeBase
    Kind               = $kind
    Module             = $moduleName
    ScriptPath         = $scriptPath
  }
}

function Test-WhitelistedEntrypoint {
  param([psobject]$Entrypoint)
  if ($null -eq $Entrypoint) { return $false }
  if ($Entrypoint.ExecutableBasename -and ($Entrypoint.ExecutableBasename -match $exeWhitelistRe)) {
    return $true
  }
  if ($Entrypoint.Kind -eq 'module' -and $Entrypoint.Module -and ($Entrypoint.Module -match $modWhitelistRe)) {
    if ($Entrypoint.Executable -and ($Entrypoint.Executable -match $solverScopeRe)) {
      return $false
    }
    return $true
  }
  if ($Entrypoint.Kind -eq 'script' -and $Entrypoint.ScriptPath -and ($Entrypoint.ScriptPath -match $lintWhitelistRe)) {
    return $true
  }
  return $false
}

function Test-InSolverScope {
  param([psobject]$Entrypoint)
  if ($null -eq $Entrypoint) { return $false }
  if ($Entrypoint.Executable -and ($Entrypoint.Executable -match $solverScopeRe)) {
    return $true
  }
  if ($Entrypoint.Kind -eq 'script' -and $Entrypoint.ScriptPath -and ($Entrypoint.ScriptPath -match $solverScopeRe)) {
    return $true
  }
  return $false
}

function Confirm-ProcessIdentity {
  param(
    [int]$ProcessId,
    [DateTime]$ExpectedCreationDate,
    [string]$ExpectedCommandLine
  )
  try {
    $liveCim = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $liveCim -or -not $liveCim.CreationDate) {
      return $false
    }
    if ($liveCim.CreationDate -ne $ExpectedCreationDate) {
      return $false
    }
    if ([string]$liveCim.CommandLine -cne $ExpectedCommandLine) {
      return $false
    }
    $liveDotNet = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $liveDotNet) {
      return $false
    }
    $diffMs = [math]::Abs(($liveDotNet.StartTime - $ExpectedCreationDate).TotalMilliseconds)
    if ($diffMs -gt 50) {
      return $false
    }
    return $true
  } catch {
    return $false
  }
}

try {
  try {
    $hasLock = $guardMutex.WaitOne(0, $false)
  } catch [System.Threading.AbandonedMutexException] {
    $hasLock = $true
  }
  if (-not $hasLock) {
    Write-Host "local_orphan_guard is already running for workspace '$WorkspaceRoot' (mutex=$mutexName)."
    exit 0
  }

  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $logPath) | Out-Null
  Write-GuardLog "Started local_orphan_guard (root=$WorkspaceRoot poll=${PollSeconds}s max_ws=${MaxWorkingSetMB}MB max_priv=${MaxPrivateMB}MB dry_run=$($DryRun.IsPresent))"

  $lastOuterErrUtc = [DateTime]::MinValue

  while ($true) {
    try {
      $allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
      if ($allProcs) {
        $procCreated = @{}
        foreach ($p in $allProcs) { $procCreated[[int]$p.ProcessId] = $p.CreationDate }

        foreach ($p in $allProcs) {
          if ($p.Name -notmatch '(?i)^python.*\.exe$') { continue }
          $pid0 = [int]$p.ProcessId
          if ($pid0 -le 4 -or $pid0 -eq $PID) { continue }
          if (-not $p.CreationDate) { continue }

          $cmdRaw = [string]$p.CommandLine
          if (-not $cmdRaw) { continue }

          $ep = Get-PythonEntrypoint -CommandLine $cmdRaw
          if (Test-WhitelistedEntrypoint -Entrypoint $ep) { continue }
          if (-not (Test-InSolverScope -Entrypoint $ep)) { continue }

          $ppid0 = [int]$p.ParentProcessId
          $parentDead = -not $procCreated.ContainsKey($ppid0)
          if (-not $parentDead -and $procCreated[$ppid0]) {
            # Detect Windows PID reuse: if current holder of PPID started AFTER child, original parent died
            if ($procCreated[$ppid0] -gt $p.CreationDate) {
              $parentDead = $true
            }
          }

          $wsMB = 0
          $privMB = 0
          $startTime = $null
          try {
            $dotNetP = Get-Process -Id $pid0 -ErrorAction Stop
            if (-not $dotNetP) { continue }
            $startTime = $dotNetP.StartTime
            if ([math]::Abs(($startTime - $p.CreationDate).TotalMilliseconds) -gt 50) {
              continue
            }
            $wsMB = [math]::Round($dotNetP.WorkingSet64 / 1MB, 0)
            $privMB = [math]::Round($dotNetP.PrivateMemorySize64 / 1MB, 0)
          } catch {
            continue
          }

          $reason = ''
          if ($wsMB -gt $MaxWorkingSetMB -or $privMB -gt $MaxPrivateMB) {
            $reason = "RUNAWAY_RAM (ws=${wsMB}MB priv=${privMB}MB)"
          } elseif ($parentDead) {
            $ageSec = ((Get-Date) - $startTime).TotalSeconds
            if ($ageSec -ge 3) {
              $reason = "DEAD_PARENT_ORPHAN (ppid=$ppid0 age=$([math]::Round($ageSec,0))s ws=${wsMB}MB priv=${privMB}MB)"
            }
          }

          if ($reason) {
            $snippet = ($cmdRaw -replace "`r?`n", ' ')
            if ($snippet.Length -gt 140) { $snippet = $snippet.Substring(0, 140) }

            # Re-verify PID identity (CreationDate + CommandLine + StartTime) immediately before termination
            if (-not (Confirm-ProcessIdentity -ProcessId $pid0 -ExpectedCreationDate $p.CreationDate -ExpectedCommandLine $cmdRaw)) {
              Write-GuardLog "SKIPPING pid=$pid0 (process exited or PID recycled before termination) reason=$reason"
              continue
            }

            if ($DryRun) {
              Write-GuardLog "[DRY-RUN] WOULD KILL pid=$pid0 reason=$reason cmd=$snippet"
            } else {
              Write-GuardLog "KILLING pid=$pid0 reason=$reason cmd=$snippet"
              try {
                & taskkill.exe /PID $pid0 /T /F 2>$null | Out-Null
                if ($LASTEXITCODE -ne 0) {
                  Write-GuardLog "WARN: taskkill exited rc=$LASTEXITCODE for pid=$pid0 (no unverified fallback kill)"
                }
              } catch {
                Write-GuardLog "WARN: taskkill failed for pid=$pid0 ($($_.Exception.Message))"
              }
            }
          }
        }
      }
    } catch {
      $nowUtc = [DateTime]::UtcNow
      if (($nowUtc - $lastOuterErrUtc).TotalSeconds -ge 60) {
        $lastOuterErrUtc = $nowUtc
        Write-GuardLog "ERROR: orphan guard poll cycle failed: $($_.Exception.Message)"
      }
    }
    Start-Sleep -Seconds $PollSeconds
  }
} finally {
  if ($hasLock) {
    try { $guardMutex.ReleaseMutex() } catch { }
  }
  $guardMutex.Dispose()
}
