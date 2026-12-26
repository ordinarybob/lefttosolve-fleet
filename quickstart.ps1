<#
.SYNOPSIS
  One-step Windows bootstrap for LeftToSolve Fleet.
  Creates a local .venv, installs lefttosolve-fleet (from the bundled wheel if present),
  drops a local `lts-fleet.cmd` wrapper, and walks you through first-time setup.
.EXAMPLE
  .\quickstart.ps1
  .\quickstart.ps1 -InstallOnly
#>
param(
  [switch]$InstallOnly,
  [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help) {
  Write-Host "LeftToSolve Fleet Quickstart (Windows)"
  Write-Host ""
  Write-Host "Usage:"
  Write-Host "  .\quickstart.ps1                Install locally, run guided setup, and check health"
  Write-Host "  .\quickstart.ps1 -InstallOnly   Only set up .venv and the local .\lts-fleet.cmd wrapper"
  exit 0
}

$Root = $PSScriptRoot
$VenvDir = Join-Path $Root '.venv'
$VenvPy = Join-Path $VenvDir 'Scripts\python.exe'
$VenvCli = Join-Path $VenvDir 'Scripts\lts-fleet.exe'
$Wrapper = Join-Path $Root 'lts-fleet.cmd'

Write-Host "=== LeftToSolve Fleet Quickstart (Windows) ===" -ForegroundColor Cyan
Write-Host "Folder: $Root"
Write-Host ""

function Find-Python310 {
  $candidates = @()
  foreach ($name in @('python', 'python3')) {
    $cmds = Get-Command $name -All -ErrorAction SilentlyContinue
    foreach ($c in $cmds) {
      if ($c.Source) { $candidates += $c.Source }
    }
  }
  # Prefer standard (non-Microsoft-Store) Python installs first
  $ordered = @(
    $candidates | Where-Object { $_ -notmatch 'WindowsApps' }
    $candidates | Where-Object { $_ -match 'WindowsApps' }
  ) | Select-Object -Unique

  foreach ($exe in $ordered) {
    try {
      $ver = & $exe -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}'); sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
      if ($LASTEXITCODE -eq 0 -and $ver) {
        return @{ Path = $exe; Version = ($ver | Select-Object -First 1).Trim() }
      }
    } catch { }
  }
  return $null
}

$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
$pyInfo = Find-Python310

if (-not $uvCmd -and -not $pyInfo) {
  Write-Host "[ERROR] Python 3.10 or newer was not found." -ForegroundColor Red
  Write-Host "Install Python cleanly (avoiding the Windows Store stub) via:"
  Write-Host "  winget install Python.Python.3.12"
  Write-Host "or download from https://www.python.org/downloads/ and check 'Add python.exe to PATH'."
  exit 1
}

if ($pyInfo -and $pyInfo.Path -match 'WindowsApps' -and -not $uvCmd) {
  Write-Host "[NOTE] Using the Microsoft Store Python alias ($($pyInfo.Path))." -ForegroundColor Yellow
  Write-Host "       For long-running agent fleets on Windows, a standard Python install or `uv` is recommended."
  Write-Host "       See docs\GETTING_STARTED.md for details."
  Write-Host ""
}

# 1. Create local virtual environment (.venv)
if (-not (Test-Path $VenvPy)) {
  Write-Host "[1/3] Creating local Python environment (.venv)..."
  if ($uvCmd) {
    & $uvCmd.Source venv $VenvDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } else {
    & $pyInfo.Path -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
} else {
  Write-Host "[1/3] Local environment (.venv) already exists."
}

# 2. Install lefttosolve-fleet (offline from bundled wheel when available)
$wheelDir = Join-Path $Root 'wheels'
$wheelFile = $null
if (Test-Path $wheelDir) {
  $wheelFile = Get-ChildItem -Path $wheelDir -Filter 'lefttosolve_fleet-*.whl' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
}

Write-Host "[2/3] Installing lefttosolve-fleet into .venv..."
if ($wheelFile) {
  $installTarget = $wheelFile.FullName
  Write-Host "      Using bundled package: $($wheelFile.Name) (zero extra dependencies)"
} else {
  $installTarget = $Root
  Write-Host "      Installing from local source folder"
}

$installed = $false
if ($uvCmd) {
  & $uvCmd.Source pip install --python $VenvPy --no-deps --reinstall $installTarget
  if ($LASTEXITCODE -eq 0) { $installed = $true }
}
if (-not $installed) {
  & $VenvPy -m pip install --no-deps --force-reinstall --quiet $installTarget
  if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Installation failed. Check the message above." -ForegroundColor Red
    exit $LASTEXITCODE
  }
}

# 3. Create local wrapper so the user never has to activate .venv manually
Write-Host "[3/3] Creating local .\lts-fleet.cmd launcher..."
$wrapperContent = "@echo off`r`n`"%~dp0.venv\Scripts\lts-fleet.exe`" %*`r`n"
[System.IO.File]::WriteAllText($Wrapper, $wrapperContent, [System.Text.Encoding]::ASCII)

if (-not (Test-Path $VenvCli)) {
  Write-Host "[ERROR] Expected CLI binary not found at $VenvCli" -ForegroundColor Red
  exit 1
}

$verOut = & $VenvCli --version
Write-Host "[OK]  Installed: $verOut" -ForegroundColor Green

if ($InstallOnly) {
  Write-Host ""
  Write-Host "Install complete. Run .\lts-fleet init whenever you are ready to set up your workspace."
  exit 0
}

# Friendly prerequisite check before guided init
Write-Host ""
Write-Host "Checking tools needed to run a fleet:"
$missing = @()
if (Get-Command git -ErrorAction SilentlyContinue) {
  Write-Host "  [OK]   Git" -ForegroundColor Green
} else {
  Write-Host "  [MISS] Git          -> winget install Git.Git" -ForegroundColor Yellow
  $missing += 'git'
}
if (Get-Command gh -ErrorAction SilentlyContinue) {
  Write-Host "  [OK]   GitHub CLI (gh)" -ForegroundColor Green
} else {
  Write-Host "  [MISS] GitHub CLI   -> winget install GitHub.cli   (then run: gh auth login)" -ForegroundColor Yellow
  $missing += 'gh'
}
$lakeFound = (Get-Command lake -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $env:USERPROFILE '.elan\bin\lake.exe'))
if ($lakeFound) {
  Write-Host "  [OK]   Lean 4 (elan / lake)" -ForegroundColor Green
} else {
  Write-Host "  [MISS] Lean 4       -> https://elan.lean-lang.org  (needed to verify proofs locally)" -ForegroundColor Yellow
  $missing += 'elan'
}

if ($missing.Count -gt 0) {
  Write-Host ""
  Write-Host "Some tools are not installed yet (see docs\GETTING_STARTED.md for copy-paste steps)." -ForegroundColor Yellow
  Write-Host "Once installed, re-run .\quickstart.bat or run: .\lts-fleet init"
  exit 0
}

# Run guided setup if not configured yet
$cfgFile = Join-Path $Root 'fleet.config.json'
if (-not (Test-Path $cfgFile)) {
  Write-Host ""
  Write-Host "Launching guided setup (.\lts-fleet init)..." -ForegroundColor Cyan
  & $VenvCli init
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host ""
Write-Host "Running health check (.\lts-fleet doctor)..." -ForegroundColor Cyan
& $VenvCli doctor
$docRc = $LASTEXITCODE

Write-Host ""
Write-Host "=== Ready to Go ===" -ForegroundColor Cyan
Write-Host "  Start background helpers:  .\lts-fleet up --detach"
Write-Host "  Check fleet status:        .\lts-fleet status"
Write-Host "  Ready-to-paste prompts:    prompts\ready\solver-a.md, solver-b.md, ..."
Write-Host "  Stop background helpers:   .\lts-fleet down"
exit $docRc
