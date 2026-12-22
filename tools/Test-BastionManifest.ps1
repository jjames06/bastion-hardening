#Requires -Version 5.1
# CODEMAP FILE: tools/Test-BastionManifest.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Developer/CI check that src\MANIFEST.sha256 matches the files in a src folder.
# Called by: .github/workflows/ci.yml (checkout and git-archive copies); developers before a PR.
# Calls: Get-FileHash only. Read-only; changes nothing.
# Invariants: Same line format as Test-BastionSourceIntegrity in Bastion-Hardening.ps1
#             ("HASH  name" or "HASH *name"; # comments and blank lines skipped).
#             Stricter than startup: every src\*.ps1 must be listed, so a new module
#             cannot load without an integrity check.
# Map: docs/CODEMAP.md - read that file first for the run/load graph.
<#
.SYNOPSIS
  Verify src\MANIFEST.sha256 against the files in a src folder. Exit 0 when all match.
.PARAMETER SrcDir
  Folder that holds MANIFEST.sha256 and the Bastion.*.ps1 modules. Default: repo src\.
.EXAMPLE
  powershell -NoProfile -File tools\Test-BastionManifest.ps1
#>
[CmdletBinding()]
param(
  [string]$SrcDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $SrcDir) {
  $SrcDir = Join-Path (Join-Path $PSScriptRoot "..") "src"
}
$SrcDir = (Resolve-Path -LiteralPath $SrcDir).ProviderPath
$manifestPath = Join-Path $SrcDir "MANIFEST.sha256"
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
  throw "Missing integrity manifest: $manifestPath"
}

$listed = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$problems = New-Object System.Collections.Generic.List[string]
$ok = 0

foreach ($raw in Get-Content -LiteralPath $manifestPath) {
  $line = $raw.Trim()
  if ($line -eq "" -or $line.StartsWith("#")) { continue }
  if ($line -notmatch '^([0-9A-Fa-f]{64})\s+\*?(.+)$') {
    [void]$problems.Add("Malformed MANIFEST line: $line")
    continue
  }
  $expected = $Matches[1].ToUpperInvariant()
  $rel = $Matches[2].Trim()
  if ((Split-Path $rel -Leaf) -ieq "MANIFEST.sha256") { continue }
  [void]$listed.Add($rel)
  $full = Join-Path $SrcDir $rel
  if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
    [void]$problems.Add("MANIFEST lists a missing file: $rel")
    continue
  }
  $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToUpperInvariant()
  if ($actual -ne $expected) {
    [void]$problems.Add("Hash mismatch: $rel (MANIFEST $expected, file $actual)")
  }
  else {
    $ok++
  }
}

foreach ($module in Get-ChildItem -LiteralPath $SrcDir -File -Filter "*.ps1") {
  if ($module.Name -like "_*") { continue }
  if (-not $listed.Contains($module.Name)) {
    [void]$problems.Add("Module not listed in MANIFEST (would load unchecked): $($module.Name)")
  }
}

if ($ok -lt 1 -and $problems.Count -eq 0) {
  [void]$problems.Add("MANIFEST contained no verifiable file entries.")
}

if ($problems.Count -gt 0) {
  $problems | ForEach-Object { Write-Host "  FAIL: $_" -ForegroundColor Red }
  Write-Host "Fix: run 'powershell -NoProfile -File tools\New-BastionSourceManifest.ps1' and commit src\MANIFEST.sha256." -ForegroundColor Yellow
  exit 1
}

Write-Host "MANIFEST OK: $ok files match ($SrcDir)"
exit 0
