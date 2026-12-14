#Requires -Version 5.1
# CODEMAP FILE: tools/Invoke-BastionLint.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: PSScriptAnalyzer gate. Fails on any Error-severity finding; prints the Warning baseline by rule.
# Called by: .github/workflows/ci.yml job "lint"; developers before a pull request.
# Calls: Invoke-ScriptAnalyzer with tools/PSScriptAnalyzerSettings.psd1. Read-only; changes nothing.
# Invariants: Scans the bootstrap, root helpers, src\, tools\ and tests\. Skips tools\archive\ (frozen
#             historical monolith, kept verbatim for diffing; not shipped).
# Map: docs/TESTING.md.
<#
.SYNOPSIS
  Lint Bastion with PSScriptAnalyzer. Exit 1 when any Error is found.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-BastionLint.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Import-Module PSScriptAnalyzer -MinimumVersion 1.21.0 -ErrorAction Stop

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).ProviderPath
$settings = Join-Path $PSScriptRoot "PSScriptAnalyzerSettings.psd1"
$files = @()
$files += Get-ChildItem -LiteralPath $root -File -Filter "*.ps1"
foreach ($dir in @("src", "tools", "tests")) {
    $p = Join-Path $root $dir
    if (Test-Path -LiteralPath $p) {
        $files += Get-ChildItem -LiteralPath $p -File | Where-Object { $_.Extension -in @(".ps1", ".psm1", ".psd1") }
    }
}

$findings = @()
foreach ($f in $files) {
    $findings += @(Invoke-ScriptAnalyzer -Path $f.FullName -Settings $settings)
}

$errors = @($findings | Where-Object { "$($_.Severity)" -eq "Error" -or "$($_.Severity)" -eq "ParseError" })
$warnings = @($findings | Where-Object { "$($_.Severity)" -eq "Warning" })

Write-Host ("PSScriptAnalyzer {0}: {1} files, {2} error(s), {3} warning(s)" -f (Get-Module PSScriptAnalyzer).Version, $files.Count, $errors.Count, $warnings.Count)
if ($warnings.Count -gt 0) {
    Write-Host "Warning baseline by rule:"
    $warnings | Group-Object RuleName | Sort-Object Count -Descending | ForEach-Object {
        Write-Host ("  {0,5}  {1}" -f $_.Count, $_.Name)
    }
}
if ($errors.Count -gt 0) {
    foreach ($e in $errors) {
        Write-Host ("  ERROR {0}:{1} {2} {3}" -f $e.ScriptName, $e.Line, $e.RuleName, $e.Message) -ForegroundColor Red
    }
    exit 1
}
exit 0
