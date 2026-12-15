#Requires -Version 5.1
# CODEMAP FILE: tests/Invoke-BastionTests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: One command to run the Pester suite. Pure tests only, unless this is GitHub Actions or the
#       operator set BASTION_TESTS_ALLOW_SYSTEM=1 (then System-tagged tests run too).
# Called by: Developers (safe on a real PC) and .github/workflows/ci.yml (job "pester").
# Calls: Invoke-Pester (Pester 5.5 or later; CI pins 6.3.0).
# Invariants: Never sets BASTION_TESTS_ALLOW_SYSTEM. -PureOnly always excludes System tests.
# Map: docs/TESTING.md.
<#
.SYNOPSIS
  Run Bastion's Pester tests.
.PARAMETER ResultPath
  Optional NUnit XML output file (CI uploads it as an artifact).
.PARAMETER PureOnly
  Exclude System-tagged tests even on CI.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\Invoke-BastionTests.ps1
#>
[CmdletBinding()]
param(
    [string]$ResultPath = "",
    [switch]$PureOnly
)

$ErrorActionPreference = "Stop"
Import-Module Pester -MinimumVersion 5.5.0 -ErrorAction Stop

# Same gate as Test-BastionSystemTestsAllowed: a GitHub-hosted runner, or the explicit opt-in.
$allowSystem = (($env:GITHUB_ACTIONS -eq "true") -and ($env:RUNNER_ENVIRONMENT -eq "github-hosted")) -or ($env:BASTION_TESTS_ALLOW_SYSTEM -eq "1")
$cfg = New-PesterConfiguration
$cfg.Run.Path = $PSScriptRoot
$cfg.Run.Exit = $true
$cfg.Output.Verbosity = "Detailed"
if ($PureOnly -or -not $allowSystem) {
    $cfg.Filter.ExcludeTag = @("System")
    Write-Host "Running pure tests only (System tests run on CI)."
} else {
    Write-Host "Running all tests, including System (CI or BASTION_TESTS_ALLOW_SYSTEM=1)."
}
if ($ResultPath) {
    $cfg.TestResult.Enabled = $true
    $cfg.TestResult.OutputFormat = "NUnitXml"
    $cfg.TestResult.OutputPath = $ResultPath
}
Write-Host ("PowerShell {0} {1}, Pester {2}" -f $PSVersionTable.PSEdition, $PSVersionTable.PSVersion, (Get-Module Pester).Version)
Invoke-Pester -Configuration $cfg
