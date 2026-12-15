#Requires -Version 5.1
# CODEMAP FILE: tools/Invoke-BastionMutationCheck.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: "Known bad patch" check. Proves the Pester suite can fail: each saved deliberate bug in
#       tests/mutations/KnownBadPatches.psd1 is applied, one at a time, to a throwaway COPY of the
#       repository, and the suite must then FAIL. A patch the suite still passes with "survived",
#       and this script exits 1 naming it.
# Called by: .github/workflows/ci.yml (job "mutation") and developers.
# Calls: tools/New-BastionSourceManifest.ps1 (on the copy, so the integrity test does not catch every
#        patch by itself), Invoke-Pester in a child PowerShell of the same edition.
# Invariants: Never edits the real repository: every patch goes to a copy under the temp folder,
#             removed afterwards. A patch whose text is not found exactly once, or that leaves a file
#             that does not parse, is reported as broken (exit 1), never as caught. System-tagged
#             tests run only where tests/Invoke-BastionTests.ps1 allows them (a GitHub-hosted runner
#             or BASTION_TESTS_ALLOW_SYSTEM=1); a patch only those tests can catch is reported as
#             "not checked here" elsewhere. This script never sets that variable.
# Map: docs/TESTING.md ("Known bad patches").
<#
.SYNOPSIS
  Apply each known bad patch to a copy of Bastion and require the tests to fail.
.PARAMETER PatchFile
  The patch list (default tests/mutations/KnownBadPatches.psd1).
.PARAMETER Only
  Run only these patch Ids.
.PARAMETER FullSuite
  Run the whole suite for every patch (default: the patch's own test files first, then the whole
  suite only when those pass).
.PARAMETER ResultPath
  Optional JSON summary file.
.EXAMPLE
  pwsh -NoProfile -File tools/Invoke-BastionMutationCheck.ps1
#>
[CmdletBinding()]
param(
    [string]$PatchFile = "",
    [string[]]$Only = @(),
    [switch]$FullSuite,
    [string]$ResultPath = ""
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).ProviderPath
if (-not $PatchFile) { $PatchFile = Join-Path $repo "tests\mutations\KnownBadPatches.psd1" }
$list = Import-PowerShellDataFile -LiteralPath $PatchFile
$patches = @($list.Patches)
if ($Only.Count -gt 0) { $patches = @($patches | Where-Object { $Only -contains $_.Id }) }
if ($patches.Count -eq 0) { throw "No patches to run (check -Only and $PatchFile)." }

$hostExe = if ($PSVersionTable.PSEdition -eq "Core") { (Get-Process -Id $PID).Path } else { Join-Path $PSHOME "powershell.exe" }
$allowSystem = (($env:GITHUB_ACTIONS -eq "true") -and ($env:RUNNER_ENVIRONMENT -eq "github-hosted")) -or ($env:BASTION_TESTS_ALLOW_SYSTEM -eq "1")
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$workRoot = Join-Path $tempRoot ("bastion-mutation-{0}" -f [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $workRoot | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)

# The child that runs Pester and writes what failed as JSON.
$childScript = Join-Path $workRoot "run-pester.ps1"
[System.IO.File]::WriteAllText($childScript, @'
param([string]$Root, [string]$Out, [string]$Files, [string]$ExcludeSystem)
$ErrorActionPreference = "Stop"
Import-Module Pester -MinimumVersion 5.5.0
$cfg = New-PesterConfiguration
$paths = @($Files -split ";" | Where-Object { $_ } | ForEach-Object { Join-Path (Join-Path $Root "tests") $_ })
if ($paths.Count -eq 0) { $paths = @(Join-Path $Root "tests") }
$cfg.Run.Path = $paths
$cfg.Run.PassThru = $true
$cfg.Run.SkipRemainingOnFailure = "Run"
$cfg.Output.Verbosity = "None"
if ($ExcludeSystem -eq "1") { $cfg.Filter.ExcludeTag = @("System") }
$r = Invoke-Pester -Configuration $cfg
$failed = @($r.Failed | ForEach-Object { $_.ExpandedPath })
$failed += @($r.FailedContainers | ForEach-Object { "container: " + [string]$_.Item })
$o = [ordered]@{ Passed = $r.PassedCount; Failed = $r.FailedCount + $r.FailedContainersCount; Skipped = $r.SkippedCount; NotRun = $r.NotRunCount; FailedNames = @($failed | Select-Object -First 5) }
[System.IO.File]::WriteAllText($Out, ($o | ConvertTo-Json -Depth 4))
'@, $utf8)

function New-BastionRepoCopy([string]$Name) {
    $dst = Join-Path $workRoot $Name
    New-Item -ItemType Directory -Path $dst | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $repo -Force) {
        if ($item.Name -in @(".git", "dist")) { continue }
        Copy-Item -LiteralPath $item.FullName -Destination $dst -Recurse -Force
    }
    return $dst
}

function Invoke-BastionChildPester([string]$Root, [string[]]$Files, [string]$Tag) {
    $out = Join-Path $workRoot ("result-{0}.json" -f $Tag)
    $ex = if ($allowSystem) { "0" } else { "1" }
    & $hostExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $childScript -Root $Root -Out $out -Files (@($Files) -join ";") -ExcludeSystem $ex | Out-Null
    if (-not (Test-Path -LiteralPath $out)) { return [PSCustomObject]@{ Passed = 0; Failed = 1; FailedNames = @("the test run did not finish (exit $LASTEXITCODE)") } }
    return (Get-Content -LiteralPath $out -Raw | ConvertFrom-Json)
}

function Set-BastionPatch([string]$Root, $Patch) {
    $path = Join-Path $Root ($Patch.File -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path)) { return "file $($Patch.File) is missing" }
    $text = [System.IO.File]::ReadAllText($path)
    $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $find = ([string]$Patch.Find) -replace "`r?`n", $nl
    $replace = ([string]$Patch.Replace) -replace "`r?`n", $nl
    $count = ([regex]::Matches($text, [regex]::Escape($find))).Count
    if ($count -ne 1) { return ("the text to change is found {0} times in {1} (it must be found exactly once; update the patch)" -f $count, $Patch.File) }
    $text = $text.Replace($find, $replace)
    [System.IO.File]::WriteAllText($path, $text, $utf8)
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
    if (@($errors).Count -gt 0) { return ("the patched {0} does not parse: {1}" -f $Patch.File, $errors[0].Message) }
    if ($Patch.File -like "src/*") {
        $null = & $hostExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $Root "tools\New-BastionSourceManifest.ps1") -SrcDir (Join-Path $Root "src") 2>&1
        if ($LASTEXITCODE -ne 0) { return "the source manifest of the copy could not be rebuilt" }
    }
    return $null
}

$results = [System.Collections.Generic.List[object]]::new()
$started = Get-Date
Write-Host ("Known bad patches: {0} on PowerShell {1}; System tests {2}; administrator {3}" -f $patches.Count, $PSVersionTable.PSVersion, $(if ($allowSystem) { "on" } else { "off (CI only)" }), $isAdmin)
try {
    # The unchanged copy must pass the same tests, or a "caught" patch would prove nothing.
    $baseFiles = @($patches | ForEach-Object { @($_.Tests) } | Sort-Object -Unique)
    $baseCopy = New-BastionRepoCopy "baseline"
    $base = Invoke-BastionChildPester -Root $baseCopy -Files $baseFiles -Tag "baseline"
    if ([int]$base.Failed -gt 0) {
        Write-Host ("The unchanged copy already fails ({0}), so no patch can be judged. Fix the suite first." -f (@($base.FailedNames) -join "; ")) -ForegroundColor Red
        exit 1
    }
    Write-Host ("Unchanged copy passes: {0} tests in {1} file(s)." -f $base.Passed, $baseFiles.Count)
    Remove-Item -LiteralPath $baseCopy -Recurse -Force

    foreach ($p in $patches) {
        $t0 = Get-Date
        $copy = New-BastionRepoCopy $p.Id
        $row = [ordered]@{ Id = $p.Id; What = $p.What; Result = ""; CaughtBy = ""; Seconds = 0 }
        $problem = Set-BastionPatch -Root $copy -Patch $p
        if ($problem) {
            $row.Result = "Broken"; $row.CaughtBy = $problem
        } elseif (($p.NeedsSystem -and -not $allowSystem) -or ($p.NeedsAdmin -and -not $isAdmin)) {
            $row.Result = "NotCheckedHere"; $row.CaughtBy = $(if ($p.NeedsSystem) { "needs the System tests (CI only)" } else { "needs an administrator PowerShell" })
        } else {
            $r = $null
            if (-not $FullSuite) { $r = Invoke-BastionChildPester -Root $copy -Files @($p.Tests) -Tag "$($p.Id)-own" }
            if ($FullSuite -or [int]$r.Failed -eq 0) { $r = Invoke-BastionChildPester -Root $copy -Files @() -Tag "$($p.Id)-all" }
            if ([int]$r.Failed -gt 0) { $row.Result = "Caught"; $row.CaughtBy = (@($r.FailedNames) | Select-Object -First 1) }
            else { $row.Result = "Survived"; $row.CaughtBy = ("the whole suite passed ({0} tests) with this bug in place" -f $r.Passed) }
        }
        Remove-Item -LiteralPath $copy -Recurse -Force
        $row.Seconds = [int]((Get-Date) - $t0).TotalSeconds
        $colour = switch ($row.Result) { "Caught" { "Green" } "NotCheckedHere" { "Yellow" } default { "Red" } }
        Write-Host ("  {0,-15} {1}: {2}" -f $row.Result, $p.Id, $p.What) -ForegroundColor $colour
        Write-Host ("                  {0} ({1} s)" -f $row.CaughtBy, $row.Seconds) -ForegroundColor DarkGray
        [void]$results.Add([PSCustomObject]$row)
    }
} finally {
    if (Test-Path -LiteralPath $workRoot) { Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

$caught = @($results | Where-Object { $_.Result -eq "Caught" }).Count
$survived = @($results | Where-Object { $_.Result -eq "Survived" })
$broken = @($results | Where-Object { $_.Result -eq "Broken" })
$skipped = @($results | Where-Object { $_.Result -eq "NotCheckedHere" }).Count
$summary = "Known bad patches: caught {0}, survived {1}, broken {2}, not checked here {3} ({4} min)." -f $caught, $survived.Count, $broken.Count, $skipped, [int]((Get-Date) - $started).TotalMinutes
Write-Host ""
Write-Host $summary
if ($ResultPath) { [System.IO.File]::WriteAllText($ResultPath, (@{ Summary = $summary; Patches = @($results) } | ConvertTo-Json -Depth 4), $utf8) }
if ($env:GITHUB_STEP_SUMMARY) {
    $md = @("### Known bad patches (PowerShell $($PSVersionTable.PSVersion))", "", $summary, "", "| Result | Patch | Caught by |", "|---|---|---|")
    foreach ($r in $results) { $md += ("| {0} | {1}: {2} | {3} |" -f $r.Result, $r.Id, $r.What, (([string]$r.CaughtBy) -replace '\|', '/')) }
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value ($md -join "`n") -Encoding UTF8
}
foreach ($s in $survived) { Write-Host ("SURVIVED: {0} ({1}). The tests did not notice this bug; add a test that fails with it." -f $s.Id, $s.What) -ForegroundColor Red }
foreach ($b in $broken) { Write-Host ("BROKEN PATCH: {0}: {1}" -f $b.Id, $b.CaughtBy) -ForegroundColor Red }
if ($survived.Count -gt 0 -or $broken.Count -gt 0) { exit 1 }
exit 0
