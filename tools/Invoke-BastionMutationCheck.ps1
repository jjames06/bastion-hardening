#Requires -Version 5.1
# CODEMAP FILE: tools/Invoke-BastionMutationCheck.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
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
#             "not checked here" elsewhere, and is a failure on CI. This script never sets that
#             variable. The whole suite must pass on the unchanged copy first. A run that does not
#             finish, or where no test fails but a test file cannot load, or where tests fail only
#             because a test file's setup crashed (16.0.3), is "broken", never "caught"
#             (tools/BastionMutationVerdict.ps1). A patch caught only outside its own Tests files gets a warning.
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
$verdictScript = Join-Path $PSScriptRoot "BastionMutationVerdict.ps1"
. $verdictScript

# The child that runs Pester and writes what failed as JSON.
$childScript = Join-Path $workRoot "run-pester.ps1"
[System.IO.File]::WriteAllText($childScript, @'
param([string]$Root, [string]$Out, [string]$Files, [string]$ExcludeSystem, [string]$FullName, [string]$Verdict)
$ErrorActionPreference = "Stop"
. $Verdict
# "none" stands for no value: Windows PowerShell 5.1 drops empty arguments passed to -File.
if ($Files -eq "none") { $Files = "" }
if ($FullName -eq "none") { $FullName = "" }
Import-Module Pester -MinimumVersion 5.5.0
$cfg = New-PesterConfiguration
$paths = @($Files -split ";" | Where-Object { $_ } | ForEach-Object { Join-Path (Join-Path $Root "tests") $_ })
if ($paths.Count -eq 0) { $paths = @(Join-Path $Root "tests") }
$cfg.Run.Path = $paths
$cfg.Run.PassThru = $true
$cfg.Run.SkipRemainingOnFailure = "Run"
$cfg.Output.Verbosity = "None"
if ($ExcludeSystem -eq "1") { $cfg.Filter.ExcludeTag = @("System") }
if ($FullName) { $cfg.Filter.FullName = @($FullName -split ";" | Where-Object { $_ }) }
$r = Invoke-Pester -Configuration $cfg
$failed = @($r.Failed | ForEach-Object { $_.ExpandedPath })
# 16.0.3 (P11): tests that failed on their own, not only because a setup block crashed.
$realFailed = @(Get-BastionMutationRealFailure -Failed $r.Failed)
$files = @($realFailed | ForEach-Object {
    $f = ""
    try { $f = [string]$_.Block.BlockContainer.Item } catch { $f = "" }
    if (-not $f) { try { $f = [string]$_.ScriptBlock.File } catch { $f = "" } }
    if ($f) { Split-Path -Leaf $f }
} | Sort-Object -Unique)
$containers = @($r.FailedContainers | ForEach-Object { [string]$_.Item })
$firstError = ""
if ($realFailed.Count -gt 0) {
    try { $firstError = (([string]@($realFailed)[0].ErrorRecord[0].Exception.Message) -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) } catch { $firstError = "" }
}
$selected = @($r.Tests | Where-Object { $_.ShouldRun }).Count
$o = [ordered]@{ Passed = $r.PassedCount; Failed = $r.FailedCount; RealFailed = $realFailed.Count; FailedBlocks = @($r.FailedBlocks).Count; FailedContainers = $containers.Count; Skipped = $r.SkippedCount; NotRun = $r.NotRunCount
    FailedNames = @($realFailed | ForEach-Object { $_.ExpandedPath } | Select-Object -First 5); FailedFiles = @($files); ContainerNames = @($containers | Select-Object -First 5)
    FirstError = [string]$firstError; Selected = $selected }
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

# Returns the child's result, or $null when the run did not finish (a crash is never "caught").
function Invoke-BastionChildPester([string]$Root, [string[]]$Files, [string]$Tag, [string[]]$FullName = @()) {
    $out = Join-Path $workRoot ("result-{0}.json" -f $Tag)
    $ex = if ($allowSystem) { "0" } else { "1" }
    $fileArg = (@($Files) | Where-Object { $_ }) -join ";"
    $nameArg = (@($FullName) | Where-Object { $_ }) -join ";"
    if (-not $fileArg) { $fileArg = "none" }
    if (-not $nameArg) { $nameArg = "none" }
    & $hostExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $childScript -Root $Root -Out $out -Files $fileArg -ExcludeSystem $ex -FullName $nameArg -Verdict $verdictScript | Out-Null
    if (-not (Test-Path -LiteralPath $out)) { $script:LastChildExit = $LASTEXITCODE; return $null }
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
    # The whole suite must pass on the unchanged copy, or a "caught" patch would prove nothing.
    $baseCopy = New-BastionRepoCopy "baseline"
    $base = Invoke-BastionChildPester -Root $baseCopy -Files @() -Tag "baseline"
    if ($null -eq $base) {
        Write-Host ("The test run on the unchanged copy did not finish (exit {0}), so no patch can be judged." -f $script:LastChildExit) -ForegroundColor Red
        exit 1
    }
    if ([int]$base.Failed -gt 0 -or [int]$base.FailedContainers -gt 0) {
        Write-Host ("The unchanged copy already fails ({0}), so no patch can be judged. Fix the suite first." -f (@($base.FailedNames) + @($base.ContainerNames) -join "; ")) -ForegroundColor Red
        exit 1
    }
    Write-Host ("Unchanged copy passes the whole suite: {0} tests." -f $base.Passed)
    Remove-Item -LiteralPath $baseCopy -Recurse -Force

    foreach ($p in $patches) {
        $t0 = Get-Date
        $copy = New-BastionRepoCopy $p.Id
        $row = [ordered]@{ Id = $p.Id; What = $p.What; Result = ""; CaughtBy = ""; FirstError = ""; Note = ""; Seconds = 0 }
        $problem = Set-BastionPatch -Root $copy -Patch $p
        if ($problem) {
            $row.Result = "Broken"; $row.CaughtBy = $problem
        } elseif (($p.NeedsSystem -and -not $allowSystem) -or ($p.NeedsAdmin -and -not $isAdmin)) {
            $row.Result = "NotCheckedHere"; $row.CaughtBy = $(if ($p.NeedsSystem) { "needs the System tests (CI only)" } else { "needs an administrator PowerShell" })
        } else {
            # Narrowest first (the patch's own tests, by name when it gives names), then wider.
            $runs = [System.Collections.Generic.List[object]]::new()
            if (-not $FullSuite) {
                $names = @(@($p.FullName) | Where-Object { $_ })
                if ($names.Count -gt 0) { [void]$runs.Add(@{ Files = @($p.Tests); Names = $names; Tag = "named" }) }
                [void]$runs.Add(@{ Files = @($p.Tests); Names = @(); Tag = "own" })
            }
            [void]$runs.Add(@{ Files = @(); Names = @(); Tag = "all" })
            $r = $null
            foreach ($run in $runs) {
                $r = Invoke-BastionChildPester -Root $copy -Files $run.Files -Tag "$($p.Id)-$($run.Tag)" -FullName $run.Names
                # A stale name filter must fail loudly, not quietly fall through to the wider runs.
                if ($null -ne $r -and $run.Tag -eq "named" -and [int]$r.Selected -eq 0) { $r = "no-match"; break }
                if ($null -eq $r -or [int]$r.Failed -gt 0 -or [int]$r.FailedContainers -gt 0) { break }
            }
            if ($r -is [string] -and $r -eq "no-match") {
                $row.Result = "Broken"; $row.CaughtBy = ("the FullName filter ({0}) selects no tests; update it to the test names as Pester lists them" -f (@($p.FullName) -join "; "))
            } elseif ((Get-BastionMutationVerdict -Result $r -ExitCode $script:LastChildExit).Result -ne "Caught") {
                $v = Get-BastionMutationVerdict -Result $r -ExitCode $script:LastChildExit
                $row.Result = $v.Result; $row.CaughtBy = $v.Why
            } else {
                $row.Result = "Caught"; $row.CaughtBy = (@($r.FailedNames) | Select-Object -First 1); $row.FirstError = [string]$r.FirstError
                $outside = @(@($r.FailedFiles) | Where-Object { $_ -and @($p.Tests) -notcontains $_ })
                if ($outside.Count -gt 0 -and @(@($r.FailedFiles) | Where-Object { @($p.Tests) -contains $_ }).Count -eq 0) {
                    $row.Note = ("caught only by {0}, not by the patch's own test files ({1}); update Tests in the patch list" -f ($outside -join ", "), (@($p.Tests) -join ", "))
                }
            }
        }
        Remove-Item -LiteralPath $copy -Recurse -Force
        $row.Seconds = [int]((Get-Date) - $t0).TotalSeconds
        $colour = switch ($row.Result) { "Caught" { "Green" } "NotCheckedHere" { "Yellow" } default { "Red" } }
        Write-Host ("  {0,-15} {1}: {2}" -f $row.Result, $p.Id, $p.What) -ForegroundColor $colour
        Write-Host ("                  {0} ({1} s)" -f $row.CaughtBy, $row.Seconds) -ForegroundColor DarkGray
        if ($row.FirstError) { Write-Host ("                  first error: {0}" -f $row.FirstError) -ForegroundColor DarkGray }
        if ($row.Note) { Write-Host ("                  WARNING: {0}" -f $row.Note) -ForegroundColor Yellow }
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
    $md = @("### Known bad patches (PowerShell $($PSVersionTable.PSVersion))", "", $summary, "", "| Result | Patch | Caught by | Seconds |", "|---|---|---|---|")
    foreach ($r in $results) { $md += ("| {0} | {1}: {2} | {3} | {4} |" -f $r.Result, $r.Id, $r.What, ((("{0} {1}" -f $r.CaughtBy, $r.Note).Trim()) -replace '\|', '/'), $r.Seconds) }
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value ($md -join "`n") -Encoding UTF8
}
foreach ($s in $survived) { Write-Host ("SURVIVED: {0} ({1}). The tests did not notice this bug; add a test that fails with it." -f $s.Id, $s.What) -ForegroundColor Red }
foreach ($b in $broken) { Write-Host ("BROKEN PATCH: {0}: {1}" -f $b.Id, $b.CaughtBy) -ForegroundColor Red }
# On CI every patch must really be checked: a skipped one would hide a missing System test run.
$ciSkip = ($env:GITHUB_ACTIONS -eq "true") -and $skipped -gt 0
if ($ciSkip) { Write-Host ("{0} patch(es) were not checked on CI. CI must run the System tests for every patch." -f $skipped) -ForegroundColor Red }
if ($survived.Count -gt 0 -or $broken.Count -gt 0 -or $ciSkip) { exit 1 }
exit 0
