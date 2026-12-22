#Requires -Version 5.1
# CODEMAP FILE: tests/MutationVerdict.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure. The known bad patch check counts a patch as "caught" only when a test failed on its
#       own (16.0.3, small item P11). Tests that Pester marks failed only because a setup block
#       (BeforeAll) crashed, for example because the patched module no longer loads, make the
#       patch "broken". Before 16.0.3 such a run counted as "caught".
# Called by: Invoke-Pester (tests/Invoke-BastionTests.ps1, CI).
# Calls: tools/BastionMutationVerdict.ps1; one child PowerShell running Pester on a tiny test folder
#        under TestDrive (no Bastion code, no Windows change).
# Invariants: Pure; never changes Windows.
# Map: docs/TESTING.md ("Known bad patches").

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    . (Join-Path $script:BastionRepoRoot "tools\BastionMutationVerdict.ps1")
}

Describe "Known bad patch verdicts (16.0.3, P11)" {
    It "tests that failed only because their setup crashed make the patch broken, not caught" {
        $v = Get-BastionMutationVerdict -Result ([PSCustomObject]@{ Passed = 10; Failed = 2; RealFailed = 0; FailedBlocks = 1; FailedContainers = 0 })
        $v.Result | Should -Be "Broken"
        $v.Why | Should -Match "setup crashed"
    }

    It "a summary from an older child with failures but no RealFailed count is broken, not caught" {
        (Get-BastionMutationVerdict -Result ([PSCustomObject]@{ Passed = 10; Failed = 2; FailedContainers = 0 })).Result | Should -Be "Broken"
    }

    It "a test that failed on its own makes the patch caught, also when another file crashed" {
        (Get-BastionMutationVerdict -Result ([PSCustomObject]@{ Passed = 10; Failed = 3; RealFailed = 1; FailedBlocks = 1; FailedContainers = 1 })).Result | Should -Be "Caught"
    }

    It "<Label>" -ForEach @(
        @{ Label = "a run that did not finish is broken"; R = $null; Want = "Broken" }
        @{ Label = "a test file that could not load, with no failed test, is broken"; R = [PSCustomObject]@{ Passed = 10; Failed = 0; RealFailed = 0; FailedBlocks = 0; FailedContainers = 1; ContainerNames = @("x.Tests.ps1") }; Want = "Broken" }
        @{ Label = "a run where everything passed means the patch survived"; R = [PSCustomObject]@{ Passed = 10; Failed = 0; RealFailed = 0; FailedBlocks = 0; FailedContainers = 0 }; Want = "Survived" }
    ) {
        (Get-BastionMutationVerdict -Result $R).Result | Should -Be $Want
    }

    It "on a real Pester run, only the test with its own failed assertion counts; tests under a crashed BeforeAll do not" {
        $dir = Join-Path $TestDrive "probe"
        New-Item -ItemType Directory -Path $dir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $dir "crash.Tests.ps1"), 'Describe "crash" { BeforeAll { throw "module failed to load" }; It "a" { 1 | Should -Be 1 }; It "b" { 1 | Should -Be 1 } }')
        [System.IO.File]::WriteAllText((Join-Path $dir "real.Tests.ps1"), 'Describe "real" { It "wrong" { 1 | Should -Be 2 } }')
        $out = Join-Path $TestDrive "probe.json"
        $verdict = Join-Path $script:BastionRepoRoot "tools\BastionMutationVerdict.ps1"
        $child = Join-Path $TestDrive "probe.ps1"
        [System.IO.File]::WriteAllText($child, @'
param([string]$Dir, [string]$Out, [string]$Verdict)
. $Verdict
Import-Module Pester -MinimumVersion 5.5.0
$c = New-PesterConfiguration
$c.Run.Path = $Dir
$c.Run.PassThru = $true
$c.Output.Verbosity = "None"
$r = Invoke-Pester -Configuration $c
$real = @(Get-BastionMutationRealFailure -Failed $r.Failed | ForEach-Object { $_.ExpandedPath })
[System.IO.File]::WriteAllText($Out, (@{ Failed = $r.FailedCount; Real = $real } | ConvertTo-Json))
'@)
        $hostExe = if ($PSVersionTable.PSEdition -eq "Core") { (Get-Process -Id $PID).Path } else { Join-Path $PSHOME "powershell.exe" }
        & $hostExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $child -Dir $dir -Out $out -Verdict $verdict | Out-Null
        $j = Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
        [int]$j.Failed | Should -Be 3 -Because "Pester counts the two tests under the crashed BeforeAll as failed"
        @($j.Real) | Should -Be @("real.wrong")
    }
}
