#Requires -Version 5.1
# CODEMAP FILE: tools/BastionMutationVerdict.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Decides what one known bad patch run proved, for tools/Invoke-BastionMutationCheck.ps1.
#       16.0.3 (small item P11): a test that "fails" only because its Describe's setup (BeforeAll)
#       crashed, for example because the patched module no longer loads, proves nothing about the
#       tests. Pester counts such tests as failed with no error of their own (Pester 6.3.0, checked
#       December 19, 2026). Before 16.0.3 that counted as "caught"; now it is "broken".
# Called by: tools/Invoke-BastionMutationCheck.ps1 (dot-sourced), tests/MutationVerdict.Tests.ps1.
# Calls: nothing (pure).
# Invariants: Only a test with its own failed assertion or error makes a patch "caught".
# Map: docs/TESTING.md ("Known bad patches").

function Get-BastionMutationVerdict {
    <#
      Purpose:
        Turn the child Pester run's summary into Caught, Survived or Broken (with the reason).
      Input:
        $Result: the child's JSON summary (Failed, RealFailed, FailedBlocks, FailedContainers,
        ContainerNames, Passed), or $null when the run did not finish.
      Return:
        @{ Result = "Caught" | "Survived" | "Broken"; Why = <plain words> }
    #>
    param($Result, [int]$ExitCode = 0)
    if ($null -eq $Result) {
        return @{ Result = "Broken"; Why = ("the test run did not finish (exit {0}); a crash proves nothing about the tests" -f $ExitCode) }
    }
    $failed = 0; $real = 0; $blocks = 0; $containers = 0
    try { $failed = [int]$Result.Failed } catch { $failed = 0 }
    # A summary without RealFailed comes from an older child; its failures are then all treated as setup crashes.
    try { if ($null -ne $Result.RealFailed) { $real = [int]$Result.RealFailed } } catch { $real = 0 }
    try { if ($null -ne $Result.FailedBlocks) { $blocks = [int]$Result.FailedBlocks } } catch { $blocks = 0 }
    try { $containers = [int]$Result.FailedContainers } catch { $containers = 0 }
    if ($real -gt 0) { return @{ Result = "Caught"; Why = "" } }
    if ($failed -gt 0 -or $blocks -gt 0) {
        return @{ Result = "Broken"; Why = "tests failed only because a test file's setup crashed (for example the patched code no longer loads); that proves nothing about the tests" }
    }
    if ($containers -gt 0) {
        return @{ Result = "Broken"; Why = ("no test failed, but a test file could not run ({0}); that proves nothing about the tests" -f (@($Result.ContainerNames) -join ", ")) }
    }
    return @{ Result = "Survived"; Why = ("the whole suite passed ({0} tests) with this bug in place" -f $Result.Passed) }
}

function Get-BastionMutationRealFailure {
    <#
      Purpose:
        The failed tests that failed on their own (an assertion or error inside the It), leaving
        out tests Pester marks failed only because a BeforeAll or other setup block crashed.
      Return:
        The Pester test objects.
    #>
    param($Failed)
    return @(@($Failed) | Where-Object { $_ -and @(@($_.ErrorRecord) | Where-Object { $null -ne $_ }).Count -gt 0 })
}
