#Requires -Version 5.1
# CODEMAP FILE: tests/System.DryRun.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Runs the real Invoke-DryRun with every section on and with every
#       section off, and proves it makes ZERO system-changing calls and prints its report.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-DryRun. Read-only queries run live on the runner; every write is in the safety net.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "Dry Run makes no system changes" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        # UI only: no console clear, no key wait on a headless runner.
        Mock Clear-BastionScreen { }
        Mock Wait-ForKey { }
        Mock Read-Host { throw "Dry Run must not prompt" }
        # Write-Log mirrors every line to the Application event log. That is logging, not
        # hardening, so these two are re-mocked as no-ops and excluded from the zero-call check.
        Mock Write-EventLog { }
        Mock New-EventLog { }
        $script:LoggingOnly = @("Write-EventLog", "New-EventLog")
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    It "with every section on: zero system-changing calls and a full report" {
        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $true }
        $script:DnsProviderId = "Quad9"
        $out = (Invoke-DryRun 6>&1 | ForEach-Object { "$_" }) -join "`n"

        Assert-BastionNoSystemChange -Except $script:LoggingOnly
        $out | Should -Match "DRY RUN \(NO CHANGES\)"
        $out | Should -Match "Summary: Would change=\d+  Already OK=\d+  Skipped=\d+"
        $out | Should -Match "No changes were made"
        foreach ($section in @("Firewall", "HighRiskServices", "SMBv1", "OneDrive", "DeliveryOptimization", "DNS",
                "Defender", "PowerShellAuditing", "ExploitProtection", "LSAProtection", "ScheduledTasks",
                "XboxGaming", "BrowserPolicies", "BloatApps", "Suggestions", "CopilotM365", "Programs",
                "RdpHostLock", "LanHygiene", "CveChecks")) {
            $out | Should -Match ([regex]::Escape("[$section]")) -Because "Dry Run reports every enabled section"
        }
        ($script:dryWould + $script:dryAlready) | Should -BeGreaterThan 0
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse -Because "Dry Run never writes Apply undo data"
    }

    It "with every section off: every section reported Skipped and nothing called" {
        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        $out = (Invoke-DryRun 6>&1 | ForEach-Object { "$_" }) -join "`n"

        Assert-BastionNoSystemChange -Except $script:LoggingOnly
        $script:drySkip | Should -Be $script:Sections.Count
        $script:dryWould | Should -Be 0
        $script:dryAlready | Should -Be 0
        $out | Should -Match ("Skipped={0}" -f $script:Sections.Count)
    }
}
