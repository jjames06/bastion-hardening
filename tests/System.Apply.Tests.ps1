#Requires -Version 5.1
# CODEMAP FILE: tests/System.Apply.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). The restore-point gate in front of Apply: Apply refuses to start
#       without a restore point unless the user types YES, and proceeds once YES is given.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-ApplyHardening and Confirm-RestorePointBeforeApply with prompts, restore-point
#        status and the one registry write re-mocked. Everything else stays in the safety net.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "Apply restore-point gate" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        Mock Clear-BastionScreen { }
        Mock Wait-ForKey { }
        Mock Start-Sleep { }
        Mock Write-EventLog { }
        Mock New-EventLog { }
        Mock Read-BastionExactYesNo { "N" }   # 16.0 or 16.0.1 record question: keep using it (the N path)
        $script:LoggingOnly = @("Write-EventLog", "New-EventLog")
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-ItemProperty

        $script:DoKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
        function Set-OnlyDeliveryOptimization {
            foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
            $script:Sections["DeliveryOptimization"] = $true
        }
        function Get-NoPointStatus {
            [ordered]@{ Ok = $true; HasAny = $false; HasRecent = $false; RecentHours = 48; Points = @(); RecentPoints = @(); Error = "" }
        }
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    BeforeEach {
        Set-OnlyDeliveryOptimization
        if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
        Mock Read-YesNo { "N" }
    }

    It "refuses when there is no restore point and the user does not type YES" {
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "2" }      # 2 = continue without a restore point
        Mock Read-ConfirmYes { $false }   # but does not confirm
        Invoke-ApplyHardening

        Should -Invoke Read-ConfirmYes -Times 1 -Exactly -ParameterFilter { $Prompt -match "NO fresh restore point" }
        Should -Invoke Read-ConfirmYes -Times 0 -ParameterFilter { $Prompt -match "begin Apply" }
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:LoggingOnly
    }

    It "refuses when the user cancels at the restore-point menu" {
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "0" }
        Mock Read-ConfirmYes { $true }
        Invoke-ApplyHardening

        Should -Invoke Read-ConfirmYes -Times 0
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:LoggingOnly
    }

    It "refuses when restore points cannot be checked and the user declines both prompts" {
        Mock Get-RestorePointStatus { [ordered]@{ Ok = $false; HasAny = $false; HasRecent = $false; Points = @(); RecentPoints = @(); Error = "System Restore off" } }
        Mock Read-ConfirmYes { $false }
        Invoke-ApplyHardening

        Should -Invoke Read-YesNo -Times 1 -ParameterFilter { $Prompt -match "create a restore point now" }
        Should -Invoke Read-ConfirmYes -Times 1 -Exactly -ParameterFilter { $Prompt -match "WITHOUT a verified restore point" }
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:LoggingOnly
    }

    It "refuses when a restore point create fails and the user does not type YES" {
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "1" }      # 1 = create one now
        Mock Read-Host { "" }             # accept the suggested name
        Mock Checkpoint-Computer { throw "System Protection is off" }
        Mock Read-ConfirmYes { $false }
        Invoke-ApplyHardening

        Should -Invoke Checkpoint-Computer -Times 1 -Exactly -ParameterFilter { $RestorePointType -eq "MODIFY_SETTINGS" }
        Should -Invoke Read-ConfirmYes -Times 1 -Exactly -ParameterFilter { $Prompt -match "WITHOUT a restore point" }
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Assert-BastionNoSystemChange -Except ($script:LoggingOnly + "Checkpoint-Computer")
    }

    It "proceeds after a created restore point plus YES, and writes undo data" {
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "1" }
        Mock Read-Host { "" }
        Mock Checkpoint-Computer { }
        Mock Read-ConfirmYes { $true }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq $script:DoKey }
        Mock Get-ItemProperty { [PSCustomObject]@{ DODownloadMode = 1 } } -ParameterFilter { $Path -eq $script:DoKey }
        Mock New-ItemProperty { } -ParameterFilter { $Path -eq $script:DoKey -and $Name -eq "DODownloadMode" }
        Invoke-ApplyHardening

        Should -Invoke Checkpoint-Computer -Times 1 -Exactly
        Should -Invoke Read-ConfirmYes -Times 1 -Exactly -ParameterFilter { $Prompt -match "begin Apply" }
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Path -eq $script:DoKey -and $Name -eq "DODownloadMode" -and $Value -eq 0 }
        $undo = Get-Content -LiteralPath $script:undoFile -Raw | ConvertFrom-Json
        @($undo.SectionsRun) | Should -Be @("DeliveryOptimization")
        Assert-BastionNoSystemChange -Except ($script:LoggingOnly + "Checkpoint-Computer" + "New-ItemProperty")
    }

    It "proceeds without a restore point only when the user types YES twice" {
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "2" }
        Mock Read-ConfirmYes { $true }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq $script:DoKey }
        Mock Get-ItemProperty { [PSCustomObject]@{ DODownloadMode = 0 } } -ParameterFilter { $Path -eq $script:DoKey }
        Invoke-ApplyHardening

        Should -Invoke Read-ConfirmYes -Times 2 -Exactly
        Test-Path -LiteralPath $script:undoFile | Should -BeTrue
        Assert-BastionNoSystemChange -Except $script:LoggingOnly
    }

    It "review 5: DNS with no adapter to change: no 'DNS/DoH were applied' line and no stray True" {
        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        $script:Sections["DNS"] = $true
        $script:DnsProviderId = "Quad9"
        $script:ApplyShown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:ApplyShown.Add([string]$Object) }
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "2" }
        Mock Read-ConfirmYes { $true }
        Mock Get-BastionDnsAdapters { @() }
        Mock Clear-DnsClientCache { }
        $out = @(Invoke-ApplyHardening)
        ($script:ApplyShown -join "`n") | Should -Not -Match "DNS/DoH were applied" -Because "no adapter was changed"
        @($out | Where-Object { $_ -is [bool] }).Count | Should -Be 0 -Because "Apply prints no stray True or False"
        Assert-BastionNoSystemChange -Except ($script:LoggingOnly + "Clear-DnsClientCache")
    }

    It "review 5: DNS that really changes an adapter says 'DNS/DoH were applied' once, with no stray True" {
        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        $script:Sections["DNS"] = $true
        $script:DnsProviderId = "Quad9"
        $script:ApplyShown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:ApplyShown.Add([string]$Object) }
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-MenuChoice { "2" }
        Mock Read-ConfirmYes { $true }
        Mock Get-BastionDnsAdapters { @([PSCustomObject]@{ Name = "Ethernet"; ifIndex = 7; InterfaceGuid = "{11111111-2222-3333-4444-555555555555}" }) }
        Mock Test-AdapterDnsMatchesProvider { $false }
        Mock Get-BastionDnsSnapshot { [ordered]@{ CapturedAt = "t"; Version = 2; Adapters = @([ordered]@{ Name = "Ethernet"; InterfaceIndex = 7; Servers = @("192.168.1.1"); WasEmpty = $false; DohEntries = @() }) } }
        Mock Set-DnsClientServerAddress { }
        Mock Enable-BastionDnsOverHttpsForAdapter { 0 }
        Mock Clear-DnsClientCache { }
        $out = @(Invoke-ApplyHardening)
        Should -Invoke Set-DnsClientServerAddress -Times 1 -Exactly
        @($script:ApplyShown | Where-Object { $_ -match "DNS/DoH were applied" }).Count | Should -Be 1
        @($out | Where-Object { $_ -is [bool] }).Count | Should -Be 0
        Assert-BastionNoSystemChange -Except ($script:LoggingOnly + "Clear-DnsClientCache" + "Set-DnsClientServerAddress")
    }

    It "does nothing at all when no section is enabled" {
        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        Mock Get-RestorePointStatus { Get-NoPointStatus }
        Mock Read-ConfirmYes { $true }
        Invoke-ApplyHardening

        Should -Invoke Get-RestorePointStatus -Times 0
        Should -Invoke Read-ConfirmYes -Times 0
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:LoggingOnly
    }
}
