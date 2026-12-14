#Requires -Version 5.1
# CODEMAP FILE: tests/System.ErrorPaths.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Undo and CVE revert when the undo record cannot be used: a damaged
#       file, or DPAPI blobs another Windows user wrote. Undo must change nothing it cannot back up
#       with a record, restore what it can, and say in plain words what happened and what to do.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-UndoHardening, Invoke-BastionCveRevertAll. Every write is either denied by the
#        safety net or re-mocked as a recorder. Nothing reaches the real PC.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "Undo and CVE revert when the undo record cannot be used" -Tag "System" -Skip:(-not $script:AllowSystem) {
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
        Mock Read-ConfirmYes { $true }
        $script:Shown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
        function Get-ShownText { return ($script:Shown -join "`n") }
        function Remove-TestUndoFiles {
            foreach ($p in @($script:undoFile, $script:cveUndoFile)) {
                if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
            }
        }
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    BeforeEach {
        Remove-TestUndoFiles
        $script:Shown.Clear()
    }

    It "Undo with a damaged undo file changes nothing, does not ask for YES, and says what to do" {
        $bad = "{ damaged undo record"
        [System.IO.File]::WriteAllText($script:undoFile, $bad)
        Invoke-UndoHardening
        Should -Invoke Read-ConfirmYes -Times 0 -Exactly
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $bad
        $text = Get-ShownText
        $text | Should -Match "could not be read"
        $text | Should -Match "Nothing was changed"
        $text | Should -Match "System Restore"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "Undo with DNS and Remote Desktop priors from another Windows user restores the services and leaves DNS and RDP alone" {
        $record = [ordered]@{
            Timestamp = "2026-12-14 09:00"; ScriptVersion = $script:Config.ScriptVersion; SectionsRun = @("HighRiskServices", "DNS", "RdpHostLock")
            DisabledServices = @([ordered]@{ Name = "RemoteRegistry"; Original = "Manual" })
            FirewallGroups = @(); FirewallRulePriors = @(); ProgramsInstalledList = @()
            HasDnsSnapshot = $true; DnsSnapshotProtected = ("AAAA" + (Protect-BastionBlob -PlainText "another user").Substring(4))
            RdpHostLocked = $true; RdpHostPriorProtected = ("AAAA" + (Protect-BastionBlob -PlainText "another user").Substring(4))
            ApplyAccount = "OTHERPC\alice"
        }
        ($record | ConvertTo-Json -Depth 6) | Out-File -LiteralPath $script:undoFile -Encoding utf8
        Mock Get-ServiceState { [PSCustomObject]@{ Name = $Name; Status = "Stopped"; StartType = "Disabled" } }
        Mock Set-Service { }
        Mock Start-Service { }
        Invoke-UndoHardening
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq "RemoteRegistry" -and $StartupType -eq "Manual" }
        Should -Invoke Set-Service -Times 0 -Exactly -ParameterFilter { $Name -eq "TermService" }
        $text = Get-ShownText
        $text | Should -Match "DNS was not changed"
        $text | Should -Match "Remote Desktop was not changed"
        $text | Should -Match ([regex]::Escape("OTHERPC\alice"))
        $text | Should -Match "could not restore 2"
        # The unrestored DNS and RDP parts stay for the account that can read them; the service is done.
        $left = Read-BastionUndoData
        $left.DnsSnapshotProtected | Should -Be $record.DnsSnapshotProtected
        $left.RdpHostPriorProtected | Should -Be $record.RdpHostPriorProtected
        @($left.DisabledServices | Where-Object { $_ }).Count | Should -Be 0
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog", "Set-Service", "Start-Service")
    }

    It "Undo with a planted record owned by a standard user changes nothing, does not ask for YES, and keeps the file (review 2, BL2)" {
        # Would turn every firewall profile off and set a service, if Bastion trusted it.
        $forged = [ordered]@{ Timestamp = "t"; ScriptVersion = $script:Config.ScriptVersion; ApplyAccount = (Get-BastionCurrentAccountName)
            DisabledServices = @([ordered]@{ Name = "RemoteRegistry"; Original = "Automatic" })
            FirewallGroups = @(); FirewallRulePriors = @()
            FirewallProfilePriors = @("Domain", "Private", "Public" | ForEach-Object { [ordered]@{ Name = $_; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Allow" } }) }
        $json = $forged | ConvertTo-Json -Depth 8
        $json | Out-File -LiteralPath $script:undoFile -Encoding utf8
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        $script:PlantSid = "S-1-5-21-1111111111-2222222222-3333333333-1001"
        Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = $script:PlantSid; Writers = @($script:PlantSid) } } -ParameterFilter { $Path -eq $script:undoFile }
        Mock Get-ServiceState { [PSCustomObject]@{ Name = $Name; Status = "Stopped"; StartType = "Disabled" } }
        Invoke-UndoHardening
        Should -Invoke Read-ConfirmYes -Times 0 -Exactly
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        $text = Get-ShownText
        $text | Should -Match "did not use its undo record"
        $text | Should -Match "Nothing was changed"
        $text | Should -Match "System Restore"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "CVE revert with a damaged CVE undo file changes nothing and says what to do" {
        $bad = "not json at all"
        [System.IO.File]::WriteAllText($script:cveUndoFile, $bad)
        Invoke-BastionCveRevertAll
        [System.IO.File]::ReadAllText($script:cveUndoFile) | Should -Be $bad
        $text = Get-ShownText
        $text | Should -Match "could not be read"
        $text | Should -Match "Nothing was changed"
        $text | Should -Not -Match "No Bastion CVE undo file"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "CVE revert with a CVE undo record from another Windows user changes nothing and says which account can use it" {
        $payload = [ordered]@{ Timestamp = (Get-Date).ToString("o"); ScriptVersion = $script:Config.ScriptVersion; ApplyAccount = "OTHERPC\alice"; ItemsProtected = ("AAAA" + (Protect-BastionBlob -PlainText "another user").Substring(4)) }
        ($payload | ConvertTo-Json) | Out-File -LiteralPath $script:cveUndoFile -Encoding utf8
        Invoke-BastionCveRevertAll
        $text = Get-ShownText
        $text | Should -Match ([regex]::Escape("OTHERPC\alice"))
        $text | Should -Match "Nothing was changed"
        $text | Should -Not -Match "No Bastion CVE undo file"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }
}
