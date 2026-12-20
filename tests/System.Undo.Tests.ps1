#Requires -Version 5.1
# CODEMAP FILE: tests/System.Undo.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Undo round trips: the real Apply writes Bastion-LastApply.json for
#       services, firewall groups, DNS and the RDP host; the real Recovery Undo reads it back and
#       hands the PRIOR values to the right commands. CVE undo is DPAPI-wrapped (no plaintext).
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-ApplyHardening, Invoke-UndoHardening, Invoke-BastionCveRemediateBatch,
#        Invoke-BastionCveRevertAll. Windows reads are faked; every write is re-mocked as a recorder.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
#             DoH registry plumbing (Enable-BastionDnsOverHttpsForAdapter) is stubbed: these tests
#             are about which prior DNS servers come back, not the DoH key layout.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "Apply undo records are restored by Recovery Undo" -Tag "System" -Skip:(-not $script:AllowSystem) {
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
        Mock Read-YesNo { "N" }
        Mock Read-ConfirmYes { $true }
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-ItemProperty

        $script:TsKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"

        # ---- Fake Windows state before Apply (what Undo must bring back) ----
        $script:FakeServices = @{
            LanmanServer   = @{ Status = "Running"; StartType = "Automatic" }
            RemoteRegistry = @{ Status = "Stopped"; StartType = "Manual" }
            Spooler        = @{ Status = "Running"; StartType = "Automatic" }
            Fax            = @{ Status = "Stopped"; StartType = "Disabled" }
            TermService    = @{ Status = "Running"; StartType = "Automatic" }
        }
        Mock Get-Service {
            $n = [string]@($Name)[0]
            if (-not $script:FakeServices.ContainsKey($n)) { throw "Cannot find any service with service name '$n'." }
            [PSCustomObject]@{ Name = $n; Status = $script:FakeServices[$n].Status; StartType = $script:FakeServices[$n].StartType }
        }
        Mock Get-NetAdapter {
            @(
                [PSCustomObject]@{ Name = "Ethernet"; Status = "Up"; InterfaceDescription = "Intel(R) Ethernet Connection I219-V"; ifIndex = 7; InterfaceGuid = "{11111111-2222-3333-4444-555555555555}" }
                [PSCustomObject]@{ Name = "Wi-Fi"; Status = "Up"; InterfaceDescription = "Intel(R) Wi-Fi 6 AX201"; ifIndex = 9; InterfaceGuid = "{66666666-7777-8888-9999-000000000000}" }
            )
        }
        $script:FakeDns = @{ 7 = @("192.168.1.1", "192.168.1.2"); 9 = @() }
        Mock Get-DnsClientServerAddress {
            [PSCustomObject]@{ InterfaceIndex = $InterfaceIndex; ServerAddresses = @($script:FakeDns[[int](@($InterfaceIndex)[0])]) }
        }
        Mock Get-DnsClientDohServerAddress { $null }
        $script:FakeRules = @{
            "Remote Desktop"    = @([PSCustomObject]@{ DisplayName = "Remote Desktop - User Mode (TCP-In)"; Direction = "Inbound"; Enabled = "True" })
            "Network Discovery" = @(
                [PSCustomObject]@{ DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "True" }
                [PSCustomObject]@{ DisplayName = "Network Discovery (LLMNR-UDP-Out)"; Direction = "Outbound"; Enabled = "True" }
            )
        }
        Mock Get-NetFirewallRule {
            $g = [string]@($DisplayGroup)[0]
            if ($script:FakeRules.ContainsKey($g)) { $script:FakeRules[$g] } else { @() }
        }
        Mock Get-ItemProperty { [PSCustomObject]@{ fDenyTSConnections = 0 } } -ParameterFilter { $Path -eq $script:TsKey }
        Mock Enable-BastionDnsOverHttpsForAdapter { 0 }
        Mock Clear-BastionInterfaceDohEntries { }

        # ---- Explicit recorders for the writes Apply and Undo are expected to make ----
        Mock Set-NetFirewallProfile { }
        Mock Set-NetFirewallRule { }
        Mock Stop-Service { }
        Mock Set-Service { }
        Mock Start-Service { }
        Mock Set-DnsClientServerAddress { }
        Mock Clear-DnsClientCache { }
        Mock Set-ItemProperty { } -ParameterFilter { $Path -eq $script:TsKey -and $Name -eq "fDenyTSConnections" }
        $script:Expected = @("Write-EventLog", "New-EventLog", "Set-NetFirewallProfile", "Set-NetFirewallRule", "Stop-Service",
            "Set-Service", "Start-Service", "Set-DnsClientServerAddress", "Clear-DnsClientCache", "Set-ItemProperty")

        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        foreach ($k in @("Firewall", "HighRiskServices", "DNS", "RdpHostLock")) { $script:Sections[$k] = $true }
        $script:DnsProviderId = "Quad9"
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    It "Apply writes undo data for services, firewall groups, DNS and RDP (secrets DPAPI-only)" {
        Invoke-ApplyHardening -SkipRestorePrompt

        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq "LanmanServer" -and $StartupType -eq "Disabled" }
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq "RemoteRegistry" -and $StartupType -eq "Disabled" }
        Should -Invoke Set-Service -Times 0 -ParameterFilter { $Name -eq "Fax" }
        Should -Invoke Set-DnsClientServerAddress -Times 2 -Exactly -ParameterFilter { ($ServerAddresses -join ",") -eq "9.9.9.9,149.112.112.112" }
        Should -Invoke Set-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 1 }
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq "TermService" -and $StartupType -eq "Manual" }
        Assert-BastionNoSystemChange -Except $script:Expected

        $raw = Get-Content -LiteralPath $script:undoFile -Raw
        $undo = $raw | ConvertFrom-Json
        $svc = @{}
        foreach ($e in @($undo.DisabledServices)) { $svc[$e.Name] = $e.Original }
        $svc["LanmanServer"] | Should -Be "Automatic"
        $svc["RemoteRegistry"] | Should -Be "Manual"
        $svc["Spooler"] | Should -Be "Automatic"
        $svc.ContainsKey("Fax") | Should -BeFalse -Because "already-disabled services are not Bastion's to undo"
        @($undo.FirewallGroups) | Should -Contain "Remote Desktop"
        @($undo.FirewallGroups) | Should -Contain "Network Discovery"
        $undo.HasDnsSnapshot | Should -BeTrue
        $undo.DnsSnapshotProtected | Should -Not -BeNullOrEmpty
        $undo.RdpHostLocked | Should -BeTrue
        $undo.RdpHostPriorProtected | Should -Not -BeNullOrEmpty
        # No plaintext DNS or RDP prior on disk.
        $raw | Should -Not -Match "192\.168\.1\."
        $raw | Should -Not -Match "fDenyTSConnections"
        $raw | Should -Not -Match '"DnsSnapshot"'
        Should -Invoke Set-Acl -ParameterFilter { $LiteralPath -eq $script:undoFile } -Times 1
    }

    It "Undo restores the prior service start types, firewall groups and DNS servers; Remote Desktop stays off (review 4)" {
        Invoke-UndoHardening

        # Services: recorded originals (Spooler included: it was Automatic before Apply).
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq "LanmanServer" -and $StartupType -eq "Automatic" }
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq "RemoteRegistry" -and $StartupType -eq "Disabled" } -Because "Remote Registry never ends weaker than its Windows default, Disabled (review 6)"
        Should -Invoke Set-Service -Times 1 -ParameterFilter { $Name -eq "Spooler" -and $StartupType -eq "Automatic" }
        Should -Invoke Set-Service -Times 0 -ParameterFilter { $Name -eq "Fax" }
        # Firewall: inbound rules of each recorded group re-enabled, except remote access (review 4).
        Should -Invoke Get-NetFirewallRule -Times 0 -Exactly -Scope It -ParameterFilter { $DisplayGroup -eq "Remote Desktop" }
        Should -Invoke Get-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $DisplayGroup -eq "Network Discovery" }
        Should -Invoke Set-NetFirewallRule -Times 1 -ParameterFilter { "$Enabled" -eq "True" }
        Should -Invoke Set-NetFirewallRule -Times 0 -ParameterFilter { "$Enabled" -eq "False" }
        # DNS: decrypted snapshot, prior servers back on Ethernet, DHCP back on the empty Wi-Fi.
        Should -Invoke Set-DnsClientServerAddress -Times 1 -Exactly -ParameterFilter { $InterfaceIndex -eq 7 -and ($ServerAddresses -join ",") -eq "192.168.1.1,192.168.1.2" }
        Should -Invoke Set-DnsClientServerAddress -Times 1 -Exactly -ParameterFilter { $InterfaceIndex -eq 9 -and $ResetServerAddresses }
        Should -Invoke Clear-BastionInterfaceDohEntries -Times 1 -ParameterFilter { $InterfaceGuid -eq "{66666666-7777-8888-9999-000000000000}" }
        # RDP host (review 4): the record says allowed (0) and Automatic, but Undo keeps Remote
        # Desktop off (1), sets TermService to Manual at most, and never starts it.
        Should -Invoke Set-ItemProperty -Times 0 -Exactly -Scope It -ParameterFilter { $Value -eq 0 }
        Should -Invoke Set-ItemProperty -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq "fDenyTSConnections" -and $Value -eq 1 }
        Should -Invoke Set-Service -Times 0 -Exactly -Scope It -ParameterFilter { $Name -eq "TermService" -and $StartupType -eq "Automatic" }
        Should -Invoke Set-Service -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq "TermService" -and $StartupType -eq "Manual" }
        Should -Invoke Start-Service -Times 0 -Exactly -Scope It -ParameterFilter { $Name -eq "TermService" }
        Assert-BastionNoSystemChange -Except $script:Expected
    }

    It "Undo touches nothing when the user does not type YES" {
        Mock Read-ConfirmYes { $false }
        Invoke-UndoHardening
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "Undo restores no DNS or RDP prior when the undo blobs cannot be decrypted" {
        # The finished Undo above retired the record; bring that copy back with damaged blobs.
        $retired = @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter "Bastion-LastApply.undone-*.json" | Sort-Object Name)
        $retired.Count | Should -BeGreaterOrEqual 1
        $undo = Get-Content -LiteralPath $retired[-1].FullName -Raw | ConvertFrom-Json
        $undo.DnsSnapshotProtected = "AAAA" + $undo.DnsSnapshotProtected.Substring(4)
        $undo.RdpHostPriorProtected = "AAAA" + $undo.RdpHostPriorProtected.Substring(4)
        ($undo | ConvertTo-Json -Depth 10) | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        Mock Read-ConfirmYes { $true }
        Invoke-UndoHardening
        Should -Invoke Set-DnsClientServerAddress -Times 0
        Should -Invoke Set-ItemProperty -Times 0
    }
}

Describe "CVE undo is DPAPI-wrapped and restores prior registry values" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        Mock Write-EventLog { }
        Mock New-EventLog { }
        Mock Read-BastionExactYesNo { "N" }   # 16.0 or 16.0.1 record question: keep using it (the N path)
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-ItemProperty

        $script:WdKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
        $script:PpKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -eq $script:WdKey -or $LiteralPath -eq $script:PpKey }
        # WDigest UseLogonCredential was 1 before; Point and Print values were absent.
        Mock Get-ItemProperty { [PSCustomObject]@{ UseLogonCredential = 1 } } -ParameterFilter { $LiteralPath -eq $script:WdKey }
        # Point and Print values a fix writes exist afterwards (the revert removes only values
        # that are there, review 2 nit), so the fake key keeps what was written.
        $script:PpValues = @{}
        Mock Get-ItemProperty {
            if ($Name) {
                $n = [string]@($Name)[0]
                if ($script:PpValues.ContainsKey($n)) { return [PSCustomObject]@{ $n = $script:PpValues[$n] } }
                return $null
            }
            if ($script:PpValues.Count -gt 0) { return [PSCustomObject]$script:PpValues }
            return $null
        } -ParameterFilter { $LiteralPath -eq $script:PpKey }
        Mock New-ItemProperty { } -ParameterFilter { $LiteralPath -eq $script:WdKey }
        Mock Remove-ItemProperty { } -ParameterFilter { $LiteralPath -eq $script:WdKey }
        Mock New-ItemProperty { $script:PpValues[[string]$Name] = $Value } -ParameterFilter { $LiteralPath -eq $script:PpKey }
        Mock Remove-ItemProperty { [void]$script:PpValues.Remove([string]@($Name)[0]) } -ParameterFilter { $LiteralPath -eq $script:PpKey }

        $script:Catalog = @(Get-BastionCveCatalog)
        $script:Entries = @($script:Catalog | Where-Object { $_.Id -in @("WDIGEST", "PRINTNIGHTMARE") })
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    It "the catalog has the two registry remediations under test" {
        $script:Entries.Count | Should -Be 2
    }

    It "remediation writes Bastion-CveUndo.json with ItemsProtected only (no plaintext)" {
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:WdKey -and $Name -eq "UseLogonCredential" -and $Value -eq 0 }
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq "RestrictDriverInstallationToAdministrators" -and $Value -eq 1 }
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog", "New-ItemProperty")

        $raw = Get-Content -LiteralPath $script:cveUndoFile -Raw
        $json = $raw | ConvertFrom-Json
        $json.ItemsProtected | Should -Not -BeNullOrEmpty
        $json.PSObject.Properties.Name | Should -Not -Contain "Items"
        $raw | Should -Not -Match "WDigest"
        $raw | Should -Not -Match "UseLogonCredential"
        $raw | Should -Not -Match "PointAndPrint"
        Should -Invoke Set-Acl -Times 1 -ParameterFilter { $LiteralPath -eq $script:cveUndoFile }
    }

    It "Get-BastionCveUndo decrypts the recorded priors" {
        $u = Get-BastionCveUndo
        $items = @($u.Items)
        $items.Count | Should -Be 3
        $wd = $items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }
        $wd.Kind | Should -Be "RegDword"
        $wd.Data.Prior | Should -Be 1
        ($items | Where-Object { $_.Data.Name -eq "RestrictDriverInstallationToAdministrators" }).Data.Prior | Should -BeNullOrEmpty
    }

    It "revert deletes values that were absent before, and never puts back WDigest 1 (review 4: kept off, 0)" {
        Mock Write-Status { [void]$script:CveShown.Add([string]$Message) }
        $script:CveShown = [System.Collections.Generic.List[string]]::new()
        Invoke-BastionCveRevertAll
        Should -Invoke New-ItemProperty -Times 0 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:WdKey -and $Name -eq "UseLogonCredential" -and $Value -eq 1 }
        Should -Invoke New-ItemProperty -Times 1 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:WdKey -and $Name -eq "UseLogonCredential" -and $Value -eq 0 }
        Should -Invoke Remove-ItemProperty -Times 0 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:WdKey -and $Name -eq "UseLogonCredential" }
        ($script:CveShown -join "`n") | Should -Match "Kept secure: WDigest sign-in caching was on before"
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq "RestrictDriverInstallationToAdministrators" }
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq "NoWarningNoElevationOnInstall" }
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog", "New-ItemProperty", "Remove-ItemProperty")
    }

    It "never falls back to plaintext when DPAPI fails (previous file left unchanged)" {
        # Own starting record: the revert test above retires the file (review B1), so do not rely on test order.
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "BASE"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } }) | Should -BeTrue
        Test-Path -LiteralPath $script:cveUndoFile | Should -BeTrue
        $before = Get-Content -LiteralPath $script:cveUndoFile -Raw
        $before | Should -Not -BeNullOrEmpty
        Mock Protect-BastionBlob { $null }
        Mock Write-Status { }
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "X"; Kind = "RegDword"; Data = @{ Path = "HKLM:\PLAINTEXT-MARKER"; Name = "n"; Prior = 5 } }) | Should -BeFalse
        Should -Invoke Write-Status -ParameterFilter { $Message -match "no plaintext fallback" } -Times 1 -Exactly
        $after = Get-Content -LiteralPath $script:cveUndoFile -Raw
        $after | Should -Be $before
        $after | Should -Not -Match "PLAINTEXT-MARKER"
        # No file anywhere in the data folder may hold the plaintext (a fallback to another name must fail too).
        Get-ChildItem -LiteralPath (Split-Path -Parent $script:cveUndoFile) -File | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw } | Should -Not -Match "PLAINTEXT-MARKER"
    }

    It "reads a legacy plaintext Items file written before the DPAPI wrap" {
        @{ Timestamp = "2026-01-01"; Items = @(@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } }) } |
            ConvertTo-Json -Depth 6 | Out-File -LiteralPath $script:cveUndoFile -Encoding utf8 -Force
        @((Get-BastionCveUndo).Items).Count | Should -Be 1
    }
}
