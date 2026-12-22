#Requires -Version 5.1
# CODEMAP FILE: tests/System.UndoMerge.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Apply twice (second time with everything already hardened and a
#       different DNS provider), then Undo: Windows must be back to the state from BEFORE the first
#       Apply, rule by rule for the firewall. Also Undo from a 16.0.1 undo file, and CVE remediation
#       twice followed by revert.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-ApplyHardening, Invoke-UndoHardening, Invoke-BastionCveRemediateBatch,
#        Invoke-BastionCveRevertAll. Windows is a set of in-memory fakes; every write is re-mocked
#        as a recorder that updates those fakes. Nothing reaches the real PC.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "Undo brings back the state from before the first Apply" -Tag "System" -Skip:(-not $script:AllowSystem) {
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
        $script:FixtureDir = Join-Path $PSScriptRoot "fixtures"
        $script:Expected = @("Write-EventLog", "New-EventLog", "Set-NetFirewallProfile", "Set-NetFirewallRule", "Stop-Service",
            "Set-Service", "Start-Service", "Set-DnsClientServerAddress", "Clear-DnsClientCache", "Set-ItemProperty")

        # Fake Windows: every read below returns these objects; every write mock changes them.
        function Reset-FakeWindows {
            $script:FakeServices = @{
                LanmanServer   = @{ Status = "Running"; StartType = "Automatic" }
                RemoteRegistry = @{ Status = "Stopped"; StartType = "Manual" }
                Spooler        = @{ Status = "Running"; StartType = "Automatic" }
                Fax            = @{ Status = "Stopped"; StartType = "Disabled" }
                TermService    = @{ Status = "Running"; StartType = "Automatic" }
            }
            $script:FakeRules = @{
                "Remote Desktop"    = @(
                    [PSCustomObject]@{ Name = "RemoteDesktop-UserMode-In-TCP"; DisplayName = "Remote Desktop - User Mode (TCP-In)"; Direction = "Inbound"; Enabled = "True" }
                    # Off before Bastion ever ran: Undo must leave it off.
                    [PSCustomObject]@{ Name = "RemoteDesktop-Shadow-In-TCP"; DisplayName = "Remote Desktop - Shadow (TCP-In)"; Direction = "Inbound"; Enabled = "False" }
                )
                "Network Discovery" = @(
                    [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "True" }
                    # On in Windows by default (Private networks), but off on this PC before Apply.
                    [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP-Active"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "False" }
                    [PSCustomObject]@{ Name = "NETDIS-LLMNR-Out-UDP"; DisplayName = "Network Discovery (LLMNR-UDP-Out)"; Direction = "Outbound"; Enabled = "True" }
                )
            }
            $script:FakeDns = @{ 7 = @("192.168.1.1", "192.168.1.2"); 9 = @() }
            $script:FakeTs = @{ fDenyTSConnections = 0 }
            $script:FakeProfiles = @{
                Domain  = @{ Enabled = "True"; DefaultInboundAction = "NotConfigured"; DefaultOutboundAction = "NotConfigured" }
                Private = @{ Enabled = "True"; DefaultInboundAction = "NotConfigured"; DefaultOutboundAction = "NotConfigured" }
                Public  = @{ Enabled = "True"; DefaultInboundAction = "NotConfigured"; DefaultOutboundAction = "NotConfigured" }
            }
        }
        $script:Shown = [System.Collections.Generic.List[string]]::new()
        function Get-ShownText { return ($script:Shown -join "`n") }

        function Get-FakeRule([string]$Name) {
            foreach ($g in $script:FakeRules.Keys) {
                foreach ($r in $script:FakeRules[$g]) { if ($r.Name -eq $Name) { return $r } }
            }
            return $null
        }

        Mock Get-Service {
            $n = [string]@($Name)[0]
            if (-not $script:FakeServices.ContainsKey($n)) { throw "Cannot find any service with service name '$n'." }
            [PSCustomObject]@{ Name = $n; Status = $script:FakeServices[$n].Status; StartType = $script:FakeServices[$n].StartType }
        }
        Mock Set-Service {
            $n = [string]@($Name)[0]
            if ($script:FakeServices.ContainsKey($n) -and $StartupType) { $script:FakeServices[$n].StartType = [string]$StartupType }
        }
        Mock Stop-Service {
            $n = [string]@($Name)[0]
            if ($script:FakeServices.ContainsKey($n)) { $script:FakeServices[$n].Status = "Stopped" }
        }
        Mock Start-Service {
            $n = [string]@($Name)[0]
            if ($script:FakeServices.ContainsKey($n)) { $script:FakeServices[$n].Status = "Running" }
        }
        Mock Get-NetAdapter {
            @(
                [PSCustomObject]@{ Name = "Ethernet"; Status = "Up"; InterfaceDescription = "Intel(R) Ethernet Connection I219-V"; ifIndex = 7; InterfaceGuid = "{11111111-2222-3333-4444-555555555555}" }
                [PSCustomObject]@{ Name = "Wi-Fi"; Status = "Up"; InterfaceDescription = "Intel(R) Wi-Fi 6 AX201"; ifIndex = 9; InterfaceGuid = "{66666666-7777-8888-9999-000000000000}" }
            )
        }
        Mock Get-DnsClientServerAddress {
            [PSCustomObject]@{ InterfaceIndex = $InterfaceIndex; ServerAddresses = @($script:FakeDns[[int](@($InterfaceIndex)[0])]) }
        }
        Mock Set-DnsClientServerAddress {
            $i = [int](@($InterfaceIndex)[0])
            if ($ResetServerAddresses) { $script:FakeDns[$i] = @() } else { $script:FakeDns[$i] = @($ServerAddresses) }
        }
        Mock Clear-DnsClientCache { }
        Mock Get-DnsClientDohServerAddress { $null }
        Mock Enable-BastionDnsOverHttpsForAdapter { 0 }
        Mock Clear-BastionInterfaceDohEntries { }
        Mock Get-NetFirewallRule {
            $g = [string]@($DisplayGroup)[0]
            if ($script:FakeRules.ContainsKey($g)) { $script:FakeRules[$g] } else { @() }
        }
        Mock Set-NetFirewallRule {
            foreach ($r in @($InputObject)) { if ($r) { $r.Enabled = [string]$Enabled } }
        }
        # Windows' own list of shipped rules (review 5): only the "-Active" Network Discovery rule
        # is on by default; NB-Name-In for Public networks is off by default.
        $script:FakeDefaultsReadable = $true
        Mock Get-BastionFirewallDefaultRuleText {
            if (-not $script:FakeDefaultsReadable) { throw "Requested registry access is not allowed." }
            @{
                "NETDIS-NB_Name-In-UDP-Active" = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|LPort=137|"
                "NETDIS-NB_Name-In-UDP"        = "v2.33|Action=Allow|Active=FALSE|Dir=In|Protocol=17|Profile=Public|LPort=137|"
                "RemoteDesktop-UserMode-In-TCP" = "v2.33|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=3389|"
            }
        }
        Mock Get-NetFirewallProfile {
            foreach ($n in @("Domain", "Private", "Public")) {
                $p = $script:FakeProfiles[$n]
                [PSCustomObject]@{ Name = $n; Enabled = $p.Enabled; DefaultInboundAction = $p.DefaultInboundAction; DefaultOutboundAction = $p.DefaultOutboundAction }
            }
        }
        Mock Set-NetFirewallProfile {
            # Pester passes the bound parameters as $PesterBoundParameters ($PSBoundParameters is not
            # them in a mock body), and -Profile binds to -Name (review 3: before this, the fake never
            # changed, so Apply's and Undo's profile changes were not really checked).
            foreach ($n in @(@($PesterBoundParameters["Name"]) + @($PesterBoundParameters["Profile"]) | Where-Object { $_ })) {
                $p = $script:FakeProfiles[[string]$n]
                if ($PesterBoundParameters.ContainsKey("Enabled")) { $p.Enabled = [string]$Enabled }
                if ($PesterBoundParameters.ContainsKey("DefaultInboundAction")) { $p.DefaultInboundAction = [string]$DefaultInboundAction }
                if ($PesterBoundParameters.ContainsKey("DefaultOutboundAction")) { $p.DefaultOutboundAction = [string]$DefaultOutboundAction }
            }
        }
        Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
        Mock Get-ItemProperty { [PSCustomObject]@{ fDenyTSConnections = $script:FakeTs.fDenyTSConnections } } -ParameterFilter { $Path -eq $script:TsKey }
        Mock Set-ItemProperty { $script:FakeTs.fDenyTSConnections = [int]$Value } -ParameterFilter { $Path -eq $script:TsKey -and $Name -eq "fDenyTSConnections" }

        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        foreach ($k in @("Firewall", "HighRiskServices", "DNS", "RdpHostLock")) { $script:Sections[$k] = $true }
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    Context "Apply twice, then Undo" {
        BeforeAll {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            $script:DnsProviderId = "Quad9"
        }

        It "the first Apply hardens the fake PC" {
            Invoke-ApplyHardening -SkipRestorePrompt
            $script:FakeServices.LanmanServer.StartType | Should -Be "Disabled"
            $script:FakeServices.Spooler.StartType | Should -Be "Disabled"
            (Get-FakeRule "RemoteDesktop-UserMode-In-TCP").Enabled | Should -Be "False"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "False"
            (Get-FakeRule "NETDIS-LLMNR-Out-UDP").Enabled | Should -Be "True" -Because "outbound rules are not Bastion's"
            ($script:FakeDns[7] -join ",") | Should -Be "9.9.9.9,149.112.112.112"
            $script:FakeTs.fDenyTSConnections | Should -Be 1
            $script:FakeServices.TermService.StartType | Should -Be "Manual"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "the second Apply (everything already hardened, another DNS provider) keeps the first priors" {
            $script:DnsProviderId = "Cloudflare"
            Invoke-ApplyHardening -SkipRestorePrompt
            ($script:FakeDns[7] -join ",") | Should -Be "1.1.1.1,1.0.0.1"

            $undo = Read-BastionUndoData
            $svc = @{}
            foreach ($e in @($undo.DisabledServices)) { if ($e) { $svc[[string]$e.Name] = [string]$e.Original } }
            $svc["LanmanServer"] | Should -Be "Automatic"
            $svc["RemoteRegistry"] | Should -Be "Manual"
            $svc["Spooler"] | Should -Be "Automatic"
            $svc.ContainsKey("Fax") | Should -BeFalse
            @($undo.FirewallGroups) | Should -Contain "Remote Desktop"
            @($undo.FirewallGroups) | Should -Contain "Network Discovery"
            $rd = @($undo.FirewallRulePriors | Where-Object { $_.Group -eq "Remote Desktop" })
            @($rd[0].Rules | ForEach-Object { $_.Name }) | Should -Be @("RemoteDesktop-UserMode-In-TCP")
            $prior = Get-BastionRdpHostPriorFromUndo -UndoData $undo
            [int]$prior.fDenyTSConnections | Should -Be 0
            $prior.ServiceStartType | Should -Be "Automatic"
            $snap = Get-BastionDnsSnapshotFromUndo -UndoData $undo
            $eth = @($snap.Adapters | Where-Object { $_.Name -eq "Ethernet" })[0]
            (@($eth.Servers) -join ",") | Should -Be "192.168.1.1,192.168.1.2"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "Undo restores services, firewall rules (one by one) and DNS from before the first Apply; remote access stays off (review 4)" {
            $script:Shown.Clear()
            Invoke-UndoHardening
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            $script:FakeServices.RemoteRegistry.StartType | Should -Be "Disabled" -Because "Remote Registry never ends weaker than Disabled, its Windows default (review 6)"
            $script:FakeServices.Spooler.StartType | Should -Be "Automatic"
            $script:FakeServices.Fax.StartType | Should -Be "Disabled"
            (Get-FakeRule "RemoteDesktop-UserMode-In-TCP").Enabled | Should -Be "False" -Because "Undo never turns remote-access rules on (review 4)"
            (Get-FakeRule "RemoteDesktop-Shadow-In-TCP").Enabled | Should -Be "False" -Because "it was off before Bastion ran"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "True"
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.1,192.168.1.2"
            @($script:FakeDns[9]).Count | Should -Be 0
            $script:FakeTs.fDenyTSConnections | Should -Be 1 -Because "Undo never turns Remote Desktop on (review 4)"
            $script:FakeServices.TermService.StartType | Should -Be "Manual" -Because "never above Manual"
            $script:FakeServices.TermService.Status | Should -Be "Stopped" -Because "Undo never starts Remote Desktop Services"
            Should -Invoke Start-Service -Times 0 -Exactly -Scope It -ParameterFilter { $Name -eq "TermService" }
            $text = Get-ShownText
            $text | Should -Match ([regex]::Escape("Remote Desktop was on before Apply. Bastion leaves it off"))
            $text | Should -Match ([regex]::Escape("Settings > System > Remote Desktop"))
            $text | Should -Match ([regex]::Escape("Bastion left these firewall rules off: Remote Desktop"))
            foreach ($n in @("Domain", "Private", "Public")) { $script:FakeProfiles[$n].Enabled | Should -Be "True" }
            $script:FakeProfiles.Public.DefaultInboundAction | Should -Be "NotConfigured" -Because "Undo puts the firewall profile defaults back"
            $script:FakeProfiles.Private.DefaultOutboundAction | Should -Be "NotConfigured"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "a finished Undo retires the record (renamed, locked down) so the next Apply starts fresh" {
            Test-Path -LiteralPath $script:undoFile | Should -BeFalse
            $done = @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter "Bastion-LastApply.undone-*.json")
            $done.Count | Should -BeGreaterOrEqual 1
            Get-ShownText | Should -Match "could not restore 0"
        }
    }

    Context "Apply, Undo, user change, Apply, Undo (review B1)" {
        BeforeAll {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            $script:DnsProviderId = "Quad9"
        }

        It "the second Undo brings back the state from before the SECOND Apply, not the first" {
            Invoke-ApplyHardening -SkipRestorePrompt
            Invoke-UndoHardening
            # The owner changes things on purpose after the first Undo.
            $script:FakeTs.fDenyTSConnections = 1
            $script:FakeServices.TermService.StartType = "Manual"
            $script:FakeServices.RemoteRegistry.StartType = "Disabled"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled = "False"
            $script:FakeDns[7] = @("192.168.1.53")
            Invoke-ApplyHardening -SkipRestorePrompt
            Invoke-UndoHardening
            $script:FakeTs.fDenyTSConnections | Should -Be 1 -Because "the owner turned Remote Desktop off before the second Apply"
            $script:FakeServices.TermService.StartType | Should -Be "Manual"
            $script:FakeServices.RemoteRegistry.StartType | Should -Be "Disabled"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "False"
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.53"
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            Assert-BastionNoSystemChange -Except $script:Expected
        }
    }

    Context "Print Spooler" {
        BeforeEach {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            $script:Shown.Clear()
        }

        It "Undo puts Spooler back to Manual when it was Manual before Apply (not Automatic)" {
            $script:FakeServices.Spooler = @{ Status = "Stopped"; StartType = "Manual" }
            Invoke-ApplyHardening -SkipRestorePrompt
            $script:FakeServices.Spooler.StartType | Should -Be "Disabled"
            Invoke-UndoHardening
            $script:FakeServices.Spooler.StartType | Should -Be "Manual"
            $script:FakeServices.Spooler.Status | Should -Be "Stopped" -Because "Undo starts only services that were Automatic"
        }

        It "Undo leaves Spooler alone when the record has no Spooler entry, and says how to turn printing on" {
            $script:FakeServices.Spooler.StartType = "Disabled"
            $rec = @{ Timestamp = "t"; ScriptVersion = $script:Config.ScriptVersion; SectionsRun = @("HighRiskServices")
                DisabledServices = @(@{ Name = "RemoteRegistry"; Original = "Manual" }); FirewallGroups = @() }
            ($rec | ConvertTo-Json -Depth 5) | Out-File -LiteralPath $script:undoFile -Encoding utf8
            Invoke-UndoHardening
            $script:FakeServices.Spooler.StartType | Should -Be "Disabled"
            Should -Invoke Set-Service -Times 0 -Exactly -ParameterFilter { $Name -eq "Spooler" }
            $text = Get-ShownText
            $text | Should -Match "Print Spooler"
            $text | Should -Match "Recovery"
        }
    }

    Context "Undo reports what it could not restore" {
        BeforeEach {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            $script:Shown.Clear()
        }

        It "lists a service it could not restore, counts it, and keeps only that part for next time" {
            Invoke-ApplyHardening -SkipRestorePrompt
            Mock Set-Service { throw "Access is denied (test)" } -ParameterFilter { $Name -eq "LanmanServer" }
            Invoke-UndoHardening
            $text = Get-ShownText
            $text | Should -Match "could not restore 1"
            $text | Should -Match "LanmanServer"
            $text | Should -Match "Access is denied \(test\)"
            $text | Should -Not -Match "could not restore 0"
            $left = Read-BastionUndoData
            @($left.DisabledServices | ForEach-Object { $_.Name }) | Should -Be @("LanmanServer")
            @($left.FirewallGroups | Where-Object { $_ }).Count | Should -Be 0
            $script:FakeServices.Spooler.StartType | Should -Be "Automatic" -Because "the rest of Undo still ran"
            $script:FakeServices.RemoteRegistry.StartType | Should -Be "Disabled" -Because "Remote Registry never ends weaker than Disabled (review 6)"
        }

        It "with no record at all: says there is nothing to undo, asks nothing and changes nothing" {
            Invoke-UndoHardening
            Should -Invoke Read-ConfirmYes -Times 0 -Exactly -Scope It
            Should -Invoke Set-Service -Times 0 -Exactly -Scope It
            Should -Invoke Start-Service -Times 0 -Exactly -Scope It
            Get-ShownText | Should -Match "nothing to undo"
        }
    }

    Context "A crash part way through Apply keeps what was already recorded" {
        BeforeAll {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
        }

        It "the firewall record is on disk although a later section stopped Apply" {
            Mock Disable-BastionService { throw "crash (test)" }
            { Invoke-ApplyHardening -SkipRestorePrompt } | Should -Throw "*crash (test)*"
            $u = Read-BastionUndoData
            $u | Should -Not -BeNullOrEmpty
            @($u.FirewallGroups) | Should -Contain "Remote Desktop"
            @($u.FirewallProfilePriors).Count | Should -Be 3
        }
    }

    Context "Undo and Network recovery keep only what was not restored (review 2, S2, S3, S4)" {
        BeforeEach {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            $script:DnsProviderId = "Quad9"
            $script:Shown.Clear()
        }

        It "S4: Undo stopped part way leaves only the unrestored parts; the next Undo finishes the rest" {
            Invoke-ApplyHardening -SkipRestorePrompt
            # Undo restores LanmanServer, then stops (uncaught, like Ctrl+C) at Spooler.
            Mock Get-ServiceState {
                if ([string]$Name -eq "Spooler") { throw "stopped part way (test)" }
                if (-not $script:FakeServices.ContainsKey([string]$Name)) { return $null }
                [PSCustomObject]@{ Name = [string]$Name; Status = $script:FakeServices[[string]$Name].Status; StartType = $script:FakeServices[[string]$Name].StartType }
            }
            { Invoke-UndoHardening } | Should -Throw "*stopped part way (test)*"
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            $u = Read-BastionUndoData
            $names = @($u.DisabledServices | ForEach-Object { [string]$_.Name })
            $names | Should -Not -Contain "LanmanServer" -Because "it was restored before the stop"
            $names | Should -Contain "Spooler"
            $names | Should -Contain "RemoteRegistry"
            @($u.FirewallGroups) | Should -Contain "Remote Desktop"
            $u.DnsSnapshotProtected | Should -Not -BeNullOrEmpty
            $u.RdpHostPriorProtected | Should -Not -BeNullOrEmpty
            Get-ShownText | Should -Match "Undo was stopped part way"
            # The owner changes LanmanServer on purpose; the next Undo must not touch it again.
            $script:FakeServices.LanmanServer.StartType = "Manual"
            Mock Get-ServiceState {
                if (-not $script:FakeServices.ContainsKey([string]$Name)) { return $null }
                [PSCustomObject]@{ Name = [string]$Name; Status = $script:FakeServices[[string]$Name].Status; StartType = $script:FakeServices[[string]$Name].StartType }
            }
            Invoke-UndoHardening
            $script:FakeServices.LanmanServer.StartType | Should -Be "Manual"
            $script:FakeServices.Spooler.StartType | Should -Be "Automatic"
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.1,192.168.1.2"
            $script:FakeTs.fDenyTSConnections | Should -Be 1 -Because "a resumed Undo never turns Remote Desktop on either (review 4)"
            $script:FakeServices.TermService.StartType | Should -Be "Manual"
            (Get-FakeRule "RemoteDesktop-UserMode-In-TCP").Enabled | Should -Be "False" -Because "a resumed Undo keeps remote-access rules off"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "S3 (review 3): recorded rules Windows no longer has are listed once and cleared from the record, not 'could not restore' forever" {
            Invoke-ApplyHardening -SkipRestorePrompt
            # Since Apply: the Remote Desktop group is gone, and one Network Discovery rule was removed.
            [void]$script:FakeRules.Remove("Remote Desktop")
            $script:FakeRules["Network Discovery"] = @($script:FakeRules["Network Discovery"] | Where-Object { $_.Name -ne "NETDIS-NB_Name-In-UDP" })
            Mock Get-NetFirewallRule {
                $g = [string]@($DisplayGroup)[0]
                if ($script:FakeRules.ContainsKey($g)) { return $script:FakeRules[$g] }
                Write-Error -Message ("No MSFT_NetFirewallRule objects found with property 'DisplayGroup' equal to '{0}'." -f $g) -Category ObjectNotFound -ErrorAction Stop
            }
            Invoke-UndoHardening
            $text = Get-ShownText
            $text | Should -Match ([regex]::Escape("Windows no longer has these firewall rules, so there was nothing to turn back on; Bastion took them out of its undo record:"))
            $text | Should -Match ([regex]::Escape("'Network Discovery (NB-Name-In)' (Network Discovery)"))
            $text | Should -Match ([regex]::Escape("Bastion left these firewall rules off: Remote Desktop")) -Because "remote access is held off before Windows is even asked (review 4)"
            $text | Should -Not -Match "Windows no longer has this rule"
            $u = Read-BastionUndoData
            if ($u) {
                @($u.FirewallGroups) | Should -Not -Contain "Remote Desktop"
                @($u.FirewallGroups) | Should -Not -Contain "Network Discovery"
            }
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic" -Because "the rest of Undo still ran"
            # A second Undo has nothing left to say about those rules.
            $script:Shown.Clear()
            Invoke-UndoHardening
            Get-ShownText | Should -Not -Match "NB-Name-In"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "review 4: a record that says the firewall was OFF with inbound allowed: Undo turns it ON and blocking, without asking, and says how to change it" {
            $script:FakeProfiles.Public.Enabled = "False"
            $script:FakeProfiles.Public.DefaultInboundAction = "Allow"
            $script:FakeProfiles.Public.DefaultOutboundAction = "Block"
            Invoke-ApplyHardening -SkipRestorePrompt
            $script:FakeProfiles.Public.Enabled | Should -Be "True" -Because ("Apply turns the firewall on. Apply showed: " + (Get-ShownText) + " Failures: " + (@($script:ApplyFailures) -join " | "))
            $script:Shown.Clear()
            Mock Read-Host { "OFF" }
            Invoke-UndoHardening
            Should -Invoke Read-Host -Times 0 -Exactly -Scope It -Because "the review 3 'type OFF' question is gone (owner rule)"
            $script:FakeProfiles.Public.Enabled | Should -Be "True"
            $script:FakeProfiles.Public.DefaultInboundAction | Should -Be "Block"
            $script:FakeProfiles.Public.DefaultOutboundAction | Should -Be "Block" -Because "outbound is the customer's own setting, restored as recorded"
            $script:FakeProfiles.Private.DefaultInboundAction | Should -Be "NotConfigured" -Because "the other profiles are restored as recorded"
            foreach ($n in @("Domain", "Private")) { $script:FakeProfiles[$n].Enabled | Should -Be "True" }
            Should -Invoke Set-NetFirewallProfile -Times 0 -Exactly -Scope It -ParameterFilter { [string]$Enabled -eq "False" }
            Should -Invoke Set-NetFirewallProfile -Times 0 -Exactly -Scope It -ParameterFilter { [string]$DefaultInboundAction -eq "Allow" }
            $text = Get-ShownText
            $text | Should -Match ([regex]::Escape("Windows Firewall for Public networks: the record says the firewall was off and incoming connections were allowed by default before Apply. Bastion kept the firewall on"))
            $text | Should -Match ([regex]::Escape("Windows Security > Firewall and network protection"))
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic" -Because "the rest of Undo still ran"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "review 4: a 16.0 or 16.0.1 record with no firewall profile settings still sets the firewall ON for every network type" {
            foreach ($n in @("Domain", "Private", "Public")) { $script:FakeProfiles[$n].Enabled = "False" }
            $rec = @{ Timestamp = "t"; ScriptVersion = "16.0.1"; SectionsRun = @("Firewall"); DisabledServices = @(); FirewallGroups = @("Network Discovery") }
            Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($rec | ConvertTo-Json -Depth 5)
            Invoke-UndoHardening
            foreach ($n in @("Domain", "Private", "Public")) { $script:FakeProfiles[$n].Enabled | Should -Be "True" }
            Get-ShownText | Should -Match "made sure Windows Firewall is on for every network type"
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "review 4 (L3): a service with no recorded start type is never set above its safe value; Remote Registry stays Disabled" {
            $script:FakeServices.RemoteRegistry.StartType = "Disabled"
            $script:FakeServices.LanmanServer.StartType = "Disabled"
            $rec = @{ Timestamp = "t"; ScriptVersion = $script:Config.ScriptVersion; SectionsRun = @("HighRiskServices"); ApplyAccount = (Get-BastionCurrentAccountName)
                DisabledServices = @(@{ Name = "RemoteRegistry"; Original = "" }, @{ Name = "LanmanServer"; Original = $null }); FirewallGroups = @() }
            Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($rec | ConvertTo-Json -Depth 5)
            Invoke-UndoHardening
            $script:FakeServices.RemoteRegistry.StartType | Should -Be "Disabled"
            $script:FakeServices.LanmanServer.StartType | Should -Be "Manual"
            Should -Invoke Set-Service -Times 0 -Exactly -Scope It -ParameterFilter { [string]$StartupType -eq "Automatic" }
            Get-ShownText | Should -Match "never weaker than the Windows default"
        }

        It "S3: a firewall group whose rules cannot be read is listed with the reason and kept" {
            Invoke-ApplyHardening -SkipRestorePrompt
            Mock Get-NetFirewallRule {
                $g = [string]@($DisplayGroup)[0]
                if ($g -eq "Network Discovery") { throw "The RPC server is unavailable (test)" }
                if ($script:FakeRules.ContainsKey($g)) { return $script:FakeRules[$g] }
                return @()
            }
            Invoke-UndoHardening
            Get-ShownText | Should -Match ([regex]::Escape("Firewall group 'Network Discovery': Bastion could not read its rules (The RPC server is unavailable (test))"))
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "False" -Because "nothing was guessed"
            $u = Read-BastionUndoData
            @($u.FirewallGroups) | Should -Be @("Network Discovery") -Because "Remote Desktop is held off and taken out of the record (review 4)"
            @(@($u.FirewallRulePriors | Where-Object { $_.Group -eq "Network Discovery" })[0].Rules.Name) | Should -Be @("NETDIS-NB_Name-In-UDP")
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "S2: Recovery > Network 'Restore prior DNS now' takes DNS out of the record, so a later Undo leaves DNS alone" {
            Invoke-ApplyHardening -SkipRestorePrompt
            ($script:FakeDns[7] -join ",") | Should -Be "9.9.9.9,149.112.112.112"
            $script:Menu = [System.Collections.Generic.Queue[string]]::new()
            foreach ($c in @("4", "0")) { $script:Menu.Enqueue($c) }
            Mock Read-MenuChoice { $script:Menu.Dequeue() }
            Mock Read-YesNo { "Y" }
            Show-NetworkRecoveryMenu
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.1,192.168.1.2"
            $u = Read-BastionUndoData
            $u.DnsSnapshotProtected | Should -BeNullOrEmpty
            @($u.DisabledServices).Count | Should -BeGreaterThan 0 -Because "the rest of the record stays for Undo"
            # The owner then sets their own DNS; Undo must not put the old servers back.
            $script:FakeDns[7] = @("192.168.1.53")
            Mock Read-YesNo { "N" }
            Invoke-UndoHardening
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.53"
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            Assert-BastionNoSystemChange -Except $script:Expected
        }
    }

    Context "Each part is recorded before Apply changes it (review 2, S5)" {
        # At the moment of every change, the undo record on disk must already hold the value from
        # before it. That is what a stop (Ctrl+C, crash, power cut) at that moment leaves behind.
        BeforeAll {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            $script:DnsProviderId = "Quad9"
            $script:AtChange = [ordered]@{}
            function Get-RecordNow { if (Test-Path -LiteralPath $script:undoFile) { return (Read-BastionUndoData) } return $null }
        }

        It "the record holds each prior before the firewall, services, DNS and Remote Desktop change" {
            Mock Set-NetFirewallProfile {
                $u = Get-RecordNow
                $script:AtChange["profiles"] = (@($u.FirewallProfilePriors | Where-Object { $_.DefaultInboundAction -eq "NotConfigured" }).Count -eq 3)
                # Pester passes the bound parameters as $PesterBoundParameters ($PSBoundParameters is not
                # them in a mock body), and -Profile binds to -Name (review 3: before this, the fake never
                # changed, so Apply's and Undo's profile changes were not really checked).
                foreach ($n in @(@($PesterBoundParameters["Name"]) + @($PesterBoundParameters["Profile"]) | Where-Object { $_ })) {
                    $p = $script:FakeProfiles[[string]$n]
                    if ($PesterBoundParameters.ContainsKey("Enabled")) { $p.Enabled = [string]$Enabled }
                    if ($PesterBoundParameters.ContainsKey("DefaultInboundAction")) { $p.DefaultInboundAction = [string]$DefaultInboundAction }
                    if ($PesterBoundParameters.ContainsKey("DefaultOutboundAction")) { $p.DefaultOutboundAction = [string]$DefaultOutboundAction }
                }
            }
            Mock Set-NetFirewallRule {
                $u = Get-RecordNow
                $names = @($u.FirewallRulePriors | ForEach-Object { @($_.Rules) } | ForEach-Object { [string]$_.Name })
                foreach ($r in @($InputObject)) {
                    if (-not $r) { continue }
                    $script:AtChange["rule:" + $r.Name] = ($names -contains [string]$r.Name)
                    $r.Enabled = [string]$Enabled
                }
            }
            Mock Stop-Service {
                $n = [string]@($Name)[0]
                $u = Get-RecordNow
                if ($n -eq "TermService") { $script:AtChange["stop:TermService"] = ($null -ne (Get-BastionRdpHostPriorFromUndo -UndoData $u)) }
                else { $script:AtChange["stop:" + $n] = (@($u.DisabledServices | ForEach-Object { [string]$_.Name }) -contains $n) }
                if ($script:FakeServices.ContainsKey($n)) { $script:FakeServices[$n].Status = "Stopped" }
            }
            Mock Set-Service {
                $n = [string]@($Name)[0]
                $u = Get-RecordNow
                if ($n -eq "TermService") { $script:AtChange["svc:TermService"] = ($null -ne (Get-BastionRdpHostPriorFromUndo -UndoData $u)) }
                else { $script:AtChange["svc:" + $n] = (@($u.DisabledServices | Where-Object { [string]$_.Name -eq $n -and $_.Original }).Count -eq 1) }
                if ($script:FakeServices.ContainsKey($n) -and $StartupType) { $script:FakeServices[$n].StartType = [string]$StartupType }
            }
            Mock Set-DnsClientServerAddress {
                $i = [int](@($InterfaceIndex)[0])
                $snap = Get-BastionDnsSnapshotFromUndo -UndoData (Get-RecordNow)
                $script:AtChange["dns:$i"] = (@($snap.Adapters | Where-Object { [int]$_.InterfaceIndex -eq $i }).Count -eq 1)
                if ($ResetServerAddresses) { $script:FakeDns[$i] = @() } else { $script:FakeDns[$i] = @($ServerAddresses) }
            }
            Mock Set-ItemProperty {
                $script:AtChange["rdp"] = ($null -ne (Get-BastionRdpHostPriorFromUndo -UndoData (Get-RecordNow)))
                $script:FakeTs.fDenyTSConnections = [int]$Value
            } -ParameterFilter { $Path -eq $script:TsKey -and $Name -eq "fDenyTSConnections" }

            Invoke-ApplyHardening -SkipRestorePrompt

            foreach ($k in @("profiles", "rule:RemoteDesktop-UserMode-In-TCP", "rule:NETDIS-NB_Name-In-UDP",
                    "stop:LanmanServer", "svc:LanmanServer", "stop:Spooler", "svc:Spooler", "svc:RemoteRegistry",
                    "dns:7", "dns:9", "rdp", "stop:TermService", "svc:TermService")) {
                $script:AtChange.Contains($k) | Should -BeTrue -Because "Apply changes $k on this fake PC"
                $script:AtChange[$k] | Should -BeTrue -Because "the undo record must hold the value from before $k changed"
            }
            Assert-BastionNoSystemChange -Except $script:Expected
        }

        It "a stop in the middle of the services leaves a record that undoes what was already changed" {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            # Firewall done, one service turned off, then Apply stops (uncaught, like Ctrl+C or a
            # crash) on the next service it would change.
            $script:Changes = 0
            Mock Disable-BastionService {
                $n = [string]$Name
                if (-not $script:FakeServices.ContainsKey($n) -or $script:FakeServices[$n].StartType -eq "Disabled") { return $null }
                $script:Changes++
                if ($script:Changes -eq 2) { throw "stopped part way (test)" }
                $script:FakeServices[$n].Status = "Stopped"
                $script:FakeServices[$n].StartType = "Disabled"
            }
            { Invoke-ApplyHardening -SkipRestorePrompt } | Should -Throw "*stopped part way (test)*"
            $changed = @($script:FakeServices.Keys | Where-Object { $_ -ne "Fax" -and $script:FakeServices[$_].StartType -eq "Disabled" })
            $changed.Count | Should -Be 1
            $u = Read-BastionUndoData
            $recorded = @($u.DisabledServices | ForEach-Object { [string]$_.Name })
            foreach ($n in $changed) { $recorded | Should -Contain $n -Because "$n was turned off before the stop" }
            @($u.FirewallGroups) | Should -Contain "Remote Desktop"
            Invoke-UndoHardening
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            $script:FakeServices.Spooler.StartType | Should -Be "Automatic"
            $script:FakeServices.RemoteRegistry.StartType | Should -Be "Disabled" -Because "Remote Registry never ends weaker than Disabled, its Windows default (review 6)"
            (Get-FakeRule "RemoteDesktop-UserMode-In-TCP").Enabled | Should -Be "False" -Because "remote-access rules stay off (review 4)"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "True"
            Assert-BastionNoSystemChange -Except $script:Expected
        }
    }

    Context "Review 3: fail closed when the undo record cannot be saved, and the older-record question" {
        BeforeEach {
            Reset-FakeWindows
            if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
            foreach ($f in @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter "Bastion-LastApply.undone-*.json" -File -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $f.FullName -Force }
            $script:DnsProviderId = "Quad9"
            $script:Shown.Clear()
        }

        It "a part whose undo record cannot be saved changes nothing, and the summary lists it" {
            Mock Save-UndoData { $false }
            Invoke-ApplyHardening -SkipRestorePrompt
            Should -Invoke Set-NetFirewallProfile -Times 0 -Exactly
            Should -Invoke Set-NetFirewallRule -Times 0 -Exactly
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            $script:FakeServices.Spooler.StartType | Should -Be "Automatic"
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.1,192.168.1.2"
            $script:FakeTs.fDenyTSConnections | Should -Be 0
            $failures = @($script:ApplyFailures) -join "`n"
            $failures | Should -Match "Windows Firewall: nothing was changed"
            $failures | Should -Match "High-risk services: nothing was changed"
            $failures | Should -Match "DNS: nothing was changed"
            $failures | Should -Match "Remote Desktop lock: nothing was changed"
            $failures | Should -Match "run Apply again"
        }

        It "Y to the older-record question, then cancel at YES: the record is left exactly as it was" {
            $legacy = [ordered]@{ Timestamp = "2026-12-01 10:15"; ScriptVersion = "16.0.1"; SectionsRun = @("HighRiskServices")
                DisabledServices = @([ordered]@{ Name = "Spooler"; Original = "Automatic" }); FirewallGroups = @(); ProgramsInstalledList = @() }
            Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($legacy | ConvertTo-Json -Depth 6)
            $before = [System.IO.File]::ReadAllText($script:undoFile)
            Mock Read-BastionExactYesNo { "Y" } -ParameterFilter { [string]$Prompt -like "*Type N or Y*" }
            Mock Confirm-RestorePointBeforeApply { $true }
            Mock Read-ConfirmYes { $false }
            Invoke-ApplyHardening
            Should -Invoke Read-BastionExactYesNo -ParameterFilter { [string]$Prompt -like "*Type N or Y*" } -Times 1 -Exactly
            [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
            @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter "Bastion-LastApply.undone-*.json" -File).Count | Should -Be 0
            Should -Invoke Set-NetFirewallProfile -Times 0 -Exactly
        }

        It "Y, then YES: the record is set aside before anything changes" {
            $legacy = [ordered]@{ Timestamp = "2026-12-01 10:15"; ScriptVersion = "16.0.1"; SectionsRun = @("HighRiskServices")
                DisabledServices = @([ordered]@{ Name = "Spooler"; Original = "Automatic" }); FirewallGroups = @(); ProgramsInstalledList = @() }
            Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($legacy | ConvertTo-Json -Depth 6)
            Mock Read-BastionExactYesNo { "Y" } -ParameterFilter { [string]$Prompt -like "*Type N or Y*" }
            Mock Confirm-RestorePointBeforeApply { $true }
            Mock Read-ConfirmYes { $true }
            Invoke-ApplyHardening
            Should -Invoke Read-BastionExactYesNo -ParameterFilter { [string]$Prompt -like "*Type N or Y*" } -Times 1 -Exactly
            @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter "Bastion-LastApply.undone-*.json" -File).Count | Should -Be 1 -Because (Get-ShownText)
            $u = Read-BastionUndoData
            [string]$u.ApplyAccount | Should -Not -BeNullOrEmpty -Because "the new record is a 16.0.2 record"
            Assert-BastionNoSystemChange -Except $script:Expected
        }
    }

    Context "Undo from a Bastion-LastApply.json written by 16.0.1" {
        BeforeAll {
            Reset-FakeWindows
            # The PC as 16.0.1 left it: hardened.
            foreach ($n in @("LanmanServer", "RemoteRegistry", "Spooler")) { $script:FakeServices[$n].StartType = "Disabled" }
            $script:FakeServices.TermService.StartType = "Manual"
            foreach ($g in @($script:FakeRules.Keys)) {
                foreach ($r in $script:FakeRules[$g]) { if ($r.Direction -eq "Inbound") { $r.Enabled = "False" } }
            }
            $script:FakeDns[7] = @("9.9.9.9", "149.112.112.112")
            $script:FakeDns[9] = @("9.9.9.9", "149.112.112.112")
            $script:FakeTs.fDenyTSConnections = 1

            $dnsJson = '{"CapturedAt":"2026-12-01T10:15:00.0000000-05:00","Version":2,"Adapters":[{"Name":"Ethernet","InterfaceIndex":7,"InterfaceGuid":"{11111111-2222-3333-4444-555555555555}","Servers":["192.168.1.1","192.168.1.2"],"WasEmpty":false,"DohEntries":[]},{"Name":"Wi-Fi","InterfaceIndex":9,"InterfaceGuid":"{66666666-7777-8888-9999-000000000000}","Servers":[],"WasEmpty":true,"DohEntries":[]}]}'
            $rdpJson = '{"fDenyTSConnections":0,"ServiceStartType":"Automatic","ServiceStatus":"Running"}'
            $text = [System.IO.File]::ReadAllText((Join-Path $script:FixtureDir "LastApply-16.0.1.json"))
            $text = $text.Replace("__DNS_SNAPSHOT_DPAPI__", (Protect-BastionBlob -PlainText $dnsJson)).Replace("__RDP_PRIOR_DPAPI__", (Protect-BastionBlob -PlainText $rdpJson))
            Set-Content -LiteralPath $script:undoFile -Value $text -Encoding UTF8
        }

        It "review 5: Windows' default list cannot be read: a group-only record turns on nothing, says so, and keeps the group for next time" {
            $script:Shown.Clear()
            $script:FakeDefaultsReadable = $false
            $saved = [System.IO.File]::ReadAllBytes($script:undoFile)
            try {
                Invoke-UndoHardening
            } finally { $script:FakeDefaultsReadable = $true }
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "False"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP-Active").Enabled | Should -Be "False" -Because "with no Windows default list Bastion turns nothing on (fail safe)"
            $t = Get-ShownText
            $t | Should -Match "could not read Windows' own list of default firewall rules"
            $t | Should -Match "Advanced sharing settings"
            @((Read-BastionUndoData).FirewallGroups) -contains "Network Discovery" | Should -BeTrue -Because "a later Undo can still try"
            # Put the record and the fake PC back for the next test.
            [System.IO.File]::WriteAllBytes($script:undoFile, $saved)
            foreach ($n in @("LanmanServer", "RemoteRegistry", "Spooler")) { $script:FakeServices[$n].StartType = "Disabled" }
            $script:FakeServices.TermService.StartType = "Manual"
            $script:FakeDns[7] = @("9.9.9.9", "149.112.112.112")
            $script:FakeDns[9] = @("9.9.9.9", "149.112.112.112")
            foreach ($n in @("Domain", "Private", "Public")) { $script:FakeProfiles[$n].Enabled = "True" }
        }

        It "restores every 16.0.1 prior it may; a group-only firewall record turns on only the rules Windows turns on by default (review 5)" {
            $script:Shown.Clear()
            Invoke-UndoHardening
            Should -Invoke Read-BastionExactYesNo -Times 1 -Exactly -Scope It -Because "a 16.0.1 record is asked about before YES (review 2, BL1); N keeps using it"
            $script:FakeServices.LanmanServer.StartType | Should -Be "Automatic"
            $script:FakeServices.RemoteRegistry.StartType | Should -Be "Disabled" -Because "Remote Registry never ends weaker than Disabled, its Windows default (review 6)"
            $script:FakeServices.Spooler.StartType | Should -Be "Automatic"
            (Get-FakeRule "RemoteDesktop-UserMode-In-TCP").Enabled | Should -Be "False" -Because "a 16.0 group of remote-access rules is never turned on (review 4, H1c)"
            (Get-FakeRule "RemoteDesktop-Shadow-In-TCP").Enabled | Should -Be "False"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP").Enabled | Should -Be "False" -Because "off in Windows by default (Public networks): an older record that names only the group never turns on more than Windows does (review 5)"
            (Get-FakeRule "NETDIS-NB_Name-In-UDP-Active").Enabled | Should -Be "True" -Because "on in Windows by default (Private networks)"
            Get-ShownText | Should -Match "turned on only the 1 rule\(s\) Windows itself turns on by default"
            (Get-FakeRule "NETDIS-LLMNR-Out-UDP").Enabled | Should -Be "True"
            ($script:FakeDns[7] -join ",") | Should -Be "192.168.1.1,192.168.1.2"
            @($script:FakeDns[9]).Count | Should -Be 0
            $script:FakeTs.fDenyTSConnections | Should -Be 1 -Because "Undo never turns Remote Desktop on (review 4)"
            $script:FakeServices.TermService.StartType | Should -Be "Manual"
            foreach ($n in @("Domain", "Private", "Public")) { $script:FakeProfiles[$n].Enabled | Should -Be "True" }
            Get-ShownText | Should -Match ([regex]::Escape("Bastion left these firewall rules off: Remote Desktop"))
            Assert-BastionNoSystemChange -Except $script:Expected
        }
    }
}

Describe "CVE remediation twice, then revert" -Tag "System" -Skip:(-not $script:AllowSystem) {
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

        $script:FixtureDir = Join-Path $PSScriptRoot "fixtures"
        $script:WdKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
        $script:PpKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
        # Fake registry values. Absent value = key missing from the table.
        $script:FakeReg = @{}
        function Reset-FakeRegistry {
            $script:FakeReg = @{ "$($script:WdKey)|UseLogonCredential" = 1 }
        }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -eq $script:WdKey -or $LiteralPath -eq $script:PpKey }
        Mock Get-ItemProperty {
            $k = "{0}|{1}" -f [string]@($LiteralPath)[0], [string]$Name
            if ($script:FakeReg.ContainsKey($k)) { [PSCustomObject]@{ ([string]@($Name)[0]) = $script:FakeReg[$k] } } else { $null }
        } -ParameterFilter { $LiteralPath -eq $script:WdKey -or $LiteralPath -eq $script:PpKey }
        Mock New-ItemProperty { $script:FakeReg[("{0}|{1}" -f [string]@($LiteralPath)[0], [string]$Name)] = [int]$Value } -ParameterFilter { $LiteralPath -eq $script:WdKey -or $LiteralPath -eq $script:PpKey }
        Mock Remove-ItemProperty { [void]$script:FakeReg.Remove(("{0}|{1}" -f [string]@($LiteralPath)[0], [string]$Name)) } -ParameterFilter { $LiteralPath -eq $script:PpKey -or $LiteralPath -eq $script:WdKey }
        $script:Entries = @(Get-BastionCveCatalog | Where-Object { $_.Id -in @("WDIGEST", "PRINTNIGHTMARE") })
        $script:CveExpected = @("Write-EventLog", "New-EventLog", "New-ItemProperty", "Remove-ItemProperty")
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    It "a second batch over already-fixed values, then revert, brings back the values from before the first batch" {
        Reset-FakeRegistry
        if (Test-Path -LiteralPath $script:cveUndoFile) { Remove-Item -LiteralPath $script:cveUndoFile -Force }
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] | Should -Be 0
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        Invoke-BastionCveRevertAll
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] | Should -Be 0 -Because "WDigest 1 is never put back; it is kept off, 0 (review 4)"
        $script:FakeReg.ContainsKey("$($script:PpKey)|RestrictDriverInstallationToAdministrators") | Should -BeFalse
        $script:FakeReg.ContainsKey("$($script:PpKey)|NoWarningNoElevationOnInstall") | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:CveExpected
    }

    It "review 4 (M4): each value is in the undo record before it changes; a value whose save fails is skipped" {
        Reset-FakeRegistry
        if (Test-Path -LiteralPath $script:cveUndoFile) { Remove-Item -LiteralPath $script:cveUndoFile -Force }
        $script:AtWrite = @{}
        Mock New-ItemProperty {
            $u = Get-BastionCveUndo
            $script:AtWrite[[string]$Name] = (@($u.Items | Where-Object { [string]$_.Data.Name -eq [string]$Name }).Count -eq 1)
            $script:FakeReg[("{0}|{1}" -f [string]@($LiteralPath)[0], [string]$Name)] = [int]$Value
        } -ParameterFilter { $LiteralPath -eq $script:WdKey -or $LiteralPath -eq $script:PpKey }
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        foreach ($n in @("UseLogonCredential", "RestrictDriverInstallationToAdministrators", "NoWarningNoElevationOnInstall")) {
            $script:AtWrite[$n] | Should -BeTrue -Because "$n must be recorded before it is written"
        }
    }

    It "review 4 (M4): a value whose undo save fails is skipped, nothing is written, and it says so" {
        Reset-FakeRegistry
        if (Test-Path -LiteralPath $script:cveUndoFile) { Remove-Item -LiteralPath $script:cveUndoFile -Force }
        $script:M4Shown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Status { [void]$script:M4Shown.Add([string]$Message) }
        Mock Save-BastionCveUndo { $false }
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        Should -Invoke New-ItemProperty -Times 0 -Exactly -Scope It -ParameterFilter { $Name -eq "UseLogonCredential" } -Because "a fix whose undo cannot be saved changes nothing"
        Should -Invoke New-ItemProperty -Times 0 -Exactly -Scope It -ParameterFilter { $Name -eq "RestrictDriverInstallationToAdministrators" -or $Name -eq "NoWarningNoElevationOnInstall" }
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] | Should -Be 1
        ($script:M4Shown -join "`n") | Should -Match "was NOT changed, because Bastion could not save how to undo it"
        Assert-BastionNoSystemChange -Except $script:CveExpected
    }

    It "a full revert retires the CVE record, so a later batch records the value from after the revert" {
        Reset-FakeRegistry
        if (Test-Path -LiteralPath $script:cveUndoFile) { Remove-Item -LiteralPath $script:cveUndoFile -Force }
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        Invoke-BastionCveRevertAll
        Test-Path -LiteralPath $script:cveUndoFile | Should -BeFalse
        # The owner sets WDigest to 0 by hand, then runs the fixes again and reverts.
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] = 0
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        Invoke-BastionCveRevertAll
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] | Should -Be 0 -Because "the value from before the SECOND batch"
        Assert-BastionNoSystemChange -Except $script:CveExpected
    }

    It "a batch with a CVE record from another Windows account changes nothing" {
        Reset-FakeRegistry
        $payload = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; ApplyAccount = "OTHERPC\alice"; ItemsProtected = ("AAAA" + (Protect-BastionBlob -PlainText "x").Substring(4)) }
        ($payload | ConvertTo-Json) | Out-File -LiteralPath $script:cveUndoFile -Encoding utf8
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] | Should -Be 1
        Should -Invoke New-ItemProperty -Times 0 -Exactly -Scope It
        Remove-Item -LiteralPath $script:cveUndoFile -Force
    }

    It "reverts from a <Name> Bastion-CveUndo.json" -ForEach @(
        @{ Name = "16.0 (plaintext Items)"; Fixture = "CveUndo-16.0.json" }
        @{ Name = "16.0.1 (ItemsProtected)"; Fixture = "CveUndo-16.0.1.json" }
    ) {
        # The PC as that version left it: WDigest 0 and Point and Print restricted.
        $script:FakeReg = @{ "$($script:WdKey)|UseLogonCredential" = 0; "$($script:PpKey)|RestrictDriverInstallationToAdministrators" = 1 }
        $items = '[{"Id":"WDIGEST","Kind":"RegDword","Data":{"Path":"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest","Name":"UseLogonCredential","Prior":1}},{"Id":"PRINTNIGHTMARE","Kind":"RegDword","Data":{"Path":"HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint","Name":"RestrictDriverInstallationToAdministrators","Prior":null}}]'
        $text = [System.IO.File]::ReadAllText((Join-Path $script:FixtureDir $Fixture)).Replace("__CVE_ITEMS_DPAPI__", (Protect-BastionBlob -PlainText $items))
        Set-Content -LiteralPath $script:cveUndoFile -Value $text -Encoding UTF8
        Invoke-BastionCveRevertAll
        Should -Invoke Read-BastionExactYesNo -Times 1 -Exactly -Scope It -Because "a 16.0 or 16.0.1 CVE record is asked about first; N keeps using it"
        $script:FakeReg["$($script:WdKey)|UseLogonCredential"] | Should -Be 0 -Because "an older record's WDigest 1 is never put back (review 4, H1a)"
        $script:FakeReg.ContainsKey("$($script:PpKey)|RestrictDriverInstallationToAdministrators") | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:CveExpected
    }
}
