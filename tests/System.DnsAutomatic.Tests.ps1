#Requires -Version 5.1
# CODEMAP FILE: tests/System.DnsAutomatic.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Locks how the DNS snapshot Apply saves tells DNS servers set by
#       hand from servers the network hands out (16.0.3, small item S45), and what Undo then does.
#       Before 16.0.3 the snapshot saved whatever Get-DnsClientServerAddress reported, so Undo on a
#       connection with automatic DNS pinned the network's servers as if they were set by hand, and
#       for a known server such as 8.8.8.8 also turned encrypted DNS on with no fallback. Seen on a
#       real Windows 11 (build 26300) in the Hyper-V test VM on December 19, 2026.
#       Hand-set servers are in Tcpip\Parameters\Interfaces\<guid>\NameServer; servers from the
#       network are in DhcpNameServer (Microsoft Learn, "TCP/IP and NBT configuration parameters").
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Get-BastionDnsSnapshot, Restore-BastionDnsFromSnapshot, Get-BastionAdapterDnsAssignment.
#        Every write is re-mocked as a recorder; the registry read is faked; nothing reaches Windows.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "DNS snapshot and Undo on a connection with automatic DNS" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")

        Mock Write-Host { }
        Mock Write-EventLog { }
        Mock New-EventLog { }

        $script:Guid = "{11111111-2222-3333-4444-555555555555}"
        $script:TcpipKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($script:Guid)"

        Mock Get-BastionDnsAdapters {
            @([PSCustomObject]@{ Name = "Ethernet"; Status = "Up"; InterfaceDescription = "Intel(R) Ethernet Connection I219-V"; ifIndex = 7; InterfaceGuid = $script:Guid })
        }

        $script:DohWrites = @("Set-DnsClientServerAddress", "Add-DnsClientDohServerAddress", "Set-DnsClientDohServerAddress",
            "Clear-DnsClientCache", "netsh.exe", "New-Item", "New-ItemProperty", "New-EventLog", "Write-EventLog")
        $script:DnsOnlyWrites = @("Set-DnsClientServerAddress", "Clear-DnsClientCache", "New-EventLog", "Write-EventLog")
    }

    BeforeEach {
        # What Windows reports (Get-DnsClientServerAddress): hand-set and network servers alike.
        $script:Reported = @()
        # What the adapter's Tcpip key holds: NameServer (set by hand) and DhcpNameServer (network).
        # $null for NameServer means the key cannot be read.
        $script:NameServer = ""
        $script:DhcpNameServer = ""
        $script:KeyReadable = $true
        $script:OwnerDoh = @()

        $script:DnsSet = [System.Collections.Generic.List[object]]::new()
        $script:DohAdd = [System.Collections.Generic.List[object]]::new()
        $script:RegWrites = [System.Collections.Generic.List[object]]::new()

        Mock Get-DnsClientServerAddress { [PSCustomObject]@{ InterfaceIndex = 7; ServerAddresses = @($script:Reported) } }
        Mock Get-BastionInterfaceDohEntries { @($script:OwnerDoh) }
        Add-BastionPassthroughMock -CommandName Get-ItemProperty
        Mock Get-ItemProperty {
            if (-not $script:KeyReadable) { throw "Cannot find path because it does not exist." }
            [PSCustomObject]@{ NameServer = $script:NameServer; DhcpNameServer = $script:DhcpNameServer; EnableDHCP = 1 }
        } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -like "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\*" }
        # IPv6 servers set by hand live in Tcpip6\Parameters\Interfaces\<guid>\NameServer. $null: no key.
        $script:NameServer6 = $null
        Mock Get-ItemProperty {
            if ($null -eq $script:NameServer6) { Write-Error -Message "Cannot find path because it does not exist." -Category ObjectNotFound -ErrorAction Stop }
            [PSCustomObject]@{ NameServer = $script:NameServer6 }
        } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -like "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\*" }

        Mock Set-DnsClientServerAddress { [void]$script:DnsSet.Add(@{ Servers = @($ServerAddresses); Reset = [bool]$ResetServerAddresses }) }
        Mock Clear-DnsClientCache { }
        Mock Get-DnsClientDohServerAddress { $null }
        Mock Add-DnsClientDohServerAddress { [void]$script:DohAdd.Add(@{ Server = [string]$ServerAddress; Template = [string]$DohTemplate; Fallback = $AllowFallbackToUdp }) }
        Mock Set-DnsClientDohServerAddress { }
        Mock netsh.exe { $global:LASTEXITCODE = 0 }
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-Item
        Mock Test-Path { $false } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -like "HKLM:*" }
        Mock Get-Item { $null } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -like "HKLM:*" }
        Mock New-Item { } -ParameterFilter { ([string]$Path) -like "HKLM:*" }
        Mock New-ItemProperty { [void]$script:RegWrites.Add(@{ Path = [string]$LiteralPath; Name = [string]$Name; Value = $Value }) } -ParameterFilter { ([string]$LiteralPath) -like "HKLM:*" }
    }

    It "the snapshot records automatic DNS as automatic, not as the network's servers" {
        $script:Reported = @("192.168.1.1")
        $script:DhcpNameServer = "192.168.1.1"

        $row = @((Get-BastionDnsSnapshot).Adapters)[0]

        @($row.Servers).Count | Should -Be 0 -Because "the owner set no DNS server by hand; 192.168.1.1 came from the network"
        $row.WasEmpty | Should -BeTrue
        $row.ServerSource | Should -Be "Automatic"
        Assert-BastionNoSystemChange
    }

    It "the snapshot adds no encrypted DNS for a known server the network hands out (8.8.8.8)" {
        $script:Reported = @("8.8.8.8")
        $script:DhcpNameServer = "8.8.8.8"

        $row = @((Get-BastionDnsSnapshot).Adapters)[0]

        @($row.DohEntries).Count | Should -Be 0 -Because "Undo must not turn on encrypted DNS with no fallback for a server the owner never chose"
        $row.WasEmpty | Should -BeTrue
        Assert-BastionNoSystemChange
    }

    It "the snapshot still records servers set by hand (<Text>)" -ForEach @(
        @{ Text = "comma-separated, as Set-DnsClientServerAddress writes it"; Value = "1.1.1.1,1.0.0.1" }
        @{ Text = "space-separated, as older tools write it"; Value = "1.1.1.1 1.0.0.1" }
    ) {
        $script:Reported = @("1.1.1.1", "1.0.0.1")
        $script:NameServer = $Value

        $row = @((Get-BastionDnsSnapshot).Adapters)[0]

        @($row.Servers) | Should -Be @("1.1.1.1", "1.0.0.1")
        $row.WasEmpty | Should -BeFalse
        $row.ServerSource | Should -Be "Manual"
        @($row.DohEntries | Where-Object { $_.Inferred }).Count | Should -Be 2 -Because "hand-set known servers keep the 16.0.2 behaviour"
        Assert-BastionNoSystemChange
    }

    It "the snapshot keeps the reported servers when the adapter's settings cannot be read" {
        $script:Reported = @("192.168.1.1")
        $script:KeyReadable = $false

        $row = @((Get-BastionDnsSnapshot).Adapters)[0]

        @($row.Servers) | Should -Be @("192.168.1.1") -Because "when Bastion cannot tell, it keeps what 16.0.2 recorded"
        $row.ServerSource | Should -Be "Unknown"
        Assert-BastionNoSystemChange
    }

    It "Undo sets a connection that had automatic DNS back to automatic, and pins nothing" {
        $script:Reported = @("192.168.1.1")
        $script:DhcpNameServer = "192.168.1.1"
        $snap = Get-BastionDnsSnapshot | ConvertTo-Json -Depth 8 | ConvertFrom-Json

        $r = Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru

        [int]$r.Restored | Should -Be 1
        @($r.Failed).Count | Should -Be 0
        @($script:DnsSet).Count | Should -Be 1
        @($script:DnsSet)[0].Reset | Should -BeTrue -Because "automatic DNS goes back to automatic"
        @(@($script:DnsSet)[0].Servers | Where-Object { $_ }).Count | Should -Be 0 -Because "no server may be pinned as if set by hand"
        Assert-BastionNoSystemChange -Except $script:DnsOnlyWrites
    }

    It "Undo on automatic DNS keeps the owner's own encrypted DNS entry for that connection" {
        $script:Reported = @("8.8.8.8")
        $script:DhcpNameServer = "8.8.8.8"
        $script:OwnerDoh = @([ordered]@{ Server = "8.8.8.8"; DohTemplate = "https://dns.google/dns-query"; DohFlags = 17 })
        $snap = Get-BastionDnsSnapshot | ConvertTo-Json -Depth 8 | ConvertFrom-Json

        $r = Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru

        [int]$r.Restored | Should -Be 1
        @($r.Failed).Count | Should -Be 0
        @($script:DnsSet)[0].Reset | Should -BeTrue
        @($script:DohAdd | Where-Object { $_.Server -eq "8.8.8.8" }).Count | Should -Be 1 -Because "the owner had turned encrypted DNS on for this connection; Undo must not take that away"
        @($script:RegWrites | Where-Object { $_.Name -eq "DohFlags" -and $_.Path -like "*\Doh\8.8.8.8" }).Count | Should -Be 1
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "16.0.3 review: IPv6 DNS servers set by hand keep the 16.0.2 behaviour, so Undo does not reset them" {
        # Resetting a connection to automatic DNS resets IPv4 and IPv6 together.
        $script:Reported = @("192.168.1.1")
        $script:DhcpNameServer = "192.168.1.1"
        $script:NameServer6 = "2620:fe::fe"
        $snap = Get-BastionDnsSnapshot | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        @($snap.Adapters)[0].ServerSource | Should -Be "Unknown"

        $r = Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru

        [int]$r.Restored | Should -Be 1
        @($script:DnsSet)[0].Reset | Should -BeFalse -Because "a reset would remove the owner's own IPv6 DNS servers"
        @(@($script:DnsSet)[0].Servers) | Should -Be @("192.168.1.1")
    }

    Context "a DNS record saved by Bastion 16.0.2 or earlier (no ServerSource)" {
        BeforeEach {
            # After that Apply the connection has Bastion's servers set by hand; the network still
            # hands out its own server.
            $script:NameServer = "9.9.9.9,149.112.112.112"
            $script:Reported = @("9.9.9.9", "149.112.112.112")
            $script:Legacy = {
                param([string[]]$Servers)
                $doh = @($Servers | ForEach-Object { $t = Get-BastionDnsKnownDohTemplate -Server $_; if ($t) { [ordered]@{ Server = $_; DohTemplate = $t; DohFlags = 17; Inferred = $true } } })
                [ordered]@{ CapturedAt = "2026-12-01T10:15:00.0000000-05:00"; Version = 2; Adapters = @([ordered]@{
                            Name = "Ethernet"; InterfaceIndex = 7; InterfaceGuid = $script:Guid; Servers = @($Servers); WasEmpty = $false; DohEntries = @($doh) }) } |
                    ConvertTo-Json -Depth 8 | ConvertFrom-Json
            }
        }

        It "Undo puts automatic DNS back when the recorded servers are the ones the network hands out (8.8.8.8)" {
            $script:DhcpNameServer = "8.8.8.8"
            $r = Restore-BastionDnsFromSnapshot -Snapshot (& $script:Legacy @("8.8.8.8")) -PassThru

            [int]$r.Restored | Should -Be 1
            @($script:DnsSet)[0].Reset | Should -BeTrue -Because "8.8.8.8 is what the network hands out, so the connection was on automatic DNS"
            @($script:DohAdd).Count | Should -Be 0 -Because "no encrypted DNS with no fallback for a server the owner never chose"
            Assert-BastionNoSystemChange -Except $script:DnsOnlyWrites
        }

        It "Undo still puts back servers the owner set by hand (they differ from the network's)" {
            $script:DhcpNameServer = "192.168.1.1"
            $r = Restore-BastionDnsFromSnapshot -Snapshot (& $script:Legacy @("1.1.1.1", "1.0.0.1")) -PassThru

            [int]$r.Restored | Should -Be 1
            @($script:DnsSet)[0].Reset | Should -BeFalse
            @(@($script:DnsSet)[0].Servers) | Should -Be @("1.1.1.1", "1.0.0.1")
        }

        It "Undo keeps the 16.0.2 behaviour when IPv6 DNS servers were set by hand" {
            $script:DhcpNameServer = "8.8.8.8"
            $script:NameServer6 = "2620:fe::fe"
            $r = Restore-BastionDnsFromSnapshot -Snapshot (& $script:Legacy @("8.8.8.8")) -PassThru

            [int]$r.Restored | Should -Be 1
            @($script:DnsSet)[0].Reset | Should -BeFalse -Because "a reset would remove the owner's own IPv6 DNS servers"
        }
    }
}
