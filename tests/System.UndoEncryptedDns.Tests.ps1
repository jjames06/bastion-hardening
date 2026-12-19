#Requires -Version 5.1
# CODEMAP FILE: tests/System.UndoEncryptedDns.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Locks what Undo does with encrypted DNS (DNS over HTTPS): for a DNS
#       server Bastion knows, Undo turns DNS over HTTPS on even if it was off before, and turns
#       falling back to plain DNS off. Runs the real DoH write path (Set-BastionInterfaceDohEntry),
#       which tests/System.Undo.Tests.ps1 and tests/System.RoundTrip.Tests.ps1 replace with fakes.
#       Customer text for this: CHANGELOG.md and docs/wiki/Recovery-cookbook.md
#       ("If websites stop loading after Undo").
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Get-BastionDnsSnapshot, Restore-BastionDnsFromSnapshot (what Invoke-UndoHardening calls).
#        Every DNS, netsh and registry write is re-mocked as a recorder; nothing reaches Windows.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
#             If one of these tests fails because Bastion now allows plain DNS fallback on Undo,
#             update the customer text in the same pull request.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "Undo keeps encrypted DNS on and plain DNS fallback off" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")

        Mock Write-Host { }
        Mock Write-EventLog { }
        Mock New-EventLog { }   # Write-Log may register the event source; recorded as a no-op here

        $script:Guid = "{11111111-2222-3333-4444-555555555555}"
        $script:DohBase = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$($script:Guid)\DohInterfaceSettings\Doh"
        $script:CfTemplate = "https://cloudflare-dns.com/dns-query"

        Mock Get-BastionDnsAdapters {
            @([PSCustomObject]@{ Name = "Ethernet"; Status = "Up"; InterfaceDescription = "Intel(R) Ethernet Connection I219-V"; ifIndex = 7; InterfaceGuid = $script:Guid })
        }

        function New-TestSnapshot {
            param([string[]]$Servers = @(), [object[]]$DohEntries = @())
            [ordered]@{
                CapturedAt = (Get-Date -Format "o"); Version = 2
                Adapters   = @([ordered]@{
                        Name = "Ethernet"; InterfaceIndex = 7; InterfaceGuid = $script:Guid
                        Servers = @($Servers); WasEmpty = (@($Servers).Count -eq 0); DohEntries = @($DohEntries)
                    })
            }
        }

        # The writes a restore with encrypted DNS is expected to make (all re-mocked as recorders),
        # and the smaller set for a restore that must add no encrypted DNS.
        $script:DohWrites = @("Set-DnsClientServerAddress", "Add-DnsClientDohServerAddress", "Set-DnsClientDohServerAddress",
            "Clear-DnsClientCache", "netsh.exe", "New-Item", "New-ItemProperty", "New-EventLog", "Write-EventLog")
        $script:DnsOnlyWrites = @("Set-DnsClientServerAddress", "Clear-DnsClientCache", "New-EventLog", "Write-EventLog")

        # The restore code catches errors per adapter, so every test checks it reports success.
        function Assert-TestRestoreOk {
            param($Result)
            $Result | Should -Not -BeNullOrEmpty
            [int]$Result.Restored | Should -Be 1 -Because "the one adapter in the snapshot is restored"
            @($Result.Failed).Count | Should -Be 0 -Because "no adapter may fail; a swallowed error must not pass this test"
        }

        # Recorders for every write the DoH path makes. Reset before each test.
        function Initialize-TestRecorder {
            $script:DnsSet = [System.Collections.Generic.List[object]]::new()
            $script:DohAdd = [System.Collections.Generic.List[object]]::new()
            $script:DohSet = [System.Collections.Generic.List[object]]::new()
            $script:Netsh = [System.Collections.Generic.List[string]]::new()
            $script:RegWrites = [System.Collections.Generic.List[object]]::new()
            $script:RegKeysMade = [System.Collections.Generic.List[string]]::new()
            $script:KnownToWindows = @{}
            $script:NetshSetFails = $false
        }
    }

    BeforeEach {
        Initialize-TestRecorder

        Mock Set-DnsClientServerAddress { [void]$script:DnsSet.Add(@{ Index = $InterfaceIndex; Servers = @($ServerAddresses); Reset = [bool]$ResetServerAddresses }) }
        Mock Clear-DnsClientCache { }
        # Windows' own list of encrypted DNS servers: empty unless a test fills it.
        Mock Get-DnsClientDohServerAddress { if ($script:KnownToWindows.ContainsKey([string]$ServerAddress)) { $script:KnownToWindows[[string]$ServerAddress] } else { $null } }
        Mock Add-DnsClientDohServerAddress { [void]$script:DohAdd.Add(@{ Server = [string]$ServerAddress; Template = [string]$DohTemplate; Fallback = $AllowFallbackToUdp; AutoUpgrade = $AutoUpgrade }) }
        Mock Set-DnsClientDohServerAddress { [void]$script:DohSet.Add(@{ Server = [string]$ServerAddress; Template = [string]$DohTemplate; Fallback = $AllowFallbackToUdp; AutoUpgrade = $AutoUpgrade }) }
        # netsh: records each call; "set" fails once when a test sets $script:NetshSetFails.
        Mock netsh.exe {
            $line = ($args -join " ")
            [void]$script:Netsh.Add($line)
            if ($script:NetshSetFails -and $line -like "dns set encryption *") { $script:NetshSetFails = $false; $global:LASTEXITCODE = 1; return }
            $global:LASTEXITCODE = 0
        }

        # The per-adapter DoH keys under HKLM: none exist yet; creates and writes are recorded only.
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-Item
        Mock Test-Path { $false } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -like "HKLM:*" }
        Mock Get-Item { $null } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -like "HKLM:*" }
        Mock New-Item { [void]$script:RegKeysMade.Add([string]$Path) } -ParameterFilter { ([string]$Path) -like "HKLM:*" }
        Mock New-ItemProperty { [void]$script:RegWrites.Add(@{ Path = [string]$LiteralPath; Name = [string]$Name; Type = [string]$PropertyType; Value = $Value }) } -ParameterFilter { ([string]$LiteralPath) -like "HKLM:*" }
    }

    It "the snapshot Apply saves marks encrypted DNS for a known server, even when it was off" {
        Mock Get-AdapterDnsServers { @("1.1.1.1", "1.0.0.1") }
        Mock Get-BastionInterfaceDohEntries { @() }   # encrypted DNS was off on this adapter

        $snap = Get-BastionDnsSnapshot
        $doh = @($snap.Adapters[0].DohEntries)

        $doh.Count | Should -Be 2 -Because "both Cloudflare addresses are in Bastion's list of known encrypted DNS servers"
        foreach ($e in $doh) {
            $e.DohTemplate | Should -Be $script:CfTemplate
            $e.DohFlags | Should -Be 17 -Because "17 is On (automatic template) with no plain DNS fallback"
            $e.Inferred | Should -BeTrue -Because "the owner did not have encrypted DNS on; Bastion added it"
        }
        Assert-BastionNoSystemChange
    }

    It "Undo turns encrypted DNS on for a known server that had it off, with no plain DNS fallback (DnsClient list)" {
        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1", "1.0.0.1")) -PassThru

        Assert-TestRestoreOk $r
        @($script:DnsSet)[0].Servers | Should -Be @("1.1.1.1", "1.0.0.1") -Because "Undo puts back the owner's servers"
        @($script:DohAdd).Count | Should -Be 2
        foreach ($a in $script:DohAdd) {
            $a.Template | Should -Be $script:CfTemplate
            $a.Fallback | Should -BeFalse -Because "Undo turns falling back to plain DNS off (AllowFallbackToUdp false)"
            $a.AutoUpgrade | Should -BeTrue -Because "Undo turns encrypted DNS on (AutoUpgrade true)"
        }
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "Undo tells netsh: encrypted DNS on, plain DNS fallback off" {
        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1")) -PassThru

        Assert-TestRestoreOk $r
        $line = @($script:Netsh | Where-Object { $_ -like "dns set encryption server=1.1.1.1 *" }) | Select-Object -First 1
        $line | Should -Not -BeNullOrEmpty -Because "Undo registers the server in the netsh encryption table"
        $line | Should -Match "autoupgrade=yes"
        $line | Should -Match "udpfallback=no" -Because "Undo turns falling back to plain DNS off"
        @($script:Netsh | Where-Object { $_ -like "dns add encryption *" }).Count | Should -Be 0 -Because "netsh 'set' worked, so there is no 'add' retry"
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "when netsh cannot update the entry, Undo adds it, still with plain DNS fallback off" {
        $script:NetshSetFails = $true
        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1")) -PassThru

        Assert-TestRestoreOk $r
        @($script:Netsh | Where-Object { $_ -like "dns set encryption server=1.1.1.1 *" }).Count | Should -Be 1 -Because "the mock makes 'set' fail once"
        $add = @($script:Netsh | Where-Object { $_ -like "dns add encryption server=1.1.1.1 *" })
        $add.Count | Should -Be 1 -Because "Undo retries with 'add' when 'set' fails"
        $add[0] | Should -Match "autoupgrade=yes"
        $add[0] | Should -Match "udpfallback=no" -Because "the 'add' retry also turns falling back to plain DNS off"
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "Undo writes the adapter's Settings key as On (automatic template), no plain DNS fallback (DohFlags 17, QWord)" {
        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1")) -PassThru

        Assert-TestRestoreOk $r
        $flags = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\1.1.1.1" -and $_.Name -eq "DohFlags" })
        $flags.Count | Should -Be 1
        $flags[0].Type | Should -Be "QWord"
        [uint64]$flags[0].Value | Should -Be ([uint64]17) -Because "17 = automatic template (1) plus 16; it has no fallback bit (4), so names fail rather than go out unencrypted"
        ([uint64]$flags[0].Value -band 4) | Should -Be 0
        $tpl = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\1.1.1.1" -and $_.Name -eq "DohTemplate" })
        $tpl[0].Value | Should -Be $script:CfTemplate
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "Undo turns encrypted DNS on for a server that only Windows' own list knows, with no plain DNS fallback" {
        # 9.9.9.11 (Quad9 with ECS) is not in Bastion's list; Windows' own list has its template.
        $q11 = "https://dns11.quad9.net/dns-query"
        $script:KnownToWindows["9.9.9.11"] = [PSCustomObject]@{ ServerAddress = "9.9.9.11"; DohTemplate = $q11; AllowFallbackToUdp = $true; AutoUpgrade = $false }
        $script:DnsKnownDohTemplates.Contains("9.9.9.11") | Should -BeFalse -Because "this test is about Windows' own list, not Bastion's"

        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("9.9.9.11")) -PassThru

        Assert-TestRestoreOk $r
        @($script:DohSet).Count | Should -Be 1 -Because "the server is already in Windows' list, so Undo updates it"
        $script:DohSet[0].Template | Should -Be $q11
        $script:DohSet[0].Fallback | Should -BeFalse
        $script:DohSet[0].AutoUpgrade | Should -BeTrue
        @($script:Netsh | Where-Object { $_ -like "dns set encryption server=9.9.9.11 *" })[0] | Should -Match "udpfallback=no"
        $flags = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\9.9.9.11" -and $_.Name -eq "DohFlags" })
        [uint64]$flags[0].Value | Should -Be ([uint64]17)
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "Undo keeps plain DNS fallback off even when the owner's server was already in Windows' list with fallback allowed" {
        $script:KnownToWindows["1.1.1.1"] = [PSCustomObject]@{ ServerAddress = "1.1.1.1"; DohTemplate = $script:CfTemplate; AllowFallbackToUdp = $true; AutoUpgrade = $false }
        $owner = @([ordered]@{ Server = "1.1.1.1"; DohTemplate = $script:CfTemplate; DohFlags = 5 })   # 5 = automatic + fallback allowed

        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1") -DohEntries $owner) -PassThru

        Assert-TestRestoreOk $r
        @($script:DohSet).Count | Should -Be 1
        $script:DohSet[0].Fallback | Should -BeFalse -Because "the DnsClient list entry always ends with fallback off after Undo"
        $script:DohSet[0].AutoUpgrade | Should -BeTrue
        @($script:Netsh | Where-Object { $_ -like "dns set encryption server=1.1.1.1 *" })[0] | Should -Match "udpfallback=no"
        # The adapter's own Settings key gets back the flags Apply recorded (here 5). This locks the
        # current behaviour so a change to it is seen and the customer text is updated with it.
        $flags = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\1.1.1.1" -and $_.Name -eq "DohFlags" })
        [uint64]$flags[0].Value | Should -Be ([uint64]5)
        Assert-BastionNoSystemChange -Except $script:DohWrites
    }

    It "Undo does not add encrypted DNS for a server Bastion does not know (the owner's router)" {
        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("192.168.1.53")) -PassThru

        Assert-TestRestoreOk $r
        @($script:DnsSet)[0].Servers | Should -Be @("192.168.1.53")
        @($script:DohAdd).Count | Should -Be 0
        @($script:DohSet).Count | Should -Be 0
        @($script:Netsh).Count | Should -Be 0
        @($script:RegWrites).Count | Should -Be 0
        Assert-BastionNoSystemChange -Except $script:DnsOnlyWrites
    }

    It "Undo sets DNS back to automatic, with no encrypted DNS added, when the record has no DNS servers for the adapter" {
        Mock Clear-BastionInterfaceDohEntries { }
        $r = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @()) -PassThru

        Assert-TestRestoreOk $r
        @($script:DnsSet)[0].Reset | Should -BeTrue
        Should -Invoke Clear-BastionInterfaceDohEntries -Times 1 -Exactly
        @($script:DohAdd).Count | Should -Be 0
        @($script:Netsh).Count | Should -Be 0
        Assert-BastionNoSystemChange -Except $script:DnsOnlyWrites
    }

    It "Recovery Undo uses this restore for DNS" {
        $body = (Get-Command Invoke-UndoHardening).ScriptBlock.ToString()
        $body | Should -Match ([regex]::Escape('Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru'))
    }
}
