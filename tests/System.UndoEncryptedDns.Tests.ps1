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

        # Recorders for every write the DoH path makes. Reset before each test.
        function Initialize-TestRecorder {
            $script:DnsSet = [System.Collections.Generic.List[object]]::new()
            $script:DohAdd = [System.Collections.Generic.List[object]]::new()
            $script:DohSet = [System.Collections.Generic.List[object]]::new()
            $script:Netsh = [System.Collections.Generic.List[string]]::new()
            $script:RegWrites = [System.Collections.Generic.List[object]]::new()
            $script:RegKeysMade = [System.Collections.Generic.List[string]]::new()
            $script:KnownToWindows = @{}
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
        Mock netsh.exe { [void]$script:Netsh.Add(($args -join " ")); $global:LASTEXITCODE = 0 }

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
        $ok = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1", "1.0.0.1")) -PassThru

        $ok.Restored | Should -Be 1
        @($script:DnsSet)[0].Servers | Should -Be @("1.1.1.1", "1.0.0.1") -Because "Undo puts back the owner's servers"
        @($script:DohAdd).Count | Should -Be 2
        foreach ($a in $script:DohAdd) {
            $a.Template | Should -Be $script:CfTemplate
            $a.Fallback | Should -BeFalse -Because "Undo turns falling back to plain DNS off (AllowFallbackToUdp false)"
            $a.AutoUpgrade | Should -BeTrue -Because "Undo turns encrypted DNS on (AutoUpgrade true)"
        }
        Assert-BastionNoSystemChange -Except @("Set-DnsClientServerAddress", "Add-DnsClientDohServerAddress", "Clear-DnsClientCache", "netsh.exe", "New-Item", "New-ItemProperty", "New-EventLog", "Write-EventLog")
    }

    It "Undo tells netsh: encrypted DNS on, plain DNS fallback off" {
        $null = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1")) -PassThru

        $line = @($script:Netsh | Where-Object { $_ -like "dns set encryption server=1.1.1.1 *" }) | Select-Object -First 1
        $line | Should -Not -BeNullOrEmpty -Because "Undo registers the server in the netsh encryption table"
        $line | Should -Match "autoupgrade=yes"
        $line | Should -Match "udpfallback=no" -Because "Undo turns falling back to plain DNS off"
    }

    It "Undo writes the adapter's Settings key as On (automatic template), no plain DNS fallback (DohFlags 17, QWord)" {
        $null = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1")) -PassThru

        $flags = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\1.1.1.1" -and $_.Name -eq "DohFlags" })
        $flags.Count | Should -Be 1
        $flags[0].Type | Should -Be "QWord"
        [uint64]$flags[0].Value | Should -Be ([uint64]17) -Because "17 = automatic template (1) plus 16; it has no fallback bit (4), so names fail rather than go out unencrypted"
        ([uint64]$flags[0].Value -band 4) | Should -Be 0
        $tpl = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\1.1.1.1" -and $_.Name -eq "DohTemplate" })
        $tpl[0].Value | Should -Be $script:CfTemplate
    }

    It "Undo keeps plain DNS fallback off even when the owner's server was already in Windows' list with fallback allowed" {
        $script:KnownToWindows["1.1.1.1"] = [PSCustomObject]@{ ServerAddress = "1.1.1.1"; DohTemplate = $script:CfTemplate; AllowFallbackToUdp = $true; AutoUpgrade = $false }
        $owner = @([ordered]@{ Server = "1.1.1.1"; DohTemplate = $script:CfTemplate; DohFlags = 5 })   # 5 = automatic + fallback allowed

        $null = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("1.1.1.1") -DohEntries $owner) -PassThru

        @($script:DohSet).Count | Should -Be 1
        $script:DohSet[0].Fallback | Should -BeFalse -Because "the DnsClient list entry always ends with fallback off after Undo"
        $script:DohSet[0].AutoUpgrade | Should -BeTrue
        @($script:Netsh | Where-Object { $_ -like "dns set encryption server=1.1.1.1 *" })[0] | Should -Match "udpfallback=no"
        # The adapter's own Settings key gets back the flags Apply recorded (here 5). This locks the
        # current behaviour so a change to it is seen and the customer text is updated with it.
        $flags = @($script:RegWrites | Where-Object { $_.Path -eq "$($script:DohBase)\1.1.1.1" -and $_.Name -eq "DohFlags" })
        [uint64]$flags[0].Value | Should -Be ([uint64]5)
    }

    It "Undo does not add encrypted DNS for a server Bastion does not know (the owner's router)" {
        $null = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @("192.168.1.53")) -PassThru

        @($script:DnsSet)[0].Servers | Should -Be @("192.168.1.53")
        @($script:DohAdd).Count | Should -Be 0
        @($script:DohSet).Count | Should -Be 0
        @($script:Netsh).Count | Should -Be 0
        @($script:RegWrites).Count | Should -Be 0
    }

    It "Undo sets DNS back to automatic, with no encrypted DNS added, when DNS was automatic before" {
        Mock Clear-BastionInterfaceDohEntries { }
        $null = Restore-BastionDnsFromSnapshot -Snapshot (New-TestSnapshot -Servers @()) -PassThru

        @($script:DnsSet)[0].Reset | Should -BeTrue
        Should -Invoke Clear-BastionInterfaceDohEntries -Times 1 -Exactly
        @($script:DohAdd).Count | Should -Be 0
        @($script:Netsh).Count | Should -Be 0
    }

    It "Recovery Undo uses this restore for DNS" {
        $body = (Get-Command Invoke-UndoHardening).ScriptBlock.ToString()
        $body | Should -Match ([regex]::Escape('Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru'))
    }
}
