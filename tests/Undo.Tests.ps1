#Requires -Version 5.1
# CODEMAP FILE: tests/Undo.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Pure tests for the undo records. A later Apply or CVE batch must keep the priors from BEFORE
#       the first one (services, firewall rules, DNS, RDP host, CVE registry values), secrets stay
#       DPAPI-only, and undo files written by 16.0 and 16.0.1 (tests/fixtures) still load and merge.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Save-UndoData, Read-BastionUndoData, Get-BastionDnsSnapshotFromUndo,
#        Get-BastionRdpHostPriorFromUndo, Save-BastionCveUndo, Get-BastionCveUndo. Files only, under
#        TestDrive. DPAPI runs in memory for the current user. Nothing here applies or undoes anything.
# Invariants: Safety net installed first. Fixture blobs are DPAPI-wrapped at test time (DPAPI is per
#             user), so the fixtures hold placeholders, never secrets.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    Mock Write-Host { }
    Mock Write-EventLog { }
    Mock New-EventLog { }

    $script:FixtureDir = Join-Path $PSScriptRoot "fixtures"
    $script:WdKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    $script:PpKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
    $script:NlaKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

    function Remove-TestUndoFiles {
        foreach ($p in @($script:undoFile, $script:cveUndoFile)) {
            if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
        }
    }

    function Install-TestFixture {
        param([string]$Name, [string]$Destination, [hashtable]$Replace = @{})
        $text = [System.IO.File]::ReadAllText((Join-Path $script:FixtureDir $Name))
        foreach ($k in $Replace.Keys) { $text = $text.Replace($k, [string]$Replace[$k]) }
        Set-Content -LiteralPath $Destination -Value $text -Encoding UTF8
    }

    function New-TestAdapterRow {
        param([string]$Name, [int]$Index, [string]$Guid, [string[]]$Servers = @())
        [ordered]@{
            Name = $Name; InterfaceIndex = $Index; InterfaceGuid = $Guid
            Servers = @($Servers); WasEmpty = (@($Servers).Count -eq 0); DohEntries = @()
        }
    }

    function New-TestDnsSnapshot {
        param([object[]]$Adapters)
        [ordered]@{ CapturedAt = (Get-Date -Format "o"); Version = 2; Adapters = @($Adapters) }
    }

    function New-TestRule {
        param([string]$Name, [string]$DisplayName)
        [PSCustomObject]@{ Name = $Name; DisplayName = $DisplayName; Enabled = "True" }
    }

    # Same shape as Invoke-ApplyHardening's $undoTrack.
    function New-TestApplyRecord {
        param(
            [object[]]$Services = @(),
            [string[]]$Groups = @(),
            [object[]]$RulePriors = @(),
            $DnsSnapshot = $null,
            $RdpPrior = $null
        )
        $h = @{
            Timestamp = "2026-12-14 09:00"; ScriptVersion = $script:Config.ScriptVersion; SectionsRun = @("Firewall")
            DisabledServices = @($Services); FirewallGroups = @($Groups); FirewallRulePriors = @($RulePriors)
            ProgramsInstalledList = @(); DnsProviderId = "Quad9"; HasDnsSnapshot = $false
            RdpHostLocked = $false; RdpHostPrior = $null
        }
        if ($DnsSnapshot) { $h.DnsSnapshot = $DnsSnapshot }
        if ($RdpPrior) { $h.RdpHostPrior = $RdpPrior; $h.RdpHostLocked = $true }
        return $h
    }

    function Get-TestServiceMap {
        $m = @{}
        foreach ($e in @((Read-BastionUndoData).DisabledServices)) { if ($e) { $m[[string]$e.Name] = [string]$e.Original } }
        return $m
    }

    function Get-TestRuleRecord {
        param([string]$Group)
        $u = Read-BastionUndoData
        return @($u.FirewallRulePriors | Where-Object { $_ -and $_.Group -eq $Group })
    }

    function Get-TestDnsRows {
        $snap = Get-BastionDnsSnapshotFromUndo -UndoData (Read-BastionUndoData)
        $rows = @{}
        foreach ($r in @($snap.Adapters)) { $rows[[string]$r.Name] = $r }
        return $rows
    }

    # What 16.0.1 put inside the DPAPI blobs (Get-BastionDnsSnapshot and the RdpHostLock prior).
    $script:Legacy161DnsJson = '{"CapturedAt":"2026-12-01T10:15:00.0000000-05:00","Version":2,"Adapters":[{"Name":"Ethernet","InterfaceIndex":7,"InterfaceGuid":"{11111111-2222-3333-4444-555555555555}","Servers":["192.168.1.1","192.168.1.2"],"WasEmpty":false,"DohEntries":[]},{"Name":"Wi-Fi","InterfaceIndex":9,"InterfaceGuid":"{66666666-7777-8888-9999-000000000000}","Servers":[],"WasEmpty":true,"DohEntries":[]}]}'
    $script:Legacy161RdpJson = '{"fDenyTSConnections":0,"ServiceStartType":"Automatic","ServiceStatus":"Running"}'
    $script:Legacy161CveJson = '[{"Id":"WDIGEST","Kind":"RegDword","Data":{"Path":"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest","Name":"UseLogonCredential","Prior":1}},{"Id":"PRINTNIGHTMARE","Kind":"RegDword","Data":{"Path":"HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint","Name":"RestrictDriverInstallationToAdministrators","Prior":null}}]'

    function Install-Legacy161LastApply {
        Install-TestFixture -Name "LastApply-16.0.1.json" -Destination $script:undoFile -Replace @{
            "__DNS_SNAPSHOT_DPAPI__" = (Protect-BastionBlob -PlainText $script:Legacy161DnsJson)
            "__RDP_PRIOR_DPAPI__"    = (Protect-BastionBlob -PlainText $script:Legacy161RdpJson)
        }
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Save-UndoData keeps the state from before the first Apply" {
    BeforeEach { Remove-TestUndoFiles }

    It "keeps service priors when a later Apply finds those services already disabled" {
        Save-UndoData (New-TestApplyRecord -Services @(
                [PSCustomObject]@{ Name = "LanmanServer"; Original = "Automatic" }
                [PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        Save-UndoData (New-TestApplyRecord -Services @())
        $m = Get-TestServiceMap
        $m["LanmanServer"] | Should -Be "Automatic"
        $m["RemoteRegistry"] | Should -Be "Manual"
    }

    It "lets the earlier service prior win and adds services first changed later" {
        Save-UndoData (New-TestApplyRecord -Services @([PSCustomObject]@{ Name = "LanmanServer"; Original = "Automatic" }))
        Save-UndoData (New-TestApplyRecord -Services @(
                [PSCustomObject]@{ Name = "lanmanserver"; Original = "Manual" }
                [PSCustomObject]@{ Name = "SSDPSRV"; Original = "Manual" }))
        $m = Get-TestServiceMap
        $m.Count | Should -Be 2
        $m["LanmanServer"] | Should -Be "Automatic"
        $m["SSDPSRV"] | Should -Be "Manual"
    }

    It "keeps firewall groups and the exact rules Bastion turned off, across Applies" {
        $rd = New-TestRule -Name "RemoteDesktop-UserMode-In-TCP" -DisplayName "Remote Desktop - User Mode (TCP-In)"
        Save-UndoData (New-TestApplyRecord -Groups @("Remote Desktop") -RulePriors @(
                [PSCustomObject]@{ Group = "Remote Desktop"; Rules = @($rd) }))
        # Second Apply: everything already off, nothing recorded.
        Save-UndoData (New-TestApplyRecord)
        $u = Read-BastionUndoData
        @($u.FirewallGroups) | Should -Contain "Remote Desktop"
        $rec = @(Get-TestRuleRecord -Group "Remote Desktop")
        $rec.Count | Should -Be 1
        @($rec[0].Rules | ForEach-Object { $_.Name }) | Should -Be @("RemoteDesktop-UserMode-In-TCP")
    }

    It "adds rules and groups turned off later without losing the earlier ones" {
        $a = New-TestRule -Name "RD-A" -DisplayName "A"
        $b = New-TestRule -Name "RD-B" -DisplayName "B"
        $n = New-TestRule -Name "ND-NB" -DisplayName "NB"
        Save-UndoData (New-TestApplyRecord -Groups @("Remote Desktop") -RulePriors @([PSCustomObject]@{ Group = "Remote Desktop"; Rules = @($a) }))
        Save-UndoData (New-TestApplyRecord -Groups @("Remote Desktop", "Network Discovery") -RulePriors @(
                [PSCustomObject]@{ Group = "Remote Desktop"; Rules = @($a, $b) }
                [PSCustomObject]@{ Group = "Network Discovery"; Rules = @($n) }))
        $u = Read-BastionUndoData
        @($u.FirewallGroups) | Should -Be @("Remote Desktop", "Network Discovery")
        @(@(Get-TestRuleRecord -Group "Remote Desktop")[0].Rules | ForEach-Object { $_.Name }) | Should -Be @("RD-A", "RD-B")
        @(@(Get-TestRuleRecord -Group "Network Discovery")[0].Rules | ForEach-Object { $_.Name }) | Should -Be @("ND-NB")
    }

    It "keeps the RDP host prior from before the first Apply, never the hardened state" {
        Save-UndoData (New-TestApplyRecord -RdpPrior @{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" })
        Save-UndoData (New-TestApplyRecord -RdpPrior @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" })
        $u = Read-BastionUndoData
        $u.RdpHostLocked | Should -BeTrue
        $prior = Get-BastionRdpHostPriorFromUndo -UndoData $u
        [int]$prior.fDenyTSConnections | Should -Be 0
        $prior.ServiceStartType | Should -Be "Automatic"
        Get-Content -LiteralPath $script:undoFile -Raw | Should -Not -Match "fDenyTSConnections"
    }

    It "keeps each adapter's DNS from before the first Apply and adds adapters first seen later" {
        Save-UndoData (New-TestApplyRecord -DnsSnapshot (New-TestDnsSnapshot @(
                    (New-TestAdapterRow -Name "Ethernet" -Index 7 -Guid "{11111111-2222-3333-4444-555555555555}" -Servers @("192.168.1.1", "192.168.1.2"))
                    (New-TestAdapterRow -Name "Wi-Fi" -Index 9 -Guid "{66666666-7777-8888-9999-000000000000}"))))
        # Second Apply with another provider: the live DNS is now Bastion's (Quad9).
        Save-UndoData (New-TestApplyRecord -DnsSnapshot (New-TestDnsSnapshot @(
                    (New-TestAdapterRow -Name "Ethernet" -Index 7 -Guid "{11111111-2222-3333-4444-555555555555}" -Servers @("9.9.9.9", "149.112.112.112"))
                    (New-TestAdapterRow -Name "Wi-Fi" -Index 9 -Guid "{66666666-7777-8888-9999-000000000000}" -Servers @("9.9.9.9"))
                    (New-TestAdapterRow -Name "USB LAN" -Index 12 -Guid "{abcdefab-cdef-abcd-efab-cdefabcdefab}" -Servers @("10.0.0.1")))))
        $rows = Get-TestDnsRows
        $rows.Count | Should -Be 3
        (@($rows["Ethernet"].Servers) -join ",") | Should -Be "192.168.1.1,192.168.1.2"
        [bool]$rows["Wi-Fi"].WasEmpty | Should -BeTrue
        (@($rows["USB LAN"].Servers) -join ",") | Should -Be "10.0.0.1"
        $raw = Get-Content -LiteralPath $script:undoFile -Raw
        $raw | Should -Not -Match "192\.168\.1\."
        $raw | Should -Not -Match "10\.0\.0\.1"
    }

    It "does not replace an earlier DNS or RDP prior it cannot decrypt" {
        Save-UndoData (New-TestApplyRecord -RdpPrior @{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" } `
                -DnsSnapshot (New-TestDnsSnapshot @((New-TestAdapterRow -Name "Ethernet" -Index 7 -Guid "{11111111-2222-3333-4444-555555555555}" -Servers @("192.168.1.1")))))
        # Another Windows user's blobs (or damaged ones) look like this to the current user.
        $u = Get-Content -LiteralPath $script:undoFile -Raw | ConvertFrom-Json
        $u.DnsSnapshotProtected = "AAAA" + $u.DnsSnapshotProtected.Substring(4)
        $u.RdpHostPriorProtected = "AAAA" + $u.RdpHostPriorProtected.Substring(4)
        ($u | ConvertTo-Json -Depth 10) | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force

        Save-UndoData (New-TestApplyRecord -RdpPrior @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" } `
                -DnsSnapshot (New-TestDnsSnapshot @((New-TestAdapterRow -Name "Ethernet" -Index 7 -Guid "{11111111-2222-3333-4444-555555555555}" -Servers @("9.9.9.9")))))
        $after = Read-BastionUndoData
        $after.DnsSnapshotProtected | Should -Be $u.DnsSnapshotProtected
        $after.RdpHostPriorProtected | Should -Be $u.RdpHostPriorProtected
        $after.RdpHostLocked | Should -BeTrue
        Get-Content -LiteralPath $script:undoFile -Raw | Should -Not -Match "9\.9\.9\.9"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Undo files written by 16.0 and 16.0.1 still load and merge" {
    BeforeEach { Remove-TestUndoFiles }

    It "reads every prior from a 16.0.1 Bastion-LastApply.json (same format as 16.0)" {
        Install-Legacy161LastApply
        $u = Read-BastionUndoData
        $u | Should -Not -BeNullOrEmpty
        $m = Get-TestServiceMap
        $m["LanmanServer"] | Should -Be "Automatic"
        $m["RemoteRegistry"] | Should -Be "Manual"
        @($u.FirewallGroups) | Should -Be @("Remote Desktop", "Network Discovery")
        $rows = Get-TestDnsRows
        (@($rows["Ethernet"].Servers) -join ",") | Should -Be "192.168.1.1,192.168.1.2"
        [bool]$rows["Wi-Fi"].WasEmpty | Should -BeTrue
        $prior = Get-BastionRdpHostPriorFromUndo -UndoData $u
        [int]$prior.fDenyTSConnections | Should -Be 0
        $info = Get-LastApplyInfo
        $info.ScriptVersion | Should -Be "16.0.1"
        $info.HasDnsSnapshot | Should -BeTrue
        $info.RdpHostLocked | Should -BeTrue
    }

    It "a new Apply on top of a 16.0.1 file keeps every 16.0.1 prior" {
        Install-Legacy161LastApply
        Save-UndoData (New-TestApplyRecord `
                -RdpPrior @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" } `
                -DnsSnapshot (New-TestDnsSnapshot @((New-TestAdapterRow -Name "Ethernet" -Index 7 -Guid "{11111111-2222-3333-4444-555555555555}" -Servers @("9.9.9.9")))))
        $u = Read-BastionUndoData
        $m = Get-TestServiceMap
        $m.Count | Should -Be 3
        $m["LanmanServer"] | Should -Be "Automatic"
        $m["Spooler"] | Should -Be "Automatic"
        @($u.FirewallGroups) | Should -Be @("Remote Desktop", "Network Discovery")
        (@((Get-TestDnsRows)["Ethernet"].Servers) -join ",") | Should -Be "192.168.1.1,192.168.1.2"
        [int](Get-BastionRdpHostPriorFromUndo -UndoData $u).fDenyTSConnections | Should -Be 0
        $raw = Get-Content -LiteralPath $script:undoFile -Raw
        $raw | Should -Not -Match "192\.168\.1\."
        $raw | Should -Not -Match '"DnsSnapshot"'
        $raw | Should -Not -Match '"RdpHostPrior"'
    }

    It "keeps a 16.0.1 firewall group as a whole-group record (16.0.1 did not record single rules)" {
        Install-Legacy161LastApply
        $x = New-TestRule -Name "RD-X" -DisplayName "X"
        Save-UndoData (New-TestApplyRecord -Groups @("Remote Desktop") -RulePriors @([PSCustomObject]@{ Group = "Remote Desktop"; Rules = @($x) }))
        @((Read-BastionUndoData).FirewallGroups) | Should -Be @("Remote Desktop", "Network Discovery")
        @(Get-TestRuleRecord -Group "Remote Desktop").Count | Should -Be 0
        @(Get-TestRuleRecord -Group "Network Discovery").Count | Should -Be 0
    }

    It "review 4: never carries a legacy plaintext RdpHostPrior into the DPAPI record (this Apply's capture is used)" {
        @{ Timestamp = "2026-06-01 08:00"; ScriptVersion = "15.9.8"; RdpHostLocked = $true
            RdpHostPrior = @{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" } } |
            ConvertTo-Json -Depth 5 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        Save-UndoData (New-TestApplyRecord -RdpPrior @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" })
        $u = Read-BastionUndoData
        $u.RdpHostPriorProtected | Should -Not -BeNullOrEmpty
        [int](Get-BastionRdpHostPriorFromUndo -UndoData $u).fDenyTSConnections | Should -Be 1 -Because "the plaintext 0 is untrusted and never used"
        Get-Content -LiteralPath $script:undoFile -Raw | Should -Not -Match "fDenyTSConnections"
    }

    It "reads a 16.0 Bastion-CveUndo.json (plaintext Items)" {
        Install-TestFixture -Name "CveUndo-16.0.json" -Destination $script:cveUndoFile
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 2
        ($items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }).Data.Prior | Should -Be 1
    }

    It "reads a 16.0.1 Bastion-CveUndo.json (ItemsProtected)" {
        Install-TestFixture -Name "CveUndo-16.0.1.json" -Destination $script:cveUndoFile -Replace @{
            "__CVE_ITEMS_DPAPI__" = (Protect-BastionBlob -PlainText $script:Legacy161CveJson)
        }
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 2
        ($items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }).Data.Prior | Should -Be 1
    }

    It "a new CVE batch on top of a <Name> file keeps its priors and rewrites them DPAPI-only" -ForEach @(
        @{ Name = "16.0.1"; Fixture = "CveUndo-16.0.1.json" }
    ) {
        Install-TestFixture -Name $Fixture -Destination $script:cveUndoFile -Replace @{
            "__CVE_ITEMS_DPAPI__" = (Protect-BastionBlob -PlainText $script:Legacy161CveJson)
        }
        Save-BastionCveUndo -Batch @(
            [PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 0 } }
            [PSCustomObject]@{ Id = "RDP-NLA"; Kind = "RegDword"; Data = @{ Path = $script:NlaKey; Name = "UserAuthentication"; Prior = 0 } }
        ) | Should -BeTrue
        $raw = Get-Content -LiteralPath $script:cveUndoFile -Raw
        ($raw | ConvertFrom-Json).PSObject.Properties.Name | Should -Not -Contain "Items"
        $raw | Should -Not -Match "WDigest"
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 3
        ($items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }).Data.Prior | Should -Be 1
        ($items | Where-Object { $_.Data.Name -eq "RestrictDriverInstallationToAdministrators" }).Data.Prior | Should -BeNullOrEmpty
        ($items | Where-Object { $_.Data.Name -eq "UserAuthentication" }).Data.Prior | Should -Be 0
    }

    It "review 4: a new CVE batch on top of a 16.0 (plaintext) file starts a new DPAPI record; the 16.0 file is kept aside" {
        Install-TestFixture -Name "CveUndo-16.0.json" -Destination $script:cveUndoFile
        Save-BastionCveUndo -Batch @(
            [PSCustomObject]@{ Id = "RDP-NLA"; Kind = "RegDword"; Data = @{ Path = $script:NlaKey; Name = "UserAuthentication"; Prior = 0 } }
        ) | Should -BeTrue
        $raw = Get-Content -LiteralPath $script:cveUndoFile -Raw
        ($raw | ConvertFrom-Json).PSObject.Properties.Name | Should -Not -Contain "Items"
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 1
        $items[0].Data.Name | Should -Be "UserAuthentication"
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:cveUndoFile) -Filter "Bastion-CveUndo.unprotected-*.json").Count | Should -BeGreaterOrEqual 1
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Save-BastionCveUndo accumulates priors across batches" {
    BeforeEach { Remove-TestUndoFiles }

    It "keeps the first prior when a later batch remediates the same value again" {
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } }) | Should -BeTrue
        # The second batch reads Bastion's own value (0) as "prior". It must not replace 1.
        Save-BastionCveUndo -Batch @(
            [PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 0 } }
            [PSCustomObject]@{ Id = "PRINTNIGHTMARE"; Kind = "RegDword"; Data = @{ Path = $script:PpKey; Name = "RestrictDriverInstallationToAdministrators"; Prior = $null } }
        ) | Should -BeTrue
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 2
        @($items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }).Count | Should -Be 1
        ($items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }).Data.Prior | Should -Be 1
    }

    It "keeps items from earlier batches that a later batch does not touch" {
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } }) | Should -BeTrue
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "RDP-NLA"; Kind = "RegDword"; Data = @{ Path = $script:NlaKey; Name = "UserAuthentication"; Prior = 0 } }) | Should -BeTrue
        $items = @((Get-BastionCveUndo).Items)
        @($items | ForEach-Object { $_.Id }) | Should -Be @("WDIGEST", "RDP-NLA")
    }

    It "matches the same registry value regardless of letter case" {
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } }) | Should -BeTrue
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey.ToLowerInvariant(); Name = "uselogoncredential"; Prior = 0 } }) | Should -BeTrue
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 1
        $items[0].Data.Prior | Should -Be 1
    }

    It "leaves an earlier CVE undo file it cannot decrypt unchanged and reports nothing saved" {
        Install-TestFixture -Name "CveUndo-16.0.1.json" -Destination $script:cveUndoFile -Replace @{
            "__CVE_ITEMS_DPAPI__" = ("AAAA" + (Protect-BastionBlob -PlainText $script:Legacy161CveJson).Substring(4))
        }
        $before = Get-Content -LiteralPath $script:cveUndoFile -Raw
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = "HKLM:\PLAINTEXT-MARKER"; Name = "n"; Prior = 0 } }) | Should -BeFalse
        $after = Get-Content -LiteralPath $script:cveUndoFile -Raw
        $after | Should -Be $before
        $after | Should -Not -Match "PLAINTEXT-MARKER"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}
