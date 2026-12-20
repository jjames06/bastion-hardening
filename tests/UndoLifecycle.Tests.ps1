#Requires -Version 5.1
# CODEMAP FILE: tests/UndoLifecycle.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for the undo record life cycle (16.0.2 review). A finished Undo retires the
#       record so a later Apply starts fresh (Apply, Undo, user change, Apply, Undo must not bring
#       back settings from the first cycle); a partial Undo keeps only what it could not restore;
#       the record names the Windows account that can read it; Apply and CVE fixes check the
#       record before asking for YES; a saved install choice on an unplugged drive is kept.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Save-UndoData, Complete-BastionUndoRecord, Complete-BastionCveUndoRecord,
#        Test-BastionApplyUndoReady, Test-BastionCveUndoReady, Get-BastionDnsSnapshotFromUndo,
#        Get-BastionRdpHostPriorFromUndo, Load-BastionConfig, Save-BastionConfig. Files only, under
#        TestDrive. Nothing here applies or undoes anything on Windows.
# Invariants: Safety net installed first. Write-Host is captured so the customer wording is checked.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    Mock Write-EventLog { }
    Mock New-EventLog { }
    $script:Shown = [System.Collections.Generic.List[string]]::new()
    Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
    function Get-ShownText { return ($script:Shown -join "`n") }

    function Clear-TestDataFiles {
        $dir = Split-Path -Parent $script:undoFile
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter "Bastion-*.json" -File)) {
            Remove-Item -LiteralPath $f.FullName -Force
        }
        $script:Shown.Clear()
    }
    function Get-TestSiblings([string]$Pattern) {
        return @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter $Pattern -File)
    }
    # Same shape as Invoke-ApplyHardening's $undoTrack (copied from the reviewer's tests).
    function New-Rec {
        param([object[]]$Services = @(), [string[]]$Groups = @(), [object[]]$RulePriors = @(), $Dns = $null, $Rdp = $null)
        $h = @{
            Timestamp = "x"; ScriptVersion = "16.0.2"; SectionsRun = @("Firewall")
            DisabledServices = @($Services); FirewallGroups = @($Groups); FirewallRulePriors = @($RulePriors)
            ProgramsInstalledList = @(); DnsProviderId = "Quad9"; HasDnsSnapshot = $false
            RdpHostLocked = $false; RdpHostPrior = $null
        }
        if ($Dns) { $h.DnsSnapshot = $Dns }
        if ($Rdp) { $h.RdpHostPrior = $Rdp; $h.RdpHostLocked = $true }
        $h
    }
    function New-Snap([string]$Guid, [string[]]$Servers, [string]$Name = "Ethernet") {
        [ordered]@{ CapturedAt = "t"; Version = 2; Adapters = @([ordered]@{
                    Name = $Name; InterfaceIndex = 5; InterfaceGuid = $Guid; Servers = @($Servers)
                    WasEmpty = (@($Servers).Count -eq 0); DohEntries = @() }) }
    }
    # A blob DPAPI cannot open for this user: what another Windows account's record looks like.
    function New-ForeignBlob { return ("AAAA" + (Protect-BastionBlob -PlainText "another user").Substring(4)) }
    $script:Me = Get-BastionCurrentAccountName
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Apply, Undo, user change, Apply, Undo (reviewer B1)" {
    # The reviewer's tests, with the step 16.0.2 now takes between the cycles: a finished Undo
    # retires the record (Complete-BastionUndoRecord with nothing left to restore).
    BeforeEach { Clear-TestDataFiles }

    It "second-cycle Undo restores the RDP state from before the SECOND Apply" {
        Save-UndoData (New-Rec -Rdp @{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" })
        [void](Complete-BastionUndoRecord -Remaining $null)
        Save-UndoData (New-Rec -Rdp @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" })
        $p = Get-BastionRdpHostPriorFromUndo -UndoData (Read-BastionUndoData)
        [int]$p.fDenyTSConnections | Should -Be 1 -Because "Undo 2 must not turn Remote Desktop back on"
    }

    It "second-cycle Undo restores DNS from before the SECOND Apply" {
        Save-UndoData (New-Rec -Dns (New-Snap "{g1}" @("192.168.1.1")))
        [void](Complete-BastionUndoRecord -Remaining $null)
        Save-UndoData (New-Rec -Dns (New-Snap "{g1}" @("192.168.1.53")))
        $s = Get-BastionDnsSnapshotFromUndo -UndoData (Read-BastionUndoData)
        @($s.Adapters)[0].Servers | Should -Be @("192.168.1.53")
    }

    It "second-cycle Undo does not re-enable a firewall rule the owner turned off after Undo 1" {
        $r = [PSCustomObject]@{ Name = "RemoteDesktop-UserMode-In-TCP"; DisplayName = "Remote Desktop - User Mode (TCP-In)"; Enabled = "True" }
        Save-UndoData (New-Rec -Groups @("Remote Desktop") -RulePriors @([PSCustomObject]@{ Group = "Remote Desktop"; Rules = @($r) }))
        [void](Complete-BastionUndoRecord -Remaining $null)
        Save-UndoData (New-Rec)
        $u = Read-BastionUndoData
        @($u.FirewallRulePriors | Where-Object Group -eq "Remote Desktop" | ForEach-Object { $_.Rules }).Count | Should -Be 0
    }

    It "second-cycle Undo does not re-enable a service the owner disabled after Undo 1" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        [void](Complete-BastionUndoRecord -Remaining $null)
        Save-UndoData (New-Rec)
        @((Read-BastionUndoData).DisabledServices | Where-Object Name -eq "RemoteRegistry").Count | Should -Be 0
    }
}

Describe "Complete-BastionUndoRecord" {
    BeforeEach { Clear-TestDataFiles }

    It "retires a fully restored record as Bastion-LastApply.undone-<time>.json, locked down, unchanged" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        $r = Complete-BastionUndoRecord -Remaining $null
        $r.Ok | Should -BeTrue
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        $done = Get-TestSiblings "Bastion-LastApply.undone-*.json"
        $done.Count | Should -Be 1
        [System.IO.File]::ReadAllText($done[0].FullName) | Should -Be $before
        Should -Invoke Set-Acl -ParameterFilter { $LiteralPath -eq $done[0].FullName }
    }

    It "keeps only the parts Undo could not restore, with the account that can read them" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }, [PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        $blob = New-ForeignBlob
        $r = Complete-BastionUndoRecord -Remaining @{
            DisabledServices = @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" })
            DnsSnapshotProtected = $blob
            ApplyAccount = "OTHERPC\alice"
        }
        $r.Ok | Should -BeTrue
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 1
        $u = Read-BastionUndoData
        @($u.DisabledServices).Count | Should -Be 1
        @($u.DisabledServices)[0].Name | Should -Be "Fax"
        @($u.FirewallGroups | Where-Object { $_ }).Count | Should -Be 0
        $u.DnsSnapshotProtected | Should -Be $blob
        $u.HasDnsSnapshot | Should -BeTrue
        $u.DnsAccount | Should -Be "OTHERPC\alice" -Because "the kept DNS part stays with the account that can read it"
        $u.RdpHostLocked | Should -BeFalse
    }

    It "when the record cannot be renamed, it still never leaves the old priors in place" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        Mock Move-Item { throw "file in use (test)" }
        $r = Complete-BastionUndoRecord -Remaining $null
        $u = Read-BastionUndoData
        @($u.DisabledServices | Where-Object { $_ }).Count | Should -Be 0 -Because "a later Apply must not merge under priors this Undo already restored"
        $r.Ok | Should -BeTrue
    }

    It "when the record can be neither renamed nor rewritten, it says plainly what to do" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        Mock Move-Item { throw "file in use (test)" }
        Mock Write-BastionProtectedNewFile { throw "access denied (test)" } -ParameterFilter { $Path -eq $script:undoFile -or $Path -like ($script:undoFile + ".saving-*") }
        $r = Complete-BastionUndoRecord -Remaining $null
        $r.Ok | Should -BeFalse
        $text = Get-ShownText
        $text | Should -Match ([regex]::Escape($script:undoFile))
        $text | Should -Match "before your next Apply"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Complete-BastionCveUndoRecord" {
    BeforeEach { Clear-TestDataFiles }

    It "retires a fully reverted CVE record and a later batch records fresh priors" {
        $item = [PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Prior = 1 } }
        Save-BastionCveUndo -Batch @($item) | Should -BeTrue
        $r = Complete-BastionCveUndoRecord -RemainingItems @()
        $r.Ok | Should -BeTrue
        Test-Path -LiteralPath $script:cveUndoFile | Should -BeFalse
        (Get-TestSiblings "Bastion-CveUndo.undone-*.json").Count | Should -Be 1
        $later = [PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Prior = 0 } }
        Save-BastionCveUndo -Batch @($later) | Should -BeTrue
        @((Get-BastionCveUndo).Items)[0].Data.Prior | Should -Be 0 -Because "the user's value after the first revert is the new prior"
    }

    It "keeps only the items that did not revert, DPAPI-only" {
        $a = [PSCustomObject]@{ Id = "A"; Kind = "RegDword"; Data = @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Prior = 1 } }
        $b = [PSCustomObject]@{ Id = "B-MARKER"; Kind = "RegDword"; Data = @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; Name = "DisableCompression"; Prior = 2 } }
        Save-BastionCveUndo -Batch @($a, $b) | Should -BeTrue
        (Complete-BastionCveUndoRecord -RemainingItems @($b)).Ok | Should -BeTrue
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 1
        $items[0].Id | Should -Be "B-MARKER"
        Get-Content -LiteralPath $script:cveUndoFile -Raw | Should -Not -Match "B-MARKER"
    }
}

Describe "The undo record names the Windows account that can read it" {
    BeforeEach { Clear-TestDataFiles }

    It "Save-UndoData stores the current account as ApplyAccount" {
        Save-UndoData (New-Rec -Dns (New-Snap "{g1}" @("192.168.1.1")))
        (Read-BastionUndoData).ApplyAccount | Should -Be $script:Me
        $script:Me | Should -Match '\\' -Because "DOMAIN\user, nothing else"
    }

    It "keeps the earlier account for an earlier blob this account cannot read" {
        $raw = @{ DnsSnapshotProtected = (New-ForeignBlob); HasDnsSnapshot = $true; ApplyAccount = "OTHERPC\alice"; DisabledServices = @(); FirewallGroups = @() }
        ($raw | ConvertTo-Json) | Out-File -LiteralPath $script:undoFile -Encoding utf8
        Save-UndoData (New-Rec -Dns (New-Snap "{g1}" @("9.9.9.9")))
        $u = Read-BastionUndoData
        $u.DnsAccount | Should -Be "OTHERPC\alice"
        $u.ApplyAccount | Should -Be $script:Me -Because "ApplyAccount is the account that wrote the record"
    }

    It "names the right account for each part: DNS carried from another account, Remote Desktop added now (review 2, R2-4)" {
        $rec = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; DisabledServices = @(); FirewallGroups = @(); FirewallRulePriors = @()
            HasDnsSnapshot = $true; DnsSnapshotProtected = (New-ForeignBlob); RdpHostLocked = $false; ApplyAccount = "OTHERPC\alice" }
        $rec | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        Save-UndoData (New-Rec -Rdp @{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" })
        $u = Read-BastionUndoData
        (Get-BastionRdpHostPriorFromUndo -UndoData $u) | Should -Not -BeNullOrEmpty
        $u.RdpAccount | Should -Be $script:Me -Because "if this RDP blob later fails, the message must not tell the owner to sign in as alice"
        $u.DnsAccount | Should -Be "OTHERPC\alice"
        $script:Shown.Clear()
        $u.RdpHostPriorProtected = (New-ForeignBlob)
        Get-BastionRdpHostPriorFromUndo -UndoData $u | Should -BeNullOrEmpty
        $rdpText = Get-ShownText
        $rdpText | Should -Match "damaged"
        $rdpText | Should -Not -Match "alice"
        $script:Shown.Clear()
        Get-BastionDnsSnapshotFromUndo -UndoData $u | Should -BeNullOrEmpty
        (Get-ShownText) | Should -Match ([regex]::Escape("Sign in as OTHERPC\alice"))
    }

    It "a part carried from a 16.0 or 16.0.1 record keeps no account name (the record never said)" {
        $rec = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.1"; DisabledServices = @(); FirewallGroups = @()
            HasDnsSnapshot = $true; DnsSnapshotProtected = (New-ForeignBlob); RdpHostLocked = $false }
        $rec | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        Save-UndoData (New-Rec -Rdp @{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" })
        $u = Read-BastionUndoData
        $u.DnsAccount | Should -Be ""
        $u.RdpAccount | Should -Be $script:Me
        Get-BastionDnsSnapshotFromUndo -UndoData $u | Should -BeNullOrEmpty
        Get-ShownText | Should -Match "another Windows account, or the record is damaged"
    }

    It "the DNS reader names the other account when the record came from one" {
        $u = [PSCustomObject]@{ DnsSnapshotProtected = (New-ForeignBlob); HasDnsSnapshot = $true; ApplyAccount = "OTHERPC\alice" }
        Get-BastionDnsSnapshotFromUndo -UndoData $u | Should -BeNullOrEmpty
        $text = Get-ShownText
        $text | Should -Match ([regex]::Escape("OTHERPC\alice"))
        $text | Should -Match "Sign in as"
    }

    It "the RDP reader says the record is damaged (not 'another account') when this account wrote it" {
        $u = [PSCustomObject]@{ RdpHostPriorProtected = (New-ForeignBlob); RdpHostLocked = $true; ApplyAccount = $script:Me }
        Get-BastionRdpHostPriorFromUndo -UndoData $u | Should -BeNullOrEmpty
        $text = Get-ShownText
        $text | Should -Match "damaged"
        $text | Should -Not -Match "Sign in as"
    }

    It "an older record without ApplyAccount says either case may apply" {
        $u = [PSCustomObject]@{ DnsSnapshotProtected = (New-ForeignBlob); HasDnsSnapshot = $true }
        Get-BastionDnsSnapshotFromUndo -UndoData $u | Should -BeNullOrEmpty
        Get-ShownText | Should -Match "another Windows account, or the record is damaged"
    }

    It "the CVE record stores ApplyAccount too" {
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "A"; Kind = "RegDword"; Data = @{ Path = "HKLM:\A"; Name = "a"; Prior = 1 } }) | Should -BeTrue
        (Get-Content -LiteralPath $script:cveUndoFile -Raw | ConvertFrom-Json).ApplyAccount | Should -Be $script:Me
    }
}

Describe "Apply and CVE fixes check the undo record before asking for YES" {
    BeforeEach { Clear-TestDataFiles }

    It "Apply: no record is fine" {
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
    }

    It "Apply: an unreadable record is moved aside first, then Apply may start" {
        [System.IO.File]::WriteAllText($script:undoFile, "{ damaged")
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeTrue
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        $aside = Get-TestSiblings "Bastion-LastApply.unreadable-*.json"
        $aside.Count | Should -Be 1
        [System.IO.File]::ReadAllText($aside[0].FullName) | Should -Be "{ damaged"
        $r.Message | Should -Match ([regex]::Escape($aside[0].Name))
    }

    It "Apply: an unreadable record that cannot be moved stops Apply, changes nothing and says what to do" {
        [System.IO.File]::WriteAllText($script:undoFile, "{ damaged")
        Mock Move-Item { throw "access denied (test)" }
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeFalse
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be "{ damaged"
        $r.Message | Should -Match "Nothing was changed"
        $r.Message | Should -Match ([regex]::Escape($script:undoFile))
    }

    It "CVE: a record from another account stops the fixes before YES and names the account" {
        $payload = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; ApplyAccount = "OTHERPC\alice"; ItemsProtected = (New-ForeignBlob) }
        ($payload | ConvertTo-Json) | Out-File -LiteralPath $script:cveUndoFile -Encoding utf8
        $before = [System.IO.File]::ReadAllText($script:cveUndoFile)
        $r = Test-BastionCveUndoReady
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match ([regex]::Escape("OTHERPC\alice"))
        $r.Message | Should -Match "Nothing was changed"
        [System.IO.File]::ReadAllText($script:cveUndoFile) | Should -Be $before
    }

    It "CVE: an unreadable record that cannot be moved stops the fixes" {
        [System.IO.File]::WriteAllText($script:cveUndoFile, "not json")
        Mock Move-Item { throw "access denied (test)" }
        $r = Test-BastionCveUndoReady
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Nothing was changed"
    }

    It "CVE: a readable record of this account is fine" {
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "A"; Kind = "RegDword"; Data = @{ Path = "HKLM:\A"; Name = "a"; Prior = 1 } }) | Should -BeTrue
        (Test-BastionCveUndoReady).Ok | Should -BeTrue
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Undo record merge edge cases (reviewer)" {
    BeforeEach { Clear-TestDataFiles }

    It "DNS merge: an adapter recorded without a GUID first and with one later is not listed twice" {
        Save-UndoData (New-Rec -Dns (New-Snap "" @("192.168.1.1")))
        Save-UndoData (New-Rec -Dns (New-Snap "{g1}" @("9.9.9.9")))
        $s = Get-BastionDnsSnapshotFromUndo -UndoData (Read-BastionUndoData)
        @($s.Adapters).Count | Should -Be 1
        @(@($s.Adapters)[0].Servers) | Should -Be @("192.168.1.1")
    }

    It "a group whose rules all failed to turn off in Apply 1 still gets rules from Apply 2" {
        $r = [PSCustomObject]@{ Name = "R1"; DisplayName = "Rule 1"; Enabled = "True" }
        Save-UndoData (New-Rec -Groups @("G") -RulePriors @([PSCustomObject]@{ Group = "G"; Rules = @() }))
        Save-UndoData (New-Rec -Groups @("G") -RulePriors @([PSCustomObject]@{ Group = "G"; Rules = @($r) }))
        $u = Read-BastionUndoData
        @(@($u.FirewallRulePriors | Where-Object Group -eq "G")[0].Rules).Count | Should -Be 1
    }

    It "firewall profile priors: the earliest value of each profile wins" {
        $p1 = @([PSCustomObject]@{ Name = "Public"; Enabled = "True"; DefaultInboundAction = "NotConfigured"; DefaultOutboundAction = "NotConfigured" })
        $p2 = @([PSCustomObject]@{ Name = "Public"; Enabled = "True"; DefaultInboundAction = "Block"; DefaultOutboundAction = "Allow" },
            [PSCustomObject]@{ Name = "Private"; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Allow" })
        $a = New-Rec; $a.FirewallProfilePriors = $p1; Save-UndoData $a
        $b = New-Rec; $b.FirewallProfilePriors = $p2; Save-UndoData $b
        $u = Read-BastionUndoData
        $pub = @($u.FirewallProfilePriors | Where-Object Name -eq "Public")
        $pub.Count | Should -Be 1
        $pub[0].DefaultInboundAction | Should -Be "NotConfigured"
        @($u.FirewallProfilePriors | Where-Object Name -eq "Private").Count | Should -Be 1
    }
}

Describe "A saved install choice on a drive that is not connected" {
    BeforeAll {
        Mock Get-AvailableInstallVolumes { @([PSCustomObject]@{ Root = "C:\"; Label = "OS"; FreeGB = 100 }) }
        Mock Sync-ProgramInstallQueue { }
        # E: is "not connected" in this test, whatever drives this PC has.
        Add-BastionPassthroughMock -CommandName Test-Path
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -eq "E:\" }
        $script:AppName = @($script:ProgramDefs.Keys)[0]
    }
    BeforeEach {
        Clear-TestDataFiles
        $script:GlobalInstallRoot = $null
        $script:ProgramInstallRoots = @{}
    }

    It "is used this time as the default, and kept in the saved config" {
        $cfg = [ordered]@{ Version = $script:Config.ScriptVersion; GlobalInstallRoot = "E:\Apps"; ProgramInstallRoots = [ordered]@{ $script:AppName = "E:\Tools" } }
        ($cfg | ConvertTo-Json -Depth 5) | Out-File -LiteralPath $script:configFile -Encoding utf8
        Load-BastionConfig
        $script:GlobalInstallRoot | Should -BeNullOrEmpty
        $script:ProgramInstallRoots.ContainsKey($script:AppName) | Should -BeFalse
        Get-ShownText | Should -Match "not connected"
        Save-BastionConfig
        $saved = Get-Content -LiteralPath $script:configFile -Raw | ConvertFrom-Json
        $saved.GlobalInstallRoot | Should -Be "E:\Apps"
        $saved.ProgramInstallRoots.($script:AppName) | Should -Be "E:\Tools"
    }

    It "a choice the user makes again replaces the kept one" {
        $cfg = [ordered]@{ Version = $script:Config.ScriptVersion; GlobalInstallRoot = "E:\Apps" }
        ($cfg | ConvertTo-Json -Depth 5) | Out-File -LiteralPath $script:configFile -Encoding utf8
        Load-BastionConfig
        $script:GlobalInstallRoot = "C:\Apps"
        Save-BastionConfig
        (Get-Content -LiteralPath $script:configFile -Raw | ConvertFrom-Json).GlobalInstallRoot | Should -Be "C:\Apps"
    }
}

# Records from 16.0 and 16.0.1 (no ApplyAccount): the owner is asked; see LegacyRecord.Tests.ps1.

Describe "Recovery > Network 'Restore prior DNS now' takes the restored DNS out of the record (review 2, S2)" {
    BeforeEach { Clear-TestDataFiles }

    It "all adapters restored: the DNS part is removed, the rest is kept, a copy is kept for support" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }) -Dns (New-Snap "{11111111-2222-3333-4444-555555555555}" @("192.168.1.1")))
        $r = Complete-BastionUndoRecordDnsPart -Result @{ Restored = 1; Failed = @() }
        $r.Ok | Should -BeTrue
        $u = Read-BastionUndoData
        $u.DnsSnapshotProtected | Should -BeNullOrEmpty
        $u.HasDnsSnapshot | Should -BeFalse
        @($u.DisabledServices.Name) | Should -Be @("RemoteRegistry")
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 1
        (Get-ShownText) | Should -Match "took it out of the undo record"
    }

    It "some adapters failed: the record keeps only those, for this account" {
        $snap = [ordered]@{ CapturedAt = "t"; Version = 2; Adapters = @(
                [ordered]@{ Name = "Ethernet"; InterfaceIndex = 7; InterfaceGuid = "{11111111-2222-3333-4444-555555555555}"; Servers = @("192.168.1.1"); WasEmpty = $false; DohEntries = @() },
                [ordered]@{ Name = "Wi-Fi"; InterfaceIndex = 9; InterfaceGuid = "{66666666-7777-8888-9999-000000000000}"; Servers = @("192.168.1.2"); WasEmpty = $false; DohEntries = @() }) }
        Save-UndoData (New-Rec -Dns $snap)
        $wifi = @((Get-BastionDnsSnapshotFromUndo -UndoData (Read-BastionUndoData)).Adapters | Where-Object Name -eq "Wi-Fi")[0]
        (Complete-BastionUndoRecordDnsPart -Result @{ Restored = 1; Failed = @(@{ Name = "Wi-Fi"; Error = "x"; Row = $wifi }) }).Ok | Should -BeTrue
        $u = Read-BastionUndoData
        @((Get-BastionDnsSnapshotFromUndo -UndoData $u).Adapters.Name) | Should -Be @("Wi-Fi")
        $u.DnsAccount | Should -Be $script:Me
    }

    It "when the record cannot be written it is left as it was and the message says what to do" {
        Save-UndoData (New-Rec -Dns (New-Snap "{11111111-2222-3333-4444-555555555555}" @("192.168.1.1")))
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        Mock Write-BastionProtectedNewFile { throw "disk full (test)" } -ParameterFilter { $Path -like ($script:undoFile + ".saving-*") }
        (Complete-BastionUndoRecordDnsPart -Result @{ Restored = 1; Failed = @() }).Ok | Should -BeFalse
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        (Get-ShownText) | Should -Match "Before your next Apply, move the file"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "A CVE value Bastion added is only counted as reverted when Windows removed it (review 2 nit)" {
    BeforeEach {
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like "HKLM:*" }
        Mock Get-ItemProperty { [PSCustomObject]@{ EnableX = 1 } } -ParameterFilter { $LiteralPath -like "HKLM:*" }
    }

    It "a removal Windows refuses throws, so the revert lists it as failed" {
        # Write-Error (not throw): only -ErrorAction Stop turns it into a failure, as with the real cmdlet.
        Mock Remove-ItemProperty { Write-Error "Requested registry access is not allowed (test)" }
        { Restore-BastionRegDword -Path "HKLM:\SOFTWARE\Policies\Test" -Name "EnableX" -Prior $null } | Should -Throw "*not allowed (test)*"
        $ok = $null
        try { $ok = Invoke-BastionCveRevertItem -Item ([PSCustomObject]@{ Id = "T"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = "HKLM:\SOFTWARE\Policies\Test"; Name = "EnableX"; Prior = $null } }) } catch { $ok = "threw" }
        $ok | Should -Be "threw"
    }

    It "a value that is already gone is the state from before: nothing to remove" {
        Mock Get-ItemProperty { $null } -ParameterFilter { $LiteralPath -like "HKLM:*" }
        Mock Remove-ItemProperty { throw "must not be called" }
        { Restore-BastionRegDword -Path "HKLM:\SOFTWARE\Policies\Test" -Name "EnableX" -Prior $null } | Should -Not -Throw
        Should -Invoke Remove-ItemProperty -Times 0 -Exactly
    }

    It "a value that exists is removed" {
        Mock Remove-ItemProperty { }
        Restore-BastionRegDword -Path "HKLM:\SOFTWARE\Policies\Test" -Name "EnableX" -Prior $null
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly
    }
}

Describe "The Apply summary lists a repeated failure once, with a count (review 2 nit)" {
    It "groups identical messages in first-seen order" {
        $lines = @(Get-BastionGroupedFailureLines -Messages @("save failed", "Spooler: denied", "save failed", "save failed"))
        $lines | Should -Be @("save failed (happened 3 times)", "Spooler: denied")
    }
    It "returns nothing for no failures" {
        @(Get-BastionGroupedFailureLines -Messages @()).Count | Should -Be 0
    }
}