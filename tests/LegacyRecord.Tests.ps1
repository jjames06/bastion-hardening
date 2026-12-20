#Requires -Version 5.1
# CODEMAP FILE: tests/LegacyRecord.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for undo and CVE undo records left by 16.0 or 16.0.1 (16.0.2 review 2, BL1).
#       Those versions kept the record after Undo, so Bastion cannot tell whether its settings were
#       already put back. Before the YES prompt in Apply, Undo and the CVE fixes, Bastion asks the
#       owner one question; Y sets the old record aside (kept for support) and starts fresh, N keeps
#       using it, and any other answer re-asks, then cancels without changing anything.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag). The N path of Undo and CVE revert
#            changes Windows settings and is covered in System.UndoMerge.Tests.ps1 (CI only).
# Calls: Read-BastionExactYesNo (Read-Host mocked), Resolve-BastionLegacyRecord,
#        Test-BastionApplyUndoReady, Test-BastionCveUndoReady, Save-UndoData, Save-BastionCveUndo,
#        Invoke-UndoHardening and Invoke-BastionCveRevertAll (Y, invalid and 16.0.2 paths only:
#        they stop before any Windows change). Files only, under TestDrive.
# Invariants: Safety net installed first. Nothing here applies or undoes anything on Windows.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    Mock Write-EventLog { }
    Mock New-EventLog { }
    Mock Clear-BastionScreen { }
    Mock Wait-ForKey { }
    Mock Read-ConfirmYes { throw "the YES prompt must not be reached in these tests" }
    $script:Shown = [System.Collections.Generic.List[string]]::new()
    Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
    function Get-ShownText { return ($script:Shown -join "`n") }

    # Answers the owner types, in order. Running out is a test failure, never a hang.
    $script:Answers = [System.Collections.Generic.Queue[string]]::new()
    function Set-Answers([string[]]$List) { $script:Answers.Clear(); foreach ($a in $List) { $script:Answers.Enqueue($a) } }
    Mock Read-Host {
        if ($script:Answers.Count -eq 0) { throw "test ran out of answers" }
        $script:Answers.Dequeue()
    }

    function Clear-TestDataFiles {
        $dir = Split-Path -Parent $script:undoFile
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter "Bastion-*.json" -File)) {
            if ($f.Name -like "Bastion-Log-*") { continue }
            Remove-Item -LiteralPath $f.FullName -Force
        }
        $script:Shown.Clear()
        $script:Answers.Clear()
        $script:BastionLegacyRecordKept = @{}
    }
    function Get-TestSiblings([string]$Pattern) {
        return @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter $Pattern -File)
    }
    function New-Rec {
        param([object[]]$Services = @(), $Dns = $null, $Rdp = $null)
        $h = @{
            Timestamp = "x"; ScriptVersion = "16.0.2"; SectionsRun = @("Firewall")
            DisabledServices = @($Services); FirewallGroups = @(); FirewallRulePriors = @()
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
    # A record as 16.0 or 16.0.1 wrote it: no ApplyAccount, real DPAPI blobs for this account.
    function Write-LegacyRecord {
        param([object[]]$Services = @(), [string[]]$DnsServers = @("192.168.1.1"), [int]$RdpDeny = 0, [string]$Version = "16.0.1", [switch]$NoDns, [switch]$NoRdp)
        $rec = [ordered]@{
            Timestamp = "2026-12-01 10:15"; ScriptVersion = $Version; SectionsRun = @("HighRiskServices", "DNS", "RdpHostLock")
            DisabledServices = @($Services); FirewallGroups = @(); ProgramsInstalledList = @()
            HasDnsSnapshot = (-not $NoDns); RdpHostLocked = (-not $NoRdp)
        }
        if (-not $NoDns) { $rec.DnsSnapshotProtected = Protect-BastionBlob -PlainText ((New-Snap "{11111111-2222-3333-4444-555555555555}" $DnsServers) | ConvertTo-Json -Depth 8 -Compress) }
        if (-not $NoRdp) { $rec.RdpHostPriorProtected = Protect-BastionBlob -PlainText (@{ fDenyTSConnections = $RdpDeny; ServiceStartType = "Automatic"; ServiceStatus = "Running" } | ConvertTo-Json -Compress) }
        $rec | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
    }
    $script:WdKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    function Write-LegacyCveRecord {
        param([int]$Prior = 0, [string]$Version = "16.0.1")
        $items = @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = $Prior } })
        $blob = Protect-BastionBlob -PlainText (ConvertTo-Json -InputObject @($items) -Depth 8)
        ([ordered]@{ Timestamp = "t"; ScriptVersion = $Version; ItemsProtected = $blob } | ConvertTo-Json) | Out-File -LiteralPath (Get-BastionCveUndoPath) -Encoding utf8 -Force
    }
}

AfterAll { Remove-BastionTestSafetyNetStubs }

Describe "Read-BastionExactYesNo (same exact-case rule as YES)" {
    BeforeEach { Clear-TestDataFiles }

    It "returns <expected> for '<typed>'" -ForEach @(@{ typed = "Y"; expected = "Y" }, @{ typed = "N"; expected = "N" }, @{ typed = "  Y  "; expected = "Y" }) {
        Set-Answers @($typed)
        Read-BastionExactYesNo -Prompt "x" | Should -BeExactly $expected
    }

    It "re-asks for lower case, words and empty input, then takes a valid answer" {
        Set-Answers @("y", "yes", "", "n", "No", "N")
        Read-BastionExactYesNo -Prompt "x" | Should -BeExactly "N"
        Should -Invoke Read-Host -Times 6 -Exactly
        (Get-ShownText) | Should -Match "capital Y or capital N"
    }

    It "cancels (returns empty) after 12 invalid answers" {
        Set-Answers @(1..12 | ForEach-Object { "y" })
        Read-BastionExactYesNo -Prompt "x" | Should -BeExactly ""
        (Get-ShownText) | Should -Match "Nothing was changed"
    }
}

Describe "Apply: an undo record from 16.0 or 16.0.1 (review 2, BL1 and R2-1)" {
    BeforeEach { Clear-TestDataFiles }

    It "asks once, in plain words, before YES" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" })
        Set-Answers @("N")
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
        $t = Get-ShownText
        $t | Should -Match ([regex]::Escape("Bastion found an undo record from an older version (16.0.1)"))
        # Review 3: each answer says what it means for Undo, and N (keep) is the one recommended.
        $t | Should -Match ([regex]::Escape("N = keep the record (recommended if you are not sure). Undo can still turn back on what Bastion 16.0.1 turned off."))
        $t | Should -Match ([regex]::Escape("a later Undo may also reverse changes you made"))
        $t | Should -Match ([regex]::Escape("Y = set the record aside. Undo will no longer turn back on what Bastion 16.0.1 turned off"))
        $t | Should -Match "Choose Y only if you are sure you already ran Undo"
        $t | Should -Not -Match "Y = yes, set the old record aside and start fresh \(recommended"
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 1 -Exactly -Because "the answer N is remembered for this record in this session"
    }

    It "Y: the owner turned Print Spooler off after the old Undo; it stays off, and RDP and DNS come from now (reviewer test)" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "LanmanServer"; Original = "Automatic" }, [PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Set-Answers @("Y")
        $ready = Test-BastionApplyUndoReady
        $ready.Ok | Should -BeTrue
        $aside = Get-TestSiblings "Bastion-LastApply.undone-*.json"
        $aside.Count | Should -Be 1
        $ready.Message | Should -Match ([regex]::Escape($aside[0].Name))
        $ready.Message | Should -Match "kept for support"
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        # The 16.0.2 Apply: Spooler already off (not recorded), RDP was off (deny 1), DNS now 9.9.9.9.
        Save-UndoData (New-Rec -Dns (New-Snap "{11111111-2222-3333-4444-555555555555}" @("9.9.9.9")) -Rdp @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" })
        $u = Read-BastionUndoData
        [int](Get-BastionRdpHostPriorFromUndo -UndoData $u).fDenyTSConnections | Should -Be 1 -Because "the owner turned Remote Desktop off after the 16.0.1 Undo"
        @($u.DisabledServices | Where-Object Name -eq "Spooler").Count | Should -Be 0 -Because "the owner disabled Spooler; Undo must not set it to Automatic"
        @((Get-BastionDnsSnapshotFromUndo -UndoData $u).Adapters)[0].Servers | Should -Be @("9.9.9.9")
    }

    It "Y: a 16.0.1 record without services (DNS and Remote Desktop only) no longer wins the merge (reviewer test)" {
        Write-LegacyRecord -DnsServers @("192.168.1.1") -RdpDeny 0
        Set-Answers @("Y")
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
        Save-UndoData (New-Rec -Dns (New-Snap "{11111111-2222-3333-4444-555555555555}" @("1.1.1.1")) -Rdp @{ fDenyTSConnections = 1; ServiceStartType = "Manual"; ServiceStatus = "Stopped" })
        $u = Read-BastionUndoData
        @((Get-BastionDnsSnapshotFromUndo -UndoData $u).Adapters)[0].Servers | Should -Be @("1.1.1.1") -Because "the owner set 1.1.1.1 after the 16.0.1 Undo restored 192.168.1.1"
        [int](Get-BastionRdpHostPriorFromUndo -UndoData $u).fDenyTSConnections | Should -Be 1
    }

    It "Y on a 16.0 record with no services: set aside, no guessing from service states" {
        Write-LegacyRecord -Version "16.0" -NoRdp
        Mock Get-ServiceState { throw "the answer decides; service states are not read" }
        Set-Answers @("Y")
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 1
        (Get-ShownText) | Should -Match ([regex]::Escape("older version (16.0)"))
    }

    It "N: the old record is kept and merged as before (its priors win)" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" }) -DnsServers @("192.168.1.1")
        Set-Answers @("N")
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeTrue
        $r.Message | Should -BeNullOrEmpty
        Save-UndoData (New-Rec -Dns (New-Snap "{11111111-2222-3333-4444-555555555555}" @("1.1.1.1")))
        $u = Read-BastionUndoData
        @($u.DisabledServices.Name) | Should -Be @("Spooler")
        @((Get-BastionDnsSnapshotFromUndo -UndoData $u).Adapters)[0].Servers | Should -Be @("192.168.1.1")
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 0
    }

    It "an invalid answer re-asks; 12 invalid answers stop Apply and change nothing" {
        Write-LegacyRecord
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        Set-Answers @(1..12 | ForEach-Object { "yes" })
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Apply did not start. Nothing was changed."
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 0
    }

    It "Y when the old record cannot be moved: Apply stops, nothing changes, says what to do" {
        Write-LegacyRecord
        Mock Move-Item { throw "file in use (test)" }
        Set-Answers @("Y")
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Nothing was changed"
        $r.Message | Should -Match ([regex]::Escape($script:undoFile))
        Test-Path -LiteralPath $script:undoFile | Should -BeTrue
    }

    It "never asks about a 16.0.2 record, or a 16.0.1 record with nothing in it" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
        Clear-TestDataFiles
        Write-LegacyRecord -NoDns -NoRdp
        (Test-BastionApplyUndoReady).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 0 -Exactly
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Undo: an undo record from 16.0 or 16.0.1" {
    BeforeEach { Clear-TestDataFiles }

    It "Y: sets the old record aside, changes nothing, never reaches YES, and says so" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Set-Answers @("Y")
        Invoke-UndoHardening
        Should -Invoke Read-ConfirmYes -Times 0 -Exactly
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 1
        $t = Get-ShownText
        $t | Should -Match "whether you already ran Undo with it"
        $t | Should -Match "kept for support"
        $t | Should -Match "Nothing was changed"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "an invalid answer cancels Undo: no YES, file unchanged" {
        Write-LegacyRecord
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        Set-Answers @(1..12 | ForEach-Object { "n" })
        Invoke-UndoHardening
        Should -Invoke Read-ConfirmYes -Times 0 -Exactly
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        (Get-ShownText) | Should -Match "Nothing was changed"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "N goes on to the YES prompt (here answered NO, so nothing changes)" {
        Write-LegacyRecord
        Set-Answers @("N")
        Mock Read-ConfirmYes { $false }
        Invoke-UndoHardening
        Should -Invoke Read-ConfirmYes -Times 1 -Exactly
        Test-Path -LiteralPath $script:undoFile | Should -BeTrue
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "review 3: before YES, Undo lists in plain words what it will put back" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Set-Answers @("N")
        $script:ShownAtYes = $null
        Mock Read-ConfirmYes { $script:ShownAtYes = Get-ShownText; $false }
        Invoke-UndoHardening
        $script:ShownAtYes | Should -Match "Undo will put back what Bastion recorded before Apply"
        $script:ShownAtYes | Should -Match ([regex]::Escape("Spooler (Automatic)"))
        $script:ShownAtYes | Should -Match "DNS servers of your network adapters"
        $script:ShownAtYes | Should -Match "Remote Desktop Services start type \(Remote Desktop itself stays off\)"
        $script:ShownAtYes | Should -Match "If you changed any of these yourself since then, Undo changes them back"
    }

    It "a 16.0.2 record goes straight to YES without the question" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        Mock Read-ConfirmYes { $false }
        Invoke-UndoHardening
        Should -Invoke Read-Host -Times 0 -Exactly
        Should -Invoke Read-ConfirmYes -Times 1 -Exactly
    }
}

Describe "Apply-style runs: the older record is set aside only after YES, and asked about once (review 3)" {
    BeforeEach { Clear-TestDataFiles; Stop-BastionOlderRecordSession }
    AfterEach { Stop-BastionOlderRecordSession }

    It "Y with -Defer renames nothing before YES and says so; Complete (after YES) sets it aside" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        Set-Answers @("Y")
        Start-BastionOlderRecordSession
        $r = Test-BastionApplyUndoReady -Defer
        $r.Ok | Should -BeTrue
        $r.Message | Should -Match "when you type YES"
        $r.Message | Should -Match "If you cancel, it stays as it is"
        (Get-ShownText) | Should -Match "Nothing is changed until you type YES"
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 0
        $done = Complete-BastionOlderRecordSession
        $done.Ok | Should -BeTrue
        $done.Message | Should -Match "kept for support"
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 1
    }

    It "cancel before YES leaves everything as it was" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        Set-Answers @("Y")
        Start-BastionOlderRecordSession
        (Test-BastionApplyUndoReady -Defer).Ok | Should -BeTrue
        Stop-BastionOlderRecordSession
        (Complete-BastionOlderRecordSession).Ok | Should -BeTrue -Because "nothing is waiting after a cancel"
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 0
    }

    It "asks once per Apply when both the undo record and the CVE undo record are from 16.0" {
        Write-LegacyRecord -Version "16.0" -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Write-LegacyCveRecord -Version "16.0"
        Set-Answers @("Y")
        Start-BastionOlderRecordSession
        (Test-BastionApplyUndoReady -Defer).Ok | Should -BeTrue
        (Test-BastionCveUndoReady -Defer).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 1 -Exactly
        (Complete-BastionOlderRecordSession).Ok | Should -BeTrue
        (Get-TestSiblings "Bastion-LastApply.undone-*.json").Count | Should -Be 1
        (Get-TestSiblings "Bastion-CveUndo.undone-*.json").Count | Should -Be 1
    }

    It "N once covers both records too, and nothing is renamed" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Write-LegacyCveRecord
        Set-Answers @("N")
        Start-BastionOlderRecordSession
        (Test-BastionApplyUndoReady -Defer).Ok | Should -BeTrue
        (Test-BastionCveUndoReady -Defer).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 1 -Exactly
        (Complete-BastionOlderRecordSession).Ok | Should -BeTrue
        Test-Path -LiteralPath $script:undoFile | Should -BeTrue
        Test-Path -LiteralPath (Get-BastionCveUndoPath) | Should -BeTrue
    }

    It "a rename that fails after YES stops (fail closed) and says what to do" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Set-Answers @("Y")
        Start-BastionOlderRecordSession
        (Test-BastionApplyUndoReady -Defer).Ok | Should -BeTrue
        Mock Move-Item { throw "file in use (test)" }
        $done = Complete-BastionOlderRecordSession
        $done.Ok | Should -BeFalse
        $done.Message | Should -Match "Nothing was changed"
        $done.Message | Should -Match ([regex]::Escape($script:undoFile))
    }

    It "a new run asks again (the answer is for one Apply only)" {
        Write-LegacyRecord -Services @([PSCustomObject]@{ Name = "Spooler"; Original = "Automatic" })
        Set-Answers @("Y", "Y")
        Start-BastionOlderRecordSession
        (Test-BastionApplyUndoReady -Defer).Ok | Should -BeTrue
        Stop-BastionOlderRecordSession
        Start-BastionOlderRecordSession
        (Test-BastionApplyUndoReady -Defer).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 2 -Exactly
    }
}

Describe "CVE fixes and CVE revert: a CVE undo record from 16.0 or 16.0.1 (review 2, R2-2)" {
    BeforeEach { Clear-TestDataFiles }

    It "Y: the record a 16.0.1 revert already used is set aside, so the new batch records today's value (reviewer test)" {
        Write-LegacyCveRecord -Prior 0
        Set-Answers @("Y")
        $r = Test-BastionCveUndoReady
        $r.Ok | Should -BeTrue
        $r.Message | Should -Match "kept for support"
        (Get-TestSiblings "Bastion-CveUndo.undone-*.json").Count | Should -Be 1
        $t = Get-ShownText
        $t | Should -Match ([regex]::Escape("Bastion found a CVE undo record from an older version (16.0.1)"))
        $t | Should -Match "whether you already reverted them"
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 5 } }) | Should -BeTrue
        [int](@((Get-BastionCveUndo).Items)[0].Data.Prior) | Should -Be 5
    }

    It "N: the old CVE record is kept and its prior wins, and the second check does not ask again" {
        Write-LegacyCveRecord -Prior 1
        Set-Answers @("N")
        (Test-BastionCveUndoReady).Ok | Should -BeTrue
        (Test-BastionCveUndoReady).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 1 -Exactly
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 0 } }) | Should -BeTrue
        [int](@((Get-BastionCveUndo).Items)[0].Data.Prior) | Should -Be 1
    }

    It "an invalid answer stops the CVE fixes and changes nothing" {
        Write-LegacyCveRecord
        $before = [System.IO.File]::ReadAllText((Get-BastionCveUndoPath))
        Set-Answers @(1..12 | ForEach-Object { "Yes" })
        $r = Test-BastionCveUndoReady
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "The CVE fixes did not start. Nothing was changed."
        [System.IO.File]::ReadAllText((Get-BastionCveUndoPath)) | Should -Be $before
    }

    It "CVE revert, Y: the old record is set aside and nothing is reverted" {
        Write-LegacyCveRecord -Version "16.0"
        Set-Answers @("Y")
        Invoke-BastionCveRevertAll
        (Get-TestSiblings "Bastion-CveUndo.undone-*.json").Count | Should -Be 1
        (Get-ShownText) | Should -Match "Nothing was changed"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "CVE revert, invalid answer: nothing is reverted and the file stays" {
        Write-LegacyCveRecord
        Set-Answers @(1..12 | ForEach-Object { "x" })
        Invoke-BastionCveRevertAll
        Test-Path -LiteralPath (Get-BastionCveUndoPath) | Should -BeTrue
        (Get-ShownText) | Should -Match "Nothing was changed"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "never asks about a 16.0.2 CVE record" {
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } }) | Should -BeTrue
        (Test-BastionCveUndoReady).Ok | Should -BeTrue
        Should -Invoke Read-Host -Times 0 -Exactly
    }
}
