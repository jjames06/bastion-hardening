#Requires -Version 5.1
# CODEMAP FILE: tests/RecordTrust.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Pure tests for record trust (16.0.2 review 2, BL2). A standard Windows account must not be
#       able to plant an undo, CVE undo or config record that Bastion acts on: the data folder is
#       never the flat C:\Temp, every record is refused when another account owns it or can change
#       it, old flat C:\Temp files are copied only after that check, and every value in a record
#       is checked before Undo would use it.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Get-BastionDataRoot, Resolve-BastionLogDirectory (Initialize mocked), Import-BastionLegacyTempState,
#        Restore-BastionInterruptedRecords,
#        Get-BastionFileAclFacts (real, read only, on a TestDrive file), Test-BastionRecordFileTrusted,
#        Get-BastionJsonFileState, Save-UndoData, Test-BastionApplyUndoReady, Save-BastionCveUndo,
#        Test-BastionCveUndoReady, Get-BastionCveUndo, Load-BastionConfig, Read-BastionUndoRecordState,
#        Get-BastionDnsSnapshotFromUndo, Get-BastionRdpHostPriorFromUndo. Files only, under TestDrive.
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
    Mock Get-AvailableInstallVolumes { @([PSCustomObject]@{ Root = "C:\"; Label = "Local Disk"; FreeGB = 100 }) }
    Mock Test-Installed { $false }
    $script:Shown = [System.Collections.Generic.List[string]]::new()
    Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
    function Get-ShownText { return ($script:Shown -join "`n") }

    # A standard account (not Administrators, SYSTEM or TrustedInstaller) owns the file and can change it.
    $script:StandardSid = "S-1-5-21-1111111111-2222222222-3333333333-1001"
    function Use-PlantedFacts {
        param([string]$Like = "*")
        # The filter runs later, in Pester's scope: keep the pattern in a script variable.
        $script:PlantLike = $Like
        Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = $script:StandardSid; Writers = @($script:StandardSid) } } -ParameterFilter { $Path -like $script:PlantLike }
    }
    function Clear-TestDataFiles {
        foreach ($dir in @((Split-Path -Parent $script:undoFile), $script:BastionLegacyFlatTempDir)) {
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $dir -File)) {
                if ($f.Name -like "Bastion-Log-*") { continue }
                Remove-Item -LiteralPath $f.FullName -Force
            }
        }
        $script:Shown.Clear()
        $script:BastionRecordValueWarned = @{}
    }
    function Get-TestSiblings([string]$Pattern) {
        return @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter $Pattern -File)
    }
    function New-Rec {
        param([object[]]$Services = @(), [string[]]$Groups = @(), $Dns = $null, $Rdp = $null, [object[]]$Profiles = $null)
        $h = @{
            Timestamp = "x"; ScriptVersion = "16.0.2"; SectionsRun = @("Firewall")
            DisabledServices = @($Services); FirewallGroups = @($Groups); FirewallRulePriors = @()
            ProgramsInstalledList = @(); DnsProviderId = "Quad9"; HasDnsSnapshot = $false
            RdpHostLocked = $false; RdpHostPrior = $null
        }
        if ($Profiles) { $h.FirewallProfilePriors = @($Profiles) }
        if ($Dns) { $h.DnsSnapshot = $Dns }
        if ($Rdp) { $h.RdpHostPrior = $Rdp; $h.RdpHostLocked = $true }
        $h
    }
    function New-Snap {
        param([string]$Guid, [string[]]$Servers, [string]$Name = "Ethernet", [object[]]$Doh = @())
        [ordered]@{ CapturedAt = "t"; Version = 2; Adapters = @([ordered]@{
                    Name = $Name; InterfaceIndex = 5; InterfaceGuid = $Guid; Servers = @($Servers)
                    WasEmpty = (@($Servers).Count -eq 0); DohEntries = @($Doh) }) }
    }
    $script:Me = Get-BastionCurrentAccountName
}

AfterAll { Remove-BastionTestSafetyNetStubs }

Describe "The data folder is always %ProgramData%\Bastion (review 3)" {
    BeforeEach { Clear-TestDataFiles }

    It "is the ProgramData known folder from Windows plus Bastion, never C:\Temp" {
        $expected = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) "Bastion"
        Get-BastionDataRoot | Should -Be $expected
        Get-BastionDataRoot | Should -Not -Match '(?i)\\Temp(\\|$)'
    }

    It "Resolve-BastionLogDirectory sets up only that folder" {
        Mock Initialize-BastionDataFolder { @{ Ok = $true; Path = $Path; Message = $null } }
        Resolve-BastionLogDirectory | Should -Be (Get-BastionDataRoot)
        Should -Invoke Initialize-BastionDataFolder -Times 1 -Exactly -ParameterFilter { $Path -eq (Get-BastionDataRoot) }
    }

    It "Resolve-BastionLogDirectory returns nothing (fail closed) and keeps the plain reason when the folder cannot be made safe" {
        Mock Initialize-BastionDataFolder { @{ Ok = $false; Path = $Path; Message = "Bastion stopped before changing anything on your PC. (test)" } }
        Resolve-BastionLogDirectory | Should -BeNullOrEmpty
        $script:BastionDataFolderNotice | Should -Match "stopped before changing anything"
        $script:BastionDataFolderNotice = $null
    }
}

Describe "Old files from older Bastion folders are copied once, file by file, only when Bastion owns them (review 3)" {
    BeforeEach {
        Clear-TestDataFiles
        New-Item -ItemType Directory -Path $script:BastionLegacyFlatTempDir -Force | Out-Null
        foreach ($d in @($script:BastionLegacyDataDirs)) {
            if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force }
        }
    }

    It "copies Bastion's own files into the data folder as new files, leaves the originals and says so" {
        '{"Version":"16.0"}' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-Config.json") -Encoding utf8
        '{"ScriptVersion":"16.0","DisabledServices":[]}' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-LastApply.json") -Encoding utf8
        $copied = @(Import-BastionLegacyTempState)
        $copied | Should -Be @("Bastion-Config.json", "Bastion-LastApply.json")
        Test-Path -LiteralPath $script:configFile | Should -BeTrue
        (Get-Content -LiteralPath $script:undoFile -Raw) | Should -Match '"16.0"'
        Test-Path -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-LastApply.json") | Should -BeTrue -Because "the originals stay where they were"
        Should -Invoke Set-Acl -Times 0 -Exactly -ParameterFilter { $LiteralPath -like "*.saving-*.tmp" } -Because "the copy is written to a new file created with its permissions, not locked afterwards"
        $t = Get-ShownText
        $t | Should -Match "copied Bastion-Config.json, Bastion-LastApply.json from the older folder"
        $t | Should -Match "originals"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "prefers the older Bastion folder (C:\Temp\Bastion in real use) and fills gaps from the flat folder" {
        $old = @($script:BastionLegacyDataDirs)[0]
        New-Item -ItemType Directory -Path $old -Force | Out-Null
        '{"from":"bastion-folder"}' | Out-File -LiteralPath (Join-Path $old "Bastion-Config.json") -Encoding utf8
        '{"from":"flat"}' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-Config.json") -Encoding utf8
        '{"ScriptVersion":"16.0","DisabledServices":[]}' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-LastApply.json") -Encoding utf8
        @(Import-BastionLegacyTempState) | Should -Be @("Bastion-Config.json", "Bastion-LastApply.json")
        (Get-Content -LiteralPath $script:configFile -Raw) | Should -Match "bastion-folder"
    }

    It "does not copy a file another account owns or can change, says why, and leaves it" {
        '{"ScriptVersion":"16.0","DisabledServices":[]}' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-LastApply.json") -Encoding utf8
        Use-PlantedFacts -Like (Join-Path $script:BastionLegacyFlatTempDir "*")
        @(Import-BastionLegacyTempState).Count | Should -Be 0
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-LastApply.json") | Should -BeTrue
        $t = Get-ShownText
        $t | Should -Match "did not copy these older files"
        $t | Should -Match "System Restore"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "review 5: an older Bastion folder whose files all fail the trust check is not used, and the customer is told why and what to do" {
        $old = @($script:BastionLegacyDataDirs)[0]
        New-Item -ItemType Directory -Path $old -Force | Out-Null
        '{"ScriptVersion":"16.0","DisabledServices":[],"FirewallGroups":["Network Discovery"]}' | Out-File -LiteralPath (Join-Path $old "Bastion-LastApply.json") -Encoding utf8
        '{"Version":"16.0"}' | Out-File -LiteralPath (Join-Path $old "Bastion-Config.json") -Encoding utf8
        Use-PlantedFacts -Like (Join-Path $old "*")
        @(Import-BastionLegacyTempState).Count | Should -Be 0
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse -Because "a planted record is never used"
        Test-Path -LiteralPath (Join-Path $old "Bastion-LastApply.json") | Should -BeTrue -Because "the files are left where they were"
        $t = Get-ShownText
        $t | Should -Match ([regex]::Escape($old))
        $t | Should -Match "did not use"
        $t | Should -Match "another Windows account could have changed them"
        $t | Should -Match "System Restore"
        $t | Should -Match "run Apply again"
        $script:Shown.Clear()
        @(Import-BastionLegacyTempState).Count | Should -Be 0
        $script:Shown.Count | Should -Be 0 -Because "it is said once; the marker records that the older folder was checked"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "does not copy an older Follina backup another account can change (it is imported as administrator)" {
        'Windows Registry Editor Version 5.00' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "ms-msdt-follina-backup.reg") -Encoding utf8
        Use-PlantedFacts -Like (Join-Path $script:BastionLegacyFlatTempDir "*")
        @(Import-BastionLegacyTempState).Count | Should -Be 0
        Test-Path -LiteralPath (Join-Path (Split-Path -Parent $script:undoFile) "ms-msdt-follina-backup.reg") | Should -BeFalse
    }

    It "runs only once (marker) and never overwrites a file the data folder already has" {
        '{"keep":"new"}' | Out-File -LiteralPath $script:configFile -Encoding utf8
        '{"keep":"old"}' | Out-File -LiteralPath (Join-Path $script:BastionLegacyFlatTempDir "Bastion-Config.json") -Encoding utf8
        @(Import-BastionLegacyTempState).Count | Should -Be 0
        (Get-Content -LiteralPath $script:configFile -Raw) | Should -Match '"new"'
        Test-Path -LiteralPath (Join-Path (Split-Path -Parent $script:undoFile) "Bastion-LegacyTempImport.json") | Should -BeTrue
        Remove-Item -LiteralPath $script:configFile -Force
        @(Import-BastionLegacyTempState).Count | Should -Be 0 -Because "the marker says the copy already ran; a later Undo must not bring an old record back"
        Test-Path -LiteralPath $script:configFile | Should -BeFalse
    }

    It "does nothing (no marker, no message) when no older folder has Bastion files" {
        @(Import-BastionLegacyTempState).Count | Should -Be 0
        Test-Path -LiteralPath (Join-Path (Split-Path -Parent $script:undoFile) "Bastion-LegacyTempImport.json") | Should -BeFalse
        $script:Shown.Count | Should -Be 0
    }
}

Describe "A save that a crash interrupted is put back at start (review 3, item 7)" {
    BeforeEach { Clear-TestDataFiles }

    It "puts back the record from its ReplaceFile backup when only the backup is left" {
        $bak = "{0}.replaced-{1}.tmp" -f $script:undoFile, ([guid]::NewGuid().ToString("N"))
        '{"ScriptVersion":"16.0.2","Timestamp":"t"}' | Out-File -LiteralPath $bak -Encoding utf8
        @(Restore-BastionInterruptedRecords) | Should -Be @("Bastion-LastApply.json")
        (Get-Content -LiteralPath $script:undoFile -Raw) | Should -Match '"16.0.2"'
        Test-Path -LiteralPath $bak | Should -BeFalse -Because "the leftover backup is removed once the record is back"
        (Get-ShownText) | Should -Match "stopped while saving last time"
    }

    It "does not put back a backup another account owns or can change" {
        $bak = "{0}.replaced-{1}.tmp" -f $script:undoFile, ([guid]::NewGuid().ToString("N"))
        '{"ScriptVersion":"16.0.2"}' | Out-File -LiteralPath $bak -Encoding utf8
        Use-PlantedFacts -Like $bak
        @(Restore-BastionInterruptedRecords).Count | Should -Be 0
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        Test-Path -LiteralPath $bak | Should -BeTrue -Because "it is left for support, never used"
    }

    It "leaves a present record alone and removes only Bastion's own leftover temporary files" {
        '{"ScriptVersion":"16.0.2","keep":1}' | Out-File -LiteralPath $script:undoFile -Encoding utf8
        $tmp = "{0}.saving-{1}.tmp" -f $script:undoFile, ([guid]::NewGuid().ToString("N"))
        'partial' | Out-File -LiteralPath $tmp -Encoding utf8
        $other = Join-Path (Split-Path -Parent $script:undoFile) "Bastion-LastApply.json.notes.tmp"
        'x' | Out-File -LiteralPath $other -Encoding utf8
        @(Restore-BastionInterruptedRecords).Count | Should -Be 0
        (Get-Content -LiteralPath $script:undoFile -Raw) | Should -Match '"keep"'
        Test-Path -LiteralPath $tmp | Should -BeFalse
        Test-Path -LiteralPath $other | Should -BeTrue
    }
}

Describe "Record owner check" {
    BeforeEach { Clear-TestDataFiles }

    It "the real reader reports the file's owner and every non-admin account that can change it" {
        $p = Join-Path $TestDrive "acl-probe.json"
        '{}' | Out-File -LiteralPath $p -Encoding utf8
        $real = Get-Command -Name Get-BastionFileAclFacts -CommandType Function
        $facts = & $real -Path $p
        $acl = Get-Acl -LiteralPath $p
        $facts.OwnerSid | Should -Be ([string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)
        $expected = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
                [string]$_.AccessControlType -eq "Allow" -and
                ([int]$_.FileSystemRights -band 0x2) -ne 0 -and
                $script:BastionTrustedRecordSids -notcontains [string]$_.IdentityReference.Value
            } | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
        @($facts.Writers | Sort-Object) | Should -Be $expected
    }

    It "trusts a file owned by <owner> that only trusted accounts can change" -ForEach @(
        @{ owner = "S-1-5-32-544" }, @{ owner = "S-1-5-18" }, @{ owner = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" }
    ) {
        Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = $owner; Writers = @() } }
        (Test-BastionRecordFileTrusted -Path "x").Ok | Should -BeTrue
    }

    It "refuses a file owned by a standard account" {
        Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = $script:StandardSid; Writers = @() } }
        $r = Test-BastionRecordFileTrusted -Path "x"
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Match "not by Administrators"
    }

    It "refuses a file owned by Administrators that Authenticated Users can change" {
        Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @("S-1-5-11") } }
        $r = Test-BastionRecordFileTrusted -Path "x"
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Match "can change it"
    }

    It "refuses a file whose permissions cannot be read" {
        Mock Get-BastionFileAclFacts { throw "Access is denied" }
        (Test-BastionRecordFileTrusted -Path "x").Ok | Should -BeFalse
    }
}

Describe "A planted undo record is never used (review 2, R2-5)" {
    BeforeEach { Clear-TestDataFiles }

    It "a record owned by a standard user that turns every firewall profile off is Untrusted and is not Undo work" {
        $forged = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; ApplyAccount = $script:Me
            DisabledServices = @([ordered]@{ Name = "RemoteRegistry"; Original = "Automatic" })
            FirewallGroups = @(); FirewallRulePriors = @()
            FirewallProfilePriors = @("Domain", "Private", "Public" | ForEach-Object { [ordered]@{ Name = $_; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Allow" } }) }
        $forged | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        Use-PlantedFacts
        $st = Get-BastionJsonFileState -Path $script:undoFile
        $st.State | Should -Be "Untrusted"
        $st.Data | Should -BeNullOrEmpty -Because "the content of a planted file is not even parsed"
        Test-BastionUndoRecordHasWork -UndoData $st.Data | Should -BeFalse
        Read-BastionUndoData | Should -BeNullOrEmpty
    }

    It "Apply's check moves a planted record aside, keeps it, and says why" {
        Mock Set-Acl { }
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        Use-PlantedFacts
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeTrue
        $r.Message | Should -Match "is not trusted"
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        @(Get-TestSiblings "Bastion-LastApply.untrusted-*.json").Count | Should -Be 1
    }

    It "Apply's check stops (nothing changes) when the planted record cannot be moved aside" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        Use-PlantedFacts
        Mock Move-Item { throw "locked" }
        $r = Test-BastionApplyUndoReady
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Apply did not start. Nothing was changed."
        Test-Path -LiteralPath $script:undoFile | Should -BeTrue
    }

    It "Save-UndoData never merges with a planted record: it is moved aside and the new record starts fresh" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Automatic" }))
        Use-PlantedFacts -Like $script:undoFile
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        @(Get-TestSiblings "Bastion-LastApply.untrusted-*.json").Count | Should -Be 1
        $saved = Get-Content -LiteralPath $script:undoFile -Raw
        $saved | Should -Not -Match "RemoteRegistry"
        $saved | Should -Match "Fax"
    }
}

Describe "A planted CVE undo record or config is never used" {
    BeforeEach { Clear-TestDataFiles }

    It "Get-BastionCveUndo returns nothing and CVE revert changes nothing for a planted record" {
        $items = @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Prior = 1 } })
        ([ordered]@{ Timestamp = "t"; ScriptVersion = "16.0"; Items = @($items) } | ConvertTo-Json -Depth 8) | Out-File -LiteralPath (Get-BastionCveUndoPath) -Encoding utf8 -Force
        Use-PlantedFacts
        Get-BastionCveUndo | Should -BeNullOrEmpty
        Invoke-BastionCveRevertAll
        (Get-ShownText) | Should -Match "is not trusted"
        Test-Path -LiteralPath (Get-BastionCveUndoPath) | Should -BeTrue -Because "the file is kept for support"
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }

    It "the CVE fixes' check moves a planted record aside and starts fresh" {
        Mock Set-Acl { }
        '{"ScriptVersion":"16.0","Items":[]}' | Out-File -LiteralPath (Get-BastionCveUndoPath) -Encoding utf8 -Force
        Use-PlantedFacts
        $r = Test-BastionCveUndoReady
        $r.Ok | Should -BeTrue
        $r.Message | Should -Match "is not trusted"
        @(Get-TestSiblings "Bastion-CveUndo.untrusted-*.json").Count | Should -Be 1
    }

    It "a planted config is not loaded: defaults stay, the file is moved aside, the message says what to check" {
        Mock Set-Acl { }
        $script:Sections["Firewall"] = $true
        '{"Sections":{"Firewall":false}}' | Out-File -LiteralPath $script:configFile -Encoding utf8 -Force
        Use-PlantedFacts
        Load-BastionConfig
        $script:Sections["Firewall"] | Should -BeTrue
        Test-Path -LiteralPath $script:configFile | Should -BeFalse
        @(Get-TestSiblings "Bastion-Config.untrusted-*.json").Count | Should -Be 1
        (Get-ShownText) | Should -Match "did not use your saved choices"
    }

    It "a follina backup .reg another account can change is never imported" {
        $bak = Join-Path (Split-Path -Parent $script:undoFile) "ms-msdt-follina-backup.reg"
        'Windows Registry Editor Version 5.00' | Out-File -LiteralPath $bak -Encoding utf8
        Use-PlantedFacts -Like $bak
        $ok = Invoke-BastionCveRevertItem -Item ([PSCustomObject]@{ Id = "FOLLINA"; Kind = "RegExport"; Data = [PSCustomObject]@{ Backup = $bak; Key = "HKCR\ms-msdt" } })
        $ok | Should -BeFalse
        (Get-ShownText) | Should -Match "was not used, because"
        Should -Invoke Start-Process -Times 0 -Exactly
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog")
    }
}

Describe "Every value in a record is checked before use" {
    BeforeEach { Clear-TestDataFiles }

    It "drops firewall profiles with a name or value Bastion never writes, and says so" {
        $rec = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; ApplyAccount = $script:Me; DisabledServices = @(); FirewallGroups = @()
            FirewallProfilePriors = @(
                [ordered]@{ Name = "Domain"; Enabled = "True"; DefaultInboundAction = "NotConfigured"; DefaultOutboundAction = "NotConfigured" },
                [ordered]@{ Name = "Private"; Enabled = "Off"; DefaultInboundAction = "Block"; DefaultOutboundAction = "Allow" },
                [ordered]@{ Name = "Everything"; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Allow" },
                [ordered]@{ Name = "Public"; Enabled = "True"; DefaultInboundAction = "Permit"; DefaultOutboundAction = "Allow" }) }
        $rec | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        $u = Read-BastionUndoData
        @($u.FirewallProfilePriors.Name) | Should -Be @("Domain")
        (Get-ShownText) | Should -Match "did not use part of its undo record: firewall profile 'Private'"
    }

    It "drops services and firewall groups that are not on Bastion's own lists" {
        $rec = [ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; ApplyAccount = $script:Me
            DisabledServices = @([ordered]@{ Name = "WinDefend"; Original = "Disabled" }, [ordered]@{ Name = "Spooler"; Original = "Automatic" }, [ordered]@{ Name = "Fax"; Original = "Evil" })
            FirewallGroups = @("Remote Desktop", "Core Networking")
            FirewallRulePriors = @([ordered]@{ Group = "Core Networking"; Rules = @() }) }
        $rec | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $script:undoFile -Encoding utf8 -Force
        $u = Read-BastionUndoData
        @($u.DisabledServices.Name) | Should -Be @("Spooler")
        @($u.FirewallGroups) | Should -Be @("Remote Desktop")
        @($u.FirewallRulePriors).Count | Should -Be 0
        $t = Get-ShownText
        $t | Should -Match "service 'WinDefend'"
        $t | Should -Match "firewall group 'Core Networking'"
    }

    It "drops DNS rows with a server that is not an IP address, and DoH entries with an unsafe template" {
        $good = @{ Server = "9.9.9.9"; DohTemplate = "https://dns.quad9.net/dns-query"; DohFlags = 17 }
        $bad = @{ Server = "9.9.9.9"; DohTemplate = "http://evil.example/q"; DohFlags = 17 }
        Save-UndoData (New-Rec -Dns ([ordered]@{ CapturedAt = "t"; Version = 2; Adapters = @(
                        [ordered]@{ Name = "Ethernet"; InterfaceIndex = 5; InterfaceGuid = "{11111111-2222-3333-4444-555555555555}"; Servers = @("9.9.9.9", "149.112.112.112"); WasEmpty = $false; DohEntries = @($good, $bad) },
                        [ordered]@{ Name = "Wi-Fi"; InterfaceIndex = 6; InterfaceGuid = "{66666666-7777-8888-9999-000000000000}"; Servers = @("evil.example"); WasEmpty = $false; DohEntries = @() },
                        [ordered]@{ Name = "Short"; InterfaceIndex = 7; InterfaceGuid = ""; Servers = @("1"); WasEmpty = $false; DohEntries = @() }) }))
        $s = Get-BastionDnsSnapshotFromUndo -UndoData (Read-BastionUndoData)
        @($s.Adapters.Name) | Should -Be @("Ethernet")
        @(@($s.Adapters)[0].DohEntries).Count | Should -Be 1
        $t = Get-ShownText
        $t | Should -Match "DNS for adapter 'Wi-Fi'"
        $t | Should -Match "DNS-over-HTTPS"
    }

    It "accepts IPv6 servers and the {?dns} template form" {
        Save-UndoData (New-Rec -Dns (New-Snap "{11111111-2222-3333-4444-555555555555}" @("2620:fe::fe", "9.9.9.9") -Doh @(@{ Server = "2620:fe::fe"; DohTemplate = "https://dns.quad9.net/dns-query{?dns}"; DohFlags = 17 })))
        $s = Get-BastionDnsSnapshotFromUndo -UndoData (Read-BastionUndoData)
        @(@($s.Adapters)[0].Servers) | Should -Be @("2620:fe::fe", "9.9.9.9")
        @(@($s.Adapters)[0].DohEntries).Count | Should -Be 1
    }

    It "ignores a Remote Desktop prior whose fDenyTSConnections is not 0 or 1" {
        Save-UndoData (New-Rec -Rdp @{ fDenyTSConnections = 2; ServiceStartType = "Automatic"; ServiceStatus = "Running" })
        Get-BastionRdpHostPriorFromUndo -UndoData (Read-BastionUndoData) | Should -BeNullOrEmpty
        (Get-ShownText) | Should -Match "Remote Desktop settings"
    }

    It "keeps a Remote Desktop prior Windows reported as not found" {
        Save-UndoData (New-Rec -Rdp @{ fDenyTSConnections = $null; ServiceStartType = "Not found"; ServiceStatus = "Not found" })
        Get-BastionRdpHostPriorFromUndo -UndoData (Read-BastionUndoData) | Should -Not -BeNullOrEmpty
    }

    It "drops CVE undo items for registry values the CVE fixes never change" {
        $items = @(
            [PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Prior = 1 } },
            [PSCustomObject]@{ Id = "X"; Kind = "RegDword"; Data = [PSCustomObject]@{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"; Name = "DisableAntiSpyware"; Prior = 1 } },
            [PSCustomObject]@{ Id = "FOLLINA"; Kind = "RegExport"; Data = [PSCustomObject]@{ Backup = "C:\Users\Public\evil.reg"; Key = "HKCR\ms-msdt" } })
        $blob = Protect-BastionBlob -PlainText (ConvertTo-Json -InputObject @($items) -Depth 8)
        ([ordered]@{ Timestamp = "t"; ScriptVersion = "16.0.2"; ApplyAccount = $script:Me; ItemsProtected = $blob } | ConvertTo-Json) | Out-File -LiteralPath (Get-BastionCveUndoPath) -Encoding utf8 -Force
        $u = Get-BastionCveUndo
        @($u.Items.Id) | Should -Be @("WDIGEST")
        (Get-ShownText) | Should -Match "CVE undo record: item X"
    }
}
