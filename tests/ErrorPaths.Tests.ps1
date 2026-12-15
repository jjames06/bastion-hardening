#Requires -Version 5.1
# CODEMAP FILE: tests/ErrorPaths.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Pure tests for the 16.0.2 error paths: an undo file that cannot be read, an undo blob from
#       another Windows user, a saved install location that is now refused, and a lower-case yes.
#       Each must fail safely, change nothing it should not, and say in plain words what happened
#       and what to do.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Save-UndoData, Save-BastionCveUndo, Get-BastionJsonFileState, Get-BastionDnsSnapshotFromUndo,
#        Get-BastionRdpHostPriorFromUndo, Load-BastionConfig, Read-ConfirmYes. Files only, under
#        TestDrive. Nothing here applies or undoes anything.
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

    function Remove-TestUndoFiles {
        $dir = Split-Path -Parent $script:undoFile
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter "Bastion-*.json" -File)) {
            Remove-Item -LiteralPath $f.FullName -Force
        }
    }

    function Get-TestBackups {
        param([string]$Stem)
        $dir = Split-Path -Parent $script:undoFile
        return @(Get-ChildItem -LiteralPath $dir -Filter ("{0}.unreadable-*.json" -f $Stem) -File)
    }

    function New-TestApplyRecord {
        @{
            Timestamp = "2026-12-14 09:00"; ScriptVersion = $script:Config.ScriptVersion; SectionsRun = @("HighRiskServices")
            DisabledServices = @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" })
            FirewallGroups = @(); FirewallRulePriors = @(); ProgramsInstalledList = @(); DnsProviderId = "Quad9"
            HasDnsSnapshot = $false; RdpHostLocked = $false; RdpHostPrior = $null
        }
    }

    $script:WdKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    function New-TestCveBatch {
        @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $script:WdKey; Name = "UseLogonCredential"; Prior = 1 } })
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Get-BastionJsonFileState" {
    BeforeEach { Remove-TestUndoFiles }

    It "says Missing when there is no file" {
        (Get-BastionJsonFileState -Path $script:undoFile).State | Should -Be "Missing"
    }

    It "says Ok and returns the record for a valid file" {
        '{ "ScriptVersion": "16.0.2" }' | Out-File -LiteralPath $script:undoFile -Encoding utf8
        $s = Get-BastionJsonFileState -Path $script:undoFile
        $s.State | Should -Be "Ok"
        $s.Data.ScriptVersion | Should -Be "16.0.2"
    }

    It "says Unreadable for <Why>" -ForEach @(
        @{ Why = "broken JSON"; Text = "{ this is not json" }
        @{ Why = "an empty file"; Text = "" }
        @{ Why = "a file of spaces"; Text = "   " }
        @{ Why = "JSON that is not a record (a list)"; Text = "[1, 2]" }
        @{ Why = "JSON that is not a record (a number)"; Text = "42" }
    ) {
        [System.IO.File]::WriteAllText($script:undoFile, $Text)
        $s = Get-BastionJsonFileState -Path $script:undoFile
        $s.State | Should -Be "Unreadable"
        $s.Data | Should -BeNullOrEmpty
        $s.Detail | Should -Not -BeNullOrEmpty
    }
}

Describe "Apply with an undo file that cannot be read" {
    BeforeEach {
        Remove-TestUndoFiles
        $script:Shown.Clear()
        $script:ApplyFailures = [System.Collections.Generic.List[string]]::new()
        $script:BastionUndoSaveProblemShown = $false
    }

    It "moves the unreadable file aside, writes this Apply's record, and says what to do" {
        $bad = "{ damaged undo record"
        [System.IO.File]::WriteAllText($script:undoFile, $bad)
        Save-UndoData (New-TestApplyRecord)

        $backups = Get-TestBackups -Stem "Bastion-LastApply"
        $backups.Count | Should -Be 1
        [System.IO.File]::ReadAllText($backups[0].FullName) | Should -Be $bad
        Should -Invoke Set-Acl -ParameterFilter { $LiteralPath -eq $backups[0].FullName }

        $u = Read-BastionUndoData
        $u | Should -Not -BeNullOrEmpty
        @($u.DisabledServices)[0].Name | Should -Be "RemoteRegistry"

        $text = Get-ShownText
        $text | Should -Match "could not be read"
        $text | Should -Match ([regex]::Escape($backups[0].Name))
        $text | Should -Match "System Restore"
    }

    It "leaves the unreadable file exactly as it was when it cannot be moved aside, and says Undo was not saved" {
        $bad = "{ damaged undo record"
        [System.IO.File]::WriteAllText($script:undoFile, $bad)
        Mock Move-Item { throw "disk full (test)" }
        Save-UndoData (New-TestApplyRecord)

        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $bad
        (Get-TestBackups -Stem "Bastion-LastApply").Count | Should -Be 0
        $text = Get-ShownText
        $text | Should -Match "NOT saved"
        $text | Should -Match "System Restore"
        @($script:ApplyFailures).Count | Should -Be 1 -Because "the Apply summary must list it as a failure"
    }

    It "reports a failed save in plain words and lists it in the Apply summary" {
        Mock Write-BastionProtectedNewFile { throw "Access is denied (test)" } -ParameterFilter { $Path -eq $script:undoFile -or $Path -like ($script:undoFile + ".saving-*") }
        Save-UndoData (New-TestApplyRecord)
        Test-Path -LiteralPath $script:undoFile | Should -BeFalse
        $text = Get-ShownText
        $text | Should -Match "could not save the undo record"
        $text | Should -Not -Match "Access is denied \(test\)" -Because "raw Windows text goes to the log only (VM finding 4)"
        $text | Should -Match "System Restore"
        @($script:ApplyFailures).Count | Should -Be 1
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Known CVE fixes with a CVE undo file that cannot be read" {
    BeforeEach {
        Remove-TestUndoFiles
        $script:Shown.Clear()
    }

    It "moves the unreadable file aside and saves this batch DPAPI-only" {
        $bad = "not json at all"
        [System.IO.File]::WriteAllText($script:cveUndoFile, $bad)
        Save-BastionCveUndo -Batch (New-TestCveBatch) | Should -BeTrue

        $backups = Get-TestBackups -Stem "Bastion-CveUndo"
        $backups.Count | Should -Be 1
        [System.IO.File]::ReadAllText($backups[0].FullName) | Should -Be $bad
        $items = @((Get-BastionCveUndo).Items)
        $items.Count | Should -Be 1
        $items[0].Data.Prior | Should -Be 1
        Get-Content -LiteralPath $script:cveUndoFile -Raw | Should -Not -Match "UseLogonCredential"
        $text = Get-ShownText
        $text | Should -Match "could not be read"
        $text | Should -Match "System Restore"
    }

    It "leaves the unreadable file as it was and reports nothing saved when it cannot be moved aside" {
        $bad = "not json at all"
        [System.IO.File]::WriteAllText($script:cveUndoFile, $bad)
        Mock Move-Item { throw "disk full (test)" }
        Save-BastionCveUndo -Batch (New-TestCveBatch) | Should -BeFalse
        [System.IO.File]::ReadAllText($script:cveUndoFile) | Should -Be $bad
        Get-ShownText | Should -Match "NOT saved"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "Undo data from another Windows user (DPAPI)" {
    BeforeEach { $script:Shown.Clear() }

    It "the DNS snapshot reader names the account that can read it and what to do instead" {
        $u = [PSCustomObject]@{ DnsSnapshotProtected = ("AAAA" + (Protect-BastionBlob -PlainText "another user").Substring(4)); HasDnsSnapshot = $true; ApplyAccount = "OTHERPC\alice" }
        Get-BastionDnsSnapshotFromUndo -UndoData $u | Should -BeNullOrEmpty
        $text = Get-ShownText
        $text | Should -Match ([regex]::Escape("OTHERPC\alice"))
        $text | Should -Match "Recovery"
    }

    It "the Remote Desktop prior reader names the account that can read it and what to do instead" {
        $u = [PSCustomObject]@{ RdpHostPriorProtected = ("AAAA" + (Protect-BastionBlob -PlainText "another user").Substring(4)); RdpHostLocked = $true; ApplyAccount = "OTHERPC\alice" }
        Get-BastionRdpHostPriorFromUndo -UndoData $u | Should -BeNullOrEmpty
        $text = Get-ShownText
        $text | Should -Match ([regex]::Escape("OTHERPC\alice"))
        $text | Should -Match "Recovery"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}

Describe "A saved install location that 16.0.2 refuses (the Windows folder)" {
    BeforeAll {
        Mock Get-AvailableInstallVolumes { @([PSCustomObject]@{ Root = "C:\"; Label = "OS"; FreeGB = 100 }) }
        Mock Sync-ProgramInstallQueue { }
        $script:AppName = @($script:ProgramDefs.Keys)[0]
    }

    BeforeEach {
        $script:Shown.Clear()
        $script:GlobalInstallRoot = $null
        $script:ProgramInstallRoots = @{}
        if (Test-Path -LiteralPath $script:configFile) { Remove-Item -LiteralPath $script:configFile -Force }
    }

    It "drops a saved C:\Windows location, keeps a good one, and says the default location will be used" {
        $cfg = [ordered]@{
            Version = $script:Config.ScriptVersion
            GlobalInstallRoot = "C:\Windows"
            ProgramInstallRoots = [ordered]@{ $script:AppName = "C:\Windows\Temp\Apps" }
        }
        ($cfg | ConvertTo-Json -Depth 5) | Out-File -LiteralPath $script:configFile -Encoding utf8
        { Load-BastionConfig } | Should -Not -Throw
        $script:GlobalInstallRoot | Should -BeNullOrEmpty
        $script:ProgramInstallRoots.ContainsKey($script:AppName) | Should -BeFalse
        $text = Get-ShownText
        $text | Should -Match ([regex]::Escape("C:\Windows"))
        $text | Should -Match "Windows folder"
        $text | Should -Match "default location"
    }

    It "keeps a saved location that is still allowed, without a warning" {
        $cfg = [ordered]@{ Version = $script:Config.ScriptVersion; GlobalInstallRoot = "C:\Apps" }
        ($cfg | ConvertTo-Json -Depth 5) | Out-File -LiteralPath $script:configFile -Encoding utf8
        Load-BastionConfig
        $script:GlobalInstallRoot | Should -Be "C:\Apps"
        Get-ShownText | Should -Not -Match "no longer allowed"
    }
}

Describe "Typing yes in lower case at a YES prompt" {
    BeforeAll {
        $script:ReadHostQueue = New-Object System.Collections.Queue
        Mock Read-Host { $script:ReadHostQueue.Dequeue() }
    }

    It "does not confirm, and tells the user to type YES in capitals or NO" {
        $script:Shown.Clear()
        foreach ($a in @("yes", "NO")) { $script:ReadHostQueue.Enqueue($a) }
        Read-ConfirmYes | Should -BeFalse
        Get-ShownText | Should -Match ([regex]::Escape("Type YES (all caps) to confirm, or NO to cancel"))
    }
}
