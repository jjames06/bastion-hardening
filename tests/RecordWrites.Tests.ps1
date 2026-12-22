#Requires -Version 5.1
# CODEMAP FILE: tests/RecordWrites.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for how record files are written (16.0.2 review 2): every undo, CVE undo and
#       config record is written to a temporary file in the same folder, locked down, then swapped
#       in, so a save that fails part way keeps the earlier record (S1, reviewer R2-3).
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Write-BastionRecordFileAtomic, Save-UndoData, Complete-BastionUndoRecord,
#        Save-BastionCveUndo, Save-BastionConfig. Files only, under TestDrive.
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
    $script:Shown = [System.Collections.Generic.List[string]]::new()
    Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
    function Get-ShownText { return ($script:Shown -join "`n") }
    function Clear-TestDataFiles {
        $dir = Split-Path -Parent $script:undoFile
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File)) {
            if ($f.Name -like "Bastion-Log-*") { continue }
            Remove-Item -LiteralPath $f.FullName -Force
        }
        $script:Shown.Clear()
    }
    function Get-LeftoverTempFiles { return @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:undoFile) -Filter "*.tmp" -File) }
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
    # Simulate a disk that fills up part way through writing the new (temporary) file.
    function Use-FailingWrite {
        param([string]$Target)
        $script:FailTarget = $Target
        Mock Write-BastionProtectedNewFile {
            [System.IO.File]::WriteAllText($Path, '{"Timestamp":"x","Disab')
            throw "There is not enough space on the disk."
        } -ParameterFilter { $Path -eq $script:FailTarget -or $Path -like ($script:FailTarget + ".saving-*") }
    }
}

AfterAll { Remove-BastionTestSafetyNetStubs }

Describe "Record writes are atomic (review 2, S1 and R2-3)" {
    BeforeEach { Clear-TestDataFiles }

    It "a failed undo save keeps the earlier record and says so (reviewer test)" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        (Get-BastionJsonFileState -Path $script:undoFile).State | Should -Be "Ok"
        Use-FailingWrite -Target $script:undoFile
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        (Get-BastionJsonFileState -Path $script:undoFile).State | Should -Be "Ok" -Because "the record from the earlier Apply must survive a failed save (write a temp file, then replace)"
        @((Read-BastionUndoData).DisabledServices.Name) | Should -Be @("RemoteRegistry")
        Get-LeftoverTempFiles | Should -BeNullOrEmpty
        $t = Get-ShownText
        $t | Should -Match "could not save the undo record"
        $t | Should -Match "earlier undo record"
    }

    It "the new record is written through a file created locked (review 3: never Out-File then Set-Acl)" {
        Mock Set-Acl { }
        Mock Out-File { throw "records are never written with Out-File (test)" } -ParameterFilter { $LiteralPath -like "*Bastion-LastApply.json*" }
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        @((Read-BastionUndoData).DisabledServices.Name) | Should -Be @("RemoteRegistry", "Fax")
        Should -Invoke Set-Acl -ParameterFilter { $LiteralPath -like "*Bastion-LastApply.json.saving-*.tmp" } -Times 0 -Exactly -Because "the temporary file has its permissions from creation"
        Should -Invoke Set-Acl -ParameterFilter { $LiteralPath -eq $script:undoFile } -Times 2 -Exactly -Because "the final file is locked again (ReplaceFile keeps the old file's permissions)"
        Get-LeftoverTempFiles | Should -BeNullOrEmpty
    }

    It "never writes a record when the data folder fails its check, and says so" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" }))
        $before = [System.IO.File]::ReadAllText($script:undoFile)
        Mock Test-BastionDataFolderTrusted { [PSCustomObject]@{ Ok = $false; Reason = "a link (test)" } }
        (Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))) | Should -BeFalse
        [System.IO.File]::ReadAllText($script:undoFile) | Should -Be $before
        (Get-ShownText) | Should -Match "NOT saved"
        Should -Invoke Move-Item -Times 0 -Exactly -Because "nothing in an unsafe folder is moved or written"
    }

    It "a failed write after Undo keeps the file and says to move it before the next Apply" {
        Save-UndoData (New-Rec -Services @([PSCustomObject]@{ Name = "Fax"; Original = "Manual" }))
        Mock Move-Item { throw "locked" }
        Use-FailingWrite -Target $script:undoFile
        $r = Complete-BastionUndoRecord -Remaining $null
        $r.Ok | Should -BeFalse
        (Get-BastionJsonFileState -Path $script:undoFile).State | Should -Be "Ok"
        (Get-ShownText) | Should -Match "move the file"
    }

    It "a failed CVE undo save keeps the earlier CVE record and says so" {
        $wd = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = @{ Path = $wd; Name = "UseLogonCredential"; Prior = 1 } }) | Should -BeTrue
        $before = Get-Content -LiteralPath $script:cveUndoFile -Raw
        Use-FailingWrite -Target $script:cveUndoFile
        Save-BastionCveUndo -Batch @([PSCustomObject]@{ Id = "SMB"; Kind = "RegDword"; Data = @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; Name = "DisableCompression"; Prior = 0 } }) | Should -BeFalse
        Get-Content -LiteralPath $script:cveUndoFile -Raw | Should -Be $before
        (Get-ShownText) | Should -Match "earlier CVE undo record was not changed"
    }

    It "a failed config save keeps the earlier choices and says so" {
        Save-BastionConfig
        $before = Get-Content -LiteralPath $script:configFile -Raw
        Use-FailingWrite -Target $script:configFile
        Save-BastionConfig
        Get-Content -LiteralPath $script:configFile -Raw | Should -Be $before
        (Get-ShownText) | Should -Match "could not save your choices"
    }

    It "Write-BastionRecordFileAtomic creates a new file when none exists" {
        $p = Join-Path (Split-Path -Parent $script:undoFile) "Bastion-Test.json"
        Write-BastionRecordFileAtomic -Path $p -Content '{"a":1}'
        (Get-Content -LiteralPath $p -Raw | ConvertFrom-Json).a | Should -Be 1
        Get-LeftoverTempFiles | Should -BeNullOrEmpty
    }
}

Describe "Apply never prints the result of an undo save (review 5, item 5)" {
    It "every call to <Fn> in src uses its result (if, assignment or [void]), so no stray True or False is printed" -ForEach @(
        @{ Fn = "Save-BastionApplyUndoProgress" }
    ) {
        $bare = [System.Collections.Generic.List[string]]::new()
        $calls = 0
        foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $script:BastionRepoRoot "src") -Filter "*.ps1" -File)) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            $found = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $Fn }, $true)
            foreach ($c in $found) {
                $calls++
                $pipe = $c.Parent
                if ($pipe -is [System.Management.Automation.Language.PipelineAst] -and $pipe.PipelineElements.Count -eq 1 -and (
                        $pipe.Parent -is [System.Management.Automation.Language.StatementBlockAst] -or
                        $pipe.Parent -is [System.Management.Automation.Language.NamedBlockAst])) {
                    [void]$bare.Add(("{0}:{1}" -f $file.Name, $c.Extent.StartLineNumber))
                }
            }
        }
        $calls | Should -BeGreaterThan 0
        ($bare -join ", ") | Should -BeNullOrEmpty -Because "a bare call prints its True or False on the customer's screen"
    }
}