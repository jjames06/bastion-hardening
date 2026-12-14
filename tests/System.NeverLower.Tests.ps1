#Requires -Version 5.1
# CODEMAP FILE: tests/System.NeverLower.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). 16.0.2 review 4 paths that change Windows (all faked): the old
#       Defender health task found at start (Y moves it into the data folder and checks it, N or no
#       answer turns it off, a failed move turns it off), and the Follina fix, which removes ms-msdt
#       only after reg.exe succeeded, wrote a fresh backup and the undo record was saved.
#       The pure decision logic is in tests/NeverLower.Tests.ps1.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Resolve-BastionOldDefenderHealthTask, Invoke-BastionCveRemediate (FOLLINA). Every write is
#        denied by the safety net or re-mocked as a recorder. Nothing reaches the real PC.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "The old Defender health task is never left running from an older folder (review 4, H2)" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        Mock Write-EventLog { }
        Mock New-EventLog { }
        $script:Shown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
        function Get-ShownText { return ($script:Shown -join "`n") }
        $script:OldArgs = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\Temp\Bastion\Bastion-DefenderUpdateHealth.ps1"'
        function Reset-FakeTask {
            $script:FakeTask = [PSCustomObject]@{ TaskName = "BastionDefenderUpdateHealth"; TaskPath = "\"; State = "Ready"
                Actions = @([PSCustomObject]@{ Execute = "powershell.exe"; Arguments = $script:OldArgs }) }
            $script:Shown.Clear()
        }
        Mock Get-ScheduledTask { $script:FakeTask }
        Mock Disable-ScheduledTask { $script:FakeTask.State = "Disabled" }
        # Register points the fake task at the new script (what Windows does with -Force).
        Mock Register-ScheduledTask { $script:FakeTask.Actions = @([PSCustomObject]@{ Execute = [string]@($Action)[0].Execute; Arguments = [string]@($Action)[0].Arguments }) }
        $script:Allowed = @("Write-EventLog", "New-EventLog", "Register-ScheduledTask", "Disable-ScheduledTask")
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    It "explains the risk plainly and asks for a capital Y or N" {
        Reset-FakeTask
        Mock Read-BastionExactYesNo { "N" }
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Read-BastionExactYesNo -Times 1 -Exactly -Scope It
        $text = Get-ShownText
        $text | Should -Match "runs as SYSTEM"
        $text | Should -Match ([regex]::Escape("C:\Temp\Bastion\Bastion-DefenderUpdateHealth.ps1"))
        $text | Should -Match "full control of this PC"
        $text | Should -Match "Y \(recommended\)"
    }

    It "N turns the old task off and says how to install it again; nothing is registered" {
        Reset-FakeTask
        Mock Read-BastionExactYesNo { "N" }
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Disable-ScheduledTask -Times 1 -Exactly -Scope It
        Should -Invoke Register-ScheduledTask -Times 0 -Exactly -Scope It
        $script:FakeTask.State | Should -Be "Disabled"
        Get-ShownText | Should -Match "turned off"
        Assert-BastionNoSystemChange -Except $script:Allowed
    }

    It "Y writes a locked copy into the data folder, checks it, and points the task there" {
        Reset-FakeTask
        Mock Read-BastionExactYesNo { "Y" }
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Register-ScheduledTask -Times 1 -Exactly -Scope It
        Should -Invoke Disable-ScheduledTask -Times 0 -Exactly -Scope It
        $script:FakeTask.Actions[0].Arguments | Should -Match ([regex]::Escape([string]$script:Config.LogDirectory + "\Bastion-DefenderUpdateHealth.ps1"))
        Test-Path -LiteralPath (Join-Path $script:Config.LogDirectory "Bastion-DefenderUpdateHealth.ps1") | Should -BeTrue
        Get-ShownText | Should -Match "now runs a locked copy"
        Assert-BastionNoSystemChange -Except $script:Allowed
    }

    It "Y, but the new copy fails Bastion's check: the task is turned off instead (never left on the old folder)" {
        Reset-FakeTask
        Mock Read-BastionExactYesNo { "Y" }
        Mock Read-BastionTrustedRecordText { [PSCustomObject]@{ State = "Untrusted"; Detail = "another account can change it (test)"; Bytes = $null } }
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Disable-ScheduledTask -Times 1 -Exactly -Scope It
        Get-ShownText | Should -Match "could not move the task safely"
    }

    It "no valid answer turns the task off (the safe choice)" {
        Reset-FakeTask
        Mock Read-BastionExactYesNo { "" }
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Disable-ScheduledTask -Times 1 -Exactly -Scope It
        Get-ShownText | Should -Match "No answer was given"
    }

    It "an old task that is already off is only mentioned; a task in the data folder is left alone" {
        Reset-FakeTask
        $script:FakeTask.State = "Disabled"
        Mock Read-BastionExactYesNo { "Y" }
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Read-BastionExactYesNo -Times 0 -Exactly -Scope It
        Should -Invoke Disable-ScheduledTask -Times 0 -Exactly -Scope It
        Reset-FakeTask
        $script:FakeTask.Actions = @([PSCustomObject]@{ Execute = (Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"); Arguments = ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}\Bastion-DefenderUpdateHealth.ps1"' -f $script:Config.LogDirectory) })
        Resolve-BastionOldDefenderHealthTask
        Should -Invoke Read-BastionExactYesNo -Times 0 -Exactly -Scope It
        Should -Invoke Disable-ScheduledTask -Times 0 -Exactly -Scope It
    }
}

Describe "Follina: ms-msdt is removed only after a fresh backup and a saved undo record (review 4, M3)" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        Mock Write-EventLog { }
        Mock New-EventLog { }
        $script:Shown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
        Mock Write-Status { [void]$script:Shown.Add([string]$Message) }
        function Get-ShownText { return ($script:Shown -join "`n") }
        $script:Key = "Registry::HKEY_CLASSES_ROOT\ms-msdt"
        $script:Bak = Join-Path $script:Config.LogDirectory "ms-msdt-follina-backup.reg"
        Add-BastionPassthroughMock -CommandName Test-Path
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -eq $script:Key }
        Mock Remove-Item { } -ParameterFilter { $LiteralPath -eq $script:Key }
        $script:Entry = @(Get-BastionCveCatalog | Where-Object { $_.Id -eq "FOLLINA" })[0]
        function Reset-Follina {
            foreach ($f in @($script:Bak, $script:cveUndoFile)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
            $script:Shown.Clear()
        }
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    It "reg.exe export fails (exit 1): ms-msdt is not removed, nothing is recorded, and it says so" {
        Reset-Follina
        Mock reg.exe { $global:LASTEXITCODE = 1 }
        $list = [System.Collections.Generic.List[object]]::new()
        Invoke-BastionCveRemediate -Entry $script:Entry -UndoList $list -NoConfirm
        Should -Invoke Remove-Item -Times 0 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:Key }
        $list.Count | Should -Be 0
        Test-Path -LiteralPath $script:cveUndoFile | Should -BeFalse
        Get-ShownText | Should -Match "Nothing was changed; ms-msdt is still there"
    }

    It "an old backup left from before does not count when this export wrote nothing" {
        Reset-Follina
        'old' | Out-File -LiteralPath $script:Bak -Encoding utf8
        (Get-Item -LiteralPath $script:Bak).LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(-30)
        Mock reg.exe { $global:LASTEXITCODE = 0 }
        $list = [System.Collections.Generic.List[object]]::new()
        Invoke-BastionCveRemediate -Entry $script:Entry -UndoList $list -NoConfirm
        Should -Invoke Remove-Item -Times 0 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:Key }
        Get-ShownText | Should -Match "older one"
    }

    It "the undo record cannot be saved: ms-msdt is not removed" {
        Reset-Follina
        Mock reg.exe { 'Windows Registry Editor Version 5.00' | Out-File -LiteralPath $script:Bak -Encoding unicode; $global:LASTEXITCODE = 0 }
        Mock Save-BastionCveUndo { $false }
        $list = [System.Collections.Generic.List[object]]::new()
        Invoke-BastionCveRemediate -Entry $script:Entry -UndoList $list -NoConfirm
        Should -Invoke Remove-Item -Times 0 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:Key }
        Get-ShownText | Should -Match "could not save how to undo it"
    }

    It "a fresh backup and a saved record: ms-msdt is removed and the record holds it" {
        Reset-Follina
        Mock reg.exe { 'Windows Registry Editor Version 5.00' | Out-File -LiteralPath $script:Bak -Encoding unicode; $global:LASTEXITCODE = 0 }
        $script:SavedBeforeRemove = $false
        Mock Remove-Item { $script:SavedBeforeRemove = (@((Get-BastionCveUndo).Items | Where-Object { $_.Kind -eq "RegExport" }).Count -eq 1) } -ParameterFilter { $LiteralPath -eq $script:Key }
        $list = [System.Collections.Generic.List[object]]::new()
        Invoke-BastionCveRemediate -Entry $script:Entry -UndoList $list -NoConfirm
        Should -Invoke Remove-Item -Times 1 -Exactly -Scope It -ParameterFilter { $LiteralPath -eq $script:Key }
        $script:SavedBeforeRemove | Should -BeTrue -Because "the undo record is saved before ms-msdt is removed"
        $list.Count | Should -Be 1
    }
}
Describe "Recovery LAN groups turn on only Windows' default rules, on a real Windows rule list (review 5)" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        Mock Write-EventLog { }
        Mock New-EventLog { }
        Mock Write-Host { }
        Mock Write-Log { }
        # Reads stay real (Windows' default list and the group's rules); the one write is a recorder.
        $script:TurnedOn = [System.Collections.Generic.List[string]]::new()
        Mock Set-NetFirewallRule { foreach ($r in @($InputObject)) { if ($r) { [void]$script:TurnedOn.Add([string]$r.Name) } } }
        $script:RealDefaults = $null
        try { $script:RealDefaults = Get-BastionFirewallDefaultRuleText } catch { $script:RealDefaults = $null }
    }

    It "<_>: exactly the group's rules that Windows' own list marks on and inbound are turned on, and nothing else" -ForEach @("Network Discovery", "mDNS", "File and Printer Sharing") {
        if ($null -eq $script:RealDefaults) { Set-ItResult -Skipped -Because "this Windows has no readable default firewall list"; return }
        $group = $_
        $inbound = @(Get-NetFirewallRule -DisplayGroup $group -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq "Inbound" })
        if ($inbound.Count -eq 0) { Set-ItResult -Skipped -Because "this Windows has no '$group' rules"; return }
        $expected = @($inbound | Where-Object {
                $txt = [string]$script:RealDefaults[[string]$_.Name]
                $txt -match '(?i)\|Active=TRUE\|' -and $txt -match '(?i)\|Dir=In\|'
            } | ForEach-Object { [string]$_.Name } | Sort-Object)
        $script:TurnedOn.Clear()
        [void](Enable-BastionFirewallGroupInbound -DisplayGroup $group -WindowsDefaultOnly)
        @($script:TurnedOn | Sort-Object) | Should -Be $expected
        $script:TurnedOn.Count | Should -BeLessThan ($inbound.Count + 1)
    }
}
