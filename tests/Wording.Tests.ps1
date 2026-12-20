#Requires -Version 5.1
# CODEMAP FILE: tests/Wording.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for the customer wording fixed after the 16.0.2 VM test (findings 3, 4, 5, 7,
#       8 and 9): messages say what really happened, in plain words, and raw Windows error text
#       goes to the log file only.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Get-BastionDataFolderWriteProblemText, Save-UndoData, Write-BastionUndoSaveBlocked,
#        Save-BastionConfig, New-BastionRestorePoint (Checkpoint-Computer mocked to fail),
#        Get-BastionRecordProblemText, Get-BastionDryRunDnsItem, Get-BastionDryRunRdpTriadItem,
#        Get-BastionTermServiceLockText, Get-BastionUndoServicePreviewLabel,
#        Get-BastionServiceUndoStatusText, Get-BastionFirewallProfileUndoStatusText,
#        Get-BastionLegacyFirewallGroupNoteText, Get-BastionCveRevertSummaryText.
#        Files only, under TestDrive. Nothing here applies or undoes anything.
# Invariants: Safety net installed first. Write-Host and Write-Log are captured.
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
    $script:Logged = [System.Collections.Generic.List[string]]::new()
    Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
    Mock Write-Log { [void]$script:Logged.Add([string]$Message) }
    function Get-ShownText { return ($script:Shown -join "`n") }
    function Get-LoggedText { return ($script:Logged -join "`n") }

    function New-TestApplyRecord {
        @{
            Timestamp = "2026-12-14 09:00"; ScriptVersion = $script:Config.ScriptVersion; SectionsRun = @("HighRiskServices")
            DisabledServices = @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "Manual" })
            FirewallGroups = @(); FirewallRulePriors = @(); ProgramsInstalledList = @(); DnsProviderId = "Quad9"
            HasDnsSnapshot = $false; RdpHostLocked = $false; RdpHostPrior = $null
        }
    }
    $script:RawDenied = 'Exception calling ".ctor" with "7" argument(s): "Access to the path ''C:\ProgramData\Bastion\Bastion-LastApply.json.saving-be75.tmp'' is denied."'
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Finding 3 and 4: data folder problems in plain words" {
    It "names folder permissions and what to do for access denied, without the raw text" {
        $ex = New-Object System.UnauthorizedAccessException($script:RawDenied)
        $t = Get-BastionDataFolderWriteProblemText -Exception $ex -Folder "C:\ProgramData\Bastion"
        $t | Should -Match "permissions"
        $t | Should -Match "Administrators"
        $t | Should -Match "Full control"
        $t | Should -Match ([regex]::Escape("C:\ProgramData\Bastion"))
        $t | Should -Not -Match "Exception calling"
        $t | Should -Not -Match "\.tmp"
    }

    It "names a full disk when Windows says so" {
        $ex = New-Object System.IO.IOException("There is not enough space on the disk.", -2147024784)
        $t = Get-BastionDataFolderWriteProblemText -Exception $ex -Folder "C:\ProgramData\Bastion"
        $t | Should -Match "disk"
        $t | Should -Match "free"
        $t | Should -Not -Match "There is not enough space"
    }

    It "gives a plain fallback for anything else" {
        $ex = New-Object System.InvalidOperationException("weird internal thing 0x1234")
        $t = Get-BastionDataFolderWriteProblemText -Exception $ex -Folder "C:\ProgramData\Bastion"
        $t | Should -Not -Match "weird internal thing"
        $t | Should -Match "restart the PC"
    }
}

Describe "Finding 4: an undo record save that fails is reported once, plainly" {
    BeforeEach {
        $script:Shown.Clear(); $script:Logged.Clear()
        $script:ApplyFailures = [System.Collections.Generic.List[string]]::new()
        $script:BastionUndoSaveProblemShown = $false
        if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
        Mock Write-BastionProtectedNewFile { throw (New-Object System.UnauthorizedAccessException($script:RawDenied)) } -ParameterFilter { $Path -like ($script:undoFile + "*") }
    }

    It "shows no raw exception text and no .tmp path; the raw text goes to the log" {
        Save-UndoData (New-TestApplyRecord) | Out-Null
        $text = Get-ShownText
        $text | Should -Match "could not save the undo record"
        $text | Should -Match "permissions"
        $text | Should -Not -Match "Exception calling"
        $text | Should -Not -Match "\.tmp"
        Get-LoggedText | Should -Match "Exception calling"
    }

    It "shows the message once per Apply, however many parts try to save" {
        1..6 | ForEach-Object { Save-UndoData (New-TestApplyRecord) | Out-Null }
        @($script:Shown | Where-Object { $_ -match "could not save the undo record" }).Count | Should -Be 1
        @($script:ApplyFailures | Where-Object { $_ -match "could not save the undo record" }).Count | Should -Be 1
    }

    It "each blocked part points to that message instead of 'restart the PC'" {
        Write-BastionUndoSaveBlocked -Section "Windows Firewall"
        $text = Get-ShownText
        $text | Should -Match "Windows Firewall: nothing was changed"
        $text | Should -Not -Match "restart the PC"
    }
}

Describe "Finding 4: a settings save that fails is plain too" {
    It "shows no raw exception text" {
        $script:Shown.Clear(); $script:Logged.Clear()
        Mock Write-BastionProtectedNewFile { throw (New-Object System.UnauthorizedAccessException($script:RawDenied)) } -ParameterFilter { $Path -like ($script:configFile + "*") }
        Save-BastionConfig
        $text = Get-ShownText
        $text | Should -Match "could not save your choices"
        $text | Should -Not -Match "Exception calling"
        $text | Should -Not -Match "\.tmp"
        Get-LoggedText | Should -Match "Exception calling"
    }
}

Describe "Finding 9: restore point and damaged record messages" {
    It "a restore point Windows refuses is explained plainly; the raw error is in the log only" {
        $script:Shown.Clear(); $script:Logged.Clear()
        Mock Read-Host { "" }
        Mock Checkpoint-Computer { throw "This command cannot be run due to the following error: the service cannot be started because it is disabled or does not have enabled devices associated with it." }
        New-BastionRestorePoint -SuggestedName "test" | Should -BeFalse
        $text = Get-ShownText
        $text | Should -Match "System Protection"
        $text | Should -Match "sysdm.cpl"
        $text | Should -Not -Match "This command cannot be run"
        Get-LoggedText | Should -Match "This command cannot be run"
    }

    It "a damaged record is described without the parser's text" {
        $t = Get-BastionRecordProblemText -FileState ([PSCustomObject]@{ State = "Unreadable"; Detail = "Invalid object passed in, ':' or '}' expected. (11): { damaged" })
        $t | Should -Match "could not be read"
        $t | Should -Match "damaged"
        $t | Should -Not -Match "Invalid object passed in"
    }

    It "the damaged copy message never tells customers to regenerate MANIFEST" {
        $boot = Get-Content -LiteralPath (Join-Path $script:BastionRepoRoot "Bastion-Hardening.ps1") -Raw
        $boot | Should -Not -Match "regenerate MANIFEST"
        $boot | Should -Match "download a fresh copy"
    }
}

Describe "Finding 7: Dry Run says what Apply would really do" {
    It "DNS with no eligible adapter says none are eligible, not 'Would change'" {
        $r = Get-BastionDryRunDnsItem -ProviderName "Quad9" -Label "9.9.9.9 / 149.112.112.112" -Need @() -Ok @()
        $r.Verdict | Should -Not -Be "Would change"
        $r.Detail | Should -Match "none eligible"
    }

    It "DNS with adapters to change still says Would change and names them" {
        $r = Get-BastionDryRunDnsItem -ProviderName "Quad9" -Label "x" -Need @("Ethernet") -Ok @()
        $r.Verdict | Should -Be "Would change"
        $r.Detail | Should -Match "Ethernet"
    }

    It "an open Remote Desktop is never labelled Already OK" {
        $r = Get-BastionDryRunRdpTriadItem -GroupLabel "OPEN" -GroupOpen $true -SystemLabel "ALLOWED" -ServiceStatus "Running" -StartType "Manual"
        $r.Verdict | Should -Not -Be "Already OK"
        $r.Detail | Should -Match "on"
        $r = Get-BastionDryRunRdpTriadItem -GroupLabel "LOCKED" -GroupOpen $false -SystemLabel "ALLOWED" -ServiceStatus "Running" -StartType "Manual"
        $r.Verdict | Should -Not -Be "Already OK"
    }

    It "a closed Remote Desktop is Already OK" {
        $r = Get-BastionDryRunRdpTriadItem -GroupLabel "LOCKED" -GroupOpen $false -SystemLabel "DENIED" -ServiceStatus "Stopped" -StartType "Manual"
        $r.Verdict | Should -Be "Already OK"
    }
}

Describe "Finding 5: Apply reports the Remote Desktop Services state it saw" {
    It "says stopped only when it is stopped" {
        Get-BastionTermServiceLockText -Status "Stopped" -StartType "Manual" | Should -Match "stopped"
    }

    It "says it is running when Windows started it again, and that Remote Desktop stays off" {
        $t = Get-BastionTermServiceLockText -Status "Running" -StartType "Manual"
        $t | Should -Not -Match "stopped"
        $t | Should -Match "running"
        $t | Should -Match "Remote Desktop itself stays off"
    }

    It "Apply reads the service again before it reports" {
        $body = (Get-Command Invoke-ApplyHardening).ScriptBlock.ToString()
        $body | Should -Not -Match '"TermService: stopped and Manual"'
        $body | Should -Match "Get-BastionTermServiceLockText"
    }
}

Describe "Finding 8: Undo says what it will really do and did" {
    It "the list before YES shows Remote Registry as it will end (Disabled)" {
        $l = Get-BastionUndoServicePreviewLabel -Name "RemoteRegistry" -Recorded "Manual"
        $l | Should -Match "RemoteRegistry \(Disabled"
        Get-BastionUndoServicePreviewLabel -Name "LanmanServer" -Recorded "Automatic" | Should -Be "LanmanServer (Automatic)"
    }

    It "a service kept stronger is not called 'restored'" {
        $plan = Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded "Manual"
        $t = Get-BastionServiceUndoStatusText -Name "RemoteRegistry" -Recorded "Manual" -Plan $plan
        $t | Should -Not -Match "restored"
        $t | Should -Match "kept Disabled"
        $plan = Get-BastionServiceUndoStartType -Name "LanmanServer" -Recorded "Automatic"
        Get-BastionServiceUndoStatusText -Name "LanmanServer" -Recorded "Automatic" -Plan $plan | Should -Be "Service LanmanServer start type restored to Automatic"
    }

    It "a firewall profile kept stronger is not called 'restored'" {
        $plan = Get-BastionFirewallProfileUndoPlan -Prior ([PSCustomObject]@{ Name = "Public"; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Block" })
        $t = Get-BastionFirewallProfileUndoStatusText -Plan $plan
        $t | Should -Not -Match "restored"
        $t | Should -Match "kept stronger"
        $plan = Get-BastionFirewallProfileUndoPlan -Prior ([PSCustomObject]@{ Name = "Private"; Enabled = "True"; DefaultInboundAction = "Block"; DefaultOutboundAction = "Allow" })
        Get-BastionFirewallProfileUndoStatusText -Plan $plan | Should -Match "Firewall profile Private restored"
    }

    It "the older-record firewall note never says 'left the other 0 off'" {
        $t = Get-BastionLegacyFirewallGroupNoteText -Group "mDNS" -Enabled 3 -LeftOff 0
        $t | Should -Not -Match "other 0"
        $t | Should -Not -Match "network discovery"
        $t | Should -Match "3 rule"
    }

    It "the Network Discovery note keeps the count and the Settings path" {
        $t = Get-BastionLegacyFirewallGroupNoteText -Group "Network Discovery" -Enabled 12 -LeftOff 15
        $t | Should -Match "left the other 15 off"
        $t | Should -Match "Advanced sharing settings"
    }

    It "the CVE revert summary counts a setting kept secure as kept, not reverted" {
        $t = Get-BastionCveRevertSummaryText -Reverted 0 -Kept 1 -FailedIds @()
        $t | Should -Match "reverted 0"
        $t | Should -Match "kept secure 1"
        Get-BastionCveRevertSummaryText -Reverted 2 -Kept 0 -FailedIds @() | Should -Be "CVE revert finished: reverted 2, could not revert 0."
    }

    It "the CVE revert uses the summary helper" {
        (Get-Command Invoke-BastionCveRevertAll).ScriptBlock.ToString() | Should -Match "Get-BastionCveRevertSummaryText"
    }
}
