#Requires -Version 5.1
# CODEMAP FILE: tests/NeverLower.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Pure tests for the owner rule "we never lower security" (16.0.2 review 4): the decisions
#       Undo, a resumed Undo and a CVE revert make are never weaker than the Windows client
#       default (firewall on, inbound blocked, Remote Desktop and remote-access rules off, risky
#       CVE values kept secure, services with no record never above their safe start type);
#       plaintext records are not trusted; the Follina backup must be fresh; the old Defender
#       task is detected. Recovery paths themselves are covered in tests/System.NeverLower.Tests.ps1.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Get-BastionFirewallProfileUndoPlan, Test-BastionUndoHeldFirewallGroup,
#        Get-BastionServiceUndoStartType, Get-BastionRdpUndoPlan, Copy-BastionUndoRemainingRecord,
#        Get-BastionCveRestorePlan, Get-BastionRdpHostPriorFromUndo, Test-BastionUndoRecordHasWork,
#        Save-BastionCveUndo, Get-BastionCveUndo, Test-BastionFreshBackupFile,
#        Test-BastionDefenderTaskOutsideDataFolder. Files only, under TestDrive.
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
    $script:FixtureDir = Join-Path $PSScriptRoot "fixtures"
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Firewall profiles: every profile ends ON, inbound ends Block when the record says Allow" {
    It "a record that says OFF and Allow becomes ON and Block, and says what it kept" {
        $plan = Get-BastionFirewallProfileUndoPlan -Prior ([PSCustomObject]@{ Name = "Public"; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Allow" })
        $plan.Name | Should -Be "Public"
        $plan.Enabled | Should -BeExactly "True"
        $plan.DefaultInboundAction | Should -BeExactly "Block"
        $plan.DefaultOutboundAction | Should -BeExactly "Allow" -Because "outbound is the customer's own setting"
        ($plan.Kept -join "|") | Should -Be "the firewall was off|incoming connections were allowed by default"
    }

    It "Enabled is set explicitly even when the record says NotConfigured or nothing" {
        foreach ($e in @("NotConfigured", "", $null, "true")) {
            (Get-BastionFirewallProfileUndoPlan -Prior ([PSCustomObject]@{ Name = "Domain"; Enabled = $e; DefaultInboundAction = "Block"; DefaultOutboundAction = "Allow" })).Enabled | Should -BeExactly "True"
        }
    }

    It "Block and NotConfigured inbound, and every valid outbound, are restored as recorded" {
        foreach ($in in @("Block", "NotConfigured")) {
            foreach ($out in @("Allow", "Block", "NotConfigured")) {
                $plan = Get-BastionFirewallProfileUndoPlan -Prior ([PSCustomObject]@{ Name = "Private"; Enabled = "True"; DefaultInboundAction = $in; DefaultOutboundAction = $out })
                $plan.DefaultInboundAction | Should -BeExactly $in
                $plan.DefaultOutboundAction | Should -BeExactly $out
                @($plan.Kept).Count | Should -Be 0
            }
        }
    }

    It "anything else for inbound becomes Block; an unknown outbound becomes NotConfigured (the Windows default)" {
        $plan = Get-BastionFirewallProfileUndoPlan -Prior ([PSCustomObject]@{ Name = "Private"; Enabled = "True"; DefaultInboundAction = "allow "; DefaultOutboundAction = "Permit" })
        $plan.DefaultInboundAction | Should -BeExactly "Block"
        $plan.DefaultOutboundAction | Should -BeExactly "NotConfigured"
    }
}

Describe "Every firewall profile ends ON whenever Undo touches the firewall (review 4)" {
    It "a record with no profile settings (16.0.1 and earlier): all three are turned on" {
        @(Get-BastionFirewallProfilesToForceOn -Restored @() -HasFirewallData $true) | Should -Be @("Domain", "Private", "Public")
    }

    It "profiles restored from the record are already on; the rest (missing or failed) are turned on" {
        @(Get-BastionFirewallProfilesToForceOn -Restored @("Domain", "public ") -HasFirewallData $true) | Should -Be @("Private")
        @(Get-BastionFirewallProfilesToForceOn -Restored @("Domain", "Private", "Public") -HasFirewallData $true).Count | Should -Be 0
    }

    It "a record with no firewall part changes nothing about the firewall" {
        @(Get-BastionFirewallProfilesToForceOn -Restored @() -HasFirewallData $false).Count | Should -Be 0
    }

    It "Invoke-UndoHardening turns the missing ones on" {
        (Get-Command Invoke-UndoHardening).ScriptBlock.ToString() | Should -Match ([regex]::Escape('Set-NetFirewallProfile -Name $fwMissing -Enabled "True"'))
    }
}

Describe "Remote access and file sharing firewall groups stay off" {
    It "<G> is held off" -ForEach @(
        @{ G = "Remote Desktop" }, @{ G = "remote desktop" }, @{ G = "Windows Remote Management" },
        @{ G = "Remote Assistance" }, @{ G = "File and Printer Sharing" }, @{ G = "File and Printer Sharing over SMBDirect" }
    ) {
        Test-BastionUndoHeldFirewallGroup -Group $G | Should -BeTrue
    }

    It "<G> is restored as recorded" -ForEach @(@{ G = "Network Discovery" }, @{ G = "mDNS" }, @{ G = "Remote Desktop Something Else" }) {
        Test-BastionUndoHeldFirewallGroup -Group $G | Should -BeFalse
    }

    It "every group Bastion turns off is either held or restored, and every remote-access group is held" {
        foreach ($g in $script:RemoteAccessFirewallGroups) { Test-BastionUndoHeldFirewallGroup -Group $g | Should -BeTrue }
    }
}

Describe "Services: never weaker than the Windows default when the record does not say" {
    It "a recorded start type is the customer's own and is put back" {
        (Get-BastionServiceUndoStartType -Name "LanmanServer" -Recorded "Automatic").StartType | Should -BeExactly "Automatic"
        (Get-BastionServiceUndoStartType -Name "CDPSvc" -Recorded "AutomaticDelayedStart").StartType | Should -BeExactly "Automatic"
        (Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded "Manual").StartType | Should -BeExactly "Manual"
        (Get-BastionServiceUndoStartType -Name "Fax" -Recorded "Disabled").StartType | Should -BeExactly "Disabled"
    }

    It "Remote Registry is never set to Automatic, even when recorded" {
        $r = Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded "Automatic"
        $r.StartType | Should -BeExactly "Manual"
        $r.Reason | Should -Match "never sets it to start automatically"
    }

    It "with no recorded start type: Remote Registry stays Disabled, others Manual (never Automatic)" {
        (Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded "").StartType | Should -BeExactly "Disabled"
        (Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded "Sometimes").StartType | Should -BeExactly "Disabled"
        foreach ($n in @("LanmanServer", "Spooler", "SSDPSRV", "XblGameSave")) {
            $r = Get-BastionServiceUndoStartType -Name $n -Recorded ""
            $r.StartType | Should -BeExactly "Manual"
            $r.Reason | Should -Match "never weaker than the Windows default"
        }
    }

    It "Remote Desktop Services is never set to Automatic by Undo, even when recorded" {
        $r = Get-BastionServiceUndoStartType -Name "TermService" -Recorded "Automatic"
        $r.StartType | Should -BeExactly "Manual"
        $r.Reason | Should -Match "never sets it to start automatically"
        (Get-BastionServiceUndoStartType -Name "termservice" -Recorded "AutomaticDelayedStart").StartType | Should -BeExactly "Manual"
        (Get-BastionServiceUndoStartType -Name "TermService" -Recorded "Disabled").StartType | Should -BeExactly "Disabled"
    }

    It "a service Bastion has no safe value for is left as it is" {
        $r = Get-BastionServiceUndoStartType -Name "SomethingElse" -Recorded ""
        $r.StartType | Should -BeNullOrEmpty
        $r.Reason | Should -Match "left it as it is"
    }

    It "every service Bastion can disable has a safe fallback, and none of them is Automatic" {
        foreach ($n in @($script:HighRiskServiceList) + @($script:XboxServiceList)) {
            $script:BastionServiceUndoFallbackStartType.ContainsKey($n) | Should -BeTrue -Because $n
            $script:BastionServiceUndoFallbackStartType[$n] | Should -Not -Be "Automatic"
        }
    }
}

Describe "Remote Desktop: Undo never turns it on or starts its service" {
    It "a record that says Remote Desktop was on keeps it off, TermService at most Manual, and says so" {
        $plan = Get-BastionRdpUndoPlan -Prior ([PSCustomObject]@{ fDenyTSConnections = 0; ServiceStartType = "Automatic"; ServiceStatus = "Running" })
        $plan.Deny | Should -Be 1
        $plan.StartType | Should -BeExactly "Manual"
        $plan.WasOn | Should -BeTrue
        Get-BastionRdpKeptOffText | Should -Match "Settings > System > Remote Desktop"
        Get-BastionRdpKeptOffText | Should -Match "accounts you trust"
    }

    It "Disabled stays Disabled; empty or unknown becomes Manual; WasOn only for 0" {
        (Get-BastionRdpUndoPlan -Prior ([PSCustomObject]@{ fDenyTSConnections = 1; ServiceStartType = "Disabled" })).StartType | Should -BeExactly "Disabled"
        $p = Get-BastionRdpUndoPlan -Prior ([PSCustomObject]@{ fDenyTSConnections = ""; ServiceStartType = "" })
        $p.StartType | Should -BeExactly "Manual"
        $p.WasOn | Should -BeFalse
        $p.Deny | Should -Be 1
    }

    It "a plaintext RdpHostPrior (intermediate builds) is never used" {
        $u = [PSCustomObject]@{ RdpHostLocked = $true; RdpHostPrior = [PSCustomObject]@{ fDenyTSConnections = 0; ServiceStartType = "Automatic" } }
        Get-BastionRdpHostPriorFromUndo -UndoData $u | Should -BeNullOrEmpty
        Test-BastionUndoRecordHasWork -UndoData $u | Should -BeFalse
    }
}

Describe "A resumed Undo (record left part way) is decided the same way (review 4)" {
    It "the remaining record never carries a plaintext Remote Desktop prior into the protected record" {
        $u = [PSCustomObject]@{ Timestamp = "t"; ApplyAccount = "PC\owner"; DisabledServices = @(); FirewallGroups = @("Remote Desktop")
            FirewallRulePriors = @(); FirewallProfilePriors = @(); RdpHostLocked = $true
            RdpHostPrior = [PSCustomObject]@{ fDenyTSConnections = 0; ServiceStartType = "Automatic" } }
        $r = Copy-BastionUndoRemainingRecord -UndoData $u
        $r.ContainsKey("RdpHostPriorProtected") | Should -BeFalse
        $r.ContainsKey("RdpHostPrior") | Should -BeFalse
    }

    It "a protected prior is carried; the firewall and services left in it are still decided by the never-lower rules" {
        $blob = Protect-BastionBlob -PlainText '{"fDenyTSConnections":0,"ServiceStartType":"Automatic"}'
        $u = [PSCustomObject]@{ Timestamp = "t"; ApplyAccount = "PC\owner"; RdpHostLocked = $true; RdpHostPriorProtected = $blob; RdpAccount = "PC\owner"
            DisabledServices = @([PSCustomObject]@{ Name = "RemoteRegistry"; Original = "" })
            FirewallGroups = @("Remote Desktop", "Network Discovery"); FirewallRulePriors = @()
            FirewallProfilePriors = @([PSCustomObject]@{ Name = "Public"; Enabled = "False"; DefaultInboundAction = "Allow"; DefaultOutboundAction = "Allow" }) }
        $r = Copy-BastionUndoRemainingRecord -UndoData $u
        $r.RdpHostPriorProtected | Should -Be $blob
        # What the resumed Undo will do with each part:
        $fw = Get-BastionFirewallProfileUndoPlan -Prior $r.FirewallProfilePriors[0]
        $fw.Enabled | Should -BeExactly "True"
        $fw.DefaultInboundAction | Should -BeExactly "Block"
        (Get-BastionServiceUndoStartType -Name $r.DisabledServices[0].Name -Recorded ([string]$r.DisabledServices[0].Original)).StartType | Should -BeExactly "Disabled"
        @($r.FirewallGroups | Where-Object { Test-BastionUndoHeldFirewallGroup -Group $_ }) | Should -Be @("Remote Desktop")
        (Get-BastionRdpUndoPlan -Prior (Get-BastionRdpHostPriorFromUndo -UndoData ([PSCustomObject]$r))).Deny | Should -Be 1
    }

    It "the DNS section never passes a plaintext Remote Desktop prior on to Save-UndoData" {
        $body = (Get-Command Invoke-BastionDnsSectionApply).ScriptBlock.ToString()
        $body | Should -Not -Match ([regex]::Escape('$undoTrack.RdpHostPrior = $prior.RdpHostPrior'))
        $body | Should -Match ([regex]::Escape('$undoTrack.RdpHostPriorProtected = $prior.RdpHostPriorProtected'))
    }

    It "Invoke-UndoHardening uses these decisions (no other path writes the firewall, RDP or services)" {
        $body = (Get-Command Invoke-UndoHardening).ScriptBlock.ToString()
        $body | Should -Match "Get-BastionFirewallProfileUndoPlan"
        $body | Should -Match "Test-BastionUndoHeldFirewallGroup"
        $body | Should -Match "Get-BastionServiceUndoStartType"
        $body | Should -Match "Get-BastionRdpUndoPlan"
        $body | Should -Match "Copy-BastionUndoRemainingRecord"
        $body | Should -Not -Match "Start-Service -Name TermService"
        $body | Should -Not -Match "Type OFF"
    }
}

Describe "CVE revert: risky values are never put back (review 4, H1a)" {
    BeforeAll {
        $script:Inst = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
        $script:InstCu = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"
        $script:WDig = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
        $script:Rdp = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
        $script:Pnp = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
    }

    It "<Label>: recorded <Prior> is kept secure (<Action> <Value>)" -ForEach @(
        @{ Label = "AlwaysInstallElevated HKLM"; P = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"; N = "AlwaysInstallElevated"; Prior = 1; Action = "Remove"; Value = $null }
        @{ Label = "AlwaysInstallElevated HKCU"; P = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"; N = "AlwaysInstallElevated"; Prior = 1; Action = "Remove"; Value = $null }
        @{ Label = "WDigest on"; P = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; N = "UseLogonCredential"; Prior = 1; Action = "Set"; Value = 0 }
        @{ Label = "WDigest absent (no documented default: the safer 0)"; P = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; N = "UseLogonCredential"; Prior = $null; Action = "Set"; Value = 0 }
        @{ Label = "RDP NLA off"; P = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"; N = "UserAuthentication"; Prior = 0; Action = "Set"; Value = 1 }
        @{ Label = "RDP NLA absent"; P = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"; N = "UserAuthentication"; Prior = $null; Action = "Set"; Value = 1 }
        @{ Label = "Point and Print restrict"; P = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; N = "RestrictDriverInstallationToAdministrators"; Prior = 0; Action = "Remove"; Value = $null }
        @{ Label = "Point and Print no warning"; P = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; N = "NoWarningNoElevationOnInstall"; Prior = 1; Action = "Remove"; Value = $null }
    ) {
        $plan = Get-BastionCveRestorePlan -Path $P -Name $N -Prior $Prior
        $plan.Action | Should -BeExactly $Action
        $plan.Value | Should -Be $Value
        $plan.Kept | Should -Not -BeNullOrEmpty
        $plan.Kept | Should -Match "we recommend against it"
    }

    It "path and name case does not matter; a string prior from JSON is read the same" {
        (Get-BastionCveRestorePlan -Path $script:Inst.ToUpperInvariant() -Name "alwaysinstallelevated" -Prior "1").Action | Should -BeExactly "Remove"
        (Get-BastionCveRestorePlan -Path $script:Rdp -Name "UserAuthentication" -Prior "0").Value | Should -Be 1
    }

    It "safe recorded values are restored as recorded, and absent where it was absent" {
        $p = Get-BastionCveRestorePlan -Path $script:Inst -Name "AlwaysInstallElevated" -Prior 0
        $p.Action | Should -BeExactly "Set"; $p.Value | Should -Be 0; $p.Kept | Should -BeNullOrEmpty
        (Get-BastionCveRestorePlan -Path $script:InstCu -Name "AlwaysInstallElevated" -Prior $null).Action | Should -BeExactly "Remove"
        (Get-BastionCveRestorePlan -Path $script:WDig -Name "UseLogonCredential" -Prior 0).Value | Should -Be 0
        (Get-BastionCveRestorePlan -Path $script:Rdp -Name "UserAuthentication" -Prior 1).Value | Should -Be 1
        (Get-BastionCveRestorePlan -Path $script:Pnp -Name "RestrictDriverInstallationToAdministrators" -Prior 1).Value | Should -Be 1
        (Get-BastionCveRestorePlan -Path $script:Pnp -Name "NoWarningNoElevationOnInstall" -Prior 0).Value | Should -Be 0
        $sc = Get-BastionCveRestorePlan -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "DisableCompression" -Prior $null
        $sc.Action | Should -BeExactly "Remove"; $sc.Kept | Should -BeNullOrEmpty
    }

    It "a recorded prior that is not plain ASCII digits is dropped from the record (never parsed)" {
        $arabicOne = [string][char]0x0661
        $items = @(
            [pscustomobject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [pscustomobject]@{ Path = $script:WDig; Name = "UseLogonCredential"; Prior = $arabicOne } }
            [pscustomobject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [pscustomobject]@{ Path = $script:WDig; Name = "UseLogonCredential"; Prior = "0`n" } }
            [pscustomobject]@{ Id = "WDIGEST"; Kind = "RegDword"; Data = [pscustomobject]@{ Path = $script:WDig; Name = "UseLogonCredential"; Prior = "0" } }
        )
        $kept = @(Repair-BastionCveUndoItems -Items $items)
        $kept.Count | Should -Be 1
        [string]$kept[0].Data.Prior | Should -BeExactly "0"
    }

    It "Invoke-BastionCveRevertItem uses the plan for every registry value" {
        (Get-Command Invoke-BastionCveRevertItem).ScriptBlock.ToString() | Should -Match "Get-BastionCveRestorePlan"
    }
}

Describe "CVE undo: 16.0 plaintext items are never merged into a new protected record (review 4)" {
    BeforeEach {
        foreach ($f in @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:cveUndoFile) -Filter "Bastion-CveUndo*" -File)) { Remove-Item -LiteralPath $f.FullName -Force }
        $script:Shown.Clear()
    }

    It "a 16.0 record is marked as plain text when read" {
        Set-Content -LiteralPath $script:cveUndoFile -Value ([System.IO.File]::ReadAllText((Join-Path $script:FixtureDir "CveUndo-16.0.json"))) -Encoding UTF8
        (Get-BastionCveUndo).FromPlaintext | Should -BeTrue
    }

    It "a new batch on top of a 16.0 record starts a new protected record; the old file is kept aside" {
        Set-Content -LiteralPath $script:cveUndoFile -Value ([System.IO.File]::ReadAllText((Join-Path $script:FixtureDir "CveUndo-16.0.json"))) -Encoding UTF8
        $item = [pscustomobject]@{ Id = "SMB-COMPRESSION"; Kind = "RegDword"; Data = @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; Name = "DisableCompression"; Prior = $null } }
        Save-BastionCveUndo -Batch @($item) | Should -BeTrue
        $u = Get-BastionCveUndo
        $u.FromPlaintext | Should -BeFalse
        @($u.Items).Count | Should -Be 1
        @($u.Items)[0].Id | Should -Be "SMB-COMPRESSION"
        @($u.Items | Where-Object { $_.Data.Name -eq "UseLogonCredential" }).Count | Should -Be 0 -Because "the plaintext WDigest prior (1) must not enter the protected record"
        Get-Content -LiteralPath $script:cveUndoFile -Raw | Should -Not -Match '"Items"'
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:cveUndoFile) -Filter "Bastion-CveUndo.unprotected-*.json").Count | Should -Be 1
        ($script:Shown -join "`n") | Should -Match "saved without protection"
    }
}

Describe "Follina: ms-msdt is removed only after a fresh backup (review 4, M3)" {
    BeforeAll { $script:Bak = Join-Path (Split-Path -Parent $script:cveUndoFile) "ms-msdt-test.reg" }
    BeforeEach { if (Test-Path -LiteralPath $script:Bak) { Remove-Item -LiteralPath $script:Bak -Force } }

    It "a failed reg.exe export is refused, even if a file is there" {
        'Windows Registry Editor Version 5.00' | Out-File -LiteralPath $script:Bak -Encoding unicode
        $r = Test-BastionFreshBackupFile -Path $script:Bak -Since ([DateTime]::UtcNow.AddMinutes(-1)) -ExitCode 1
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Match "ended with code 1"
    }

    It "a missing, empty or older backup is refused" {
        (Test-BastionFreshBackupFile -Path $script:Bak -Since ([DateTime]::UtcNow) -ExitCode 0).Reason | Should -Match "not written"
        New-Item -ItemType File -Path $script:Bak | Out-Null
        (Test-BastionFreshBackupFile -Path $script:Bak -Since ([DateTime]::UtcNow.AddMinutes(-1)) -ExitCode 0).Reason | Should -Match "empty"
        Remove-Item -LiteralPath $script:Bak -Force
        'old backup' | Out-File -LiteralPath $script:Bak -Encoding utf8
        (Test-BastionFreshBackupFile -Path $script:Bak -Since ([DateTime]::UtcNow.AddMinutes(5)) -ExitCode 0).Reason | Should -Match "older one"
    }

    It "a new, non-empty backup with exit code 0 passes" {
        $since = [DateTime]::UtcNow.AddSeconds(-2)
        'Windows Registry Editor Version 5.00' | Out-File -LiteralPath $script:Bak -Encoding unicode
        (Test-BastionFreshBackupFile -Path $script:Bak -Since $since -ExitCode 0).Ok | Should -BeTrue
    }

    It "the Follina fix checks the exit code and the fresh backup, and saves undo, before it removes ms-msdt" {
        $body = (Get-Command Invoke-BastionCveRemediate).ScriptBlock.ToString()
        $f = $body.IndexOf('"FOLLINA" {')
        $seg = $body.Substring($f, $body.IndexOf('"CERT-PADDING" {') - $f)
        $seg.IndexOf('$LASTEXITCODE') | Should -BeGreaterThan 0
        $seg.IndexOf("Test-BastionFreshBackupFile") | Should -BeLessThan $seg.IndexOf("Remove-Item -LiteralPath `$key")
        $seg.IndexOf("Save-BastionCveUndo") | Should -BeLessThan $seg.IndexOf("Remove-Item -LiteralPath `$key")
    }
}

Describe "CVE fixes record each value before changing it (review 4, M4)" {
    It "no CVE fix calls Set-BastionRegDword directly; Invoke-BastionCveRegFix saves first" {
        $body = (Get-Command Invoke-BastionCveRemediate).ScriptBlock.ToString()
        $body | Should -Not -Match "Set-BastionRegDword"
        $fix = (Get-Command Invoke-BastionCveRegFix).ScriptBlock.ToString()
        $fix.IndexOf("Save-BastionCveUndo") | Should -BeLessThan $fix.IndexOf("Set-BastionRegDword")
    }

    It "a value whose undo save fails is skipped and says so, and nothing is written" {
        Mock Save-BastionCveUndo { $false }
        Mock Set-BastionRegDword { throw "must not be called" }
        Mock Get-BastionRegDword { 1 }
        $list = [System.Collections.Generic.List[object]]::new()
        $script:Shown.Clear()
        Mock Write-Status { [void]$script:Shown.Add([string]$Message) }
        Invoke-BastionCveRegFix -UndoList $list -Id "WDIGEST" -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 | Should -BeFalse
        Should -Invoke Set-BastionRegDword -Times 0 -Exactly -Scope It
        $list.Count | Should -Be 0
        ($script:Shown -join "`n") | Should -Match "was NOT changed, because Bastion could not save how to undo it"
    }

    It "a value whose undo save works is recorded with its prior, then set" {
        $script:Order = [System.Collections.Generic.List[string]]::new()
        Mock Save-BastionCveUndo { [void]$script:Order.Add("save:" + [string]@($Batch)[0].Data.Prior); $true }
        Mock Set-BastionRegDword { [void]$script:Order.Add("set:" + $Value); $null }
        Mock Get-BastionRegDword { 1 }
        $list = [System.Collections.Generic.List[object]]::new()
        Invoke-BastionCveRegFix -UndoList $list -Id "WDIGEST" -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 | Should -BeTrue
        ($script:Order -join ",") | Should -Be "save:1,set:0"
        $list.Count | Should -Be 1
    }
}

Describe "The old Defender health task is found when it runs from outside the data folder (review 4, H2)" {
    It "a task that runs a script from C:\Temp\Bastion is outside; one in the data folder is not" {
        $dir = [string]$script:Config.LogDirectory
        $exe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $good = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}\Bastion-DefenderUpdateHealth.ps1"' -f $dir
        $old = [PSCustomObject]@{ Actions = @([PSCustomObject]@{ Execute = $exe; Arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\Temp\Bastion\Bastion-DefenderUpdateHealth.ps1"' }) }
        $new = [PSCustomObject]@{ Actions = @([PSCustomObject]@{ Execute = $exe; Arguments = $good }) }
        Test-BastionDefenderTaskOutsideDataFolder -Task $old -DataDir $dir | Should -BeTrue
        Test-BastionDefenderTaskOutsideDataFolder -Task $new -DataDir $dir | Should -BeFalse
        Test-BastionDefenderTaskOutsideDataFolder -Task $new -DataDir "" | Should -BeTrue -Because "no data folder means it cannot be shown to be safe"
    }

    It "only the exact program and arguments Bastion registers count as inside the data folder" {
        $dir = [string]$script:Config.LogDirectory
        $exe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $good = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}\Bastion-DefenderUpdateHealth.ps1"' -f $dir
        $mention = [PSCustomObject]@{ Actions = @([PSCustomObject]@{ Execute = $exe; Arguments = ('-File "C:\Temp\x.ps1" "{0}\"' -f $dir) }) }
        $otherExe = [PSCustomObject]@{ Actions = @([PSCustomObject]@{ Execute = "C:\Temp\powershell.exe"; Arguments = $good }) }
        $two = [PSCustomObject]@{ Actions = @([PSCustomObject]@{ Execute = $exe; Arguments = $good }, [PSCustomObject]@{ Execute = "cmd.exe"; Arguments = "/c C:\Temp\a.bat" }) }
        Test-BastionDefenderTaskOutsideDataFolder -Task $mention -DataDir $dir | Should -BeTrue -Because "the data folder only appears in the arguments"
        Test-BastionDefenderTaskOutsideDataFolder -Task $otherExe -DataDir $dir | Should -BeTrue -Because "the program is not Windows PowerShell from System32"
        Test-BastionDefenderTaskOutsideDataFolder -Task $two -DataDir $dir | Should -BeTrue -Because "a second action could run anything"
    }

    It "start-up no longer only warns: it calls the Y/N decision" {
        (Get-Command Initialize-BastionDataStore).ScriptBlock.ToString() | Should -Match "Resolve-BastionOldDefenderHealthTask"
        (Get-Command Resolve-BastionOldDefenderHealthTask).ScriptBlock.ToString() | Should -Match "Read-BastionExactYesNo"
    }
}
