#Requires -Version 5.1
# CODEMAP FILE: tests/NeverLower.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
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

Describe "Older records with only a group name: Undo turns on Windows' own default rules, never more (review 5, item 2)" {
    BeforeAll {
        # Clean Windows defaults recorded by review 5 (Network Discovery 12 of 27 inbound on,
        # mDNS 3 of 3, Remote Assistance 6 of 8).
        $script:CleanRules = @{}
        $g = $null
        foreach ($line in [System.IO.File]::ReadAllLines((Join-Path $script:FixtureDir "FirewallGroups-clean-defaults.txt"))) {
            if ($line -match '^== (.+)$') { $g = $Matches[1]; $script:CleanRules[$g] = [System.Collections.Generic.List[object]]::new(); continue }
            if (-not $g -or $line -notmatch '^(\S+) \| (.+) \| profile=(.+) \| enabled=(True|False)$') { continue }
            [void]$script:CleanRules[$g].Add([PSCustomObject]@{ Name = $Matches[1]; DisplayName = $Matches[2]; Profile = $Matches[3]; Direction = "Inbound"; DefaultEnabled = $Matches[4] })
        }
        # What Windows keeps for each shipped rule, in its own text format.
        function ConvertTo-TestShippedText {
            param([object[]]$Rules)
            $t = @{}
            foreach ($r in $Rules) {
                $active = if ($r.DefaultEnabled -eq "True") { "TRUE" } else { "FALSE" }
                $t[$r.Name] = "v2.33|Action=Allow|Active=$active|Dir=In|Protocol=17|Profile=Private|Name=@FirewallAPI.dll,-1|"
            }
            return $t
        }
    }

    It "reads Windows' rule text: Active and Dir, in any letter case, and nothing from a broken text" {
        $r = ConvertFrom-BastionFirewallRuleText -Text "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|"
        $r.Active | Should -BeTrue
        $r.Direction | Should -BeExactly "In"
        $r = ConvertFrom-BastionFirewallRuleText -Text "v2.30|active=false|dir=out|"
        $r.Active | Should -BeFalse
        $r.Direction | Should -BeExactly "Out"
        $r = ConvertFrom-BastionFirewallRuleText -Text "garbage"
        $r.Active | Should -BeNullOrEmpty
        $r.Direction | Should -BeNullOrEmpty
        $r = ConvertFrom-BastionFirewallRuleText -Text "v2.33|Active=TRUEX|Dir=In|"
        $r.Active | Should -BeNullOrEmpty -Because "only exactly TRUE or FALSE counts"
    }

    It "lists only shipped inbound rules that Windows turns on (outbound and off rules are not in the list)" {
        Mock Get-BastionFirewallDefaultRuleText {
            @{
                "NETDIS-DAS-In-UDP-Active" = "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|"
                "NETDIS-DAS-In-UDP"        = "v2.33|Action=Allow|Active=FALSE|Dir=In|Profile=Domain|Profile=Public|"
                "NETDIS-LLMNR-Out-UDP-Active" = "v2.33|Action=Allow|Active=TRUE|Dir=Out|Profile=Private|"
                "Broken"                   = "not a rule"
            }
        }
        $s = Get-BastionFirewallShippedOnInboundRuleSet
        $s.Ok | Should -BeTrue
        @($s.Names) | Should -Be @("NETDIS-DAS-In-UDP-Active")
        $s.Names.Contains("netdis-das-in-udp-active") | Should -BeTrue -Because "rule names are matched ignoring letter case"
    }

    It "fails safe when Windows' default list cannot be read or is empty (Ok false, a reason, no names)" {
        Mock Get-BastionFirewallDefaultRuleText { throw "Requested registry access is not allowed." }
        $s = Get-BastionFirewallShippedOnInboundRuleSet
        $s.Ok | Should -BeFalse
        $s.Reason | Should -Match "registry access"
        $s.Names.Count | Should -Be 0
        Mock Get-BastionFirewallDefaultRuleText { @{} }
        $s = Get-BastionFirewallShippedOnInboundRuleSet
        $s.Ok | Should -BeFalse
        $s.Reason | Should -Match "no default rules"
    }

    It "<G>: from every inbound rule of the group, only the <N> Windows turns on by default are turned on" -ForEach @(
        @{ G = "Network Discovery"; N = 12 }, @{ G = "mDNS"; N = 3 }, @{ G = "Remote Assistance"; N = 6 }
    ) {
        $rules = @($script:CleanRules[$G])
        $script:TestShippedRules = $rules
        Mock Get-BastionFirewallDefaultRuleText { ConvertTo-TestShippedText -Rules $script:TestShippedRules }
        $shipped = Get-BastionFirewallShippedOnInboundRuleSet
        $plan = Get-BastionLegacyFirewallGroupUndoPlan -Inbound $rules -Shipped $shipped
        @($plan.Enable).Count | Should -Be $N
        $want = @($rules | Where-Object { $_.DefaultEnabled -eq "True" } | ForEach-Object Name | Sort-Object)
        @($plan.Enable | ForEach-Object Name | Sort-Object) | Should -Be $want -Because "after Undo the group must equal the clean Windows default exactly"
        $plan.LeftOff | Should -Be ($rules.Count - $N)
        $plan.Reason | Should -BeNullOrEmpty
    }

    It "Network Discovery for Domain and Public networks (off in Windows) is never turned on" {
        $rules = @($script:CleanRules["Network Discovery"])
        $script:TestShippedRules = $rules
        Mock Get-BastionFirewallDefaultRuleText { ConvertTo-TestShippedText -Rules $script:TestShippedRules }
        $plan = Get-BastionLegacyFirewallGroupUndoPlan -Inbound $rules -Shipped (Get-BastionFirewallShippedOnInboundRuleSet)
        @($plan.Enable | Where-Object { $_.Name -in @("NETDIS-LLMNR-In-UDP", "NETDIS-NB_Name-In-UDP", "NETDIS-SSDPSrv-In-UDP", "NETDIS-UPnPHost-In-TCP") }).Count | Should -Be 0
    }

    It "turns on nothing, and says why, when Windows' default list could not be read" {
        $rules = @($script:CleanRules["Network Discovery"])
        $plan = Get-BastionLegacyFirewallGroupUndoPlan -Inbound $rules -Shipped @{ Ok = $false; Names = (New-Object 'System.Collections.Generic.HashSet[string]'); Reason = "the key is missing" }
        @($plan.Enable).Count | Should -Be 0
        $plan.LeftOff | Should -Be $rules.Count
        $plan.Reason | Should -Match "the key is missing"
    }

    It "on this PC (read only): Windows' own default list matches the clean defaults review 5 recorded" {
        # Windows client only: the clean defaults were recorded on Windows 11; CI runs on Windows Server.
        if ([int](Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -ne 1) { Set-ItResult -Skipped -Because "not Windows client (the recorded defaults are Windows client defaults)"; return }
        $s = Get-BastionFirewallShippedOnInboundRuleSet
        if (-not $s.Ok) { Set-ItResult -Skipped -Because ("this PC has no readable default firewall list: {0}" -f $s.Reason); return }
        $nd = @(Get-NetFirewallRule -DisplayGroup "Network Discovery" -ErrorAction SilentlyContinue)
        if ($nd.Count -eq 0) { Set-ItResult -Skipped -Because "this PC has no Network Discovery rules"; return }
        foreach ($g in @("Network Discovery", "mDNS")) {
            foreach ($r in @($script:CleanRules[$g])) {
                $s.Names.Contains($r.Name) | Should -Be ($r.DefaultEnabled -eq "True") -Because ("{0} ({1}) is {2} on a clean Windows" -f $r.Name, $g, $r.DefaultEnabled)
            }
        }
    }
}

Describe "Recovery LAN groups turn on only Windows' default rules (review 5, never lower)" {
    BeforeAll {
        $script:LanRules = @{
            "Network Discovery" = @(
                [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP-Active"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "False"; Profile = "Private" }
                [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "False"; Profile = "Public" }
                [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP-NoScope"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "False"; Profile = "Domain" }
            )
            "mDNS" = @([PSCustomObject]@{ Name = "MDNS-In-UDP-Private-Active"; DisplayName = "mDNS (UDP-In)"; Direction = "Inbound"; Enabled = "False"; Profile = "Private" })
            "File and Printer Sharing" = @(
                [PSCustomObject]@{ Name = "FPS-SMB-In-TCP"; DisplayName = "File and Printer Sharing (SMB-In)"; Direction = "Inbound"; Enabled = "False"; Profile = "Private, Public" }
            )
        }
        $script:LanShipped = @{
            "NETDIS-NB_Name-In-UDP-Active" = "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|"
            "NETDIS-NB_Name-In-UDP"        = "v2.33|Action=Allow|Active=FALSE|Dir=In|Profile=Public|"
            "NETDIS-NB_Name-In-UDP-NoScope" = "v2.33|Action=Allow|Active=FALSE|Dir=In|Profile=Domain|"
            "MDNS-In-UDP-Private-Active"   = "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|"
            "FPS-SMB-In-TCP"               = "v2.33|Action=Allow|Active=FALSE|Dir=In|Profile=Private|Profile=Public|"
        }
        function Initialize-LanRule { foreach ($g in $script:LanRules.Keys) { foreach ($r in $script:LanRules[$g]) { $r.Enabled = "False" } } }
    }
    BeforeEach {
        Initialize-LanRule
        $script:Shown.Clear()
        Mock Get-NetFirewallRule { $g = [string]@($DisplayGroup)[0]; if ($script:LanRules.ContainsKey($g)) { $script:LanRules[$g] } else { @() } }
        Mock Set-NetFirewallRule { foreach ($r in @($InputObject)) { if ($r) { $r.Enabled = [string]$Enabled } } }
        Mock Get-BastionFirewallDefaultRuleText { $script:LanShipped }
        Mock Write-Log { }
        Mock Clear-BastionScreen { }
        Mock Wait-ForKey { }
    }

    It "Network Discovery: only the rule Windows turns on (Private) is turned on; Public and Domain stay off" {
        Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly | Should -BeTrue
        @($script:LanRules["Network Discovery"] | Where-Object Enabled -eq "True" | ForEach-Object Name) | Should -Be @("NETDIS-NB_Name-In-UDP-Active")
        ($script:Shown -join "`n") | Should -Match "left 2 off"
    }

    It "File and Printer Sharing (all off in Windows): nothing is turned on, and Bastion says where Windows turns it on for private networks" {
        Enable-BastionFirewallGroupInbound -DisplayGroup "File and Printer Sharing" -WindowsDefaultOnly | Should -BeFalse
        Should -Invoke Set-NetFirewallRule -Times 0 -Exactly
        $t = $script:Shown -join "`n"
        $t | Should -Match "Advanced sharing settings"
        $t | Should -Match "Private networks"
    }

    It "Windows' default list cannot be read: nothing is turned on, and it says so" {
        Mock Get-BastionFirewallDefaultRuleText { throw "Requested registry access is not allowed." }
        Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly | Should -BeFalse
        Should -Invoke Set-NetFirewallRule -Times 0 -Exactly
        ($script:Shown -join "`n") | Should -Match "could not read Windows' own list of default firewall rules"
    }

    It "16.0.3: Windows in another language: a LAN group is found by its language-independent group id and only Windows' default rules are turned on" {
        # French Windows names the group "Recherche du reseau"; the rules keep the group id
        # @FirewallAPI.dll,-32752 (seen on Windows 11 build 26300 in the test VM, December 19, 2026).
        Mock Get-NetFirewallRule {
            if ($PesterBoundParameters.ContainsKey("DisplayGroup")) { Write-Error -Message ("No MSFT_NetFirewallRule objects found with property 'DisplayGroup' equal to '{0}'." -f @($DisplayGroup)[0]) -Category ObjectNotFound -ErrorAction Stop }
            if ([string]@($Group)[0] -eq "@FirewallAPI.dll,-32752") { $script:LanRules["Network Discovery"] } else { @() }
        }
        Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly | Should -BeTrue
        @($script:LanRules["Network Discovery"] | Where-Object Enabled -eq "True" | ForEach-Object Name) | Should -Be @("NETDIS-NB_Name-In-UDP-Active")
        ($script:Shown -join "`n") | Should -Not -Match "no firewall group named"
    }

    It "16.0.3: Windows in another language: the LAN screen status and lock find the group by its id too" {
        foreach ($r in $script:LanRules["mDNS"]) { $r.Enabled = "True"; $r | Add-Member -NotePropertyName Action -NotePropertyValue "Allow" -Force }
        Mock Get-NetFirewallRule {
            if ($PesterBoundParameters.ContainsKey("DisplayGroup")) { Write-Error -Message "No MSFT_NetFirewallRule objects found." -Category ObjectNotFound -ErrorAction Stop }
            if ([string]@($Group)[0] -eq "@%SystemRoot%\system32\firewallapi.dll,-37302") { $script:LanRules["mDNS"] } else { @() }
        }
        (Get-BastionFirewallGroupInboundStatus -DisplayGroup "mDNS").Label | Should -Be "OPEN"
        Disable-BastionFirewallGroupInbound -DisplayGroup "mDNS" | Should -BeTrue
        @($script:LanRules["mDNS"] | Where-Object Enabled -eq "True").Count | Should -Be 0
    }

    It "16.0.3: a group that is missing under both its name and its id still changes nothing and says so" {
        Mock Get-NetFirewallRule { Write-Error -Message "No MSFT_NetFirewallRule objects found." -Category ObjectNotFound -ErrorAction Stop }
        Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly | Should -BeFalse
        Should -Invoke Set-NetFirewallRule -Times 0 -Exactly
        ($script:Shown -join "`n") | Should -Match "no firewall group named 'Network Discovery'"
    }

    It "16.0.3: Dry Run, the audit, Apply and Undo all find firewall groups the same way (by name, then by group id), so they agree on Windows in another language" {
        # Only Get-BastionFirewallGroupRule may look a group up by its English DisplayGroup name.
        $hits = [System.Collections.Generic.List[string]]::new()
        foreach ($p in (Get-BastionSourceModulePaths)) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq "Get-NetFirewallRule" }, $true)) {
                if (@($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq "DisplayGroup" }).Count -eq 0) { continue }
                $fn = $c.Parent
                while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                $name = if ($fn) { $fn.Name } else { "(top level)" }
                if ($name -ne "Get-BastionFirewallGroupRule") { [void]$hits.Add(("{0} in {1}, line {2}" -f $name, (Split-Path $p -Leaf), $c.Extent.StartLineNumber)) }
            }
        }
        @($hits) | Should -BeNullOrEmpty -Because "a lookup by the English name alone finds nothing on Windows in another language"
    }

    It "LAN menu option 4 (enable all three, after YES) turns on only Windows' default rules in each group" {
        $script:LanAnswers = [System.Collections.Generic.Queue[string]]::new(); foreach ($a in @("4", "0")) { $script:LanAnswers.Enqueue($a) }
        Mock Read-MenuChoice { $script:LanAnswers.Dequeue() }
        Mock Read-ConfirmYes { $true }
        Show-LanDiscoveryRecoveryMenu
        @($script:LanRules.Values | ForEach-Object { $_ } | Where-Object Enabled -eq "True" | ForEach-Object Name | Sort-Object) | Should -Be @("MDNS-In-UDP-Private-Active", "NETDIS-NB_Name-In-UDP-Active")
    }

    It "LAN menu per-group enable (option 2, then 1 and Y) turns on only Windows' default rules" {
        $script:LanAnswers = [System.Collections.Generic.Queue[string]]::new(); foreach ($a in @("2", "1", "0", "0")) { $script:LanAnswers.Enqueue($a) }
        Mock Read-MenuChoice { $script:LanAnswers.Dequeue() }
        Mock Read-YesNo { "Y" }
        Show-LanDiscoveryRecoveryMenu
        @($script:LanRules["Network Discovery"] | Where-Object Enabled -eq "True" | ForEach-Object Name) | Should -Be @("NETDIS-NB_Name-In-UDP-Active")
    }
}

Describe "Services: never weaker than the Windows default when the record does not say" {
    It "a recorded start type is the customer's own and is put back" {
        (Get-BastionServiceUndoStartType -Name "LanmanServer" -Recorded "Automatic").StartType | Should -BeExactly "Automatic"
        (Get-BastionServiceUndoStartType -Name "CDPSvc" -Recorded "AutomaticDelayedStart").StartType | Should -BeExactly "Automatic"
        (Get-BastionServiceUndoStartType -Name "Fax" -Recorded "Disabled").StartType | Should -BeExactly "Disabled"
    }

    It "Remote Registry is never set weaker than Disabled, its Windows default, even when recorded <_> (review 6, item 6)" -ForEach @("Automatic", "AutomaticDelayedStart", "Manual") {
        $r = Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded $_
        $r.StartType | Should -BeExactly "Disabled"
        $r.Reason | Should -Match "Remote Registry lets other computers"
        $r.Reason | Should -Match "Disabled"
        $r.Reason | Should -Match "Services"
    }

    It "Remote Registry recorded Disabled stays Disabled, with no note" {
        $r = Get-BastionServiceUndoStartType -Name "RemoteRegistry" -Recorded "Disabled"
        $r.StartType | Should -BeExactly "Disabled"
        $r.Reason | Should -BeNullOrEmpty
    }

    It "<Name> with no record is set to Manual and the note says <What> may not start by itself after a restart, and how to turn it back on (review 6, item 5)" -ForEach @(
        @{ Name = "LanmanServer"; What = "file sharing" }
        @{ Name = "Spooler"; What = "printing" }
    ) {
        $r = Get-BastionServiceUndoStartType -Name $Name -Recorded ""
        $r.StartType | Should -BeExactly "Manual"
        $r.Reason | Should -Match $What
        $r.Reason | Should -Match "may not start by itself after a restart"
        $r.Reason | Should -Match "Automatic"
        $r.Reason | Should -Match "Services"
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

Describe "Remote access screens open Windows' own setting and never turn firewall rules on (review 6, owner decision)" {
    BeforeAll {
        $script:RemoteRules = @{
            "Remote Desktop" = @([PSCustomObject]@{ Name = "RemoteDesktop-UserMode-In-TCP"; DisplayName = "Remote Desktop - User Mode (TCP-In)"; Direction = "Inbound"; Enabled = "False"; Action = "Allow"; Profile = "Any" })
            "Remote Assistance" = @([PSCustomObject]@{ Name = "RemoteAssistance-In-TCP-EdgeScope-Active"; DisplayName = "Remote Assistance (TCP-In)"; Direction = "Inbound"; Enabled = "False"; Action = "Allow"; Profile = "Domain, Private" })
            "Windows Remote Management" = @([PSCustomObject]@{ Name = "WINRM-HTTP-In-TCP"; DisplayName = "Windows Remote Management (HTTP-In)"; Direction = "Inbound"; Enabled = "False"; Action = "Allow"; Profile = "Domain, Private" })
        }
    }
    BeforeEach {
        foreach ($g in $script:RemoteRules.Keys) { foreach ($r in $script:RemoteRules[$g]) { $r.Enabled = "False" } }
        $script:Shown.Clear()
        $script:Started = [System.Collections.Generic.List[string]]::new()
        $script:Answers = [System.Collections.Generic.Queue[string]]::new()
        Mock Get-NetFirewallRule { $g = [string]@($DisplayGroup)[0]; if ($script:RemoteRules.ContainsKey($g)) { $script:RemoteRules[$g] } else { @() } }
        Mock Set-NetFirewallRule { foreach ($r in @($InputObject)) { if ($r) { $r.Enabled = [string]$Enabled } } }
        Mock Start-Process { [void]$script:Started.Add([string]$FilePath) }
        Mock Set-ItemProperty { }
        Mock Get-BastionRemoteDesktopSystemStatus { [PSCustomObject]@{ SystemLabel = "DENIED"; fDenyTSConnections = 1; SystemAllowed = $false; ServiceStatus = "Stopped"; ServiceStartType = "Manual" } }
        Mock Write-BastionRemoteAccessStatusBlock { }
        Mock Read-MenuChoice { if ($script:Answers.Count -gt 0) { $script:Answers.Dequeue() } else { "0" } }
        Mock Read-YesNo { "Y" }
        Mock Read-ConfirmYes { $true }
        Mock Wait-ForKey { }
        Mock Clear-BastionScreen { }
        Mock Write-Log { }
        function Get-TurnedOnCount { @($script:RemoteRules.Values | ForEach-Object { $_ } | Where-Object Enabled -eq "True").Count }
    }

    It "the firewall helper refuses '<_>': nothing is turned on and it says why in plain words" -ForEach @("Remote Desktop", "Remote Assistance", "Windows Remote Management") {
        Enable-BastionFirewallGroupInbound -DisplayGroup $_ | Should -BeFalse
        Should -Invoke Set-NetFirewallRule -Times 0 -Exactly
        ($script:Shown -join "`n") | Should -Match "Bastion does not turn"
    }

    It "Remote Desktop screen, option 1: opens Windows' Remote Desktop settings, turns no rule on and does not allow Remote Desktop" {
        foreach ($a in @("1", "0")) { $script:Answers.Enqueue($a) }
        Show-RemoteDesktopRecoveryMenu
        @($script:Started) | Should -Be @("ms-settings:remotedesktop")
        Get-TurnedOnCount | Should -Be 0
        Should -Invoke Set-ItemProperty -Times 0 -Exactly
        ($script:Shown -join "`n") | Should -Match "Windows turns on only what Remote Desktop needs"
    }

    It "Remote Desktop screen: no choice (<_>, answering yes to everything) turns a rule on or allows Remote Desktop" -ForEach @("1", "2", "3", "4", "5") {
        foreach ($a in @($_, "0")) { $script:Answers.Enqueue($a) }
        Show-RemoteDesktopRecoveryMenu
        Get-TurnedOnCount | Should -Be 0
        Should -Invoke Set-ItemProperty -Times 0 -Exactly -ParameterFilter { $Name -eq "fDenyTSConnections" -and [int]$Value -eq 0 }
    }

    It "Remote access, Remote Assistance, option 1: opens System Properties at the Remote tab and turns no rule on" {
        foreach ($a in @("2", "1", "0", "0")) { $script:Answers.Enqueue($a) }
        Show-RemoteAccessRecoveryMenu
        @($script:Started).Count | Should -Be 1
        @($script:Started)[0] | Should -Match 'SystemPropertiesRemote\.exe$'
        Get-TurnedOnCount | Should -Be 0
        ($script:Shown -join "`n") | Should -Match "Allow Remote Assistance connections to this computer"
    }

    It "Remote access, WinRM, option 1: opens nothing and turns nothing on; it explains in plain words how an administrator turns it on" {
        foreach ($a in @("3", "1", "0", "0")) { $script:Answers.Enqueue($a) }
        Show-RemoteAccessRecoveryMenu
        @($script:Started).Count | Should -Be 0
        Get-TurnedOnCount | Should -Be 0
        $t = $script:Shown -join "`n"
        $t | Should -Match "winrm quickconfig"
        $t | Should -Match "Bastion does not turn it on"
    }

    It "Remote access: no choice (<_>, then 1 and yes to everything) turns a remote access rule on" -ForEach @("1", "2", "3", "4", "5", "6") {
        foreach ($a in @($_, "1", "0", "0")) { $script:Answers.Enqueue($a) }
        Show-RemoteAccessRecoveryMenu
        Get-TurnedOnCount | Should -Be 0
        ($script:Shown -join "`n") | Should -Not -Match "Enable all three"
    }
}

Describe "Recovery LAN screen errors are plain words; details go only to the log (review 6, item 2)" {
    BeforeEach {
        $script:Shown.Clear()
        $script:Logged = [System.Collections.Generic.List[string]]::new()
        Mock Write-Log { [void]$script:Logged.Add([string]$Message) }
        Mock Set-NetFirewallRule { }
        Mock Get-NetFirewallRule { @([PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP-Active"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "False"; Profile = "Private" }) }
    }

    It "Windows' default list cannot be read: the screen shows no exception text and no registry path; the log has the detail" {
        Mock Get-BastionFirewallDefaultRuleText { throw "Requested registry access is not allowed. XYZ123" }
        Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly | Should -BeFalse
        $t = $script:Shown -join "`n"
        $t | Should -Match "could not read Windows' own list of default firewall rules"
        $t | Should -Match "Advanced sharing settings"
        $t | Should -Not -Match "XYZ123"
        $t | Should -Not -Match "Requested registry access"
        $t | Should -Not -Match "HKLM|SharedAccess|FirewallPolicy"
        ($script:Logged -join "`n") | Should -Match "XYZ123"
    }

    It "the group's rules cannot be read: the screen shows no exception text; the log has the detail" {
        Mock Get-NetFirewallRule { throw "Raw firewall error ABC987 at HKLM:\SYSTEM\CurrentControlSet" }
        Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly | Should -BeFalse
        $t = $script:Shown -join "`n"
        $t | Should -Match "Nothing was changed"
        $t | Should -Not -Match "ABC987"
        $t | Should -Not -Match "HKLM"
        ($script:Logged -join "`n") | Should -Match "ABC987"
    }

    It "a group Windows does not have (Windows in another language): says so plainly, nothing changed, no exception text" {
        Mock Get-NetFirewallRule { Write-Error -Message "No MSFT_NetFirewallRule objects found with property 'DisplayGroup' equal to 'Decouverte du reseau'. RAW777" -Category ObjectNotFound -ErrorAction Stop }
        Enable-BastionFirewallGroupInbound -DisplayGroup "Decouverte du reseau" -WindowsDefaultOnly | Should -BeFalse
        $t = $script:Shown -join "`n"
        $t | Should -Match "Windows on this PC has no firewall group named 'Decouverte du reseau'"
        $t | Should -Match "Nothing was changed"
        $t | Should -Not -Match "RAW777|MSFT_NetFirewallRule|Restart the PC"
        ($script:Logged -join "`n") | Should -Match "RAW777"
    }

    It "one rule cannot be turned on: the screen names the rule in plain words, without the exception text" {
        Mock Get-BastionFirewallDefaultRuleText { @{ "NETDIS-NB_Name-In-UDP-Active" = "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|" } }
        Mock Set-NetFirewallRule { throw "Access denied QWE555" }
        [void](Enable-BastionFirewallGroupInbound -DisplayGroup "Network Discovery" -WindowsDefaultOnly)
        $t = $script:Shown -join "`n"
        $t | Should -Match "Network Discovery \(NB-Name-In\)"
        $t | Should -Not -Match "QWE555"
        ($script:Logged -join "`n") | Should -Match "QWE555"
    }
}

Describe "Undo matches a recorded firewall rule by its unique Name only (review 6, item 7: pure, caught on both shells)" {
    BeforeAll {
        $script:LiveRules = @(
            [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP-Active"; DisplayName = "Network Discovery (NB-Name-In)" }
            [PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP"; DisplayName = "Network Discovery (NB-Name-In)" }
            [PSCustomObject]@{ Name = "CustomApp-In"; DisplayName = "Customer App" }
        )
    }

    It "a recorded rule whose Name Windows no longer has is not matched to a sibling with the same display name" {
        $live = Get-BastionUndoLiveRuleIndex -Rules $script:LiveRules
        $m = Find-BastionUndoLiveRule -Record ([PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP-NoScope"; DisplayName = "Network Discovery (NB-Name-In)" }) -Live $live
        $m | Should -BeNullOrEmpty
    }

    It "a recorded rule is matched by its Name, even when another rule shares its display name" {
        $live = Get-BastionUndoLiveRuleIndex -Rules $script:LiveRules
        $m = Find-BastionUndoLiveRule -Record ([PSCustomObject]@{ Name = "NETDIS-NB_Name-In-UDP"; DisplayName = "Network Discovery (NB-Name-In)" }) -Live $live
        $m.Name | Should -BeExactly "NETDIS-NB_Name-In-UDP"
    }

    It "a record with no Name (older format) is matched by its display name" {
        $live = Get-BastionUndoLiveRuleIndex -Rules $script:LiveRules
        $m = Find-BastionUndoLiveRule -Record ([PSCustomObject]@{ Name = ""; DisplayName = "Customer App" }) -Live $live
        $m.Name | Should -BeExactly "CustomApp-In"
    }

    It "Undo itself decides the match with Find-BastionUndoLiveRule (a revert inside Undo is caught too)" {
        $body = (Get-Command Invoke-UndoHardening).ScriptBlock.ToString()
        $body | Should -Match 'Find-BastionUndoLiveRule -Record \$rec -Live \$live'
        $body | Should -Not -Match 'DisplayName = \[string\]\$rec\.DisplayName'
    }
}

Describe "Single-instance mutex: only an administrator or SYSTEM owner is trusted (review 6, item 7: pure, caught on both shells)" {
    It "owner <Sid> is trusted: <Want>" -ForEach @(
        @{ Sid = "S-1-5-32-544"; Want = $true }
        @{ Sid = "S-1-5-18"; Want = $true }
        @{ Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"; Want = $false }
        @{ Sid = "S-1-1-0"; Want = $false }
        @{ Sid = ""; Want = $false }
        @{ Sid = $null; Want = $false }
    ) {
        Test-BastionMutexOwnerTrusted -OwnerSid $Sid | Should -Be $Want
    }

    It "the single-instance lock decides with Test-BastionMutexOwnerTrusted (a revert inside it is caught too)" {
        $body = (Get-Command Enter-BastionSingleInstance).ScriptBlock.ToString()
        $body | Should -Match 'if \(-not \(Test-BastionMutexOwnerTrusted -OwnerSid \$owner\)\)'
        $body | Should -Not -Match '-notcontains \$owner'
    }
}

Describe "The note about remote access rules Undo left off is true for every group (review 6 run 1: Windows ships Remote Assistance on)" {
    It "does not say Windows keeps them off, and says Windows turns on only what it needs" {
        $n = Get-BastionHeldFirewallGroupsText -Groups @("Remote Assistance", "Remote Desktop")
        $n | Should -Not -Match "Windows keeps them off"
        $n | Should -Match "so Undo does not turn them on"
        $n | Should -Match "Windows turns on only the rules it needs"
        $n | Should -Match "Remote Assistance"
    }
}

Describe "Nothing in Bastion turns Remote Desktop on, and no text says it does (review 7)" {
    BeforeAll {
        $script:SrcFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:BastionRepoRoot "src") -Filter *.ps1 -File)
        $script:DocFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:BastionRepoRoot "docs") -Filter *.md -File -Recurse) +
            @(Get-Item -LiteralPath (Join-Path $script:BastionRepoRoot "README.md"))
    }

    It "the old helper that allowed Remote Desktop (fDenyTSConnections 0, TermService Automatic) is gone" {
        Get-Command Enable-BastionRemoteDesktopSystem -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        foreach ($file in $script:SrcFiles) {
            [IO.File]::ReadAllText($file.FullName) | Should -Not -Match 'Enable-BastionRemoteDesktopSystem' -Because $file.Name
        }
    }

    It "no command in src writes fDenyTSConnections with the value 0" {
        $hits = [System.Collections.Generic.List[string]]::new()
        foreach ($file in $script:SrcFiles) {
            $tokens = $null; $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errs)
            $cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
            foreach ($c in $cmds) {
                $text = $c.Extent.Text
                if ($text -notmatch 'fDenyTSConnections') { continue }
                $name = [string]$c.GetCommandName()
                $writes = ($name -match '^(Set|New)-ItemProperty$') -or ($name -match '^reg(\.exe)?$')
                if (-not $writes) { continue }
                if ($text -match '-Value\s+(\(\s*)?0\b' -or $text -match '/d\s+0\b' -or $text -match '-Value\s+\$false') {
                    [void]$hits.Add(("{0}:{1}: {2}" -f $file.Name, $c.Extent.StartLineNumber, $text))
                }
            }
            $raw = [IO.File]::ReadAllText($file.FullName)
            foreach ($m in [regex]::Matches($raw, 'fDenyTSConnections"?\s*(=|,)\s*0\b')) { [void]$hits.Add(("{0}: {1}" -f $file.Name, $m.Value)) }
        }
        @($hits) | Should -BeNullOrEmpty
    }

    It "no text in src or docs says Recovery turns Remote Desktop or remote access on: '<_>'" -ForEach @(
        "Remote access can reverse",
        "Remote access \(system allow",
        "system allow \+ TermService",
        "optional system allow / TermService",
        "Full RDP host needs OPEN",
        "full RDP needs OPEN",
        "Enable the firewall group you need",
        "also allow system RDP and TermService",
        "reversible via Recovery or Undo",
        "Recovery remote access path",
        "Re-open only if needed: Recovery",
        "and \*{0,2}RDP host prior\*{0,2} \(when"
    ) {
        $pattern = $_
        foreach ($file in @($script:SrcFiles) + @($script:DocFiles)) {
            [IO.File]::ReadAllText($file.FullName) | Should -Not -Match $pattern -Because $file.FullName
        }
    }
}