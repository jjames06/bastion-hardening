#Requires -Version 5.1
# CODEMAP FILE: tests/System.RoundTrip.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). Round-trip table: for every setting Bastion changes and each
#       starting state in tests/Bastion.RoundTripData.ps1, the real Apply then the real Undo (or the
#       real CVE fixes then the CVE revert) must give back the state from before, except where the
#       owner rule "we never lower security" says otherwise (firewall on, remote access off, Remote
#       Registry Disabled, risky CVE values kept secure). A second Apply must change nothing. Also the
#       Recovery network screens: remote access is never turned on, LAN groups come back only to the
#       Windows defaults. Each failure names the setting in plain words.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-ApplyHardening, Invoke-UndoHardening, Invoke-BastionCveRemediateBatch,
#        Invoke-BastionCveRevertAll, Enable-BastionFirewallGroupInbound,
#        Disable-BastionFirewallGroupInbound, Restore-SuggestionDefaults. Windows is a set of
#        in-memory fakes (services, firewall, DNS, registry, tasks, features); every write is
#        re-mocked as a recorder that changes those fakes. Nothing reaches the real PC.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
#             DNS-over-HTTPS is modelled at the Bastion function boundary (Enable-BastionDnsOverHttps
#             ForAdapter, Clear-BastionInterfaceDohEntries, Get-BastionInterfaceDohEntries), not its
#             registry layout. Service running state is not compared: Undo restores start types
#             (Print Spooler is the only service it starts again), as it says.
# Map: docs/TESTING.md ("Round-trip tests").

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    . (Join-Path $PSScriptRoot "Bastion.RoundTripData.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
    $script:AllRows = @(Get-BastionRoundTripRows)
    $script:UndoRows = @($script:AllRows | Where-Object { $_.Kind -eq "Undo" })
    $script:CveRows = @($script:AllRows | Where-Object { $_.Kind -eq "Cve" })
    $script:NotUndoneRows = @($script:AllRows | Where-Object { $_.Kind -eq "NotUndone" })
}

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    . (Join-Path $PSScriptRoot "Bastion.RoundTripData.ps1")

    # ---------------------------------------------------------------- fake Windows
    function ConvertTo-FakeRegKey([string]$Path) {
        $p = [string]$Path
        $p = $p -replace '^(?i)Registry::HKEY_LOCAL_MACHINE\\', 'HKLM:\' -replace '^(?i)Registry::HKEY_CURRENT_USER\\', 'HKCU:\'
        $p = $p -replace '^(?i)HKLM:(?!\\)', 'HKLM:\' -replace '^(?i)HKCU:(?!\\)', 'HKCU:\'
        return $p.TrimEnd('\').ToLowerInvariant()
    }
    function Get-FakeRegCallPath($Bound) {
        foreach ($n in @("LiteralPath", "Path")) {
            if ($Bound.ContainsKey($n) -and $Bound[$n]) { return [string]@($Bound[$n])[0] }
        }
        return $null
    }
    function Test-FakeRegCall($Bound) {
        $p = Get-FakeRegCallPath $Bound
        if (-not $p -or $p -notmatch '^(?i)(HKLM:|HKCU:|Registry::)') { return $false }
        $k = ConvertTo-FakeRegKey $p
        foreach ($t in $script:FakeRegTracked) { if ($t -eq $k -or $t.StartsWith($k + '\')) { return $true } }
        return $false
    }
    # Any registry path. The value write mocks take all of them, so a write to a value the table
    # does not follow is recorded as a problem (and refused), not lost in the fake.
    function Test-FakeRegPath($Bound) {
        $p = Get-FakeRegCallPath $Bound
        return [bool]($p -and $p -match '^(?i)(HKLM:|HKCU:|HKCR:|HKU:|Registry::)')
    }
    function Add-FakeProblem([string]$Text) {
        if (-not $script:FakeProblems.Contains($Text)) { [void]$script:FakeProblems.Add($Text) }
    }
    # Value writes: only the values in the table. Anything else is a problem the test reports.
    function Assert-FakeRegValueTracked($Bound, [string]$Verb) {
        $raw = Get-FakeRegCallPath $Bound
        $name = [string]@($Bound['Name'])[0]
        $vk = "$(ConvertTo-FakeRegKey $raw)|$($name.ToLowerInvariant())"
        if (-not (Test-FakeRegCall $Bound) -or -not $script:FakeRegTrackedValues.Contains($vk)) {
            Add-FakeProblem ("{0} the registry value {1}\{2}, which the round-trip table does not follow (add a row for it)" -f $Verb, $raw, $name)
            throw ("Round-trip fake: {0} {1}\{2} is not in the table." -f $Verb, $raw, $name)
        }
    }
    function Test-FakeRegKeyExists([string]$Key) {
        if ($script:FakeRegKeys.Contains($Key)) { return $true }
        foreach ($k in $script:FakeRegKeys) { if ($k.StartsWith($Key + '\')) { return $true } }
        return $false
    }
    function Add-FakeRegKey([string]$Key) {
        $parts = $Key -split '\\'
        for ($i = 1; $i -lt $parts.Count; $i++) { [void]$script:FakeRegKeys.Add(($parts[0..$i] -join '\')) }
    }

    function Get-FakeAdapterName([int]$Index) {
        foreach ($a in @($script:Base.Adapters.Keys)) { if ($script:Base.Adapters[$a].ifIndex -eq $Index) { return $a } }
        throw "No adapter with index $Index"
    }
    function Set-FakeRegValueFromMock($Bound, $Value) {
        $k = ConvertTo-FakeRegKey (Get-FakeRegCallPath $Bound)
        if (-not (Test-FakeRegKeyExists $k)) { throw "Cannot find path '$(Get-FakeRegCallPath $Bound)' because it does not exist." }
        $script:FakeReg["$k|$(([string]@($Bound['Name'])[0]).ToLowerInvariant())"] = [string][int64]$Value
    }
    function Reset-FakeWindows {
        $b = Get-BastionRoundTripBase
        $script:Base = $b
        $script:FakeServices = @{}
        foreach ($n in @($b.Services.Keys)) {
            if ($b.Services[$n].StartType -ne "(absent)") { $script:FakeServices[$n] = @{ StartType = [string]$b.Services[$n].StartType; Status = [string]$b.Services[$n].Status } }
        }
        $script:FakeRules = [System.Collections.Generic.List[object]]::new()
        foreach ($n in @($b.Rules.Keys)) {
            $r = $b.Rules[$n]
            if ($r.Enabled -eq "(absent)") { continue }
            [void]$script:FakeRules.Add([PSCustomObject]@{ Name = $n; DisplayName = $r.DisplayName; DisplayGroup = $r.Group; Direction = $r.Direction; Enabled = [string]$r.Enabled; Action = "Allow" })
        }
        $script:FakeProfiles = @{}
        foreach ($p in @($b.Profiles.Keys)) { $script:FakeProfiles[$p] = @{ Enabled = $b.Profiles[$p].Enabled; In = $b.Profiles[$p].In; Out = $b.Profiles[$p].Out } }
        $script:FakeDns = @{}; $script:FakeDoh = @{}
        foreach ($a in @($b.Adapters.Keys)) { $script:FakeDns[$a] = @() }
        $script:FakeReg = @{}
        $script:FakeRegKeys = [System.Collections.Generic.HashSet[string]]::new()
        $script:FakeRegTracked = [System.Collections.Generic.List[string]]::new()
        $script:FakeRegTrackedValues = [System.Collections.Generic.HashSet[string]]::new()
        $script:FakeProblems = [System.Collections.Generic.List[string]]::new()
        $script:FakeKnownServices = @($b.Services.Keys)
        $script:FakeKnownGroups = @(@($b.Rules.Values | ForEach-Object { $_.Group }) + @($script:RoundTripHeldGroups) | Sort-Object -Unique)
        $missing = @($b.MissingKeys | ForEach-Object { ConvertTo-FakeRegKey $_ })
        foreach ($rk in @($b.Registry.Keys)) {
            $key, $name = $rk -split '\|', 2
            $nk = ConvertTo-FakeRegKey $key
            if (-not $script:FakeRegTracked.Contains($nk)) { [void]$script:FakeRegTracked.Add($nk) }
            [void]$script:FakeRegTrackedValues.Add("$nk|$($name.ToLowerInvariant())")
            if ($missing -notcontains $nk) { Add-FakeRegKey $nk }
            if ($b.Registry[$rk].Value -ne "(absent)") { $script:FakeReg["$nk|$($name.ToLowerInvariant())"] = [string]$b.Registry[$rk].Value }
        }
        # Parents that exist on every Windows PC even when the policy keys below them do not.
        foreach ($k in @("HKLM:\SOFTWARE\Policies\Microsoft\Windows", "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers", "HKCU:\SOFTWARE\Policies\Microsoft")) { Add-FakeRegKey (ConvertTo-FakeRegKey $k) }
        $script:FakeTasks = @{}
        foreach ($t in @($b.Tasks.Keys)) { $script:FakeTasks[$t] = [string]$b.Tasks[$t] }
        $script:FakeFeatures = @{}
        foreach ($f in @($b.Features.Keys)) { $script:FakeFeatures[$f] = [string]$b.Features[$f] }
    }

    function Set-FakeValue([string]$Key, [string]$Value) {
        $kind, $rest = $Key -split ":", 2
        switch ($kind) {
            "service" {
                if ($Value -eq "(absent)") { [void]$script:FakeServices.Remove($rest) }
                else {
                    $status = if ($Value -eq "Automatic") { "Running" } else { "Stopped" }
                    $script:FakeServices[$rest] = @{ StartType = $Value; Status = $status }
                }
            }
            "rule" {
                $live = @($script:FakeRules | Where-Object { $_.Name -eq $rest })
                if ($Value -eq "(absent)") { foreach ($r in $live) { [void]$script:FakeRules.Remove($r) } }
                elseif ($live.Count -gt 0) { $live[0].Enabled = $Value }
                else {
                    $d = $script:Base.Rules[$rest]
                    [void]$script:FakeRules.Add([PSCustomObject]@{ Name = $rest; DisplayName = $d.DisplayName; DisplayGroup = $d.Group; Direction = $d.Direction; Enabled = $Value; Action = "Allow" })
                }
            }
            "profile" { $p, $f = $rest -split ":", 2; $script:FakeProfiles[$p][$f] = $Value }
            "dns" { $script:FakeDns[$rest] = $(if ($Value -eq "(automatic)") { @() } else { @($Value -split ",") }) }
            "doh" {
                $guid = Format-BastionInterfaceGuid -Raw $script:Base.Adapters[$rest].Guid
                if ($Value -eq "(none)") { [void]$script:FakeDoh.Remove($guid) }
                else {
                    $m = [ordered]@{}
                    foreach ($e in @($Value -split ";")) { $s, $t = $e -split "=", 2; $m[$s] = $t }
                    $script:FakeDoh[$guid] = $m
                }
            }
            "reg" {
                $key, $name = $rest -split '\|', 2
                $nk = ConvertTo-FakeRegKey $key
                $vk = "$nk|$($name.ToLowerInvariant())"
                if ($Value -eq "(absent)") { [void]$script:FakeReg.Remove($vk) } else { Add-FakeRegKey $nk; $script:FakeReg[$vk] = $Value }
            }
            "task" { if ($Value -eq "(absent)") { [void]$script:FakeTasks.Remove($rest) } else { $script:FakeTasks[$rest] = $Value } }
            "feature" { $script:FakeFeatures[$rest] = $Value }
            default { throw "Unknown round-trip key $Key" }
        }
    }

    function Get-FakeState {
        $s = [ordered]@{}
        foreach ($n in @($script:Base.Services.Keys)) { $s["service:$n"] = $(if ($script:FakeServices.ContainsKey($n)) { [string]$script:FakeServices[$n].StartType } else { "(absent)" }) }
        foreach ($n in @($script:Base.Rules.Keys)) {
            $live = @($script:FakeRules | Where-Object { $_.Name -eq $n })
            $s["rule:$n"] = $(if ($live.Count -gt 0) { [string]$live[0].Enabled } else { "(absent)" })
        }
        foreach ($p in @("Domain", "Private", "Public")) { foreach ($f in @("Enabled", "In", "Out")) { $s["profile:${p}:$f"] = [string]$script:FakeProfiles[$p][$f] } }
        foreach ($a in @($script:Base.Adapters.Keys)) {
            $s["dns:$a"] = $(if (@($script:FakeDns[$a]).Count -eq 0) { "(automatic)" } else { (@($script:FakeDns[$a]) -join ",") })
            $guid = Format-BastionInterfaceGuid -Raw $script:Base.Adapters[$a].Guid
            $s["doh:$a"] = $(if (-not $script:FakeDoh.ContainsKey($guid) -or $script:FakeDoh[$guid].Count -eq 0) { "(none)" } else { (@($script:FakeDoh[$guid].Keys | Sort-Object | ForEach-Object { "{0}={1}" -f $_, $script:FakeDoh[$guid][$_] }) -join ";") })
        }
        foreach ($rk in @($script:Base.Registry.Keys)) {
            $key, $name = $rk -split '\|', 2
            $vk = "$(ConvertTo-FakeRegKey $key)|$($name.ToLowerInvariant())"
            $s["reg:$rk"] = $(if ($script:FakeReg.ContainsKey($vk)) { [string]$script:FakeReg[$vk] } else { "(absent)" })
        }
        foreach ($t in @($script:Base.Tasks.Keys)) { $s["task:$t"] = $(if ($script:FakeTasks.ContainsKey($t)) { $script:FakeTasks[$t] } else { "(absent)" }) }
        foreach ($f in @($script:Base.Features.Keys)) { $s["feature:$f"] = [string]$script:FakeFeatures[$f] }
        return $s
    }

    function Get-StateDifference($Expected, $Actual) {
        $out = [System.Collections.Generic.List[string]]::new()
        foreach ($k in @($Expected.Keys)) {
            if ([string]$Expected[$k] -cne [string]$Actual[$k]) {
                [void]$out.Add(("{0}: expected {1}, found {2}" -f (Get-BastionRoundTripPlainName -Key $k -Base $script:Base), $Expected[$k], $Actual[$k]))
            }
        }
        return @($out)
    }

    function Assert-FakeNoProblem([string]$Setting, [string]$Stage) {
        if ($script:FakeProblems.Count -gt 0) {
            throw ("{0}: {1}, Bastion {2}" -f $Setting, $Stage, ($script:FakeProblems -join "; and "))
        }
    }

    function Assert-RoundTripState {
        param([string]$Setting, [string]$Stage, [string]$Why, $Expected, $Actual)
        # Untracked writes and unmodelled lookups first: they explain any difference that follows.
        Assert-FakeNoProblem -Setting $Setting -Stage $Stage
        $diff = @(Get-StateDifference -Expected $Expected -Actual $Actual)
        if ($diff.Count -gt 0) {
            throw ("{0}: {1}, these are not as expected ({2}):`n  - {3}" -f $Setting, $Stage, $Why, ($diff -join "`n  - "))
        }
    }

    # What Undo must leave: the start, with held firewall groups off (the owner rule) and the row's own expectation.
    function Get-ExpectedAfterUndo($StartState, $Row) {
        $e = [ordered]@{}
        foreach ($k in @($StartState.Keys)) { $e[$k] = $StartState[$k] }
        if (@($Row.Sections) -contains "Firewall") {
            foreach ($n in @($script:Base.Rules.Keys)) {
                $r = $script:Base.Rules[$n]
                if ($r.Direction -eq "Inbound" -and $script:RoundTripHeldGroups -contains $r.Group -and $e["rule:$n"] -eq "True") { $e["rule:$n"] = "False" }
            }
            foreach ($p in @("Domain", "Private", "Public")) {
                $e["profile:${p}:Enabled"] = "True"
                if ($e["profile:${p}:In"] -eq "Allow") { $e["profile:${p}:In"] = "Block" }
            }
        }
        foreach ($k in @($Row.AfterUndo.Keys)) { $e[$k] = [string]$Row.AfterUndo[$k] }
        return $e
    }

    function Start-RoundTripRow($Row) {
        Reset-FakeWindows
        foreach ($k in @($Row.Start.Keys)) { Set-FakeValue -Key $k -Value ([string]$Row.Start[$k]) }
        if (Test-Path -LiteralPath $script:undoFile) { Remove-Item -LiteralPath $script:undoFile -Force }
        $cve = Get-BastionCveUndoPath
        if (Test-Path -LiteralPath $cve) { Remove-Item -LiteralPath $cve -Force }
        foreach ($k in @($script:Sections.Keys)) { $script:Sections[$k] = $false }
        foreach ($s in @($Row.Sections)) { $script:Sections[$s] = $true }
        $script:DnsProviderId = "Quad9"
        $script:Shown.Clear()
    }

    function Invoke-RoundTripApply($Row) {
        if ($Row.Kind -eq "Cve") {
            Invoke-BastionCveRemediateBatch -Entries @(Get-BastionCveCatalog | Where-Object { $_.Id -eq $Row.CveId }) -NoConfirm
        } else {
            Invoke-ApplyHardening -SkipRestorePrompt
        }
    }

    function Invoke-RoundTripUndo($Row) {
        if ($Row.Kind -eq "Cve") { Invoke-BastionCveRevertAll } else { Invoke-UndoHardening }
    }

    function Assert-RoundTripAfterApply($Row, $State) {
        $exp = [ordered]@{}
        foreach ($k in @($Row.AfterApply.Keys)) { $exp[$k] = [string]$Row.AfterApply[$k] }
        Assert-RoundTripState -Setting $Row.Setting -Stage "after Apply" -Why "what Apply must set" -Expected $exp -Actual $State
    }

    # Nothing outside the fakes: every safety-net command except the recorders, and the registry
    # recorders only on the registry values this table follows.
    function Assert-RoundTripNoOtherChange {
        Assert-FakeNoProblem -Setting "This test" -Stage "at the end"
        Assert-BastionNoSystemChange -Except $script:RoundTripRecorders
        foreach ($c in @("New-ItemProperty", "Set-ItemProperty", "Remove-ItemProperty")) {
            Should -Invoke $c -Times 0 -Exactly -Scope It -ParameterFilter { -not (Test-FakeRegCall $PesterBoundParameters) } -Because "$c may only change the registry values this table follows"
        }
        Should -Invoke New-Item -Times 0 -Exactly -Scope It -ParameterFilter { -not (Test-FakeRegCall $PesterBoundParameters) -and -not (Test-BastionBoundPathsInSandbox -BoundParameters $PesterBoundParameters) } -Because "New-Item outside TestDrive and the followed registry keys is a system change"
        # 16.0.3 (P10): the CVE revert may remove an empty key it created, and only a followed key.
        Should -Invoke Remove-Item -Times 0 -Exactly -Scope It -ParameterFilter { -not (Test-FakeRegCall $PesterBoundParameters) -and -not (Test-BastionBoundPathsInSandbox -BoundParameters $PesterBoundParameters) } -Because "Remove-Item outside TestDrive and the followed registry keys is a system change"
    }

    $script:RoundTripRecorders = @("Write-EventLog", "New-EventLog", "Set-Service", "Stop-Service", "Start-Service",
        "Set-NetFirewallRule", "Set-NetFirewallProfile", "Set-DnsClientServerAddress", "Clear-DnsClientCache",
        "New-ItemProperty", "Set-ItemProperty", "Remove-ItemProperty", "New-Item", "Remove-Item", "Disable-ScheduledTask",
        "Disable-WindowsOptionalFeature")

    # ---------------------------------------------------------------- load Bastion and the net
    function Install-RoundTripFakes {
        $script:BastionRoot = $script:BastionRepoRoot
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        $script:Shown = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:Shown.Add([string]$Object) }
        Mock Clear-BastionScreen { }
        Mock Wait-ForKey { }
        Mock Start-Sleep { }
        Mock Write-EventLog { }
        Mock New-EventLog { }
        Mock Read-BastionExactYesNo { "N" }
        Mock Read-YesNo { "N" }
        Mock Read-ConfirmYes { $true }
        Mock Disable-BastionGameDvrOverlay { $true }
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-ItemProperty
        Mock Get-DnsClientDohServerAddress { $null }

        Mock Get-Service {
            $n = [string]@($Name)[0]
            if ($script:FakeKnownServices -notcontains $n) {
                Add-FakeProblem ("looked up the service '{0}', which the round-trip table does not model (add it to the fake PC)" -f $n)
                throw "Round-trip fake: service '$n' is not in the table."
            }
            if (-not $script:FakeServices.ContainsKey($n)) { throw "Cannot find any service with service name '$n'." }
            [PSCustomObject]@{ Name = $n; Status = $script:FakeServices[$n].Status; StartType = $script:FakeServices[$n].StartType }
        }
        Mock Set-Service {
            $n = [string]@($Name)[0]
            if ($script:FakeKnownServices -notcontains $n) {
                Add-FakeProblem ("changed the service '{0}', which the round-trip table does not model" -f $n)
                throw "Round-trip fake: service '$n' is not in the table."
            }
            if (-not $script:FakeServices.ContainsKey($n)) { throw "Cannot find any service with service name '$n'." }
            if ($PesterBoundParameters.ContainsKey("StartupType")) { $script:FakeServices[$n].StartType = [string]$StartupType }
        }
        Mock Stop-Service { $n = [string]@($Name)[0]; if ($script:FakeServices.ContainsKey($n)) { $script:FakeServices[$n].Status = "Stopped" } }
        Mock Start-Service { $n = [string]@($Name)[0]; if ($script:FakeServices.ContainsKey($n)) { $script:FakeServices[$n].Status = "Running" } }

        Mock Get-NetFirewallRule {
            $g = [string]@($DisplayGroup)[0]
            if ($script:FakeKnownGroups -notcontains $g) {
                Add-FakeProblem ("looked up the firewall group '{0}', which the round-trip table does not model (add its rules to the fake PC)" -f $g)
                throw "Round-trip fake: firewall group '$g' is not in the table."
            }
            @($script:FakeRules | Where-Object { $_.DisplayGroup -eq $g })
        }
        Mock Set-NetFirewallRule { foreach ($r in @($InputObject)) { if ($r) { $r.Enabled = [string]$Enabled } } }
        Mock Get-BastionFirewallDefaultRuleText {
            $m = @{}
            foreach ($n in @($script:Base.Rules.Keys)) {
                $r = $script:Base.Rules[$n]
                $dir = if ($r.Direction -eq "Inbound") { "In" } else { "Out" }
                $active = if ($r.Enabled -eq "True") { "TRUE" } else { "FALSE" }
                $m[$n] = "v2.33|Action=Allow|Active=$active|Dir=$dir|Protocol=17|"
            }
            $m
        }
        Mock Get-NetFirewallProfile {
            foreach ($n in @("Domain", "Private", "Public")) {
                $p = $script:FakeProfiles[$n]
                [PSCustomObject]@{ Name = $n; Enabled = $p.Enabled; DefaultInboundAction = $p.In; DefaultOutboundAction = $p.Out }
            }
        }
        Mock Set-NetFirewallProfile {
            foreach ($n in @(@($PesterBoundParameters["Name"]) + @($PesterBoundParameters["Profile"]) | Where-Object { $_ })) {
                $p = $script:FakeProfiles[[string]$n]
                if ($PesterBoundParameters.ContainsKey("Enabled")) { $p.Enabled = [string]$Enabled }
                if ($PesterBoundParameters.ContainsKey("DefaultInboundAction")) { $p.In = [string]$DefaultInboundAction }
                if ($PesterBoundParameters.ContainsKey("DefaultOutboundAction")) { $p.Out = [string]$DefaultOutboundAction }
            }
        }

        Mock Get-NetAdapter {
            foreach ($a in @($script:Base.Adapters.Keys)) {
                $d = $script:Base.Adapters[$a]
                [PSCustomObject]@{ Name = $a; Status = "Up"; InterfaceDescription = $d.Description; ifIndex = $d.ifIndex; InterfaceGuid = $d.Guid }
            }
        }
        Mock Get-DnsClientServerAddress {
            $i = [int](@($InterfaceIndex)[0])
            [PSCustomObject]@{ InterfaceIndex = $i; ServerAddresses = @($script:FakeDns[(Get-FakeAdapterName $i)]) }
        }
        Mock Set-DnsClientServerAddress {
            $a = Get-FakeAdapterName ([int](@($InterfaceIndex)[0]))
            if ($ResetServerAddresses) { $script:FakeDns[$a] = @() } else { $script:FakeDns[$a] = @($ServerAddresses | ForEach-Object { [string]$_ }) }
        }
        Mock Clear-DnsClientCache { }
        Mock Get-BastionInterfaceDohEntries {
            $g = Format-BastionInterfaceGuid -Raw $InterfaceGuid
            if (-not $g -or -not $script:FakeDoh.ContainsKey($g)) { return @() }
            @($script:FakeDoh[$g].Keys | ForEach-Object {
                    $t, $f = ([string]$script:FakeDoh[$g][$_]) -split "#", 2
                    [ordered]@{ Server = [string]$_; DohTemplate = $t; DohFlags = [int]$f }
                })
        }
        # The same contract as the real function (snapshot entries first, then known templates for
        # the servers, then drop entries for servers no longer configured), on the fake.
        Mock Enable-BastionDnsOverHttpsForAdapter {
            $g = Format-BastionInterfaceGuid -Raw $InterfaceGuid
            if (-not $g) { return 0 }
            $cur = if ($script:FakeDoh.ContainsKey($g)) { $script:FakeDoh[$g] } else { [ordered]@{} }
            $want = @{}; $n = 0
            foreach ($e in @($DohEntries)) {
                if (-not $e) { continue }
                $srv = [string]$e.Server; $tpl = [string]$e.DohTemplate
                if ([string]::IsNullOrWhiteSpace($srv) -or [string]::IsNullOrWhiteSpace($tpl)) { continue }
                $flags = 17
                try { if ($null -ne $e.DohFlags -and [int]$e.DohFlags -gt 0) { $flags = [int]$e.DohFlags } } catch { $flags = 17 }
                $cur[$srv] = "$tpl#$flags"; $want[$srv] = $true; $n++
            }
            foreach ($s in @($Servers)) {
                $ip = [string]$s
                if ([string]::IsNullOrWhiteSpace($ip) -or $want.ContainsKey($ip)) { continue }
                $tpl = Get-BastionDnsKnownDohTemplate -Server $ip
                if (-not $tpl) { continue }
                $cur[$ip] = "$tpl#17"; $want[$ip] = $true; $n++
            }
            foreach ($k in @($cur.Keys)) { if (-not $want.ContainsKey($k) -and @($Servers) -notcontains $k) { $cur.Remove($k) } }
            $script:FakeDoh[$g] = $cur
            return $n
        }
        Mock Clear-BastionInterfaceDohEntries { $g = Format-BastionInterfaceGuid -Raw $InterfaceGuid; if ($g) { [void]$script:FakeDoh.Remove($g) } }

        # Registry: only the keys this table follows; everything else keeps the read-only passthrough.
        Mock Test-Path { Test-FakeRegKeyExists (ConvertTo-FakeRegKey (Get-FakeRegCallPath $PesterBoundParameters)) } -ParameterFilter { Test-FakeRegCall $PesterBoundParameters }
        Mock Get-ItemProperty {
            $k = ConvertTo-FakeRegKey (Get-FakeRegCallPath $PesterBoundParameters)
            if (-not (Test-FakeRegKeyExists $k)) { return $null }
            $props = [ordered]@{}
            foreach ($vk in @($script:FakeReg.Keys)) {
                $kk, $nn = $vk -split '\|', 2
                if ($kk -ne $k) { continue }
                $orig = $nn
                foreach ($rk in @($script:Base.Registry.Keys)) { $bk, $bn = $rk -split '\|', 2; if ((ConvertTo-FakeRegKey $bk) -eq $k -and $bn.ToLowerInvariant() -eq $nn) { $orig = $bn } }
                $props[$orig] = [int64]$script:FakeReg[$vk]
            }
            if ($PesterBoundParameters.ContainsKey("Name")) {
                $want = [string]@($Name)[0]
                $hit = @($props.Keys | Where-Object { $_ -ieq $want })
                if ($hit.Count -eq 0) { return $null }
                return [PSCustomObject]@{ $want = $props[$hit[0]] }
            }
            return [PSCustomObject]$props
        } -ParameterFilter { Test-FakeRegCall $PesterBoundParameters }
        Mock New-Item {
            Add-FakeRegKey (ConvertTo-FakeRegKey (Get-FakeRegCallPath $PesterBoundParameters))
            [PSCustomObject]@{ PSPath = (Get-FakeRegCallPath $PesterBoundParameters) }
        } -ParameterFilter { Test-FakeRegCall $PesterBoundParameters }
        # 16.0.3 (P10): the CVE revert reads a key it created and removes it when empty (never recursive).
        # Pester 6 does not fall through to the real command, so other Get-Item calls (the data folder
        # checks) need the read-only passthrough first.
        Add-BastionPassthroughMock -CommandName Get-Item
        Mock Get-Item {
            $k = ConvertTo-FakeRegKey (Get-FakeRegCallPath $PesterBoundParameters)
            if (-not (Test-FakeRegKeyExists $k)) { throw "Cannot find path '$k' because it does not exist." }
            $vals = @($script:FakeReg.Keys | Where-Object { ($_ -split '\|', 2)[0] -eq $k }).Count
            $subs = @($script:FakeRegKeys | Where-Object { $_.StartsWith($k + '\') -and ($_.Substring($k.Length + 1) -notmatch '\\') }).Count
            [PSCustomObject]@{ ValueCount = $vals; SubKeyCount = $subs }
        } -ParameterFilter { Test-FakeRegCall $PesterBoundParameters }
        Mock Remove-Item {
            $k = ConvertTo-FakeRegKey (Get-FakeRegCallPath $PesterBoundParameters)
            if ($Recurse) { Add-FakeProblem "a registry key was removed with -Recurse: $k" }
            if (@($script:FakeReg.Keys | Where-Object { ($_ -split '\|', 2)[0] -eq $k }).Count -gt 0) { Add-FakeProblem "a registry key with values was removed: $k" }
            [void]$script:FakeRegKeys.Remove($k)
        } -ParameterFilter { Test-FakeRegCall $PesterBoundParameters }
        Mock New-ItemProperty { Assert-FakeRegValueTracked $PesterBoundParameters "wrote"; Set-FakeRegValueFromMock $PesterBoundParameters $Value } -ParameterFilter { Test-FakeRegPath $PesterBoundParameters }
        Mock Set-ItemProperty { Assert-FakeRegValueTracked $PesterBoundParameters "wrote"; Set-FakeRegValueFromMock $PesterBoundParameters $Value } -ParameterFilter { Test-FakeRegPath $PesterBoundParameters }
        Mock Remove-ItemProperty {
            Assert-FakeRegValueTracked $PesterBoundParameters "removed"
            $k = ConvertTo-FakeRegKey (Get-FakeRegCallPath $PesterBoundParameters)
            $vk = "$k|$(([string]@($Name)[0]).ToLowerInvariant())"
            if (-not $script:FakeReg.ContainsKey($vk)) { throw "Property $Name does not exist at path $(Get-FakeRegCallPath $PesterBoundParameters)." }
            [void]$script:FakeReg.Remove($vk)
        } -ParameterFilter { Test-FakeRegPath $PesterBoundParameters }

        Mock Get-ScheduledTask {
            $full = ("{0}\{1}" -f ([string]$TaskPath).TrimEnd('\'), [string]$TaskName)
            if (-not $script:FakeTasks.ContainsKey($full)) { return $null }
            [PSCustomObject]@{ TaskName = [string]$TaskName; TaskPath = [string]$TaskPath; State = $script:FakeTasks[$full] }
        }
        Mock Disable-ScheduledTask {
            foreach ($t in @($InputObject)) {
                $full = ("{0}\{1}" -f ([string]$t.TaskPath).TrimEnd('\'), [string]$t.TaskName)
                if ($script:FakeTasks.ContainsKey($full)) { $script:FakeTasks[$full] = "Disabled" }
            }
        }
        Mock Get-WindowsOptionalFeature {
            $f = [string]$FeatureName
            if (-not $script:FakeFeatures.ContainsKey($f)) { return $null }
            [PSCustomObject]@{ FeatureName = $f; State = $script:FakeFeatures[$f] }
        }
        Mock Disable-WindowsOptionalFeature { $script:FakeFeatures[[string]$FeatureName] = "Disabled" }
    }
}

Describe "Round trip: Undo gives back the state from before Apply" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-RoundTripFakes
    }
    AfterAll { Remove-BastionTestSafetyNetStubs }

    It "<Setting>: Apply, then Undo" -ForEach $script:UndoRows {
        Start-RoundTripRow $_
        $before = Get-FakeState
        Invoke-RoundTripApply $_
        Assert-RoundTripAfterApply $_ (Get-FakeState)
        Invoke-RoundTripUndo $_
        Assert-RoundTripState -Setting $Setting -Stage "after Apply then Undo" -Why $Why -Expected (Get-ExpectedAfterUndo $before $_) -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }

    It "<Setting>: Apply twice changes nothing the second time, and Undo still gives back the state from before the first Apply" -ForEach $script:UndoRows {
        Start-RoundTripRow $_
        $before = Get-FakeState
        Invoke-RoundTripApply $_
        $once = Get-FakeState
        Invoke-RoundTripApply $_
        Assert-RoundTripState -Setting $Setting -Stage "after a second Apply" -Why "a second Apply must change nothing" -Expected $once -Actual (Get-FakeState)
        Invoke-RoundTripUndo $_
        Assert-RoundTripState -Setting $Setting -Stage "after Apply twice then Undo" -Why $Why -Expected (Get-ExpectedAfterUndo $before $_) -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }
}

Describe "Round trip: the CVE revert gives back the state from before the CVE fixes" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-RoundTripFakes
    }
    AfterAll { Remove-BastionTestSafetyNetStubs }

    It "<Setting>: fix, then revert" -ForEach $script:CveRows {
        Start-RoundTripRow $_
        $before = Get-FakeState
        Invoke-RoundTripApply $_
        Assert-RoundTripAfterApply $_ (Get-FakeState)
        Invoke-RoundTripUndo $_
        Assert-RoundTripState -Setting $Setting -Stage "after the fix then the revert" -Why $Why -Expected (Get-ExpectedAfterUndo $before $_) -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }

    It "<Setting>: fixing twice changes nothing the second time, and the revert still gives back the state from before the first fix" -ForEach $script:CveRows {
        Start-RoundTripRow $_
        $before = Get-FakeState
        Invoke-RoundTripApply $_
        $once = Get-FakeState
        Invoke-RoundTripApply $_
        Assert-RoundTripState -Setting $Setting -Stage "after a second fix" -Why "a second fix must change nothing" -Expected $once -Actual (Get-FakeState)
        Invoke-RoundTripUndo $_
        Assert-RoundTripState -Setting $Setting -Stage "after fixing twice then the revert" -Why $Why -Expected (Get-ExpectedAfterUndo $before $_) -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }
}

Describe "Settings Undo does not reverse: Apply twice, and Undo leaves them alone" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-RoundTripFakes
    }
    AfterAll { Remove-BastionTestSafetyNetStubs }

    It "<Setting>: Apply sets it, a second Apply changes nothing, Undo leaves it" -ForEach $script:NotUndoneRows {
        Start-RoundTripRow $_
        Invoke-RoundTripApply $_
        $once = Get-FakeState
        Assert-RoundTripAfterApply $_ $once
        Invoke-RoundTripApply $_
        Assert-RoundTripState -Setting $Setting -Stage "after a second Apply" -Why "a second Apply must change nothing" -Expected $once -Actual (Get-FakeState)
        Invoke-RoundTripUndo $_
        Assert-RoundTripState -Setting $Setting -Stage "after Undo" -Why $Why -Expected $once -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }

    It "Recovery 'restore suggestions' after Apply gives back the Windows defaults for every suggestion setting" {
        Start-RoundTripRow @{ Start = @{}; Sections = @("Suggestions") }
        $before = Get-FakeState
        Invoke-ApplyHardening -SkipRestorePrompt
        Restore-SuggestionDefaults
        Assert-RoundTripState -Setting "Widgets, News and suggestions" -Stage "after Apply then Recovery restore" -Why "Recovery restores the Windows defaults" -Expected $before -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }
}

Describe "Recovery network screens never open remote access and come back only to the Windows defaults" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-RoundTripFakes
    }
    AfterAll { Remove-BastionTestSafetyNetStubs }

    It "Recovery will not turn on the '<_>' rules itself, even after Apply turned them off" -ForEach @("Remote Desktop", "Remote Assistance", "Windows Remote Management") {
        $g = $_
        $start = @{}
        foreach ($n in @($script:Base.Rules.Keys)) { if ($script:Base.Rules[$n].Group -eq $g -and $script:Base.Rules[$n].Direction -eq "Inbound") { $start["rule:$n"] = "True" } }
        Start-RoundTripRow @{ Start = $start; Sections = @() }
        [void](Disable-BastionFirewallGroupInbound -DisplayGroup $g)
        $locked = Get-FakeState
        (Enable-BastionFirewallGroupInbound -DisplayGroup $g) | Should -BeFalse
        (Enable-BastionFirewallGroupInbound -DisplayGroup $g -WindowsDefaultOnly) | Should -BeFalse
        Assert-RoundTripState -Setting "Firewall group '$g'" -Stage "after Recovery was asked to turn it on" -Why "Bastion never turns remote access on itself; Windows' own setting does" -Expected $locked -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }

    It "Recovery lock then open of '<_>' gives back exactly the Windows defaults, starting from <Start>" -ForEach @(
        @{ Group = "Network Discovery"; Start = "the Windows defaults" }
        @{ Group = "Network Discovery"; Start = "every incoming rule on" }
        @{ Group = "mDNS"; Start = "the Windows defaults" }
        @{ Group = "File and Printer Sharing"; Start = "every incoming rule on" }
    ) {
        $g = $Group
        $set = @{}
        if ($Start -eq "every incoming rule on") {
            foreach ($n in @($script:Base.Rules.Keys)) { if ($script:Base.Rules[$n].Group -eq $g -and $script:Base.Rules[$n].Direction -eq "Inbound") { $set["rule:$n"] = "True" } }
        }
        Start-RoundTripRow @{ Start = $set; Sections = @() }
        Reset-FakeWindows
        $windowsDefaults = Get-FakeState
        foreach ($k in @($set.Keys)) { Set-FakeValue -Key $k -Value $set[$k] }
        [void](Disable-BastionFirewallGroupInbound -DisplayGroup $g)
        [void](Enable-BastionFirewallGroupInbound -DisplayGroup $g -WindowsDefaultOnly)
        Assert-RoundTripState -Setting "Firewall group '$g' (Recovery > Network > LAN)" -Stage "after lock then open" -Why "Recovery turns on only the rules Windows itself turns on, never more" -Expected $windowsDefaults -Actual (Get-FakeState)
        Assert-RoundTripNoOtherChange
    }
}

Describe "The round-trip table covers every setting Bastion changes" {
    BeforeAll {
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        $script:Rows = @(Get-BastionRoundTripRows)
        $script:RowKeys = @($script:Rows | ForEach-Object { @($_.Start.Keys) + @($_.AfterApply.Keys) + @($_.AfterUndo.Keys) } | Sort-Object -Unique)
    }
    AfterAll { Remove-BastionTestSafetyNetStubs }

    It "every Apply section has a coverage entry (a new section must be added to the table)" {
        @($script:DefaultSections.Keys | Sort-Object) | Should -Be @($script:RoundTripSectionCoverage.Keys | Sort-Object)
    }

    It "every service Bastion turns off has rows" {
        foreach ($s in @($script:HighRiskServiceList) + @($script:XboxServiceList)) {
            $script:RowKeys | Should -Contain "service:$s" -Because "service $s is changed by Apply"
        }
    }

    It "every firewall group Bastion turns off has rows, and the held groups match the product's list" {
        $groups = @((Get-BastionRoundTripBase).Rules.Values | ForEach-Object { $_.Group } | Sort-Object -Unique)
        foreach ($g in $script:FirewallGroups) { $groups | Should -Contain $g -Because "firewall group '$g' is changed by Apply" }
        @($script:BastionUndoHeldFirewallGroups | Sort-Object) | Should -Be @($script:RoundTripHeldGroups | Sort-Object) -Because "a change to which groups Undo keeps off must be a deliberate change to this table"
    }

    It "every scheduled task and suggestion value Bastion changes has rows" {
        foreach ($t in $script:BastionScheduledTaskPaths) { $script:RowKeys | Should -Contain "task:$t" }
        foreach ($i in $script:SuggestionRegistry) { $script:RowKeys | Should -Contain ("reg:{0}|{1}" -f $i.Path, $i.Name) }
    }

    It "every registry value a CVE fix writes has rows (found in the source, not listed by hand)" {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:BastionSrcDir "Bastion.Cve.ps1"), [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq "Invoke-BastionCveRegFix" }, $true))
        $calls.Count | Should -BeGreaterThan 0
        $cveNames = @($script:Rows | Where-Object { $_.Kind -eq "Cve" } | ForEach-Object { @($_.Start.Keys) } | Sort-Object -Unique | ForEach-Object { ($_ -split '\|')[-1] })
        foreach ($c in $calls) {
            $name = $null
            for ($i = 0; $i -lt $c.CommandElements.Count - 1; $i++) {
                $e = $c.CommandElements[$i]
                if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and $e.ParameterName -eq "Name") { $name = $c.CommandElements[$i + 1].Extent.Text.Trim('"') }
            }
            $cveNames | Should -Contain $name -Because "CVE fix value $name is written by Invoke-BastionCveRegFix"
        }
        @($cveNames).Count | Should -Be $calls.Count -Because "one row group per registry value a CVE fix writes"
    }

    It "every CVE catalog entry has rows or is listed as not covered, with a reason" {
        $covered = @($script:Rows | Where-Object { $_.Kind -eq "Cve" } | ForEach-Object { [string]$_.CveId } | Sort-Object -Unique)
        foreach ($c in @(Get-BastionCveCatalog)) {
            $id = [string]$c.Id
            (($covered -contains $id) -or $script:RoundTripCveNotCovered.Contains($id)) | Should -BeTrue -Because "CVE catalog entry $id needs round-trip rows, or a reason in `$script:RoundTripCveNotCovered"
            (($covered -contains $id) -and $script:RoundTripCveNotCovered.Contains($id)) | Should -BeFalse -Because "$id cannot be both covered and not covered"
        }
        foreach ($k in @($script:RoundTripCveNotCovered.Keys)) {
            @(Get-BastionCveCatalog | ForEach-Object { [string]$_.Id }) | Should -Contain $k -Because "the not-covered list names only real catalog entries"
            [string]::IsNullOrWhiteSpace([string]$script:RoundTripCveNotCovered[$k]) | Should -BeFalse
        }
    }

    It "the CVE fixes write registry values only through the recorded helpers (found in the source)" {
        # Registry writes in Bastion.Cve.ps1 may only sit in Set-BastionRegDword and Restore-BastionRegDword
        # (the values the rows follow), and Set-BastionRegDword may only be called by Invoke-BastionCveRegFix.
        # The one other change, the Follina ms-msdt removal, is listed as not covered.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:BastionSrcDir "Bastion.Cve.ps1"), [ref]$null, [ref]$null)
        @(Find-BastionCveUnrecordedRegistryWrite -Ast $ast) | Should -BeNullOrEmpty -Because "a CVE fix that changes Windows another way needs round-trip rows or a not-covered reason"
    }

    It "16.0.3: the source check also finds registry writes through reg.exe and .NET (<What>)" -ForEach @(
        @{ What = "reg.exe add"; Code = 'function Invoke-X { & reg.exe add "HKLM\SOFTWARE\X" /v Y /t REG_DWORD /d 1 /f }' }
        @{ What = "reg delete"; Code = 'function Invoke-X { reg delete "HKLM\SOFTWARE\X" /f }' }
        @{ What = "reg.exe import through Start-Process"; Code = 'function Invoke-X { Start-Process -FilePath "reg.exe" -ArgumentList @("import", $f) -Wait }' }
        @{ What = "Registry SetValue (static)"; Code = 'function Invoke-X { [Microsoft.Win32.Registry]::SetValue("HKEY_LOCAL_MACHINE\SOFTWARE\X", "Y", 1) }' }
        @{ What = "RegistryKey SetValue"; Code = 'function Invoke-X { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\X", $true); $k.SetValue("Y", 1) }' }
        @{ What = "RegistryKey DeleteValue"; Code = 'function Invoke-X { $k.DeleteValue("Y") }' }
        @{ What = "RegistryKey CreateSubKey"; Code = 'function Invoke-X { $k.CreateSubKey("Z") | Out-Null }' }
        @{ What = "RegistryKey DeleteSubKeyTree"; Code = 'function Invoke-X { $k.DeleteSubKeyTree("Z") }' }
    ) {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$null, [ref]$null)
        @(Find-BastionCveUnrecordedRegistryWrite -Ast $ast).Count | Should -BeGreaterThan 0 -Because "$What changes the registry outside the recorded helpers"
    }

    It "16.0.3: the source check does not flag reading the registry (reg.exe export, Get-ItemProperty, OpenSubKey read only)" {
        $code = 'function Invoke-X { & reg.exe export "HKCR\ms-msdt" $bak /y; Get-ItemProperty -LiteralPath $p; $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\X"); $k.GetValue("Y") }'
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$null)
        @(Find-BastionCveUnrecordedRegistryWrite -Ast $ast) | Should -BeNullOrEmpty
    }

    It "every row names its setting in plain words and says why" {
        foreach ($r in $script:Rows) {
            [string]::IsNullOrWhiteSpace($r.Setting) | Should -BeFalse
            [string]::IsNullOrWhiteSpace($r.Why) | Should -BeFalse -Because $r.Setting
        }
    }
}
