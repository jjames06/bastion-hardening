# CODEMAP FILE: tests/mutations/KnownBadPatches.psd1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Data only. Deliberate bugs ("known bad patches") for tools/Invoke-BastionMutationCheck.ps1.
#       Each one is applied alone to a throwaway copy of the repository, and the Pester suite must
#       then fail. Find must match the file exactly once; Tests lists the test files expected to
#       catch it (the whole suite is run when those pass); FullName optionally names the tests to
#       try first, as Pester lists them before data expansion (Describe.It, templates such as <Setting>
#       unexpanded); a filter that selects no test makes the patch broken. NeedsSystem: only the System
#       tests (CI only) can catch it.
# Invariants: Never applied to the real repository. When the code a patch targets changes, update
#             Find (the check reports "broken" until then, never "caught").
# Map: docs/TESTING.md ("Known bad patches").
@{
    Patches = @(
        @{
            Id = "apply-writes-untracked-value"
            What = "Apply also writes a registry value the round-trip table does not follow (Remote Desktop: AllowRemoteRPC)"
            File = "src/Bastion.Apply.ps1"
            Find = 'Set-ItemProperty -Path $path -Name fDenyTSConnections -Value 1 -Type DWord -Force -ErrorAction Stop'
            Replace = 'Set-ItemProperty -Path $path -Name fDenyTSConnections -Value 1 -Type DWord -Force -ErrorAction Stop; Set-ItemProperty -Path $path -Name AllowRemoteRPC -Value 1 -Type DWord -Force -ErrorAction Stop'
            FullName = @("Round trip: Undo gives back the state from before Apply.<Setting>: Apply, then Undo")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "undo-skips-a-service"
            What = "Undo skips one service (Server, file sharing) and never puts it back"
            File = "src/Bastion.Recovery.ps1"
            Find = '            if ($name -eq "Spooler") { $spoolerRecorded = $true }'
            Replace = "            if (`$name -eq `"Spooler`") { `$spoolerRecorded = `$true }`n            if (`$name -eq `"LanmanServer`") { continue }"
            FullName = @("Round trip: Undo gives back the state from before Apply.<Setting>: Apply, then Undo")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "service-merge-later-wins"
            What = "A second Apply replaces the service start types recorded by the first Apply"
            File = "src/Bastion.Config.ps1"
            Find = '    foreach ($e in @(@($Earlier) + @($Later))) {'
            Replace = '    foreach ($e in @(@($Later) + @($Earlier))) {'
            Tests = @("Undo.Tests.ps1")
        }
        @{
            Id = "apply-allows-inbound"
            What = "Apply writes the wrong value: incoming connections allowed by default instead of blocked"
            File = "src/Bastion.Apply.ps1"
            Find = '-DefaultInboundAction Block -DefaultOutboundAction Allow -Confirm:$false -ErrorAction Stop'
            Replace = '-DefaultInboundAction Allow -DefaultOutboundAction Allow -Confirm:$false -ErrorAction Stop'
            FullName = @("Round trip: Undo gives back the state from before Apply.<Setting>: Apply, then Undo")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "apply-rdp-writes-on"
            What = "Apply writes the wrong value: the Remote Desktop lock turns Remote Desktop on (0)"
            File = "src/Bastion.Apply.ps1"
            Find = 'Set-ItemProperty -Path $path -Name fDenyTSConnections -Value 1 -Type DWord -Force -ErrorAction Stop'
            Replace = 'Set-ItemProperty -Path $path -Name fDenyTSConnections -Value 0 -Type DWord -Force -ErrorAction Stop'
            FullName = @("Round trip: Undo gives back the state from before Apply.<Setting>: Apply, then Undo")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "apply-turns-off-outbound"
            What = "Apply also turns off outgoing firewall rules (and Undo then never turns them back on)"
            File = "src/Bastion.Apply.ps1"
            Find = '                        $_.Direction -eq "Inbound" -and ('
            Replace = '                        $true -and ('
            FullName = @("Round trip: Undo gives back the state from before Apply.<Setting>: Apply, then Undo")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "undo-leaves-firewall-off"
            What = "Undo puts the firewall back off when it was off before Apply"
            File = "src/Bastion.Recovery.ps1"
            Find = 'return @{ Name = $name; Enabled = "True"; DefaultInboundAction = $inSafe;'
            Replace = 'return @{ Name = $name; Enabled = [string]$Prior.Enabled; DefaultInboundAction = $inSafe;'
            Tests = @("NeverLower.Tests.ps1")
        }
        @{
            Id = "undo-opens-remote-access"
            What = "Undo turns the remote access and file sharing firewall rules back on"
            File = "src/Bastion.Recovery.ps1"
            Find = '    foreach ($g in $script:BastionUndoHeldFirewallGroups) {'
            Replace = '    foreach ($g in @()) {'
            Tests = @("NeverLower.Tests.ps1")
        }
        @{
            Id = "undo-turns-rdp-on"
            What = "Undo turns Remote Desktop back on when it was on before Apply"
            File = "src/Bastion.Recovery.ps1"
            Find = '    return @{ Deny = 1; StartType = $start;'
            Replace = '    return @{ Deny = $(if ($deny -eq "0") { 0 } else { 1 }); StartType = $start;'
            Tests = @("NeverLower.Tests.ps1")
        }
        @{
            Id = "remote-registry-floor-removed"
            What = "Undo sets Remote Registry back to Manual or Automatic (weaker than the Windows default)"
            File = "src/Bastion.Recovery.ps1"
            Find = '        if ($known -eq "RemoteRegistry" -and $rec -ne "Disabled") {'
            Replace = '        if ($false) {'
            Tests = @("NeverLower.Tests.ps1")
        }
        @{
            Id = "recovery-opens-remote-access"
            What = "Recovery turns on the Remote Desktop, Remote Assistance and WinRM rules itself"
            File = "src/Bastion.Recovery.ps1"
            Find = '    foreach ($rg in @($script:RemoteAccessFirewallGroups)) {'
            Replace = '    foreach ($rg in @()) {'
            FullName = @("Recovery network screens*")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "cve-revert-leaves-new-value"
            What = "The CVE revert does not remove a value that was not set before the fix"
            File = "src/Bastion.Cve.ps1"
            Find = '                    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop'
            Replace = '                    $null = $Name'
            FullName = @("Round trip: the CVE revert gives back the state from before the CVE fixes.<Setting>: fix, then revert")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "cve-fix-writes-outside-helper"
            What = "A CVE fix writes a registry value directly, without the recorded helper (so nothing can revert it)"
            File = "src/Bastion.Cve.ps1"
            Find = '                Write-Status "SMB1Protocol disable requested (reboot may be needed)." "Applied"'
            Replace = "                Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name SMB1 -Value 0 -ErrorAction SilentlyContinue`n                Write-Status `"SMB1Protocol disable requested (reboot may be needed).`" `"Applied`""
            FullName = @("*CVE fixes write registry values only through the recorded helpers*")
            Tests = @("System.RoundTrip.Tests.ps1")
        }
        @{
            Id = "cve-wdigest-back-on"
            What = "The CVE revert turns WDigest sign-in caching back on"
            File = "src/Bastion.Cve.ps1"
            Find = 'return @{ Action = "Set"; Value = 0; Kept = ("WDigest sign-in caching was on before;'
            Replace = 'return @{ Action = "Set"; Value = $p; Kept = ("WDigest sign-in caching was on before;'
            Tests = @("NeverLower.Tests.ps1")
        }
        @{
            Id = "cve-fix-ignores-failed-save"
            What = "A CVE fix changes the value even when its undo record could not be saved"
            File = "src/Bastion.Cve.ps1"
            Find = "    if (-not (Save-BastionCveUndo -Batch @(`$item))) {`n        Write-Status (`"{0}: {1}\{2} was NOT changed"
            Replace = "    if (`$false) {`n        Write-Status (`"{0}: {1}\{2} was NOT changed"
            Tests = @("System.UndoMerge.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "dns-restore-drops-doh"
            What = "Undo puts the DNS servers back but forgets their DNS-over-HTTPS settings"
            File = "src/Bastion.Dns.ps1"
            Find = '                $dohN = Enable-BastionDnsOverHttpsForAdapter -InterfaceGuid $matchGuid -Servers $servers -DohEntries $dohEntries'
            Replace = '                $dohN = Enable-BastionDnsOverHttpsForAdapter -InterfaceGuid $matchGuid -Servers $servers'
            FullName = @("Round trip: Undo gives back the state from before Apply.<Setting>: Apply, then Undo")
            Tests = @("System.RoundTrip.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "dns-merge-later-wins"
            What = "A second Apply replaces the DNS servers recorded by the first Apply"
            File = "src/Bastion.Config.ps1"
            Find = '    foreach ($snap in @($Earlier, $Later)) {'
            Replace = '    foreach ($snap in @($Later, $Earlier)) {'
            Tests = @("Undo.Tests.ps1")
        }
        @{
            Id = "dry-run-writes"
            What = "Dry Run changes something (turns off Print Spooler)"
            File = "src/Bastion.Apply.ps1"
            Find = '    if (-not $script:Sections["SMBv1"]) { Show-DryItem "SMBv1" "Skipped" "Section disabled" }'
            Replace = "    try { Set-Service -Name Spooler -StartupType Disabled -ErrorAction Stop } catch { `$null = `$_ }`n    if (-not `$script:Sections[`"SMBv1`"]) { Show-DryItem `"SMBv1`" `"Skipped`" `"Section disabled`" }"
            Tests = @("System.DryRun.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "short-name-install-folder-allowed"
            What = "The guard that refuses install folders typed as 8.3 short names (such as C:\PROGRA~1) is removed"
            File = "src/Bastion.Programs.ps1"
            Find = "        if (`$seg -match '~\d') {"
            Replace = '        if ($false) {'
            Tests = @("Validators.Tests.ps1")
        }
        @{
            Id = "integrity-check-skipped"
            What = "The integrity check no longer compares file hashes (a changed file would start)"
            File = "Bastion-Hardening.ps1"
            Find = '        if ($actual -ne $hash) {'
            Replace = '        if ($false) {'
            Tests = @("Manifest.Tests.ps1")
        }
        @{
            Id = "http-links-accepted"
            What = "Links that are not https are opened"
            File = "src/Bastion.Core.ps1"
            Find = '    if ($uri.Scheme -ne [System.Uri]::UriSchemeHttps) { return $null }'
            Replace = '    if ($uri.Scheme -notin @("http", "https")) { return $null }'
            Tests = @("Core.Tests.ps1")
        }
        @{
            Id = "undo-data-not-encrypted"
            What = "Undo secrets (DNS, Remote Desktop, CVE values) are stored without DPAPI encryption"
            File = "src/Bastion.Config.ps1"
            Find = '        return [Convert]::ToBase64String($prot)'
            Replace = '        return [Convert]::ToBase64String($bytes)'
            Tests = @("Config.Tests.ps1")
        }
        @{
            Id = "undo-doh-fallback-allowed-dnsclient"
            What = "Undo registers a known encrypted DNS server with falling back to plain DNS allowed (DnsClient list)"
            File = "src/Bastion.Dns.ps1"
            Find = '-AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction Stop'
            Replace = '-AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction Stop'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "undo-doh-fallback-allowed-netsh"
            What = "Undo tells netsh to allow falling back to plain DNS for a known encrypted DNS server"
            File = "src/Bastion.Dns.ps1"
            Find = 'dns set encryption "server=$ip" "dohtemplate=$DohTemplate" autoupgrade=yes udpfallback=no'
            Replace = 'dns set encryption "server=$ip" "dohtemplate=$DohTemplate" autoupgrade=yes udpfallback=yes'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "undo-doh-flags-with-fallback"
            What = "The adapter's encrypted DNS key is written with the plain DNS fallback bit (21 instead of 17)"
            File = "src/Bastion.Init.ps1"
            Find = '$script:BastionDnsDohInterfaceFlags = 17'
            Replace = '$script:BastionDnsDohInterfaceFlags = 21'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "snapshot-doh-not-inferred"
            What = "The snapshot no longer marks encrypted DNS for a known server the owner had without it"
            File = "src/Bastion.Dns.ps1"
            Find = 'if ($doh.Count -eq 0 -and $servers.Count -gt 0) {'
            Replace = 'if ($false) {'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "undo-doh-known-template-skipped"
            What = "Undo no longer turns encrypted DNS on for a known server when the record holds no encrypted DNS entry"
            File = "src/Bastion.Dns.ps1"
            Find = 'if (-not $tpl) { continue }'
            Replace = 'if ($true) { continue }'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "undo-doh-netsh-add-fallback-allowed"
            What = "When netsh cannot update an entry, Undo adds it with falling back to plain DNS allowed"
            File = "src/Bastion.Dns.ps1"
            Find = '$null = & netsh.exe dns add encryption "server=$ip" "dohtemplate=$DohTemplate" autoupgrade=yes udpfallback=no'
            Replace = '$null = & netsh.exe dns add encryption "server=$ip" "dohtemplate=$DohTemplate" autoupgrade=yes udpfallback=yes'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "doh-windows-list-ignored"
            What = "Bastion no longer uses Windows' own list of encrypted DNS servers for a server it does not know itself"
            File = "src/Bastion.Dns.ps1"
            Find = 'if ($row -and $row.DohTemplate) { return [string]$row.DohTemplate }'
            Replace = 'if ($false) { return [string]$row.DohTemplate }'
            Tests = @("System.UndoEncryptedDns.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "release-allows-unreleased-changelog"
            What = "The release check no longer refuses a CHANGELOG that still has an Unreleased section"
            File = "tools/Test-BastionReleaseTag.ps1"
            Find = '        if ($atx -or $setext) {'
            Replace = '        if ($false) {'
            Tests = @("Version.Tests.ps1")
        }
        @{
            Id = "release-unreleased-case-sensitive"
            What = "The release check finds only 'Unreleased' with a capital U (lowercase slips through)"
            File = "tools/Test-BastionReleaseTag.ps1"
            Find = "`$atx = `$lines[`$i] -imatch '^\s{0,3}#{1,6}\s*\[?Unreleased\b'"
            Replace = "`$atx = `$lines[`$i] -cmatch '^\s{0,3}#{1,6}\s*\[?Unreleased\b'"
            Tests = @("Version.Tests.ps1")
        }
        @{
            Id = "release-unreleased-indent-missed"
            What = "The release check misses an Unreleased heading indented by spaces"
            File = "tools/Test-BastionReleaseTag.ps1"
            Find = "-imatch '^\s{0,3}#{1,6}\s*\[?Unreleased\b'"
            Replace = "-imatch '^#{1,6}\s*\[?Unreleased\b'"
            Tests = @("Version.Tests.ps1")
        }
        @{
            Id = "release-unreleased-setext-missed"
            What = "The release check misses an Unreleased heading underlined with dashes or equals signs"
            File = "tools/Test-BastionReleaseTag.ps1"
            Find = '$setext = ($lines[$i] -imatch'
            Replace = '$setext = $false -and ($lines[$i] -imatch'
            Tests = @("Version.Tests.ps1")
        }
        @{
            Id = "release-first-entry-no-date-or-boundary"
            What = "The release check accepts a first entry with no date, or a longer version such as 16.0.20 for 16.0.2"
            File = "tools/Test-BastionReleaseTag.ps1"
            Find = "[regex]::Escape(`$version) + ' - [0-9]{4}-[0-9]{2}-[0-9]{2}\s*`$')"
            Replace = "[regex]::Escape(`$version))"
            Tests = @("Version.Tests.ps1")
        }
        @{
            Id = "release-empty-changelog-unclear"
            What = "A CHANGELOG with no entries gives a confusing message instead of the plain one"
            File = "tools/Test-BastionReleaseTag.ps1"
            Find = '    if ($null -eq $first) {'
            Replace = '    if ($false) {'
            Tests = @("Version.Tests.ps1")
        }
        @{
            Id = "dns-automatic-pinned-as-hand-set"
            What = "16.0.3 S45: the DNS snapshot records the network's servers for automatic DNS again, so Undo pins them as if set by hand"
            File = "src/Bastion.Dns.ps1"
            Find = '            if ($assign.Source -eq "Automatic") { $servers = @() }'
            Replace = '            if ($false) { $servers = @() }'
            Tests = @("System.DnsAutomatic.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "dns-legacy-record-pinned"
            What = "16.0.3 review: Undo of a 16.0.2 DNS record pins the network's own servers again (and turns on encrypted DNS with no fallback for 8.8.8.8)"
            File = "src/Bastion.Dns.ps1"
            Find = '    if ($hasSource) { return $false }'
            Replace = '    return $false'
            Tests = @("System.DnsAutomatic.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "dns-ipv6-hand-set-reset"
            What = "16.0.3 review: a connection with IPv6 DNS servers set by hand is recorded as automatic, so Undo resets and removes them"
            File = "src/Bastion.Dns.ps1"
            Find = '            if ($manual6) { return @{ Source = "Unknown"; Servers = @(); DhcpServers = @($dhcp); ManualIpv6 = $true } }'
            Replace = '            if ($false) { }'
            Tests = @("System.DnsAutomatic.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "dns-automatic-owner-doh-lost"
            What = "16.0.3 S45: Undo to automatic DNS drops the owner's own encrypted DNS setting for that connection"
            File = "src/Bastion.Dns.ps1"
            Find = 'if ($srv -and $tpl -and (Set-BastionInterfaceDohEntry'
            Replace = 'if ($false -and $srv -and $tpl -and (Set-BastionInterfaceDohEntry'
            Tests = @("System.DnsAutomatic.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "cve-revert-keeps-created-key"
            What = "16.0.3 P10: the CVE revert leaves the empty key its own fix created"
            File = "src/Bastion.Cve.ps1"
            Find = '    foreach ($kp in $created) { [void](Remove-BastionEmptyCveKey -Path $kp) }'
            Replace = '    foreach ($kp in $created) { }'
            Tests = @("System.CveRevertKeys.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "cve-revert-removes-non-empty-key"
            What = "16.0.3 P10: the CVE revert removes a key it created even when something else was added to it"
            File = "src/Bastion.Cve.ps1"
            Find = '        if ([int]$k.ValueCount -ne 0 -or [int]$k.SubKeyCount -ne 0) { return $false }'
            Replace = '        if ($false) { return $false }'
            Tests = @("System.CveRevertKeys.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "cve-revert-removes-key-that-was-there"
            What = "16.0.3 P10: the CVE fix records every key as created by Bastion, so the revert removes a key that was there before"
            File = "src/Bastion.Cve.ps1"
            Find = '    $keyCreated = -not (Test-Path -LiteralPath $Path)'
            Replace = '    $keyCreated = $true'
            Tests = @("System.CveRevertKeys.Tests.ps1")
            NeedsSystem = $true
        }
        @{
            Id = "lan-group-english-name-only"
            What = "16.0.3: the Recovery LAN screen looks firewall groups up by English name only, so it fails on Windows in another language"
            File = "src/Bastion.Recovery.ps1"
            Find = '        return @(Get-NetFirewallRule -Group $id -ErrorAction Stop)'
            Replace = '        throw'
            Tests = @("NeverLower.Tests.ps1")
        }
        @{
            Id = "move-aside-shows-windows-error-text"
            What = "16.0.3: the data folder move-aside stop message shows Windows' own error text again"
            File = "src/Bastion.Config.ps1"
            Find = 'Message = ($moveFailText -f $p, $check.Reason) }'
            Replace = 'Message = (($moveFailText -f $p, $check.Reason) + " (" + $_.Exception.Message + ")") }'
            Tests = @("Config.Tests.ps1")
        }
    )
}
