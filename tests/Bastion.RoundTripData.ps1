#Requires -Version 5.1
# CODEMAP FILE: tests/Bastion.RoundTripData.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Data only. The fake "clean Windows 11" every round-trip test starts from, and the round-trip
#       table: one row per setting Bastion changes and per starting state (Windows default, set to a
#       non-default value by the owner, already off, not on this PC), with what Apply must leave and
#       what Undo (or the CVE revert) must give back.
# Called by: tests/System.RoundTrip.Tests.ps1 (dot-sourced in BeforeDiscovery and BeforeAll).
# Calls: Nothing. No Bastion function, no cmdlet that reads or changes Windows.
# Invariants: Values are strings. "(absent)" means the service, rule, adapter setting or registry
#             value does not exist. A row's AfterUndo is the owner rule "we never lower security"
#             written out by hand (independently of the product code): Undo gives back the
#             customer's own setting, except that the firewall always ends on and blocking incoming
#             connections by default, Remote Desktop and remote access stay off, Remote Registry
#             stays Disabled, and risky CVE values are kept secure.
# Map: docs/TESTING.md ("Round-trip tests").

# Clean Windows 11 client, as far as the parts Bastion touches go. Start types follow a clean
# Windows 11 Pro install; firewall rules follow what Bastion's own review 5 recorded from a clean
# Windows Sandbox (Network Discovery and mDNS partly on, Remote Assistance partly on, File and Printer
# Sharing, Remote Desktop and WinRM off). Only the rules each group needs for the table are listed.
function Get-BastionRoundTripBase {
    return @{
        Services = [ordered]@{
            LanmanServer   = @{ Display = "Server (file sharing)";            StartType = "Automatic"; Status = "Running" }
            CDPSvc         = @{ Display = "Connected Devices Platform";       StartType = "Automatic"; Status = "Running" }
            SSDPSRV        = @{ Display = "SSDP Discovery";                   StartType = "Manual";    Status = "Stopped" }
            upnphost       = @{ Display = "UPnP Device Host";                 StartType = "Manual";    Status = "Stopped" }
            Spooler        = @{ Display = "Print Spooler";                    StartType = "Automatic"; Status = "Running" }
            bowser         = @{ Display = "Computer Browser";                 StartType = "(absent)";  Status = "Stopped" }
            RemoteRegistry = @{ Display = "Remote Registry";                  StartType = "Disabled";  Status = "Stopped" }
            SharedAccess   = @{ Display = "Internet Connection Sharing";      StartType = "Manual";    Status = "Stopped" }
            Fax            = @{ Display = "Fax";                              StartType = "Manual";    Status = "Stopped" }
            XblAuthManager = @{ Display = "Xbox Live Auth Manager";           StartType = "Manual";    Status = "Stopped" }
            XblGameSave    = @{ Display = "Xbox Live Game Save";              StartType = "Manual";    Status = "Stopped" }
            XboxNetApiSvc  = @{ Display = "Xbox Live Networking";             StartType = "Manual";    Status = "Stopped" }
            XboxGipSvc     = @{ Display = "Xbox Accessory Management";        StartType = "Manual";    Status = "Stopped" }
            TermService    = @{ Display = "Remote Desktop Services";          StartType = "Manual";    Status = "Stopped" }
        }
        # Name -> group, display name, direction, on in clean Windows ("True"/"False"/"(absent)").
        Rules = [ordered]@{
            "FPS-SMB-In-TCP"                             = @{ Group = "File and Printer Sharing"; DisplayName = "File and Printer Sharing (SMB-In)"; Direction = "Inbound"; Enabled = "False" }
            "FPS-NB_Session-In-TCP"                      = @{ Group = "File and Printer Sharing"; DisplayName = "File and Printer Sharing (NB-Session-In)"; Direction = "Inbound"; Enabled = "False" }
            "FPSSMBD-iWARP-In-TCP"                       = @{ Group = "File and Printer Sharing over SMBDirect"; DisplayName = "File and Printer Sharing over SMBDirect (iWARP-In)"; Direction = "Inbound"; Enabled = "(absent)" }
            "NETDIS-NB_Name-In-UDP-Active"               = @{ Group = "Network Discovery"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "True" }
            "NETDIS-NB_Name-In-UDP"                      = @{ Group = "Network Discovery"; DisplayName = "Network Discovery (NB-Name-In)"; Direction = "Inbound"; Enabled = "False" }
            "NETDIS-SSDPSrv-In-UDP-Active"               = @{ Group = "Network Discovery"; DisplayName = "Network Discovery (SSDP-In)"; Direction = "Inbound"; Enabled = "True" }
            "NETDIS-LLMNR-Out-UDP"                       = @{ Group = "Network Discovery"; DisplayName = "Network Discovery (LLMNR-UDP-Out)"; Direction = "Outbound"; Enabled = "True" }
            "RemoteAssistance-In-TCP-EdgeScope-Active"   = @{ Group = "Remote Assistance"; DisplayName = "Remote Assistance (TCP-In)"; Direction = "Inbound"; Enabled = "True" }
            "RemoteAssistance-PnrpSvc-UDP-In-EdgeScope"  = @{ Group = "Remote Assistance"; DisplayName = "Remote Assistance (PNRP-In)"; Direction = "Inbound"; Enabled = "False" }
            "RemoteDesktop-UserMode-In-TCP"              = @{ Group = "Remote Desktop"; DisplayName = "Remote Desktop - User Mode (TCP-In)"; Direction = "Inbound"; Enabled = "False" }
            "RemoteDesktop-UserMode-In-UDP"              = @{ Group = "Remote Desktop"; DisplayName = "Remote Desktop - User Mode (UDP-In)"; Direction = "Inbound"; Enabled = "False" }
            "WINRM-HTTP-In-TCP"                          = @{ Group = "Windows Remote Management"; DisplayName = "Windows Remote Management (HTTP-In)"; Direction = "Inbound"; Enabled = "False" }
            "WINRM-HTTP-In-TCP-PUBLIC"                   = @{ Group = "Windows Remote Management"; DisplayName = "Windows Remote Management (HTTP-In) Public"; Direction = "Inbound"; Enabled = "False" }
            "MDNS-In-UDP-Private-Active"                 = @{ Group = "mDNS"; DisplayName = "mDNS (UDP-In) Private"; Direction = "Inbound"; Enabled = "True" }
            "MDNS-In-UDP-Public-Active"                  = @{ Group = "mDNS"; DisplayName = "mDNS (UDP-In) Public"; Direction = "Inbound"; Enabled = "True" }
            "MDNS-Out-UDP-Private-Active"                = @{ Group = "mDNS"; DisplayName = "mDNS (UDP-Out) Private"; Direction = "Outbound"; Enabled = "True" }
        }
        Profiles = [ordered]@{
            Domain  = @{ Enabled = "True"; In = "NotConfigured"; Out = "NotConfigured" }
            Private = @{ Enabled = "True"; In = "NotConfigured"; Out = "NotConfigured" }
            Public  = @{ Enabled = "True"; In = "NotConfigured"; Out = "NotConfigured" }
        }
        Adapters = [ordered]@{
            "Ethernet" = @{ ifIndex = 7; Guid = "{11111111-2222-3333-4444-555555555555}"; Description = "Intel(R) Ethernet Connection I219-V"; Dns = "(automatic)"; Doh = "(none)" }
            "Wi-Fi"    = @{ ifIndex = 9; Guid = "{66666666-7777-8888-9999-000000000000}"; Description = "Intel(R) Wi-Fi 6 AX201"; Dns = "(automatic)"; Doh = "(none)" }
        }
        # Registry values the table follows. Key = "<key path>|<value name>". "(absent)" = not set.
        Registry = [ordered]@{
            "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections" = @{ Plain = "Remote Desktop switch (fDenyTSConnections, 1 = off)"; Value = "1" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|RestrictDriverInstallationToAdministrators" = @{ Plain = "PrintNightmare: printer drivers for administrators only"; Value = "(absent)" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|NoWarningNoElevationOnInstall" = @{ Plain = "PrintNightmare: printer driver install without warning"; Value = "(absent)" }
            "HKLM:\Software\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck" = @{ Plain = "Certificate padding check (64-bit)"; Value = "(absent)" }
            "HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck" = @{ Plain = "Certificate padding check (32-bit)"; Value = "(absent)" }
            "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential" = @{ Plain = "WDigest sign-in caching"; Value = "(absent)" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated" = @{ Plain = "Always install with elevated privileges (computer)"; Value = "(absent)" }
            "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated" = @{ Plain = "Always install with elevated privileges (user)"; Value = "(absent)" }
            "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|DisableCompression" = @{ Plain = "SMBv3 compression off (SMBGhost)"; Value = "(absent)" }
            "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication" = @{ Plain = "Remote Desktop Network Level Authentication"; Value = "1" }
            "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL" = @{ Plain = "LSA protection (RunAsPPL)"; Value = "(absent)" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization|DODownloadMode" = @{ Plain = "Delivery Optimization download mode"; Value = "(absent)" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging" = @{ Plain = "PowerShell script block logging"; Value = "(absent)" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockInvocationLogging" = @{ Plain = "PowerShell script block invocation logging"; Value = "(absent)" }
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced|TaskbarDa" = @{ Plain = "Widgets button on the taskbar"; Value = "1" }
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds|ShellFeedsTaskbarViewMode" = @{ Plain = "News and interests on the taskbar"; Value = "0" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds|EnableFeeds" = @{ Plain = "Windows Feeds policy"; Value = "(absent)" }
            "HKLM:\SOFTWARE\Policies\Microsoft\Dsh|AllowNewsAndInterests" = @{ Plain = "News and Interests policy"; Value = "(absent)" }
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SubscribedContent-338388Enabled" = @{ Plain = "Start menu suggestions"; Value = "1" }
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SystemPaneSuggestionsEnabled" = @{ Plain = "System pane suggestions"; Value = "1" }
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SoftLandingEnabled" = @{ Plain = "Soft Landing tips"; Value = "1" }
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SubscribedContent-338389Enabled" = @{ Plain = "Settings suggestions"; Value = "1" }
        }
        # Registry keys that do not exist on a clean PC (policy keys). Every other key above exists.
        MissingKeys = @(
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
            "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds"
            "HKLM:\SOFTWARE\Policies\Microsoft\Dsh"
        )
        Tasks = [ordered]@{
            "\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser" = "Ready"
            "\Microsoft\Windows\Application Experience\ProgramDataUpdater" = "Ready"
            "\Microsoft\Windows\Customer Experience Improvement Program\Consolidator" = "Ready"
            "\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip" = "Ready"
        }
        Features = [ordered]@{ SMB1Protocol = "Disabled" }
    }
}

# Firewall groups Undo keeps off whatever the record says (the owner rule), written out here
# independently of $script:BastionUndoHeldFirewallGroups so a change there is caught.
# CVE catalog entries the CVE round-trip rows do not cover, and why. Every other entry must have
# rows; the inventory test fails when a new catalog entry is in neither place.
$script:RoundTripCveNotCovered = [ordered]@{
    "WIN-SEP2026"       = "starts a Windows Update scan; it changes no setting Undo could reverse, and it is not modelled"
    "OFFICE-SEP2026"    = "starts the Office update client; it changes no setting Undo could reverse, and it is not modelled"
    "VLC-2026"          = "uninstalls VLC with winget; not reversed and not modelled"
    "DEFENDER-UNDEFEND" = "starts a Defender signature update; the Defender section is not modelled in the fake PC"
    "DEFENDER-REDSUN"   = "starts a Defender signature update; the Defender section is not modelled in the fake PC"
    "BIGDISKBUSTER"     = "may delete suspected disk-fill files, then starts a Defender signature update; not reversed and not modelled"
    "SMBV1"             = "turns off the SMBv1 feature, not a registry value; Apply's SMBv1 section has its own rows, the CVE revert does not reverse it"
    "FIREWALL-LAN"      = "locks firewall groups through the Recovery helpers, not the registry; the firewall rows and the Recovery network tests cover those helpers"
    "FOLLINA"           = "exports and removes the ms-msdt key under HKEY_CLASSES_ROOT with reg.exe; not modelled in the fake PC (manual test on a spare PC or virtual machine)"
}

$script:RoundTripHeldGroups = @(
    "Remote Desktop", "Remote Desktop (WebSocket)", "Windows Remote Management",
    "Windows Remote Management (Compatibility)", "Remote Assistance",
    "File and Printer Sharing", "File and Printer Sharing over SMBDirect"
)

function Get-BastionRoundTripRows {
    <#
    .SYNOPSIS
      The round-trip table. Each row: Setting (plain words), Kind, Sections, Start, AfterApply,
      AfterUndo (hashtables of state key -> value), and Why (plain words, shown on failure).
    .DESCRIPTION
      Kind "Undo": main menu 8 Apply, then Recovery Undo. Kind "Cve": the CVE fixes (main menu C,
      or Apply with Known CVE checks on), then the CVE revert (Recovery 7). Kind "NotUndone":
      Apply changes it and Undo does not reverse it by design ("Undo does not reverse every
      registry tweak"); the row checks Apply twice and that Undo leaves it alone.
      Keys: service:<Name>, rule:<Name>, profile:<Domain|Private|Public>:<Enabled|In|Out>,
      dns:<adapter>, doh:<adapter>, reg:<key>|<value>, task:<path>, feature:<name>.
    #>
    $base = Get-BastionRoundTripBase
    $rows = [System.Collections.Generic.List[hashtable]]::new()

    # ---- Services (HighRiskServices and XboxGaming sections) ----
    $xbox = @("XblAuthManager", "XblGameSave", "XboxNetApiSvc", "XboxGipSvc")
    foreach ($name in @($base.Services.Keys)) {
        if ($name -eq "TermService") { continue }
        $svc = $base.Services[$name]
        $section = if ($xbox -contains $name) { "XboxGaming" } else { "HighRiskServices" }
        $key = "service:$name"
        $label = "{0} service ({1})" -f $svc.Display, $name
        $def = [string]$svc.StartType
        $starts = [System.Collections.Generic.List[object]]::new()
        [void]$starts.Add(@{ Value = $def; Words = $(if ($def -eq "(absent)") { "not on this PC, as in Windows 11" } else { "$def, as Windows ships it" }) })
        foreach ($v in @("Automatic", "Manual", "Disabled", "(absent)")) {
            if ($v -eq $def) { continue }
            $w = switch ($v) { "(absent)" { "not on this PC" } "Disabled" { "already Disabled" } default { "set to $v by the owner" } }
            [void]$starts.Add(@{ Value = $v; Words = $w })
        }
        foreach ($s in $starts) {
            $v = [string]$s.Value
            $afterApply = if ($v -eq "(absent)") { "(absent)" } else { "Disabled" }
            $afterUndo = $v
            $why = "Undo puts back the start type the owner had"
            if ($name -eq "RemoteRegistry" -and $v -ne "(absent)") {
                $afterUndo = "Disabled"
                $why = "Remote Registry never ends weaker than Disabled, its Windows default"
            }
            if ($v -eq "Disabled") { $why = "it was already off, so Apply did not record it and Undo leaves it off" }
            if ($v -eq "(absent)") { $why = "a service that is not on the PC is never created" }
            [void]$rows.Add(@{
                    Setting = "$label, $($s.Words)"; Kind = "Undo"; Sections = @($section)
                    Start = @{ $key = $v }; AfterApply = @{ $key = $afterApply }; AfterUndo = @{ $key = $afterUndo }; Why = $why
                })
        }
    }

    # ---- Firewall rule groups (Firewall section) ----
    $groups = [ordered]@{}
    foreach ($r in @($base.Rules.Keys)) {
        $g = [string]$base.Rules[$r].Group
        if (-not $groups.Contains($g)) { $groups[$g] = [System.Collections.Generic.List[string]]::new() }
        [void]$groups[$g].Add($r)
    }
    foreach ($g in @($groups.Keys)) {
        $held = $script:RoundTripHeldGroups -contains $g
        $variants = [System.Collections.Generic.List[object]]::new()
        $shipped = @{}
        foreach ($r in $groups[$g]) { $shipped["rule:$r"] = [string]$base.Rules[$r].Enabled }
        $absentInWindows = @($groups[$g] | Where-Object { $base.Rules[$_].Enabled -eq "(absent)" }).Count -eq $groups[$g].Count
        if ($absentInWindows) {
            [void]$variants.Add(@{ Words = "not on this PC, as on most PCs"; Start = $shipped })
            $on = @{}; foreach ($r in $groups[$g]) { $on["rule:$r"] = "True" }
            [void]$variants.Add(@{ Words = "present and on"; Start = $on })
        } else {
            [void]$variants.Add(@{ Words = "as Windows ships it"; Start = $shipped })
            $on = @{}; foreach ($r in $groups[$g]) { $on["rule:$r"] = $(if ($base.Rules[$r].Direction -eq "Inbound") { "True" } else { [string]$base.Rules[$r].Enabled }) }
            [void]$variants.Add(@{ Words = "every incoming rule turned on by the owner"; Start = $on })
            $off = @{}; foreach ($r in $groups[$g]) { $off["rule:$r"] = $(if ($base.Rules[$r].Direction -eq "Inbound") { "False" } else { [string]$base.Rules[$r].Enabled }) }
            [void]$variants.Add(@{ Words = "every incoming rule already off"; Start = $off })
            $gone = @{}; foreach ($r in $groups[$g]) { $gone["rule:$r"] = "(absent)" }
            [void]$variants.Add(@{ Words = "not on this PC (removed, or Windows in another language)"; Start = $gone })
        }
        foreach ($v in $variants) {
            $afterApply = @{}; $afterUndo = @{}
            foreach ($k in @($v.Start.Keys)) {
                $r = $k.Substring(5)
                $sv = [string]$v.Start[$k]
                if ($sv -eq "(absent)") { $afterApply[$k] = "(absent)"; $afterUndo[$k] = "(absent)"; continue }
                if ($base.Rules[$r].Direction -ne "Inbound") { $afterApply[$k] = $sv; $afterUndo[$k] = $sv; continue }
                $afterApply[$k] = "False"
                $afterUndo[$k] = $(if ($held) { "False" } else { $sv })
            }
            $why = if ($held) { "Undo never turns on rules that let other computers reach or control this PC; outgoing rules are never touched" } else { "Undo turns back on exactly the incoming rules that were on; outgoing rules are never touched" }
            [void]$rows.Add(@{
                    Setting = "Firewall group '$g', $($v.Words)"; Kind = "Undo"; Sections = @("Firewall")
                    Start = $v.Start; AfterApply = $afterApply; AfterUndo = $afterUndo; Why = $why
                })
        }
    }
    # A Network Discovery rule for Public networks that the owner turned on: their own choice.
    [void]$rows.Add(@{
            Setting = "Firewall rule 'Network Discovery (NB-Name-In)' for Public networks, turned on by the owner"; Kind = "Undo"; Sections = @("Firewall")
            Start = @{ "rule:NETDIS-NB_Name-In-UDP" = "True" }; AfterApply = @{ "rule:NETDIS-NB_Name-In-UDP" = "False" }
            AfterUndo = @{ "rule:NETDIS-NB_Name-In-UDP" = "True" }; Why = "Undo puts back the owner's own choice for a rule that is not remote access"
        })

    # ---- Firewall profiles (Firewall section) ----
    foreach ($p in @("Domain", "Private", "Public")) {
        $profileRows = @(
            @{ W = "firewall turned off by the owner"; K = "Enabled"; S = "False"; A = "True"; U = "True"; Why = "Undo never turns the firewall off; it ends on, the Windows default" }
            @{ W = "incoming connections allowed by default"; K = "In"; S = "Allow"; A = "Block"; U = "Block"; Why = "Undo never allows incoming connections by default; it keeps Block" }
            @{ W = "incoming connections blocked by default (set by the owner)"; K = "In"; S = "Block"; A = "Block"; U = "Block"; Why = "the owner's own Block is kept" }
            @{ W = "outgoing connections blocked by default (set by the owner)"; K = "Out"; S = "Block"; A = "Allow"; U = "Block"; Why = "outgoing is the owner's own setting and is put back" }
            @{ W = "outgoing connections allowed (set by the owner)"; K = "Out"; S = "Allow"; A = "Allow"; U = "Allow"; Why = "outgoing is the owner's own setting and is put back" }
        )
        foreach ($pr in $profileRows) {
            $k = "profile:${p}:$($pr.K)"
            $aa = @{ "profile:${p}:Enabled" = "True"; "profile:${p}:In" = "Block"; "profile:${p}:Out" = "Allow" }
            $au = @{ "profile:${p}:Enabled" = "True" }
            $au[$k] = $pr.U
            [void]$rows.Add(@{
                    Setting = "Windows Firewall for $p networks, $($pr.W)"; Kind = "Undo"; Sections = @("Firewall")
                    Start = @{ $k = $pr.S }; AfterApply = $aa; AfterUndo = $au; Why = $pr.Why
                })
        }
    }
    [void]$rows.Add(@{
            Setting = "Windows Firewall for every network type, as Windows ships it"; Kind = "Undo"; Sections = @("Firewall")
            Start = @{}; AfterApply = @{ "profile:Public:Enabled" = "True"; "profile:Public:In" = "Block"; "profile:Public:Out" = "Allow" }
            AfterUndo = @{ "profile:Domain:In" = "NotConfigured"; "profile:Private:In" = "NotConfigured"; "profile:Public:In" = "NotConfigured"; "profile:Public:Out" = "NotConfigured" }
            Why = "Undo puts the Windows defaults (NotConfigured) back"
        })

    # ---- DNS (DNS section, provider Quad9) ----
    $q9 = "9.9.9.9,149.112.112.112"
    $q9Doh = "149.112.112.112=https://dns.quad9.net/dns-query#17;9.9.9.9=https://dns.quad9.net/dns-query#17"
    $cfDoh = "1.0.0.1=https://cloudflare-dns.com/dns-query#1;1.1.1.1=https://cloudflare-dns.com/dns-query#1"
    $dnsRows = @(
        @{ W = "automatic (from the router), as Windows ships it"; S = @{}; U = @{ "dns:Ethernet" = "(automatic)"; "doh:Ethernet" = "(none)" }; Why = "Undo sets DNS back to automatic" }
        @{ W = "set by hand to the router's addresses"; S = @{ "dns:Ethernet" = "192.168.1.53,192.168.1.54" }; U = @{ "dns:Ethernet" = "192.168.1.53,192.168.1.54"; "doh:Ethernet" = "(none)" }; Why = "Undo puts back the owner's own DNS servers" }
        @{ W = "already Quad9 with DNS-over-HTTPS"; S = @{ "dns:Ethernet" = $q9; "doh:Ethernet" = $q9Doh }; U = @{ "dns:Ethernet" = $q9; "doh:Ethernet" = $q9Doh }; Why = "nothing to change, and nothing to put back" }
        @{ W = "Cloudflare with the owner's own DNS-over-HTTPS settings (fallback allowed)"; S = @{ "dns:Ethernet" = "1.1.1.1,1.0.0.1"; "doh:Ethernet" = $cfDoh }; U = @{ "dns:Ethernet" = "1.1.1.1,1.0.0.1"; "doh:Ethernet" = $cfDoh }; Why = "Undo puts back the servers and their DNS-over-HTTPS settings" }
        @{ W = "Cloudflare without DNS-over-HTTPS"; S = @{ "dns:Ethernet" = "1.1.1.1,1.0.0.1" }; U = @{ "dns:Ethernet" = "1.1.1.1,1.0.0.1"; "doh:Ethernet" = "1.0.0.1=https://cloudflare-dns.com/dns-query#17;1.1.1.1=https://cloudflare-dns.com/dns-query#17" }; Why = "Undo puts back the servers and, for a server Bastion knows, turns DNS-over-HTTPS on (more protection, never less; see Get-BastionDnsSnapshot)" }
    )
    foreach ($d in $dnsRows) {
        [void]$rows.Add(@{
                Setting = "DNS on the Ethernet adapter, $($d.W)"; Kind = "Undo"; Sections = @("DNS")
                Start = $d.S; AfterApply = @{ "dns:Ethernet" = $q9; "dns:Wi-Fi" = $q9 }; AfterUndo = $d.U; Why = $d.Why
            })
    }

    # ---- Remote Desktop host (RdpHostLock section) ----
    $ts = "reg:HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections"
    $rdpRows = @(
        @{ W = "off, as Windows ships it"; S = @{}; A = @{ $ts = "1"; "service:TermService" = "Manual" }; U = @{ $ts = "1"; "service:TermService" = "Manual" }; Why = "nothing to put back" }
        @{ W = "on, with Remote Desktop Services set to Automatic"; S = @{ $ts = "0"; "service:TermService" = "Automatic" }; A = @{ $ts = "1"; "service:TermService" = "Manual" }; U = @{ $ts = "1"; "service:TermService" = "Manual" }; Why = "Undo never turns Remote Desktop on and never sets its service above Manual" }
        @{ W = "on, with Remote Desktop Services set to Manual"; S = @{ $ts = "0" }; A = @{ $ts = "1"; "service:TermService" = "Manual" }; U = @{ $ts = "1"; "service:TermService" = "Manual" }; Why = "Undo never turns Remote Desktop on" }
        @{ W = "off, with Remote Desktop Services Disabled by the owner"; S = @{ "service:TermService" = "Disabled" }; A = @{ $ts = "1"; "service:TermService" = "Disabled" }; U = @{ $ts = "1"; "service:TermService" = "Disabled" }; Why = "the owner's Disabled is kept" }
        @{ W = "switch not set at all"; S = @{ $ts = "(absent)" }; A = @{ $ts = "1"; "service:TermService" = "Manual" }; U = @{ $ts = "1"; "service:TermService" = "Manual" }; Why = "Undo leaves Remote Desktop off (1), the Windows default" }
    )
    foreach ($r in $rdpRows) {
        [void]$rows.Add(@{
                Setting = "Remote Desktop on this PC, $($r.W)"; Kind = "Undo"; Sections = @("RdpHostLock")
                Start = $r.S; AfterApply = $r.A; AfterUndo = $r.U; Why = $r.Why
            })
    }

    # ---- CVE registry fixes (CVE fixes, then CVE revert) ----
    $cve = @(
        @{ Id = "PRINTNIGHTMARE"; Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|RestrictDriverInstallationToAdministrators"; Fix = "1"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "1"; U = "1" }, @{ S = "0"; U = "(absent)"; Why = "printer drivers stay administrator only (the Windows default since August 2021)" }) }
        @{ Id = "PRINTNIGHTMARE"; Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|NoWarningNoElevationOnInstall"; Fix = "0"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "0"; U = "0" }, @{ S = "1"; U = "(absent)"; Why = "the warning and administrator prompt are kept" }) }
        @{ Id = "CERT-PADDING"; Key = "HKLM:\Software\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck"; Fix = "1"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "1"; U = "1" }, @{ S = "0"; U = "0" }) }
        @{ Id = "CERT-PADDING"; Key = "HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck"; Fix = "1"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "1"; U = "1" }, @{ S = "0"; U = "0" }) }
        @{ Id = "WDIGEST"; Key = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential"; Fix = "0"
            Cases = @(@{ S = "(absent)"; U = "0"; Why = "Microsoft does not document what a missing value means, so the safer 0 is kept" }, @{ S = "0"; U = "0" }, @{ S = "1"; U = "0"; Why = "WDigest caching is never turned back on" }) }
        @{ Id = "ALWAYSINSTALLELEVATED"; Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated"; Fix = "0"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "0"; U = "0" }, @{ S = "1"; U = "(absent)"; Why = "installing with full administrator rights is never turned back on" }) }
        @{ Id = "ALWAYSINSTALLELEVATED"; Key = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated"; Fix = "0"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "0"; U = "0" }, @{ S = "1"; U = "(absent)"; Why = "installing with full administrator rights is never turned back on" }) }
        @{ Id = "SMB-COMPRESSION"; Key = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|DisableCompression"; Fix = "1"
            Cases = @(@{ S = "(absent)"; U = "(absent)" }, @{ S = "1"; U = "1" }, @{ S = "0"; U = "0" }) }
        @{ Id = "RDP-NLA"; Key = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication"; Fix = "1"
            Cases = @(@{ S = "1"; U = "1" }, @{ S = "(absent)"; U = "1"; Why = "Network Level Authentication stays required" }, @{ S = "0"; U = "1"; Why = "Network Level Authentication stays required" }) }
    )
    foreach ($c in $cve) {
        $plain = [string]$base.Registry[$c.Key].Plain
        foreach ($case in $c.Cases) {
            $words = if ($case.S -eq "(absent)") { "not set" } elseif ($case.S -eq $base.Registry[$c.Key].Value) { "set to $($case.S), as Windows ships it" } else { "set to $($case.S) by the owner" }
            if ($case.S -eq $base.Registry[$c.Key].Value -and $case.S -eq "(absent)") { $words = "not set, as Windows ships it" }
            $why = if ($case.Why) { $case.Why } else { "the CVE revert puts back the value from before the fix" }
            [void]$rows.Add(@{
                    Setting = "$plain ($($c.Id)), $words"; Kind = "Cve"; Sections = @(); CveId = $c.Id
                    Start = @{ "reg:$($c.Key)" = $case.S }; AfterApply = @{ "reg:$($c.Key)" = $c.Fix }; AfterUndo = @{ "reg:$($c.Key)" = $case.U }; Why = $why
                })
        }
    }

    # ---- Settings Undo does not reverse (by design); Apply twice and Undo leaves them ----
    $notUndone = @(
        @{ Section = "LSAProtection"; Key = "reg:HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL"; Values = @("(absent)", "0", "1"); After = "1" }
        @{ Section = "DeliveryOptimization"; Key = "reg:HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization|DODownloadMode"; Values = @("(absent)", "1", "0"); After = "0" }
        @{ Section = "PowerShellAuditing"; Key = "reg:HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging"; Values = @("(absent)", "0"); After = "1" }
        @{ Section = "PowerShellAuditing"; Key = "reg:HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockInvocationLogging"; Values = @("(absent)"); After = "1" }
        @{ Section = "SMBv1"; Key = "feature:SMB1Protocol"; Values = @("Disabled", "Enabled"); After = "Disabled" }
    )
    foreach ($t in @($base.Tasks.Keys)) {
        $notUndone += @{ Section = "ScheduledTasks"; Key = "task:$t"; Values = @("Ready", "Disabled", "(absent)"); After = "Disabled" }
    }
    $sugg = @(
        @{ Key = "reg:HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced|TaskbarDa"; After = "0" }
        @{ Key = "reg:HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds|ShellFeedsTaskbarViewMode"; After = "2" }
        @{ Key = "reg:HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds|EnableFeeds"; After = "0" }
        @{ Key = "reg:HKLM:\SOFTWARE\Policies\Microsoft\Dsh|AllowNewsAndInterests"; After = "0" }
        @{ Key = "reg:HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SubscribedContent-338388Enabled"; After = "0" }
        @{ Key = "reg:HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SystemPaneSuggestionsEnabled"; After = "0" }
        @{ Key = "reg:HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SoftLandingEnabled"; After = "0" }
        @{ Key = "reg:HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SubscribedContent-338389Enabled"; After = "0" }
    )
    foreach ($s in $sugg) {
        $shipped = [string]$base.Registry[$s.Key.Substring(4)].Value
        $notUndone += @{ Section = "Suggestions"; Key = $s.Key; Values = @($shipped); After = $s.After }
    }
    foreach ($n in $notUndone) {
        $plain = Get-BastionRoundTripPlainName -Key $n.Key -Base $base
        foreach ($v in $n.Values) {
            $after = if ($v -eq "(absent)" -and $n.Key -like "task:*") { "(absent)" } else { $n.After }
            $words = if ($v -eq "(absent)") { "not set or not on this PC" } else { "starting at $v" }
            [void]$rows.Add(@{
                    Setting = "$plain, $words"; Kind = "NotUndone"; Sections = @($n.Section)
                    Start = @{ $n.Key = $v }; AfterApply = @{ $n.Key = $after }; AfterUndo = @{ $n.Key = $after }
                    Why = "Undo does not reverse this setting (it says so before YES); Recovery (main menu 9) does"
                })
        }
    }
    return @($rows)
}

function Get-BastionRoundTripPlainName {
    <# Plain words for one state key, used in failure messages. #>
    param([string]$Key, $Base)
    if (-not $Base) { $Base = Get-BastionRoundTripBase }
    $kind, $rest = $Key -split ":", 2
    switch ($kind) {
        "service" { $d = if ($Base.Services.Contains($rest)) { $Base.Services[$rest].Display } else { $rest }; return ("{0} service ({1}) start type" -f $d, $rest) }
        "rule" { if ($Base.Rules.Contains($rest)) { $r = $Base.Rules[$rest]; return ("firewall rule '{0}' [{1}] in group '{2}' turned on" -f $r.DisplayName, $rest, $r.Group) } return "firewall rule $rest turned on" }
        "profile" { $p, $f = $rest -split ":", 2; $what = @{ Enabled = "turned on"; In = "default for incoming connections"; Out = "default for outgoing connections" }[$f]; return ("Windows Firewall for {0} networks: {1}" -f $p, $what) }
        "dns" { return ("DNS servers on the {0} adapter" -f $rest) }
        "doh" { return ("DNS-over-HTTPS settings on the {0} adapter" -f $rest) }
        "reg" { if ($Base.Registry.Contains($rest)) { return ("{0} [{1}]" -f $Base.Registry[$rest].Plain, $rest) } return $rest }
        "task" { return ("scheduled task '{0}'" -f (($rest -split '\\')[-1])) }
        "feature" { return ("Windows feature {0} (SMBv1)" -f $rest) }
    }
    return $Key
}

# What every section in $script:DefaultSections gets from this table. A section added to Bastion
# without an entry here fails the inventory test, so a new setting cannot skip the round trip.
$script:RoundTripSectionCoverage = [ordered]@{
    Firewall             = "Round trip: every rule group and every firewall profile setting"
    HighRiskServices     = "Round trip: every service"
    XboxGaming           = "Round trip: every Xbox service. The Game DVR overlay values it also writes are not modelled (Recovery > Apps and UI turns them back)"
    DNS                  = "Round trip: servers and DNS-over-HTTPS per adapter"
    RdpHostLock          = "Round trip: the Remote Desktop switch and its service"
    CveChecks            = "Round trip through the CVE revert: every registry value a CVE fix writes"
    LSAProtection        = "Apply twice; Undo leaves it (not part of Undo by design)"
    DeliveryOptimization = "Apply twice; Undo leaves it (not part of Undo by design)"
    PowerShellAuditing   = "Apply twice; Undo leaves it (not part of Undo by design)"
    ScheduledTasks       = "Apply twice; Undo leaves it (not part of Undo by design)"
    SMBv1                = "Apply twice; Undo leaves it (not part of Undo by design)"
    Suggestions          = "Apply twice; Undo leaves it; Recovery restore gives back the Windows defaults"
    Defender             = "Not covered here: Defender settings are requested through Set-MpPreference and not read back"
    ExploitProtection    = "Not covered here: process mitigations are not modelled"
    OneDrive             = "Not covered here: uninstalling OneDrive cannot be undone by Bastion (it says so)"
    BloatApps            = "Not covered here: removing apps cannot be undone by Bastion (it says so)"
    BrowserPolicies      = "Not covered here: browser policy modes have their own menu and tests"
    CopilotM365          = "Not covered here: app removal and policies are not modelled"
    LanHygiene           = "Not covered here: network adapter settings are not modelled"
    Programs             = "Not covered here: program installs are not reversed by Undo (it says so)"
}
