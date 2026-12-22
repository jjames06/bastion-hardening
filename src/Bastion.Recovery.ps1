# CODEMAP FILE: src/Bastion.Recovery.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Undo using Config snapshots: services, firewall, DNS/DoH, RDP, StrictHandle exceptions, CVE remediations, browser policies.
# Called by: Recovery menus. Strongest rollback remains System Restore.
# Calls: Unprotect-BastionBlob, domain helpers.
# Invariants: If undo JSON is missing, say so; do not invent a prior DNS. Gateway fingerprint is live, not a hardcoded modem.
# Sisters: Rampart inspects a public hostname; this program never points at a URL. bastion-web hosts the official zip. Do not encrypt these modules (GPLv3 + independent audit).
# Map: docs/CODEMAP.md - read that file first for the run/load graph.
# =============================================================================
# Bastion.Recovery.ps1 - modular domain (v15.9.0)
# =============================================================================
# Dot-sourced by Bastion-Hardening.ps1 into the same runspace ($script: scope).
# Plain text GPLv3 source - never encrypt. Do not run standalone.
#
# Role of this module
#   Targeted reverse / re-open / re-harden paths under main menu 9. Actions run
#   NOW (no main menu 8). Prefer a specific hub over full Undo when the user
#   knows what broke. Hubs paint live Windows status before offering changes.
#
# Hub map (Show-RecoveryMenu)
#   1 Undo last Apply (partial: services, firewall rules and profiles, DNS snap, RDP prior)
#   2 Services (Spooler, HighRisk stack, Xbox)
#   3 Network (remote access, LAN discovery, DNS DHCP / snapshot restore)
#   4 Browser policies (delegates to Show-BrowserPolicyMenu)
#   5 Apps and UI (Copilot, Widgets/Suggestions, Game Bar)
#   6 Security mitigations (StrictHandle, Defender NP/CFA, policies/tasks)
#
# Honesty rules
#   Opening remote/LAN paths or re-enabling services increases attack surface.
#   Appx bloat / OneDrive are not reinstallable here. System Restore is stronger
#   than Undo. Comments use ASCII punctuation only.
# =============================================================================

# -----------------------------------------------------------------------------
# Invoke-UndoHardening
#   Recovery hub 1. Best-effort restore from Bastion-LastApply.json only:
#   tracked DisabledServices (Print Spooler included: its recorded start type,
#   never forced on), the exact inbound rules in FirewallRulePriors (whole
#   FirewallGroups for 16.0.1 and earlier files), the firewall profile settings
#   (16.0.2+ records), encrypted DNS snapshot, RDP host prior when RdpHostLocked
#   was stored. Save-UndoData merges Applies, so these are the states from
#   before the FIRST Bastion Apply since the last Undo.
#   Every item is checked: the end summary says restored N, could not restore M,
#   and lists each failure. The record is then retired (Complete-BastionUndoRecord)
#   keeping only what could not be restored, so a later Apply starts fresh.
#   No record (or nothing in it): says so, asks nothing, changes nothing.
#   Does not reinstall Appx/OneDrive or clear browser enterprise policies.
# -----------------------------------------------------------------------------
# -----------------------------------------------------------------------------
# We never lower security (16.0.2 review 4, owner rule): no automatic action (Undo, restore,
# recovery, migration, fallback, error path) leaves the PC less protected than the Windows client
# default. Undo puts back the customer's own settings, but never below that default. A customer
# who wants a weaker setting changes it in Windows; Bastion says how and why in plain words.
# The decisions are small pure functions so tests can check them without touching Windows.
# -----------------------------------------------------------------------------

# Firewall rule groups that let other computers reach or control this PC. Windows client keeps
# their inbound rules off until the owner turns the feature on, so Undo never turns them on.
$script:BastionUndoHeldFirewallGroups = @(
    "Remote Desktop", "Remote Desktop (WebSocket)",
    "Windows Remote Management", "Windows Remote Management (Compatibility)",
    "Remote Assistance",
    "File and Printer Sharing", "File and Printer Sharing over SMBDirect"
)

# Where Windows keeps the firewall rules it ships with, one value per rule: the value name is the
# rule's Name (for example NETDIS-DAS-In-UDP-Active) and the text is Windows' own rule format
# ("v2.33|Action=Allow|Active=TRUE|Dir=In|..."). Read only. Microsoft documents that text format
# for the live rules under ...\SharedAccess\Parameters\FirewallPolicy\FirewallRules ("Enable or
# disable a firewall rule on an Azure VM Guest OS", learn.microsoft.com, read December 14, 2026);
# it does not document this Defaults copy. Review 5 checked it: on Windows 11 its Active=TRUE
# inbound rules are exactly the rules on in a clean Windows Sandbox (Network Discovery 12 of 27,
# mDNS 3 of 3, Remote Assistance 6 of 8). When it cannot be read, Bastion turns nothing on.
$script:BastionFirewallDefaultRulesKey = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Defaults\FirewallPolicy\FirewallRules"

function ConvertFrom-BastionFirewallRuleText {
    <#
    .SYNOPSIS
      Active and Dir from one rule in Windows' firewall rule text. Pure.
    .DESCRIPTION
      RETURN: @{ Active = $true, $false or $null; Direction = "In", "Out" or $null }. Only the
            exact words TRUE/FALSE and In/Out (any letter case) count; anything else is $null.
    #>
    param([string]$Text)
    $active = $null; $dir = $null
    foreach ($part in @(([string]$Text) -split '\|')) {
        $kv = $part -split '=', 2
        if ($kv.Count -ne 2) { continue }
        $k = $kv[0].Trim(); $v = $kv[1].Trim()
        if ([string]::Equals($k, "Active", [StringComparison]::OrdinalIgnoreCase)) {
            if ([string]::Equals($v, "TRUE", [StringComparison]::OrdinalIgnoreCase)) { $active = $true }
            elseif ([string]::Equals($v, "FALSE", [StringComparison]::OrdinalIgnoreCase)) { $active = $false }
        } elseif ([string]::Equals($k, "Dir", [StringComparison]::OrdinalIgnoreCase)) {
            if ([string]::Equals($v, "In", [StringComparison]::OrdinalIgnoreCase)) { $dir = "In" }
            elseif ([string]::Equals($v, "Out", [StringComparison]::OrdinalIgnoreCase)) { $dir = "Out" }
        }
    }
    return @{ Active = $active; Direction = $dir }
}

function Get-BastionFirewallDefaultRuleText {
    <#
    .SYNOPSIS
      Windows' shipped firewall rules: hashtable rule Name -> rule text. Read only; throws when
      the key cannot be read (the caller turns that into "turn nothing on").
    #>
    $key = Get-Item -LiteralPath $script:BastionFirewallDefaultRulesKey -ErrorAction Stop
    $map = @{}
    foreach ($n in @($key.GetValueNames())) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $map[[string]$n] = [string]$key.GetValue($n)
    }
    return $map
}

function Get-BastionFirewallShippedOnInboundRuleSet {
    <#
    .SYNOPSIS
      The Names of the inbound firewall rules Windows turns on by default.
    .DESCRIPTION
      WHY (review 5, item 2): an undo record from 16.0 or 16.0.1 names only the firewall group, so
            Undo cannot know which of its rules were on before Apply. Turning on every inbound rule
            of the group (what 16.0 and 16.0.1 did) turned on all 27 Network Discovery rules,
            Domain and Public networks included; Windows ships 12 on. Owner rule: Undo never
            leaves the PC below the Windows default, so it turns on Windows' own default set.
      RETURN: @{ Ok = [bool]; Names = HashSet[string] (letter case ignored); Reason = [string] or
            $null }. Never throws: a list that cannot be read, or holds no default rules, is Ok
            $false with the reason, and the caller turns nothing on.
    #>
    $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $texts = $null
    try { $texts = Get-BastionFirewallDefaultRuleText } catch {
        return @{ Ok = $false; Names = $names; Reason = [string]$_.Exception.Message }
    }
    $seen = 0
    foreach ($n in @($texts.Keys)) {
        $r = ConvertFrom-BastionFirewallRuleText -Text ([string]$texts[$n])
        if ($null -eq $r.Active -or $null -eq $r.Direction) { continue }
        $seen++
        if ($r.Active -and $r.Direction -eq "In") { [void]$names.Add([string]$n) }
    }
    if ($seen -eq 0) { return @{ Ok = $false; Names = $names; Reason = "Windows' list has no default rules" } }
    return @{ Ok = $true; Names = $names; Reason = $null }
}

function Get-BastionLegacyFirewallGroupUndoPlan {
    <#
    .SYNOPSIS
      Which inbound rules of a group Undo turns on when the record names only the group. Pure.
    .DESCRIPTION
      Only rules whose Name is in Windows' default-on list (Get-BastionFirewallShippedOnInboundRuleSet),
      never more. When that list could not be read: none, with the reason.
      RETURN: @{ Enable = [object[]]; LeftOff = [int]; Reason = [string] or $null }.
    #>
    param([object[]]$Inbound, $Shipped)
    $all = @($Inbound | Where-Object { $_ })
    if ($null -eq $Shipped -or -not $Shipped.Ok) {
        $why = if ($Shipped -and $Shipped.Reason) { [string]$Shipped.Reason } else { "no list" }
        return @{ Enable = @(); LeftOff = $all.Count; Reason = $why }
    }
    $on = @($all | Where-Object { $Shipped.Names.Contains([string]$_.Name) })
    return @{ Enable = $on; LeftOff = ($all.Count - $on.Count); Reason = $null }
}

# Start type Undo uses for a service whose record has no start type (never weaker than the
# Windows client default, and never Automatic). Clean Windows 11 Sandbox (16.0.2 review 5 and 6):
# LanmanServer and Spooler Automatic, CDPSvc Automatic (delayed), RemoteRegistry Disabled, the
# others Manual, bowser and Fax not installed. Manual for LanmanServer and Spooler is stricter
# than Windows, so Undo tells the owner they may not start by themselves and how to fix that.
$script:BastionServiceUndoFallbackStartType = @{
    LanmanServer = "Manual"; CDPSvc = "Manual"; SSDPSRV = "Manual"; upnphost = "Manual"
    Spooler = "Manual"; bowser = "Manual"; RemoteRegistry = "Disabled"; SharedAccess = "Manual"
    Fax = "Manual"; XblAuthManager = "Manual"; XblGameSave = "Manual"; XboxNetApiSvc = "Manual"
    XboxGipSvc = "Manual"; TermService = "Manual"
}

function Get-BastionStartTypeRank {
    <# Disabled 0, Manual 1, Automatic 2 (higher means the service can start more easily); -1 for anything else. #>
    param([string]$StartType)
    switch -CaseSensitive ($StartType) {
        "Disabled" { return 0 }
        "Manual" { return 1 }
        "Automatic" { return 2 }
    }
    return -1
}

function Test-BastionUndoHeldFirewallGroup {
    <#
    .SYNOPSIS
      True when Undo must leave this firewall group's inbound rules off (remote access or file
      sharing), whatever the record says. Pure.
    #>
    param([string]$Group)
    foreach ($g in $script:BastionUndoHeldFirewallGroups) {
        if ([string]::Equals(([string]$Group).Trim(), $g, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-BastionFirewallProfileUndoPlan {
    <#
    .SYNOPSIS
      The firewall profile settings Undo writes for one recorded profile. Pure.
    .DESCRIPTION
      Owner rule: every profile ends ON (set explicitly, never assumed). Default inbound ends
      Block when the record says Allow (or anything Bastion does not write); Block and
      NotConfigured (on this PC's own settings that means the Windows default, Block) are kept.
      Default outbound is the customer's own setting and is restored as recorded (NotConfigured,
      the Windows default, when the record holds something else).
      Windows client default: firewall on for Domain, Private and Public, inbound blocked unless
      a rule allows it, outbound allowed (Microsoft Learn, "Windows Firewall overview" and "Manage
      Windows Firewall with the command line", read December 14, 2026).
    .OUTPUTS
      @{ Name; Enabled = "True"; DefaultInboundAction; DefaultOutboundAction; Kept = [string[]] }
      Kept lists, in plain words, what was recorded as weaker and kept safe instead.
    #>
    param($Prior)
    $name = [string]$Prior.Name
    $in = [string]$Prior.DefaultInboundAction
    $out = [string]$Prior.DefaultOutboundAction
    $kept = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::Equals([string]$Prior.Enabled, "True", [StringComparison]::OrdinalIgnoreCase)) {
        [void]$kept.Add("the firewall was off")
    }
    $inSafe = $in
    if (@("Block", "NotConfigured") -cnotcontains $in) {
        $inSafe = "Block"
        if ([string]::Equals($in, "Allow", [StringComparison]::OrdinalIgnoreCase)) { [void]$kept.Add("incoming connections were allowed by default") }
    }
    $outSafe = $out
    if (@("Allow", "Block", "NotConfigured") -cnotcontains $out) { $outSafe = "NotConfigured" }
    return @{ Name = $name; Enabled = "True"; DefaultInboundAction = $inSafe; DefaultOutboundAction = $outSafe; Kept = @($kept) }
}

function Get-BastionFirewallProfilesToForceOn {
    <#
    .SYNOPSIS
      The firewall profiles Undo still has to turn on explicitly. Pure.
    .DESCRIPTION
      Owner rule (review 4): whenever Undo touches the firewall, every network type (Domain,
      Private, Public) ends ON. Profiles restored from the record are already on; every other
      one (not in the record, from a 16.0.1 or earlier record, or whose restore failed) is
      returned here. Nothing when the record has no firewall part at all.
    #>
    param([string[]]$Restored, [bool]$HasFirewallData)
    if (-not $HasFirewallData) { return @() }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @("Domain", "Private", "Public")) {
        $done = $false
        foreach ($r in @($Restored)) { if ([string]::Equals(([string]$r).Trim(), $n, [StringComparison]::OrdinalIgnoreCase)) { $done = $true } }
        if (-not $done) { [void]$out.Add($n) }
    }
    return @($out)
}

function Get-BastionServiceUndoStartType {
    <#
    .SYNOPSIS
      The start type Undo sets for a service Bastion disabled. Pure.
    .DESCRIPTION
      A recorded start type is the customer's own setting and is put back (AutomaticDelayedStart
      as Automatic), except Remote Registry, which always ends Disabled, its Windows 10 and 11
      client default (16.0.2 review 6: Undo never sets it weaker than that, even when recorded).
      With no usable recorded start type, Undo uses $script:BastionServiceUndoFallbackStartType:
      never weaker than the Windows client default and never Automatic (Remote Registry stays
      Disabled, its Windows 10 and 11 default). A service Bastion has no fallback for is left
      as it is.
    .OUTPUTS
      @{ StartType = "Automatic"|"Manual"|"Disabled" or $null (leave it); Reason = [string] or $null }
    #>
    param([string]$Name, [string]$Recorded)
    $rec = $Recorded
    if ([string]::Equals($rec, "AutomaticDelayedStart", [StringComparison]::OrdinalIgnoreCase)) { $rec = "Automatic" }
    $known = $null
    foreach ($k in @($script:BastionServiceUndoFallbackStartType.Keys)) {
        if ([string]::Equals($k, $Name, [StringComparison]::OrdinalIgnoreCase)) { $known = $k; break }
    }
    $recRank = -1
    foreach ($v in @("Automatic", "Manual", "Disabled")) {
        if ([string]::Equals($rec, $v, [StringComparison]::OrdinalIgnoreCase)) { $rec = $v; $recRank = Get-BastionStartTypeRank -StartType $v }
    }
    if ($recRank -ge 0) {
        if ($known -eq "RemoteRegistry" -and $rec -ne "Disabled") {
            return @{ StartType = "Disabled"; Reason = "Remote Registry lets other computers read and change this PC's settings. Windows ships it Disabled, so Undo kept it Disabled. If you need it, open Services, double-click Remote Registry and set its Startup type to Manual." }
        }
        if ($known -eq "TermService" -and $rec -eq "Automatic") {
            return @{ StartType = "Manual"; Reason = "Remote Desktop Services lets other computers sign in to this PC, so Undo never sets it to start automatically; it was set to Manual." }
        }
        return @{ StartType = $rec; Reason = $null }
    }
    if ($null -eq $known) {
        return @{ StartType = $null; Reason = ("the record did not say how service {0} was set before Apply, so Undo left it as it is." -f $Name) }
    }
    $fallback = [string]$script:BastionServiceUndoFallbackStartType[$known]
    $what = @{ LanmanServer = "file sharing"; Spooler = "printing" }[$known]
    if ($what) {
        return @{ StartType = $fallback; Reason = ("the record did not say how service {0} was set before Apply, so Undo set it to {1} (never weaker than the Windows default). This means {2} may not start by itself after a restart. To turn it back on: open Services, double-click {0}, set its Startup type to Automatic, then click Start." -f $Name, $fallback, $what) }
    }
    return @{ StartType = $fallback; Reason = ("the record did not say how service {0} was set before Apply, so Undo set it to {1} (never weaker than the Windows default)." -f $Name, $fallback) }
}

function Get-BastionUndoLiveRuleIndex {
    <#
    .SYNOPSIS
      Index of the live rules of one group by Name key and by DisplayName key. Pure.
    .OUTPUTS
      [hashtable] key (from Get-BastionUndoRuleKey) -> rule; the first rule wins for a shared display name.
    #>
    param([object[]]$Rules)
    $live = @{}
    foreach ($rule in @($Rules | Where-Object { $_ })) {
        foreach ($k in @(
                (Get-BastionUndoRuleKey -Rule ([PSCustomObject]@{ Name = [string]$rule.Name })),
                (Get-BastionUndoRuleKey -Rule ([PSCustomObject]@{ DisplayName = [string]$rule.DisplayName })))) {
            if ($k -and -not $live.ContainsKey($k)) { $live[$k] = $rule }
        }
    }
    return $live
}

function Find-BastionUndoLiveRule {
    <#
    .SYNOPSIS
      The live rule a recorded rule stands for, or $null. Pure.
    .DESCRIPTION
      Review 5: a rule's unique Name decides when the record has one. Windows gives several rules
      the same display name (one per network type, for example three "Network Discovery
      (NB-Name-In)"), so falling back to the display name when the recorded rule is gone turned on
      a different rule, possibly for Public networks. The display name is used only for a record
      that holds no Name (older records).
    #>
    param($Record, [hashtable]$Live)
    if ($null -eq $Record -or $null -eq $Live) { return $null }
    $key = if (-not [string]::IsNullOrWhiteSpace([string]$Record.Name)) {
        Get-BastionUndoRuleKey -Rule ([PSCustomObject]@{ Name = [string]$Record.Name })
    } else {
        Get-BastionUndoRuleKey -Rule ([PSCustomObject]@{ DisplayName = [string]$Record.DisplayName })
    }
    if ($key -and $Live.ContainsKey($key)) { return $Live[$key] }
    return $null
}

function Get-BastionRdpUndoPlan {
    <#
    .SYNOPSIS
      What Undo does with Remote Desktop. Pure.
    .DESCRIPTION
      Owner rule: Undo and Recovery never turn Remote Desktop on and never start Remote Desktop
      Services automatically. Remote Desktop is off by default on Windows client
      (fDenyTSConnections 1). So Undo always writes 1 (off), and sets TermService to the recorded
      start type, but never above Manual (Manual when the record does not say). WasOn says the
      record shows Remote Desktop was on before Apply, so the customer is told how to turn it back
      on themselves.
    .OUTPUTS
      @{ Deny = 1; StartType = "Manual"|"Disabled"; WasOn = [bool] }
    #>
    param($Prior)
    $deny = ""; $st = ""
    try { $deny = [string]$Prior.fDenyTSConnections } catch { $deny = "" }   # unreadable: not "was on"
    try { $st = [string]$Prior.ServiceStartType } catch { $st = "" }   # unreadable: Manual
    $start = "Manual"
    if ([string]::Equals($st, "Disabled", [StringComparison]::OrdinalIgnoreCase)) { $start = "Disabled" }
    return @{ Deny = 1; StartType = $start; WasOn = [string]::Equals($deny, "0", [StringComparison]::Ordinal) }
}

function Get-BastionRdpKeptOffText {
    <# Plain words for a customer whose record shows Remote Desktop was on before Apply. #>
    return "Remote Desktop was on before Apply. Bastion leaves it off, because it lets other computers sign in to this PC. If you used it, turn it back on yourself: Settings > System > Remote Desktop. Only give Remote Desktop access to accounts you trust, with strong passwords."
}

function Get-BastionHeldFirewallGroupsText {
    <# Plain words for firewall groups Undo left off (remote access and file sharing). #>
    param([string[]]$Groups)
    return ("Bastion left these firewall rules off: {0}. They let other computers reach or control this PC, so Undo does not turn them on; when you turn a feature on in Windows, Windows turns on only the rules it needs. To turn one on yourself: Remote Desktop: Settings > System > Remote Desktop. File and printer sharing: Settings > Network and internet > Advanced network settings > Advanced sharing settings. Remote Assistance: press Start, type 'Allow Remote Assistance', and tick the box. Windows Remote Management: only if you know you need it, an administrator runs 'winrm quickconfig'." -f (@($Groups) -join ", "))
}

function Copy-BastionUndoRemainingRecord {
    <#
    .SYNOPSIS
      What is still to restore at the start of Undo: the whole record, as a fresh hashtable that
      Undo takes each part out of once it is restored (written back on Ctrl+C or an error, so a
      later Undo resumes). Pure (in memory).
    .DESCRIPTION
      Review 4: a plaintext RdpHostPrior from an intermediate build is never carried into the
      DPAPI record any more (it is untrusted; Undo never turns Remote Desktop on anyway). Every
      part left here is still decided by the never-lower functions above when Undo resumes.
    #>
    param($UndoData)
    $remaining = @{
        Timestamp = $UndoData.Timestamp
        DisabledServices = [System.Collections.Generic.List[object]]::new()
        FirewallGroups = [System.Collections.Generic.List[string]]::new()
        FirewallRulePriors = [System.Collections.Generic.List[object]]::new()
        FirewallProfilePriors = [System.Collections.Generic.List[object]]::new()
        ApplyAccount = [string]$UndoData.ApplyAccount
        DnsAccount = (Get-BastionUndoPartAccount -UndoData $UndoData -Part Dns)
        RdpAccount = (Get-BastionUndoPartAccount -UndoData $UndoData -Part Rdp)
    }
    foreach ($e in @($UndoData.DisabledServices | Where-Object { $_ })) { [void]$remaining.DisabledServices.Add($e) }
    foreach ($g in @($UndoData.FirewallGroups | Where-Object { $_ })) { [void]$remaining.FirewallGroups.Add([string]$g) }
    foreach ($r in @($UndoData.FirewallRulePriors | Where-Object { $_ })) { [void]$remaining.FirewallRulePriors.Add($r) }
    foreach ($p in @($UndoData.FirewallProfilePriors | Where-Object { $_ })) { [void]$remaining.FirewallProfilePriors.Add($p) }
    if ($UndoData.DnsSnapshotProtected) { $remaining.DnsSnapshotProtected = [string]$UndoData.DnsSnapshotProtected }
    if ($UndoData.RdpHostLocked -and $UndoData.RdpHostPriorProtected) {
        $remaining.RdpHostPriorProtected = [string]$UndoData.RdpHostPriorProtected
    }
    return $remaining
}

function Test-BastionUndoRecordHasWork {
    <#
    .SYNOPSIS
      True when an undo record holds anything Invoke-UndoHardening would restore.
    #>
    param($UndoData)
    if ($null -eq $UndoData) { return $false }
    if (@($UndoData.DisabledServices | Where-Object { $_ }).Count -gt 0) { return $true }
    if (@($UndoData.FirewallGroups | Where-Object { $_ }).Count -gt 0) { return $true }
    if (@($UndoData.FirewallProfilePriors | Where-Object { $_ }).Count -gt 0) { return $true }
    if (Test-BastionUndoHasDnsSnapshot -UndoData $UndoData) { return $true }
    # A plaintext Remote Desktop prior (intermediate builds) is not used (review 4).
    if ($UndoData.RdpHostLocked -and $UndoData.RdpHostPriorProtected) { return $true }
    return $false
}

function Get-BastionUndoServicePreviewLabel {
    <#
    .SYNOPSIS
      "Name (start type)" for the list before the Undo YES prompt, with the start type Undo will
      really set (VM finding 8: Remote Registry shows Disabled, not the recorded Manual). Pure.
    #>
    param([string]$Name, [string]$Recorded)
    $plan = Get-BastionServiceUndoStartType -Name $Name -Recorded $Recorded
    if (-not $plan.StartType) { return ("{0} (left as it is)" -f $Name) }
    $rec = $Recorded
    if ([string]::Equals($rec, "AutomaticDelayedStart", [StringComparison]::OrdinalIgnoreCase)) { $rec = "Automatic" }
    if ([string]::Equals([string]$plan.StartType, $rec, [StringComparison]::OrdinalIgnoreCase)) { return ("{0} ({1})" -f $Name, $plan.StartType) }
    if ([string]::IsNullOrWhiteSpace($Recorded)) { return ("{0} ({1}; the record did not say)" -f $Name, $plan.StartType) }
    return ("{0} ({1}, never weaker than Windows' default; the record says {2})" -f $Name, $plan.StartType, $Recorded)
}

function Get-BastionServiceUndoStatusText {
    <#
    .SYNOPSIS
      The line Undo prints for one service (VM finding 8): "restored" only when the recorded
      start type was put back; otherwise what was set and why. Pure.
    #>
    param([string]$Name, [string]$Recorded, $Plan)
    $st = [string]$Plan.StartType
    $rec = $Recorded
    if ([string]::Equals($rec, "AutomaticDelayedStart", [StringComparison]::OrdinalIgnoreCase)) { $rec = "Automatic" }
    if ([string]::Equals($st, $rec, [StringComparison]::OrdinalIgnoreCase)) { return ("Service {0} start type restored to {1}" -f $Name, $st) }
    if ([string]::IsNullOrWhiteSpace($Recorded)) { return ("Service {0} start type set to {1} (the record did not say; see the note below)" -f $Name, $st) }
    return ("Service {0} kept {1} (the record says {2}; see the note below)" -f $Name, $st, $Recorded)
}

function Get-BastionFirewallProfileUndoStatusText {
    <#
    .SYNOPSIS
      The line Undo prints for one firewall profile (VM finding 8): "kept stronger" when the
      record was weaker than Windows' default and Bastion kept it safe. Pure.
    #>
    param($Plan)
    $vals = ("on: {0}, inbound: {1}, outbound: {2}" -f $Plan.Enabled, $Plan.DefaultInboundAction, $Plan.DefaultOutboundAction)
    if (@($Plan.Kept).Count -gt 0) { return ("Firewall profile {0} kept stronger than the record ({1}); see the note below" -f $Plan.Name, $vals) }
    return ("Firewall profile {0} restored ({1})" -f $Plan.Name, $vals)
}

function Get-BastionLegacyFirewallGroupNoteText {
    <#
    .SYNOPSIS
      The note for a firewall group from an older (16.0 or 16.0.1) undo record (VM finding 8). Pure.
    #>
    param([string]$Group, [int]$Enabled, [int]$LeftOff)
    $what = if ($LeftOff -gt 0) {
        ("turned on only the {0} rule(s) Windows itself turns on by default and left the other {1} off" -f $Enabled, $LeftOff)
    } else {
        ("turned on the {0} rule(s) Windows itself turns on by default (that is every rule in this group)" -f $Enabled)
    }
    $where = if ($Group -eq "Network Discovery") {
        "To change network discovery: Settings > Network and internet > Advanced network settings > Advanced sharing settings."
    } else {
        ("To change these rules: press Start, type wf.msc and press Enter, open Inbound Rules and look for the group '{0}'." -f $Group)
    }
    return ("Firewall group '{0}': this undo record is from an older Bastion and does not say which of its rules were on, so Bastion {1}. {2}" -f $Group, $what, $where)
}

function Show-BastionUndoPreview {
    <#
    .SYNOPSIS
      List, in plain words, what Undo is about to put back, before the YES prompt (16.0.2
      review 3). Read only: it prints the record, it changes nothing.
    #>
    param($UndoData)
    if ($null -eq $UndoData) { return }
    Write-Host ""
    Write-Host "  Undo will put back what Bastion recorded before Apply:" -ForegroundColor Cyan
    $any = $false
    $svc = @(@($UndoData.DisabledServices) | Where-Object { $_ -and $_.Name })
    if ($svc.Count -gt 0) {
        $any = $true
        $list = @($svc | Select-Object -First 12 | ForEach-Object { Get-BastionUndoServicePreviewLabel -Name ([string]$_.Name) -Recorded ([string]$_.Original) })
        $more = $(if ($svc.Count -gt 12) { (" and {0} more" -f ($svc.Count - 12)) } else { "" })
        Write-Host ("    Services, back to their start type: {0}{1}" -f ($list -join ", "), $more) -ForegroundColor White
    }
    $allGroups = @(@($UndoData.FirewallGroups) | Where-Object { $_ })
    $groups = @($allGroups | Where-Object { -not (Test-BastionUndoHeldFirewallGroup -Group ([string]$_)) })
    $held = @($allGroups | Where-Object { Test-BastionUndoHeldFirewallGroup -Group ([string]$_) })
    if ($groups.Count -gt 0) {
        $any = $true
        Write-Host ("    Incoming firewall rules turned back on, in: {0}" -f ($groups -join ", ")) -ForegroundColor White
    }
    if ($held.Count -gt 0) {
        Write-Host ("    Stays off (remote access and file sharing; you can turn them on yourself): {0}" -f ($held -join ", ")) -ForegroundColor White
    }
    if (@(@($UndoData.FirewallProfilePriors) | Where-Object { $_ }).Count -gt 0) {
        $any = $true
        Write-Host "    Windows Firewall settings for each network type (the firewall itself always stays on)" -ForegroundColor White
    }
    $hasDns = $false
    if ($UndoData.PSObject.Properties['DnsSnapshotProtected'] -or $UndoData.PSObject.Properties['DnsSnapshot']) { $hasDns = [bool]$UndoData.DnsSnapshotProtected -or [bool]$UndoData.DnsSnapshot }
    if ($hasDns) { $any = $true; Write-Host "    DNS servers of your network adapters" -ForegroundColor White }
    $hasRdp = $false
    if ($UndoData.PSObject.Properties['RdpHostPriorProtected']) { $hasRdp = [bool]$UndoData.RdpHostPriorProtected }
    if ($hasRdp) { $any = $true; Write-Host "    Remote Desktop Services start type (Remote Desktop itself stays off)" -ForegroundColor White }
    if (-not $any) { Write-Host "    (nothing Bastion can put back automatically)" -ForegroundColor DarkGray }
    $ts = ""
    if ($UndoData.PSObject.Properties['Timestamp']) { $ts = [string]$UndoData.Timestamp }
    if ($ts) { Write-Host ("  Recorded: {0}. If you changed any of these yourself since then, Undo changes them back." -f $ts) -ForegroundColor DarkGray }
}

function Invoke-UndoHardening {
    Clear-BastionScreen
    Write-Header "UNDO LAST HARDENING"
    Write-AppliesWhen -Mode Now -Extra "Best-effort from last Apply only. System Restore (menu 13 / R) is stronger for full rollback."
    Write-Host ""
    Write-Host "  Will try to restore what Bastion recorded:" -ForegroundColor White
    Write-UxBullets -Items @(
        "Services Bastion disabled (Print Spooler included), to their recorded start type"
        "Firewall inbound rules Bastion turned off, and the firewall profile defaults (the firewall stays on)"
        "Prior DNS (if Apply stored a snapshot)"
        "Remote Desktop Services start type (if RdpHostLock ran); Remote Desktop itself stays off"
    )
    Write-Host ""
    Write-Host "  Will NOT: reinstall Appx/OneDrive, or reverse every registry tweak." -ForegroundColor DarkGray
    Write-Host "  Never: turn the firewall off, allow incoming connections by default, or turn on Remote Desktop," -ForegroundColor DarkGray
    Write-Host "  remote management or file sharing. Bastion never leaves your PC less protected than Windows does." -ForegroundColor DarkGray
    Write-Host ""
    # A damaged undo record must not be guessed at: stop before asking for YES, change nothing.
    $undoState = Read-BastionUndoRecordState
    if ($undoState.State -eq "Untrusted") {
        # A record another Windows account owns or can change may have been planted: never act on it.
        Write-Host ("  Bastion did not use its undo record: {0}." -f $undoState.Detail) -ForegroundColor Red
        Write-Host ("  File: {0}" -f $script:undoFile) -ForegroundColor DarkGray
        Write-Host "  Another Windows account may have written that file, so Bastion does not trust it. Nothing was changed." -ForegroundColor Yellow
        Write-Host "  To go back: use Windows System Restore (press Start, type rstrui, press Enter) and pick" -ForegroundColor White
        Write-Host "  a point from before your first Apply, or turn on only what you need in the Recovery hubs (main menu 9)." -ForegroundColor White
        Write-Host "  The file was left in place for support. The next Apply moves it aside and starts a new record." -ForegroundColor DarkGray
        Write-Log ("Undo refused an untrusted undo record ({0}): {1}" -f $script:undoFile, $undoState.Detail) -Level Warning -NoConsole
        Wait-ForKey
        return
    }
    if ($undoState.State -eq "Unreadable") {
        Write-Log ("Undo record could not be read ({0}): {1}" -f $script:undoFile, $undoState.Detail) -Level Warning -NoConsole
        Write-Host "  Bastion's undo record could not be read (the file is damaged or incomplete)." -ForegroundColor Red
        Write-Host ("  File: {0}" -f $script:undoFile) -ForegroundColor DarkGray
        Write-Host "  Nothing was changed. Undo needs that record to know your settings from before Apply." -ForegroundColor Yellow
        Write-Host "  To go back: use Windows System Restore (press Start, type rstrui, press Enter) and pick" -ForegroundColor White
        Write-Host "  a point from before your first Apply, or turn on only what you need in the Recovery hubs (main menu 9)." -ForegroundColor White
        Write-Host "  The file was left in place for support. The next Apply moves it aside and starts a new record." -ForegroundColor DarkGray
        Wait-ForKey
        return
    }
    $undoData = $undoState.Data
    if (-not (Test-BastionUndoRecordHasWork -UndoData $undoData)) {
        Write-Host "  There is nothing to undo: Bastion has no record of an Apply on this PC since the last Undo." -ForegroundColor Yellow
        Write-Host "  Nothing was changed. If something still looks wrong, use the Recovery hubs (main menu 9) or System Restore." -ForegroundColor White
        Wait-ForKey
        return
    }
    # 16.0 and 16.0.1 kept the record after Undo: ask whether it was already used (review 2, BL1).
    $older = Resolve-BastionOlderVersionRecord -Kind Undo -Path $script:undoFile -Data $undoData
    if (-not $older.Ok) {
        Write-Host ("  {0}" -f $older.Message) -ForegroundColor Yellow
        Wait-ForKey
        return
    }
    if ($older.Decision -eq "SetAside") {
        Write-Host ("  {0}" -f $older.Message) -ForegroundColor Green
        Write-Host "  There is nothing to undo now, so Undo stops here. Nothing was changed." -ForegroundColor White
        Write-Host "  If something still looks wrong, use the Recovery hubs (main menu 9) or System Restore." -ForegroundColor White
        Wait-ForKey
        return
    }
    # What Undo is about to put back, before YES (16.0.2 review 3), so the owner can stop it when
    # an older record would also reverse changes they made themselves.
    Show-BastionUndoPreview -UndoData $undoData

    # We never lower security (16.0.2 review 4, owner rule): the review 3 question that let the
    # owner put the firewall back off is gone. Every firewall profile ends ON with inbound blocked when the record says otherwise
    # (Get-BastionFirewallProfileUndoPlan); Remote Desktop and remote-access rules stay off.
    if (-not (Read-ConfirmYes -Prompt "  Type YES to attempt Undo")) { return }

    $restored = 0
    $failed = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    # Recorded firewall rules Windows no longer has (cleared from the record, listed once).
    $gone = [System.Collections.Generic.List[string]]::new()
    # What is still to restore. It starts as the whole record and each part is taken out once it
    # is restored. The finally block below writes back only what is left, so Ctrl+C (or an error)
    # part way through never leaves restored parts in the record (16.0.2 review 2, S4).
    $remaining = Copy-BastionUndoRemainingRecord -UndoData $undoData
    # Remote-access firewall groups Undo left off (listed once at the end).
    $heldGroups = [System.Collections.Generic.List[string]]::new()
    $finished = $false
    $done = $null
    try {
        # Services, Print Spooler included: the recorded start type. Spooler is no longer forced on.
        $spoolerRecorded = $false
        foreach ($entry in @($undoData.DisabledServices)) {
            if ($null -eq $entry) { continue }
            $name = [string]$entry.Name
            if (-not $name) { continue }
            if ($name -eq "Spooler") { $spoolerRecorded = $true }
            if (-not (Get-ServiceState $name)) {
                Write-Log ("Undo: service {0} is not on this PC any more; skipped" -f $name) -NoConsole
                [void]$remaining.DisabledServices.Remove($entry)
                continue
            }
            # Never weaker than the Windows default when the record does not say (review 4, L3).
            $svcPlan = Get-BastionServiceUndoStartType -Name $name -Recorded ([string]$entry.Original)
            if ($svcPlan.Reason) { [void]$notes.Add(("Service {0}: {1}" -f $name, $svcPlan.Reason)) }
            if (-not $svcPlan.StartType) {
                [void]$remaining.DisabledServices.Remove($entry)
                continue
            }
            $st = [string]$svcPlan.StartType
            try {
                Set-Service -Name $name -StartupType $st -ErrorAction Stop
                $restored++
                [void]$remaining.DisabledServices.Remove($entry)
                Write-Status (Get-BastionServiceUndoStatusText -Name $name -Recorded ([string]$entry.Original) -Plan $svcPlan) "Applied"
                if ($name -eq "Spooler" -and $st -eq "Automatic") {
                    try { Start-Service -Name Spooler -ErrorAction Stop } catch {
                        Write-Status ("Print Spooler is set to Automatic but did not start now ({0}); it starts after a restart." -f $_.Exception.Message) "Warn"
                    }
                }
            } catch {
                [void]$failed.Add(("Service {0} (to {1}): {2}" -f $name, $st, $_.Exception.Message))
            }
        }
        if (-not $spoolerRecorded) {
            $sp = Get-ServiceState "Spooler"
            if ($sp -and [string]$sp.StartType -eq "Disabled") {
                [void]$notes.Add("Print Spooler (printing) is off, and this record did not say how it was before Apply, so Undo left it as it is. To print again: Recovery (main menu 9) > 2 Services > Print Spooler.")
            }
        }

        # Firewall rules: 16.0.2+ records name the exact inbound rules Bastion turned off per group.
        # A group without an entry comes from a 16.0.1 or earlier file, which cannot say which rules
        # were on before Apply: only the rules Windows turns on by default are turned on (review 5).
        $ruleRecords = @{}
        # Windows' default-on inbound rules, read once when a group-only record needs them (review 5).
        $shippedOn = $null
        foreach ($r in @($undoData.FirewallRulePriors)) {
            if ($r -and $r.Group) { $ruleRecords[([string]$r.Group).ToLowerInvariant()] = @($r.Rules | Where-Object { $_ }) }
        }
        foreach ($g in @($undoData.FirewallGroups)) {
            if ([string]::IsNullOrWhiteSpace([string]$g)) { continue }
            $gk = ([string]$g).ToLowerInvariant()
            # Remote access and file sharing stay off, in 16.0 and 16.0.2 records alike (review 4,
            # owner rule): taken out of the record and listed once, with how to turn them on.
            if (Test-BastionUndoHeldFirewallGroup -Group ([string]$g)) {
                [void]$heldGroups.Add([string]$g)
                foreach ($old in @($remaining.FirewallRulePriors | Where-Object { $_ -and ([string]$_.Group).ToLowerInvariant() -eq $gk })) { [void]$remaining.FirewallRulePriors.Remove($old) }
                foreach ($old in @($remaining.FirewallGroups | Where-Object { ([string]$_).ToLowerInvariant() -eq $gk })) { [void]$remaining.FirewallGroups.Remove($old) }
                continue
            }
            $isRecorded = $ruleRecords.ContainsKey($gk)
            # Read the group's rules with errors on (review 2, S3): a read that fails is reported and
            # the group stays recorded. "No rules found" is not a read failure; it is handled below.
            $inbound = @()
            try {
                # 16.0.3: by name, then by group id, so Undo finds what Apply locked on Windows in another language.
                $inbound = @(Get-BastionFirewallGroupRule -DisplayGroup $g | Where-Object { $_.Direction -eq "Inbound" })
            } catch {
                $notFound = $false
                try { $notFound = ([string]$_.CategoryInfo.Category -eq "ObjectNotFound") } catch {}
                if (-not $notFound) {
                    [void]$failed.Add(("Firewall group '{0}': Bastion could not read its rules ({1})" -f $g, $_.Exception.Message))
                    continue
                }
            }
            $groupLeft = [System.Collections.Generic.List[object]]::new()
            $groupFailed = $false
            if ($isRecorded) {
                # Only the rules Bastion recorded. A recorded rule Windows no longer has is kept in
                # the record and listed, so the owner knows it was not turned back on.
                $live = Get-BastionUndoLiveRuleIndex -Rules $inbound
                $targets = [System.Collections.Generic.List[object]]::new()
                $seenLive = [System.Collections.Generic.List[object]]::new()
                foreach ($rec in $ruleRecords[$gk]) {
                    $match = Find-BastionUndoLiveRule -Record $rec -Live $live
                    $label = if ($rec.DisplayName) { [string]$rec.DisplayName } else { [string]$rec.Name }
                    if ($null -eq $match) {
                        # Windows no longer has this rule (removed by an update or an uninstall), so
                        # it can never be turned back on. It is cleared from the record and listed,
                        # like a service that is not on this PC any more (16.0.2 review 3), instead
                        # of "could not restore" on every Undo.
                        [void]$gone.Add(("'{0}' ({1})" -f $label, $g))
                        continue
                    }
                    if ($seenLive -notcontains $match) { [void]$seenLive.Add($match); [void]$targets.Add(@{ Live = $match; Rec = $rec }) }
                }
                foreach ($t in $targets) {
                    try {
                        Set-NetFirewallRule -InputObject $t.Live -Enabled True -Confirm:$false -ErrorAction Stop
                        $restored++
                    } catch {
                        $label = if ($t.Live.DisplayName) { [string]$t.Live.DisplayName } else { [string]$t.Live.Name }
                        [void]$failed.Add(("Firewall rule '{0}' ({1}): {2}" -f $label, $g, $_.Exception.Message))
                        [void]$groupLeft.Add($t.Rec)
                    }
                }
            } else {
                # A 16.0.1 or earlier record names only the group, so there is no rule to miss.
                # Review 5: it cannot say which rules were on, so Undo turns on only the rules
                # Windows itself turns on by default, never the whole group.
                if ($inbound.Count -eq 0) {
                    [void]$notes.Add(("Firewall group '{0}': Windows has no inbound rules in this group now, so there was nothing to turn back on." -f $g))
                }
                if ($null -eq $shippedOn) { $shippedOn = Get-BastionFirewallShippedOnInboundRuleSet }
                $legacyPlan = Get-BastionLegacyFirewallGroupUndoPlan -Inbound $inbound -Shipped $shippedOn
                if ($inbound.Count -gt 0 -and $legacyPlan.Reason) {
                    Write-Log ("Undo: firewall defaults list not read ({0}); group {1} left as it is" -f $legacyPlan.Reason, $g) -Level Warning -NoConsole
                    [void]$failed.Add(("Firewall group '{0}': this undo record is from an older Bastion and does not say which of its rules were on, and Bastion could not read Windows' own list of default firewall rules ({1}). To stay safe it turned none of them on and kept the group in its record, so a later Undo can try again. To turn network discovery on yourself: Settings > Network and internet > Advanced network settings > Advanced sharing settings." -f $g, $legacyPlan.Reason))
                    $groupFailed = $true
                    $inbound = @()
                } elseif ($inbound.Count -gt 0) {
                    $inbound = @($legacyPlan.Enable)
                    [void]$notes.Add((Get-BastionLegacyFirewallGroupNoteText -Group ([string]$g) -Enabled $inbound.Count -LeftOff ([int]$legacyPlan.LeftOff)))
                }
                foreach ($rule in $inbound) {
                    try {
                        Set-NetFirewallRule -InputObject $rule -Enabled True -Confirm:$false -ErrorAction Stop
                        $restored++
                    } catch {
                        $label = if ($rule.DisplayName) { [string]$rule.DisplayName } else { [string]$rule.Name }
                        [void]$failed.Add(("Firewall rule '{0}' ({1}): {2}" -f $label, $g, $_.Exception.Message))
                        $groupFailed = $true
                    }
                }
            }
            # Take the group out of what is left, or keep only its unrestored rules.
            foreach ($old in @($remaining.FirewallRulePriors | Where-Object { $_ -and ([string]$_.Group).ToLowerInvariant() -eq $gk })) { [void]$remaining.FirewallRulePriors.Remove($old) }
            if ($groupLeft.Count -gt 0) {
                [void]$remaining.FirewallRulePriors.Add([PSCustomObject]@{ Group = [string]$g; Rules = @($groupLeft) })
            } elseif (-not $groupFailed) {
                foreach ($old in @($remaining.FirewallGroups | Where-Object { ([string]$_).ToLowerInvariant() -eq $gk })) { [void]$remaining.FirewallGroups.Remove($old) }
            }
        }

        if ($heldGroups.Count -gt 0) {
            [void]$notes.Add((Get-BastionHeldFirewallGroupsText -Groups @($heldGroups)))
        }
        if ($gone.Count -gt 0) {
            [void]$notes.Add(("Windows no longer has these firewall rules, so there was nothing to turn back on; Bastion took them out of its undo record: {0}." -f ($gone -join ", ")))
        }

        # Firewall profiles (on, default inbound, default outbound), recorded by 16.0.2 and later.
        $profilePriors = @($undoData.FirewallProfilePriors | Where-Object { $_ })
        $fwRestored = [System.Collections.Generic.List[string]]::new()
        foreach ($fp in $profilePriors) {
            # Owner rule (review 4): every profile ends ON, set explicitly; inbound ends Block when
            # the record says Allow; outbound as recorded (Get-BastionFirewallProfileUndoPlan).
            $fwPlan = Get-BastionFirewallProfileUndoPlan -Prior $fp
            try {
                Set-NetFirewallProfile -Name $fwPlan.Name -Enabled $fwPlan.Enabled -DefaultInboundAction $fwPlan.DefaultInboundAction -DefaultOutboundAction $fwPlan.DefaultOutboundAction -ErrorAction Stop
                [void]$fwRestored.Add([string]$fwPlan.Name)
                $restored++
                [void]$remaining.FirewallProfilePriors.Remove($fp)
                Write-Status (Get-BastionFirewallProfileUndoStatusText -Plan $fwPlan) "Applied"
                if (@($fwPlan.Kept).Count -gt 0) {
                    [void]$notes.Add(("Windows Firewall for {0} networks: the record says {1} before Apply. Bastion kept the firewall on and blocking incoming connections, because Bastion never leaves your PC less protected than Windows does by default. If you really need it changed, do it yourself: Windows Security > Firewall and network protection." -f $fwPlan.Name, (@($fwPlan.Kept) -join " and ")))
                }
            } catch {
                [void]$failed.Add(("Firewall profile {0}: {1}" -f $fp.Name, $_.Exception.Message))
            }
        }
        # Every network type ends ON, set explicitly, whenever Undo touches the firewall (review 4,
        # owner rule): an older record (16.0.1 or earlier) has no profile settings at all, and a
        # record may name only some profiles. Those not restored above are turned on here.
        $fwHasData = ($profilePriors.Count -gt 0) -or (@($undoData.FirewallGroups | Where-Object { $_ }).Count -gt 0)
        $fwMissing = @(Get-BastionFirewallProfilesToForceOn -Restored @($fwRestored) -HasFirewallData $fwHasData)
        if ($fwMissing.Count -gt 0) {
            try {
                Set-NetFirewallProfile -Name $fwMissing -Enabled "True" -ErrorAction Stop
                if ($profilePriors.Count -eq 0) {
                    [void]$notes.Add("The Bastion version that ran Apply did not record the firewall profile settings, so Bastion made sure Windows Firewall is on for every network type. Incoming connections stay blocked unless a rule allows them.")
                } else {
                    [void]$notes.Add(("The undo record had no firewall settings for {0} networks, so Bastion made sure Windows Firewall is on for them." -f ($fwMissing -join ", ")))
                }
            } catch {
                [void]$failed.Add(("Windows Firewall: Bastion could not make sure it is on for {0} networks ({1}). Check it in Windows Security > Firewall and network protection." -f ($fwMissing -join ", "), $_.Exception.Message))
            }
        }

        # DNS: the encrypted snapshot. Adapters that fail stay recorded; another account's blob stays as it is.
        if (Test-BastionUndoHasDnsSnapshot -UndoData $undoData) {
            Write-Host "  [DNS] Restoring prior DNS from encrypted snapshot..." -ForegroundColor Cyan
            $snap = Get-BastionDnsSnapshotFromUndo -UndoData $undoData
            if ($snap) {
                $res = Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru
                $restored += [int]$res.Restored
                foreach ($row in @($res.Failed)) { [void]$failed.Add(("DNS on {0}: {1}" -f $row.Name, $row.Error)) }
                if (@($res.Failed).Count -gt 0) {
                    $left = [ordered]@{ CapturedAt = $snap.CapturedAt; Version = 2; Adapters = @($res.Failed | ForEach-Object { $_.Row }) }
                    $blob = Protect-BastionBlob -PlainText ($left | ConvertTo-Json -Depth 8 -Compress)
                    # Written now by this account, so this account is the one that can read it. If
                    # the blob cannot be made, the whole earlier snapshot stays (nothing is lost).
                    if ($blob) { $remaining.DnsSnapshotProtected = $blob; $remaining.DnsAccount = Get-BastionCurrentAccountName }
                } else {
                    [void]$remaining.Remove("DnsSnapshotProtected")
                }
            } else {
                [void]$failed.Add("DNS settings: " + (Get-BastionUndoReadFailureText -UndoData $undoData -What "DNS settings" -Fallback "set DNS in Recovery (main menu 9) > Network." -Part Dns))
                Write-Host "  [DNS] DNS was not changed." -ForegroundColor Yellow
            }
        }

        # Remote Desktop host.
        if ($undoData.RdpHostLocked) {
            $prior = Get-BastionRdpHostPriorFromUndo -UndoData $undoData
            if ($prior) {
                # Owner rule (review 4): Undo never turns Remote Desktop on and never starts its
                # service. It stays off (1, the Windows default); TermService at most Manual.
                $rdpPlan = Get-BastionRdpUndoPlan -Prior $prior
                Write-Host "  [RDP host] Remote Desktop stays off; setting its service start type..." -ForegroundColor Cyan
                try {
                    $path = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
                    Set-ItemProperty -Path $path -Name fDenyTSConnections -Value $rdpPlan.Deny -Type DWord -Force -ErrorAction Stop
                    Set-Service -Name TermService -StartupType $rdpPlan.StartType -ErrorAction Stop
                    Write-Status ("Remote Desktop kept off; Remote Desktop Services start type {0}" -f $rdpPlan.StartType) "Applied"
                    $restored++
                    [void]$remaining.Remove("RdpHostPriorProtected")
                    if ($rdpPlan.WasOn) { [void]$notes.Add((Get-BastionRdpKeptOffText)) }
                } catch {
                    [void]$failed.Add(("Remote Desktop host: {0}" -f $_.Exception.Message))
                }
            } elseif ($undoData.RdpHostPriorProtected) {
                [void]$failed.Add("Remote Desktop settings: " + (Get-BastionUndoReadFailureText -UndoData $undoData -What "Remote Desktop settings" -Fallback "use Recovery (main menu 9) > Network > Remote access." -Part Rdp))
                Write-Host "  [RDP host] Remote Desktop was not changed." -ForegroundColor Yellow
            } elseif ($undoData.RdpHostPrior) {
                # A plaintext record from an intermediate build is not trusted (review 4).
                [void]$notes.Add("This undo record kept the Remote Desktop settings without protection, so Bastion did not use them. Remote Desktop stays off. If you used it, turn it on yourself: Settings > System > Remote Desktop.")
            }
        }
        $finished = $true

    } finally {
        # Retire the record, keeping only what was not restored, so a later Apply and Undo start
        # from the state after this Undo. Runs on Ctrl+C and on errors too.
        $done = Complete-BastionUndoRecord -Remaining $remaining
        if (-not $finished) {
            Write-Host ""
            Write-Host "  Undo was stopped part way. What it already restored was taken out of the undo record;" -ForegroundColor Yellow
            Write-Host "  run Undo again to restore the rest, or use System Restore." -ForegroundColor Yellow
            Write-Log ("Undo stopped part way: restored={0}; the record keeps only what was not restored" -f $restored) -Level Warning -NoConsole
        }
    }

    Write-Host ""
    if ($failed.Count -eq 0) {
        Write-Host ("  Undo finished: restored {0}, could not restore 0." -f $restored) -ForegroundColor Green
    } else {
        Write-Host ("  Undo finished: restored {0}, could not restore {1}:" -f $restored, $failed.Count) -ForegroundColor Yellow
        foreach ($f in $failed) { Write-Host ("    - {0}" -f $f) -ForegroundColor Yellow }
        Write-Host "  What to do: the items above are still recorded, so you can run Undo again after fixing the cause" -ForegroundColor White
        Write-Host "  (for DNS or Remote Desktop saved by another account, sign in as that account). Or set them by hand" -ForegroundColor White
        Write-Host "  in the Recovery hubs (main menu 9), or use System Restore." -ForegroundColor White
    }
    foreach ($n in $notes) { Write-Host ("  Note: {0}" -f $n) -ForegroundColor Cyan }
    if ($done -and $done.Ok -eq $false) {
        Write-Host ("  Important: move {0} out of its folder before your next Apply (see the message above)." -f $script:undoFile) -ForegroundColor Red
    }
    Write-Host "  Undo is partial by design (it does not reinstall apps or reverse every setting). Next step if issues remain: System Restore." -ForegroundColor DarkGray
    Write-Log ("Undo finished: restored={0} failed={1}" -f $restored, $failed.Count) -NoConsole
    Wait-ForKey
}

# -----------------------------------------------------------------------------
# Get-CopilotM365Status
#   Live detection for Copilot / Office Hub Appx, provisioned packages, policy
#   TurnOffWindowsCopilot, taskbar ShowCopilotButton, and Office Click-to-Run.
#   NeedsWork is true if policy off is missing, button not hidden, or Appx present.
# -----------------------------------------------------------------------------
function Get-CopilotM365Status {
    $pkgs = @()
    try {
        $pkgs = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match $script:CopilotM365PackageMatch
        } | Select-Object Name, PackageFullName, Version)
    } catch {}
    $prov = @()
    try {
        $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {
            $_.DisplayName -match $script:CopilotM365PackageMatch -or $_.PackageName -match $script:CopilotM365PackageMatch
        } | Select-Object DisplayName, PackageName)
    } catch {}
    $policyOff = $false
    try {
        $v = (Get-ItemProperty "HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot" -Name TurnOffWindowsCopilot -ErrorAction SilentlyContinue).TurnOffWindowsCopilot
        if ($v -eq 1) { $policyOff = $true }
    } catch {}
    try {
        $v2 = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" -Name TurnOffWindowsCopilot -ErrorAction SilentlyContinue).TurnOffWindowsCopilot
        if ($v2 -eq 1) { $policyOff = $true }
    } catch {}
    $buttonHidden = $false
    try {
        $b = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name ShowCopilotButton -ErrorAction SilentlyContinue).ShowCopilotButton
        if ($b -eq 0) { $buttonHidden = $true }
    } catch {}
    $officeC2R = Test-Path -LiteralPath "C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeClickToRun.exe"
    return [PSCustomObject]@{
        UserPackages     = $pkgs
        Provisioned      = $prov
        PolicyOff        = $policyOff
        ButtonHidden     = $buttonHidden
        OfficeClickToRun = $officeC2R
        HasAppx          = ($pkgs.Count -gt 0)
        NeedsWork        = (-not $policyOff) -or (-not $buttonHidden) -or ($pkgs.Count -gt 0)
    }
}

# -----------------------------------------------------------------------------
# Invoke-CopilotM365Hardening
#   Apply path for CopilotM365 section (and Recovery "safe all"): policy keys,
#   hide taskbar button, remove matching user Appx; optional provisioned remove.
#   Never uninstalls full Microsoft 365 Click-to-Run (Office suite).
# -----------------------------------------------------------------------------
function Invoke-CopilotM365Hardening {
    param([switch]$IncludeProvisioned)
    Write-Host "  [CopilotM365]" -ForegroundColor Cyan
    $status = Get-CopilotM365Status
    if ($status.HasAppx) {
        Write-Host "    Detected user packages:" -ForegroundColor Yellow
        foreach ($p in $status.UserPackages) {
            Write-Host ("      - {0} ({1})" -f $p.Name, $p.Version) -ForegroundColor DarkGray
        }
    } else {
        Write-Host "    No matching Copilot / Office Hub user Appx detected." -ForegroundColor DarkGray
    }
    if ($status.OfficeClickToRun) {
        Write-Host "    Microsoft 365 Click-to-Run is installed (full Office suite)." -ForegroundColor Yellow
        Write-Host "    Apply will NOT uninstall Word/Excel/Outlook. Use Recovery option 4 item 3 for that." -ForegroundColor DarkGray
    }

    # Policy + taskbar
    try {
        foreach ($key in @(
            "HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot",
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot"
        )) {
            if (-not (Test-Path $key)) { New-Item $key -Force -ErrorAction Stop | Out-Null }
            $cur = $null
            try { $cur = (Get-ItemProperty $key -Name TurnOffWindowsCopilot -ErrorAction SilentlyContinue).TurnOffWindowsCopilot } catch {}
            if ($cur -eq 1) {
                Write-Status "TurnOffWindowsCopilot already set ($key)" "Already"
            } else {
                New-ItemProperty $key -Name TurnOffWindowsCopilot -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                Write-Status "TurnOffWindowsCopilot set ($key)" "Applied"
            }
        }
    } catch {
        Write-Status ("Copilot policy: {0}" -f $_.Exception.Message) "Warn"
    }
    try {
        $adv = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
        if (-not (Test-Path $adv)) { New-Item $adv -Force -ErrorAction Stop | Out-Null }
        $cur = $null
        try { $cur = (Get-ItemProperty $adv -Name ShowCopilotButton -ErrorAction SilentlyContinue).ShowCopilotButton } catch {}
        if ($cur -eq 0) {
            Write-Status "ShowCopilotButton already hidden" "Already"
        } else {
            New-ItemProperty $adv -Name ShowCopilotButton -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Write-Status "ShowCopilotButton hidden (sign-out may be required)" "Applied"
        }
    } catch {
        Write-Status ("Taskbar Copilot button: {0}" -f $_.Exception.Message) "Warn"
    }

    # User Appx removal
    $status2 = Get-CopilotM365Status
    if ($status2.UserPackages.Count -eq 0) {
        Write-Status "No Copilot/Office Hub user Appx to remove" "Already"
    } else {
        foreach ($p in $status2.UserPackages) {
            try {
                Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop
                Write-Status ("Removed Appx: {0}" -f $p.Name) "Applied"
            } catch {
                Write-Status ("Could not remove {0}: {1}" -f $p.Name, $_.Exception.Message) "Warn"
            }
        }
    }

    if ($IncludeProvisioned) {
        try {
            $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {
                $_.DisplayName -match $script:CopilotM365PackageMatch -or $_.PackageName -match $script:CopilotM365PackageMatch
            })
            foreach ($pp in $prov) {
                try {
                    Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null
                    Write-Status ("Removed provisioned: {0}" -f $pp.DisplayName) "Applied"
                } catch {
                    Write-Status ("Provisioned skip {0}: {1}" -f $pp.DisplayName, $_.Exception.Message) "Warn"
                }
            }
        } catch {
            Write-Status ("Provisioned query failed: {0}" -f $_.Exception.Message) "Warn"
        }
    }

    Write-Host "    Note: Full Microsoft 365 desktop apps are unchanged unless you use Recovery > Office remover." -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
# Invoke-CopilotM365Removal
#   Recovery Apps/UI > Copilot submenu. Interactive steps 1-5: policy, user Appx,
#   provisioned packages, destructive full Office C2R uninstall (YES gate), or
#   safe batch (1+2+3). Live status repaints each loop.
# -----------------------------------------------------------------------------
function Invoke-CopilotM365Removal {
    while ($true) {
        Clear-BastionScreen
        Write-Header "COPILOT / M365 TOOLS"
        $st = Get-CopilotM365Status
        Write-Host "  Detection" -ForegroundColor Cyan
        if ($st.HasAppx) {
            foreach ($p in $st.UserPackages) {
                Write-Host ("    Appx: {0} v{1}" -f $p.Name, $p.Version) -ForegroundColor Yellow
            }
        } else {
            Write-Host "    Appx: no Copilot / MicrosoftOfficeHub packages found" -ForegroundColor Green
        }
        Write-Host ("    Policy TurnOffWindowsCopilot: {0}" -f $(if ($st.PolicyOff) { "ON (Copilot disabled)" } else { "off / not set" })) `
            -ForegroundColor $(if ($st.PolicyOff) { "Green" } else { "Yellow" })
        Write-Host ("    Taskbar ShowCopilotButton hidden: {0}" -f $(if ($st.ButtonHidden) { "yes" } else { "no" })) `
            -ForegroundColor $(if ($st.ButtonHidden) { "Green" } else { "Yellow" })
        Write-Host ("    Office Click-to-Run present: {0}" -f $(if ($st.OfficeClickToRun) { "yes (full M365 possible)" } else { "no" })) `
            -ForegroundColor $(if ($st.OfficeClickToRun) { "Yellow" } else { "DarkGray" })
        Write-Host ""
        Write-Host "  1  Apply policy + hide Copilot taskbar button" -ForegroundColor Green
        Write-Host "  2  Remove Copilot / Office Hub Appx (user)" -ForegroundColor Green
        Write-Host "  3  Remove provisioned Copilot / Office Hub packages" -ForegroundColor Yellow
        Write-Host "  4  Official Office Click-to-Run uninstall (FULL M365 - destructive)" -ForegroundColor Red
        Write-Host "  5  Run all safe steps (1+2+3, not full Office uninstall)" -ForegroundColor Cyan
        Write-Host "  0  Back" -ForegroundColor DarkGray
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5")
        switch ($c) {
            "0" { return }
            "1" {
                try {
                    foreach ($key in @(
                        "HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot",
                        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot"
                    )) {
                        if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
                        New-ItemProperty $key -Name TurnOffWindowsCopilot -Value 1 -PropertyType DWord -Force | Out-Null
                    }
                    $adv = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
                    if (-not (Test-Path $adv)) { New-Item $adv -Force | Out-Null }
                    New-ItemProperty $adv -Name ShowCopilotButton -Value 0 -PropertyType DWord -Force | Out-Null
                    Write-Host "  Policy applied. Sign out may be required for taskbar." -ForegroundColor Green
                } catch {
                    Write-Host ("  Failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
                }
                Wait-ForKey "Press any key to return to the Copilot / M365 menu..."
            }
            "2" {
                $st2 = Get-CopilotM365Status
                if ($st2.UserPackages.Count -eq 0) {
                    Write-Host "  Nothing to remove." -ForegroundColor Green
                } else {
                    foreach ($p in $st2.UserPackages) {
                        try {
                            Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop
                            Write-Host ("  Removed: {0}" -f $p.Name) -ForegroundColor Green
                        } catch {
                            Write-Host ("  Failed {0}: {1}" -f $p.Name, $_.Exception.Message) -ForegroundColor Red
                        }
                    }
                }
                Wait-ForKey "Press any key to return to the Copilot / M365 menu..."
            }
            "3" {
                try {
                    $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {
                        $_.DisplayName -match $script:CopilotM365PackageMatch -or $_.PackageName -match $script:CopilotM365PackageMatch
                    })
                    if ($prov.Count -eq 0) {
                        Write-Host "  No matching provisioned packages." -ForegroundColor Green
                    } else {
                        foreach ($pp in $prov) {
                            try {
                                Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null
                                Write-Host ("  Removed provisioned: {0}" -f $pp.DisplayName) -ForegroundColor Green
                            } catch {
                                Write-Host ("  Failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
                            }
                        }
                    }
                } catch {
                    Write-Host ("  Query failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
                }
                Wait-ForKey "Press any key to return to the Copilot / M365 menu..."
            }
            "4" {
                Write-Host "  This launches Microsoft's Office Click-to-Run uninstall for the FULL suite." -ForegroundColor Red
                Write-Host "  Create a restore point first (main menu 13 / R)." -ForegroundColor Yellow
                if ((Read-ConfirmYes -Prompt "  Type YES to launch Office uninstall") -ne $true) {
                    Write-Host "  Cancelled." -ForegroundColor Yellow
                    Wait-ForKey "Press any key to return to the Copilot / M365 menu..."
                    continue
                }
                $c2r = "C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeClickToRun.exe"
                if (Test-Path -LiteralPath $c2r) {
                    try {
                        Start-Process -FilePath $c2r -ArgumentList "scenario=install scenariosubtype=ARP sourcetype=None productstoremove=AllProducts displaylevel=True" -Wait
                        Write-Host "  Office remover finished (check Programs and Features)." -ForegroundColor Green
                    } catch {
                        Write-Host ("  Launch failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
                    }
                } else {
                    Write-Host "  Office Click-to-Run not found." -ForegroundColor Yellow
                }
                Wait-ForKey "Press any key to return to the Copilot / M365 menu..."
            }
            "5" {
                Invoke-CopilotM365Hardening -IncludeProvisioned
                Wait-ForKey "Press any key to return to the Copilot / M365 menu..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Get-BastionFirewallGroupRule
#   The rules of a firewall group by its English name, as Bastion's lists use it. Windows in
#   another language shows other group names (DisplayGroup), so when Windows has no group by the
#   English name, the LAN groups are looked up by their language-independent group id (the rule's
#   Group property, the same on every language; read on Windows 11 build 26300, December 19, 2026).
#   16.0.3 (PR #119 follow-up). Read only. Throws like Get-NetFirewallRule when neither finds it.
# -----------------------------------------------------------------------------
$script:BastionFirewallGroupIds = @{
    "File and Printer Sharing"                = "@FirewallAPI.dll,-28502"
    "File and Printer Sharing over SMBDirect" = "@FirewallAPI.dll,-28602"
    "Network Discovery"                       = "@FirewallAPI.dll,-32752"
    "mDNS"                                    = "@%SystemRoot%\system32\firewallapi.dll,-37302"
}
function Get-BastionFirewallGroupRule {
    param([Parameter(Mandatory)][string]$DisplayGroup)
    try {
        return @(Get-NetFirewallRule -DisplayGroup $DisplayGroup -ErrorAction Stop)
    } catch {
        $missing = ([string]$_.CategoryInfo.Category -eq "ObjectNotFound") -or ([string]$_.Exception.Message -match 'No MSFT_NetFirewallRule objects found')
        $id = $null
        foreach ($k in @($script:BastionFirewallGroupIds.Keys)) { if ([string]::Equals($k, $DisplayGroup, [StringComparison]::OrdinalIgnoreCase)) { $id = $script:BastionFirewallGroupIds[$k] } }
        if (-not $missing -or -not $id) { throw }
        return @(Get-NetFirewallRule -Group $id -ErrorAction Stop)
    }
}

# -----------------------------------------------------------------------------
# Get-BastionFirewallGroupInboundStatus
#   Classify a Windows firewall DisplayGroup for Recovery UI:
#     NOT PRESENT - no inbound rules in group (edition/feature missing)
#     OPEN        - at least one inbound Allow rule is enabled
#     LOCKED      - group present but no enabled inbound Allows (Bastion style)
#   Does not read profile-level Inbound=Block; only named group rules.
# -----------------------------------------------------------------------------
function Get-BastionFirewallGroupInboundStatus {
    param([Parameter(Mandatory)][string]$DisplayGroup)
    $all = @()
    $enabledAllow = @()
    try {
        $all = @(Get-BastionFirewallGroupRule -DisplayGroup $DisplayGroup |
            Where-Object { $_.Direction -eq "Inbound" })
        $enabledAllow = @($all | Where-Object {
            ($_.Enabled -eq $true -or $_.Enabled -eq "True") -and $_.Action -eq "Allow"
        })
    } catch {}
    $present = $all.Count -gt 0
    $open = $enabledAllow.Count -gt 0
    $label = if (-not $present) { "NOT PRESENT" } elseif ($open) { "OPEN" } else { "LOCKED" }
    return [PSCustomObject]@{
        DisplayGroup       = $DisplayGroup
        Present            = $present
        Open               = $open
        EnabledAllowCount  = $enabledAllow.Count
        InboundRuleCount   = $all.Count
        Label              = $label
    }
}

# -----------------------------------------------------------------------------
# Enable-BastionFirewallGroupInbound
#   Recovery helper: turn on inbound rules in DisplayGroup (opens the path; more exposure).
#   -WindowsDefaultOnly (the LAN groups): only the rules Windows itself turns on by default.
#   Without it (remote access groups, which the customer opens on purpose): every inbound rule.
# -----------------------------------------------------------------------------
function Enable-BastionFirewallGroupInbound {
    param(
        [Parameter(Mandatory)][string]$DisplayGroup,
        [switch]$WindowsDefaultOnly
    )
    # Owner decision (16.0.2 review 6): Bastion never turns remote access rules on itself. The
    # Recovery screens open Windows' own setting instead, so Windows turns on only what it needs.
    foreach ($rg in @($script:RemoteAccessFirewallGroups)) {
        if ([string]::Equals([string]$rg, $DisplayGroup, [StringComparison]::OrdinalIgnoreCase)) {
            Write-Status ("Bastion does not turn the '{0}' firewall rules on itself. Turn it on in Windows instead (Bastion's Remote access screen shows where), so Windows turns on only what it needs. Nothing was changed." -f $DisplayGroup) "Info"
            Write-Log ("Enable-BastionFirewallGroupInbound refused for remote access group {0}" -f $DisplayGroup) -NoConsole
            return $false
        }
    }
    $sharingPath = "Settings > Network and internet > Advanced network settings > Advanced sharing settings"
    try {
        $rules = @(Get-BastionFirewallGroupRule -DisplayGroup $DisplayGroup |
            Where-Object { $_.Direction -eq "Inbound" })
        if ($rules.Count -eq 0) {
            Write-Status ("No inbound rules found for group: {0}" -f $DisplayGroup) "Warn"
            return $false
        }
        if ($WindowsDefaultOnly) {
            # WHY (review 5, owner rule "we never lower security"): turning on every rule of a LAN
            # group opened Network Discovery on Domain and Public networks too (27 rules; Windows
            # ships 12 on, for private networks). Same source as Undo: Windows' own default list.
            $plan = Get-BastionLegacyFirewallGroupUndoPlan -Inbound $rules -Shipped (Get-BastionFirewallShippedOnInboundRuleSet)
            if ($plan.Reason) {
                Write-Status ("Bastion could not read Windows' own list of default firewall rules, so to stay safe it turned none of the '{0}' rules on. Nothing was changed. You can turn it on in Windows: {1}. The details are in Bastion's log." -f $DisplayGroup, $sharingPath) "Failed"
                Write-Log ("Enable-BastionFirewallGroupInbound group={0} nothing turned on: default list unreadable: {1}" -f $DisplayGroup, $plan.Reason) -Level Warning -NoConsole
                return $false
            }
            if (@($plan.Enable).Count -eq 0) {
                Write-Status ("Windows turns none of the '{0}' rules on by default, so Bastion left all {1} off. To turn it on for your home network, use Windows: Settings > Network and internet > Advanced network settings > Advanced sharing settings > Private networks." -f $DisplayGroup, $rules.Count) "Info"
                Write-Log ("Enable-BastionFirewallGroupInbound group={0} no Windows default rules; left {1} off" -f $DisplayGroup, $rules.Count) -NoConsole
                return $false
            }
            $rules = @($plan.Enable)
        }
        $n = 0
        foreach ($rule in $rules) {
            try {
                Set-NetFirewallRule -InputObject $rule -Enabled True -Confirm:$false -ErrorAction Stop
                $n++
            } catch {
                Write-Status ("Windows would not turn on the rule '{0}' in {1}, so it stays off. The details are in Bastion's log." -f $rule.DisplayName, $DisplayGroup) "Warn"
                Write-Log ("Enable-BastionFirewallGroupInbound group={0} rule={1} failed: {2}" -f $DisplayGroup, $rule.Name, $_.Exception.Message) -Level Warning -NoConsole
            }
        }
        if ($WindowsDefaultOnly) {
            Write-Status ("Turned on {0} inbound rule(s) in {1}: only the ones Windows turns on by default; left {2} off" -f $n, $DisplayGroup, $plan.LeftOff) "Applied"
        } else {
            Write-Status ("Enabled {0} inbound rule(s) in {1}" -f $n, $DisplayGroup) "Applied"
        }
        Write-Log ("Enable-BastionFirewallGroupInbound group={0} count={1}" -f $DisplayGroup, $n) -NoConsole
        return $true
    } catch {
        $missing = ([string]$_.CategoryInfo.Category -eq "ObjectNotFound") -or ([string]$_.Exception.Message -match 'No MSFT_NetFirewallRule objects found')
        if ($missing) {
            Write-Status ("Windows on this PC has no firewall group named '{0}', under that name or Windows' own group id. Nothing was changed. You can turn it on in Windows: {1}." -f $DisplayGroup, $sharingPath) "Warn"
            Write-Log ("Enable-BastionFirewallGroupInbound group={0} not found: {1}" -f $DisplayGroup, $_.Exception.Message) -Level Warning -NoConsole
            return $false
        }
        Write-Status ("Bastion could not read the '{0}' firewall rules, so nothing was changed. Restart the PC and try again, or turn it on in Windows: {1}. The details are in Bastion's log." -f $DisplayGroup, $sharingPath) "Failed"
        Write-Log ("Enable-BastionFirewallGroupInbound group={0} failed: {1}" -f $DisplayGroup, $_.Exception.Message) -Level Warning -NoConsole
        return $false
    }
}

# -----------------------------------------------------------------------------
# Disable-BastionFirewallGroupInbound
#   Bastion Apply style: disable currently enabled inbound rules in the group
#   (LOCKED). Leaves already-disabled rules alone. Profile Inbound=Block untouched.
# -----------------------------------------------------------------------------
function Disable-BastionFirewallGroupInbound {
    param([Parameter(Mandatory)][string]$DisplayGroup)
    # Bastion Apply style: disable currently enabled inbound rules in the group.
    try {
        $rules = @(Get-BastionFirewallGroupRule -DisplayGroup $DisplayGroup |
            Where-Object {
                $_.Direction -eq "Inbound" -and (
                    $_.Enabled -eq $true -or $_.Enabled -eq "True"
                )
            })
        if ($rules.Count -eq 0) {
            Write-Status ("Already locked / no enabled inbound rules: {0}" -f $DisplayGroup) "Already"
            return $true
        }
        $n = 0
        foreach ($rule in $rules) {
            try {
                Set-NetFirewallRule -InputObject $rule -Enabled False -Confirm:$false -ErrorAction Stop
                $n++
            } catch {
                Write-Status ("Windows would not turn off the rule '{0}' in {1}. The details are in Bastion's log." -f $rule.DisplayName, $DisplayGroup) "Warn"
                Write-Log ("Disable-BastionFirewallGroupInbound group={0} rule={1} failed: {2}" -f $DisplayGroup, $rule.Name, $_.Exception.Message) -Level Warning -NoConsole
            }
        }
        Write-Status ("Disabled {0} inbound rule(s) in {1}" -f $n, $DisplayGroup) "Applied"
        Write-Log ("Disable-BastionFirewallGroupInbound group={0} count={1}" -f $DisplayGroup, $n) -NoConsole
        return $true
    } catch {
        Write-Status ("Bastion could not read the '{0}' firewall rules, so it could not turn them off. Restart the PC and try again. The details are in Bastion's log." -f $DisplayGroup) "Failed"
        Write-Log ("Disable-BastionFirewallGroupInbound group={0} failed: {1}" -f $DisplayGroup, $_.Exception.Message) -Level Warning -NoConsole
        return $false
    }
}

# -----------------------------------------------------------------------------
# Write-BastionRemoteAccessStatusBlock
#   Paint firewall groups (Remote Desktop / Assistance / WinRM) plus system
#   fDenyTSConnections and TermService for remote-access recovery screens.
# -----------------------------------------------------------------------------
function Write-BastionRemoteAccessStatusBlock {
    Write-Host "  Live status" -ForegroundColor Cyan
    foreach ($g in $script:RemoteAccessFirewallGroups) {
        $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $g
        $color = switch ($st.Label) {
            "OPEN" { "Yellow" }
            "LOCKED" { "Green" }
            default { "DarkGray" }
        }
        $detail = if ($st.Present) {
            "{0} inbound allow rule(s) enabled; {1} inbound rule(s) total" -f $st.EnabledAllowCount, $st.InboundRuleCount
        } else {
            "group not found on this PC"
        }
        Write-Host ("    Firewall  {0,-28} {1,-11}  {2}" -f $g, $st.Label, $detail) -ForegroundColor $color
    }
    $rdp = Get-BastionRemoteDesktopSystemStatus
    $rdpColor = switch ($rdp.SystemLabel) {
        "ALLOWED" { "Yellow" }
        "DENIED" { "Green" }
        default { "DarkGray" }
    }
    $denyVal = if ($null -eq $rdp.fDenyTSConnections) { "?" } else { [string]$rdp.fDenyTSConnections }
    Write-Host ("    System    Remote Desktop allow      {0,-11}  fDenyTSConnections={1}" -f $rdp.SystemLabel, $denyVal) -ForegroundColor $rdpColor
    $svcColor = if ($rdp.ServiceStatus -eq "Running") { "Yellow" } else { "DarkGray" }
    Write-Host ("    Service   TermService               {0,-11}  StartType={1}" -f $rdp.ServiceStatus, $rdp.ServiceStartType) -ForegroundColor $svcColor
}

# -----------------------------------------------------------------------------
# Open-BastionWindowsSetting
#   Opens a Windows settings page or Control Panel tool for the customer.
#   Changes nothing itself. On failure: plain words and where to find it.
# -----------------------------------------------------------------------------
function Open-BastionWindowsSetting {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Where
    )
    try {
        Start-Process -FilePath $Target -ErrorAction Stop
        Write-Status ("Opened {0}." -f $Where) "Info"
        Write-Log ("Open-BastionWindowsSetting opened {0}" -f $Target) -NoConsole
        return $true
    } catch {
        Write-Status ("Bastion could not open {0}. Nothing was changed. Open it yourself from the Start menu. The details are in Bastion's log." -f $Where) "Warn"
        Write-Log ("Open-BastionWindowsSetting {0} failed: {1}" -f $Target, $_.Exception.Message) -Level Warning -NoConsole
        return $false
    }
}

# -----------------------------------------------------------------------------
# Show-RemoteDesktopRecoveryMenu
#   Network > Remote access > Remote Desktop. Owner decision (16.0.2 review 6):
#   Bastion never turns Remote Desktop or its firewall rules on itself. Option 1
#   explains the risk and opens Settings > System > Remote Desktop, so Windows
#   turns on only what it needs. Bastion still offers to lock and deny.
# -----------------------------------------------------------------------------
function Show-RemoteDesktopRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "REMOTE DESKTOP"
        $fw = Get-BastionFirewallGroupInboundStatus -DisplayGroup "Remote Desktop"
        $rdp = Get-BastionRemoteDesktopSystemStatus
        Write-Host "  Live status" -ForegroundColor Cyan
        Write-Host ("    Firewall group:  {0}  ({1} allow rule(s) on)" -f $fw.Label, $fw.EnabledAllowCount) `
            -ForegroundColor $(if ($fw.Open) { "Yellow" } else { "Green" })
        Write-Host ("    System allow:    {0}  (fDenyTSConnections={1})" -f $rdp.SystemLabel, $(if ($null -eq $rdp.fDenyTSConnections) { "?" } else { $rdp.fDenyTSConnections })) `
            -ForegroundColor $(if ($rdp.SystemAllowed) { "Yellow" } else { "Green" })
        Write-Host ("    TermService:     {0} / {1}" -f $rdp.ServiceStatus, $rdp.ServiceStartType) -ForegroundColor White
        Write-Host ""
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    Remote Desktop lets anyone who can reach this PC try to sign in to it. Keep it off unless you need it." -ForegroundColor DarkGray
        Write-Host "    Bastion does not turn Remote Desktop on. Windows' own setting does, and turns on only what it needs." -ForegroundColor DarkGray
        Write-Host "    Windows Home cannot be reached with Remote Desktop; it needs Pro, Enterprise or Education." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  Turn Remote Desktop on in Windows (opens Settings > System > Remote Desktop)" -ForegroundColor Yellow
        Write-Host "  2  Lock the Remote Desktop firewall rules (Bastion-style)" -ForegroundColor Green
        Write-Host "  3  Deny remote connections (fDenyTSConnections=1; stop TermService -> Manual)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                Write-Host "  Turning Remote Desktop on lets other computers sign in to this PC over the network." -ForegroundColor Yellow
                Write-Host "  Only do it if you need it, use a strong password for every account, and turn it off again after." -ForegroundColor Yellow
                Write-Host "  In the window that opens, set Remote Desktop to On and confirm. Windows turns on only what Remote Desktop needs." -ForegroundColor White
                [void](Open-BastionWindowsSetting -Target "ms-settings:remotedesktop" -Where "Settings > System > Remote Desktop")
                Wait-ForKey "Press any key to return to Remote Desktop..."
            }
            "2" {
                Write-Host ""
                if ((Read-YesNo -Prompt "  Lock Remote Desktop firewall group (Y/N)?") -eq "Y") {
                    [void](Disable-BastionFirewallGroupInbound -DisplayGroup "Remote Desktop")
                }
                Wait-ForKey "Press any key to return to Remote Desktop..."
            }
            "3" {
                Write-Host ""
                Write-Host "  Denies new Remote Desktop logons via fDenyTSConnections=1 and stops TermService." -ForegroundColor White
                if ((Read-YesNo -Prompt "  Deny system RDP and stop TermService (Y/N)?") -eq "Y") {
                    [void](Disable-BastionRemoteDesktopSystem -StopService)
                }
                Wait-ForKey "Press any key to return to Remote Desktop..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-RemoteAssistanceRecoveryMenu / Show-WinRmRecoveryMenu
#   Owner decision (16.0.2 review 6): explain, then open Windows' own setting
#   (Remote Assistance: System Properties, Remote tab) or give plain steps
#   (WinRM has no Settings page). Bastion only offers to lock.
# -----------------------------------------------------------------------------
function Show-RemoteGroupStatusLine {
    param([Parameter(Mandatory)][string]$DisplayGroup)
    $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $DisplayGroup
    Write-Host "  Live status" -ForegroundColor Cyan
    Write-Host ("    Firewall group '{0}': {1} ({2} allow rule(s) on of {3})" -f $DisplayGroup, $st.Label, $st.EnabledAllowCount, $st.InboundRuleCount) `
        -ForegroundColor $(if ($st.Open) { "Yellow" } else { "Green" })
    if (-not $st.Present) { Write-Host "    This rule group was not found. This edition of Windows may not include it." -ForegroundColor Yellow }
    Write-Host ""
}

function Show-RemoteAssistanceRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "REMOTE ASSISTANCE"
        Show-RemoteGroupStatusLine -DisplayGroup "Remote Assistance"
        Write-Host "  Remote Assistance lets a helper you invite see or control this PC while you watch." -ForegroundColor White
        Write-Host "  Bastion does not turn it on. Windows' own setting does, and turns on only what it needs." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  Turn Remote Assistance on in Windows (opens System Properties > Remote)" -ForegroundColor Yellow
        Write-Host "  2  Lock the Remote Assistance firewall rules (Bastion-style)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                Write-Host "  Only invite people you trust, and only while you need help. Turn it off again after." -ForegroundColor Yellow
                Write-Host "  In the window that opens, on the Remote tab, tick 'Allow Remote Assistance connections to this computer' and click OK." -ForegroundColor White
                [void](Open-BastionWindowsSetting -Target (Join-Path $env:windir "System32\SystemPropertiesRemote.exe") -Where "System Properties > Remote")
                Wait-ForKey "Press any key to return to Remote Assistance..."
            }
            "2" {
                Write-Host ""
                if ((Read-YesNo -Prompt "  Lock firewall group 'Remote Assistance' (Y/N)?") -eq "Y") {
                    [void](Disable-BastionFirewallGroupInbound -DisplayGroup "Remote Assistance")
                }
                Wait-ForKey "Press any key to return to Remote Assistance..."
            }
        }
    }
}

function Show-WinRmRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "WINRM / WINDOWS REMOTE MANAGEMENT"
        Show-RemoteGroupStatusLine -DisplayGroup "Windows Remote Management"
        Write-Host "  WinRM lets administrators run commands on this PC from another computer (PowerShell remoting)." -ForegroundColor White
        Write-Host "  A normal home or office PC does not need it." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  How to turn WinRM on (Bastion does not turn it on)" -ForegroundColor Yellow
        Write-Host "  2  Lock the WinRM firewall rules (Bastion-style)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                Write-Host "  Bastion does not turn it on. WinRM has no page in Windows Settings." -ForegroundColor Yellow
                Write-Host "  If an administrator needs it: right-click Start, open Terminal (Admin), type" -ForegroundColor White
                Write-Host "      winrm quickconfig" -ForegroundColor White
                Write-Host "  and answer its questions. Windows then starts WinRM and turns on only the firewall rules it needs." -ForegroundColor White
                Write-Host "  Turn it off again when you are done (option 2 here locks its firewall rules)." -ForegroundColor DarkGray
                Write-Log "WinRM recovery: showed how to turn it on; nothing changed" -NoConsole
                Wait-ForKey "Press any key to return to WinRM..."
            }
            "2" {
                Write-Host ""
                if ((Read-YesNo -Prompt "  Lock firewall group 'Windows Remote Management' (Y/N)?") -eq "Y") {
                    [void](Disable-BastionFirewallGroupInbound -DisplayGroup "Windows Remote Management")
                }
                Wait-ForKey "Press any key to return to WinRM..."
            }
        }
    }
}
# -----------------------------------------------------------------------------
# Show-RemoteFirewallGroupMenu
#   Generic OPEN/LOCK UI for one firewall DisplayGroup (Assistance, WinRM, LAN
#   groups). Optional Purpose text explains why the group exists. Confirms Y/N.
# -----------------------------------------------------------------------------
function Show-RemoteFirewallGroupMenu {
    param(
        [Parameter(Mandatory)][string]$DisplayGroup,
        [Parameter(Mandatory)][string]$Title,
        [string]$Purpose = "",
        # LAN groups: "enable" turns on only the rules Windows turns on by default (review 5).
        [switch]$WindowsDefaultOnly
    )
    while ($true) {
        Clear-BastionScreen
        Write-Header $Title
        $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $DisplayGroup
        Write-Host "  Live status" -ForegroundColor Cyan
        Write-Host ("    Group:   {0}" -f $DisplayGroup) -ForegroundColor White
        Write-Host ("    State:   {0}" -f $st.Label) -ForegroundColor $(if ($st.Open) { "Yellow" } else { "Green" })
        Write-Host ("    Detail:  {0} inbound allow rule(s) enabled; {1} inbound rule(s) total" -f $st.EnabledAllowCount, $st.InboundRuleCount) -ForegroundColor DarkGray
        if (-not $st.Present) {
            Write-Host "    Note:    This rule group was not found. Edition/feature may not include it." -ForegroundColor Yellow
        }
        Write-Host ""
        if ($Purpose) {
            Write-Host "  What this is" -ForegroundColor Cyan
            foreach ($line in @(Get-WrappedLines -Text $Purpose -Indent 4)) {
                Write-Host $line -ForegroundColor White
            }
            Write-Host ""
        }
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    OPEN means inbound allow rules in this group are enabled (more exposure)." -ForegroundColor DarkGray
        Write-Host "    LOCKED matches Bastion Firewall Apply for this group (safer default)." -ForegroundColor DarkGray
        Write-Host "    Profile-level Inbound=Block from Bastion is not changed here." -ForegroundColor DarkGray
        Write-Host ""
        if ($WindowsDefaultOnly) {
            Write-Host "    Enable turns on only the rules Windows itself turns on by default, never the whole group." -ForegroundColor DarkGray
            Write-Host ""
        }
        Write-Host "  1  Enable inbound rules (open this path)" -ForegroundColor Yellow
        Write-Host "  2  Disable / lock inbound rules (Bastion-style)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                if ((Read-YesNo -Prompt ("  Enable firewall group '{0}' (Y/N)?" -f $DisplayGroup)) -eq "Y") {
                    [void](Enable-BastionFirewallGroupInbound -DisplayGroup $DisplayGroup -WindowsDefaultOnly:$WindowsDefaultOnly)
                }
                Wait-ForKey ("Press any key to return to {0}..." -f $Title)
            }
            "2" {
                Write-Host ""
                if ((Read-YesNo -Prompt ("  Lock firewall group '{0}' (Y/N)?" -f $DisplayGroup)) -eq "Y") {
                    [void](Disable-BastionFirewallGroupInbound -DisplayGroup $DisplayGroup)
                }
                Wait-ForKey ("Press any key to return to {0}..." -f $Title)
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-RemoteAccessRecoveryMenu
#   Network hub entry for remote paths Bastion locks on Firewall Apply.
#   Owner decision (16.0.2 review 6): no choice here turns a remote access rule
#   on. Each submenu explains the risk and opens Windows' own setting (or gives
#   plain steps for WinRM); "lock all three" stays.
# -----------------------------------------------------------------------------
function Show-RemoteAccessRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "REMOTE ACCESS (RDP / ASSISTANCE / WINRM)"
        Write-AppliesWhen -Mode Now -Extra "Opening remote paths increases attack surface. Prefer LOCKED when you are not using them."
        Write-BastionRemoteAccessStatusBlock
        Write-Host ""
        Write-Host "  What this menu is for" -ForegroundColor Cyan
        Write-Host "    After Firewall Apply, Bastion locks inbound groups for Remote Desktop," -ForegroundColor White
        Write-Host "    Remote Assistance, and WinRM. Bastion never turns them on itself: each screen" -ForegroundColor White
        Write-Host "    explains the risk and shows Windows' own setting, so Windows turns on only what it needs." -ForegroundColor White
        Write-Host ""
        Write-Host "  1  Remote Desktop" -ForegroundColor White
        Write-Host "  2  Remote Assistance" -ForegroundColor White
        Write-Host "  3  WinRM / Windows Remote Management" -ForegroundColor White
        Write-Host "  4  Lock all three firewall groups (Bastion-style; safer default)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4")
        switch ($c) {
            "0" { return }
            "1" { Show-RemoteDesktopRecoveryMenu }
            "2" { Show-RemoteAssistanceRecoveryMenu }
            "3" { Show-WinRmRecoveryMenu }
            "4" {
                Write-Host ""
                Write-Host "  Locks Remote Desktop, Remote Assistance, and WinRM inbound groups (Bastion Apply style)." -ForegroundColor White
                Write-Host "  Does not change fDenyTSConnections / TermService (use Remote Desktop option 3 to deny system RDP)." -ForegroundColor DarkGray
                if ((Read-YesNo -Prompt "  Lock all three remote-access firewall groups (Y/N)?") -eq "Y") {
                    foreach ($g in $script:RemoteAccessFirewallGroups) {
                        [void](Disable-BastionFirewallGroupInbound -DisplayGroup $g)
                    }
                }
                Wait-ForKey "Press any key to return to Remote access..."
            }
        }
    }
}
# -----------------------------------------------------------------------------
# Write-BastionServiceStatusBlock
#   Print live status rows from ServiceRecoveryCatalog (optional GroupFilter).
#   Color: DISABLED=Green (safer), RUNNING=Yellow, STOPPED=White.
#   Returns the row array for callers that need present-service lists.
# -----------------------------------------------------------------------------
function Write-BastionServiceStatusBlock {
    param([string]$GroupFilter = "")
    $rows = @()
    foreach ($e in $script:ServiceRecoveryCatalog) {
        if ($GroupFilter -and $e.Group -ne $GroupFilter) { continue }
        $rows += ,(Get-BastionServiceStatusRow -Name $e.Name)
    }
    foreach ($r in $rows) {
        $color = switch ($r.Label) {
            "DISABLED" { "Green" }
            "RUNNING" { "Yellow" }
            "STOPPED" { "White" }
            default { "DarkGray" }
        }
        Write-Host ("    {0,-16} {1,-11} {2,-10}  {3}" -f $r.Name, $r.Label, $r.StartType, $r.Display) -ForegroundColor $color
    }
    return $rows
}

# -----------------------------------------------------------------------------
# Show-BastionServiceGroupMenu
#   Enable one present service, all present, or disable all (Bastion-style) for
#   a catalog Group (HighRisk / Xbox). PreferStart drives re-enable startup type.
# -----------------------------------------------------------------------------
function Show-BastionServiceGroupMenu {
    param(
        [Parameter(Mandatory)][string]$Group,
        [Parameter(Mandatory)][string]$Title,
        [string]$Purpose = ""
    )
    while ($true) {
        Clear-BastionScreen
        Write-Header $Title
        Write-Host "  Live status" -ForegroundColor Cyan
        $rows = @(Write-BastionServiceStatusBlock -GroupFilter $Group)
        Write-Host ""
        if ($Purpose) {
            Write-Host "  What this is" -ForegroundColor Cyan
            foreach ($wl in @(Get-WrappedLines -Text $Purpose -Indent 4)) { Write-Host $wl -ForegroundColor White }
            Write-Host ""
        }
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    DISABLED often means Bastion HighRiskServices / XboxGaming applied (or you disabled it)." -ForegroundColor DarkGray
        Write-Host "    Re-enabling restores function but also restores attack surface for that service." -ForegroundColor DarkGray
        Write-Host "    Remote Registry and ICS are higher risk; only enable if you know you need them." -ForegroundColor DarkGray
        Write-Host ""
        $present = @($rows | Where-Object { $_.Present })
        if ($present.Count -eq 0) {
            Write-Host "  No services from this group are installed on this PC." -ForegroundColor DarkGray
            Write-Host "  0  Back" -ForegroundColor DarkGray
            [void](Read-MenuChoice -Prompt "  Select" -Valid @("0"))
            return
        }
        for ($i = 0; $i -lt $present.Count; $i++) {
            $r = $present[$i]
            Write-Host ("  {0}  Enable {1} ({2})  [{3}]" -f ($i + 1), $r.Name, $r.Display, $r.Label) -ForegroundColor White
        }
        $allN = $present.Count + 1
        $disN = $present.Count + 2
        Write-Host ("  {0}  Enable ALL present in this group" -f $allN) -ForegroundColor Yellow
        Write-Host ("  {0}  Disable ALL present (Bastion-style)" -f $disN) -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        $valid = @("0") + @(1..$disN | ForEach-Object { "$_" })
        $c = Read-MenuChoice -Prompt "  Select" -Valid $valid
        if ($c -eq "0") { return }
        $n = [int]$c
        if ($n -ge 1 -and $n -le $present.Count) {
            $pick = $present[$n - 1]
            Write-Host ""
            Write-Host ("  {0}: {1}" -f $pick.Name, $pick.Why) -ForegroundColor Cyan
            if ((Read-YesNo -Prompt ("  Enable {0} as {1} (Y/N)?" -f $pick.Name, $pick.PreferStart)) -eq "Y") {
                [void](Enable-BastionService -Name $pick.Name -StartupType $pick.PreferStart)
            }
            Wait-ForKey ("Press any key to return to {0}..." -f $Title)
        } elseif ($n -eq $allN) {
            Write-Host ""
            Write-Host "  Enables every present service in this group (function over maximum lockdown)." -ForegroundColor Yellow
            if ((Read-YesNo -Prompt "  Enable all present services in this group (Y/N)?") -eq "Y") {
                foreach ($r in $present) {
                    [void](Enable-BastionService -Name $r.Name -StartupType $r.PreferStart)
                }
            }
            Wait-ForKey ("Press any key to return to {0}..." -f $Title)
        } elseif ($n -eq $disN) {
            Write-Host ""
            Write-Host "  Stops and disables these services the same way Apply does for this group." -ForegroundColor White
            if ((Read-YesNo -Prompt "  Disable all present services in this group (Y/N)?") -eq "Y") {
                foreach ($r in $present) {
                    [void](Disable-BastionService -Name $r.Name)
                }
            }
            Wait-ForKey ("Press any key to return to {0}..." -f $Title)
        }
    }
}

# -----------------------------------------------------------------------------
# Show-ServicesRecoveryMenu
#   Recovery hub 2. Quick Spooler re-enable plus HighRisk / Xbox group menus.
#   Live status of Bastion-managed services painted every entry.
# -----------------------------------------------------------------------------
function Show-ServicesRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "SERVICES RECOVERY"
        Write-AppliesWhen -Mode Now -Extra "Re-enable only what you need (printing, share, Xbox) without full Undo."
        Write-Host "  Live status (Bastion-managed)" -ForegroundColor Cyan
        Write-Host "  -- High-risk / discovery stack --" -ForegroundColor DarkCyan
        [void](Write-BastionServiceStatusBlock -GroupFilter "HighRisk")
        Write-Host "  -- Xbox --" -ForegroundColor DarkCyan
        [void](Write-BastionServiceStatusBlock -GroupFilter "Xbox")
        Write-Host ""
        Write-Host "  1  Print Spooler (common fix when printing stopped)" -ForegroundColor Green
        Write-Host "  2  High-risk services (file share, UPnP, Remote Registry, ...)" -ForegroundColor White
        Write-Host "  3  Xbox services" -ForegroundColor White
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                $row = Get-BastionServiceStatusRow -Name "Spooler"
                Write-Host ("  Spooler now: {0} / {1}" -f $row.Label, $row.StartType) -ForegroundColor White
                if ((Read-YesNo -Prompt "  Re-enable Print Spooler as Automatic and start it (Y/N)?") -eq "Y") {
                    [void](Enable-BastionService -Name "Spooler" -StartupType "Automatic")
                }
                Wait-ForKey "Press any key to return to Services recovery..."
            }
            "2" {
                Show-BastionServiceGroupMenu -Group "HighRisk" -Title "HIGH-RISK SERVICES" `
                    -Purpose "These are the services HighRiskServices can disable: file sharing host, discovery helpers, Remote Registry, ICS, Fax, and Print Spooler. Re-enable only what you use. Prefer Spooler alone if you only need printing."
            }
            "3" {
                Show-BastionServiceGroupMenu -Group "Xbox" -Title "XBOX SERVICES" `
                    -Purpose "XboxGaming disables these services on Apply. Re-enable if you use Xbox / Game Pass features. Game DVR silence is separate under Apps and UI > Game Bar."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-LanDiscoveryRecoveryMenu
#   Network hub: File and Printer Sharing, Network Discovery, mDNS groups.
#   Per-group OPEN/LOCK or bulk enable (YES) / lock. Profile block unchanged.
# -----------------------------------------------------------------------------
function Show-LanDiscoveryRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "LAN / DISCOVERY FIREWALL"
        Write-Host "  Live status" -ForegroundColor Cyan
        foreach ($g in $script:LanDiscoveryFirewallGroups) {
            $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $g
            $color = switch ($st.Label) {
                "OPEN" { "Yellow" }
                "LOCKED" { "Green" }
                default { "DarkGray" }
            }
            Write-Host ("    {0,-28} {1,-11}  {2} allow rule(s) on" -f $g, $st.Label, $st.EnabledAllowCount) -ForegroundColor $color
        }
        Write-Host ""
        Write-Host "  What this is for" -ForegroundColor Cyan
        Write-Host "    Firewall Apply locks File and Printer Sharing, Network Discovery, and mDNS inbound" -ForegroundColor White
        Write-Host "    groups so this PC is quieter on the LAN. Open them only if you need shares, printers," -ForegroundColor White
        Write-Host "    or device discovery. Remote Desktop / Assistance / WinRM live under Remote access." -ForegroundColor White
        Write-Host ""
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    OPEN increases LAN exposure (especially File and Printer Sharing)." -ForegroundColor DarkGray
        Write-Host "    Profile-level Inbound=Block stays; this only toggles named groups." -ForegroundColor DarkGray
        Write-Host "    You may still need services like LanmanServer (Services recovery) for hosting shares." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  File and Printer Sharing" -ForegroundColor White
        Write-Host "  2  Network Discovery" -ForegroundColor White
        Write-Host "  3  mDNS" -ForegroundColor White
        Write-Host "  4  Enable all three LAN groups (requires YES)" -ForegroundColor Yellow
        Write-Host "  5  Lock all three LAN groups (Bastion-style)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5")
        switch ($c) {
            "0" { return }
            "1" {
                Show-RemoteFirewallGroupMenu -DisplayGroup "File and Printer Sharing" -Title "FILE AND PRINTER SHARING" -WindowsDefaultOnly `
                    -Purpose "Inbound rules for SMB/file and printer sharing. Needed to host or sometimes reach classic Windows shares on this PC. Pair with Server (LanmanServer) service if you host shares."
            }
            "2" {
                Show-RemoteFirewallGroupMenu -DisplayGroup "Network Discovery" -Title "NETWORK DISCOVERY" -WindowsDefaultOnly `
                    -Purpose "Lets this PC appear and discover other devices on the local network. Useful for home LAN browsing; not required for normal internet use."
            }
            "3" {
                Show-RemoteFirewallGroupMenu -DisplayGroup "mDNS" -Title "MDNS" -WindowsDefaultOnly `
                    -Purpose "Multicast DNS discovery used by some printers, media devices, and apps. Lock if you do not need local mDNS."
            }
            "4" {
                Write-Host ""
                Write-Host "  Opens inbound rules for File and Printer Sharing, Network Discovery, and mDNS." -ForegroundColor Yellow
                Write-Host "  Only the rules Windows itself turns on by default are turned on, never the whole group." -ForegroundColor DarkGray
                if (-not (Read-ConfirmYes -Prompt "  Type YES to enable all three LAN discovery groups")) {
                    Write-Host "  Cancelled." -ForegroundColor Yellow
                    Wait-ForKey "Press any key to return to LAN / discovery..."
                    continue
                }
                foreach ($g in $script:LanDiscoveryFirewallGroups) {
                    [void](Enable-BastionFirewallGroupInbound -DisplayGroup $g -WindowsDefaultOnly)
                }
                Wait-ForKey "Press any key to return to LAN / discovery..."
            }
            "5" {
                Write-Host ""
                if ((Read-YesNo -Prompt "  Lock all three LAN discovery groups (Y/N)?") -eq "Y") {
                    foreach ($g in $script:LanDiscoveryFirewallGroups) {
                        [void](Disable-BastionFirewallGroupInbound -DisplayGroup $g)
                    }
                }
                Wait-ForKey "Press any key to return to LAN / discovery..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-NetworkRecoveryMenu
#   Recovery hub 3. Live remote + LAN group labels, RDP host snapshot, live DNS
#   adapters, menu D preference, and encrypted prior-DNS snapshot availability.
#   Actions: remote access, LAN discovery, DNS->DHCP, DNS->restore snapshot.
#   Options 3 and 4 are independent; snapshot only exists after a DNS Apply.
# -----------------------------------------------------------------------------
function Show-NetworkRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "NETWORK RECOVERY"
        Write-AppliesWhen -Mode Now -Extra "Open a path below for firewall or DNS fixes. Prefer a specific option over full Undo when you know what broke."
        Write-Host ""
        Write-Host "  Live Windows status" -ForegroundColor Cyan
        Write-Host "  -- Remote access groups --" -ForegroundColor DarkCyan
        foreach ($g in $script:RemoteAccessFirewallGroups) {
            $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $g
            $color = if ($st.Label -eq "OPEN") { "Yellow" } elseif ($st.Label -eq "LOCKED") { "Green" } else { "DarkGray" }
            Write-Host ("    {0,-28} {1}" -f $g, $st.Label) -ForegroundColor $color
        }
        try {
            $rdpLive = Get-BastionRemoteDesktopSystemStatus
            Write-Host ("  -- RDP host (system) --  allow={0}  TermService={1}/{2}" -f `
                $rdpLive.SystemLabel, $rdpLive.ServiceStatus, $rdpLive.ServiceStartType) -ForegroundColor DarkCyan
        } catch {}
        Write-Host "  -- LAN / discovery groups --" -ForegroundColor DarkCyan
        foreach ($g in $script:LanDiscoveryFirewallGroups) {
            $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $g
            $color = if ($st.Label -eq "OPEN") { "Yellow" } elseif ($st.Label -eq "LOCKED") { "Green" } else { "DarkGray" }
            Write-Host ("    {0,-28} {1}" -f $g, $st.Label) -ForegroundColor $color
        }
        Write-Host "  -- DNS on eligible adapters (live) --" -ForegroundColor DarkCyan
        $adapters = @(Get-BastionDnsAdapters)
        if ($adapters.Count -eq 0) {
            Write-Host "    (no eligible adapters)" -ForegroundColor DarkGray
        } else {
            foreach ($a in $adapters) {
                $dns = @(Get-AdapterDnsServers -InterfaceIndex $a.ifIndex)
                $first = if ($dns.Count) { $dns[0] } else { "(automatic / none listed)" }
                Write-Host ("    {0,-28} {1}" -f $a.Name, $first) -ForegroundColor White
            }
        }
        Write-Host ""
        Write-Host "  Bastion DNS notes" -ForegroundColor Cyan
        Write-Host ("    Preferred provider (menu D):  {0}" -f (Get-BastionDnsProviderLabel)) -ForegroundColor White
        $undoPeek = Read-BastionUndoData
        $hasSnap = Test-BastionUndoHasDnsSnapshot -UndoData $undoPeek
        $snapPreview = if ($hasSnap) { Get-BastionDnsSnapshotPreviewText -UndoData $undoPeek } else { $null }
        if ($hasSnap) {
            Write-Host ("    Prior snapshot available:     {0}" -f $snapPreview) -ForegroundColor Cyan
            Write-Host "    (snapshot = what adapters had BEFORE your last Bastion DNS Apply)" -ForegroundColor DarkGray
        } else {
            Write-Host "    Prior snapshot available:     none yet" -ForegroundColor DarkGray
            Write-Host "    (create one by applying DNS once via DNS menu A or main menu 8)" -ForegroundColor DarkGray
        }
        Write-Host ""
        Write-Host "  Choose an action" -ForegroundColor Cyan
        Write-Host "  1  Remote access (RDP / Assistance / WinRM + system RDP)" -ForegroundColor White
        Write-Host "  2  LAN / discovery (File Sharing, Network Discovery, mDNS)" -ForegroundColor White
        Write-Host "  5  LAN hygiene reverse (remove Bastion outbound 137/138/5353 rules)" -ForegroundColor White
        Write-Host "  6  Home gateway probe (live default gateway; CPE commands only if fingerprint matches)" -ForegroundColor White
        Write-Host "  3  DNS -> automatic (DHCP) on eligible adapters" -ForegroundColor Yellow
        if ($hasSnap) {
            Write-Host "  4  DNS -> restore prior snapshot (before last Bastion DNS Apply)" -ForegroundColor Yellow
        } else {
            Write-Host "  4  DNS -> restore prior snapshot (unavailable until you Apply DNS once)" -ForegroundColor DarkGray
        }
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  Tip: 3 and 4 are independent. You do not need 3 before 4. 5/6 never assume a router brand." -ForegroundColor DarkGray
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5","6")
        switch ($c) {
            "0" { return }
            "1" { Show-RemoteAccessRecoveryMenu }
            "2" { Show-LanDiscoveryRecoveryMenu }
            "5" {
                Write-Host ""
                Write-Host "  Remove Bastion LAN-hygiene outbound firewall rules (137/138/5353)." -ForegroundColor Cyan
                Write-Host "  Does not restore LLMNR/mDNS/NetBIOS policies (use System Restore or re-enable in Windows)." -ForegroundColor DarkGray
                if ((Read-YesNo -Prompt "  Remove those Bastion firewall rules now (Y/N)?") -eq "Y") {
                    Invoke-BastionUndoLanHygieneFirewall
                } else { Write-Host "  Cancelled." -ForegroundColor DarkGray }
                Wait-ForKey "Press any key to return to Network recovery..."
            }
            "6" { Show-HomeGatewayRecoveryMenu }
            "3" {
                Write-Host ""
                Write-Host "  Reset DNS to automatic (DHCP)" -ForegroundColor Cyan
                Write-UxDivider
                Write-AppliesWhen -Mode Now
                Write-Host ""
                Write-Host "  Will do:" -ForegroundColor White
                Write-UxBullets -Items @(
                    "Clear static IPv4 DNS on Bastion-eligible adapters"
                    "Clear per-adapter DNS-over-HTTPS keys Bastion set"
                    "Let Windows use DHCP / automatic DNS again"
                )
                Write-Host ""
                Write-Host "  Will NOT do:" -ForegroundColor White
                Write-UxBullets -Items @(
                    ("Change menu D preference (still: {0})" -f (Get-BastionDnsProviderLabel))
                    "Delete the saved prior-DNS snapshot (option 4 still works later)"
                    "Require main menu 8"
                ) -ForegroundColor DarkGray
                Write-Host ""
                Write-Host "  Note: a VPN may still force its own DNS while connected." -ForegroundColor DarkGray
                Write-Host ""
                if ((Read-YesNo -Prompt "  Reset adapter DNS to automatic now (Y/N)?") -eq "Y") {
                    [void](Reset-BastionDnsToAutomatic)
                } else {
                    Write-Host "  Cancelled." -ForegroundColor DarkGray
                }
                Wait-ForKey "Press any key to return to Network recovery..."
            }
            "4" {
                Write-Host ""
                if (-not $hasSnap) {
                    Write-Host "  Restore prior DNS - unavailable" -ForegroundColor Yellow
                    Write-UxDivider
                    Write-Host "  Bastion has no prior-DNS snapshot yet." -ForegroundColor White
                    Write-Host ""
                    Write-Host "  How to create one:" -ForegroundColor Cyan
                    Write-UxBullets -Items @(
                        "Main menu D - pick a provider (saves preference only)"
                        "Apply that provider so adapters actually change:"
                        "  DNS menu: press A   - or -   main menu 8 (DNS section on)"
                        "Bastion saves what was on the adapters before that change"
                    )
                    Write-Host ""
                    Write-Host "  Then return here and choose 4 to put those prior servers back." -ForegroundColor DarkGray
                    Wait-ForKey "Press any key to return to Network recovery..."
                    continue
                }
                Write-Host "  Restore prior DNS from snapshot" -ForegroundColor Cyan
                Write-UxDivider
                Write-AppliesWhen -Mode Now
                Write-Host ""
                Write-Host "  Will do:" -ForegroundColor White
                Write-UxBullets -Items @(
                    ("Set eligible adapters back to: {0}" -f $snapPreview)
                    "Restore DNS-over-HTTPS when templates are known (Settings Encrypted)"
                ) -ForegroundColor Cyan
                Write-Host ""
                Write-Host "  Will NOT do:" -ForegroundColor White
                Write-UxBullets -Items @(
                    ("Change menu D preference (still: {0})" -f (Get-BastionDnsProviderLabel))
                    "Change firewall, services, or other sections"
                    "Require main menu 8"
                ) -ForegroundColor DarkGray
                Write-Host ""
                Write-Host "  Notes:" -ForegroundColor White
                Write-UxBullets -Items @(
                    "Snapshot = adapter state before your last Bastion DNS Apply (not menu D alone)"
                    "Best-effort if adapters were renamed or removed"
                    "VPN may still override DNS while connected"
                    "Re-open Windows Settings if the Encrypted badge was already on screen"
                ) -ForegroundColor DarkGray
                Write-Host ""
                if ((Read-YesNo -Prompt "  Restore prior DNS now (Y/N)?") -eq "Y") {
                    $snap = Get-BastionDnsSnapshotFromUndo -UndoData $undoPeek
                    if ($snap) {
                        $dnsRes = Restore-BastionDnsFromSnapshot -Snapshot $snap -PassThru
                        # Take what was restored out of the undo record, as Undo does (review 2, S2).
                        if ([int]$dnsRes.Restored -gt 0) { [void](Complete-BastionUndoRecordDnsPart -Result $dnsRes) }
                        Write-Host ""
                        Write-Host "  Live adapters after restore:" -ForegroundColor Cyan
                        foreach ($line in @(Get-BastionLiveDnsSummaryLines)) {
                            Write-Host $line -ForegroundColor Green
                        }
                    } else {
                        Write-Status "Could not load snapshot (decrypt failed or corrupt)" "Failed"
                    }
                } else {
                    Write-Host "  Cancelled." -ForegroundColor DarkGray
                }
                Wait-ForKey "Press any key to return to Network recovery..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-GameBarRecoveryMenu
#   Silence or re-enable Game DVR / ms-gamingoverlay capture flags when games
#   prompt for a missing Game Bar app. Does not install Xbox Game Bar itself.
# -----------------------------------------------------------------------------
function Show-GameBarRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "GAME BAR / MS-GAMINGOVERLAY"
        Write-Host "  Games may open ms-gamingoverlay when Game DVR is on but Xbox Game Bar is missing." -ForegroundColor Cyan
        Write-Host "  That shows: Get an app to open this 'ms-gamingoverlay' link." -ForegroundColor DarkGray
        Write-Host ""
        $silenced = Test-BastionGameDvrSilenced
        Write-Host ("  Game DVR silence status: {0}" -f $(if ($silenced) { "ON (capture discouraged)" } else { "OFF (games may still prompt)" })) -ForegroundColor White
        Write-Host ""
        Write-Host "  1 Silence prompt (disable Game DVR / capture flags)  [recommended if you do not use Game Bar]"
        Write-Host "  2 Re-enable Game DVR flags (then install Xbox Game Bar from Store if needed)"
        Write-Host "  0 Back"
        $g = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2")
        switch ($g) {
            "0" { return }
            "1" {
                [void](Disable-BastionGameDvrOverlay)
                Write-Host "  Fully quit and relaunch games to confirm the dialog is gone." -ForegroundColor DarkGray
                Wait-ForKey
            }
            "2" {
                [void](Enable-BastionGameDvrOverlay)
                Wait-ForKey
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-AppsUiRecoveryMenu
#   Recovery hub 5. Copilot tools, Widgets/Suggestions restore, Game Bar silence.
#   Honest: Appx bloat removed by Apply is not reinstallable from this menu.
# -----------------------------------------------------------------------------
function Show-AppsUiRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "APPS AND UI RECOVERY"
        Write-Host "  Targeted fixes for optional app/UI surfaces Bastion can change." -ForegroundColor White
        Write-Host "  Appx bloat removal is not reinstallable here - use System Restore or Microsoft Store." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  Copilot / M365 tools" -ForegroundColor White
        Write-Host "  2  Restore Widgets / Suggestions defaults" -ForegroundColor Green
        Write-Host "  3  Game Bar / ms-gamingoverlay prompt" -ForegroundColor Yellow
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3")
        switch ($c) {
            "0" { return }
            "1" { Invoke-CopilotM365Removal }
            "2" {
                Write-Host ""
                if ((Read-YesNo -Prompt "  Restore Widgets/Suggestions registry defaults (Y/N)?") -eq "Y") {
                    Restore-SuggestionDefaults
                }
                Wait-ForKey "Press any key to return to Apps and UI..."
            }
            "3" { Show-GameBarRecoveryMenu }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-StrictHandleRecoveryMenu
#   Security mitigations > StrictHandle. Live system ON/OFF, DEP, Wow*/config
#   exception paths. Options: disable system StrictHandle (reboot), refresh
#   known exceptions only, or re-enable system profile + exceptions.
#   Honesty: only known exception EXEs are covered; other titles need reports.
# -----------------------------------------------------------------------------
function Show-StrictHandleRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "STRICTHANDLE / EXPLOIT PROTECTION"
        $st = Get-BastionStrictHandleSystemStatus
        Write-Host "  Live status" -ForegroundColor Cyan
        Write-Host ("    System StrictHandle: {0}" -f $st.StrictLabel) -ForegroundColor $(if ($st.StrictLabel -eq "ON") { "Yellow" } elseif ($st.StrictLabel -eq "OFF") { "Green" } else { "DarkGray" })
        Write-Host ("    System DEP:          {0}" -f $(if ($null -eq $st.DepOn) { "UNKNOWN" } elseif ($st.DepOn) { "ON" } else { "OFF" })) -ForegroundColor DarkGray
        Write-Host ("    Wow*/exception EXEs: {0} discovered now" -f $st.ExceptionCount) -ForegroundColor White
        if ($st.ExceptionCount -gt 0) {
            foreach ($p in ($st.ExceptionPaths | Select-Object -First 6)) {
                Write-Host ("      - {0}" -f $p) -ForegroundColor DarkGray
            }
            if ($st.ExceptionCount -gt 6) {
                Write-Host ("      ... and {0} more" -f ($st.ExceptionCount - 6)) -ForegroundColor DarkGray
            }
        }
        Write-Host ""
        Write-BastionStrictHandleGuidance -Style Block
        Write-Host ""
        Write-Host "  1  Disable system StrictHandle (whole PC; reboot recommended)" -ForegroundColor Yellow
        Write-Host "  2  Refresh known exception EXEs only (Wow.exe / WowClassic.exe + config; system stays ON)" -ForegroundColor Cyan
        Write-Host "  3  Re-enable system StrictHandle + refresh exceptions (after you can run your apps)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                Write-Host "  Turns OFF system-wide StrictHandle. Other mitigations (DEP/SEHOP/ASLR) are left alone." -ForegroundColor Yellow
                Write-Host "  Reboot after this before testing games." -ForegroundColor DarkGray
                if ((Read-YesNo -Prompt "  Disable system StrictHandle now (Y/N)?") -eq "Y") {
                    try {
                        Set-ProcessMitigation -System -Disable StrictHandle -ErrorAction Stop
                        Write-Status "System StrictHandle disabled (reboot recommended)" "Applied"
                    } catch {
                        Write-Status ("StrictHandle disable failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
                Wait-ForKey "Press any key to return to StrictHandle recovery..."
            }
            "2" {
                Write-Host ""
                Write-Host "  Discovers known exception EXEs (Wow.exe, WowClassic.exe, other Wow*.exe + StrictHandleExceptionPaths) and sets StrictHandle OFF for those only." -ForegroundColor White
                Write-Host "  Does not create exceptions for other games until you add paths or we ship them after a report." -ForegroundColor DarkGray
                [void](Set-BastionStrictHandleExceptions)
                Wait-ForKey "Press any key to return to StrictHandle recovery..."
            }
            "3" {
                Write-Host ""
                Write-Host "  Re-applies mild system mitigations including StrictHandle ON, then refreshes known exceptions." -ForegroundColor Yellow
                Write-Host "  Only do this after broken programs work again (or their exceptions exist)." -ForegroundColor DarkGray
                if ((Read-YesNo -Prompt "  Re-enable system StrictHandle profile now (Y/N)?") -eq "Y") {
                    try {
                        Set-ProcessMitigation -System -Enable DEP,SEHOP,BottomUp,HighEntropy,StrictHandle -ErrorAction Stop
                        Write-Status "System mitigations re-applied (StrictHandle ON)" "Applied"
                        [void](Set-BastionStrictHandleExceptions)
                        Write-Host "  Reboot recommended before heavy game testing." -ForegroundColor DarkGray
                    } catch {
                        Write-Status ("Re-enable failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
                Wait-ForKey "Press any key to return to StrictHandle recovery..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-DefenderRecoveryMenu
#   Soften or re-harden Network Protection and Controlled Folder Access.
#   Softening reduces ransomware/network blocking; prefer CFA allow-list first.
#   Re-harden turns both ON and calls Add-CfaAllowPaths for catalog apps.
# -----------------------------------------------------------------------------
function Show-DefenderRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "DEFENDER (NP / CFA)"
        $np = $null; $cfa = $null
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            $np = ($pref.EnableNetworkProtection -eq 1 -or "$($pref.EnableNetworkProtection)" -eq "Enabled")
            $cfa = ($pref.EnableControlledFolderAccess -eq 1 -or "$($pref.EnableControlledFolderAccess)" -eq "Enabled")
        } catch {}
        Write-Host "  Live status" -ForegroundColor Cyan
        Write-Host ("    Network Protection:        {0}" -f $(if ($null -eq $np) { "UNKNOWN" } elseif ($np) { "ON" } else { "OFF" })) `
            -ForegroundColor $(if ($np) { "Yellow" } elseif ($null -eq $np) { "DarkGray" } else { "Green" })
        Write-Host ("    Controlled Folder Access:  {0}" -f $(if ($null -eq $cfa) { "UNKNOWN" } elseif ($cfa) { "ON" } else { "OFF" })) `
            -ForegroundColor $(if ($cfa) { "Yellow" } elseif ($null -eq $cfa) { "DarkGray" } else { "Green" })
        Write-Host ""
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    Bastion Defender Apply turns these ON and refreshes CFA allow paths for catalog apps." -ForegroundColor DarkGray
        Write-Host "    Softening reduces ransomware / network blocking strength. Prefer allow-list fixes first." -ForegroundColor DarkGray
        Write-Host "    Third-party antivirus may ignore or block these settings." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  Soften: turn Network Protection OFF" -ForegroundColor Yellow
        Write-Host "  2  Soften: turn Controlled Folder Access OFF" -ForegroundColor Yellow
        Write-Host "  3  Soften both NP and CFA" -ForegroundColor Yellow
        Write-Host "  4  Re-harden: turn NP + CFA ON and refresh CFA allow paths" -ForegroundColor Green
        Write-Host "  5  Defender updates and disk space (stale signatures / fill files)" -ForegroundColor Cyan
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5")
        switch ($c) {
            "0" { return }
            "1" {
                if ((Read-YesNo -Prompt "  Disable Network Protection (Y/N)?") -eq "Y") {
                    try {
                        Set-MpPreference -EnableNetworkProtection Disabled -ErrorAction Stop
                        Write-Status "Network Protection disabled" "Applied"
                    } catch { Write-Status ("NP disable failed: {0}" -f $_.Exception.Message) "Failed" }
                }
                Wait-ForKey "Press any key to return to Defender recovery..."
            }
            "2" {
                if ((Read-YesNo -Prompt "  Disable Controlled Folder Access (Y/N)?") -eq "Y") {
                    try {
                        Set-MpPreference -EnableControlledFolderAccess Disabled -ErrorAction Stop
                        Write-Status "Controlled Folder Access disabled" "Applied"
                    } catch { Write-Status ("CFA disable failed: {0}" -f $_.Exception.Message) "Failed" }
                }
                Wait-ForKey "Press any key to return to Defender recovery..."
            }
            "3" {
                if ((Read-YesNo -Prompt "  Disable both Network Protection and CFA (Y/N)?") -eq "Y") {
                    try {
                        Set-MpPreference -EnableNetworkProtection Disabled -ErrorAction SilentlyContinue
                        Set-MpPreference -EnableControlledFolderAccess Disabled -ErrorAction SilentlyContinue
                        Write-Status "Network Protection + CFA disabled (requested)" "Applied"
                    } catch { Write-Status ("Defender soften failed: {0}" -f $_.Exception.Message) "Failed" }
                }
                Wait-ForKey "Press any key to return to Defender recovery..."
            }
            "4" {
                if ((Read-YesNo -Prompt "  Re-enable NP + CFA and refresh allow paths (Y/N)?") -eq "Y") {
                    try {
                        Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction SilentlyContinue
                        Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction SilentlyContinue
                        Write-Status "Network Protection + CFA requested ON" "Applied"
                        Add-CfaAllowPaths
                    } catch { Write-Status ("Defender re-harden failed: {0}" -f $_.Exception.Message) "Failed" }
                }
                Wait-ForKey "Press any key to return to Defender recovery..."
            }
            "5" { Show-DefenderUpdateHealthMenu }
        }
    }
}

function Show-DefenderUpdateHealthMenu {
    <#
      Purpose:
        Show Defender signature age, realtime, and C: free space. Offer cleanup of
        oversized hidden TEMP files and a signature update request. Compensating
        control for disk-fill update starvation (no Microsoft patch as of Sep 2026).

      When called:
        Recovery > Defender > 5.

      Side effects:
        Status is read-only until the user confirms delete or update.
    #>
    while ($true) {
        Clear-BastionScreen
        Write-Header "DEFENDER UPDATES AND DISK"
        $h = Get-BastionDefenderUpdateHealth
        Write-Host "  Live status" -ForegroundColor Cyan
        Write-Host ("    C: free:                   {0} GiB ({1}%)" -f $(if ($null -eq $h.FreeGiB) { "?" } else { $h.FreeGiB }), $(if ($null -eq $h.FreePct) { "?" } else { $h.FreePct })) `
            -ForegroundColor $(if ($null -eq $h.FreeGiB) { "DarkGray" } elseif ($h.FreeGiB -lt 5) { "Red" } elseif ($h.FreeGiB -lt 10) { "Yellow" } else { "Green" })
        Write-Host ("    Real-time protection:      {0}" -f $(if ($null -eq $h.RealTimeOn) { "UNKNOWN" } elseif ($h.RealTimeOn) { "ON" } else { "OFF" })) `
            -ForegroundColor $(if ($h.RealTimeOn) { "Green" } elseif ($null -eq $h.RealTimeOn) { "DarkGray" } else { "Red" })
        Write-Host ("    Signature version:         {0}" -f $(if ($h.SignatureVersion) { $h.SignatureVersion } else { "?" })) -ForegroundColor White
        Write-Host ("    Signatures last updated:   {0}" -f $(if ($h.SignatureLastUpdated) { $h.SignatureLastUpdated } else { "?" })) -ForegroundColor White
        if ($null -ne $h.SignatureAgeDays) {
            $ageCol = if ($h.SignatureAgeDays -le 2) { "Green" } elseif ($h.SignatureAgeDays -le 7) { "Yellow" } else { "Red" }
            Write-Host ("    Signature age:             {0:N1} days" -f $h.SignatureAgeDays) -ForegroundColor $ageCol
        }
        Write-Host ("    Engine version:            {0}" -f $(if ($h.EngineVersion) { $h.EngineVersion } else { "?" })) -ForegroundColor DarkGray
        Write-Host ("    Check signatures before scan: {0}" -f $(if ($null -eq $h.CheckForSignaturesBeforeScan) { "?" } elseif ($h.CheckForSignaturesBeforeScan) { "ON" } else { "OFF" })) `
            -ForegroundColor $(if ($h.CheckForSignaturesBeforeScan) { "Green" } elseif ($null -eq $h.CheckForSignaturesBeforeScan) { "DarkGray" } else { "Yellow" })
        Write-Host ("    Daily health task:         {0}" -f $(if ($h.HealthTaskPresent) { $h.HealthTaskState } else { "not installed" })) `
            -ForegroundColor $(if ($h.HealthTaskPresent) { "Green" } else { "DarkGray" })
        Write-Host ("    Oversized hidden TEMP files: {0}" -f $h.FillSuspects.Count) `
            -ForegroundColor $(if ($h.FillSuspects.Count -gt 0) { "Yellow" } else { "Green" })
        foreach ($f in $h.FillSuspects) {
            Write-Host ("      {0:N2} GiB  {1}" -f $f.GiB, $f.FullName) -ForegroundColor DarkYellow
        }
        if ($h.PolicyNotes.Count -gt 0) {
            Write-Host "    Blocking policies:" -ForegroundColor Red
            foreach ($n in $h.PolicyNotes) {
                Write-Host ("      {0}" -f $n) -ForegroundColor Red
            }
        }
        if ($h.RecentUpdateFailures.Count -gt 0) {
            Write-Host ("    Recent update-failure events: {0}" -f $h.RecentUpdateFailures.Count) -ForegroundColor Yellow
            foreach ($e in $h.RecentUpdateFailures) {
                Write-Host ("      {0:g}  id {1}" -f $e.TimeCreated, $e.Id) -ForegroundColor DarkYellow
            }
        }
        Write-Host ""
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    A running Defender service can still have stale signatures if updates fail." -ForegroundColor DarkGray
        Write-Host "    One public PoC fills the system drive while Defender tries to update, then deletes the fill file." -ForegroundColor DarkGray
        Write-Host "    While that process holds the file, C: looks full even if Explorer shows little. Delete can fail until the process exits; reboot if needed." -ForegroundColor DarkGray
        Write-Host "    Bastion cannot patch Windows. It can show disk/signature health, delete obvious huge TEMP files you confirm, and ask Defender to update." -ForegroundColor DarkGray
        Write-Host "    Third-party antivirus may turn real-time protection off. That is a product conflict, not this disk-fill trick." -ForegroundColor DarkGray
        Write-Host "    The daily task is opt-in. It logs to Application (source BastionHardening) and never deletes files." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  Delete listed oversized hidden TEMP files (confirm each)" -ForegroundColor Yellow
        Write-Host "  2  Request a Defender signature update now" -ForegroundColor Green
        Write-Host "  3  Delete listed files, then request a signature update" -ForegroundColor Green
        Write-Host "  4  Install daily Defender signature health task (opt-in)" -ForegroundColor Cyan
        Write-Host "  5  Remove daily Defender signature health task" -ForegroundColor Yellow
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5")
        switch ($c) {
            "0" { return }
            "1" { Invoke-BastionClearSuspectedFillFiles -Health $h }
            "2" { Invoke-BastionDefenderSignatureUpdate }
            "3" {
                Invoke-BastionClearSuspectedFillFiles -Health $h
                Invoke-BastionDefenderSignatureUpdate
            }
            "4" {
                if ((Read-YesNo -Prompt "  Install a daily SYSTEM task that requests a signature update when signatures are stale (Y/N)?") -eq "Y") {
                    try {
                        $p = Install-BastionDefenderHealthTask
                        Write-Status ("Daily task BastionDefenderUpdateHealth installed (06:15). Helper: {0}" -f $p) "Applied"
                    } catch {
                        Write-Status ("Health task install failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
            }
            "5" {
                if ((Read-YesNo -Prompt "  Remove the daily Defender health task (Y/N)?") -eq "Y") {
                    try {
                        Uninstall-BastionDefenderHealthTask
                        Write-Status "Daily Defender health task removed." "Applied"
                    } catch {
                        Write-Status ("Health task remove failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
            }
        }
        Wait-ForKey "Press any key to refresh Defender update health..."
    }
}

function Invoke-BastionClearSuspectedFillFiles {
    param($Health)
    if (-not $Health) { $Health = Get-BastionDefenderUpdateHealth }
    if ($Health.FillSuspects.Count -eq 0) {
        Write-Status "No oversized hidden TEMP files matched the heuristic." "Already"
        return
    }
    Write-Host "  These files are large and hidden or very large in TEMP. They may be legitimate caches." -ForegroundColor Yellow
    if ((Read-YesNo -Prompt "  Delete the listed files (Y/N)?") -ne "Y") { return }
    foreach ($f in $Health.FillSuspects) {
        try {
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
            Write-Status ("Deleted {0}" -f $f.FullName) "Applied"
        } catch {
            Write-Status ("Could not delete {0}: {1}" -f $f.FullName, $_.Exception.Message) "Failed"
        }
    }
}

# -----------------------------------------------------------------------------
# Show-PolicyTasksRecoveryMenu
#   Clear or re-set Delivery Optimization policy, PowerShell Script Block
#   Logging, LSA RunAsPPL (reboot), and Bastion-listed scheduled tasks
#   (CEIP/Appraiser style list in BastionScheduledTaskPaths).
# -----------------------------------------------------------------------------
function Show-PolicyTasksRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "POLICIES AND TASKS"
        # Live probes for the status strip (read-only until user confirms an action).
        # Delivery Optimization
        $doVal = $null
        try {
            $doVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization" -Name DODownloadMode -ErrorAction SilentlyContinue).DODownloadMode
        } catch {}
        # PS auditing
        $psLog = $null
        try {
            $psLog = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging
        } catch {}
        # LSA
        $lsa = $null
        try {
            $lsa = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL
        } catch {}
        Write-Host "  Live status" -ForegroundColor Cyan
        Write-Host ("    Delivery Optimization DODownloadMode: {0}" -f $(if ($null -eq $doVal) { "(not set)" } else { $doVal })) -ForegroundColor White
        Write-Host ("    PowerShell ScriptBlockLogging:       {0}" -f $(if ($null -eq $psLog) { "(not set)" } elseif ($psLog -eq 1) { "ON" } else { $psLog })) -ForegroundColor White
        Write-Host ("    LSA RunAsPPL:                        {0}" -f $(if ($null -eq $lsa) { "(not set)" } elseif ($lsa -eq 1) { "ON (1)" } else { $lsa })) -ForegroundColor White
        Write-Host "    Scheduled tasks (Bastion list):" -ForegroundColor White
        foreach ($t in $script:BastionScheduledTaskPaths) {
            $leaf = Split-Path $t -Leaf
            try {
                $task = Get-ScheduledTask -TaskPath (Split-Path $t -Parent) -TaskName $leaf -ErrorAction SilentlyContinue
                if (-not $task) {
                    Write-Host ("      {0,-40} ABSENT" -f $leaf) -ForegroundColor DarkGray
                } else {
                    $col = if ($task.State -eq "Disabled") { "Green" } else { "Yellow" }
                    Write-Host ("      {0,-40} {1}" -f $leaf, $task.State) -ForegroundColor $col
                }
            } catch {
                Write-Host ("      {0,-40} ?" -f $leaf) -ForegroundColor DarkGray
            }
        }
        Write-Host ""
        Write-Host "  Honest notes" -ForegroundColor Yellow
        Write-Host "    Clearing policies undoes Bastion-applied settings for that area only." -ForegroundColor DarkGray
        Write-Host "    LSA changes need a reboot to fully apply. Disabling RunAsPPL weakens credential protection." -ForegroundColor DarkGray
        Write-Host "    Re-enabling CEIP/Appraiser tasks restores Microsoft compatibility telemetry collection." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  Clear Delivery Optimization policy (remove DODownloadMode)" -ForegroundColor Yellow
        Write-Host "  2  Turn off PowerShell Script Block Logging policy" -ForegroundColor Yellow
        Write-Host "  3  LSA RunAsPPL: turn OFF (reboot required)" -ForegroundColor Yellow
        Write-Host "  4  LSA RunAsPPL: turn ON (reboot required)" -ForegroundColor Green
        Write-Host "  5  Re-enable Bastion-listed scheduled tasks" -ForegroundColor Yellow
        Write-Host "  6  Disable Bastion-listed scheduled tasks (Bastion-style)" -ForegroundColor Green
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5","6")
        switch ($c) {
            "0" { return }
            "1" {
                if ((Read-YesNo -Prompt "  Remove DODownloadMode policy value (Y/N)?") -eq "Y") {
                    try {
                        $key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
                        if (Test-Path $key) {
                            Remove-ItemProperty -Path $key -Name DODownloadMode -Force -ErrorAction SilentlyContinue
                        }
                        Write-Status "DODownloadMode policy cleared (Windows default DO behavior returns)" "Applied"
                    } catch {
                        Write-Status ("DO clear failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
                Wait-ForKey "Press any key to return to Policies and tasks..."
            }
            "2" {
                if ((Read-YesNo -Prompt "  Disable PowerShell Script Block Logging policy (Y/N)?") -eq "Y") {
                    try {
                        $path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
                        if (-not (Test-Path $path)) { New-Item $path -Force | Out-Null }
                        Set-ItemProperty $path -Name EnableScriptBlockLogging -Value 0 -ErrorAction Stop
                        Set-ItemProperty $path -Name EnableScriptBlockInvocationLogging -Value 0 -ErrorAction SilentlyContinue
                        Write-Status "Script Block Logging policy set to 0" "Applied"
                    } catch {
                        Write-Status ("PS auditing clear failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
                Wait-ForKey "Press any key to return to Policies and tasks..."
            }
            "3" {
                Write-Host "  Disabling RunAsPPL makes some credential theft techniques easier." -ForegroundColor Yellow
                if ((Read-YesNo -Prompt "  Set RunAsPPL=0 and plan a reboot (Y/N)?") -eq "Y") {
                    try {
                        New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                        Write-Status "RunAsPPL=0 set. Reboot required for full effect." "Applied"
                    } catch {
                        Write-Status ("LSA off failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
                Wait-ForKey "Press any key to return to Policies and tasks..."
            }
            "4" {
                if ((Read-YesNo -Prompt "  Set RunAsPPL=1 and plan a reboot (Y/N)?") -eq "Y") {
                    try {
                        New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                        Write-Status "RunAsPPL=1 set. Reboot required to enforce." "Applied"
                    } catch {
                        Write-Status ("LSA on failed: {0}" -f $_.Exception.Message) "Failed"
                    }
                }
                Wait-ForKey "Press any key to return to Policies and tasks..."
            }
            "5" {
                if ((Read-YesNo -Prompt "  Re-enable Bastion-listed scheduled tasks (Y/N)?") -eq "Y") {
                    foreach ($t in $script:BastionScheduledTaskPaths) {
                        $leaf = Split-Path $t -Leaf
                        try {
                            $task = Get-ScheduledTask -TaskPath (Split-Path $t -Parent) -TaskName $leaf -ErrorAction SilentlyContinue
                            if (-not $task) {
                                Write-Status ("Absent {0}" -f $leaf) "Already"
                                continue
                            }
                            Enable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
                            Write-Status ("Enabled {0}" -f $leaf) "Applied"
                        } catch {
                            Write-Status ("Task {0}: {1}" -f $leaf, $_.Exception.Message) "Warn"
                        }
                    }
                }
                Wait-ForKey "Press any key to return to Policies and tasks..."
            }
            "6" {
                if ((Read-YesNo -Prompt "  Disable Bastion-listed scheduled tasks (Y/N)?") -eq "Y") {
                    foreach ($t in $script:BastionScheduledTaskPaths) {
                        $leaf = Split-Path $t -Leaf
                        try {
                            $task = Get-ScheduledTask -TaskPath (Split-Path $t -Parent) -TaskName $leaf -ErrorAction SilentlyContinue
                            if (-not $task) {
                                Write-Status ("Absent {0}" -f $leaf) "Already"
                                continue
                            }
                            if ($task.State -eq "Disabled") {
                                Write-Status ("Already disabled {0}" -f $leaf) "Already"
                            } else {
                                Disable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
                                Write-Status ("Disabled {0}" -f $leaf) "Applied"
                            }
                        } catch {
                            Write-Status ("Task {0}: {1}" -f $leaf, $_.Exception.Message) "Warn"
                        }
                    }
                }
                Wait-ForKey "Press any key to return to Policies and tasks..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-SecurityMitigationsRecoveryMenu
#   Recovery hub 6. Snapshot of StrictHandle + LSA; dispatches to StrictHandle,
#   Defender NP/CFA, and Policies/tasks submenus for reverse or re-harden.
# -----------------------------------------------------------------------------
function Show-SecurityMitigationsRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "SECURITY MITIGATIONS RECOVERY"
        $sh = Get-BastionStrictHandleSystemStatus
        $lsa = $null
        try { $lsa = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL } catch {}
        Write-Host "  Snapshot" -ForegroundColor Cyan
        Write-Host ("    StrictHandle (system): {0}" -f $sh.StrictLabel) -ForegroundColor White
        Write-Host ("    LSA RunAsPPL:          {0}" -f $(if ($null -eq $lsa) { "(not set)" } elseif ($lsa -eq 1) { "ON" } else { $lsa })) -ForegroundColor White
        Write-Host "    Open a submenu for live detail and safe reverse / re-harden actions." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  1  StrictHandle / Exploit protection (games-safe reverse)" -ForegroundColor Yellow
        Write-Host "  2  Defender Network Protection and Controlled Folder Access" -ForegroundColor White
        Write-Host "  3  Policies and tasks (DO, PowerShell logging, LSA, CEIP tasks)" -ForegroundColor White
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3")
        switch ($c) {
            "0" { return }
            "1" { Show-StrictHandleRecoveryMenu }
            "2" { Show-DefenderRecoveryMenu }
            "3" { Show-PolicyTasksRecoveryMenu }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-RecoveryMenu
#   Main menu 9 entry. Seven hubs (see file header). Prefer a specific hub when
#   the user knows what broke; full Undo remains partial by design.
#   Option 4 reuses Show-BrowserPolicyMenu (same as main menu 6).
# -----------------------------------------------------------------------------
function Show-RecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "RECOVERY / FIX"
        Write-AppliesWhen -Mode Now -Extra "Prefer a specific hub when you know what broke. Full Undo (1) is broader and still best-effort."
        Write-Host ""
        Write-Host "  1  Undo last Apply (tracked services, firewall groups, DNS snapshot, RDP prior)" -ForegroundColor White
        Write-Host "  2  Services (Print Spooler, high-risk stack, Xbox)" -ForegroundColor White
        Write-Host "  3  Network (remote access, LAN discovery, DNS DHCP / restore snapshot)" -ForegroundColor Cyan
        Write-Host "  4  Browser policies (per browser; Default reverts Bastion policies)" -ForegroundColor White
        Write-Host "  5  Apps and UI (Copilot, Widgets/Suggestions, Game Bar)" -ForegroundColor Green
        Write-Host "  6  Security mitigations (StrictHandle, Defender, LSA, policies/tasks)" -ForegroundColor Yellow
        Write-Host "  7  Known CVE checks (scan, reverse Bastion CVE remediations)" -ForegroundColor Cyan
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  Notes:" -ForegroundColor DarkGray
        Write-UxBullets -Items @(
            "Hubs show live status first, then offer reverse / re-harden actions"
            "Re-opening remote/LAN paths or services increases attack surface"
            "Appx bloat and OneDrive are not reinstallable here - System Restore or vendor installers"
        ) -ForegroundColor DarkGray
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4","5","6","7")
        switch ($c) {
            "0" { return }
            "1" { Invoke-UndoHardening }
            "2" { Show-ServicesRecoveryMenu }
            "3" { Show-NetworkRecoveryMenu }
            "4" { Show-BrowserPolicyMenu }
            "5" { Show-AppsUiRecoveryMenu }
            "6" { Show-SecurityMitigationsRecoveryMenu }
            "7" { Show-CveRecoveryMenu }
        }
    }
}
