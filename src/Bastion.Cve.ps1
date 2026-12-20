# CODEMAP FILE: src/Bastion.Cve.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Workstation CVE catalog Bastion can DETECT on this PC, and reversible remediations where they exist. Main menu C. Optional Apply section off by default.
# Called by: Menu C, Recovery hub 7, optional Apply CveChecks.
# Calls: Defender update health from Harden. Windows Update scan start. Registry compensating controls.
# Invariants: Cannot patch kernel/ALPC/Update Stack. No exploit payloads. Third-party AV turning Defender RTP off is a product conflict, not a CVE 'fix'.
# Sisters: Rampart inspects a public hostname; this program never points at a URL. bastion-web hosts the official zip. Do not encrypt these modules (GPLv3 + independent audit).
# Map: docs/CODEMAP.md - read that file first for the run/load graph.
# =============================================================================
# Bastion.Cve.ps1 - known Windows 10/11 CVE checks (v16.0)
# Dot-sourced by Bastion-Hardening.ps1 into the same runspace ($script: scope).
# Plain text GPLv3 source - never encrypt. Do not run standalone.
#
# Role in modular architecture:
#   Catalog of workstation issues Bastion can DETECT on this PC, and where a
#   reliable, reversible, non-exploit remediation exists, FIX after confirm.
#   Main menu C runs this category separately (like browser policies: NOW).
#   Optional Apply section CveChecks is off by default and not in Quick Harden.
#   Recovery hub 7 reverts Bastion-applied registry/protocol remediations.
#
# Load-order position: after Harden (uses Defender update health), before Apply.
#   Order: Init, Core, Config, Programs, Services, Browsers, Dns, Network,
#          Harden, Cve, Apply, Recovery, Menus.
#
# Honesty (read this before adding a catalog row):
#   Bastion cannot patch Microsoft's kernel, ALPC, Update Stack, or Defender
#   platform bugs. Those need Windows Update / Defender platform updates.
#   For those CVEs we detect build/KB/platform version and start an update
#   scan. We do not ship exploit payloads, PoCs, or attack any endpoint.
#   Compensating controls (registry, uninstall, disk/signature recovery) are
#   labelled as such. Third-party antivirus turning Defender RTP off is a
#   product conflict, not a CVE this catalog "fixes".
#
# Fail-safes:
#   Scan is read-only. Remediate always confirms. Registry/protocol undo is
#   DPAPI-wrapped in Bastion-CveUndo.json (ItemsProtected) plus SYSTEM+
#   Administrators ACL, same pattern as LastApply DNS/RDP blobs. Items are
#   policy DWORDs and paths, not credentials; wrap so a copied file off this
#   Windows account is not plaintext. Legacy plaintext Items still read.
#   Uninstalls and protocol deletes are extra-confirmed. Restore-point
#   reminder before a batch. Revert restores only what Bastion recorded.
# =============================================================================

# -----------------------------------------------------------------------------
# Compare-BastionDottedVersion
#   Numeric compare of dotted versions (4.18.26040.7 vs 4.18.26080.4).
#   Missing segments treat as 0. Non-digits in a segment become 0.
#   Returns -1 (left < right), 0 equal, 1 (left > right).
# -----------------------------------------------------------------------------
function Compare-BastionDottedVersion {
    param(
        [string]$Left,
        [string]$Right
    )
    if ([string]::IsNullOrWhiteSpace($Left) -and [string]::IsNullOrWhiteSpace($Right)) { return 0 }
    if ([string]::IsNullOrWhiteSpace($Left)) { return -1 }
    if ([string]::IsNullOrWhiteSpace($Right)) { return 1 }
    $al = @($Left.Split('.') | ForEach-Object {
        $d = ($_ -replace '[^\d]', '')
        if ([string]::IsNullOrWhiteSpace($d)) { [int]0 } else { [int]$d }
    })
    $ar = @($Right.Split('.') | ForEach-Object {
        $d = ($_ -replace '[^\d]', '')
        if ([string]::IsNullOrWhiteSpace($d)) { [int]0 } else { [int]$d }
    })
    $n = [Math]::Max($al.Count, $ar.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $l = 0; $r = 0
        if ($i -lt $al.Count) { $l = $al[$i] }
        if ($i -lt $ar.Count) { $r = $ar[$i] }
        if ($l -lt $r) { return -1 }
        if ($l -gt $r) { return 1 }
    }
    return 0
}

# -----------------------------------------------------------------------------
# Get-BastionOsBuildInfo
#   CurrentBuild + UBR from CurrentVersion. DisplayVersion / ProductName for UI.
# -----------------------------------------------------------------------------
function Get-BastionOsBuildInfo {
    $cv = $null
    try { $cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop } catch {}
    $build = 0
    $ubr = 0
    if ($cv) {
        try { $build = [int]$cv.CurrentBuild } catch {}
        try { $ubr = [int]$cv.UBR } catch {}
    }
    [pscustomobject]@{
        ProductName    = if ($cv) { [string]$cv.ProductName } else { "" }
        DisplayVersion = if ($cv) { [string]$cv.DisplayVersion } else { "" }
        CurrentBuild   = $build
        UBR            = $ubr
        Full           = "{0}.{1}" -f $build, $ubr
    }
}

# -----------------------------------------------------------------------------
# Registry dword helpers used by PrintNightmare / WDigest / cert padding /
# AlwaysInstallElevated. Prior value $null means the name was absent.
# -----------------------------------------------------------------------------
function Get-BastionRegDword {
    param([string]$Path, [string]$Name)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $p) { return $null }
        $v = $p.$Name
        if ($null -eq $v) { return $null }
        return [int]$v
    } catch { return $null }
}

function Set-BastionRegDword {
    <#
      Purpose:
        Create the key if missing, set a DWORD, return prior value for undo.

      Undo implications:
        Caller must record Prior (may be $null) and restore with Restore-BastionRegDword.
    #>
    param([string]$Path, [string]$Name, [int]$Value)
    $prior = Get-BastionRegDword -Path $Path -Name $Name
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
    return $prior
}

# -----------------------------------------------------------------------------
# We never lower security (16.0.2 review 4, owner rule): a CVE revert never puts back a value that
# leaves the PC less protected than the Windows client default. For those values the revert writes
# the secure Windows default instead (or removes the value where "not set" is the default), and
# says plainly what it kept and why. Sources (read December 14, 2026): AlwaysInstallElevated,
# learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated (2025-03-11, "not set" means
# no elevation; "Microsoft strongly discourages the use of this setting"); WDigest: Microsoft
# security advisory 2871997 (learn.microsoft.com, updated 2022-10-14) says Windows 8.1 and later
# already include the credential protection, but Microsoft does not document what Windows does
# when UseLogonCredential is missing, so the safer value, 0 (off), is always written; Point and Print,
# KB5005652 (RestrictDriverInstallationToAdministrators: administrator required when not present,
# default 1 since August 10, 2021) and KB5005010 (NoWarningNoElevationOnInstall 0 or not defined
# is the default). RDP-Tcp UserAuthentication (Network Level Authentication): Microsoft publishes
# no client default, so the safer value, 1 (required), is used.
# -----------------------------------------------------------------------------
function Get-BastionCveRestorePlan {
    <#
    .SYNOPSIS
      What a CVE revert writes for one recorded registry value. Pure.
    .OUTPUTS
      @{ Action = "Remove" | "Set"; Value = [int64] or $null; Kept = [string] or $null }
      Kept is set when the recorded value was weaker than the Windows default and Bastion kept
      the secure value instead (plain words for the customer).
    #>
    param([string]$Path, [string]$Name, $Prior)
    $p = $null
    if ($null -ne $Prior -and [string]$Prior -ne "") {
        $n = [int64]0
        if ([int64]::TryParse([string]$Prior, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $p = $n }
    }
    $key = ("{0}|{1}" -f $Path, $Name).ToLowerInvariant()
    $tail = " If you really need the old setting, an administrator can change it in Windows (Registry Editor or Group Policy); we recommend against it."
    switch -CaseSensitive ($key) {
        { $_ -in @("hklm:\software\policies\microsoft\windows\installer|alwaysinstallelevated", "hkcu:\software\policies\microsoft\windows\installer|alwaysinstallelevated") } {
            if ($null -ne $p -and $p -ne 0) {
                return @{ Action = "Remove"; Value = $null; Kept = ("'Always install with elevated privileges' ({0}) was on before. Bastion left it off (not set, the Windows default), because it lets any program install itself with full administrator rights. Microsoft strongly discourages it.{1}" -f $Path, $tail) }
            }
        }
        "hklm:\system\currentcontrolset\control\securityproviders\wdigest|uselogoncredential" {
            if ($null -eq $p) {
                return @{ Action = "Set"; Value = 0; Kept = ("WDigest sign-in caching was not set before. Microsoft does not document what Windows does when it is missing, so Bastion kept it off (0), which keeps Windows passwords out of memory.{0}" -f $tail) }
            }
            if ($p -ne 0) {
                return @{ Action = "Set"; Value = 0; Kept = ("WDigest sign-in caching was on before; it keeps Windows passwords readable in memory. Bastion kept it off (0).{0}" -f $tail) }
            }
        }
        "hklm:\system\currentcontrolset\control\terminal server\winstations\rdp-tcp|userauthentication" {
            if ($null -eq $p -or $p -eq 0) {
                $why = $(if ($null -eq $p) { "Windows did not show this setting before" } else { "Remote Desktop did not require Network Level Authentication before" })
                return @{ Action = "Set"; Value = 1; Kept = ("{0}. Bastion kept Network Level Authentication required (1), so a person must sign in before a Remote Desktop session starts.{1}" -f $why, $tail) }
            }
        }
        "hklm:\software\policies\microsoft\windows nt\printers\pointandprint|restrictdriverinstallationtoadministrators" {
            if ($null -ne $p -and $p -eq 0) {
                return @{ Action = "Remove"; Value = $null; Kept = ("Printer driver installs by people who are not administrators were allowed before (PrintNightmare). Bastion kept them for administrators only (not set, the Windows default since August 2021).{0}" -f $tail) }
            }
        }
        "hklm:\software\policies\microsoft\windows nt\printers\pointandprint|nowarningnoelevationoninstall" {
            if ($null -ne $p -and $p -ne 0) {
                return @{ Action = "Remove"; Value = $null; Kept = ("Printer drivers could install without a warning or an administrator prompt before. Bastion kept the warning and the prompt (not set, the Windows default).{0}" -f $tail) }
            }
        }
    }
    if ($null -eq $p) { return @{ Action = "Remove"; Value = $null; Kept = $null } }
    return @{ Action = "Set"; Value = $p; Kept = $null }
}

function Remove-BastionEmptyCveKey {
    <#
      Purpose:
        After a CVE revert, remove a registry key that Bastion's own CVE fix created (16.0.3, P10),
        but only when it is empty again: no values and no subkeys. Never recursive. A key that was
        there before the fix, or that holds anything now, stays. An empty policy key means "not
        configured", so this only tidies up; a key Windows will not let Bastion remove stays and is
        logged.
      Return:
        $true when the key was removed, else $false.
    #>
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $false }
        $k = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ([int]$k.ValueCount -ne 0 -or [int]$k.SubKeyCount -ne 0) { return $false }
        Remove-Item -LiteralPath $Path -Force -Confirm:$false -ErrorAction Stop
        Write-Log ("CVE revert removed the empty key Bastion had created: {0}" -f $Path) -NoConsole
        return $true
    } catch {
        Write-Log ("CVE revert left the empty key {0}: {1}" -f $Path, $_.Exception.Message) -Level Warning -NoConsole
        return $false
    }
}

function Restore-BastionRegDword {
    param([string]$Path, [string]$Name, $Prior)
    try {
        if ($null -eq $Prior) {
            # The value did not exist before. Remove it with errors on, so a removal Windows refuses
            # is reported as not reverted (16.0.1 and earlier counted it as reverted). Already gone
            # is the state from before, so that is fine.
            if (Test-Path -LiteralPath $Path) {
                $now = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
                if ($null -ne $now) {
                    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
                }
            }
            return
        }
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value ([int]$Prior) -Force -ErrorAction Stop | Out-Null
    } catch {
        throw
    }
}

# -----------------------------------------------------------------------------
# CVE undo file (Bastion-CveUndo.json).
# Policy DWORDs and backup paths, not DNS/passwords. DPAPI-wrapped like
# LastApply secrets so a file copied off this user is not readable JSON.
# -----------------------------------------------------------------------------
function Get-BastionCveUndoPath {
    if ($script:cveUndoFile) { return $script:cveUndoFile }
    $dir = $script:Config.LogDirectory
    if ([string]::IsNullOrWhiteSpace($dir)) { $dir = Get-BastionDataRoot }
    return (Join-Path $dir "Bastion-CveUndo.json")
}

function Save-BastionCveUndo {
    <#
      Purpose:
        Persist reversible CVE registry/protocol priors. DPAPI-wrap Items like
        LastApply DNS/RDP. Never write plaintext Items if Protect fails.

      Accumulates (16.0.2): items already in the file win over this batch. A later
        batch over a value Bastion already changed reads Bastion's own value as
        "prior"; 16.0.1 and earlier then replaced the real prior with it. Reads
        16.0 plaintext Items and 16.0.1 ItemsProtected; always writes DPAPI only.

      Side effects:
        Overwrites Bastion-CveUndo.json only when a blob is produced. On wrap
        failure, or when an existing file cannot be decrypted by this Windows user,
        leaves the previous file unchanged (no plaintext fallback, nothing lost).

      Return:
        $true when the undo file was written, else $false.
    #>
    param($Batch)
    $path = Get-BastionCveUndoPath
    if (-not (Ensure-BastionPaths)) {
        Write-Status "Bastion's data folder is not ready, so CVE undo for this run was NOT saved. Use System Restore to reverse these changes if you need to." "Warn"
        return $false
    }
    $items = @()
    if ($Batch) {
        if ($Batch -is [System.Array]) {
            $items = $Batch
        } elseif ($Batch.PSObject.Methods['ToArray']) {
            $items = $Batch.ToArray()
        } else {
            $items = @($Batch)
        }
    }
    # A CVE undo file that exists but cannot be read is never treated as "no record": move it
    # aside first, or leave it untouched and save nothing. The CVE fixes normally did this
    # already, before anything changed (Test-BastionCveUndoReady).
    $fileState = Get-BastionJsonFileState -Path $path
    if ($fileState.State -in @("Unreadable", "Untrusted")) {
        $problem = Get-BastionRecordProblemText -FileState $fileState
        $aside = Backup-BastionUnreadableFile -Path $path -Tag $(if ($fileState.State -eq "Untrusted") { "untrusted" } else { "unreadable" })
        if (-not $aside) {
            Write-Status ("Bastion's earlier CVE undo record ({0}) {1}, and it could not be moved aside, so it was left as it is. CVE undo for this run was NOT saved. Use System Restore to reverse these changes if you need to." -f $path, $problem) "Warn"
            return $false
        }
        Write-Status ("Bastion's earlier CVE undo record {0}. It was moved to {1} for support. CVE undo now covers this run only; for values from before earlier runs, use System Restore." -f $problem, (Split-Path -Leaf $aside)) "Warn"
    } elseif ($fileState.State -eq "Ok") {
        $earlier = Get-BastionCveUndo
        if ($earlier -and $earlier.ItemsProtected -and $null -eq $earlier.Items) {
            Write-Status ("Bastion's earlier CVE undo record {0}, so it was left unchanged and CVE undo for this run was NOT saved. Use System Restore to reverse these changes if you need to." -f (Get-BastionCveUndoBlockedText -Record $earlier)) "Warn"
            return $false
        }
        if ($earlier -and $earlier.FromPlaintext) {
            # Review 4: a 16.0 record in plain text is not trusted for a new protected record. It is
            # moved aside (kept for support) and the new record starts with this run only.
            $aside = Backup-BastionUnreadableFile -Path $path -Tag "unprotected"
            if (-not $aside) {
                Write-Status ("Bastion's CVE undo record from version 16.0 ({0}) was saved without protection and could not be moved aside, so it was left as it is. CVE undo for this run was NOT saved. Use System Restore to reverse these changes if you need to." -f $path) "Warn"
                return $false
            }
            Write-Status ("Bastion's CVE undo record from version 16.0 was saved without protection, so Bastion does not copy it into the new protected record. It was moved to {0} for support. CVE undo now covers fixes from this run on; for values from before, use System Restore." -f (Split-Path -Leaf $aside)) "Warn"
        } elseif ($earlier) { $items = @(Merge-BastionCveUndoItems -Earlier @($earlier.Items) -Later @($items)) }
    }
    return (Write-BastionCveUndoPayload -Items $items)
}

function Write-BastionCveUndoPayload {
    <#
      Purpose:
        Write Bastion-CveUndo.json with exactly these items, DPAPI-only, plus the Windows
        account that can read them (ApplyAccount). No merge: callers decide the items.
      Return:
        $true when written; $false (with a message) when DPAPI or the write failed, in which
        case the previous file is unchanged.
    #>
    param([object[]]$Items)
    $path = Get-BastionCveUndoPath
    $itemsJson = (@($Items | Where-Object { $_ }) | ConvertTo-Json -Depth 8)
    if ([string]::IsNullOrWhiteSpace($itemsJson)) { $itemsJson = "[]" }
    $blob = $null
    try { $blob = Protect-BastionBlob -PlainText $itemsJson } catch {}
    if (-not $blob) {
        Write-Status "DPAPI wrap for CVE undo failed; leaving previous file unchanged (no plaintext fallback)." "Warn"
        return $false
    }
    $payload = [ordered]@{
        Timestamp       = (Get-Date).ToString("o")
        ScriptVersion   = $script:Config.ScriptVersion
        ApplyAccount    = (Get-BastionCurrentAccountName)
        ItemsProtected  = $blob
    }
    $hadFile = Test-Path -LiteralPath $path
    try {
        # Atomic and locked down: a failed write keeps the earlier record (16.0.2 review 2, S1).
        Write-BastionRecordFileAtomic -Path $path -Content ($payload | ConvertTo-Json -Depth 8)
    } catch {
        $kept = ""
        if ($hadFile) { $kept = " The earlier CVE undo record was not changed." }
        Write-Status ("Bastion could not write its CVE undo record ({0}).{1}" -f $_.Exception.Message, $kept) "Warn"
        return $false
    }
    return $true
}

function Get-BastionCveUndoBlockedText {
    <#
      Purpose:
        Finish the sentence "Bastion's CVE undo record ..." for a record this account cannot
        open: names the account that can (ApplyAccount), says "is damaged" when it is this
        account's own record, or says either may apply for records from before 16.0.2.
    #>
    param($Record)
    $acct = ""
    try { $acct = [string]$Record.ApplyAccount } catch {}
    if ([string]::IsNullOrWhiteSpace($acct)) { return "was saved by another Windows account, or is damaged" }
    if ($acct -ieq (Get-BastionCurrentAccountName)) { return "is damaged" }
    return ("can only be read by the Windows account that ran those fixes ({0})" -f $acct)
}

function Test-BastionCveUndoReady {
    <#
      Purpose:
        Before CVE fixes ask to continue (menu C options 2 and 3, Apply's CveChecks
        section): make sure their undo record can be saved.
      Behaviour:
        Missing or readable by this account -> Ok. Unreadable -> moved aside (kept for
        support) -> Ok with a message; not movable -> not Ok. Readable only by another
        account (or damaged) -> not Ok. Not Ok means: change nothing.
        -Defer: a "set aside" of an older record waits for YES (16.0.2 review 3).
      Return:
        @{ Ok = [bool]; Message = [string] or $null }.
    #>
    param([switch]$Defer)
    $path = Get-BastionCveUndoPath
    $st = Get-BastionJsonFileState -Path $path
    if ($st.State -eq "Missing") { return @{ Ok = $true; Message = $null } }
    if ($st.State -in @("Unreadable", "Untrusted")) {
        $problem = Get-BastionRecordProblemText -FileState $st
        $aside = Backup-BastionUnreadableFile -Path $path -Tag $(if ($st.State -eq "Untrusted") { "untrusted" } else { "unreadable" })
        if ($aside) {
            return @{ Ok = $true; Message = ("Bastion's earlier CVE undo record {0}. It was moved to {1} for support. CVE undo will cover this run only; for values from before earlier runs, use System Restore." -f $problem, (Split-Path -Leaf $aside)) }
        }
        return @{ Ok = $false; Message = ("The CVE fixes did not start. Nothing was changed. Bastion's CVE undo record ({0}) {1}, and it could not be moved aside, so Bastion could not record how to undo new fixes. Move that file out of the folder (for example to your Desktop), then try again." -f $path, $problem) }
    }
    $u = Get-BastionCveUndo
    if ($u -and $u.ItemsProtected -and $null -eq $u.Items) {
        $acct = ""
        try { $acct = [string]$u.ApplyAccount } catch {}
        $next = if ($acct -and $acct -ine (Get-BastionCurrentAccountName)) { "Sign in as $acct and revert those fixes first (Recovery, main menu 9 > 7), or move" } else { "Move" }
        return @{ Ok = $false; Message = ("The CVE fixes did not start. Nothing was changed. Bastion's CVE undo record {0}, so Bastion could not add new fixes to it. {1} the file {2} out of the folder (for example to your Desktop) to start a new record; System Restore can still reverse the earlier fixes." -f (Get-BastionCveUndoBlockedText -Record $u), $next, $path) }
    }
    if ($u -and @(@($u.Items) | Where-Object { $_ }).Count -gt 0) {
        # 16.0 and 16.0.1 kept the CVE record after a revert: ask whether it was already used.
        $q = Resolve-BastionOlderVersionRecord -Kind Cve -Path $path -Data $u -Defer:$Defer
        if (-not $q.Ok) { return @{ Ok = $false; Message = ("The CVE fixes did not start. " + $q.Message) } }
        return @{ Ok = $true; Message = $q.Message }
    }
    return @{ Ok = $true; Message = $null }
}

function Complete-BastionCveUndoRecord {
    <#
      Purpose:
        After a CVE revert: retire Bastion-CveUndo.json (renamed to
        Bastion-CveUndo.undone-<time>.json, locked down) and keep only the items that did not
        revert, so a later batch records fresh priors (same reason as Complete-BastionUndoRecord).
      Failure:
        If the rename fails, the file is rewritten with only the remaining items (or none).
      Return:
        @{ Ok = [bool]; Retired = path or $null }.
    #>
    param([object[]]$RemainingItems)
    $path = Get-BastionCveUndoPath
    $left = @($RemainingItems | Where-Object { $_ })
    $retired = $null
    if (Test-Path -LiteralPath $path) {
        try {
            $dest = Get-BastionRetiredRecordPath -Path $path
            Move-Item -LiteralPath $path -Destination $dest -ErrorAction Stop
            Set-BastionSensitiveFileAcl -Path $dest
            $retired = $dest
        } catch {
            Write-Log ("Could not rename the CVE undo record after revert: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        }
    }
    if ($left.Count -gt 0 -or -not $retired) {
        if (-not (Write-BastionCveUndoPayload -Items $left)) {
            Write-Status ("Bastion could not update its CVE undo record after the revert. Before you run CVE fixes again, move the file {0} out of that folder (for example to your Desktop)." -f $path) "Failed"
            return @{ Ok = $false; Retired = $retired }
        }
    }
    return @{ Ok = $true; Retired = $retired }
}

function Get-BastionCveUndoItemKey {
    <#
      Purpose:
        Identify the Windows setting an undo item restores, so two batches that change
        the same value are recognised (case-insensitive).
      Return:
        RegDword: Kind|Path|Name. RegExport: Kind|Key. Other kinds: Kind|Id.
    #>
    param($Item)
    $kind = [string]$Item.Kind
    $data = $Item.Data
    if ($kind -eq "RegDword") {
        return ("{0}|{1}|{2}" -f $kind, ([string]$data.Path), ([string]$data.Name)).ToLowerInvariant()
    }
    if ($kind -eq "RegExport") {
        return ("{0}|{1}" -f $kind, ([string]$data.Key)).ToLowerInvariant()
    }
    return ("{0}|{1}" -f $kind, ([string]$Item.Id)).ToLowerInvariant()
}

function Merge-BastionCveUndoItems {
    <#
      Purpose:
        Union of CVE undo items. The EARLIER item for a setting always wins, so the
        recorded prior is the value from before Bastion first changed it, never
        Bastion's own value read back by a later batch.
    #>
    param([object[]]$Earlier, [object[]]$Later)
    $out = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($item in @(@($Earlier) + @($Later))) {
        if ($null -eq $item) { continue }
        $k = Get-BastionCveUndoItemKey -Item $item
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        [void]$out.Add($item)
    }
    return @($out)
}

function Get-BastionCveUndo {
    <#
      Purpose:
        Load Bastion-CveUndo.json. Prefer ItemsProtected (DPAPI). Legacy plaintext
        Items still reads so older files from before this wrap keep working.

      Return:
        Object with Items array, or $null if missing/unreadable.
    #>
    $path = Get-BastionCveUndoPath
    # Owner check first (16.0.2): a file another account owns or can change is never read.
    $st = Get-BastionJsonFileState -Path $path
    if ($st.State -ne "Ok") { return $null }
    try {
        $raw = $st.Data
        # 16.0 wrote Items in plain text. They still revert (every value is checked by
        # Get-BastionCveRestorePlan, never below the Windows default), but they are never merged
        # into a new DPAPI record (16.0.2 review 4).
        $fromPlain = (-not $raw.ItemsProtected) -and ($null -ne $raw.Items)
        $raw | Add-Member -NotePropertyName FromPlaintext -NotePropertyValue ([bool]$fromPlain) -Force
        if ($raw.ItemsProtected) {
            $plain = Unprotect-BastionBlob -Base64 ([string]$raw.ItemsProtected)
            if ($plain) {
                $decoded = $plain | ConvertFrom-Json
                $raw | Add-Member -NotePropertyName Items -NotePropertyValue @($decoded) -Force
            } else {
                Write-Status ("Bastion's CVE undo record {0}." -f (Get-BastionCveUndoBlockedText -Record $raw)) "Warn"
            }
        }
        if ($null -ne $raw.Items) {
            $raw | Add-Member -NotePropertyName Items -NotePropertyValue @(Repair-BastionCveUndoItems -Items @($raw.Items)) -Force
        }
        return $raw
    } catch { return $null }
}

# Registry values the CVE fixes record (path|name). Undo items for anything else are not
# Bastion's and are never restored. -contains compares without regard to case.
$script:BastionCveUndoRegDwordKeys = @(
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|RestrictDriverInstallationToAdministrators",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|NoWarningNoElevationOnInstall",
    "HKLM:\Software\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck",
    "HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck",
    "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated",
    "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated",
    "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|DisableCompression",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication"
)

function Repair-BastionCveUndoItems {
    <#
      Purpose:
        Keep only CVE undo items Bastion writes: RegDword for a registry value the CVE fixes
        change (see $script:BastionCveUndoRegDwordKeys) with an empty or whole-number prior, and
        RegExport for HKCR\ms-msdt with a backup file named ms-msdt-follina-backup.reg.
        Each dropped item is shown once (Write-BastionRecordValueWarning).
      Return:
        [object[]] of the items kept.
    #>
    param([object[]]$Items)
    $keep = [System.Collections.Generic.List[object]]::new()
    foreach ($item in @($Items)) {
        if ($null -eq $item) { continue }
        $kind = ""; $id = ""
        try { $kind = [string]$item.Kind; $id = [string]$item.Id } catch {}
        $data = $null
        try { $data = $item.Data } catch {}
        $ok = $false
        if ($kind -eq "RegDword" -and $data) {
            $key = ("{0}|{1}" -f [string]$data.Path, [string]$data.Name)
            $prior = [string]$data.Prior
            $ok = ($script:BastionCveUndoRegDwordKeys -contains $key) -and ($prior -eq "" -or $prior -cmatch '^[0-9]{1,10}\z')
        } elseif ($kind -eq "RegExport" -and $data) {
            $leaf = ""
            try { $leaf = Split-Path -Leaf ([string]$data.Backup) } catch {}
            $ok = ([string]$data.Key -ieq "HKCR\ms-msdt") -and ($leaf -ieq "ms-msdt-follina-backup.reg")
        }
        if ($ok) { [void]$keep.Add($item) } else {
            Write-BastionRecordValueWarning -Record "CVE undo record" -What ("item {0} ({1})" -f $id, $kind)
        }
    }
    return @($keep)
}

function Add-BastionCveUndoItem {
    param($List, [string]$Id, [string]$Kind, $Data)
    [void]$List.Add((ConvertTo-BastionCveUndoItem -Id $Id -Kind $Kind -Data $Data))
}

function ConvertTo-BastionCveUndoItem {
    <# One CVE undo item (in memory). #>
    param([string]$Id, [string]$Kind, $Data)
    return [pscustomobject]@{ Id = $Id; Kind = $Kind; Data = $Data }
}

function Invoke-BastionCveRegFix {
    <#
    .SYNOPSIS
      One CVE registry fix, recorded before it changes anything (16.0.2 review 4, M4).
    .DESCRIPTION
      Reads the value now, saves it into the CVE undo record (Save-BastionCveUndo merges, so an
      earlier prior wins), and only when that save worked writes the new value. When the save
      fails, nothing is changed for this value and the customer is told plainly. This is the same
      order Apply uses (record first, then change).
    .OUTPUTS
      $true when the value was recorded and set; $false when it was skipped.
    #>
    param($UndoList, [string]$Id, [string]$Path, [string]$Name, [int]$Value)
    $prior = Get-BastionRegDword -Path $Path -Name $Name
    # 16.0.3 (P10): note whether the key is new, so the revert can remove it again once it is empty.
    $keyCreated = -not (Test-Path -LiteralPath $Path)
    $item = ConvertTo-BastionCveUndoItem -Id $Id -Kind "RegDword" -Data @{ Path = $Path; Name = $Name; Prior = $prior; KeyCreated = [bool]$keyCreated }
    if (-not (Save-BastionCveUndo -Batch @($item))) {
        Write-Status ("{0}: {1}\{2} was NOT changed, because Bastion could not save how to undo it (see the message above). Fix that, then run this fix again." -f $Id, $Path, $Name) "Failed"
        return $false
    }
    [void](Set-BastionRegDword -Path $Path -Name $Name -Value $Value)
    [void]$UndoList.Add($item)
    return $true
}

function Test-BastionFreshBackupFile {
    <#
    .SYNOPSIS
      True only when a backup was really written now: the tool reported success (exit code 0)
      and the file exists, is not empty and was written at or after Since. Pure (reads the file
      details only). Review 4, M3: an older backup left from before, or a failed export, must
      never let Bastion remove the original.
    .OUTPUTS
      @{ Ok = [bool]; Reason = [string] or $null }
    #>
    param([string]$Path, [datetime]$Since, [int]$ExitCode)
    if ($ExitCode -ne 0) { return @{ Ok = $false; Reason = ("reg.exe export ended with code {0}" -f $ExitCode) } }
    $f = $null
    try { $f = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { $f = $null }
    if ($null -eq $f -or $f.PSIsContainer) { return @{ Ok = $false; Reason = "the backup file was not written" } }
    if ([int64]$f.Length -le 0) { return @{ Ok = $false; Reason = "the backup file is empty" } }
    if ($f.LastWriteTimeUtc -lt $Since.ToUniversalTime()) { return @{ Ok = $false; Reason = "the backup file is an older one, not a new copy from this run" } }
    return @{ Ok = $true; Reason = $null }
}

# -----------------------------------------------------------------------------
# Write-CveProgress / Write-CveResult
#   Live operator-facing lines while a scan or remediate batch runs.
# -----------------------------------------------------------------------------
function Write-CveProgress {
    param(
        [int]$Index,
        [int]$Total,
        [string]$Title,
        [string]$Detail = ""
    )
    Write-Host ("  [{0}/{1}] {2}" -f $Index, $Total, $Title) -ForegroundColor Cyan
    if (-not [string]::IsNullOrWhiteSpace($Detail)) {
        Write-Host ("           {0}" -f $Detail) -ForegroundColor DarkGray
    }
}

function Write-CveResultLine {
    param(
        [ValidateSet("Healthy","Exposed","Compensating","Info","Unknown","NotPresent")]
        [string]$Status,
        [string]$Detail
    )
    $col = switch ($Status) {
        "Healthy"       { "Green" }
        "Exposed"       { "Red" }
        "Compensating"  { "Yellow" }
        "Info"          { "DarkGray" }
        "Unknown"       { "DarkGray" }
        "NotPresent"    { "DarkGray" }
    }
    Write-Host ("           {0}: {1}" -f $Status.ToUpper(), $Detail) -ForegroundColor $col
}

# -----------------------------------------------------------------------------
# Catalog: each row is a hashtable with Id, Title, Cves (string[]), Category,
# Honesty, AutoOnApply (safe enough for optional Apply section), Detect /
# Remediate / Revert scriptblock names (functions below).
# -----------------------------------------------------------------------------
function Get-BastionCveCatalog {
    @(
        [pscustomobject]@{
            Id          = "WIN-SEP2026"
            Title       = "September 2026 Windows security updates"
            Cves        = @("CVE-2026-85880","CVE-2026-81963","CVE-2026-62721","CVE-2026-85921")
            Category    = "Windows Update"
            Honesty     = "Kernel, ALPC, Update Stack, and UMPS bugs need Microsoft's cumulative/OOB packages. Bastion starts a Windows Update scan and opens Settings. It does not silently install KBs."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "DEFENDER-UNDEFEND"
            Title       = "Defender platform UnDefend"
            Cves        = @("CVE-2026-45498")
            Category    = "Defender"
            Honesty     = "UnDefend (DoS of Defender updates) is fixed in Antimalware Platform 4.18.26040.7 and later. Bastion requests a signature/platform update. It cannot backport Microsoft's patch."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "DEFENDER-REDSUN"
            Title       = "Defender engine RedSun"
            Cves        = @("CVE-2026-41091")
            Category    = "Defender"
            Honesty     = "RedSun (local privilege escalation via the engine) is fixed in engine 1.1.26040.8 and later. Same update path as UnDefend."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "BIGDISKBUSTER"
            Title       = "Defender update starvation (disk fill)"
            Cves        = @("public PoC, no CVE")
            Category    = "Defender"
            Honesty     = "BigDiskBuster fills C: while Defender updates so signatures stay stale. No Microsoft patch in the Sep 2026 write-ups. Bastion shows disk/signature health, optional TEMP cleanup you confirm, and a signature update."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "SMBV1"
            Title       = "SMBv1 (EternalBlue-class)"
            Cves        = @("CVE-2017-0144","CVE-2017-0145")
            Category    = "OS feature"
            Honesty     = "Disables the optional SMB1Protocol feature. Old NAS that only speaks SMB1 will fail until you upgrade the device."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "FIREWALL-LAN"
            Title       = "Inbound LAN and remote firewall groups"
            Cves        = @("CVE-2017-0144","CVE-2021-34527","network-facing workstation paths")
            Category    = "Firewall"
            Honesty     = "Local kernel and Defender platform bugs are not stopped by the Windows Firewall. This row is for network-facing paths that still matter on a personal PC: SMB/print sharing, RDP, and WinRM. Bastion locks the same inbound groups the Firewall section uses (including File and Printer Sharing over SMBDirect when present). Reverse is Recovery hub 3, not hub 7."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "PRINTNIGHTMARE"
            Title       = "PrintNightmare Point and Print"
            Cves        = @("CVE-2021-34527","CVE-2021-1675","CVE-2021-34481")
            Category    = "Print"
            Honesty     = "Microsoft's remaining hardening is RestrictDriverInstallationToAdministrators. Home USB printing still works. Installing a printer driver from the network then needs an administrator."
            AutoOnApply = $true
            CanRevert   = $true
        }
        [pscustomobject]@{
            Id          = "FOLLINA"
            Title       = "MSDT URL protocol (Follina workaround)"
            Cves        = @("CVE-2022-30190")
            Category    = "Office / MSDT"
            Honesty     = "Current Windows Update is the real fix. Removing the ms-msdt URL protocol is Microsoft's old workaround. Bastion only offers it when the protocol is still registered AND you confirm. Diagnostics Troubleshooting click-once from Office may break until reverted."
            AutoOnApply = $false
            CanRevert   = $true
        }
        [pscustomobject]@{
            Id          = "CERT-PADDING"
            Title       = "WinVerifyTrust certificate padding"
            Cves        = @("CVE-2013-3900")
            Category    = "Crypto"
            Honesty     = "EnableCertPaddingCheck is Microsoft's recommended Wintrust hardening. Rare old installers that ship malformed Authenticode may fail to verify."
            AutoOnApply = $true
            CanRevert   = $true
        }
        [pscustomobject]@{
            Id          = "WDIGEST"
            Title       = "WDigest cleartext credential cache"
            Cves        = @("mitigation (Mimikatz-class)")
            Category    = "Credentials"
            Honesty     = "UseLogonCredential=0 stops WDigest from keeping reversible logon credentials in LSASS. Default on modern Windows is already off; Bastion sets 0 if someone turned it on."
            AutoOnApply = $true
            CanRevert   = $true
        }
        [pscustomobject]@{
            Id          = "ALWAYSINSTALLELEVATED"
            Title       = "AlwaysInstallElevated (MSI as SYSTEM)"
            Cves        = @("misconfiguration")
            Category    = "Installer"
            Honesty     = "If both HKLM and HKCU AlwaysInstallElevated are 1, any user can install MSI as SYSTEM. Bastion sets them to 0. That is a misconfiguration fix, not a Microsoft CVE patch."
            AutoOnApply = $true
            CanRevert   = $true
        }
        [pscustomobject]@{
            Id          = "VLC-2026"
            Title       = "VLC 3.0.0-3.0.23 picture/RTSP bugs"
            Cves        = @("CVE-2026-56711","CVE-2026-73324")
            Category    = "App"
            Honesty     = "Affected versions are 3.0.0 through 3.0.23. If VideoLAN has not shipped a fixed 3.x build, uninstall is the compensating control. Bastion never force-uninstalls without Yes."
            AutoOnApply = $false
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "OFFICE-SEP2026"
            Title       = "September 2026 Microsoft Office updates"
            Cves        = @("CVE-2026-78509","CVE-2026-78510")
            Category    = "Office"
            Honesty     = "Outlook Reading Pane and Word rendering bugs need Microsoft's Office update. Bastion starts Click-to-Run when present. You finish Update Now and restart Outlook/Word."
            AutoOnApply = $true
            CanRevert   = $false
        }
        [pscustomobject]@{
            Id          = "SMB-COMPRESSION"
            Title       = "SMBv3 compression (SMBGhost-class)"
            Cves        = @("CVE-2020-0796")
            Category    = "SMB"
            Honesty     = "Sets LanmanServer DisableCompression=1. Extra hardening after Microsoft's 2020 patch. Reverse from Recovery hub 7 or a System Restore Point from before the change."
            AutoOnApply = $true
            CanRevert   = $true
        }
        [pscustomobject]@{
            Id          = "RDP-NLA"
            Title       = "Remote Desktop Network Level Authentication"
            Cves        = @("RDP NLA")
            Category    = "Remote Desktop"
            Honesty     = "Sets UserAuthentication=1 on RDP-Tcp. Does not replace Windows Update or locking the Remote Desktop firewall group."
            AutoOnApply = $true
            CanRevert   = $true
        }
    )
}

# -----------------------------------------------------------------------------
# Detect implementations
# Status: Healthy | Exposed | Compensating | Info | Unknown | NotPresent
# Scan-scoped cache: Get-MpComputerStatus, Get-WindowsOptionalFeature, and
# firewall group queries are slow. One bag per menu C / Recovery scan.
# -----------------------------------------------------------------------------
function Reset-BastionCveScanCache {
    <#
      Purpose:
        Drop per-scan memo for Defender status, SMB1 feature, firewall groups,
        listen ports, Office presence, VLC, and Defender disk health.
      When:
        Start of Invoke-BastionCveScan so remediations after a scan still see
        the same snapshot, but the next Scan this PC is live again.
    #>
    $script:BastionCveScanCache = @{}
}

function Get-BastionCveCacheSlot {
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][scriptblock]$Producer
    )
    if ($null -eq $script:BastionCveScanCache) { $script:BastionCveScanCache = @{} }
    if ($script:BastionCveScanCache.Contains($Key)) {
        return $script:BastionCveScanCache[$Key]
    }
    $value = & $Producer
    $script:BastionCveScanCache[$Key] = $value
    return $value
}

function Get-BastionCveMpStatus {
    <#
      Purpose:
        One Get-MpComputerStatus per scan. UnDefend, RedSun, and (via Harden)
        Defender health reuse this slot when the CVE cache is live.
    #>
    return (Get-BastionCveCacheSlot -Key "mp" -Producer {
        $st = $null
        try { $st = Get-MpComputerStatus -ErrorAction Stop } catch {}
        $st
    })
}

function Test-BastionCveWinSep2026 {
    $os = Get-BastionOsBuildInfo
    $need = $null
    $kb = ""
    switch ($os.CurrentBuild) {
        28000 { $need = 2956; $kb = "KB5129194" }
        26200 { $need = 9457; $kb = "KB5129195" }
        26100 { $need = 9457; $kb = "KB5129195" }
        22631 { $need = 7582; $kb = "KB5122880" }
        22621 { $need = 7582; $kb = "KB5122880" }
        19045 { $need = 7727; $kb = "KB5129236" }
        19044 { $need = 7727; $kb = "KB5129236" }
        default { $need = $null }
    }
    $hotfix = $false
    if ($kb) {
        try {
            if (Get-HotFix -Id $kb -ErrorAction SilentlyContinue) { $hotfix = $true }
        } catch {}
    }
    $detail = ("Build {0} ({1} {2})" -f $os.Full, $os.ProductName, $os.DisplayVersion)
    if ($null -eq $need) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = ($detail + " - no floor in this catalog for this SKU; use Windows Update") }
    }
    if ($hotfix -or $os.UBR -ge $need) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = ($detail + "; " + $kb + " / UBR floor met") }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = ($detail + "; need " + $kb + " (UBR >= " + $need + ") for Sep 2026 CU/OOB") }
}

function Test-BastionCveDefenderPlatform {
    param([string]$MinVersion, [string]$Label)
    $st = Get-BastionCveMpStatus
    if (-not $st) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = "Get-MpComputerStatus failed (third-party antivirus may own the slot)" }
    }
    $ver = [string]$st.AMProductVersion
    if ([string]::IsNullOrWhiteSpace($ver)) { $ver = [string]$st.AMEngineVersion }
    if ([string]::IsNullOrWhiteSpace($ver)) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = "Defender did not report a platform version" }
    }
    $cmp = Compare-BastionDottedVersion -Left $ver -Right $MinVersion
    if ($cmp -ge 0) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = ("{0} {1} (floor {2})" -f $Label, $ver, $MinVersion) }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = ("{0} {1} is below {2}" -f $Label, $ver, $MinVersion) }
}

function Test-BastionCveDefenderEngine {
    param([string]$MinVersion)
    $st = Get-BastionCveMpStatus
    if (-not $st) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = "Get-MpComputerStatus failed" }
    }
    $ver = [string]$st.AMEngineVersion
    if ([string]::IsNullOrWhiteSpace($ver)) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = "Defender did not report an engine version" }
    }
    $cmp = Compare-BastionDottedVersion -Left $ver -Right $MinVersion
    if ($cmp -ge 0) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = ("Engine {0} (floor {1})" -f $ver, $MinVersion) }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = ("Engine {0} is below {1}" -f $ver, $MinVersion) }
}

function Get-BastionCveDefenderHealth {
    return (Get-BastionCveCacheSlot -Key "health" -Producer {
        $h = $null
        try { $h = Get-BastionDefenderUpdateHealth } catch {}
        $h
    })
}

function Test-BastionCveBigDiskBuster {
    $h = Get-BastionCveDefenderHealth
    if (-not $h) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = "Defender update health query failed" }
    }
    $bits = @()
    if ($null -ne $h.FreeGiB -and $h.FreeGiB -lt 5) { $bits += ("C: {0} GiB free" -f $h.FreeGiB) }
    if ($null -ne $h.SignatureAgeDays -and $h.SignatureAgeDays -gt 7) { $bits += ("signatures {0:N0} days old" -f $h.SignatureAgeDays) }
    if ($h.FillSuspects.Count -gt 0) { $bits += ("{0} oversized hidden TEMP file(s)" -f $h.FillSuspects.Count) }
    if ($h.RecentUpdateFailures.Count -gt 0) { $bits += ("{0} recent update-failure event(s)" -f $h.RecentUpdateFailures.Count) }
    if ($bits.Count -gt 0) {
        return [pscustomobject]@{ Status = "Exposed"; Detail = ($bits -join "; ") }
    }
    $ok = ("C: {0} GiB; signatures {1:N1}d; TEMP fill files 0" -f $h.FreeGiB, $h.SignatureAgeDays)
    return [pscustomobject]@{ Status = "Healthy"; Detail = $ok }
}

function Get-BastionCveFirewallOpenGroups {
    return @(Get-BastionCveCacheSlot -Key "fwOpen" -Producer {
        $open = New-Object System.Collections.Generic.List[string]
        $groups = @($script:FirewallGroups)
        if (-not $groups -or $groups.Count -eq 0) {
            $groups = @(
                "File and Printer Sharing",
                "File and Printer Sharing over SMBDirect",
                "Network Discovery",
                "Remote Assistance",
                "Remote Desktop",
                "Windows Remote Management",
                "mDNS"
            )
        }
        foreach ($g in $groups) {
            try {
                $st = Get-BastionFirewallGroupInboundStatus -DisplayGroup $g
                if ($st -and $st.Open) { [void]$open.Add($g) }
            } catch {}
        }
        # Unary comma keeps an empty or single-item array from unrolling.
        , @($open.ToArray())
    })
}

function Get-BastionCveSensitiveListenPorts {
    return @(Get-BastionCveCacheSlot -Key "listen" -Producer {
        $ports = New-Object System.Collections.Generic.List[int]
        try {
            $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                Where-Object {
                    ($_.LocalAddress -eq "0.0.0.0" -or $_.LocalAddress -eq "::") -and
                    $_.LocalPort -in 139,445,3389,5985,5986
                })
            foreach ($p in ($conns.LocalPort | Sort-Object -Unique)) {
                [void]$ports.Add([int]$p)
            }
        } catch {}
        , @($ports.ToArray())
    })
}

function Test-BastionCveFirewallLan {
    $open = @(Get-BastionCveFirewallOpenGroups)
    $ports = @(Get-BastionCveSensitiveListenPorts)
    if ($open.Count -eq 0 -and $ports.Count -eq 0) {
        return [pscustomobject]@{
            Status = "Healthy"
            Detail = "Inbound File Sharing / Discovery / RDP / WinRM / mDNS groups locked; no all-interface 139/445/RDP/WinRM listeners"
        }
    }
    $bits = New-Object System.Collections.Generic.List[string]
    if ($open.Count -gt 0) { [void]$bits.Add(("OPEN groups: {0}" -f ($open -join ", "))) }
    if ($ports.Count -gt 0) { [void]$bits.Add(("all-interface listen {0}" -f ($ports -join ", "))) }
    return [pscustomobject]@{
        Status = "Exposed"
        Detail = ($bits -join "; ")
    }
}

function Test-BastionCveSmbv1 {
    $f = Get-BastionCveCacheSlot -Key "smb1" -Producer {
        try {
            Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
        } catch { $null }
    }
    if (-not $f) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = "SMB1Protocol feature query failed" }
    }
    try {
        if ($f.State -eq "Enabled") {
            return [pscustomobject]@{ Status = "Exposed"; Detail = "SMB1Protocol is Enabled" }
        }
        return [pscustomobject]@{ Status = "Healthy"; Detail = ("SMB1Protocol is {0}" -f $f.State) }
    } catch {
        return [pscustomobject]@{ Status = "Unknown"; Detail = $_.Exception.Message }
    }
}

function Test-BastionCvePrintNightmare {
    $p = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
    $v = Get-BastionRegDword -Path $p -Name "RestrictDriverInstallationToAdministrators"
    $share = $null
    try { $share = Get-BastionFirewallGroupInboundStatus -DisplayGroup "File and Printer Sharing" } catch {}
    $spool = $null
    try { $spool = Get-Service -Name "Spooler" -ErrorAction SilentlyContinue } catch {}
    $remote = ($share -and $share.Open -and $spool -and $spool.Status -eq "Running")
    $regOk = ($v -eq 1)
    if ($regOk -and -not $remote) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = "RestrictDriverInstallationToAdministrators=1; File and Printer Sharing inbound not open while Spooler is running" }
    }
    $bits = New-Object System.Collections.Generic.List[string]
    if (-not $regOk) {
        if ($null -eq $v) { [void]$bits.Add("Point and Print restriction is not set") }
        else { [void]$bits.Add(("RestrictDriverInstallationToAdministrators={0}" -f $v)) }
    }
    if ($remote) {
        [void]$bits.Add("Spooler is running and File and Printer Sharing inbound is OPEN (remote PrintNightmare-class path)")
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = ($bits -join "; ") }
}

function Test-BastionCveFollina {
    $hkcr = "Registry::HKEY_CLASSES_ROOT\ms-msdt"
    $present = Test-Path -LiteralPath $hkcr
    $os = Get-BastionOsBuildInfo
    if (-not $present) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = "ms-msdt URL protocol is not registered" }
    }
    if ($os.CurrentBuild -ge 19045) {
        return [pscustomobject]@{ Status = "Info"; Detail = "Protocol still registered; current Windows Update is the real Follina fix. Workaround (delete protocol) is optional." }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = "ms-msdt protocol present on an older build; Windows Update first, optional protocol removal as workaround" }
}

function Test-BastionCveCertPadding {
    $a = Get-BastionRegDword -Path "HKLM:\Software\Microsoft\Cryptography\Wintrust\Config" -Name "EnableCertPaddingCheck"
    if ($a -eq 1) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = "EnableCertPaddingCheck=1" }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = "EnableCertPaddingCheck is not 1 (CVE-2013-3900 recommended hardening)" }
}

function Test-BastionCveWdigest {
    $v = Get-BastionRegDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential"
    if ($null -eq $v -or $v -eq 0) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = $(if ($null -eq $v) { "UseLogonCredential absent (default off)" } else { "UseLogonCredential=0" }) }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = "UseLogonCredential=1 (WDigest may cache cleartext credentials)" }
}

function Test-BastionCveAlwaysInstallElevated {
    $hklm = Get-BastionRegDword -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated"
    $hkcu = Get-BastionRegDword -Path "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated"
    if ($hklm -eq 1 -and $hkcu -eq 1) {
        return [pscustomobject]@{ Status = "Exposed"; Detail = "Both HKLM and HKCU AlwaysInstallElevated=1 (MSI as SYSTEM)" }
    }
    if ($hklm -eq 1 -or $hkcu -eq 1) {
        return [pscustomobject]@{ Status = "Info"; Detail = "One hive is 1; both must be 1 for the classic abuse. Bastion can still set both to 0." }
    }
    return [pscustomobject]@{ Status = "Healthy"; Detail = "AlwaysInstallElevated is not enabled" }
}

function Get-BastionVlcInstall {
    $paths = @(
        (Join-Path ${env:ProgramFiles} "VideoLAN\VLC\vlc.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "VideoLAN\VLC\vlc.exe")
    )
    foreach ($p in $paths) {
        if ($p -and (Test-Path -LiteralPath $p)) {
            $ver = $null
            try { $ver = [string](Get-Item -LiteralPath $p).VersionInfo.ProductVersion } catch {}
            if (-not $ver) {
                try { $ver = [string](Get-Item -LiteralPath $p).VersionInfo.FileVersion } catch {}
            }
            return [pscustomobject]@{ Path = $p; Version = $ver }
        }
    }
    return $null
}

function Test-BastionCveOffice {
    <#
      Purpose:
        Detect Office / Microsoft 365 without walking Uninstall\*. Click-to-Run
        client path plus HKLM Office ClickToRun / 16.0 / 15.0 InstallRoot.
    #>
    $info = Get-BastionCveCacheSlot -Key "office" -Producer {
        $c2r = @(
            (Join-Path ${env:ProgramFiles} "Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe"),
            (Join-Path ${env:ProgramFiles(x86)} "Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe")
        ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
        $office = $false
        try {
            if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun") { $office = $true }
            if (-not $office) {
                foreach ($ver in @("16.0","15.0")) {
                    if (Test-Path -LiteralPath ("HKLM:\SOFTWARE\Microsoft\Office\{0}\Common\InstallRoot" -f $ver)) { $office = $true; break }
                }
            }
        } catch {}
        [pscustomobject]@{ C2rCount = @($c2r).Count; Office = $office }
    }
    if (-not $info.Office -and $info.C2rCount -eq 0) {
        return [pscustomobject]@{ Status = "NotPresent"; Detail = "Microsoft Office / 365 not found" }
    }
    $detail = if ($info.C2rCount -gt 0) { "Click-to-Run client present; finish File > Account > Update Now after Bastion starts it" } else { "Office listed in Apps; use Windows Update or Office Account > Update Now" }
    return [pscustomobject]@{ Status = "Info"; Detail = $detail }
}

function Test-BastionCveSmbCompression {
    $p = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    $v = Get-BastionRegDword -Path $p -Name "DisableCompression"
    if ($v -eq 1) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = "DisableCompression=1" }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = "SMBv3 compression is not disabled (CVE-2020-0796 remaining hardening)" }
}

function Test-BastionCveRdpNla {
    $p = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    $v = Get-BastionRegDword -Path $p -Name "UserAuthentication"
    if ($v -eq 1) {
        return [pscustomobject]@{ Status = "Healthy"; Detail = "RDP Network Level Authentication is on (UserAuthentication=1)" }
    }
    if ($null -eq $v) {
        return [pscustomobject]@{ Status = "Exposed"; Detail = "UserAuthentication is not set; enable NLA before hosting Remote Desktop" }
    }
    return [pscustomobject]@{ Status = "Exposed"; Detail = ("UserAuthentication={0}" -f $v) }
}

function Test-BastionCveVlc {
    $vlc = Get-BastionVlcInstall
    if (-not $vlc) {
        return [pscustomobject]@{ Status = "NotPresent"; Detail = "VLC is not installed in Program Files" }
    }
    $ver = $vlc.Version
    if ([string]::IsNullOrWhiteSpace($ver)) {
        return [pscustomobject]@{ Status = "Unknown"; Detail = ("VLC present at {0} (version unread)" -f $vlc.Path) }
    }
    $cmpLow = Compare-BastionDottedVersion -Left $ver -Right "3.0.0"
    $cmpHigh = Compare-BastionDottedVersion -Left $ver -Right "3.0.24"
    if ($cmpLow -ge 0 -and $cmpHigh -lt 0) {
        return [pscustomobject]@{ Status = "Exposed"; Detail = ("VLC {0} is in 3.0.0-3.0.23 (CVE-2026-56711 / CVE-2026-73324)" -f $ver) }
    }
    return [pscustomobject]@{ Status = "Healthy"; Detail = ("VLC {0}" -f $ver) }
}

function Invoke-BastionCveDetect {
    param($Entry)
    switch ($Entry.Id) {
        "WIN-SEP2026"        { return Test-BastionCveWinSep2026 }
        "DEFENDER-UNDEFEND"  { return Test-BastionCveDefenderPlatform -MinVersion "4.18.26040.7" -Label "Platform" }
        "DEFENDER-REDSUN"    { return Test-BastionCveDefenderEngine -MinVersion "1.1.26040.8" }
        "BIGDISKBUSTER"      { return Test-BastionCveBigDiskBuster }
        "SMBV1"              { return Test-BastionCveSmbv1 }
        "FIREWALL-LAN"       { return Test-BastionCveFirewallLan }
        "PRINTNIGHTMARE"     { return Test-BastionCvePrintNightmare }
        "FOLLINA"            { return Test-BastionCveFollina }
        "CERT-PADDING"       { return Test-BastionCveCertPadding }
        "WDIGEST"            { return Test-BastionCveWdigest }
        "ALWAYSINSTALLELEVATED" { return Test-BastionCveAlwaysInstallElevated }
        "VLC-2026"           { return Test-BastionCveVlc }
        "OFFICE-SEP2026"     { return Test-BastionCveOffice }
        "SMB-COMPRESSION"    { return Test-BastionCveSmbCompression }
        "RDP-NLA"            { return Test-BastionCveRdpNla }
        default              { return [pscustomobject]@{ Status = "Unknown"; Detail = "No detector" } }
    }
}

# -----------------------------------------------------------------------------
# Invoke-BastionCveScan
#   Read-only pass over the catalog. Prints live progress. Returns result rows.
# -----------------------------------------------------------------------------
function Invoke-BastionCveScan {
    param([switch]$Quiet)
    Reset-BastionCveScanCache
    $cat = @(Get-BastionCveCatalog)
    $out = New-Object System.Collections.Generic.List[object]
    $i = 0
    foreach ($e in $cat) {
        $i++
        if (-not $Quiet) {
            Write-CveProgress -Index $i -Total $cat.Count -Title $e.Title -Detail ($e.Cves -join ", ")
        }
        $r = $null
        try {
            $r = Invoke-BastionCveDetect -Entry $e
        } catch {
            $r = [pscustomobject]@{ Status = "Unknown"; Detail = $_.Exception.Message }
        }
        if (-not $r) { $r = [pscustomobject]@{ Status = "Unknown"; Detail = "Detector returned nothing" } }
        if (-not $Quiet) { Write-CveResultLine -Status $r.Status -Detail $r.Detail }
        [void]$out.Add([pscustomobject]@{
            Id          = $e.Id
            Title       = $e.Title
            Cves        = $e.Cves
            Category    = $e.Category
            Honesty     = $e.Honesty
            AutoOnApply = [bool]$e.AutoOnApply
            CanRevert   = [bool]$e.CanRevert
            Status      = $r.Status
            Detail      = $r.Detail
        })
    }
    return @($out.ToArray())
}

# -----------------------------------------------------------------------------
# Remediations (confirm happens in the menu unless -NoConfirm for Apply auto
# items that are already gated by Apply YES).
# -----------------------------------------------------------------------------
function Write-CveManualFinishBanner {
    param(
        [ValidateSet("WindowsUpdate","Office","Defender")]
        [string]$Kind
    )
    Write-Host ""
    Write-Host "  --------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "  Please finish this on the computer. Bastion cannot do the last step." -ForegroundColor Cyan
    Write-Host "  --------------------------------------------------------------" -ForegroundColor Cyan
    switch ($Kind) {
        "WindowsUpdate" {
            Write-Host "    1. Windows Settings > Windows Update should now be open." -ForegroundColor White
            Write-Host "    2. Click Download / Install if a package is listed." -ForegroundColor White
            Write-Host "    3. Restart if Windows asks." -ForegroundColor White
            Write-Host "    4. Come back to Bastion main menu C, option 1, to re-scan." -ForegroundColor White
        }
        "Office" {
            Write-Host "    1. Click-to-Run update was requested if OfficeC2RClient.exe exists." -ForegroundColor White
            Write-Host "    2. In any Office app: File > Account > Update Options > Update Now." -ForegroundColor White
            Write-Host "    3. Restart Outlook and Word when it finishes (Reading Pane bugs need that)." -ForegroundColor White
            Write-Host "    4. Re-scan from main menu C, option 1." -ForegroundColor White
        }
        "Defender" {
            Write-Host "    1. If the console did not confirm success, open Windows Security." -ForegroundColor White
            Write-Host "    2. Virus and threat protection > Check for updates." -ForegroundColor White
            Write-Host "    3. Wait until it finishes, then re-scan from main menu C, option 1." -ForegroundColor White
        }
    }
    Write-Host "  A System Restore Point from before this change (menu 13 or R) can roll the PC back if you created one." -ForegroundColor DarkGray
    Write-Host ""
}

function Invoke-BastionStartWindowsUpdateScan {
    $started = $false
    $uso = Join-Path $env:SystemRoot "System32\UsoClient.exe"
    if (Test-Path -LiteralPath $uso) {
        try {
            Start-Process -FilePath $uso -ArgumentList "StartInteractiveScan" -WindowStyle Hidden | Out-Null
            $started = $true
            Write-Status "UsoClient StartInteractiveScan requested." "Applied"
        } catch {
            Write-Status ("UsoClient: {0}" -f $_.Exception.Message) "Warn"
        }
    }
    try {
        Start-Process "ms-settings:windowsupdate" | Out-Null
        Write-Status "Opened Windows Update settings." "Applied"
        $started = $true
    } catch {
        Write-Status ("Could not open Settings: {0}" -f $_.Exception.Message) "Warn"
    }
    Write-CveManualFinishBanner -Kind WindowsUpdate
    return $started
}

function Invoke-BastionCveRemediate {
    param(
        $Entry,
        $UndoList,
        [switch]$NoConfirm
    )
    $id = $Entry.Id
    Write-Host ("    Remediate: {0}" -f $Entry.Title) -ForegroundColor Yellow
    Write-Host ("    {0}" -f $Entry.Honesty) -ForegroundColor DarkGray
    switch ($id) {
        "WIN-SEP2026" {
            [void](Invoke-BastionStartWindowsUpdateScan)
            return
        }
        "DEFENDER-UNDEFEND" {
            Invoke-BastionDefenderSignatureUpdate -NoConfirm:$NoConfirm
            Write-CveManualFinishBanner -Kind Defender
            return
        }
        "DEFENDER-REDSUN" {
            Invoke-BastionDefenderSignatureUpdate -NoConfirm:$NoConfirm
            Write-CveManualFinishBanner -Kind Defender
            return
        }
        "BIGDISKBUSTER" {
            $h = Get-BastionDefenderUpdateHealth
            if ($h.FillSuspects.Count -gt 0) {
                Invoke-BastionClearSuspectedFillFiles -Health $h
            }
            Invoke-BastionDefenderSignatureUpdate -NoConfirm:$NoConfirm
            Write-CveManualFinishBanner -Kind Defender
            return
        }
        "SMBV1" {
            try {
                Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Out-Null
                Write-Status "SMB1Protocol disable requested (reboot may be needed)." "Applied"
            } catch {
                Write-Status ("SMBv1 disable: {0}" -f $_.Exception.Message) "Failed"
            }
            return
        }
        "FIREWALL-LAN" {
            Write-Host "    Reverse later is Recovery > 3 Network (not hub 7)." -ForegroundColor DarkGray
            $open = @(Get-BastionCveFirewallOpenGroups)
            if ($open.Count -eq 0) {
                Write-Status "Inbound Bastion firewall groups already locked." "Already"
                return
            }
            foreach ($g in $open) {
                try {
                    [void](Disable-BastionFirewallGroupInbound -DisplayGroup $g)
                } catch {
                    Write-Status ("Lock {0}: {1}" -f $g, $_.Exception.Message) "Failed"
                }
            }
            return
        }
        "PRINTNIGHTMARE" {
            $path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
            # Each value is recorded in the undo file BEFORE it changes (review 4, M4).
            if (Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $path -Name "RestrictDriverInstallationToAdministrators" -Value 1) {
                Write-Status "Point and Print: RestrictDriverInstallationToAdministrators=1." "Applied"
            }
            if (Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $path -Name "NoWarningNoElevationOnInstall" -Value 0) {
                Write-Status "Point and Print: NoWarningNoElevationOnInstall=0." "Applied"
            }
            return
        }
        "FOLLINA" {
            $key = "Registry::HKEY_CLASSES_ROOT\ms-msdt"
            if (-not (Test-Path -LiteralPath $key)) {
                Write-Status "ms-msdt protocol already absent." "Already"
                return
            }
            # The backup is imported again as administrator, so it is only ever written into the
            # checked data folder (16.0.2 review 3).
            if (-not (Ensure-BastionPaths)) {
                Write-Status "Follina workaround not applied: Bastion's data folder is not ready, so it could not keep a backup. Nothing was changed." "Failed"
                return
            }
            $dir = $script:Config.LogDirectory
            $folderCheck = Test-BastionDataFolderTrusted -Path $dir
            if (-not $folderCheck.Ok) {
                Write-Status ("Follina workaround not applied: Bastion's data folder is not safe ({0}). Nothing was changed." -f $folderCheck.Reason) "Failed"
                return
            }
            $bak = Join-Path $dir "ms-msdt-follina-backup.reg"
            # Review 4 (M3): ms-msdt is removed only after reg.exe reported success AND wrote a
            # fresh, non-empty backup in this run, and after the undo record was saved (M4).
            $since = [DateTime]::UtcNow.AddSeconds(-2)
            $exit = -1
            try {
                & reg.exe export "HKCR\ms-msdt" $bak /y 2>$null | Out-Null
                $exit = $LASTEXITCODE
            } catch { $exit = -1 }
            $fresh = Test-BastionFreshBackupFile -Path $bak -Since $since -ExitCode $exit
            if (-not $fresh.Ok) {
                Write-Status ("Follina workaround not applied: Bastion could not make a backup of ms-msdt ({0}). Nothing was changed; ms-msdt is still there. Windows Update is the real fix for Follina." -f $fresh.Reason) "Failed"
                return
            }
            try { Set-BastionSensitiveFileAcl -Path $bak } catch { Write-Log ("Could not lock the ms-msdt backup file: {0}" -f $_.Exception.Message) -Level Warning -NoConsole }
            $item = ConvertTo-BastionCveUndoItem -Id $id -Kind "RegExport" -Data @{ Backup = $bak; Key = "HKCR\ms-msdt" }
            if (-not (Save-BastionCveUndo -Batch @($item))) {
                Write-Status "Follina workaround not applied: Bastion could not save how to undo it (see the message above). Nothing was changed; ms-msdt is still there." "Failed"
                return
            }
            try {
                Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop
                [void]$UndoList.Add($item)
                Write-Status ("Removed ms-msdt protocol. Backup: {0}" -f $bak) "Applied"
            } catch {
                Write-Status ("Follina workaround failed: {0}. ms-msdt may still be there; its backup is kept." -f $_.Exception.Message) "Failed"
            }
            return
        }
        "CERT-PADDING" {
            $p1 = "HKLM:\Software\Microsoft\Cryptography\Wintrust\Config"
            $p2 = "HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config"
            if (Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $p1 -Name "EnableCertPaddingCheck" -Value 1) {
                try { [void](Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $p2 -Name "EnableCertPaddingCheck" -Value 1) } catch { Write-Status ("EnableCertPaddingCheck (32-bit key) was not set: {0}" -f $_.Exception.Message) "Info" }
                Write-Status "EnableCertPaddingCheck=1 (Wintrust)." "Applied"
            }
            return
        }
        "WDIGEST" {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
            if (Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $path -Name "UseLogonCredential" -Value 0) {
                Write-Status "WDigest UseLogonCredential=0." "Applied"
            }
            return
        }
        "ALWAYSINSTALLELEVATED" {
            $p1 = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
            $p2 = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"
            $okA = Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $p1 -Name "AlwaysInstallElevated" -Value 0
            $okB = Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $p2 -Name "AlwaysInstallElevated" -Value 0
            if ($okA -and $okB) { Write-Status "AlwaysInstallElevated set to 0 in HKLM and HKCU." "Applied" }
            elseif ($okA) { Write-Status "AlwaysInstallElevated set to 0 in HKLM only (HKCU was not changed, see above)." "Applied" }
            elseif ($okB) { Write-Status "AlwaysInstallElevated set to 0 in HKCU only (HKLM was not changed, see above)." "Applied" }
            return
        }
        "OFFICE-SEP2026" {
            $clients = @(
                (Join-Path ${env:ProgramFiles} "Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe"),
                (Join-Path ${env:ProgramFiles(x86)} "Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe")
            ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
            $ok = $false
            foreach ($c in $clients) {
                try {
                    Start-Process -FilePath $c -ArgumentList "/update","user" -WindowStyle Hidden | Out-Null
                    Write-Status ("Started {0} /update user" -f $c) "Applied"
                    $ok = $true
                    break
                } catch {
                    Write-Status ("OfficeC2RClient: {0}" -f $_.Exception.Message) "Warn"
                }
            }
            if (-not $ok) {
                Write-Status "Click-to-Run client not started. Use File > Account > Update Now in any Office app, or Windows Update for MSI Office." "Warn"
            }
            Write-CveManualFinishBanner -Kind Office
            return
        }
        "SMB-COMPRESSION" {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
            if (Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $path -Name "DisableCompression" -Value 1) {
                Write-Status "LanmanServer DisableCompression=1." "Applied"
            }
            return
        }
        "RDP-NLA" {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
            if (Invoke-BastionCveRegFix -UndoList $UndoList -Id $id -Path $path -Name "UserAuthentication" -Value 1) {
                Write-Status "RDP UserAuthentication=1 (Network Level Authentication)." "Applied"
            }
            return
        }
        "VLC-2026" {
            $vlc = Get-BastionVlcInstall
            if (-not $vlc) {
                Write-Status "VLC is not installed." "Already"
                return
            }
            $ok = $false
            try {
                $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
                if ($winget) {
                    $p = Start-Process -FilePath $winget.Source -ArgumentList @("uninstall","--id","VideoLAN.VLC","-e","--accept-source-agreements","--disable-interactivity") -Wait -PassThru -WindowStyle Hidden
                    if ($p.ExitCode -eq 0) { $ok = $true }
                    Write-Status ("winget uninstall VideoLAN.VLC exit {0}" -f $p.ExitCode) $(if ($ok) { "Applied" } else { "Warn" })
                }
            } catch {
                Write-Status ("winget VLC uninstall: {0}" -f $_.Exception.Message) "Warn"
            }
            if (-not $ok) {
                Write-Status "If VLC remains, use Settings > Apps or Recovery is not available for a reinstall (vendor installer)." "Warn"
            }
            return
        }
        default {
            Write-Status ("No remediate handler for {0}" -f $id) "Warn"
        }
    }
}

function Invoke-BastionCveRevertItem {
    param($Item)
    $kind = [string]$Item.Kind
    $data = $Item.Data
    # Returns $true when the item was reverted, "Kept" when a risky prior was kept secure instead
    # (both are done), else $false (it then stays in the record).
    if ($kind -eq "RegDword") {
        # Never below the Windows default (review 4): Get-BastionCveRestorePlan decides.
        $plan = Get-BastionCveRestorePlan -Path ([string]$data.Path) -Name ([string]$data.Name) -Prior $data.Prior
        $to = $(if ($plan.Action -eq "Remove") { $null } else { $plan.Value })
        Restore-BastionRegDword -Path ([string]$data.Path) -Name ([string]$data.Name) -Prior $to
        if ($plan.Kept) {
            Write-Status ("Kept secure: {0}" -f $plan.Kept) "Info"
            # Done (taken out of the record), but counted as kept secure, not reverted (VM finding 8).
            return "Kept"
        }
        Write-Status ("Restored {0}\{1}" -f $data.Path, $data.Name) "Applied"
        return $true
    }
    if ($kind -eq "RegExport") {
        # reg import runs as administrator, so (16.0.2 review 3) it only ever imports a file that
        # Bastion itself wrote in this session into the checked data folder: the backup is read
        # once through a checked handle (Read-BastionTrustedRecordText: data folder safe, not a
        # link, owned by Administrators, nobody else can change it), its bytes are written to a
        # NEW locked file, and that copy is imported and removed. The path stored in the record
        # is not used: the backup always has its fixed name in the data folder.
        $bak = Join-Path ([string]$script:Config.LogDirectory) "ms-msdt-follina-backup.reg"
        $read = Read-BastionTrustedRecordText -Path $bak
        if ($read.State -eq "Missing") {
            Write-Status ("ms-msdt was not restored: its backup file {0} is missing. Nothing was changed. Use System Restore if you need ms-msdt back." -f $bak) "Failed"
            return $false
        }
        if ($read.State -ne "Ok") {
            Write-Status ("ms-msdt was not restored: its backup file {0} was not used, because {1}. Nothing was changed. Use System Restore if you need ms-msdt back." -f $bak, $read.Detail) "Failed"
            return $false
        }
        $copy = Join-Path ([string]$script:Config.LogDirectory) ("ms-msdt-restore-{0}.reg" -f [guid]::NewGuid().ToString("N"))
        try {
            $fs = New-BastionProtectedFileStream -Path $copy
            try { $fs.Write($read.Bytes, 0, $read.Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
            $p = Start-Process -FilePath "reg.exe" -ArgumentList @("import", $copy) -Wait -PassThru -WindowStyle Hidden
            Write-Status ("reg import {0} exit {1}" -f $bak, $p.ExitCode) $(if ($p.ExitCode -eq 0) { "Applied" } else { "Failed" })
            return ($p.ExitCode -eq 0)
        } catch {
            Write-Status ("ms-msdt was not restored ({0}). Use System Restore if you need ms-msdt back." -f $_.Exception.Message) "Failed"
            return $false
        } finally {
            if (Test-Path -LiteralPath $copy) { try { Remove-Item -LiteralPath $copy -Force -ErrorAction Stop } catch {} }
        }
    }
    Write-Status ("Unknown undo kind {0}" -f $kind) "Warn"
    return $false
}

function Get-BastionCveRevertSummaryText {
    <#
    .SYNOPSIS
      The CVE revert summary line (VM finding 8): a setting kept secure is counted as kept, not
      as reverted. Pure.
    #>
    param([int]$Reverted, [int]$Kept, [string[]]$FailedIds = @())
    $FailedIds = @($FailedIds | Where-Object { $_ })
    $keptText = if ($Kept -gt 0) { (", kept secure {0}" -f $Kept) } else { "" }
    if ($FailedIds.Count -eq 0) { return ("CVE revert finished: reverted {0}{1}, could not revert 0." -f $Reverted, $keptText) }
    return ("CVE revert finished: reverted {0}{1}, could not revert {2} ({3}). Those stay recorded: run this again after fixing the cause shown above, or use System Restore." -f $Reverted, $keptText, $FailedIds.Count, ($FailedIds -join ", "))
}

function Invoke-BastionCveRevertAll {
    $fileState = Get-BastionJsonFileState -Path (Get-BastionCveUndoPath)
    if ($fileState.State -in @("Unreadable", "Untrusted")) {
        Write-Status ("Bastion's CVE undo record ({0}) {1}. Nothing was changed. To reverse the CVE fixes, use System Restore to a point from before them. The file was left in place for support." -f (Get-BastionCveUndoPath), (Get-BastionRecordProblemText -FileState $fileState)) "Warn"
        return
    }
    $u = Get-BastionCveUndo
    if ($u -and $u.ItemsProtected -and $null -eq $u.Items) {
        $acct = ""
        try { $acct = [string]$u.ApplyAccount } catch {}
        $todo = if ($acct -and $acct -ine (Get-BastionCurrentAccountName)) { "Sign in as $acct and run this again, or use System Restore." } else { "Use System Restore to a point from before the CVE fixes." }
        Write-Status ("Nothing was changed: this CVE undo record {0}. {1}" -f (Get-BastionCveUndoBlockedText -Record $u), $todo) "Warn"
        return
    }
    if (-not $u -or -not $u.Items -or @(@($u.Items) | Where-Object { $_ }).Count -eq 0) {
        Write-Status "No Bastion CVE undo file (nothing to reverse)." "Already"
        return
    }
    # 16.0 and 16.0.1 kept the CVE record after a revert: ask whether it was already used.
    $older = Resolve-BastionOlderVersionRecord -Kind Cve -Path (Get-BastionCveUndoPath) -Data $u
    if (-not $older.Ok) {
        Write-Status $older.Message "Warn"
        return
    }
    if ($older.Decision -eq "SetAside") {
        Write-Status ("{0} There is nothing to reverse now. Nothing was changed." -f $older.Message) "Info"
        return
    }
    Write-Host ("    Reverting {0} recorded item(s) from {1}" -f @($u.Items).Count, $u.Timestamp) -ForegroundColor Yellow
    $failed = [System.Collections.Generic.List[object]]::new()
    $done = 0
    $keptSecure = 0
    foreach ($item in @($u.Items)) {
        if ($null -eq $item) { continue }
        $r = $false
        try {
            $r = Invoke-BastionCveRevertItem -Item $item
        } catch {
            Write-Status ("Revert {0} failed: {1}" -f $item.Id, $_.Exception.Message) "Failed"
        }
        if ($r -is [string] -and $r -eq "Kept") { $keptSecure++ }
        elseif ([bool]$r) { $done++ }
        else { [void]$failed.Add($item) }
    }
    # 16.0.3 (P10): keys the fixes created are removed once they are empty again. Done after every
    # item, because two values can share one key (Point and Print). Only keys the record lists.
    $created = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($u.Items)) {
        try {
            if ([string]$item.Kind -eq "RegDword" -and $item.Data.KeyCreated -eq $true -and -not $failed.Contains($item)) {
                $kp = [string]$item.Data.Path
                if ($kp -and -not $created.Contains($kp)) { [void]$created.Add($kp) }
            }
        } catch {}
    }
    foreach ($kp in $created) { [void](Remove-BastionEmptyCveKey -Path $kp) }
    # Retire the record so a later batch records fresh priors; keep only what did not revert.
    [void](Complete-BastionCveUndoRecord -RemainingItems @($failed))
    $summary = Get-BastionCveRevertSummaryText -Reverted $done -Kept $keptSecure -FailedIds @(@($failed) | ForEach-Object { [string]$_.Id })
    if ($failed.Count -eq 0) { Write-Status $summary "Applied" } else { Write-Status $summary "Warn" }
}

# -----------------------------------------------------------------------------
# Invoke-BastionCveRemediateBatch
#   Runs remediations for selected catalog rows. Saves undo when any reversible
#   registry/protocol change is recorded.
# -----------------------------------------------------------------------------
function Invoke-BastionCveRemediateBatch {
    param(
        $Entries,
        [switch]$NoConfirm,
        [switch]$AutoOnly
    )
    # Check the undo record before anything changes; a record Bastion cannot add to stops here.
    $ready = Test-BastionCveUndoReady
    if (-not $ready.Ok) {
        Write-Status $ready.Message "Failed"
        return
    }
    if ($ready.Message) { Write-Status $ready.Message "Warn" }
    $list = New-Object System.Collections.Generic.List[object]
    $n = 0
    $total = @($Entries).Count
    foreach ($e in @($Entries)) {
        $n++
        if ($AutoOnly -and -not $e.AutoOnApply) {
            Write-CveProgress -Index $n -Total $total -Title $e.Title -Detail "Skipped (not an Apply-safe auto item; use menu C)"
            continue
        }
        Write-CveProgress -Index $n -Total $total -Title $e.Title -Detail "Remediating"
        try {
            Invoke-BastionCveRemediate -Entry $e -UndoList $list -NoConfirm:$NoConfirm
        } catch {
            Write-Status ("{0}: {1}" -f $e.Id, $_.Exception.Message) "Failed"
        }
    }
    # Each change was recorded before it was made (Invoke-BastionCveRegFix, review 4 M4).
    if ($list.Count -gt 0) {
        Write-Status ("CVE undo saved ({0} item(s) this run, each before it changed). Recovery > 7 can reverse Bastion registry/protocol changes." -f $list.Count) "Info"
    }
}

# -----------------------------------------------------------------------------
# Show-CveChecksMenu
#   Main menu C. Scan is read-only. Remediate after Yes + restore reminder.
# -----------------------------------------------------------------------------
function Show-CveChecksMenu {
    $last = $null
    while ($true) {
        Clear-BastionScreen
        Write-Header "KNOWN CVE CHECKS"
        Write-AppliesWhen -Mode Now -Extra "Scan is read-only. Remediations run from this menu after you confirm. Optional Apply section CveChecks is off by default."
        Write-Host ""
        Write-Host "  Honest scope" -ForegroundColor Yellow
        Write-Host "    Bastion cannot patch Microsoft kernel or Defender platform bugs." -ForegroundColor DarkGray
        Write-Host "    Those rows start Windows Update or a Defender signature update." -ForegroundColor DarkGray
        Write-Host "    If Settings or Office Update opens, finish Download / Update Now yourself, then restart if asked." -ForegroundColor Cyan
        Write-Host "    Registry/protocol/app rows are compensating controls you can reverse from Recovery > 7." -ForegroundColor DarkGray
        Write-Host "    No exploit payloads. Personal PC you administer only." -ForegroundColor DarkGray
        Write-Host ""
        if ($last) {
            Write-Host "  Last scan" -ForegroundColor Cyan
            foreach ($r in $last) {
                $col = switch ($r.Status) {
                    "Healthy" { "Green" }
                    "Exposed" { "Red" }
                    "Compensating" { "Yellow" }
                    default { "DarkGray" }
                }
                Write-Host ("    {0,-22} {1,-12} {2}" -f $r.Id, $r.Status, $r.Detail) -ForegroundColor $col
            }
            Write-Host ""
        }
        Write-Host "  1  Scan this PC (read-only, live status)" -ForegroundColor Green
        Write-Host "  2  Remediate Exposed items (confirm; restore point first)" -ForegroundColor Yellow
        Write-Host "  3  Remediate one item by number from the last scan" -ForegroundColor Yellow
        Write-Host "  4  Show honesty notes for the catalog" -ForegroundColor White
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3","4")
        switch ($c) {
            "0" { return }
            "1" {
                Write-Host ""
                Write-Host "  Scanning..." -ForegroundColor Cyan
                $last = @(Invoke-BastionCveScan)
                $ex = @($last | Where-Object { $_.Status -eq "Exposed" }).Count
                Write-Host ""
                Write-Host ("  Scan complete. Exposed: {0} of {1}." -f $ex, $last.Count) -ForegroundColor $(if ($ex -gt 0) { "Yellow" } else { "Green" })
                Wait-ForKey "Press any key to return to CVE checks..."
            }
            "2" {
                if (-not $last) {
                    Write-Host "  Run a scan first (option 1)." -ForegroundColor Yellow
                    Wait-ForKey "Press any key..."
                    continue
                }
                $need = @($last | Where-Object { $_.Status -eq "Exposed" })
                if ($need.Count -eq 0) {
                    Write-Status "Nothing in Exposed state." "Already"
                    Wait-ForKey "Press any key..."
                    continue
                }
                Write-Host "  Create a System Restore Point (main menu 13 / R) before a batch when you can." -ForegroundColor Yellow
                Write-Host ("  About to remediate {0} Exposed item(s)." -f $need.Count) -ForegroundColor Yellow
                Start-BastionOlderRecordSession
                $ready = Test-BastionCveUndoReady -Defer
                if (-not $ready.Ok) {
                    Stop-BastionOlderRecordSession
                    Write-Status $ready.Message "Failed"
                    Wait-ForKey "Press any key..."
                    continue
                }
                if ($ready.Message) { Write-Status $ready.Message "Warn" }
                if ((Read-YesNo -Prompt "  Continue with remediations (Y/N)?") -ne "Y") { Stop-BastionOlderRecordSession; continue }
                $setAside = Complete-BastionOlderRecordSession
                if (-not $setAside.Ok) { Write-Status $setAside.Message "Failed"; Wait-ForKey "Press any key..."; continue }
                if ($setAside.Message) { Write-Status $setAside.Message "Info" }
                $cat = Get-BastionCveCatalog
                $entries = @($need | ForEach-Object { $id = $_.Id; $cat | Where-Object { $_.Id -eq $id } | Select-Object -First 1 })
                Invoke-BastionCveRemediateBatch -Entries $entries -NoConfirm
                Write-Host "  Re-scan recommended." -ForegroundColor DarkGray
                Wait-ForKey "Press any key..."
            }
            "3" {
                if (-not $last) {
                    Write-Host "  Run a scan first (option 1)." -ForegroundColor Yellow
                    Wait-ForKey "Press any key..."
                    continue
                }
                for ($i = 0; $i -lt $last.Count; $i++) {
                    Write-Host ("    {0,2}. {1}  [{2}]" -f ($i + 1), $last[$i].Title, $last[$i].Status)
                }
                $valid = @("0") + (1..$last.Count | ForEach-Object { "$_" })
                $pick = Read-MenuChoice -Prompt "  Item (0 cancel)" -Valid $valid
                if ($pick -eq "0") { continue }
                $row = $last[[int]$pick - 1]
                Start-BastionOlderRecordSession
                $ready = Test-BastionCveUndoReady -Defer
                if (-not $ready.Ok) {
                    Stop-BastionOlderRecordSession
                    Write-Status $ready.Message "Failed"
                    Wait-ForKey "Press any key..."
                    continue
                }
                if ($ready.Message) { Write-Status $ready.Message "Warn" }
                if ((Read-YesNo -Prompt ("  Remediate {0} (Y/N)?" -f $row.Title)) -ne "Y") { Stop-BastionOlderRecordSession; continue }
                $setAside = Complete-BastionOlderRecordSession
                if (-not $setAside.Ok) { Write-Status $setAside.Message "Failed"; Wait-ForKey "Press any key..."; continue }
                if ($setAside.Message) { Write-Status $setAside.Message "Info" }
                $entry = Get-BastionCveCatalog | Where-Object { $_.Id -eq $row.Id } | Select-Object -First 1
                Invoke-BastionCveRemediateBatch -Entries @($entry) -NoConfirm
                Wait-ForKey "Press any key..."
            }
            "4" {
                Clear-BastionScreen
                Write-Header "CVE CATALOG NOTES"
                foreach ($e in Get-BastionCveCatalog) {
                    Write-Host ("  {0}  ({1})" -f $e.Title, ($e.Cves -join ", ")) -ForegroundColor White
                    Write-Host ("    {0}" -f $e.Honesty) -ForegroundColor DarkGray
                    Write-Host ""
                }
                Wait-ForKey "Press any key..."
            }
        }
    }
}

# -----------------------------------------------------------------------------
# Show-CveRecoveryMenu
#   Recovery hub 7. Revert Bastion-applied CVE remediations only.
# -----------------------------------------------------------------------------
function Show-CveRecoveryMenu {
    while ($true) {
        Clear-BastionScreen
        Write-Header "CVE CHECKS RECOVERY"
        Write-AppliesWhen -Mode Now -Extra "This reverses registry/protocol changes Bastion recorded in Bastion-CveUndo.json. It cannot uninstall a Windows Update or reinstall VLC."
        $u = Get-BastionCveUndo
        $uState = (Get-BastionJsonFileState -Path (Get-BastionCveUndoPath)).State
        Write-Host "  Live status" -ForegroundColor Cyan
        if ($uState -eq "Untrusted") {
            Write-Host "    Undo file: not trusted, another Windows account can change it (option 2 explains what to do)" -ForegroundColor Yellow
        } elseif ($uState -eq "Unreadable") {
            Write-Host "    Undo file: cannot be read (option 2 explains what to do)" -ForegroundColor Yellow
        } elseif ($u -and $u.ItemsProtected -and $null -eq $u.Items) {
            Write-Host ("    Undo file: {0}" -f (Get-BastionCveUndoBlockedText -Record $u)) -ForegroundColor Yellow
        } elseif ($u) {
            Write-Host ("    Undo file: {0} ({1} item(s))" -f $u.Timestamp, @($u.Items).Count) -ForegroundColor White
        } else {
            Write-Host "    Undo file: none (no Bastion CVE remediations recorded)" -ForegroundColor DarkGray
        }
        Write-Host ""
        Write-Host "  1  Scan now (read-only)" -ForegroundColor Green
        Write-Host "  2  Revert Bastion CVE remediations (registry/protocol)" -ForegroundColor Yellow
        Write-Host "  3  Open the full CVE checks menu (same as main C)" -ForegroundColor White
        Write-Host "  0  Back" -ForegroundColor DarkGray
        Write-Host ""
        $c = Read-MenuChoice -Prompt "  Select" -Valid @("0","1","2","3")
        switch ($c) {
            "0" { return }
            "1" {
                [void](Invoke-BastionCveScan)
                Wait-ForKey "Press any key..."
            }
            "2" {
                # A record from 16.0 or 16.0.1 is asked about first, before this Y/N (review 2, BL1).
                $older = @{ Ok = $true; Decision = "Current"; Message = $null }
                if ($uState -eq "Ok" -and $u -and @(@($u.Items) | Where-Object { $_ }).Count -gt 0) {
                    $older = Resolve-BastionOlderVersionRecord -Kind Cve -Path (Get-BastionCveUndoPath) -Data $u
                }
                if (-not $older.Ok) {
                    Write-Status $older.Message "Warn"
                } elseif ($older.Decision -eq "SetAside") {
                    Write-Status ("{0} There is nothing to reverse now. Nothing was changed." -f $older.Message) "Info"
                } elseif ((Read-YesNo -Prompt "  Restore recorded CVE registry/protocol values (Y/N)?") -eq "Y") {
                    Invoke-BastionCveRevertAll
                }
                Wait-ForKey "Press any key..."
            }
            "3" { Show-CveChecksMenu }
        }
    }
}
