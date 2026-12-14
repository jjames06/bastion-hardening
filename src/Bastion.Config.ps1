# CODEMAP FILE: src/Bastion.Config.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Bastion-Config.json load/save, ACL on the config file, DPAPI Protect/Unprotect for undo blobs (DNS snapshot, RDP prior, CVE undo).
# Called by: Load order 3. Apply/Recovery/Menus persist through here.
# Calls: Windows DPAPI CurrentUser.
# Invariants: Never DPAPI the source modules or winget catalog. Config JSON is preferences, not secrets, except the protected undo payloads.
# Sisters: Rampart inspects a public hostname; this program never points at a URL. bastion-web hosts the official zip. Do not encrypt these modules (GPLv3 + independent audit).
# Map: docs/CODEMAP.md - read that file first for the run/load graph.
# =============================================================================
# Bastion.Config.ps1 - data directory, durable config, and protected undo I/O
# =============================================================================
#
# PURPOSE
#   See docs/CODEMAP.md for load order and how this sits next to Rampart/the site.
#   Resolve a writable Bastion data directory, bind log/config/undo paths,
#   load and save Bastion-Config.json preferences, maintain session/browser
#   state snapshots, and read/write Bastion-LastApply.json with DPAPI for
#   sensitive DNS and RDP host prior payloads. Bastion-CveUndo.json uses the
#   same Protect-BastionBlob helper (ItemsProtected).
#
# LOAD ORDER / ROLE
#   Loaded after Bastion.Init.ps1 (state/catalogs) and Bastion.Core.ps1 (Write-Log).
#   Dot-sourced by Bastion-Hardening.ps1 into the same $script: runspace.
#   Bootstrap calls Resolve/Bind/Ensure/Initialize after all modules load.
#
# DO NOT
#   - Run this file standalone (depends on Init catalogs and Core logging).
#   - Encrypt modular source; only undo blobs use DPAPI CurrentUser protection
#     (LastApply DNS/RDP, CVE undo items). Logs, session JSON, and preferences
#     stay plaintext with SYSTEM+Administrators ACL.
#   - Invent Bastion-LastApply.json without a completed Apply.
#   - Treat MANIFEST.sha256 as encryption (integrity hashes only).
#
# SECURITY NOTES
#   - Plain-text GPLv3 source. Preferences and session JSON are readable by
#     design after ACL lockdown (SYSTEM + Administrators preferred).
#   - Protect-BastionBlob / Unprotect-BastionBlob use DataProtectionScope.CurrentUser
#     plus $script:BastionDpapiEntropy. Wrong Windows user or damaged base64 fails soft.
#   - Save-UndoData never writes plaintext DnsSnapshot / RdpHostPrior to disk.
#   - CVE undo (Bastion.Cve.ps1) uses the same helper and also refuses plaintext.
#   - Deleting the data directory forces a clean seed next run; it does not
#     invent prior hardening or fake Apply history.
#
# ELEVATION
#   Expected elevated. ACL writes and some data roots (ProgramData) need admin.
# =============================================================================

# -----------------------------------------------------------------------------
# Data directory discovery and path binding
# -----------------------------------------------------------------------------

function Get-BastionDataDirCandidates {
    <#
    .SYNOPSIS
      Ordered list of possible Bastion data roots (existing-state discovery).
    .DESCRIPTION
      WHAT: Builds unique paths: C:\Temp\Bastion, ProgramData\Bastion,
            LOCALAPPDATA\Bastion, TEMP\Bastion. Every candidate is a folder named Bastion.
      WHY: Resolve-BastionLogDirectory reuses writable dirs that already hold state
            before creating a brand-new store.
      SECURITY (16.0.2): the legacy flat C:\Temp is no longer a data folder. Any signed-in
            account can write files there and Bastion cannot lock it, so a standard account
            could plant an undo record. Import-BastionLegacyTempState copies old files from it
            once, after checking who owns them.
      RETURN: [string[]] of candidate absolute paths (may not exist yet).
      NOTES: %TEMP%\Bastion is last because wipe-prone (user temp cleanup).
    #>
    # Discovery order for existing state + durable fallbacks. %TEMP%\Bastion is last (wipe-prone).
    $raw = @(
        (Join-Path "C:\Temp" "Bastion"),
        (Join-Path $env:ProgramData "Bastion"),
        (Join-Path $env:LOCALAPPDATA "Bastion"),
        (Join-Path $env:TEMP "Bastion")
    )
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $raw) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        if (-not $list.Contains($c)) { [void]$list.Add($c) }
    }
    return @($list)
}

function Test-BastionDirWritable {
    <#
    .SYNOPSIS
      True if Path exists or can be created and accepts a write probe file.
    .DESCRIPTION
      WHAT: Creates directory if missing, writes then deletes a unique .tmp probe.
      WHY: Prefer durable roots that actually work under the current token.
      RETURN: [bool]. Never throws; catch returns $false.
    #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }
        $probe = Join-Path $Path ("bastion-write-test-{0}.tmp" -f [guid]::NewGuid().ToString("N"))
        Set-Content -LiteralPath $probe -Value "ok" -ErrorAction Stop
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch {
        return $false
    }
}

function Test-BastionStatePresent {
    <#
    .SYNOPSIS
      True if Dir already contains any Bastion durable state file.
    .DESCRIPTION
      WHAT: Looks for Config, LastApply, BrowserPolicies-State, or Session JSON that passes
            Test-BastionRecordFileTrusted (owned by Administrators, SYSTEM or TrustedInstaller,
            and no other account can change it).
      WHY: Prefer reusing a store that has real user history over a fresh empty path. A
            folder holding only files another account planted must not win.
      RETURN: [bool].
    #>
    param([string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) { return $false }
    if (-not (Test-Path -LiteralPath $Dir)) { return $false }
    foreach ($name in @("Bastion-Config.json", "Bastion-LastApply.json", "Bastion-BrowserPolicies-State.json", "Bastion-Session.json")) {
        $p = Join-Path $Dir $name
        if ((Test-Path -LiteralPath $p) -and (Test-BastionRecordFileTrusted -Path $p).Ok) { return $true }
    }
    return $false
}

function Resolve-BastionLogDirectory {
    <#
    .SYNOPSIS
      Choose the data directory for this launch (reuse state, else durable new).
    .DESCRIPTION
      WHAT: (1) Among candidates with Bastion state, pick writable with newest
            Bastion-Config.json mtime. (2) Else first writable preferredNew path.
      WHY: Users moving between versions should keep undo/config; new installs
            prefer C:\Temp\Bastion over wipeable %TEMP%.
      SECURITY (16.0.2): only folders named Bastion are used (Bastion locks those to SYSTEM
            and Administrators). The legacy flat C:\Temp is never chosen, even when it holds a
            newer Bastion-Config.json: any signed-in account can write there.
      RETURN: [string] path, or $null if nothing is writable.
      SIDE EFFECTS: May create directories via Test-BastionDirWritable.
    #>
    # 1) Reuse a writable dir that already has Bastion state (prefer newest config).
    # 2) Else create the first durable writable path (never invent Apply history).
    $candidates = @(Get-BastionDataDirCandidates)
    $withState = [System.Collections.Generic.List[object]]::new()
    foreach ($c in $candidates) {
        if ((Split-Path -Leaf ([string]$c).TrimEnd('\')) -ne "Bastion") { continue }
        if (-not (Test-Path -LiteralPath $c)) { continue }
        if (-not (Test-BastionStatePresent -Dir $c)) { continue }
        if (-not (Test-BastionDirWritable -Path $c)) { continue }
        $cfg = Join-Path $c "Bastion-Config.json"
        $mtime = [datetime]::MinValue
        if (Test-Path -LiteralPath $cfg) {
            try { $mtime = (Get-Item -LiteralPath $cfg).LastWriteTimeUtc } catch {}
        }
        [void]$withState.Add([PSCustomObject]@{ Path = $c; Mtime = $mtime })
    }
    if ($withState.Count -gt 0) {
        $best = $withState | Sort-Object Mtime -Descending | Select-Object -First 1
        return $best.Path
    }

    # New store: durable first. Prefer C:\Temp\Bastion over wipeable %TEMP%. Never flat C:\Temp.
    $preferredNew = @(
        (Join-Path "C:\Temp" "Bastion"),
        (Join-Path $env:ProgramData "Bastion"),
        (Join-Path $env:LOCALAPPDATA "Bastion"),
        (Join-Path $env:TEMP "Bastion")
    )
    foreach ($c in $preferredNew) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        if (Test-BastionDirWritable -Path $c) { return $c }
    }
    return $null
}

function Bind-BastionDataPaths {
    <#
    .SYNOPSIS
      Point $script: log/config/undo/session/temp paths at LogDirectory.
    .DESCRIPTION
      WHAT: Sets Config.LogDirectory and derived file paths for this session stamp.
      WHY: All I/O helpers share one bound root after resolve.
      RETURN: None. Does not create directories (see Ensure-BastionPaths).
    #>
    param([string]$LogDirectory)
    $script:Config.LogDirectory = $LogDirectory
    $script:logFile    = Join-Path $LogDirectory ("Bastion-Log-{0}.txt" -f $script:timestamp)
    $script:tempDir    = Join-Path $LogDirectory "BastionInstallers"
    $script:undoFile   = Join-Path $LogDirectory "Bastion-LastApply.json"
    $script:cveUndoFile = Join-Path $LogDirectory "Bastion-CveUndo.json"
    $script:configFile = Join-Path $LogDirectory "Bastion-Config.json"
    $script:sessionFile = Join-Path $LogDirectory "Bastion-Session.json"
    # A newly bound folder gets its own write probe (Ensure-BastionPaths).
    $script:BastionDirProbedOk = $null
}

# Older versions could keep their data directly in this folder (no Bastion subfolder).
$script:BastionLegacyFlatTempDir = "C:\Temp"
# Written in the data folder after the one-time copy from the flat folder, so it never runs twice.
$script:BastionLegacyImportMarkerName = "Bastion-LegacyTempImport.json"

function Import-BastionLegacyTempState {
    <#
    .SYNOPSIS
      Once: copy Bastion's files from the old flat C:\Temp into the data folder, if Bastion owns them.
    .DESCRIPTION
      WHAT: Looks in $script:BastionLegacyFlatTempDir for Bastion-Config.json,
            Bastion-LastApply.json, Bastion-CveUndo.json and Bastion-BrowserPolicies-State.json.
            Each one that the data folder does not have yet and that passes
            Test-BastionRecordFileTrusted is copied in and locked to SYSTEM and Administrators.
            A file that fails the check is not copied, and the message says why. The originals
            are left where they are. A marker file in the data folder records that this ran.
      WHY: 16.0.2 no longer uses flat C:\Temp as its data folder (any signed-in account can
            write there), but people who used an older layout keep their settings and undo record.
      RETURN: [string[]] names copied (may be empty). Never throws.
    #>
    $flat = [string]$script:BastionLegacyFlatTempDir
    $dataDir = [string]$script:Config.LogDirectory
    if ([string]::IsNullOrWhiteSpace($flat) -or [string]::IsNullOrWhiteSpace($dataDir)) { return @() }
    if ($flat.TrimEnd('\') -ieq $dataDir.TrimEnd('\')) { return @() }
    $marker = Join-Path $dataDir $script:BastionLegacyImportMarkerName
    if (Test-Path -LiteralPath $marker) { return @() }
    $copied = [System.Collections.Generic.List[string]]::new()
    $refused = [System.Collections.Generic.List[string]]::new()
    $kept = [System.Collections.Generic.List[string]]::new()
    $failed = [System.Collections.Generic.List[string]]::new()
    $seen = $false
    try {
        foreach ($name in @("Bastion-Config.json", "Bastion-LastApply.json", "Bastion-CveUndo.json", "Bastion-BrowserPolicies-State.json")) {
            $src = Join-Path $flat $name
            if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { continue }
            $seen = $true
            $dest = Join-Path $dataDir $name
            if (Test-Path -LiteralPath $dest) { [void]$kept.Add($name); continue }
            $trust = Test-BastionRecordFileTrusted -Path $src
            if (-not $trust.Ok) { [void]$refused.Add(("{0} ({1})" -f $name, $trust.Reason)); continue }
            try {
                Copy-Item -LiteralPath $src -Destination $dest -ErrorAction Stop
                Set-BastionSensitiveFileAcl -Path $dest
                [void]$copied.Add($name)
            } catch {
                [void]$failed.Add(("{0} ({1})" -f $name, $_.Exception.Message))
            }
        }
    } catch {
        Write-Log ("Copying older files from {0} failed: {1}" -f $flat, $_.Exception.Message) -Level Warning -NoConsole
        return @($copied)
    }
    if (-not $seen) { return @() }
    if ($copied.Count -gt 0) {
        Write-Status ("Bastion now keeps its data only in {0}. It copied your files from the older folder {1} ({2}). The originals in {1} were left as they were." -f $dataDir, $flat, ($copied -join ", ")) "Info"
    }
    if ($kept.Count -gt 0) {
        Write-Log ("Older copies in {0} were not used because {1} already has them: {2}" -f $flat, $dataDir, ($kept -join ", ")) -NoConsole
    }
    if ($refused.Count -gt 0) {
        Write-Status ("Bastion did not copy these files from the older folder {0}, because another Windows account could have changed them: {1}. They were left where they were and Bastion does not use them. If you need settings from before an older Apply, use System Restore." -f $flat, ($refused -join "; ")) "Warn"
    }
    if ($failed.Count -gt 0) {
        # Not marked done: the next start tries again.
        Write-Status ("Bastion could not copy these files from the older folder {0}: {1}. Nothing was changed. Bastion tries again the next time it starts." -f $flat, ($failed -join "; ")) "Warn"
        return @($copied)
    }
    try {
        $note = [ordered]@{ ImportedAt = (Get-Date -Format "yyyy-MM-dd HH:mm"); From = $flat; Copied = @($copied); NotCopied = @($refused); AlreadyPresent = @($kept) }
        Write-BastionRecordFileAtomic -Path $marker -Content ($note | ConvertTo-Json -Depth 4)
    } catch {
        Write-Log ("Could not write {0}: {1}" -f $marker, $_.Exception.Message) -Level Warning -NoConsole
    }
    return @($copied)
}

# Data folder whose write probe passed this session (lower case), so Ensure-BastionPaths probes once.
$script:BastionDirProbedOk = $null

function Ensure-BastionPaths {
    <#
    .SYNOPSIS
      Ensure data dirs exist and re-bind if the preferred root became unusable.
    .DESCRIPTION
      WHAT: Re-resolves if LogDirectory missing/unwritable; creates LogDirectory,
            tempDir, and browser-policy-backups; fills sessionFile if empty.
      WHY: Mid-session path loss (USB unplug, ACL change) should recover quietly.
      RETURN: $true on success; $false after console ERROR (caller may exit).
      ELEVATION: Creating under ProgramData typically needs admin.
    #>
    try {
        # Re-resolve if preferred path became unusable mid-session. The write probe (a small
        # file created and deleted) runs once per folder per session, not on every log line
        # (16.0.2 review 2 nit); a folder that disappears is still noticed by Test-Path.
        $dirKey = ([string]$script:Config.LogDirectory).TrimEnd('\').ToLowerInvariant()
        $exists = Test-Path -LiteralPath $script:Config.LogDirectory
        $probeOk = $exists -and ($script:BastionDirProbedOk -eq $dirKey)
        if (-not $probeOk -and $exists) {
            $probeOk = Test-BastionDirWritable -Path $script:Config.LogDirectory
        }
        if (-not $probeOk) {
            $script:BastionDirProbedOk = $null
            $again = Resolve-BastionLogDirectory
            if ($again) {
                Bind-BastionDataPaths -LogDirectory $again
            }
        } else {
            $script:BastionDirProbedOk = $dirKey
        }
        $backupDir = Join-Path $script:Config.LogDirectory "browser-policy-backups"
        foreach ($p in @($script:Config.LogDirectory, $script:tempDir, $backupDir)) {
            if (-not (Test-Path -LiteralPath $p)) {
                New-Item -Path $p -ItemType Directory -Force -ErrorAction Stop | Out-Null
                # A folder created now has default (inherited) permissions: lock it again.
                if ($p -eq $script:Config.LogDirectory) { Reset-BastionDirectoryAclState -Path $p }
            }
        }
        # Lock the Bastion-owned data root so logs/session inherit SYSTEM+Admins.
        # Never ACL a legacy flat C:\Temp (leaf is not "Bastion"). Runs on every log line, but
        # Set-BastionSensitiveDirectoryAcl does the work once per folder per session.
        Set-BastionSensitiveDirectoryAcl -Path $script:Config.LogDirectory
        if (-not $script:sessionFile) {
            $script:sessionFile = Join-Path $script:Config.LogDirectory "Bastion-Session.json"
        }
        return $true
    } catch {
        Write-Host ("  ERROR: Cannot prepare Bastion data directory ({0}): {1}" -f $script:Config.LogDirectory, $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

# -----------------------------------------------------------------------------
# Browser policy state file and per-launch session snapshot
# -----------------------------------------------------------------------------

function Save-BrowserPolicyStateFile {
    <#
    .SYNOPSIS
      Write Bastion-BrowserPolicies-State.json (wanted + live posture + last change).
    .DESCRIPTION
      WHAT: Merges menu wanted modes/ECH, live snapshot from Get-LiveBrowserPostureSnapshot,
            and BrowserPolicyLastChange metadata.
      WHY: Operators can see wanted vs live without inventing Apply history.
      SIDE EFFECTS: Overwrites state file; logs path on success.
      NOTES: Deleting this file does not fake Apply history (documented in Note field).
    #>
    if (-not (Ensure-BastionPaths)) { return }
    try {
        $path = Get-BrowserPolicyStatePath
        $live = Get-LiveBrowserPostureSnapshot
        $data = @{
            UpdatedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            ScriptVersion = $script:Config.ScriptVersion
            # Wanted (menu / Bastion-Config) vs Live (policies on disk / registry).
            Modes = [ordered]@{}
            EchLocks = [ordered]@{}
            LiveModes = $live.Modes
            LiveEch = $live.Ech
            Installed = $live.Installed
            LastChange = $script:BrowserPolicyLastChange
            Note = "Wanted modes come from Bastion config. Live modes are detected each save. Deleting this file does not fake Apply history."
        }
        foreach ($k in $script:BrowserPolicyModes.Keys) {
            $data.Modes[$k] = $script:BrowserPolicyModes[$k]
        }
        foreach ($k in $script:BrowserEchLocks.Keys) {
            $data.EchLocks[$k] = [bool]$script:BrowserEchLocks[$k]
        }
        ($data | ConvertTo-Json -Depth 8) | Out-File -LiteralPath $path -Encoding utf8 -Force
        Set-BastionSensitiveFileAcl -Path $path
        Write-Log ("Browser policy state saved: {0}" -f $path) -NoConsole
    } catch {
        Write-Log ("Browser policy state save failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
    }
}

function Load-BrowserPolicyStateFile {
    <#
    .SYNOPSIS
      Restore BrowserPolicyLastChange metadata from the state file only.
    .DESCRIPTION
      WHAT: Does NOT reload wanted modes (those live in Bastion-Config.json).
      WHY: Separate last-change audit trail from durable preferences.
      RETURN: None. Missing file is a quiet no-op.
    #>
    # Restore last-change metadata only. Wanted modes live in Bastion-Config.json.
    $path = Get-BrowserPolicyStatePath
    if (-not (Test-Path -LiteralPath $path)) { return }
    if (-not (Test-BastionRecordFileTrusted -Path $path).Ok) {
        Write-Log ("Browser policy state not used (another account owns or can change it): {0}" -f $path) -Level Warning -NoConsole
        return
    }
    try {
        $data = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($data.LastChange) {
            $lc = $data.LastChange
            $script:BrowserPolicyLastChange = @{
                Timestamp  = [string]$lc.Timestamp
                Browser    = [string]$lc.Browser
                ModeBefore = [string]$lc.ModeBefore
                ModeAfter  = [string]$lc.ModeAfter
                Detail     = [string]$lc.Detail
                BackupPath = [string]$lc.BackupPath
                LogFile    = [string]$lc.LogFile
            }
        }
    } catch {
        Write-Log ("Browser policy state load failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
    }
}

function Write-BastionSessionSnapshot {
    <#
    .SYNOPSIS
      Rewrite Bastion-Session.json with live OS detection vs Bastion wants/files.
    .DESCRIPTION
      WHAT: Records data dir flags, section map, wanted browser modes/ECH, live
            browser posture, and presence of config/last-apply files.
      WHY: Proves the store is real every launch; helps support without claiming
            Apply ran when only files were deleted.
      SIDE EFFECTS: Overwrites session file each call.
    #>
    # Rewritten every launch: proves the store is real and records live detection vs Bastion files.
    if (-not (Ensure-BastionPaths)) { return }
    try {
        if (-not $script:sessionFile) {
            $script:sessionFile = Join-Path $script:Config.LogDirectory "Bastion-Session.json"
        }
        $live = Get-LiveBrowserPostureSnapshot
        $wantedModes = [ordered]@{}
        $wantedEch = [ordered]@{}
        foreach ($k in $script:BrowserPolicyModes.Keys) { $wantedModes[$k] = [string]$script:BrowserPolicyModes[$k] }
        foreach ($k in $script:BrowserEchLocks.Keys) { $wantedEch[$k] = [bool]$script:BrowserEchLocks[$k] }
        $sectionSnap = [ordered]@{}
        foreach ($k in $script:Sections.Keys) { $sectionSnap[$k] = [bool]$script:Sections[$k] }
        $data = [ordered]@{
            WrittenAt         = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            ScriptVersion     = $script:Config.ScriptVersion
            DataDirectory     = $script:Config.LogDirectory
            HadPriorConfig    = [bool]$script:HadPriorConfig
            HadPriorApply     = [bool]$script:HadPriorApply
            ConfigLoaded      = [bool]$script:ConfigLoaded
            FirstRunSeeded    = [bool]$script:FirstRunSeeded
            DnsProviderId     = [string]$script:DnsProviderId
            SectionsEnabled   = $sectionSnap
            WantedBrowserModes = $wantedModes
            WantedBrowserEch   = $wantedEch
            LiveBrowserModes   = $live.Modes
            LiveBrowserEch     = $live.Ech
            BrowsersInstalled  = $live.Installed
            HasConfigFile      = (Test-Path -LiteralPath $script:configFile)
            HasLastApplyFile   = (Test-Path -LiteralPath $script:undoFile)
            Note = "Apply and Dry Run detect live Windows state. Bastion-LastApply.json is only written after a real Apply. Deleting this data directory just forces a clean seed next run - it does not invent prior hardening."
        }
        ($data | ConvertTo-Json -Depth 8) | Out-File -LiteralPath $script:sessionFile -Encoding utf8 -Force
        Set-BastionSensitiveFileAcl -Path $script:sessionFile
        Write-Log ("Session snapshot written: {0}" -f $script:sessionFile) -NoConsole
    } catch {
        Write-Log ("Session snapshot failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
    }
}

function Initialize-BastionDataStore {
    <#
    .SYNOPSIS
      First/later-run store bootstrap: paths, load real files, seed only if missing.
    .DESCRIPTION
      WHAT: Ensure paths; set HadPriorConfig/Apply flags; Load-BastionConfig;
            Load-BrowserPolicyStateFile; seed Save-BastionConfig only when no prior
            config; always refresh browser state + session snapshot.
      WHY: Empty theater is bad UX; inventing LastApply would be dishonest.
      RETURN: $true when DataStoreReady; $false if paths cannot be prepared.
      SIDE EFFECTS: May create Bastion-Config.json defaults; never creates LastApply.
    #>
    # First bat/ps1 run (and every later run): ensure dirs exist, load real files if present,
    # seed defaults only when missing, rewrite session/browser state from live detection.
    # Never invent Bastion-LastApply.json without a completed Apply.
    if (-not (Ensure-BastionPaths)) {
        $script:DataStoreReady = $false
        return $false
    }

    # Older layout: copy Bastion's own files from flat C:\Temp once (after an owner check).
    [void](Import-BastionLegacyTempState)

    $script:HadPriorConfig = Test-Path -LiteralPath $script:configFile
    $script:HadPriorApply  = Test-Path -LiteralPath $script:undoFile
    $script:FirstRunSeeded = $false

    Load-BastionConfig
    Load-BrowserPolicyStateFile

    # Also seed when Load-BastionConfig moved an untrusted config aside.
    if (-not $script:HadPriorConfig -or -not (Test-Path -LiteralPath $script:configFile)) {
        # Materialize a real config on first run / after wipe so the store is not empty theater.
        Save-BastionConfig
        $script:FirstRunSeeded = $true
        Write-Log "First-run (or wiped store): seeded Bastion-Config.json with defaults (no Apply history invented)."
    }

    # Always refresh browser policy state + session snapshot from live OS + current wants.
    Save-BrowserPolicyStateFile
    Write-BastionSessionSnapshot

    $script:DataStoreReady = $true
    Write-Log ("Data store ready at {0} (priorConfig={1} priorApply={2} seeded={3})" -f `
        $script:Config.LogDirectory, $script:HadPriorConfig, $script:HadPriorApply, $script:FirstRunSeeded)
    return $true
}

# -----------------------------------------------------------------------------
# DPAPI helpers and ACL lockdown for sensitive on-disk state
# -----------------------------------------------------------------------------

function Protect-BastionBlob {
    <#
    .SYNOPSIS
      DPAPI-protect a UTF-8 string for the current Windows user; return base64.
    .DESCRIPTION
      WHAT: ProtectedData.Protect with CurrentUser scope and BastionDpapiEntropy.
      WHY: DNS snapshots, RDP host prior, and CVE undo items must not sit as
            plaintext JSON on disk. Same helper for LastApply and CveUndo.
      RETURN: Base64 string, or $null on failure (logged Warning).
      SECURITY: Undo blobs only. Never encrypt source modules. Callers must not
            fall back to writing the plaintext when this returns $null.
    #>
    param([Parameter(Mandatory)][string]$PlainText)
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue | Out-Null
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
        $prot = [System.Security.Cryptography.ProtectedData]::Protect(
            $bytes,
            $script:BastionDpapiEntropy,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
        return [Convert]::ToBase64String($prot)
    } catch {
        Write-Log ("Protect-BastionBlob failed: {0}" -f $_.Exception.Message) -Level Warning
        return $null
    }
}

function Unprotect-BastionBlob {
    <#
    .SYNOPSIS
      Reverse Protect-BastionBlob for the same Windows user and entropy.
    .DESCRIPTION
      WHAT: Base64 decode then ProtectedData.Unprotect CurrentUser + entropy.
      WHY: Undo / Recovery must restore prior DNS, RDP host, and CVE registry
            values for the same elevating Windows user.
      RETURN: Plain UTF-8 string, or $null (wrong user, empty input, damage).
    #>
    param([Parameter(Mandatory)][string]$Base64)
    try {
        if ([string]::IsNullOrWhiteSpace($Base64)) { return $null }
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue | Out-Null
        $prot = [Convert]::FromBase64String($Base64)
        $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $prot,
            $script:BastionDpapiEntropy,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
        return [System.Text.Encoding]::UTF8.GetString($bytes)
    } catch {
        Write-Log ("Unprotect-BastionBlob failed: {0}" -f $_.Exception.Message) -Level Warning
        return $null
    }
}

function Set-BastionSensitiveFileAcl {
    <#
    .SYNOPSIS
      Restrict a file ACL to SYSTEM + Administrators only (no inheritance).
    .DESCRIPTION
      WHAT: SetAccessRuleProtection(true,false), strip existing ACEs, add FullControl
            for SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544), by SID so it works
            on Windows in any display language.
      WHY: Local standard users should not casually read undo blobs or custom paths
            stored in Bastion-Config.json. The owner is set to Administrators (16.0.2), which is
            what Test-BastionRecordFileTrusted expects before Bastion reads the file again.
            Elevated processes already create files owned by Administrators on default Windows.
      RETURN: None. Failures log Warning and leave prior ACL. If Windows refuses the owner
            change, the permissions are still locked (second try without the owner).
      ELEVATION: Typically requires admin to rewrite ACLs under shared data roots.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        # SYSTEM + Administrators only; strip inherited ACEs so local standard users cannot read undo blobs.
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        $rules = @($acl.Access)
        foreach ($r in $rules) {
            try { [void]$acl.RemoveAccessRule($r) } catch {}
        }
        $sids = @(Get-BastionLockdownSids)
        foreach ($sid in $sids) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, "FullControl", "Allow")))
        }
        try {
            $acl.SetOwner($sids[1])
            Set-Acl -LiteralPath $Path -AclObject $acl
        } catch {
            $acl = Get-Acl -LiteralPath $Path
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($r in @($acl.Access)) { try { [void]$acl.RemoveAccessRule($r) } catch {} }
            foreach ($sid in $sids) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, "FullControl", "Allow")))
            }
            Set-Acl -LiteralPath $Path -AclObject $acl
        }
    } catch {
        Write-Log ("Set-BastionSensitiveFileAcl failed: {0}" -f $_.Exception.Message) -Level Warning
    }
}

function Write-BastionRecordFileAtomic {
    <#
    .SYNOPSIS
      Write a record file so a failed save never leaves a half-written or empty record.
    .DESCRIPTION
      WHAT: Writes Content to <name>.saving-<id>.tmp in the same folder, locks that file down
            (Set-BastionSensitiveFileAcl), then swaps it in: [IO.File]::Replace when the record
            exists (Windows ReplaceFile, same volume), [IO.File]::Move when it does not. The
            final file is locked down again, because Replace keeps the old file's permissions.
      WHY: Out-File truncates first. A full disk, a power cut or Ctrl+C between the truncate
            and the end of the write left an empty or broken undo record, and with it no way
            to Undo the earlier Apply (16.0.2 review 2, S1).
      FAILURE: Throws with the reason. The earlier file is left as it was: if Windows moved it
            to the backup name but could not finish, it is moved back. The temporary file is
            always removed.
      RETURN: None.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )
    $dir = Split-Path -Parent $Path
    $leaf = Split-Path -Leaf $Path
    $id = [guid]::NewGuid().ToString("N")
    $tmp = Join-Path $dir ("{0}.saving-{1}.tmp" -f $leaf, $id)
    $bak = Join-Path $dir ("{0}.replaced-{1}.tmp" -f $leaf, $id)
    try {
        $Content | Out-File -LiteralPath $tmp -Encoding utf8 -Force -ErrorAction Stop
        Set-BastionSensitiveFileAcl -Path $tmp
        if (Test-Path -LiteralPath $Path) {
            try {
                [System.IO.File]::Replace($tmp, $Path, $bak, $true)
            } catch {
                # ReplaceFile can fail after it moved the old file to the backup name.
                if (-not (Test-Path -LiteralPath $Path) -and (Test-Path -LiteralPath $bak)) {
                    try { [System.IO.File]::Move($bak, $Path) } catch {}
                }
                throw
            }
        } else {
            [System.IO.File]::Move($tmp, $Path)
        }
        Set-BastionSensitiveFileAcl -Path $Path
    } finally {
        foreach ($p in @($tmp, $bak)) {
            if (Test-Path -LiteralPath $p) {
                try { Remove-Item -LiteralPath $p -Force -ErrorAction Stop } catch { Write-Log ("Could not remove temporary file {0}: {1}" -f $p, $_.Exception.Message) -Level Warning -NoConsole }
            }
        }
    }
}

function Get-BastionLockdownSids {
    <#
    .SYNOPSIS
      SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) as SecurityIdentifier objects.
    .DESCRIPTION
      WHY: Account names are translated on non-English Windows ("NT-AUTORITAET\SYSTEM",
            "VORDEFINIERT\Administratoren"), so names can fail to resolve. Well-known SIDs never change.
      RETURN: Two [System.Security.Principal.SecurityIdentifier]: SYSTEM first, then Administrators.
    #>
    return @(
        (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")),
        (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544"))
    )
}

# -----------------------------------------------------------------------------
# Folders and files created with locked permissions AT CREATION (16.0.2 review 3)
# -----------------------------------------------------------------------------
# Creating a folder or file with the default (inherited) permissions and locking it afterwards
# leaves a moment in which a standard account can open it, and a handle it opens then keeps the
# rights it was given even after Bastion changes the permissions. So Bastion passes the final
# permissions to Windows in the create call itself (CreateDirectory / CreateFile with a security
# descriptor), and never adopts a folder that already existed without checking it.

function New-BastionFolderSecurity {
    <#
    .SYNOPSIS
      The permissions Bastion gives a folder it creates, as a DirectorySecurity object.
    .DESCRIPTION
      Kind Data: SYSTEM and Administrators full control, nothing else (the data folder).
      Kind Install: the same plus Users read and run (like Program Files), for install folders.
      Inheritance from the parent is off; new files and folders inside inherit these rules.
      The owner is Administrators.
    #>
    param([ValidateSet("Data", "Install")][string]$Kind = "Data")
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $sids = @(Get-BastionLockdownSids)
    foreach ($sid in $sids) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, "FullControl", $inherit, $none, "Allow")))
    }
    if ($Kind -eq "Install") {
        $users = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users, "ReadAndExecute", $inherit, $none, "Allow")))
    }
    $sec.SetOwner($sids[1])
    return $sec
}

function New-BastionProtectedDirectory {
    <#
    .SYNOPSIS
      Create ONE folder with Bastion's permissions given at creation (New-BastionFolderSecurity).
    .DESCRIPTION
      WHAT: The parent must exist. Windows applies the permissions as it creates the folder, so
            there is no moment with inherited permissions.
      WHY: See the section comment above.
      NOTE: Windows does not fail when the folder already exists (and then changes nothing), so
            the caller must check the folder afterwards. RETURN says whether it existed before.
      RETURN: $true when this call created it, $false when it was already there. Throws on failure.
    #>
    param([Parameter(Mandatory)][string]$Path, [ValidateSet("Data", "Install")][string]$Kind = "Data")
    if (Test-Path -LiteralPath $Path) { return $false }
    $sec = New-BastionFolderSecurity -Kind $Kind
    if ($PSVersionTable.PSEdition -eq "Desktop") {
        [void][System.IO.Directory]::CreateDirectory($Path, $sec)
    } else {
        [void][System.IO.FileSystemAclExtensions]::CreateDirectory($sec, $Path)
    }
    return $true
}

function New-BastionProtectedFileStream {
    <#
    .SYNOPSIS
      Create a NEW file (fails if the name exists) with SYSTEM and Administrators full control
      only, given at creation, and return the open stream for writing.
    .DESCRIPTION
      WHY: Out-File then Set-Acl left the new record readable and writable through its inherited
            permissions until Set-Acl ran. CreateNew also means Bastion never writes into a file
            someone else put there first.
      RETURN: [System.IO.FileStream] opened for writing, no sharing. The caller disposes it.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $sec = New-Object System.Security.AccessControl.FileSecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sids = @(Get-BastionLockdownSids)
    foreach ($sid in $sids) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, "FullControl", "Allow")))
    }
    $sec.SetOwner($sids[1])
    $rights = [System.Security.AccessControl.FileSystemRights]"Write, ReadData, Synchronize"
    if ($PSVersionTable.PSEdition -eq "Desktop") {
        return (New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, $rights, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $sec))
    }
    return [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.FileInfo($Path)), [System.IO.FileMode]::CreateNew, $rights, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $sec)
}

function Write-BastionProtectedNewFile {
    <#
    .SYNOPSIS
      Write Content (UTF-8, no byte order mark) to a NEW file created with locked permissions,
      flushed to disk before it returns. Throws if the file exists or the write fails; a file
      this call created but could not finish is removed again.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Content)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Content)
    $fs = New-BastionProtectedFileStream -Path $Path
    $ok = $false
    try {
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush($true)
        $ok = $true
    } finally {
        $fs.Dispose()
        if (-not $ok) { try { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop } catch {} }
    }
}

function Get-BastionStreamSecurity {
    <#
    .SYNOPSIS
      The permissions of an OPEN file, read from its handle (not by path again).
    #>
    param([Parameter(Mandatory)][System.IO.FileStream]$Stream)
    if ($PSVersionTable.PSEdition -eq "Desktop") { return $Stream.GetAccessControl() }
    return [System.IO.FileSystemAclExtensions]::GetAccessControl($Stream)
}

# -----------------------------------------------------------------------------
# Record trust: who owns a record file, and who else can change it (16.0.2)
# -----------------------------------------------------------------------------

# Accounts allowed to own or change a Bastion record: Administrators, SYSTEM, TrustedInstaller.
$script:BastionTrustedRecordSids = @(
    "S-1-5-32-544",
    "S-1-5-18",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

function Get-BastionFileAclFacts {
    <#
    .SYNOPSIS
      Read a file's owner and every account other than Administrators, SYSTEM and
      TrustedInstaller that an Allow rule lets change it.
    .DESCRIPTION
      WHAT: Get-Acl (read only). An Allow rule counts as "can change" when it grants write
            data, append data, change permissions, take ownership, or generic write/all
            (Modify and Full control include these). Inherit-only rules do not apply to the
            file itself and are skipped. Deny rules never add rights and are skipped.
            WriteMask (optional) replaces that list of rights, for folders (see
            Get-BastionInstallPathProblem). TrustedSids (optional) are added to the accounts
            that are not counted. Security (optional) is a permission object Bastion already
            read from an open handle (Read-BastionTrustedRecordText); Get-Acl is then not called.
      NOTE (16.0.2 review 3, blocker): PowerShell variable names ignore case. The local mask is
            "$mask", never "$writeMask": that name IS the parameter $WriteMask, and assigning it
            threw away every caller's mask (the system drive root then counted as writable, so
            every custom install folder was refused). tests/SafetyNet.Tests.ps1 fails on any
            local variable that differs from a parameter only in case.
      RETURN: PSCustomObject @{ OwnerSid = [string] or $null; Writers = [string[]] SIDs }.
            Throws when the ACL cannot be read (the caller treats that as not trusted).
    #>
    param([Parameter(Mandatory)][string]$Path, [int64]$WriteMask = 0, [string[]]$TrustedSids = @(), $Security = $null)
    $acl = $Security
    if ($null -eq $acl) { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop }
    $owner = $null
    try { $owner = [string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { $owner = $null }
    $mask = [int64](0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000)
    if ($WriteMask -gt 0) { $mask = $WriteMask }
    $trusted = @($script:BastionTrustedRecordSids) + @($TrustedSids | Where-Object { $_ })
    $writers = [System.Collections.Generic.List[string]]::new()
    foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ($null -eq $rule) { continue }
        if ([string]$rule.AccessControlType -ne "Allow") { continue }
        if (([int]$rule.PropagationFlags -band [int][System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $rights = [int64]([int]$rule.FileSystemRights)
        if ($rights -lt 0) { $rights = $rights + 4294967296 }
        if (($rights -band $mask) -eq 0) { continue }
        $sid = [string]$rule.IdentityReference.Value
        if ($trusted -contains $sid) { continue }
        if (-not $writers.Contains($sid)) { [void]$writers.Add($sid) }
    }
    return [PSCustomObject]@{ OwnerSid = $owner; Writers = @($writers) }
}

function Get-BastionAccountLabel {
    <#
    .SYNOPSIS
      A readable name for a SID (for example "PC\Sam" or "Authenticated Users"), else the SID.
    #>
    param([string]$Sid)
    if ([string]::IsNullOrWhiteSpace($Sid)) { return "an unknown account" }
    try {
        $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
        if ($name) { return [string]$name }
    } catch {}
    return $Sid
}

function Test-BastionRecordFileTrusted {
    <#
    .SYNOPSIS
      May Bastion read this record file? Only when Administrators, SYSTEM or TrustedInstaller
      owns it and no other account can change it.
    .DESCRIPTION
      WHY: Up to 16.0.2 Bastion read its undo, CVE undo and config files from folders a standard
            account could write to (for example flat C:\Temp, or a C:\Temp\Bastion folder that
            account created first). A planted record could make Undo turn Windows Firewall off
            or set services and DNS. Bastion's own files are owned by Administrators (elevated
            processes create them that way, and Set-BastionSensitiveFileAcl sets it) and only
            SYSTEM and Administrators can change them.
      RETURN: PSCustomObject @{ Ok = [bool]; Reason = [string] or $null }. Never throws: an ACL
            that cannot be read is not trusted.
    #>
    param([Parameter(Mandatory)][string]$Path)
    try {
        $facts = Get-BastionFileAclFacts -Path $Path
    } catch {
        return [PSCustomObject]@{ Ok = $false; Reason = ("Bastion could not check who owns it ({0})" -f $_.Exception.Message) }
    }
    $owner = [string]$facts.OwnerSid
    if ([string]::IsNullOrWhiteSpace($owner) -or $script:BastionTrustedRecordSids -notcontains $owner) {
        return [PSCustomObject]@{ Ok = $false; Reason = ("it is owned by {0}, not by Administrators" -f (Get-BastionAccountLabel -Sid $owner)) }
    }
    $writers = @($facts.Writers | Where-Object { $_ })
    if ($writers.Count -gt 0) {
        $names = @($writers | ForEach-Object { Get-BastionAccountLabel -Sid ([string]$_) })
        return [PSCustomObject]@{ Ok = $false; Reason = ("{0} can change it" -f ($names -join ", ")) }
    }
    return [PSCustomObject]@{ Ok = $true; Reason = $null }
}

# Data folder whose skipped directory ACL was already logged this session (see below).
$script:BastionDirAclSkipNoted = $null
# Data folders already locked (or tried and failed) this session, keyed by lower-case path.
# Set-BastionSensitiveDirectoryAcl runs on every log line; the ACL only needs writing once.
$script:BastionDirAclDone = @{}

function Reset-BastionDirectoryAclState {
    <#
    .SYNOPSIS
      Forget that a data folder was locked, so the next Ensure-BastionPaths locks it again.
    .DESCRIPTION
      WHY: Ensure-BastionPaths calls this when it has just created the folder (it was deleted
            mid-session): a new folder starts with inherited permissions, not Bastion's.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if ($null -eq $script:BastionDirAclDone) { $script:BastionDirAclDone = @{} }
    $script:BastionDirAclDone.Remove($Path.TrimEnd('\').ToLowerInvariant())
}

function Set-BastionSensitiveDirectoryAcl {
    <#
    .SYNOPSIS
      Restrict a Bastion-owned data folder to SYSTEM + Administrators, with inheritance.
    .DESCRIPTION
      WHAT: Same identities as Set-BastionSensitiveFileAcl (by SID), plus ContainerInherit
            and ObjectInherit so new logs, backups, and JSON inherit the ACL. The owner is
            set to Administrators: a standard user who created the folder before Bastion did
            (for example C:\Temp\Bastion) would otherwise stay its owner and could rewrite the ACL.
      WHY: C:\Temp\Bastion can otherwise be readable by local standard users.
            Logs may name adapters; session JSON is posture, not a vault, but
            still operator-private. Directory ACL is the extra control after
            assessing DPAPI: we encrypt undo blobs, we do not encrypt logs.
      SAFETY: Only runs when the folder leaf is "Bastion". Never ACL C:\Temp
            (legacy flat layout) or an unrelated path.
      PERFORMANCE: Called on every log line (Write-Log -> Ensure-BastionPaths). The ACL is
            read and written once per folder per session; a folder Ensure-BastionPaths
            creates anew is locked again (Reset-BastionDirectoryAclState).
      RETURN: None. A failure is logged once per folder per session as a Warning and the
            prior ACL is left as it was.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if ($null -eq $script:BastionDirAclDone) { $script:BastionDirAclDone = @{} }
    $aclKey = $Path.TrimEnd('\').ToLowerInvariant()
    if ($script:BastionDirAclDone.ContainsKey($aclKey)) { return }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    $leaf = Split-Path -Leaf $Path
    if ($leaf -ne "Bastion") {
        # Runs on every log line (via Ensure-BastionPaths), so note the skip once per folder per session.
        if ($script:BastionDirAclSkipNoted -ne $Path) {
            $script:BastionDirAclSkipNoted = $Path
            Write-Log ("Skipping directory ACL (not a Bastion-owned folder): {0}" -f $Path) -NoConsole
        }
        return
    }
    try {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($r in @($acl.Access)) {
            try { [void]$acl.RemoveAccessRule($r) } catch {}
        }
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor `
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $sids = @(Get-BastionLockdownSids)
        foreach ($sid in $sids) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $sid, "FullControl", $inherit, $prop, "Allow"
            )
            $acl.AddAccessRule($rule)
        }
        $acl.SetOwner($sids[1])
        # Mark first: Set-Acl or a log line below must never re-enter this work for the same folder.
        $script:BastionDirAclDone[$aclKey] = $true
        Set-Acl -LiteralPath $Path -AclObject $acl
    } catch {
        $script:BastionDirAclDone[$aclKey] = $true
        Write-Log ("Bastion could not restrict the Bastion data folder {0} to SYSTEM and Administrators ({1}). Bastion keeps working; its logs there may be readable by other users of this PC. Run Bastion from Bastion-Hardening.bat as an administrator to fix this." -f $Path, $_.Exception.Message) -Level Warning
    }
}

# -----------------------------------------------------------------------------
# Undo file: DNS / RDP protected fields, save, read, previews
# -----------------------------------------------------------------------------

function Get-BastionCurrentAccountName {
    <#
    .SYNOPSIS
      The Windows account running Bastion, as DOMAIN\user (or PCNAME\user).
    .DESCRIPTION
      WHY: DNS and Remote Desktop undo data is DPAPI-protected for one Windows account. The
            record stores this name (ApplyAccount) so a message can say which account can
            read it. Nothing else about the person is stored.
      RETURN: [string]; "unknown account" when Windows does not say.
    #>
    $domain = [string]$env:USERDOMAIN
    $user = [string]$env:USERNAME
    if ([string]::IsNullOrWhiteSpace($user)) { return "unknown account" }
    if ([string]::IsNullOrWhiteSpace($domain)) { return $user }
    return ("{0}\{1}" -f $domain, $user)
}

function Test-BastionUndoHasDnsSnapshot {
    <#
    .SYNOPSIS
      True if undo object carries a DNS snapshot (flag or protected blob).
    .RETURN
      [bool]. Null UndoData is false.
    #>
    param($UndoData)
    if ($null -eq $UndoData) { return $false }
    try {
        if ($UndoData.HasDnsSnapshot -eq $true) { return $true }
        if ($UndoData.DnsSnapshotProtected) { return $true }
    } catch {}
    return $false
}

function Get-BastionUndoPartAccount {
    <#
    .SYNOPSIS
      The Windows account that can read one protected part (DNS or Remote Desktop) of an undo record.
    .DESCRIPTION
      WHAT: DnsAccount or RdpAccount (16.0.2 review 2, S6), else ApplyAccount (16.0.2 records
            written before per-part accounts), else "".
      WHY: The DNS part can be carried over from an earlier Apply by another account while
            this account adds the Remote Desktop part. One name for both told the owner to sign
            in as the wrong account.
      RETURN: [string]; "" when the record does not say (16.0 and 16.0.1).
    #>
    param($UndoData, [Parameter(Mandatory)][ValidateSet("Dns", "Rdp")][string]$Part)
    if ($null -eq $UndoData) { return "" }
    $prop = "{0}Account" -f $Part
    try {
        if ($UndoData -is [System.Collections.IDictionary]) {
            if ($UndoData.Contains($prop)) { return [string]$UndoData[$prop] }
            return [string]$UndoData["ApplyAccount"]
        }
        if ($UndoData.PSObject.Properties[$prop]) { return [string]$UndoData.$prop }
        return [string]$UndoData.ApplyAccount
    } catch { return "" }
}

function Get-BastionUndoReadFailureText {
    <#
    .SYNOPSIS
      Plain words for an undo blob (DNS, Remote Desktop, CVE) this Windows account cannot open.
    .DESCRIPTION
      WHAT: Compares the account recorded for that part (Get-BastionUndoPartAccount with -Part,
            else ApplyAccount) with the current account:
            another account -> name it and say to sign in as it; same account -> the record is
            damaged; no account (records from 16.0.1 and earlier) -> say either may apply.
      RETURN: [string] ending with What to do ($Fallback).
    #>
    param($UndoData, [Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$Fallback, [ValidateSet("", "Dns", "Rdp")][string]$Part = "")
    $acct = ""
    if ($Part) {
        $acct = Get-BastionUndoPartAccount -UndoData $UndoData -Part $Part
    } else {
        try { $acct = [string]$UndoData.ApplyAccount } catch {}
    }
    if ([string]::IsNullOrWhiteSpace($acct)) {
        return ("Bastion could not read the saved {0}. They were saved by another Windows account, or the record is damaged. If another account ran Apply, sign in as that account and try again; otherwise {1}" -f $What, $Fallback)
    }
    if ($acct -ieq (Get-BastionCurrentAccountName)) {
        return ("Bastion could not read the saved {0}: the record is damaged. {1}" -f $What, ($Fallback.Substring(0, 1).ToUpperInvariant() + $Fallback.Substring(1)))
    }
    return ("Bastion could not read the saved {0}: only the Windows account that ran Apply ({1}) can read them. Sign in as {1} and try again, or {2}" -f $What, $acct, $Fallback)
}

# Blobs whose "could not read" warning was already shown this session (Apply saves the record
# after each section, so the same warning would otherwise repeat).
$script:BastionUndoReadWarned = @{}

function Write-BastionUndoReadWarning {
    <#
    .SYNOPSIS
      Show a "could not read the saved ..." warning once per blob per session; log repeats.
    #>
    param([string]$Blob, [Parameter(Mandatory)][string]$Text)
    if ($null -eq $script:BastionUndoReadWarned) { $script:BastionUndoReadWarned = @{} }
    $key = $Text + "|" + $(if ($Blob.Length -gt 48) { $Blob.Substring($Blob.Length - 48) } else { $Blob })
    if ($script:BastionUndoReadWarned.ContainsKey($key)) {
        Write-Log $Text -Level Warning -NoConsole
        return
    }
    $script:BastionUndoReadWarned[$key] = $true
    Write-Status $Text "Warn"
}

function Get-BastionDnsSnapshotFromUndo {
    <#
    .SYNOPSIS
      Decrypt and parse the DNS adapter snapshot from undo data.
    .DESCRIPTION
      WHAT: Unprotect DnsSnapshotProtected base64, ConvertFrom-Json.
      WHY: Recovery restore and preview need structured prior DNS.
      RETURN: PS object snapshot, or $null (missing/wrong user). Warns on decrypt fail.
    #>
    param($UndoData)
    if ($null -eq $UndoData) { return $null }
    try {
        if ($UndoData.DnsSnapshotProtected) {
            $plain = Unprotect-BastionBlob -Base64 ([string]$UndoData.DnsSnapshotProtected)
            if ($plain) {
                return (Repair-BastionDnsSnapshotValues -Snapshot ($plain | ConvertFrom-Json))
            }
            Write-BastionUndoReadWarning -Blob ([string]$UndoData.DnsSnapshotProtected) -Text (Get-BastionUndoReadFailureText -UndoData $UndoData -What "DNS settings" -Fallback "set DNS in Recovery (main menu 9) > Network." -Part Dns)
            return $null
        }
    } catch {}
    return $null
}

function Save-BastionConfig {
    <#
    .SYNOPSIS
      Persist user preferences to Bastion-Config.json and tighten ACL.
    .DESCRIPTION
      WHAT: Serializes sections, selected apps, install roots, browser modes/ECH,
            DNS provider id, WoW roots, StrictHandle exception paths.
      WHY: Menus should restore last choices across launches.
      SIDE EFFECTS: Out-File force; Set-BastionSensitiveFileAcl on the config path.
      NOTES: Preferences are not secret; ACL is defense-in-depth for path choices.
    #>
    if (-not (Ensure-BastionPaths)) { return }
    $hadFile = $false
    try {
        $data = @{
            Version = $script:Config.ScriptVersion
            SavedAt = Get-Date -Format "yyyy-MM-dd HH:mm"
            Sections = [ordered]@{}
            SelectedApps = @($script:SelectedApps)
            GlobalInstallRoot = $script:GlobalInstallRoot
            ProgramInstallRoots = @{}
            BrowserPolicyMode = $script:BrowserPolicyMode
            BrowserPolicyModes = [ordered]@{}
            BrowserEchLocks = [ordered]@{}
            DnsProviderId = $script:DnsProviderId
            WowInstallRoots = @($script:WowInstallRoots)
            StrictHandleExceptionPaths = @($script:StrictHandleExceptionPaths)
        }
        foreach ($k in $script:Sections.Keys) { $data.Sections[$k] = [bool]$script:Sections[$k] }
        # A choice on a drive that was not connected at load is kept until the user picks again.
        if (-not $data.GlobalInstallRoot -and $script:KeptGlobalInstallRoot) { $data.GlobalInstallRoot = $script:KeptGlobalInstallRoot }
        if ($script:KeptInstallRoots) {
            foreach ($k in $script:KeptInstallRoots.Keys) { $data.ProgramInstallRoots[$k] = $script:KeptInstallRoots[$k] }
        }
        foreach ($k in $script:ProgramInstallRoots.Keys) { $data.ProgramInstallRoots[$k] = $script:ProgramInstallRoots[$k] }
        foreach ($k in $script:BrowserPolicyModes.Keys) { $data.BrowserPolicyModes[$k] = [string]$script:BrowserPolicyModes[$k] }
        foreach ($k in $script:BrowserEchLocks.Keys) { $data.BrowserEchLocks[$k] = [bool]$script:BrowserEchLocks[$k] }
        # Atomic, and locked to SYSTEM + Administrators (same posture as the undo file): a failed
        # save keeps the earlier choices instead of an empty file.
        $hadFile = Test-Path -LiteralPath $script:configFile
        Write-BastionRecordFileAtomic -Path $script:configFile -Content ($data | ConvertTo-Json -Depth 6)
    } catch {
        Write-Log ("Config save failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        $kept = "Your choices apply until Bastion closes, but you will need to choose them again next time."
        if ($hadFile) { $kept = "The choices saved earlier were kept. Your new choices apply until Bastion closes." }
        Write-Status ("Bastion could not save your choices ({0}). {1}" -f $_.Exception.Message, $kept) "Warn"
    }
}

function Load-BastionConfig {
    <#
    .SYNOPSIS
      Overlay Bastion-Config.json onto live $script: preference state.
    .DESCRIPTION
      WHAT: Loads sections, SelectedApps (then Sync-ProgramInstallQueue), browser
            modes (with legacy single-mode migration), ECH only when Strict,
            DNS provider, validated install roots, WoW roots, StrictHandle paths.
      WHY: Restore durable UI choices without trusting unknown keys or paths.
      SIDE EFFECTS: Mutates many $script: fields; sets ConfigLoaded on success.
      SECURITY: Install roots validated via Test-SafeInstallRoot; EXE exceptions
            must exist as Leaf .exe paths; unknown section keys ignored.
    #>
    if (-not (Test-Path -LiteralPath $script:configFile)) { return }
    # Owner check first (16.0.2): a config another account owns or can change is not used. It is
    # moved aside (kept for support) so Bastion starts from its defaults and saves a fresh one.
    $trust = Test-BastionRecordFileTrusted -Path $script:configFile
    if (-not $trust.Ok) {
        $aside = Backup-BastionUnreadableFile -Path $script:configFile -Tag "untrusted"
        $where = if ($aside) { ("It was moved to {0} for support." -f (Split-Path -Leaf $aside)) } else { "It could not be moved aside and was left as it is." }
        Write-Status ("Bastion did not use its saved choices ({0}): {1}. Another Windows account may have written that file. Bastion starts with its default choices; nothing on your PC was changed. {2} Check your choices in main menu 4 before you run Apply." -f $script:configFile, $trust.Reason, $where) "Warn"
        return
    }
    try {
        $data = Get-Content -LiteralPath $script:configFile -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($data.Sections) {
            foreach ($prop in $data.Sections.PSObject.Properties) {
                if ($script:Sections.Contains($prop.Name)) {
                    $script:Sections[$prop.Name] = [bool]$prop.Value
                }
            }
        }
        if ($data.SelectedApps) {
            $script:SelectedApps.Clear()
            foreach ($a in @($data.SelectedApps)) {
                if ($script:ProgramDefs.Contains("$a")) { [void]$script:SelectedApps.Add("$a") }
            }
            # Drop names already present on disk so the install menu is not pre-checked.
            Sync-ProgramInstallQueue
        }
        if ($data.BrowserPolicyMode) { $script:BrowserPolicyMode = [string]$data.BrowserPolicyMode }
        if ($data.BrowserPolicyModes) {
            foreach ($prop in $data.BrowserPolicyModes.PSObject.Properties) {
                if ($script:BrowserPolicyModes.Contains($prop.Name)) {
                    $v = [string]$prop.Value
                    if ($v -in @("Default","Medium","Strict")) {
                        $script:BrowserPolicyModes[$prop.Name] = $v
                    }
                }
            }
        } elseif ($data.BrowserPolicyMode -and $data.BrowserPolicyMode -in @("Default","Medium","Strict")) {
            foreach ($k in @($script:BrowserPolicyModes.Keys)) {
                $script:BrowserPolicyModes[$k] = [string]$data.BrowserPolicyMode
            }
        }
        # Start from all-false, then apply only explicit saved Yes flags (never infer ECH from Strict alone).
        Clear-BrowserEchLocksAll
        if ($data.BrowserEchLocks) {
            foreach ($prop in $data.BrowserEchLocks.PSObject.Properties) {
                if ($script:BrowserEchLocks.Contains($prop.Name) -and [bool]$prop.Value) {
                    # Only honor saved ECH Yes when that browser's saved mode is Strict.
                    $modeForBrowser = if ($script:BrowserPolicyModes.Contains($prop.Name)) {
                        $script:BrowserPolicyModes[$prop.Name]
                    } else { "Default" }
                    if ($modeForBrowser -eq "Strict") {
                        $script:BrowserEchLocks[$prop.Name] = $true
                    }
                }
            }
        }
        if ($data.DnsProviderId -and $script:DnsProviders.Contains([string]$data.DnsProviderId)) {
            $script:DnsProviderId = [string]$data.DnsProviderId
            if ($script:DnsProviderId -eq "None") { $script:Sections["DNS"] = $false }
        }
        # If DNS section is off after load, treat provider as None for clear UI unless a real provider was saved.
        if (-not $script:Sections["DNS"] -and $script:DnsProviderId -ne "None") {
            # Keep last real provider in memory for re-enable, but label shows do-not-change via Sections.
        }
        $script:ProgramInstallRoots = @{}
        $script:KeptInstallRoots = @{}
        $vols = @(Get-AvailableInstallVolumes)
        if ($data.ProgramInstallRoots) {
            foreach ($prop in $data.ProgramInstallRoots.PSObject.Properties) {
                if ($script:ProgramDefs.Contains($prop.Name) -and $prop.Value) {
                    $check = Test-SafeInstallRoot -Path ([string]$prop.Value) -AllowedVolumes $vols
                    if ($check.Ok) {
                        $script:ProgramInstallRoots[$prop.Name] = $check.Path
                    } elseif (Test-BastionInstallRootOnMissingDrive -Path ([string]$prop.Value) -AllowedVolumes $vols) {
                        # Unplugged drive: use the default this time, keep the choice for next time.
                        $script:KeptInstallRoots[$prop.Name] = [string]$prop.Value
                        Write-Status ("Saved install location for {0} ({1}) is on a drive that is not connected. {0} will use its default location this time; the saved choice is kept for when the drive is back." -f $prop.Name, [string]$prop.Value) "Warn"
                    } else {
                        Write-Status ("Saved install location for {0} ({1}) is no longer allowed: {2}. {0} will use its default location. To choose another folder, use the Programs menu." -f $prop.Name, [string]$prop.Value, $check.Reason) "Warn"
                    }
                }
            }
        }
        if ($data.GlobalInstallRoot) {
            $check = Test-SafeInstallRoot -Path ([string]$data.GlobalInstallRoot) -AllowedVolumes $vols
            $script:GlobalInstallRoot = $(if ($check.Ok) { $check.Path } else { $null })
            if (-not $check.Ok -and (Test-BastionInstallRootOnMissingDrive -Path ([string]$data.GlobalInstallRoot) -AllowedVolumes $vols)) {
                $script:KeptGlobalInstallRoot = [string]$data.GlobalInstallRoot
                Write-Status ("Saved install location for all apps ({0}) is on a drive that is not connected. Apps will use their default location this time; the saved choice is kept for when the drive is back." -f [string]$data.GlobalInstallRoot) "Warn"
            } elseif (-not $check.Ok) {
                Write-Status ("Saved install location for all apps ({0}) is no longer allowed: {1}. Apps will use their default location. To choose another folder, use the Programs menu." -f [string]$data.GlobalInstallRoot, $check.Reason) "Warn"
            }
        }
        # Optional StrictHandle / WoW discovery overrides (any path the user trusts).
        $script:WowInstallRoots = [System.Collections.Generic.List[string]]::new()
        if ($data.WowInstallRoots) {
            foreach ($r in @($data.WowInstallRoots)) {
                $n = ConvertTo-BastionNormalizedPath -Raw ([string]$r)
                if ($n -and (Test-Path -LiteralPath $n -PathType Container) -and -not $script:WowInstallRoots.Contains($n)) {
                    [void]$script:WowInstallRoots.Add($n)
                }
            }
        }
        $script:StrictHandleExceptionPaths = [System.Collections.Generic.List[string]]::new()
        if ($data.StrictHandleExceptionPaths) {
            foreach ($e in @($data.StrictHandleExceptionPaths)) {
                $n = ConvertTo-BastionNormalizedPath -Raw ([string]$e)
                if ($n -and (Test-Path -LiteralPath $n -PathType Leaf) -and $n -match '\.exe$' -and -not $script:StrictHandleExceptionPaths.Contains($n)) {
                    [void]$script:StrictHandleExceptionPaths.Add($n)
                }
            }
        }
        $script:ConfigLoaded = $true
    } catch {
        Write-Log ("Config load failed: {0}" -f $_.Exception.Message) -Level Warning
    }
}

function Get-BastionUndoRuleKey {
    <#
    .SYNOPSIS
      Stable key for one recorded firewall rule: its unique Name, else its DisplayName.
    .RETURN
      Lower-case [string], or $null when the rule has neither.
    #>
    param($Rule)
    if ($null -eq $Rule) { return $null }
    $n = ""
    try { $n = [string]$Rule.Name } catch {}
    if (-not [string]::IsNullOrWhiteSpace($n)) { return ("name:" + $n.ToLowerInvariant()) }
    $d = ""
    try { $d = [string]$Rule.DisplayName } catch {}
    if (-not [string]::IsNullOrWhiteSpace($d)) { return ("display:" + $d.ToLowerInvariant()) }
    return $null
}

function Merge-BastionUndoServiceList {
    <#
    .SYNOPSIS
      Union of recorded service priors. The EARLIER record of a service always wins.
    .DESCRIPTION
      WHY: A second Apply finds services Bastion already disabled and records nothing
            for them (16.0.1 and earlier then dropped them from undo). Undo must give
            back the start type from before the first Bastion Apply.
      RETURN: [object[]] of @{ Name; Original }, earlier entries first.
    #>
    param($Earlier, $Later)
    $out = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($e in @(@($Earlier) + @($Later))) {
        if ($null -eq $e) { continue }
        $name = ""
        try { $name = [string]$e.Name } catch {}
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $k = $name.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $orig = $null
        try { $orig = $e.Original } catch {}
        [void]$out.Add([PSCustomObject]@{ Name = $name; Original = $orig })
    }
    return @($out)
}

function Merge-BastionUndoFirewallRecord {
    <#
    .SYNOPSIS
      Merge firewall undo: group list plus the exact inbound rules Bastion turned off.
    .DESCRIPTION
      WHAT: FirewallGroups is the union (earlier order first). FirewallRulePriors holds,
            per group, the rules Bastion disabled (each was enabled before). A group
            recorded by 16.0.1 or earlier has no per-rule entry: it stays that way, and
            Undo re-enables that whole group's inbound rules as 16.0.1 did, because the
            file cannot say which rules were off before.
      WHY: Earlier priors win. A later Apply that finds the rules already off must not
            wipe the record, and a rule that was off before the first Apply is never
            recorded, so Undo leaves it off.
      RETURN: Hashtable @{ FirewallGroups = [string[]]; FirewallRulePriors = [object[]] }.
    #>
    param($Existing, [hashtable]$Data)
    $groups = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    $records = @{}
    $legacy = @{}

    $earlierRecords = @{}
    if ($Existing) {
        foreach ($r in @($Existing.FirewallRulePriors)) {
            if ($r -and $r.Group) { $earlierRecords[([string]$r.Group).ToLowerInvariant()] = @($r.Rules) }
        }
        foreach ($g in @($Existing.FirewallGroups)) {
            if ([string]::IsNullOrWhiteSpace([string]$g)) { continue }
            $k = ([string]$g).ToLowerInvariant()
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            [void]$groups.Add([string]$g)
            if ($earlierRecords.ContainsKey($k)) {
                $records[$k] = [System.Collections.Generic.List[object]]::new()
                foreach ($rule in $earlierRecords[$k]) { if ($rule) { [void]$records[$k].Add($rule) } }
            } else {
                $legacy[$k] = $true
            }
        }
    }

    $laterHasRecords = $Data.ContainsKey("FirewallRulePriors")
    $laterRecords = @{}
    if ($laterHasRecords) {
        foreach ($r in @($Data["FirewallRulePriors"])) {
            if ($r -and $r.Group) { $laterRecords[([string]$r.Group).ToLowerInvariant()] = @($r.Rules) }
        }
    }
    foreach ($g in @($Data["FirewallGroups"])) {
        if ([string]::IsNullOrWhiteSpace([string]$g)) { continue }
        $k = ([string]$g).ToLowerInvariant()
        if (-not $seen.ContainsKey($k)) {
            $seen[$k] = $true
            [void]$groups.Add([string]$g)
            if ($laterHasRecords) { $records[$k] = [System.Collections.Generic.List[object]]::new() } else { $legacy[$k] = $true }
        }
        if ($legacy.ContainsKey($k) -or -not $records.ContainsKey($k)) { continue }
        $have = @{}
        foreach ($rule in $records[$k]) { $rk = Get-BastionUndoRuleKey -Rule $rule; if ($rk) { $have[$rk] = $true } }
        if ($laterRecords.ContainsKey($k)) {
            foreach ($rule in $laterRecords[$k]) {
                $rk = Get-BastionUndoRuleKey -Rule $rule
                if (-not $rk -or $have.ContainsKey($rk)) { continue }
                $have[$rk] = $true
                [void]$records[$k].Add($rule)
            }
        }
    }

    $priors = [System.Collections.Generic.List[object]]::new()
    foreach ($g in $groups) {
        $k = $g.ToLowerInvariant()
        if ($records.ContainsKey($k)) {
            [void]$priors.Add([PSCustomObject]@{ Group = $g; Rules = @($records[$k]) })
        }
    }
    return @{ FirewallGroups = @($groups); FirewallRulePriors = @($priors) }
}

function Merge-BastionDnsSnapshot {
    <#
    .SYNOPSIS
      Merge two DNS snapshots. Each adapter keeps its EARLIEST captured servers.
    .DESCRIPTION
      WHY: A second Apply with another provider captured Bastion's own DNS as the
            "prior" and replaced the real one (16.0.1 and earlier). Adapters first seen
            later (for example a new network card) are added.
      KEY: InterfaceGuid when both rows have one; when either row has no GUID (an older
            capture), the adapter Name (case-insensitive), so one adapter is never listed twice.
            Two different GUIDs with the same name (a replaced network card) stay two rows.
      RETURN: Ordered snapshot (Version 2) with the earlier CapturedAt.
    #>
    param($Earlier, $Later)
    $rows = [System.Collections.Generic.List[object]]::new()
    $seenGuid = @{}
    $seenName = @{}
    $nameWithoutGuid = @{}
    foreach ($snap in @($Earlier, $Later)) {
        if ($null -eq $snap) { continue }
        foreach ($row in @($snap.Adapters)) {
            if ($null -eq $row) { continue }
            $guid = ""
            $name = ""
            try { $guid = ([string]$row.InterfaceGuid).ToLowerInvariant() } catch {}
            try { $name = ([string]$row.Name).ToLowerInvariant() } catch {}
            if ($guid -and $seenGuid.ContainsKey($guid)) { continue }
            if ($name -and $seenName.ContainsKey($name) -and (-not $guid -or $nameWithoutGuid.ContainsKey($name))) { continue }
            if ($guid) { $seenGuid[$guid] = $true } elseif ($name) { $nameWithoutGuid[$name] = $true }
            if ($name) { $seenName[$name] = $true }
            [void]$rows.Add($row)
        }
    }
    $captured = $null
    try { if ($Earlier) { $captured = $Earlier.CapturedAt } } catch {}
    if (-not $captured) { try { $captured = $Later.CapturedAt } catch {} }
    return [ordered]@{ CapturedAt = $captured; Version = 2; Adapters = @($rows) }
}

function Merge-BastionFirewallProfilePriors {
    <#
    .SYNOPSIS
      Union of recorded firewall profile settings (Domain, Private, Public). EARLIER wins.
    .DESCRIPTION
      WHY: Apply sets every profile to on, block inbound, allow outbound. Undo puts back the
            values from before the first Bastion Apply; a later Apply sees Bastion's own values.
      RETURN: [object[]] of @{ Name; Enabled; DefaultInboundAction; DefaultOutboundAction }.
    #>
    param($Earlier, $Later)
    $out = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($p in @(@($Earlier) + @($Later))) {
        if ($null -eq $p) { continue }
        $name = ""
        try { $name = [string]$p.Name } catch {}
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $k = $name.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        [void]$out.Add([PSCustomObject]@{
            Name = $name; Enabled = [string]$p.Enabled
            DefaultInboundAction = [string]$p.DefaultInboundAction; DefaultOutboundAction = [string]$p.DefaultOutboundAction
        })
    }
    return @($out)
}

function Save-UndoData($Data) {
    <#
    .SYNOPSIS
      Write Bastion-LastApply.json after a real Apply, with DPAPI for secrets.
    .DESCRIPTION
      WHAT: Expects a hashtable. MERGES with the existing undo file: services,
            firewall groups and rules, the DNS snapshot (per adapter) and the RDP host
            prior from an earlier Apply always win over this Apply's captures, which
            only add what is new. Converts DnsSnapshot and RdpHostPrior to protected
            blobs, removes plaintext keys, then writes it with Write-BastionRecordFileAtomic
            (temporary file, locked down, swapped in), so a failed save keeps the earlier record.
      WHY: Undo must restore the state from BEFORE the first Bastion Apply. 16.0.1 and
            earlier overwrote services, firewall groups, the RDP prior (with the
            hardened state) and the DNS snapshot on every Apply.
      COMPAT: Reads files from 16.0 and 16.0.1 (no FirewallRulePriors; those groups stay
            whole-group records) and legacy plaintext RdpHostPrior (re-saved as DPAPI).
      SIDE EFFECTS: Overwrites undo file. Never invents file without caller Apply.
      SECURITY: Plaintext DNS/RDP priors never written. An earlier blob this Windows
            user cannot decrypt is kept as it is, never replaced by a later capture
            (another administrator may still restore it); no plaintext fallback.
    #>
    if (-not (Ensure-BastionPaths)) { return }
    $hadRecord = $false
    try {
        if ($Data -isnot [hashtable]) {
            Write-Log "Save-UndoData expected hashtable" -Level Warning
            return
        }

        # An undo file that exists but cannot be read is never treated as "no record": move it
        # aside first (support may recover it), or leave it untouched and save nothing. Apply
        # normally did this already, before its YES prompt (Test-BastionApplyUndoReady).
        $existing = $null
        $undoState = Read-BastionUndoRecordState
        if ($undoState.State -eq "Ok") {
            $existing = $undoState.Data
        } elseif ($undoState.State -in @("Unreadable", "Untrusted")) {
            $problem = Get-BastionRecordProblemText -FileState $undoState
            $aside = Backup-BastionUnreadableFile -Path $script:undoFile -Tag $(if ($undoState.State -eq "Untrusted") { "untrusted" } else { "unreadable" })
            if (-not $aside) {
                Write-Status ("Bastion's earlier undo record ({0}) {1}, and it could not be moved aside, so it was left as it is. The undo record for this Apply was NOT saved: Undo cannot reverse this Apply. Use System Restore to go back if you need to." -f $script:undoFile, $problem) "Failed"
                return
            }
            Write-Status ("Bastion's earlier undo record {0}. It was moved to {1} for support. The new undo record covers this Apply only; for settings from before earlier Applies, use System Restore." -f $problem, (Split-Path -Leaf $aside)) "Warn"
        }

        # Firewall profiles (on / default inbound / default outbound): earlier values win.
        $earlierProfiles = $null
        if ($existing) { try { $earlierProfiles = $existing.FirewallProfilePriors } catch {} }
        $mergedProfiles = @(Merge-BastionFirewallProfilePriors -Earlier $earlierProfiles -Later $Data["FirewallProfilePriors"])
        if ($mergedProfiles.Count -gt 0) { $Data["FirewallProfilePriors"] = $mergedProfiles } else { [void]$Data.Remove("FirewallProfilePriors") }

        # Services and firewall: earlier priors win, later Applies only add.
        $Data["DisabledServices"] = @(Merge-BastionUndoServiceList -Earlier $(if ($existing) { $existing.DisabledServices } else { $null }) -Later $Data["DisabledServices"])
        $fw = Merge-BastionUndoFirewallRecord -Existing $existing -Data $Data
        $Data["FirewallGroups"] = @($fw.FirewallGroups)
        $Data["FirewallRulePriors"] = @($fw.FirewallRulePriors)

        # DNS: never write plaintext; merge under the earlier snapshot (earlier adapters win).
        $wroteNewDns = $false
        if ($Data.ContainsKey("DnsSnapshot") -and $Data["DnsSnapshot"]) {
            $snap = $Data["DnsSnapshot"]
            $keepEarlierBlob = $false
            if ($existing -and $existing.DnsSnapshotProtected) {
                $earlierSnap = Get-BastionDnsSnapshotFromUndo -UndoData $existing
                if ($earlierSnap) {
                    $snap = Merge-BastionDnsSnapshot -Earlier $earlierSnap -Later $snap
                } else {
                    $keepEarlierBlob = $true
                    Write-Log "The earlier DNS record was kept as it is (not replaced), so Undo can still use it from the Windows account that ran the first Apply." -Level Warning
                }
            }
            if (-not $keepEarlierBlob) {
                $snapJson = ($snap | ConvertTo-Json -Depth 8 -Compress)
                $blob = Protect-BastionBlob -PlainText $snapJson
                if ($blob) {
                    $Data["DnsSnapshotProtected"] = $blob
                    $Data["HasDnsSnapshot"] = $true
                    $wroteNewDns = $true
                } else {
                    Write-Log "DNS snapshot encryption failed; will try preserve prior blob" -Level Warning
                    $Data["HasDnsSnapshot"] = $false
                }
            }
            [void]$Data.Remove("DnsSnapshot")
        }

        # RDP host: the prior from before the FIRST RdpHostLock wins (a later Apply sees the
        # hardened state). Legacy plaintext priors are re-saved DPAPI-only.
        $wroteNewRdp = $false
        if ($Data.ContainsKey("RdpHostPrior") -and $Data["RdpHostPrior"]) {
            $prior = $Data["RdpHostPrior"]
            $keepEarlierBlob = $false
            if ($existing -and ($existing.RdpHostPriorProtected -or $existing.RdpHostPrior)) {
                $earlierPrior = Get-BastionRdpHostPriorFromUndo -UndoData $existing
                if ($earlierPrior) {
                    $prior = $earlierPrior
                } elseif ($existing.RdpHostPriorProtected) {
                    $keepEarlierBlob = $true
                    Write-Log "The earlier Remote Desktop record was kept as it is (not replaced), so Undo can still use it from the Windows account that ran the first Apply." -Level Warning
                }
            }
            if (-not $keepEarlierBlob) {
                $priorJson = ($prior | ConvertTo-Json -Depth 6 -Compress)
                $priorBlob = Protect-BastionBlob -PlainText $priorJson
                if ($priorBlob) {
                    $Data["RdpHostPriorProtected"] = $priorBlob
                    $wroteNewRdp = $true
                } else {
                    Write-Log "RDP host prior encryption failed; will try preserve prior blob" -Level Warning
                    $Data["RdpHostLocked"] = $false
                }
            }
            [void]$Data.Remove("RdpHostPrior")
        }

        # Critical: do not wipe DNS/RDP secrets on later Applies that did not re-capture them
        # (e.g. DNS already matched provider, or RdpHostLock off this run).
        if ($existing) {
            $hasNewDnsBlob = $wroteNewDns -or (
                $Data.ContainsKey("DnsSnapshotProtected") -and $Data["DnsSnapshotProtected"]
            )
            if (-not $hasNewDnsBlob -and $existing.DnsSnapshotProtected) {
                $Data["DnsSnapshotProtected"] = [string]$existing.DnsSnapshotProtected
                $Data["HasDnsSnapshot"] = $true
                Write-Log "Preserved existing DNS snapshot blob across Apply (no new capture this run)" -NoConsole
            }
            $hasNewRdpBlob = $wroteNewRdp -or (
                $Data.ContainsKey("RdpHostPriorProtected") -and $Data["RdpHostPriorProtected"]
            )
            if (-not $hasNewRdpBlob -and $existing.RdpHostPriorProtected) {
                $Data["RdpHostPriorProtected"] = [string]$existing.RdpHostPriorProtected
                $Data["RdpHostLocked"] = $true
                Write-Log "Preserved existing RDP host prior blob across Apply" -NoConsole
            } elseif (-not $hasNewRdpBlob -and $existing.RdpHostPrior) {
                # Legacy plaintext prior from an intermediate build: keep it, DPAPI-only.
                $legacyBlob = Protect-BastionBlob -PlainText ($existing.RdpHostPrior | ConvertTo-Json -Depth 6 -Compress)
                if ($legacyBlob) {
                    $Data["RdpHostPriorProtected"] = $legacyBlob
                    $Data["RdpHostLocked"] = $true
                }
            }
        }

        if (-not $Data.ContainsKey("HasDnsSnapshot")) {
            $Data["HasDnsSnapshot"] = [bool]($Data["DnsSnapshotProtected"])
        }

        # Which Windows account can read each DPAPI part (named in messages; nothing else stored).
        # A part carried over unchanged from the earlier record keeps the earlier part's account
        # ("" when a 16.0 or 16.0.1 record did not say); a part written now is this account's.
        # ApplyAccount is the account that wrote this record (review 2, S6).
        $me = Get-BastionCurrentAccountName
        $Data["ApplyAccount"] = $me
        foreach ($part in @(
                @{ Name = "Dns"; Blob = "DnsSnapshotProtected"; Wrote = $wroteNewDns },
                @{ Name = "Rdp"; Blob = "RdpHostPriorProtected"; Wrote = $wroteNewRdp })) {
            $key = "{0}Account" -f $part.Name
            if (-not $Data[$part.Blob]) { [void]$Data.Remove($key); continue }
            $carriedPart = $existing -and -not $part.Wrote -and [string]$existing.($part.Blob) -and ($Data[$part.Blob] -eq [string]$existing.($part.Blob))
            if ($carriedPart) {
                $Data[$key] = Get-BastionUndoPartAccount -UndoData $existing -Part $part.Name
            } else {
                $Data[$key] = $me
            }
        }

        $hadRecord = Test-Path -LiteralPath $script:undoFile
        Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($Data | ConvertTo-Json -Depth 10)
    } catch {
        $kept = ""
        if ($hadRecord) { $kept = " The earlier undo record was kept as it was." }
        Write-Status ("Bastion could not save the undo record for this Apply ({0}).{1} The changes from this Apply stay in place, but Undo may not reverse them. Use System Restore to go back if you need to." -f $_.Exception.Message, $kept) "Failed"
    }
}

function Get-BastionDnsSnapshotPreviewText {
    <#
    .SYNOPSIS
      Human-readable one-line preview of adapters in the encrypted DNS snapshot.
    .DESCRIPTION
      WHAT: Decrypts via Get-BastionDnsSnapshotFromUndo; formats Name=servers or DHCP.
      WHY: Recovery Network option 4 shows what will be restored before YES.
      RETURN: [string] summary, or unavailable/empty messages.
    #>
    param($UndoData)
    $snap = Get-BastionDnsSnapshotFromUndo -UndoData $UndoData
    if (-not $snap) { return "unavailable (cannot decrypt or missing)" }
    $parts = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($row in @($snap.Adapters)) {
            $name = [string]$row.Name
            $wasEmpty = $false
            try { $wasEmpty = [bool]$row.WasEmpty } catch {}
            $servers = @()
            try {
                if ($row.Servers -is [string]) { $servers = @([string]$row.Servers) }
                else { $servers = @($row.Servers | ForEach-Object { [string]$_ } | Where-Object { $_ }) }
            } catch {}
            if ($wasEmpty -or $servers.Count -eq 0) {
                [void]$parts.Add(("{0}=DHCP/auto" -f $name))
            } else {
                [void]$parts.Add(("{0}={1}" -f $name, ($servers -join "/")))
            }
        }
    } catch {}
    if ($parts.Count -eq 0) { return "empty snapshot" }
    return ($parts -join "; ")
}

function Get-BastionRdpHostPriorFromUndo {
    <#
    .SYNOPSIS
      Decrypt RDP host prior from undo, with legacy plaintext fallback.
    .DESCRIPTION
      WHAT: Prefers RdpHostPriorProtected; else returns legacy RdpHostPrior object.
      WHY: Intermediate builds may have stored prior in plaintext.
      RETURN: Prior object/JSON object, or $null with Warn on decrypt failure.
    #>
    param($UndoData)
    if ($null -eq $UndoData) { return $null }
    try {
        if ($UndoData.RdpHostPriorProtected) {
            $plain = Unprotect-BastionBlob -Base64 ([string]$UndoData.RdpHostPriorProtected)
            if ($plain) { return (Test-BastionRdpPriorValues -Prior ($plain | ConvertFrom-Json)) }
            Write-BastionUndoReadWarning -Blob ([string]$UndoData.RdpHostPriorProtected) -Text (Get-BastionUndoReadFailureText -UndoData $UndoData -What "Remote Desktop settings" -Fallback "use Recovery (main menu 9) > Network > Remote access." -Part Rdp)
            return $null
        }
        # Legacy / intermediate builds may have stored prior in plaintext.
        if ($UndoData.RdpHostPrior) { return (Test-BastionRdpPriorValues -Prior $UndoData.RdpHostPrior) }
    } catch {}
    return $null
}

function Test-BastionRdpPriorValues {
    <#
    .SYNOPSIS
      Return the Remote Desktop prior only when fDenyTSConnections is 0, 1 or empty (Windows did
      not say) and the start type is one Bastion records (Automatic, AutomaticDelayedStart,
      Manual, Disabled, "Not found" or empty).
    .RETURN
      The prior object, or $null (shown once) when a value is not one Bastion writes.
    #>
    param($Prior)
    if ($null -eq $Prior) { return $null }
    $deny = ""; $st = ""
    try { $deny = [string]$Prior.fDenyTSConnections } catch {}
    try { $st = [string]$Prior.ServiceStartType } catch {}
    if ($deny -notin @("0", "1", "") -or ($st -and $st -notin @("Automatic", "AutomaticDelayedStart", "Manual", "Disabled", "Not found"))) {
        Write-BastionRecordValueWarning -What ("Remote Desktop settings (fDenyTSConnections '{0}', start type '{1}')" -f $deny, $st)
        return $null
    }
    return $Prior
}

function Get-BastionJsonFileState {
    <#
    .SYNOPSIS
      Tell a missing JSON record file apart from one that exists but cannot be read.
    .DESCRIPTION
      WHAT: Checks who owns the file first (Test-BastionRecordFileTrusted), then reads and
            parses it. State is Missing (no file), Ok (a JSON object), Untrusted (another
            account owns it or can change it; the content is not read) or Unreadable (cannot
            be opened, empty, broken JSON, or not a JSON object).
      WHY: Undo files must never be treated as "no record" when one exists: saving over a
            damaged file would destroy the only copy, and Undo must not act on it. A file a
            standard account could have written must never be acted on (16.0.2).
      RETURN: PSCustomObject @{ State; Data; Detail }. Never throws.
    #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [PSCustomObject]@{ State = "Missing"; Data = $null; Detail = $null }
    }
    $trust = Test-BastionRecordFileTrusted -Path $Path
    if (-not $trust.Ok) {
        return [PSCustomObject]@{ State = "Untrusted"; Data = $null; Detail = [string]$trust.Reason }
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace([string]$raw)) { throw "the file is empty" }
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($obj -isnot [System.Management.Automation.PSCustomObject]) { throw "the file does not hold a Bastion record" }
        return [PSCustomObject]@{ State = "Ok"; Data = $obj; Detail = $null }
    } catch {
        return [PSCustomObject]@{ State = "Unreadable"; Data = $null; Detail = [string]$_.Exception.Message }
    }
}

function Get-BastionRecordProblemText {
    <#
    .SYNOPSIS
      Plain words for why a record file was not used: "could not be read (...)" for a damaged
      file, "is not trusted: ... ." for one another account owns or can change.
    #>
    param([Parameter(Mandatory)]$FileState)
    if ([string]$FileState.State -eq "Untrusted") {
        return ("is not trusted, because {0}. Another Windows account may have written it, so Bastion does not use it" -f $FileState.Detail)
    }
    return ("could not be read ({0})" -f $FileState.Detail)
}

function Backup-BastionUnreadableFile {
    <#
    .SYNOPSIS
      Move a record file Bastion cannot read (or does not trust) aside, next to it, so a new
      record can start.
    .DESCRIPTION
      WHAT: Renames <name>.json to <name>.<Tag>-<yyyyMMdd-HHmmss>.json in the same folder
            (Tag "unreadable" or "untrusted") and restricts it to SYSTEM + Administrators.
            A rename is one step: the file is never half-copied, and the original name is
            free only when it worked.
      WHY: The file may still help support recover settings. Bastion never deletes it.
      RETURN: Full path of the moved file, or $null if it could not be moved (the original is
            then untouched and the caller must not write a new record over it).
    #>
    param([Parameter(Mandatory)][string]$Path, [ValidateSet("unreadable", "untrusted")][string]$Tag = "unreadable")
    try {
        $dir = Split-Path -Parent $Path
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($Path)
        $ext = [System.IO.Path]::GetExtension($Path)
        $dest = Join-Path $dir ("{0}.{1}-{2}{3}" -f $stem, $Tag, (Get-Date -Format "yyyyMMdd-HHmmss"), $ext)
        $n = 1
        while (Test-Path -LiteralPath $dest) {
            $n++
            $dest = Join-Path $dir ("{0}.{1}-{2}-{3}{4}" -f $stem, $Tag, (Get-Date -Format "yyyyMMdd-HHmmss"), $n, $ext)
        }
        Move-Item -LiteralPath $Path -Destination $dest -ErrorAction Stop
        Set-BastionSensitiveFileAcl -Path $dest
        return $dest
    } catch {
        Write-Log ("Could not move unreadable file {0} aside: {1}" -f $Path, $_.Exception.Message) -Level Warning -NoConsole
        return $null
    }
}

function Read-BastionUndoData {
    <#
    .SYNOPSIS
      Load Bastion-LastApply.json as a PSCustomObject, or $null if missing/bad.
    .DESCRIPTION
      WHAT: Get-BastionJsonFileState on the undo file. Does not decrypt nested blobs.
      WHY: Undo, Get-LastApplyInfo, and Recovery all share one read path. Callers that
            must tell "missing" from "unreadable" use Get-BastionJsonFileState.
      RETURN: Object or $null (never throws). Values are checked (Read-BastionUndoRecordState).
    #>
    return (Read-BastionUndoRecordState).Data
}

# Value warnings already shown this session (Apply reads the record several times).
$script:BastionRecordValueWarned = @{}

function Write-BastionRecordValueWarning {
    <#
    .SYNOPSIS
      Say once per session that part of a record was not used because a value is not one
      Bastion writes. Repeats go to the log only.
    #>
    param([Parameter(Mandatory)][string]$What, [string]$Record = "undo record")
    if ($null -eq $script:BastionRecordValueWarned) { $script:BastionRecordValueWarned = @{} }
    $text = ("Bastion did not use part of its {0}: {1}. It holds a value Bastion never writes, so that part is skipped and nothing is changed for it. The rest of the record is used." -f $Record, $What)
    if ($script:BastionRecordValueWarned.ContainsKey($text)) {
        Write-Log $text -Level Warning -NoConsole
        return
    }
    $script:BastionRecordValueWarned[$text] = $true
    Write-Status $text "Warn"
}

function Test-BastionIpAddressText {
    <#
    .SYNOPSIS
      True for a plain IPv4 (four numbers 0-255) or IPv6 address, nothing else.
    .DESCRIPTION
      WHY: [IPAddress]::TryParse alone also accepts "1" (0.0.0.1) and other short forms.
    #>
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    $t = $Text.Trim()
    $ip = $null
    if ($t -match '^\d{1,3}(\.\d{1,3}){3}$') {
        foreach ($part in $t.Split('.')) { if ([int]$part -gt 255) { return $false } }
        return [System.Net.IPAddress]::TryParse($t, [ref]$ip)
    }
    if ($t -match '^[0-9A-Fa-f:.]+$' -and $t.Contains(':')) {
        return [System.Net.IPAddress]::TryParse($t, [ref]$ip)
    }
    return $false
}

function Test-BastionDohTemplateText {
    <#
    .SYNOPSIS
      True for a DNS-over-HTTPS template Windows could have had: an absolute https address
      with no user name, spaces, quotes or control characters (an optional {?dns} at the end).
    #>
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    $t = $Text.Trim()
    if ($t.EndsWith('{?dns}')) { $t = $t.Substring(0, $t.Length - 6) }
    if ($t -match '[\s\x00-\x1F\x7F"<>^`{|}\\]') { return $false }
    $uri = $null
    if (-not [System.Uri]::TryCreate($t, [System.UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -ne [System.Uri]::UriSchemeHttps) { return $false }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { return $false }
    return $true
}

function Get-BastionKnownUndoServiceNames {
    <#
    .SYNOPSIS
      Service names Apply may record (HighRiskServices and XboxGaming lists), lower case.
    #>
    $names = @{}
    foreach ($n in @($script:HighRiskServiceList) + @($script:XboxServiceList)) { if ($n) { $names[([string]$n).ToLowerInvariant()] = $true } }
    return $names
}

function Repair-BastionUndoRecordValues {
    <#
    .SYNOPSIS
      Drop every part of a parsed undo record whose values Bastion would never write.
    .DESCRIPTION
      WHAT: Services: name from Bastion's own lists, start type Automatic, AutomaticDelayedStart,
            Manual, Disabled, Boot, System or empty. Firewall groups and per-group rule records:
            group names from $script:FirewallGroups only. Firewall profiles: name Domain, Private
            or Public; Enabled True, False or NotConfigured; default inbound and outbound Block,
            Allow or NotConfigured. DNS and Remote Desktop are encrypted: they are checked when
            they are opened (Get-BastionDnsSnapshotFromUndo, Get-BastionRdpHostPriorFromUndo).
      WHY: Defence in depth behind Test-BastionRecordFileTrusted: Undo hands these values to
            Set-Service and Set-NetFirewallProfile.
      RETURN: The same object, with invalid entries removed. Each removal is shown once.
    #>
    param($UndoData)
    if ($null -eq $UndoData) { return $null }
    $known = Get-BastionKnownUndoServiceNames
    if ($UndoData.PSObject.Properties["DisabledServices"]) {
        $keep = [System.Collections.Generic.List[object]]::new()
        foreach ($e in @($UndoData.DisabledServices)) {
            if ($null -eq $e) { continue }
            $n = ""; $o = ""
            try { $n = [string]$e.Name } catch {}
            try { $o = [string]$e.Original } catch {}
            if (-not $known.ContainsKey($n.ToLowerInvariant())) { Write-BastionRecordValueWarning -What ("service '{0}'" -f $n); continue }
            if ($o -and $o -notin @("Automatic", "AutomaticDelayedStart", "Manual", "Disabled", "Boot", "System")) { Write-BastionRecordValueWarning -What ("service {0} start type '{1}'" -f $n, $o); continue }
            [void]$keep.Add($e)
        }
        $UndoData.DisabledServices = @($keep)
    }
    $groupOk = @{}
    foreach ($g in @($script:FirewallGroups)) { $groupOk[([string]$g).ToLowerInvariant()] = $true }
    if ($UndoData.PSObject.Properties["FirewallGroups"]) {
        $keep = [System.Collections.Generic.List[object]]::new()
        foreach ($g in @($UndoData.FirewallGroups)) {
            if ([string]::IsNullOrWhiteSpace([string]$g)) { continue }
            if (-not $groupOk.ContainsKey(([string]$g).ToLowerInvariant())) { Write-BastionRecordValueWarning -What ("firewall group '{0}'" -f $g); continue }
            [void]$keep.Add([string]$g)
        }
        $UndoData.FirewallGroups = @($keep)
    }
    if ($UndoData.PSObject.Properties["FirewallRulePriors"]) {
        $keep = [System.Collections.Generic.List[object]]::new()
        foreach ($r in @($UndoData.FirewallRulePriors)) {
            if ($null -eq $r) { continue }
            $g = ""
            try { $g = [string]$r.Group } catch {}
            if (-not $groupOk.ContainsKey($g.ToLowerInvariant())) { continue }
            [void]$keep.Add($r)
        }
        $UndoData.FirewallRulePriors = @($keep)
    }
    if ($UndoData.PSObject.Properties["FirewallProfilePriors"]) {
        $keep = [System.Collections.Generic.List[object]]::new()
        foreach ($p in @($UndoData.FirewallProfilePriors)) {
            if ($null -eq $p) { continue }
            $n = ""; $en = ""; $in = ""; $out = ""
            try { $n = [string]$p.Name; $en = [string]$p.Enabled; $in = [string]$p.DefaultInboundAction; $out = [string]$p.DefaultOutboundAction } catch {}
            $ok = ($n -in @("Domain", "Private", "Public")) -and ($en -in @("True", "False", "NotConfigured")) -and
                ($in -in @("Block", "Allow", "NotConfigured")) -and ($out -in @("Block", "Allow", "NotConfigured"))
            if (-not $ok) { Write-BastionRecordValueWarning -What ("firewall profile '{0}' (on: '{1}', inbound: '{2}', outbound: '{3}')" -f $n, $en, $in, $out); continue }
            [void]$keep.Add($p)
        }
        $UndoData.FirewallProfilePriors = @($keep)
    }
    return $UndoData
}

function Read-BastionUndoRecordState {
    <#
    .SYNOPSIS
      Get-BastionJsonFileState for Bastion-LastApply.json, with every value checked.
    .RETURN
      Same shape as Get-BastionJsonFileState; when State is Ok, Data went through
      Repair-BastionUndoRecordValues.
    #>
    $st = Get-BastionJsonFileState -Path $script:undoFile
    if ($st.State -eq "Ok") { $st.Data = Repair-BastionUndoRecordValues -UndoData $st.Data }
    return $st
}

function Repair-BastionDnsSnapshotValues {
    <#
    .SYNOPSIS
      Drop DNS snapshot rows or DNS-over-HTTPS entries Bastion would never write.
    .DESCRIPTION
      WHAT: A row is kept only when every server is a plain IP address. A DoH entry is kept
            only when its server is an IP address, its template is an https address
            (Test-BastionDohTemplateText) and its flags are a small number.
      RETURN: The snapshot with invalid parts removed (each removal shown once), or $null.
    #>
    param($Snapshot)
    if ($null -eq $Snapshot) { return $null }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @($Snapshot.Adapters)) {
        if ($null -eq $row) { continue }
        $name = ""
        try { $name = [string]$row.Name } catch {}
        $servers = @()
        try {
            if ($null -eq $row.Servers) { $servers = @() }
            elseif ($row.Servers -is [string]) { $servers = @([string]$row.Servers) }
            else { $servers = @($row.Servers | ForEach-Object { [string]$_ } | Where-Object { $_ }) }
        } catch { $servers = @() }
        # Name and InterfaceGuid only pick the live adapter; Windows gets the live adapter's own
        # index and GUID, never the recorded ones. The servers are what Windows is given.
        $bad = @($servers | Where-Object { -not (Test-BastionIpAddressText -Text $_) })
        if ($bad.Count -gt 0) {
            Write-BastionRecordValueWarning -What ("DNS for adapter '{0}'" -f $name)
            continue
        }
        $doh = [System.Collections.Generic.List[object]]::new()
        $dohRemoved = $false
        foreach ($e in @($row.DohEntries)) {
            if ($null -eq $e) { continue }
            $srv = ""; $tpl = ""; $flags = ""
            try { $srv = [string]$e.Server; $tpl = [string]$e.DohTemplate; $flags = [string]$e.DohFlags } catch {}
            $tplOk = Test-BastionDohTemplateText -Text $tpl
            $flagsOk = [string]::IsNullOrWhiteSpace($flags) -or ($flags -match '^\d{1,3}$')
            if ((Test-BastionIpAddressText -Text $srv) -and $tplOk -and $flagsOk) { [void]$doh.Add($e) } else { $dohRemoved = $true }
        }
        if ($dohRemoved) { Write-BastionRecordValueWarning -What ("encrypted DNS (DNS-over-HTTPS) for adapter '{0}'" -f $name) }
        if ($row.PSObject.Properties["DohEntries"]) { $row.DohEntries = @($doh) }
        [void]$rows.Add($row)
    }
    $Snapshot.Adapters = @($rows)
    return $Snapshot
}

function Get-BastionRetiredRecordPath {
    <#
    .SYNOPSIS
      Free path <stem>.undone-<yyyyMMdd-HHmmss>[-N].json next to a record file.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $dir = Split-Path -Parent $Path
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    $ext = [System.IO.Path]::GetExtension($Path)
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $dest = Join-Path $dir ("{0}.undone-{1}{2}" -f $stem, $stamp, $ext)
    $n = 1
    while (Test-Path -LiteralPath $dest) {
        $n++
        $dest = Join-Path $dir ("{0}.undone-{1}-{2}{3}" -f $stem, $stamp, $n, $ext)
    }
    return $dest
}

function Complete-BastionUndoRecord {
    <#
    .SYNOPSIS
      After Undo: retire Bastion-LastApply.json, keeping only what Undo could not restore.
    .DESCRIPTION
      WHAT: Renames the record to Bastion-LastApply.undone-<time>.json (locked down) so it
            stays for support. If $Remaining holds parts Undo could not restore (services,
            firewall groups and rules, profiles, DNS or Remote Desktop blobs), a new record
            with only those parts is written, so Undo can try them again (for example from the
            Windows account that can read them).
      WHY: Merging keeps the EARLIEST prior. A record kept after Undo would make a later
            Apply and Undo bring back settings from before the FIRST Apply, undoing changes the
            owner made after that Undo (16.0.2 review).
      FAILURE: If the rename fails, the record is rewritten with only $Remaining (or emptied),
            so old priors never survive. If that fails too, the result is not Ok and the
            message says to move the file away before the next Apply.
      RETURN: @{ Ok = [bool]; Retired = path or $null }.
    #>
    param([hashtable]$Remaining)
    $has = $false
    if ($Remaining) {
        foreach ($k in @("DisabledServices", "FirewallGroups", "FirewallProfilePriors")) {
            if (@($Remaining[$k] | Where-Object { $_ }).Count -gt 0) { $has = $true }
        }
        if ($Remaining["DnsSnapshotProtected"] -or $Remaining["RdpHostPriorProtected"]) { $has = $true }
    }
    $rec = $null
    if ($has) {
        $rec = [ordered]@{
            Timestamp = $(if ($Remaining["Timestamp"]) { $Remaining["Timestamp"] } else { Get-Date -Format "yyyy-MM-dd HH:mm" })
            ScriptVersion = $script:Config.ScriptVersion
            SectionsRun = @()
            PartialUndoAt = (Get-Date -Format "yyyy-MM-dd HH:mm")
            DisabledServices = @($Remaining["DisabledServices"] | Where-Object { $_ })
            FirewallGroups = @($Remaining["FirewallGroups"] | Where-Object { $_ })
            FirewallRulePriors = @($Remaining["FirewallRulePriors"] | Where-Object { $_ })
            ProgramsInstalledList = @()
            HasDnsSnapshot = [bool]$Remaining["DnsSnapshotProtected"]
            RdpHostLocked = [bool]$Remaining["RdpHostPriorProtected"]
            ApplyAccount = $(if ($Remaining["ApplyAccount"]) { [string]$Remaining["ApplyAccount"] } else { Get-BastionCurrentAccountName })
        }
        if (@($Remaining["FirewallProfilePriors"] | Where-Object { $_ }).Count -gt 0) { $rec.FirewallProfilePriors = @($Remaining["FirewallProfilePriors"] | Where-Object { $_ }) }
        # Each kept protected part keeps the account that can read it ("" when the record did not say).
        if ($Remaining["DnsSnapshotProtected"]) {
            $rec.DnsSnapshotProtected = [string]$Remaining["DnsSnapshotProtected"]
            $rec.DnsAccount = Get-BastionUndoPartAccount -UndoData $Remaining -Part Dns
        }
        if ($Remaining["RdpHostPriorProtected"]) {
            $rec.RdpHostPriorProtected = [string]$Remaining["RdpHostPriorProtected"]
            $rec.RdpAccount = Get-BastionUndoPartAccount -UndoData $Remaining -Part Rdp
        }
    }
    $retired = $null
    if (Test-Path -LiteralPath $script:undoFile) {
        try {
            $dest = Get-BastionRetiredRecordPath -Path $script:undoFile
            Move-Item -LiteralPath $script:undoFile -Destination $dest -ErrorAction Stop
            Set-BastionSensitiveFileAcl -Path $dest
            $retired = $dest
            Write-Log ("Undo record retired to {0}" -f $dest) -NoConsole
        } catch {
            Write-Log ("Could not rename the undo record after Undo: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        }
    }
    if (-not $retired -and -not $rec) {
        # Rename failed: never leave restored priors behind. An empty record has nothing to undo.
        $rec = [ordered]@{ Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm"); ScriptVersion = $script:Config.ScriptVersion
            SectionsRun = @(); DisabledServices = @(); FirewallGroups = @(); FirewallRulePriors = @(); ProgramsInstalledList = @()
            HasDnsSnapshot = $false; RdpHostLocked = $false; PartialUndoAt = (Get-Date -Format "yyyy-MM-dd HH:mm") }
    }
    if ($rec) {
        try {
            Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($rec | ConvertTo-Json -Depth 10)
        } catch {
            Write-Status ("Bastion could not update its undo record after Undo ({0}). Before your next Apply, move the file {1} out of that folder (for example to your Desktop), or the next Undo may bring back settings from before this Undo." -f $_.Exception.Message, $script:undoFile) "Failed"
            return @{ Ok = $false; Retired = $retired }
        }
    }
    return @{ Ok = $true; Retired = $retired }
}

function Complete-BastionUndoRecordDnsPart {
    <#
    .SYNOPSIS
      After Recovery > Network "Restore prior DNS now": take the restored DNS out of the undo record.
    .DESCRIPTION
      WHAT: Same rule as Complete-BastionUndoRecord, for the DNS part only (16.0.2 review 2, S2).
            Every adapter restored -> the DNS snapshot is removed from the record. Some failed ->
            the record keeps only those adapters (DPAPI, this account). The rest of the record
            (services, firewall, Remote Desktop) is kept as it is. A copy of the record from
            before is kept as Bastion-LastApply.undone-<time>.json for support.
      WHY: A DNS snapshot left in the record after it was restored made the next Undo set
            those old servers again, undoing DNS changes the owner made since.
      FAILURE: The record is left as it was and the message says to move it before the next
            Apply. A record Bastion cannot read or does not trust is not touched.
      RETURN: @{ Ok = [bool] }.
    #>
    param([Parameter(Mandatory)]$Result)
    $st = Read-BastionUndoRecordState
    if ($st.State -ne "Ok" -or $null -eq $st.Data) { return @{ Ok = $true } }
    $rec = [ordered]@{}
    foreach ($p in $st.Data.PSObject.Properties) { $rec[$p.Name] = $p.Value }
    $left = @(@($Result.Failed) | Where-Object { $_ } | ForEach-Object { $_.Row } | Where-Object { $_ })
    if ($left.Count -gt 0) {
        $snapLeft = [ordered]@{ CapturedAt = (Get-Date).ToString("o"); Version = 2; Adapters = @($left) }
        $blob = Protect-BastionBlob -PlainText ($snapLeft | ConvertTo-Json -Depth 8 -Compress)
        if (-not $blob) {
            Write-Status "Bastion could not update the DNS part of its undo record (encryption failed), so it was left as it was. A later Undo may set the old DNS servers again; check DNS afterwards in Recovery (main menu 9) > Network." "Warn"
            return @{ Ok = $false }
        }
        $rec["DnsSnapshotProtected"] = $blob
        $rec["DnsAccount"] = Get-BastionCurrentAccountName
        $rec["HasDnsSnapshot"] = $true
    } else {
        foreach ($k in @("DnsSnapshotProtected", "DnsAccount")) { if ($rec.Contains($k)) { $rec.Remove($k) } }
        $rec["HasDnsSnapshot"] = $false
    }
    $rec["PartialUndoAt"] = (Get-Date -Format "yyyy-MM-dd HH:mm")
    try {
        $copy = Get-BastionRetiredRecordPath -Path $script:undoFile
        Copy-Item -LiteralPath $script:undoFile -Destination $copy -ErrorAction Stop
        Set-BastionSensitiveFileAcl -Path $copy
    } catch {
        Write-Log ("Could not keep a copy of the undo record before the DNS update: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
    }
    try {
        Write-BastionRecordFileAtomic -Path $script:undoFile -Content ($rec | ConvertTo-Json -Depth 10)
    } catch {
        Write-Status ("Bastion could not update its undo record after restoring DNS ({0}). Before your next Apply, move the file {1} out of that folder (for example to your Desktop), or the next Undo may set the old DNS servers again." -f $_.Exception.Message, $script:undoFile) "Failed"
        return @{ Ok = $false }
    }
    if ($left.Count -eq 0) {
        Write-Status "The prior DNS is back, so Bastion took it out of the undo record (a later Undo will not set it again)." "Info"
    } else {
        Write-Status ("The undo record keeps the DNS for {0} adapter(s) that could not be restored, so you can try again." -f $left.Count) "Info"
    }
    return @{ Ok = $true }
}

# Records from 16.0 or 16.0.1 the owner chose to keep (answer N) in this session, by path, time
# and size, so Apply's check and the save after it, or two checks in one CVE run, ask once.
$script:BastionLegacyRecordKept = @{}

function Test-BastionRecordFromOlderVersion {
    <#
    .SYNOPSIS
      True for an undo or CVE undo record written by 16.0 or 16.0.1 (no ApplyAccount).
    .DESCRIPTION
      WHY: 16.0.2 writes ApplyAccount into every record and retires the record after Undo.
            16.0 and 16.0.1 did neither, so their record may hold settings an Undo already put
            back. Nothing in the file says whether that Undo ran.
    #>
    param($Data)
    if ($null -eq $Data) { return $false }
    $acct = ""
    try { $acct = [string]$Data.ApplyAccount } catch {}
    return [string]::IsNullOrWhiteSpace($acct)
}

function Resolve-BastionOlderVersionRecord {
    <#
    .SYNOPSIS
      Ask the owner once whether an undo or CVE undo record from 16.0 or 16.0.1 was already used.
    .DESCRIPTION
      WHAT: For a record with work in it and no ApplyAccount, shows one question before the
            YES prompt of Apply, Undo or the CVE fixes (16.0.2 review 2, BL1):
              Y = set the old record aside (renamed to <name>.undone-<time>.json, locked down,
                  kept for support) and start fresh;
              N = keep using it (remembered for this record for the rest of the session);
              anything else re-asks; 12 invalid answers cancel.
      WHY: 16.0 and 16.0.1 kept the record after Undo. A later Apply merged under it, so the
            next Undo put back settings from before the FIRST cycle and undid changes the owner
            made since (for example turning Print Spooler back on). No setting on the PC can
            tell reliably whether that Undo ran, so the owner decides; the earlier guess from
            service states is gone.
      RETURN: @{ Ok = [bool]; Decision = "Current"|"Keep"|"SetAside"|"Cancel"; Message }.
              Ok false (Cancel, or the file could not be moved): the caller changes nothing.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet("Undo", "Cve")][string]$Kind,
        [Parameter(Mandatory)][string]$Path,
        $Data
    )
    if (-not (Test-BastionRecordFromOlderVersion -Data $Data)) { return @{ Ok = $true; Decision = "Current"; Message = $null } }
    $key = $Path
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
        $key = "{0}|{1}|{2}" -f $Path, $fi.LastWriteTimeUtc.Ticks, $fi.Length
    } catch {}
    if ($null -eq $script:BastionLegacyRecordKept) { $script:BastionLegacyRecordKept = @{} }
    if ($script:BastionLegacyRecordKept.ContainsKey($key)) { return @{ Ok = $true; Decision = "Keep"; Message = $null } }

    $ver = ""
    try { $ver = [string]$Data.ScriptVersion } catch {}
    if ([string]::IsNullOrWhiteSpace($ver)) { $ver = "16.0 or 16.0.1" }
    Write-Host ""
    if ($Kind -eq "Undo") {
        Write-Host ("  Bastion found an undo record from an older version ({0})." -f $ver) -ForegroundColor Yellow
        Write-Host "  Did you run Undo after your last Apply with that version?" -ForegroundColor Yellow
    } else {
        Write-Host ("  Bastion found a CVE undo record from an older version ({0})." -f $ver) -ForegroundColor Yellow
        Write-Host "  Did you revert the CVE fixes (Recovery, main menu 9 > 7) after you last ran them with that version?" -ForegroundColor Yellow
    }
    Write-Host "    Y = yes, set the old record aside and start fresh (recommended if you are not sure: System Restore still works)." -ForegroundColor White
    Write-Host "    N = no, keep using it." -ForegroundColor White
    Write-Host "  (That version kept the record after Undo, so Bastion cannot tell by itself.)" -ForegroundColor DarkGray
    $answer = Read-BastionExactYesNo -Prompt "  Type Y or N (capital letter)"
    $what = $(if ($Kind -eq "Undo") { "undo record" } else { "CVE undo record" })
    if ($answer -ceq "N") {
        $script:BastionLegacyRecordKept[$key] = $true
        Write-Log ("Owner chose to keep the {0} from {1}: {2}" -f $what, $ver, $Path) -NoConsole
        return @{ Ok = $true; Decision = "Keep"; Message = $null }
    }
    if ($answer -cne "Y") {
        Write-Log ("Question about the {0} from {1} was cancelled; nothing changed." -f $what, $ver) -NoConsole
        return @{ Ok = $false; Decision = "Cancel"; Message = "Nothing was changed. No answer was given to the question about the older record; run it again and type Y or N." }
    }
    try {
        $dest = Get-BastionRetiredRecordPath -Path $Path
        Move-Item -LiteralPath $Path -Destination $dest -ErrorAction Stop
        Set-BastionSensitiveFileAcl -Path $dest
        Write-Log ("Owner said the {0} from {1} was already used; set aside as {2}" -f $what, $ver, $dest) -NoConsole
        return @{ Ok = $true; Decision = "SetAside"; Message = ("The old {0} was set aside as {1} in {2} (kept for support). Bastion starts a new record." -f $what, (Split-Path -Leaf $dest), (Split-Path -Parent $dest)) }
    } catch {
        return @{ Ok = $false; Decision = "Cancel"; Message = ("Nothing was changed. Bastion could not set the old {0} aside ({1}). Move the file {2} out of that folder (for example to your Desktop), then try again." -f $what, $_.Exception.Message, $Path) }
    }
}

function Test-BastionApplyUndoReady {
    <#
    .SYNOPSIS
      Before Apply asks for YES: make sure its undo record can be saved.
    .DESCRIPTION
      WHAT: Missing or readable record -> Ok. A record from 16.0 or 16.0.1 with work in it:
            the owner is asked first (Resolve-BastionOlderVersionRecord). Unreadable or
            untrusted record -> move it aside (kept for support) -> Ok with a message. If it
            cannot be moved, or the question is cancelled -> not Ok: Apply must stop before it
            changes anything.
      RETURN: @{ Ok = [bool]; Message = [string] or $null }.
    #>
    $st = Read-BastionUndoRecordState
    if ($st.State -eq "Ok") {
        if (-not (Test-BastionUndoRecordHasWork -UndoData $st.Data)) { return @{ Ok = $true; Message = $null } }
        $q = Resolve-BastionOlderVersionRecord -Kind Undo -Path $script:undoFile -Data $st.Data
        if (-not $q.Ok) { return @{ Ok = $false; Message = ("Apply did not start. " + $q.Message) } }
        return @{ Ok = $true; Message = $q.Message }
    }
    if ($st.State -notin @("Unreadable", "Untrusted")) { return @{ Ok = $true; Message = $null } }
    $problem = Get-BastionRecordProblemText -FileState $st
    $aside = Backup-BastionUnreadableFile -Path $script:undoFile -Tag $(if ($st.State -eq "Untrusted") { "untrusted" } else { "unreadable" })
    if ($aside) {
        return @{ Ok = $true; Message = ("Bastion's earlier undo record {0}. It was moved to {1} for support. The new undo record will cover this Apply only; for settings from before earlier Applies, use System Restore." -f $problem, (Split-Path -Leaf $aside)) }
    }
    return @{ Ok = $false; Message = ("Apply did not start. Nothing was changed. Bastion's undo record ({0}) {1}, and it could not be moved aside, so Bastion could not record how to undo this Apply. Move that file out of the folder (for example to your Desktop), then run Apply again." -f $script:undoFile, $problem) }
}

function Get-LastApplyInfo {
    <#
    .SYNOPSIS
      Lightweight summary of last Apply for menus (no full undo body).
    .DESCRIPTION
      WHAT: Timestamp, ScriptVersion, SectionsRun, HasDnsSnapshot, RdpHostLocked.
      WHY: Main menu / Recovery can show "last apply" without decrypting secrets.
      RETURN: PSCustomObject or $null if no undo file.
    #>
    $d = Read-BastionUndoData
    if (-not $d) { return $null }
    try {
        return [PSCustomObject]@{
            Timestamp = $d.Timestamp
            ScriptVersion = $d.ScriptVersion
            SectionsRun = @($d.SectionsRun)
            HasDnsSnapshot = [bool](Test-BastionUndoHasDnsSnapshot -UndoData $d)
            RdpHostLocked = [bool]($d.RdpHostLocked)
        }
    } catch { return $null }
}
