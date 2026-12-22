#Requires -Version 5.1
# CODEMAP FILE: Bastion-Hardening.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Thin elevated bootstrap. Dot-sources src\Bastion.*.ps1 in fixed order into THIS runspace so $script: state is shared. Then enters menus (or smoke-load).
# Called by: Bastion-Hardening.bat. Direct .ps1 double-click often dies on Restricted policy.
# Calls: Every src\Bastion.*.ps1 via $script:BastionSourceModules. Verifies src\MANIFEST.sha256.
# Invariants: Never encrypt modules. MANIFEST is integrity, not encryption. DPAPI is undo data only. -BastionSmokeLoadOnly for pack tests.
# Sisters: Rampart inspects a public hostname; this program never points at a URL. bastion-web hosts the official zip. Do not encrypt these modules (GPLv3 + independent audit).
# Map: docs/CODEMAP.md - read that file first for the run/load graph.
<#
.SYNOPSIS
    Bastion Hardening Framework v16.0.3 FINAL

.DESCRIPTION
    Selective Windows hardening for a personal or small-team workstation.
    Catalog-only winget installs (no free-typed package IDs). Pure ASCII-friendly
    source for reliable paste into editors and terminals.

    ARCHITECTURE (v15.9.x modular layout)
    ------------------------------------
    This file is a thin elevated bootstrap only. Implementation lives in plain-text
    src\*.ps1 modules that MUST remain unencrypted (GPLv3 + independent audit).
    Modules are dot-sourced into THIS runspace so $script: state is shared across
    Init, Core, Config, domain modules, Apply, Recovery, and Menus.

    What encryption is (and is not):
      - Modular source: NEVER encrypted or obfuscated.
      - MANIFEST.sha256: integrity hashes only (detect tamper / bad zip), not encryption.
      - DPAPI: data-only protection for DNS and RDP host prior blobs inside the undo file
        after a real Apply (see Bastion.Config.ps1 Protect-BastionBlob).

    HOW TO RUN
    ----------
    Prefer Bastion-Hardening.bat (self-elevates, Unblock-File, Process Bypass).
    Direct double-click of this .ps1 often fails under Restricted ExecutionPolicy
    before any Bastion code runs. Always run elevated for hardening changes.

.PARAMETER BastionSmokeLoadOnly
    Load modules, verify required commands exist, print OK and exit 0.
    Used by packaging smoke tests; skips menus and data-store full UI path after load.

.NOTES
    Version 16.0.3 FINAL. System Restore is the strongest rollback. Run elevated.
    Save as UTF-8 (ASCII subset preferred). Licensed under GNU GPLv3 - see LICENSE
    and NOTICE in the project root.

    Version history (keep for release notes; do not invent new version numbers here):
    v15.8: DPAPI-protected DNS snapshots, restore prior DNS, optional RDP host lock, RDP triad in Dry Run/Audit.
    v15.8.1: DNS Apply/restore also set Windows DNS-over-HTTPS (DoH) for known resolvers (separate from DPAPI).
    v15.8.2: DNS menu shows live vs preferred, DoH labels, and Apply DNS now (A); preference alone does not change Windows.
    v15.8.3: Preserve DNS/RDP undo blobs across Applies; Network option 4 previews snapshot targets; clearer restore UX.
    v15.8.4: Match Settings Edit DNS DoH path (per-interface QWord DohFlags=17 + template) so Encrypted shows without manual click.
    v15.9.0: Modular plain-text src\ layout, MANIFEST integrity, ACL on Bastion-Config.json.
    v15.9.1/15.9.0-fixed: Script-scope module load (function-scope . made menus vanish after import).
    v15.9.2: Post-load command probe; startup try/catch + pause; friendly admin check; self-elevating bat.
    v15.9.3: Banner path via BastionRoot/parent of src.
    v15.9.4: Bat admin check without net session; Unblock-File + Process Bypass.
    v15.9.5: High-IL elevation SID; goto bat; tools-run-bootstrap; LanmanServer-disabled launch fixed.
    v15.9.6: Force black console theme (soft-fail) for consistent dark UI across hosts.
    v15.9.7: Help docs color-coded headings/labels/body for readability on dark theme.
    v15.9.8: Opt-in LanHygiene (LLMNR/WPAD/mDNS/NetBIOS/NIC power-save; no speed lock); Recovery gateway fingerprint (JSON gateway actions only if detected); CFA extra paths.
    v15.9.9: Folded into 16.0 (never shipped as a public zip).
    v16.0: Known CVE checks category (main menu C, Recovery hub 7, optional Apply section). Defender update health (BigDiskBuster compensating control). Catalog detects Windows 10/11 issues Bastion can scan and, where a reliable non-exploit fix exists, remediate after confirm.
    v16.0 patch: FIREWALL-LAN; SMBDirect; Office Click-to-Run reminder; SMBv3 DisableCompression; RDP NLA; finish-it-yourself banners; CVE undo DPAPI wrap (no plaintext fallback); Bastion-folder directory ACL; scan cache for Defender/SMB1/firewall; faster Office detect (no full Uninstall hive walk). Product version stays 16.0.
    v16.0.1: Prepared but not released on its own; included in 16.0.2. Links open only after full https address validation (System.Uri parse). Source downloads from GitHub (git clone or Download ZIP) now pass the MANIFEST integrity check (.gitattributes pins CRLF). Release zip uses standard forward-slash entry names. Plain-words message when Bastion files are damaged.
    v16.0.2: Undo keeps the state from before the FIRST Apply (a second Apply no longer wipes service, firewall, DNS or RDP host undo; CVE undo accumulates) and restores firewall rules one by one. Write-Log no longer recurses when the data folder is not named Bastion. Read-ConfirmYes needs exact YES. Test-SafeInstallRoot refuses the Windows folder itself. An unreadable undo or CVE undo file is moved aside (renamed, kept for support), never overwritten blind; Undo and CVE revert change nothing on a damaged record. Data folder ACL set once per folder per session. Includes 16.0.1. From 16.0.2 on, every shipped change gets a new version number.
    v16.0.3: Undo sets a connection that had automatic DNS back to automatic (the DNS snapshot tells hand-set servers from servers the network hands out) and adds no encrypted DNS for a server the network handed out. CVE revert removes an empty registry key its own fix created. Dry Run, Apply, Undo, the audit and Recovery find firewall groups by Windows' group id on Windows in other languages. Plain-words data folder stop message.
#>
param(
    [switch]$BastionSmokeLoadOnly
)

# -----------------------------------------------------------------------------
# Process defaults (before any module load)
# -----------------------------------------------------------------------------
# Prefer Bastion-Hardening.bat. Double-clicking this .ps1 uses the system ExecutionPolicy
# (often Restricted) and fails with UnauthorizedAccess before any Bastion code runs.
try {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue
} catch {}

$ErrorActionPreference = "Continue"
$ProgressPreference    = "SilentlyContinue"
$ConfirmPreference     = "None"

# Product root: folder containing this .ps1 and the src\ directory (official layout).
$script:BastionRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($script:BastionRoot)) {
    try {
        $script:BastionRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
    } catch {
        $script:BastionRoot = (Get-Location).Path
    }
}

# -----------------------------------------------------------------------------
# Module list and post-load command probe
# -----------------------------------------------------------------------------
# Load order: Init (state/catalogs) then domain modules. Dot-source only - same runspace for $script:.
# Order matters: Init first, Core logging next, Config paths, then domain, Apply, Recovery, Menus last.
$script:BastionSourceModules = @(
    "Bastion.Init.ps1",
    "Bastion.Core.ps1",
    "Bastion.Config.ps1",
    "Bastion.Programs.ps1",
    "Bastion.Services.ps1",
    "Bastion.Browsers.ps1",
    "Bastion.Dns.ps1",
    "Bastion.Network.ps1",
    "Bastion.Harden.ps1",
    "Bastion.Cve.ps1",
    "Bastion.Apply.ps1",
    "Bastion.Recovery.ps1",
    "Bastion.Menus.ps1"
)

# Commands that MUST exist after import. $script:Config alone is NOT enough:
# function-scoped dot-source keeps $script: assignments but drops function definitions
# (smoke could print OK then flash-exit on Resolve-BastionLogDirectory / Show-MainMenu).
$script:BastionRequiredCommands = @(
    "Resolve-BastionLogDirectory",
    "Bind-BastionDataPaths",
    "Ensure-BastionPaths",
    "Initialize-BastionDataStore",
    "Maximize-BastionConsole",
    "Write-Log",
    "Write-Banner",
    "Show-MainMenu",
    "Wait-ForKey",
    "Invoke-BastionLanHygiene",
    "Get-BastionLanHygieneStatus",
    "Get-BastionDefenderUpdateHealth",
    "Show-CveChecksMenu",
    "Invoke-BastionCveScan",
    "Protect-BastionBlob",
    "Initialize-BastionDataFolder",
    "Save-BastionCveUndo"
)

# -----------------------------------------------------------------------------
# Bootstrap-only helpers (available before modules load)
# -----------------------------------------------------------------------------

function Wait-BastionBootstrapKey {
    <#
    .SYNOPSIS
      Pause so the user can read a fatal message before the console closes.
      Available before modules load (does not depend on Wait-ForKey).
    .DESCRIPTION
      WHAT: ReadKey on ConsoleHost; Read-Host elsewhere; sleep fallback.
      WHY: Double-click launches close the window immediately on FATAL without a pause.
      RETURN: None.
    #>
    param([string]$Message = "Press any key to exit...")
    Write-Host ""
    Write-Host ("  {0}" -f $Message) -ForegroundColor Gray
    try {
        if ($Host.Name -eq "ConsoleHost") {
            [void][System.Console]::ReadKey($true)
        } else {
            [void](Read-Host "  Press Enter to exit")
        }
    } catch {
        try {
            [void](Read-Host "  Press Enter to exit")
        } catch {
            Start-Sleep -Seconds 12
        }
    }
}

function Exit-BastionBootstrap {
    <#
    .SYNOPSIS
      Exit with code after optional key wait (skipped under smoke load).
    .DESCRIPTION
      WHAT: Calls Wait-BastionBootstrapKey unless BastionSmokeLoadOnly, then exit.
      WHY: Smoke tests must not hang on interactive pause.
    #>
    param(
        [int]$Code = 1,
        [string]$Message = "Press any key to exit..."
    )
    if (-not $BastionSmokeLoadOnly) {
        Wait-BastionBootstrapKey $Message
    }
    exit $Code
}

function Test-BastionIsAdministrator {
    <#
    .SYNOPSIS
      True when the current process token is in the Administrators role.
    .DESCRIPTION
      WHAT: WindowsPrincipal.IsInRole(Administrator). False on any exception.
      WHY: Friendly admin gate instead of silent #Requires -RunAsAdministrator flash-close.
      RETURN: [bool].
      NOTES: Bat uses High IL SID for elevation; this catches direct .ps1 launches.
    #>
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-BastionSourceIntegrity {
    <#
    .SYNOPSIS
      Verify SHA256 of each src file listed in src\MANIFEST.sha256 (hard-fail on mismatch).
    .DESCRIPTION
      WHAT: Parses hash lines (certutil / Get-FileHash style), skips comments and the
            manifest leaf itself, compares Get-FileHash of each listed file.
      WHY: Detect incomplete zip extract or accidental edits to release sources.
      RETURN: PSCustomObject @{ Ok; Message; Count? }.
      SECURITY: Integrity only - not encryption, not a code signature store.
    #>
    param(
        [Parameter(Mandatory)][string]$SrcDir,
        [Parameter(Mandatory)][string]$ManifestPath
    )
    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        return [PSCustomObject]@{
            Ok      = $false
            Message = "Missing integrity manifest: $ManifestPath"
        }
    }
    $lines = Get-Content -LiteralPath $ManifestPath -ErrorAction Stop
    $checked = 0
    foreach ($raw in $lines) {
        $line = $raw.Trim()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line.StartsWith("#")) { continue }

        $hash = $null
        $rel = $null
        # Formats: "hash  relativepath" or "hash *relativepath" (certutil / Get-FileHash style)
        if ($line -match '^\s*([A-Fa-f0-9]{64})\s+\*?\s*(.+?)\s*$') {
            $hash = $Matches[1].ToUpperInvariant()
            $rel = $Matches[2].Trim().TrimStart(".\")
        } else {
            return [PSCustomObject]@{
                Ok      = $false
                Message = "Malformed MANIFEST line: $line"
            }
        }

        # Do not re-hash the manifest itself if listed
        $leaf = Split-Path -Leaf $rel
        if ($leaf -ieq "MANIFEST.sha256") { continue }

        $full = Join-Path $SrcDir $rel
        # Also accept paths already prefixed with src\
        if (-not (Test-Path -LiteralPath $full)) {
            $alt = Join-Path $script:BastionRoot $rel
            if (Test-Path -LiteralPath $alt) { $full = $alt }
        }
        if (-not (Test-Path -LiteralPath $full)) {
            return [PSCustomObject]@{
                Ok      = $false
                Message = "MANIFEST lists missing file: $rel"
            }
        }

        $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($actual -ne $hash) {
            return [PSCustomObject]@{
                Ok      = $false
                Message = "Hash mismatch for $rel (expected $hash, got $actual). To fix it, download a fresh copy of the official release and extract it into a new, empty folder."
            }
        }
        $checked++
    }
    if ($checked -lt 1) {
        return [PSCustomObject]@{
            Ok      = $false
            Message = "MANIFEST.sha256 contained no verifiable file entries."
        }
    }
    return [PSCustomObject]@{
        Ok      = $true
        Message = "OK ($checked files)"
        Count   = $checked
    }
}

function Test-BastionSourcesReady {
    <#
    .SYNOPSIS
      Fail-closed layout + integrity checks. Does NOT dot-source (caller must . at script scope).
    .OUTPUTS
      Source directory path on success; throws on failure.
    .DESCRIPTION
      WHAT: Verifies BastionRoot, src\ folder, each BastionSourceModules leaf, then MANIFEST.
      WHY: Clear FATAL text for incomplete extracts instead of mysterious missing commands.
    #>
    if ([string]::IsNullOrWhiteSpace($script:BastionRoot)) {
        throw "BastionRoot is empty; cannot locate src\ modules."
    }

    $srcDir = Join-Path $script:BastionRoot "src"
    if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
        throw "Bastion source directory missing: $srcDir`nKeep Bastion-Hardening.ps1 next to the src\ folder (official release layout)."
    }

    foreach ($name in $script:BastionSourceModules) {
        $path = Join-Path $srcDir $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required Bastion module missing: $path"
        }
    }

    $manifestPath = Join-Path $srcDir "MANIFEST.sha256"
    $integrity = Test-BastionSourceIntegrity -SrcDir $srcDir -ManifestPath $manifestPath
    if (-not $integrity.Ok) {
        throw "Bastion source integrity check failed.`n$($integrity.Message)"
    }

    return $srcDir
}

function Test-BastionCommandsPresent {
    <#
    .SYNOPSIS
      Hard-fail if critical commands are missing after module load (detects scope bugs).
    .DESCRIPTION
      WHAT: Get-Command for each BastionRequiredCommands name.
      WHY: Function-scope dot-source left $script:Config alive but menus gone - smoke
            must not report OK in that case.
      RETURN: $true or throws with remediation hint (official zip / script-scope .).
    #>
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($name in $script:BastionRequiredCommands) {
        if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
            [void]$missing.Add($name)
        }
    }
    if ($missing.Count -gt 0) {
        throw ("Bastion module load incomplete - missing commands: {0}`nThis usually means modules were not dot-sourced at script scope. Re-download the official v15.9.6+ zip." -f ($missing -join ", "))
    }
    return $true
}

# -----------------------------------------------------------------------------
# Admin gate (friendly message; bat should already elevate)
# -----------------------------------------------------------------------------
# Friendly admin gate (replaces silent #Requires -RunAsAdministrator flash-close).
# Bastion-Hardening.bat self-elevates first; this catches direct .ps1 launches.
if (-not (Test-BastionIsAdministrator)) {
    Write-Host ""
    Write-Host "  FATAL: Bastion must run as Administrator." -ForegroundColor Red
    Write-Host "  Right-click Bastion-Hardening.bat and choose Run as administrator," -ForegroundColor Yellow
    Write-Host "  or approve UAC when the batch file requests elevation." -ForegroundColor Yellow
    Write-Host ("  Root: {0}" -f $script:BastionRoot) -ForegroundColor DarkGray
    Write-Host ""
    Exit-BastionBootstrap -Code 1 -Message "Press any key to exit..."
}

# Global last-chance trap so unexpected terminating errors still pause.
trap {
    try {
        Write-Host ""
        Write-Host ("  FATAL (trap): {0}" -f $_.Exception.Message) -ForegroundColor Red
        if ($_.InvocationInfo -and $_.InvocationInfo.PositionMessage) {
            Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor DarkGray
        }
    } catch {}
    try {
        if (-not $BastionSmokeLoadOnly) {
            Wait-BastionBootstrapKey "Press any key to exit..."
        }
    } catch {
        Start-Sleep -Seconds 12
    }
    exit 1
}

# -----------------------------------------------------------------------------
# Script-scope module import (CRITICAL - do not move into a function)
# -----------------------------------------------------------------------------
# CRITICAL: Dot-source modules at SCRIPT scope, not inside a function.
# PowerShell function-scope . (dot-source) defines functions only for that function;
# after return, Resolve-BastionLogDirectory / Show-MainMenu / etc. vanish while
# $script:Config still looks fine (smoke load would pass, then flash-and-close).
try {
    $bastionSrcDir = Test-BastionSourcesReady
    foreach ($name in $script:BastionSourceModules) {
        $path = Join-Path $bastionSrcDir $name
        # Script-scope dot-source (this foreach is at script scope, not inside a function).
        . $path
    }
    Test-BastionCommandsPresent | Out-Null
} catch {
    # Customer-facing message: say that nothing changed, why Bastion stopped, and exactly how
    # to fix it. Technical detail stays below for support. Nothing has run yet at this point:
    # modules are not loaded, so no setting on the PC can have been changed.
    $bastionLoadDetail = $_.Exception.Message
    $bastionIntegrityFailed = $bastionLoadDetail -like "Bastion source integrity check failed*"
    Write-Host ""
    Write-Host "  Bastion stopped before changing any settings on your PC." -ForegroundColor Red
    if ($bastionIntegrityFailed) {
        Write-Host "  Some Bastion files do not match the official release, so Bastion will not run them." -ForegroundColor Yellow
    } else {
        Write-Host "  Bastion could not find or load all of its own files." -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "  To fix this:" -ForegroundColor White
    Write-Host "    1. Download Bastion again from https://www.operationlockedin.com/bastion" -ForegroundColor White
    Write-Host "       (or https://github.com/jjames06/bastion-hardening/releases)." -ForegroundColor White
    Write-Host "    2. Extract the whole zip into a new, empty folder." -ForegroundColor White
    Write-Host "    3. Start Bastion-Hardening.bat from that folder." -ForegroundColor White
    Write-Host ""
    Write-Host "  Details for support:" -ForegroundColor DarkGray
    foreach ($bastionDetailLine in ($bastionLoadDetail -split "`r?`n")) {
        Write-Host ("    {0}" -f $bastionDetailLine) -ForegroundColor DarkGray
    }
    Write-Host ("    Folder: {0}" -f $script:BastionRoot) -ForegroundColor DarkGray
    Write-Host ""
    Exit-BastionBootstrap -Code 1 -Message "Press any key to exit..."
}

# Smoke path: load + command probe only (packaging / CI).
if ($BastionSmokeLoadOnly) {
    $ver = if ($script:Config -and $script:Config.ScriptVersion) { $script:Config.ScriptVersion } else { "?" }
    Write-Host ("Bastion smoke load OK v{0} (commands verified)" -f $ver)
    exit 0
}

# -----------------------------------------------------------------------------
# Post-load startup: data paths, store, console, main menu
# -----------------------------------------------------------------------------
# Entire post-load startup is inside try/catch so missing commands / path failures pause.
try {
    Test-BastionCommandsPresent | Out-Null

    # The data folder is %ProgramData%\Bastion, created with locked permissions and checked before
    # use. If it cannot be made safe, Bastion stops here, before it changes anything (fail closed).
    $resolvedLog = Resolve-BastionLogDirectory
    if (-not $resolvedLog) {
        Write-Host ""
        Write-Host ("  {0}" -f $script:BastionDataFolderNotice) -ForegroundColor Red
        Exit-BastionBootstrap -Code 1 -Message "Press any key to exit..."
    }
    Bind-BastionDataPaths -LogDirectory $resolvedLog

    # One Bastion window at a time: two windows must never Apply or Undo at once. The primary lock
    # is a file in the checked admin-only data folder (16.0.2 review 4), so it comes after the folder.
    $single = Enter-BastionSingleInstance -LockDirectory $resolvedLog
    if (-not $single.Ok) {
        Write-Host ""
        Write-Host ("  {0}" -f $single.Message) -ForegroundColor Yellow
        Exit-BastionBootstrap -Code 1 -Message "Press any key to exit..."
    }
    if ($single.Notice) { Write-Host ("  {0}" -f $single.Notice) -ForegroundColor Yellow }

    if (-not (Ensure-BastionPaths)) {
        Write-Host ("Cannot initialize {0}. Exiting." -f $script:Config.LogDirectory) -ForegroundColor Red
        Exit-BastionBootstrap -Code 1 -Message "Press any key to exit..."
    }
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($script:Config.EventSource)) {
            New-EventLog -LogName Application -Source $script:Config.EventSource -ErrorAction SilentlyContinue
        }
    } catch {}
    # Maximize early so menus/help use full readable width (soft-fail if host disallows).
    Maximize-BastionConsole
    # Create/load durable store, seed defaults only when missing, rewrite live session snapshot.
    if (-not (Initialize-BastionDataStore)) {
        Write-Host ("Cannot prepare Bastion data store under {0}. Exiting." -f $script:Config.LogDirectory) -ForegroundColor Red
        Exit-BastionBootstrap -Code 1 -Message "Press any key to exit..."
    }
    Write-Log ("Bastion v{0} FINAL started | data={1}" -f $script:Config.ScriptVersion, $script:Config.LogDirectory)
    Show-MainMenu
} catch {
    Write-Host ""
    Write-Host ("FATAL: {0}" -f $_.Exception.Message) -ForegroundColor Red
    if ($_.InvocationInfo -and $_.InvocationInfo.PositionMessage) {
        Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor DarkGray
    }
    try {
        Write-Log ("FATAL: {0}" -f $_.Exception.Message) -Level Error
    } catch {}
    try {
        if (Get-Command Wait-ForKey -ErrorAction SilentlyContinue) {
            Wait-ForKey "Press any key to exit..."
        } else {
            Wait-BastionBootstrapKey "Press any key to exit..."
        }
    } catch {
        Wait-BastionBootstrapKey "Press any key to exit..."
    }
    exit 1
}
