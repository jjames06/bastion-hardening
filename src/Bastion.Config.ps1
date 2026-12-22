# CODEMAP FILE: src/Bastion.Config.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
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

# -----------------------------------------------------------------------------
# One Bastion window at a time (16.0.2 review 3)
# -----------------------------------------------------------------------------
# The held lock file and mutex for this process (Windows releases both when Bastion closes, even
# after a crash).
$script:BastionInstanceLockStream = $null
$script:BastionInstanceLockFileName = "Bastion.instance.lock"
$script:BastionInstanceMutex = $null
$script:BastionInstanceMutexName = "Global\OperationLockedIn.Bastion.SingleInstance"
# Plain words shown once at start when the mutex name was taken by another account (or $null).
$script:BastionInstanceNotice = $null
# True once this Apply has shown that the undo record could not be saved (VM finding 4: once, not per part).
$script:BastionUndoSaveProblemShown = $false

function Test-BastionSharingViolation {
    <# True when an exception (or one it wraps) is "the file is in use" (sharing or lock violation). #>
    param($Exception)
    $e = $Exception
    while ($e) {
        # 0x80070020 ERROR_SHARING_VIOLATION and 0x80070021 ERROR_LOCK_VIOLATION, as signed HRESULTs.
        $h = [int]$e.HResult
        if ($e -is [System.IO.IOException] -and ($h -eq -2147024864 -or $h -eq -2147024863)) { return $true }
        $e = $e.InnerException
    }
    return $false
}

function Get-BastionDataFolderWriteProblemText {
    <#
    .SYNOPSIS
      Plain words for why Bastion could not create or write a file in its data folder, and what
      to do (VM finding 3 and 4, December 14, 2026). Pure. The raw exception goes to the log only.
    .DESCRIPTION
      Access denied (UnauthorizedAccessException, or HRESULT 0x80070005) names the folder's
      permissions; a full disk (0x80070070 ERROR_DISK_FULL, 0x80070027 ERROR_HANDLE_DISK_FULL)
      names free space; anything else gets a plain fallback.
    #>
    param($Exception, [string]$Folder)
    $kind = "Other"
    $e = $Exception
    while ($e) {
        $h = 0
        try { $h = [int]$e.HResult } catch { $h = 0 }
        if ($e -is [System.UnauthorizedAccessException] -or $h -eq -2147024891) { $kind = "Denied"; break }
        if ($h -eq -2147024784 -or $h -eq -2147024857) { $kind = "DiskFull"; break }
        $e = $e.InnerException
    }
    switch ($kind) {
        "Denied" {
            return ("Windows refused to let Bastion add or change files in its data folder ({0}). The most likely cause is that the folder's permissions were changed. What to do: right-click that folder, choose Properties > Security, and make sure Administrators and SYSTEM have Full control (that is how Bastion sets it up), then start Bastion again. If you cannot fix it, tell us at https://www.operationlockedin.com/bastion." -f $Folder)
        }
        "DiskFull" {
            return ("The disk that holds Bastion's data folder ({0}) is full. What to do: free some space on that drive (for example with Settings > System > Storage), then start Bastion again." -f $Folder)
        }
        default {
            return ("Windows did not let Bastion write to its data folder ({0}). What to do: restart the PC, then start Bastion again. If this keeps happening, tell us at https://www.operationlockedin.com/bastion. Details for support are in the Bastion log." -f $Folder)
        }
    }
}

function Enter-BastionSingleInstance {
    <#
    .SYNOPSIS
      Make sure no other Bastion window is open on this PC (any signed-in user), so two windows
      can never Apply, Undo or write records at the same time.
    .DESCRIPTION
      PRIMARY LOCK (16.0.2 review 4, M1): the file Bastion.instance.lock inside Bastion's data
            folder, opened with FileShare.None (Microsoft: "Any request to open the file (by this
            process or another process) will fail until the file is closed", FileShare, updated
            2026-08-13). The data folder is checked first (Test-BastionDataFolderTrusted): only
            SYSTEM and Administrators can create or open anything in it, so a standard account
            cannot create or hold this file. Microsoft recommends exactly this against a squatted
            mutex: "a malicious user can create this mutex before you do and prevent your
            application from starting ... Alternatively, you can use a file for this purpose"
            (CreateMutexW, updated 2024-11-20). All pages read December 14, 2026.
      SECOND LAYER: the named mutex Global\OperationLockedIn.Bastion.SingleInstance (SYSTEM and
            Administrators only, owner Administrators). Any account can create a Global\ mutex
            name first ("Kernel object namespaces", updated 2025-04-15). When that name belongs to
            another account, cannot be opened, or has an owner Bastion cannot read (review 5:
            Windows PowerShell opens another account's mutex with wait rights only), Bastion no
            longer refuses to start: it already
            holds the lock file, which that account cannot touch, so it carries on and says so
            once. When the mutex is held by an administrator's process (for example an older
            16.0.2 draft that had no lock file), Bastion still stops.
            A lock left by a Bastion that crashed is released by Windows (file) or "abandoned"
            (mutex) and is simply taken over.
      RETURN: @{ Ok = [bool]; Message = [string] or $null; Notice = [string] or $null }. Never throws.
    #>
    param([string]$LockDirectory = ([string]$script:Config.LogDirectory))
    $other = "Another Bastion window is already open on this PC (it may belong to another signed-in user). Bastion did not start here, so the two windows cannot change settings at the same time. Close this window and finish in the other one. If you cannot find it, sign out the other accounts on this PC (or restart it), then start Bastion again."
    $closedText = "Bastion did not start, and nothing on your PC was changed. It could not check whether another Bastion window is open ({0}). Close any other Bastion window, sign out the other accounts on this PC (or restart it), then start Bastion again."
    if ([string]::IsNullOrWhiteSpace($LockDirectory)) { return @{ Ok = $false; Message = ($closedText -f "its data folder is not ready"); Notice = $null } }
    $folder = Test-BastionDataFolderTrusted -Path $LockDirectory
    if (-not $folder.Ok) { return @{ Ok = $false; Message = ($closedText -f ("its data folder is not safe: {0}" -f $folder.Reason)); Notice = $null } }
    $lockPath = Join-Path $LockDirectory $script:BastionInstanceLockFileName
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    } catch {
        if (Test-BastionSharingViolation -Exception $_.Exception) { return @{ Ok = $false; Message = $other; Notice = $null } }
        # VM finding 3: plain words and the likely cause (the folder's permissions); the raw
        # exception goes to the log (and the Windows Application event log) only.
        Write-Log ("Single-instance lock file could not be opened: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        return @{ Ok = $false; Message = ("Bastion did not start, and nothing on your PC was changed. It could not open the file it uses to keep to one window. {0}" -f (Get-BastionDataFolderWriteProblemText -Exception $_.Exception -Folder $LockDirectory)); Notice = $null }
    }
    $squatText = "A program running as another account has taken the name Bastion used, in earlier versions, to keep to one window. That cannot stop Bastion now (it uses a lock only administrators can touch), but it is unusual. If you did not expect it, run a full Microsoft Defender scan."
    $notice = $null
    try {
        $sec = New-Object System.Security.AccessControl.MutexSecurity
        $sec.SetAccessRuleProtection($true, $false)
        $sids = @(Get-BastionLockdownSids)
        foreach ($sid in $sids) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($sid, [System.Security.AccessControl.MutexRights]::FullControl, "Allow")))
        }
        $sec.SetOwner($sids[1])
        $created = $false
        $m = $null
        try {
            if ($PSVersionTable.PSEdition -eq "Desktop") {
                $m = New-Object System.Threading.Mutex($false, $script:BastionInstanceMutexName, [ref]$created, $sec)
            } else {
                $m = [System.Threading.MutexAcl]::Create($false, $script:BastionInstanceMutexName, [ref]$created, $sec)
            }
        } catch {
            # The name exists and this account may not open it: another account made it first.
            $m = $null
            $notice = $squatText
            Write-Log ("Single-instance mutex could not be opened ({0}); the lock file is held, so Bastion continues" -f $_.Exception.Message) -Level Warning -NoConsole
        }
        if ($m -and -not $created) {
            $owner = $null
            try {
                if ($PSVersionTable.PSEdition -eq "Desktop") { $o = $m.GetAccessControl() } else { $o = [System.Threading.ThreadingAclExtensions]::GetAccessControl($m) }
                $owner = [string]$o.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            } catch { $owner = $null }
            # Review 5: an owner Bastion cannot read counts as another account's. Windows
            # PowerShell 5.1 (.NET Framework) opens a mutex another account made with wait rights
            # only, so its owner cannot be read; keeping it let a standard account stop Bastion.
            # Bastion's own mutex (owner Administrators, Administrators full control) is always
            # readable, and a second administrator window is refused by the lock file above.
            if (-not (Test-BastionMutexOwnerTrusted -OwnerSid $owner)) {
                $m.Dispose(); $m = $null
                $notice = $squatText
                $who = if ($owner) { $owner } else { "an account Bastion cannot read" }
                Write-Log ("Single-instance mutex is owned by {0}; the lock file is held, so Bastion continues" -f $who) -Level Warning -NoConsole
            }
        }
        if ($m) {
            $got = $false
            try { $got = $m.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
            if (-not $got) {
                $m.Dispose()
                $fs.Dispose()
                return @{ Ok = $false; Message = $other; Notice = $null }
            }
            $script:BastionInstanceMutex = $m
        }
        $script:BastionInstanceLockStream = $fs
        $script:BastionInstanceNotice = $notice
        return @{ Ok = $true; Message = $null; Notice = $notice }
    } catch {
        if ($fs) { try { $fs.Dispose() } catch { $fs = $null } }
        Write-Log ("Single-instance check failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        return @{ Ok = $false; Message = ($closedText -f "Windows reported an unexpected error; details for support are in the Bastion log"); Notice = $null }
    }
}

function Get-BastionDataRoot {
    <#
    .SYNOPSIS
      Bastion's one data folder: %ProgramData%\Bastion (normally C:\ProgramData\Bastion).
    .DESCRIPTION
      WHY (16.0.2 review 3): ProgramData is Windows' folder for program data that belongs to the
            PC rather than one user (Microsoft, "KNOWNFOLDERID", FOLDERID_ProgramData). Bastion
            runs only as administrator, so its records are per-machine, admin-only data. Up to
            16.0.2 drafts Bastion used C:\Temp\Bastion (or %LOCALAPPDATA% / %TEMP%), which a
            standard account could create first and keep a handle to.
            ProgramData itself lets every user create folders in it, so Bastion never trusts an
            existing ProgramData\Bastion without checking it (Initialize-BastionDataFolder).
      SOURCE: the known folder from Windows ([Environment]::GetFolderPath), not the
            %ProgramData% environment variable, which the process could inherit changed.
    #>
    $pd = $null
    try { $pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) } catch { $pd = $null }
    if ([string]::IsNullOrWhiteSpace($pd)) { $pd = $env:ProgramData }
    return (Join-Path $pd "Bastion")
}

# The only accounts allowed on Bastion's data folder itself (no other entries at all).
$script:BastionDataFolderSids = @("S-1-5-18", "S-1-5-32-544")

function Get-BastionDataFolderProblem {
    <#
    .SYNOPSIS
      Why Bastion must not use this folder for its records, or $null when it may.
    .DESCRIPTION
      WHAT (read only: Get-Item and Get-Acl on the folder and each parent, drive root first):
        - every part of the path exists and is a folder, not a link (junction, symbolic link or
          any reparse point: a link could point Bastion at a folder another account controls);
        - every part is owned by Administrators, SYSTEM or TrustedInstaller (or, for a parent,
          the administrator running Bastion);
        - no other account can delete, rename or change the permissions of a parent (delete,
          delete child, change permissions, take ownership, generic write or all; "create files"
          and "create folders" in a parent do not count, they cannot change the folder below;
          ProgramData gives Users "create" by default);
        - the folder itself does not inherit permissions, is owned by Administrators or SYSTEM,
          and has rules ONLY for SYSTEM and Administrators (no other entry, allow or deny).
      WHY: Records in this folder decide what Undo changes. 16.0.2 review 3: checking only the
            record files let a planted folder, a junction, or a handle opened before Bastion
            locked the folder pass.
      RETURN: [string] plain-words reason or $null. Never throws (a folder that cannot be
            checked is refused).
    #>
    param([Parameter(Mandatory)][string]$Path)
    try {
        $full = ([System.IO.Path]::GetFullPath($Path)).TrimEnd('\')
    } catch {
        return ("Bastion could not read the path {0} ({1})" -f $Path, $_.Exception.Message)
    }
    if ($full -notmatch '^[A-Za-z]:\\.') { return ("{0} is not a folder on a drive of this PC" -f $Path) }
    $chain = [System.Collections.Generic.List[string]]::new()
    [void]$chain.Add($full.Substring(0, 3))
    $acc = $full.Substring(0, 2)
    foreach ($seg in @($full.Substring(3) -split '\\' | Where-Object { $_ })) { $acc = $acc + '\' + $seg; [void]$chain.Add($acc) }
    $me = Get-BastionElevatedUserSid
    $trusted = @(); if ($me) { $trusted = @($me) }
    $parentMask = [int64](0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000)
    $rootMask = [int64]($parentMask -band (-bnot [int64]0x10000))
    $last = $chain.Count - 1
    for ($i = 0; $i -le $last; $i++) {
        $p = $chain[$i]
        $item = $null
        try { $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop } catch { $item = $null }
        if ($null -eq $item) { return ("the folder {0} does not exist" -f $p) }
        if ($i -gt 0 -and ([int]$item.Attributes -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return ("{0} is a link (junction or symbolic link) to another place" -f $p)
        }
        if (-not $item.PSIsContainer) { return ("{0} is a file, not a folder" -f $p) }
        if ($i -lt $last) {
            $mask = $(if ($i -eq 0) { $rootMask } else { $parentMask })
            try {
                $facts = Get-BastionFileAclFacts -Path $p -WriteMask $mask -TrustedSids $trusted
            } catch {
                return ("Bastion could not read who can change {0} ({1})" -f $p, $_.Exception.Message)
            }
            $owner = [string]$facts.OwnerSid
            if ($i -gt 0 -and ([string]::IsNullOrWhiteSpace($owner) -or (@($script:BastionTrustedRecordSids) + $trusted) -notcontains $owner)) {
                return ("the folder {0} above it is owned by {1}" -f $p, (Get-BastionAccountLabel -Sid $owner))
            }
            $writers = @($facts.Writers | Where-Object { $_ -and $_ -ne "S-1-3-0" })
            if ($writers.Count -gt 0) {
                return ("{0} can rename or change the folder {1} above it" -f (@($writers | ForEach-Object { Get-BastionAccountLabel -Sid ([string]$_) }) -join ", "), $p)
            }
            continue
        }
        # The data folder itself.
        $acl = $null
        try { $acl = Get-Acl -LiteralPath $p -ErrorAction Stop } catch {
            return ("Bastion could not read the permissions of {0} ({1})" -f $p, $_.Exception.Message)
        }
        $owner = $null
        try { $owner = [string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { $owner = $null }
        if ([string]::IsNullOrWhiteSpace($owner) -or $script:BastionDataFolderSids -notcontains $owner) {
            return ("it is owned by {0}, not by Administrators" -f (Get-BastionAccountLabel -Sid $owner))
        }
        if (-not $acl.AreAccessRulesProtected) { return "it takes its permissions from the folder above it, so other accounts may be able to change it" }
        foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ($null -eq $rule) { continue }
            $sid = [string]$rule.IdentityReference.Value
            if ($script:BastionDataFolderSids -notcontains $sid) {
                return ("{0} has permissions on it" -f (Get-BastionAccountLabel -Sid $sid))
            }
        }
    }
    return $null
}

function Test-BastionDataFolderTrusted {
    <#
    .SYNOPSIS
      @{ Ok; Reason } for Get-BastionDataFolderProblem. Every record read and write calls this
      first, so a folder changed after Bastion started is noticed before the record is used.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $problem = Get-BastionDataFolderProblem -Path $Path
    return [PSCustomObject]@{ Ok = (-not $problem); Reason = $problem }
}

# Data folder checked this session (lower case), so a log line does not re-read permissions.
$script:BastionDataFolderVerified = $null
# Plain-words text from Initialize-BastionDataFolder for the start of the session (or $null).
$script:BastionDataFolderNotice = $null

function Initialize-BastionDataFolder {
    <#
    .SYNOPSIS
      Make sure the data folder exists and is safe; create it with locked permissions if not.
    .DESCRIPTION
      WHAT: (1) Missing -> created with SYSTEM and Administrators full control only, inheritance
            off, owner Administrators, all given AT CREATION (New-BastionProtectedDirectory),
            then checked. (2) Present and safe -> used. (3) Present but NOT safe (another account
            made it, a link, extra permissions) -> never adopted, never "fixed": it is renamed
            to Bastion.untrusted-<yyyyMMdd-HHmmss> next to it (kept for support, nothing in it is
            used or copied), a fresh folder is created and checked, and the reason is kept for
            a plain message (BastionDataFolderNotice).
      WHY: Locking a folder someone else created does not take back handles they already
            opened (a handle keeps the rights it was granted), and a link sends Bastion's writes
            elsewhere. A fresh folder created with its final permissions has neither problem.
      FAILURE: Returns Ok false with plain words (what happened, nothing was changed, what to
            do). Bastion then stops before it changes anything (fail closed).
      RETURN: @{ Ok = [bool]; Path = [string]; Message = [string] or $null }. Never throws.
    #>
    param([string]$Path = (Get-BastionDataRoot))
    $p = $Path.TrimEnd('\')
    $key = $p.ToLowerInvariant()
    $notice = $null
    $failText = "Bastion stopped before changing anything on your PC. It could not set up its data folder {0} safely: {1}. Restart the PC and start Bastion again. If this message comes back, download Bastion again from https://www.operationlockedin.com/bastion and contact us there."
    # Review 4 (M2): the move aside is one rename; when Windows refuses it, nothing was changed.
    $moveFailText = "Bastion stopped before changing anything on your PC. A folder {0} is already there, Bastion does not trust it ({1}), and Windows would not let Bastion move it aside; usually another program or another signed-in account has a file in it open. Nothing was changed. What to do: sign out every other account on this PC (or restart it), sign in as an administrator, delete the folder {0}, then start Bastion again."
    try {
        # Two rounds (review 4, L4): if another account creates the folder between Bastion's check
        # and its create, the second round moves that folder aside too, on the same run. If it is
        # still not safe after that, Bastion stops (fail closed).
        for ($round = 1; $round -le 2; $round++) {
            $exists = $false
            try { $exists = $null -ne (Get-Item -LiteralPath $p -Force -ErrorAction Stop) } catch { $exists = $false }
            if ($exists) {
                $check = Test-BastionDataFolderTrusted -Path $p
                if ($check.Ok) {
                    $script:BastionDataFolderVerified = $key
                    if ($notice) { $script:BastionDataFolderNotice = $notice }
                    return @{ Ok = $true; Path = $p; Message = $notice }
                }
                $aside = "{0}.untrusted-{1}" -f $p, (Get-Date -Format "yyyyMMdd-HHmmss")
                $n = 1
                while (Test-Path -LiteralPath $aside) { $n++; $aside = "{0}.untrusted-{1}-{2}" -f $p, (Get-Date -Format "yyyyMMdd-HHmmss"), $n }
                try {
                    Move-BastionFolderAside -Path $p -Destination $aside
                } catch {
                    $script:BastionDataFolderVerified = $null
                    # 16.0.3: plain words only. Windows' own reason (for example "Access to the path
                    # ... is denied.") is not shown; the log is not available yet at this point.
                    return @{ Ok = $false; Path = $p; Message = ($moveFailText -f $p, $check.Reason) }
                }
                $notice = ("Bastion found a folder {0} that it cannot trust: {1}. Another Windows account may have made it. Bastion renamed it to {2} and does not use anything in it; it is kept only for support. Bastion made a new data folder that only administrators can change." -f $p, $check.Reason, (Split-Path -Leaf $aside))
            }
            [void](New-BastionProtectedDirectory -Path $p -Kind Data)
            $check2 = Test-BastionDataFolderTrusted -Path $p
            if ($check2.Ok) {
                $script:BastionDataFolderVerified = $key
                if ($notice) { $script:BastionDataFolderNotice = $notice }
                return @{ Ok = $true; Path = $p; Message = $notice }
            }
            if ($round -ge 2) {
                $script:BastionDataFolderVerified = $null
                return @{ Ok = $false; Path = $p; Message = ($failText -f $p, $check2.Reason) }
            }
            # No Write-Log here: logging needs this folder (it would run this check again).
        }
        $script:BastionDataFolderVerified = $null
        return @{ Ok = $false; Path = $p; Message = ($failText -f $p, "it could not be made safe") }
    } catch {
        $script:BastionDataFolderVerified = $null
        # 16.0.3: plain words only (no exception text on screen).
        return @{ Ok = $false; Path = $p; Message = ($failText -f $p, "Windows reported an unexpected error") }
    }
}

function Move-BastionFolderAside {
    <#
    .SYNOPSIS
      Rename a folder that Bastion does not trust (16.0.2 review 4, M2).
    .DESCRIPTION
      [System.IO.Directory]::Move. Microsoft documents that it throws IOException when the folder
      or a file in it is being used by another process, when the destination exists or is on
      another volume, and UnauthorizedAccessException without permission
      (learn.microsoft.com/en-us/dotnet/api/system.io.directory.move, updated 2026-07-01, read
      December 14, 2026). That page does not promise the move is atomic (its Remarks describe it
      as create, move contents, delete). On Windows it is one Win32 MoveFile call in both runtimes
      Bastion supports: .NET (dotnet/runtime, FileSystem.Windows.cs, MoveDirectory) and .NET
      Framework for Windows PowerShell 5.1 (microsoft/referencesource, mscorlib/system/io/
      directory.cs, InternalMove), both read December 14, 2026; MoveFile on the same volume
      renames the folder as a whole. The destination is a sibling in C:\ProgramData, so it is the
      same volume. Move-Item, by contrast, may copy and delete. Throws on failure; the caller then
      changes nothing and tells the administrator what to do.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Destination)
    [System.IO.Directory]::Move($Path, $Destination)
}

function Resolve-BastionLogDirectory {
    <#
    .SYNOPSIS
      The data folder for this launch: always %ProgramData%\Bastion, set up and checked by
      Initialize-BastionDataFolder. $null (with the reason in BastionDataFolderNotice) when it
      cannot be made safe; the caller then stops before changing anything.
    .DESCRIPTION
      16.0.2 review 3: no other folder is ever used. Records an older version kept in
      C:\Temp\Bastion, flat C:\Temp, %LOCALAPPDATA%\Bastion or %TEMP%\Bastion are copied in
      file by file, after a trust check, by Import-BastionLegacyTempState.
    #>
    $r = Initialize-BastionDataFolder -Path (Get-BastionDataRoot)
    if (-not $r.Ok) {
        $script:BastionDataFolderNotice = $r.Message
        return $null
    }
    return $r.Path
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
    $script:BastionDataFolderVerified = $null
}

# Older versions kept data in these places. The flat folder had no Bastion subfolder.
$script:BastionLegacyFlatTempDir = "C:\Temp"
# (Plain strings: loading the modules runs no commands; see tests/SafetyNet.Tests.ps1.)
$script:BastionLegacyDataDirs = @(
    "C:\Temp\Bastion",
    $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA.TrimEnd('\') + "\Bastion" } else { $null }),
    $(if ($env:TEMP) { $env:TEMP.TrimEnd('\') + "\Bastion" } else { $null })
)
# Written in the data folder after the one-time copy from the older folders, so it runs once.
$script:BastionLegacyImportMarkerName = "Bastion-LegacyTempImport.json"
# Files copied from an older folder (each one only after its own trust check).
$script:BastionLegacyFileNames = @("Bastion-Config.json", "Bastion-LastApply.json", "Bastion-CveUndo.json", "Bastion-BrowserPolicies-State.json", "ms-msdt-follina-backup.reg")

function Get-BastionLegacySourceDir {
    <#
    .SYNOPSIS
      The older Bastion folder to copy from: the one (of C:\Temp\Bastion, %LOCALAPPDATA%\Bastion,
      %TEMP%\Bastion) with a trusted Bastion-Config.json or Bastion-LastApply.json, newest
      config first (the same choice older versions made). $null when none has one.
    #>
    $best = $null; $bestTime = [datetime]::MinValue
    $dataDir = ([string]$script:Config.LogDirectory).TrimEnd('\')
    foreach ($d in @($script:BastionLegacyDataDirs | Where-Object { $_ })) {
        if ($d.TrimEnd('\') -ieq $dataDir) { continue }
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        $has = $false; $t = [datetime]::MinValue
        foreach ($name in @("Bastion-Config.json", "Bastion-LastApply.json")) {
            $f = Join-Path $d $name
            if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
            if (-not (Test-BastionRecordFileTrusted -Path $f).Ok) { continue }
            $has = $true
            if ($name -eq "Bastion-Config.json") { try { $t = (Get-Item -LiteralPath $f -Force).LastWriteTimeUtc } catch {} }
        }
        if ($has -and ($null -eq $best -or $t -gt $bestTime)) { $best = $d; $bestTime = $t }
    }
    return $best
}

function Get-BastionLegacyUntrustedFolderList {
    <#
    .SYNOPSIS
      Older Bastion folders (C:\Temp\Bastion, %LOCALAPPDATA%\Bastion, %TEMP%\Bastion) that hold
      Bastion files, none of which passes the trust check, so none of them is used.
    .DESCRIPTION
      WHY (review 5, item 3): Get-BastionLegacySourceDir skips such a folder, so before this the
            customer was never told that an older undo record or saved choices were not used.
      RETURN: [object[]] of @{ Dir = [string]; Files = [string[]] ("name (reason)") }. Never throws.
    #>
    param([string]$Chosen)
    $out = [System.Collections.Generic.List[object]]::new()
    $dataDir = ([string]$script:Config.LogDirectory).TrimEnd('\')
    foreach ($d in @($script:BastionLegacyDataDirs | Where-Object { $_ })) {
        try {
            if ($d.TrimEnd('\') -ieq $dataDir) { continue }
            if ($Chosen -and $d.TrimEnd('\') -ieq $Chosen.TrimEnd('\')) { continue }
            if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
            $files = [System.Collections.Generic.List[string]]::new()
            $anyTrusted = $false
            foreach ($name in $script:BastionLegacyFileNames) {
                $f = Join-Path $d $name
                if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
                $t = Test-BastionRecordFileTrusted -Path $f
                if ($t.Ok) { $anyTrusted = $true; break }
                [void]$files.Add(("{0} ({1})" -f $name, $t.Reason))
            }
            if (-not $anyTrusted -and $files.Count -gt 0) { [void]$out.Add(@{ Dir = $d; Files = @($files) }) }
        } catch {
            Write-Log ("Could not check the older folder {0}: {1}" -f $d, $_.Exception.Message) -Level Warning -NoConsole
        }
    }
    return @($out)
}

function Import-BastionLegacyTempState {
    <#
    .SYNOPSIS
      Once: copy Bastion's files from an older data folder into %ProgramData%\Bastion, file by
      file, each only after it passes the trust check.
    .DESCRIPTION
      WHAT: Sources, in order: the older Bastion folder older versions would have used
            (Get-BastionLegacySourceDir), then the flat C:\Temp for anything still missing.
            For each of Bastion-Config.json, Bastion-LastApply.json, Bastion-CveUndo.json,
            Bastion-BrowserPolicies-State.json and ms-msdt-follina-backup.reg that the data folder
            does not have yet: the file is opened once and checked through that same open
            handle (Read-BastionTrustedRecordText: not a link, owned by Administrators, SYSTEM or
            TrustedInstaller, nobody else can change it, nobody has it open for writing), and
            the bytes read from that handle are written as a NEW file with locked permissions in
            the data folder. Nothing is moved; trust is never carried over with a folder. A
            file that fails is not copied and the message says why. Originals stay where they
            are. A marker file records that this ran.
      LIMIT (honest): a file in a folder a standard account could once write to can pass these
            checks if that account wrote it through a handle it opened before an older Bastion
            locked it. Undo therefore never turns Windows Firewall off or allows inbound
            connections by default, whatever a record says (16.0.2 review 4: every profile ends
            on, inbound ends blocked; Get-BastionFirewallProfileUndoPlan). It does not ask.
      REVIEW 5: an older folder whose files all fail the check is not used, and the customer is
            told once, with what to do (Get-BastionLegacyUntrustedFolderList).
      RETURN: [string[]] names copied (may be empty). Never throws.
    #>
    $dataDir = [string]$script:Config.LogDirectory
    if ([string]::IsNullOrWhiteSpace($dataDir)) { return @() }
    $marker = Join-Path $dataDir $script:BastionLegacyImportMarkerName
    if (Test-Path -LiteralPath $marker) { return @() }
    $sources = @()
    $legacyDir = $null
    try { $legacyDir = Get-BastionLegacySourceDir } catch { $legacyDir = $null }
    if ($legacyDir) { $sources += $legacyDir }
    $flat = [string]$script:BastionLegacyFlatTempDir
    if ($flat -and $flat.TrimEnd('\') -ine $dataDir.TrimEnd('\')) { $sources += $flat }
    $copied = [System.Collections.Generic.List[string]]::new()
    $refused = [System.Collections.Generic.List[string]]::new()
    $kept = [System.Collections.Generic.List[string]]::new()
    $failed = [System.Collections.Generic.List[string]]::new()
    $from = [System.Collections.Generic.List[string]]::new()
    $seen = $false
    try {
        foreach ($name in $script:BastionLegacyFileNames) {
            $dest = Join-Path $dataDir $name
            foreach ($src in $sources) {
                $srcFile = Join-Path $src $name
                if (-not (Test-Path -LiteralPath $srcFile -PathType Leaf)) { continue }
                $seen = $true
                if (Test-Path -LiteralPath $dest) { [void]$kept.Add($name); break }
                $read = Read-BastionTrustedRecordText -Path $srcFile -SkipFolderCheck
                if ($read.State -ne "Ok") {
                    [void]$refused.Add(("{0} in {1} ({2})" -f $name, $src, $read.Detail))
                    continue
                }
                try {
                    Write-BastionRecordFileAtomic -Path $dest -Bytes $read.Bytes
                    [void]$copied.Add($name)
                    if (-not $from.Contains($src)) { [void]$from.Add($src) }
                } catch {
                    [void]$failed.Add(("{0} ({1})" -f $name, $_.Exception.Message))
                }
                break
            }
        }
    } catch {
        Write-Log ("Copying older Bastion files failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        return @($copied)
    }
    # Review 5: an older folder whose files all failed the trust check is said out loud, once.
    $untrusted = @()
    try { $untrusted = @(Get-BastionLegacyUntrustedFolderList -Chosen $legacyDir) } catch { $untrusted = @() }
    if (-not $seen -and $untrusted.Count -eq 0) { return @() }
    foreach ($u in $untrusted) {
        Write-Status ("Bastion found files from an older version in {0} but did not use them, because another Windows account could have changed them: {1}. They were left where they were. Your saved choices start from Bastion's defaults (check main menu 4). Undo cannot reverse an Apply made by that older version: to go back to how this PC was before it, use Windows System Restore; or run Apply again (main menu 8), so Bastion makes a new undo record it can trust." -f $u.Dir, ($u.Files -join "; ")) "Warn"
    }
    if ($copied.Count -gt 0) {
        Write-Status ("Bastion now keeps its records in {0}, a folder only administrators can change. It copied {1} from the older folder {2}. The originals were left there; Bastion does not use them any more." -f $dataDir, ($copied -join ", "), ($from -join " and ")) "Info"
    }
    if ($kept.Count -gt 0) {
        Write-Log ("Older copies were not used because {0} already has them: {1}" -f $dataDir, ($kept -join ", ")) -NoConsole
    }
    if ($refused.Count -gt 0) {
        Write-Status ("Bastion did not copy these older files, because another Windows account could have changed them: {0}. They were left where they were and Bastion does not use them. For your saved choices, Bastion starts with its default choices (check main menu 4). For an undo record, Undo cannot reverse that older Apply; System Restore still can." -f ($refused -join "; ")) "Warn"
    }
    if ($failed.Count -gt 0) {
        # Not marked done: the next start tries again.
        Write-Status ("Bastion could not copy these older files: {0}. Nothing was changed. Bastion tries again the next time it starts." -f ($failed -join "; ")) "Warn"
        return @($copied)
    }
    try {
        $note = [ordered]@{ ImportedAt = (Get-Date -Format "yyyy-MM-dd HH:mm"); From = @($sources); Copied = @($copied); NotCopied = @($refused); NotUsedFolders = @($untrusted | ForEach-Object { [string]$_.Dir }); AlreadyPresent = @($kept) }
        Write-BastionRecordFileAtomic -Path $marker -Content ($note | ConvertTo-Json -Depth 4)
    } catch {
        Write-Log ("Could not write {0}: {1}" -f $marker, $_.Exception.Message) -Level Warning -NoConsole
    }
    return @($copied)
}

function Restore-BastionInterruptedRecords {
    <#
    .SYNOPSIS
      At start: put back a record that a crash or power cut left only as its ReplaceFile backup
      (<record>.replaced-<id>.tmp), if that backup passes the trust check.
    .DESCRIPTION
      WHY (16.0.2 review 3): Windows ReplaceFile first moves the old record to the backup name,
            then moves the new one in. A stop between the two left no record at all, so the next
            Undo said there was nothing to undo. Only a backup that passes
            Read-BastionTrustedRecordText (in the checked data folder) is used; it is copied
            back as a new locked file. Leftover "saving" temporary files are removed when the
            record is present again. Nothing else is touched.
      RETURN: [string[]] records put back. Never throws.
    #>
    $dir = [string]$script:Config.LogDirectory
    $done = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return @() }
    foreach ($name in @("Bastion-LastApply.json", "Bastion-CveUndo.json", "Bastion-Config.json")) {
        try {
            $record = Join-Path $dir $name
            $backups = @(Get-ChildItem -LiteralPath $dir -Filter ("{0}.replaced-*.tmp" -f $name) -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending)
            if (-not (Test-Path -LiteralPath $record) -and $backups.Count -gt 0) {
                $read = Read-BastionTrustedRecordText -Path $backups[0].FullName
                if ($read.State -eq "Ok") {
                    Write-BastionRecordFileAtomic -Path $record -Bytes $read.Bytes
                    [void]$done.Add($name)
                    Write-Log ("Put back {0} from {1} (left by an interrupted save)" -f $name, $backups[0].Name) -Level Warning -NoConsole
                } else {
                    Write-Log ("Did not put back {0} from {1}: {2}" -f $name, $backups[0].Name, $read.Detail) -Level Warning -NoConsole
                    continue
                }
            }
            if (Test-Path -LiteralPath $record) {
                foreach ($tmp in @(Get-ChildItem -LiteralPath $dir -Filter ("{0}.*.tmp" -f $name) -File -Force -ErrorAction SilentlyContinue)) {
                    if ($tmp.Name -notmatch '\.(replaced|saving)-[0-9a-f]{32}\.tmp$') { continue }
                    try { Remove-Item -LiteralPath $tmp.FullName -Force -ErrorAction Stop } catch {}
                }
            }
        } catch {
            Write-Log ("Checking for an interrupted save of {0} failed: {1}" -f $name, $_.Exception.Message) -Level Warning -NoConsole
        }
    }
    if ($done.Count -gt 0) {
        Write-Status ("Bastion was stopped while saving last time. It put back the last complete copy of: {0}. Nothing on your PC was changed." -f ($done -join ", ")) "Info"
    }
    return @($done)
}

function Ensure-BastionPaths {
    <#
    .SYNOPSIS
      Make sure the data folder and its subfolders exist and the folder was checked this session.
    .DESCRIPTION
      WHAT: Runs on every log line, so it is cheap once the folder was checked: Test-Path only.
            When the folder is not bound yet, or was not checked this session, or has gone
            missing, it runs Initialize-BastionDataFolder (create with locked permissions, or
            move an untrusted folder aside). The subfolders BastionInstallers and
            browser-policy-backups are created with the same permissions at creation.
            Every record read and write checks the folder again in full (Test-BastionDataFolderTrusted).
      RETURN: $true on success; $false after a plain message (the caller stops before changing
            anything).
    #>
    try {
        $dir = [string]$script:Config.LogDirectory
        if ([string]::IsNullOrWhiteSpace($dir)) {
            $dir = Resolve-BastionLogDirectory
            if (-not $dir) { throw [System.Exception]::new([string]$script:BastionDataFolderNotice) }
            Bind-BastionDataPaths -LogDirectory $dir
        }
        $key = $dir.TrimEnd('\').ToLowerInvariant()
        if ($script:BastionDataFolderVerified -ne $key -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
            $r = Initialize-BastionDataFolder -Path $dir
            if (-not $r.Ok) { throw [System.Exception]::new([string]$r.Message) }
            if ($r.Message) { $script:BastionDataFolderNotice = $r.Message }
        }
        foreach ($sub in @($script:tempDir, (Join-Path $dir "browser-policy-backups"))) {
            if ($sub -and -not (Test-Path -LiteralPath $sub)) { [void](New-BastionProtectedDirectory -Path $sub -Kind Data) }
        }
        if (-not $script:sessionFile) {
            $script:sessionFile = Join-Path $dir "Bastion-Session.json"
        }
        return $true
    } catch {
        Write-Host ("  ERROR: {0}" -f $_.Exception.Message) -ForegroundColor Red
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
        # Locked at creation and swapped in, in the checked data folder (review 3).
        Write-BastionRecordFileAtomic -Path $path -Content ($data | ConvertTo-Json -Depth 8)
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
    $st = Get-BastionJsonFileState -Path $path
    if ($st.State -eq "Missing") { return }
    if ($st.State -ne "Ok") {
        Write-Log ("Browser policy state not used ({0}): {1}" -f $st.Detail, $path) -Level Warning -NoConsole
        return
    }
    try {
        $data = $st.Data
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
        Write-BastionRecordFileAtomic -Path $script:sessionFile -Content ($data | ConvertTo-Json -Depth 8)
        Write-Log ("Session snapshot written: {0}" -f $script:sessionFile) -NoConsole
    } catch {
        Write-Log ("Session snapshot failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
    }
}

function Test-BastionDefenderTaskOutsideDataFolder {
    <#
    .SYNOPSIS
      True unless the daily Defender health task runs exactly what Install-BastionDefenderHealthTask
      registers: one action, Windows PowerShell from System32, running
      Bastion-DefenderUpdateHealth.ps1 from Bastion's data folder with the same arguments. Anything
      else (for example C:\Temp\Bastion from an older version, or a data-folder path that only
      appears somewhere in the arguments) counts as outside. Pure (reads the task object).
    #>
    param($Task, [string]$DataDir)
    $dir = ([string]$DataDir).TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($dir)) { return $true }
    $actions = @(@($Task.Actions) | Where-Object { $null -ne $_ })
    if ($actions.Count -ne 1) { return $true }
    $wantArgs = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $dir "Bastion-DefenderUpdateHealth.ps1")
    $wantExe = Join-Path ([string]$env:SystemRoot) "System32\WindowsPowerShell\v1.0\powershell.exe"
    $argsOk = [string]::Equals(([string]$actions[0].Arguments).Trim(), $wantArgs, [StringComparison]::OrdinalIgnoreCase)
    $exeOk = [string]::Equals(([string]$actions[0].Execute).Trim(), $wantExe, [StringComparison]::OrdinalIgnoreCase)
    return (-not ($argsOk -and $exeOk))
}

function Resolve-BastionOldDefenderHealthTask {
    <#
    .SYNOPSIS
      At start: when the daily Defender health task an older Bastion set up still runs a script
      as SYSTEM from an older folder (for example C:\Temp\Bastion), explain the risk plainly and
      ask (capital Y or N) what to do. Never silently, and never leaves a SYSTEM task pointing at
      a folder other accounts may change (16.0.2 review 4, H2).
    .DESCRIPTION
      Y (recommended): Install-BastionDefenderHealthTask writes a new locked copy of the script
         into the checked data folder and points the task there; the copy is read back through
         Read-BastionTrustedRecordText and the task is read again. If either check fails, the
         task is turned off instead.
      N (or no valid answer): the old task is turned off (Disable-ScheduledTask). It stays off
         until the owner installs it again (Recovery, main menu 9 > 6 > Defender > 5, option 4).
      An old task that is already turned off is only mentioned.
      WHY: a script that runs as SYSTEM must live where only administrators can change it. On a
         default Windows install, any signed-in account can create folders at the root of C:\,
         so C:\Temp may be one that a standard account made and can change.
    #>
    try {
        $path = $script:BastionDefenderHealthTaskPath; if (-not $path) { $path = "\" }
        $name = $script:BastionDefenderHealthTaskName; if (-not $name) { $name = "BastionDefenderUpdateHealth" }
        $task = Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction SilentlyContinue
        if (-not $task) { return }
        $dir = ([string]$script:Config.LogDirectory).TrimEnd('\')
        if (-not (Test-BastionDefenderTaskOutsideDataFolder -Task $task -DataDir $dir)) { return }
        $runs = (@($task.Actions) | ForEach-Object { [string]$_.Arguments }) -join " "
        if ([string]$task.State -eq "Disabled") {
            Write-Status ("The daily Defender health task from an older Bastion is turned off. It points at an older folder, so it stays off. To use it again: Recovery (main menu 9) > 6 > Defender > 5, choose 5 to remove it, then 4 to install it into {0}." -f $dir) "Info"
            return
        }
        Write-Host ""
        Write-Host "  Important: a security risk from an older Bastion" -ForegroundColor Yellow
        Write-Host "  An older Bastion set up a daily Defender check that runs as SYSTEM, the most powerful account" -ForegroundColor White
        Write-Host "  in Windows, from a folder that other accounts on this PC may be able to change:" -ForegroundColor White
        Write-Host ("    {0}" -f $runs) -ForegroundColor DarkGray
        Write-Host "  A program running as a standard account could change that script, and Windows would then run" -ForegroundColor White
        Write-Host "  it with full control of this PC." -ForegroundColor White
        Write-Host ("  Y (recommended): Bastion writes a fresh copy into {0}, a folder only administrators can" -f $dir) -ForegroundColor White
        Write-Host "     change, checks it, and points the task there. The check keeps working as before." -ForegroundColor White
        Write-Host "  N: Bastion turns the old task off. It stays off until you install it again" -ForegroundColor White
        Write-Host "     (Recovery, main menu 9 > 6 > Defender > 5, option 4)." -ForegroundColor White
        $answer = Read-BastionExactYesNo -Prompt "  Type Y to move it, or N to turn it off"
        if ($answer -eq "Y") {
            $moved = $false
            $why = ""
            try {
                $scriptPath = Install-BastionDefenderHealthTask
                $read = Read-BastionTrustedRecordText -Path $scriptPath
                $again = Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction Stop
                if ($read.State -ne "Ok") { $why = ("the new copy did not pass Bastion's check ({0})" -f $read.Detail) }
                elseif (Test-BastionDefenderTaskOutsideDataFolder -Task $again -DataDir $dir) { $why = "the task still points at the old folder" }
                else { $moved = $true }
            } catch { $why = $_.Exception.Message }
            if ($moved) {
                Write-Status ("The daily Defender health task now runs a locked copy from {0}. The old script was left where it was; you can delete it." -f $dir) "Applied"
                return
            }
            Write-Status ("Bastion could not move the task safely ({0}), so it turns the task off instead." -f $why) "Warn"
        } elseif ($answer -ne "N") {
            Write-Status "No answer was given, so Bastion turns the old task off (the safe choice)." "Warn"
        }
        # N, no answer, or a move that could not be checked: turn the task off, whatever it points at.
        try {
            $current = Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction Stop
            Disable-ScheduledTask -InputObject $current -ErrorAction Stop | Out-Null
            Write-Status "The old daily Defender health task is turned off. To use it again: Recovery (main menu 9) > 6 > Defender > 5, option 4." "Applied"
        } catch {
            Write-Status ("Bastion could not turn the old Defender health task off ({0}). Please do it yourself: press Start, type Task Scheduler, open it, find {1} in the Task Scheduler Library, right-click it and choose Disable." -f $_.Exception.Message, $name) "Failed"
        }
    } catch {
        Write-Log ("Could not check the Defender health task: {0}" -f $_.Exception.Message) -NoConsole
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

    # The data folder was just set up: say so plainly if an untrusted one was moved aside.
    if ($script:BastionDataFolderNotice) {
        Write-Status $script:BastionDataFolderNotice "Warn"
        $script:BastionDataFolderNotice = $null
    }
    # A save that a crash interrupted can leave only its backup copy: put it back (review 3).
    [void](Restore-BastionInterruptedRecords)
    # Older layouts: copy Bastion's own files in once, file by file, each after a trust check.
    [void](Import-BastionLegacyTempState)
    # An older version's daily Defender task may still run a script from the old folder (review 4).
    Resolve-BastionOldDefenderHealthTask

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
      WHAT: Checks the data folder first (Test-BastionDataFolderTrusted: a record is only ever
            written into the checked Bastion data folder). Writes Content (UTF-8) or Bytes to a
            NEW file <name>.saving-<id>.tmp created with SYSTEM and Administrators permissions
            given at creation (Write-BastionProtectedNewFile, review 3: no Out-File then Set-Acl),
            flushed to disk, then swaps it in: [IO.File]::Replace when the record exists (Windows
            ReplaceFile, same volume), [IO.File]::Move when it does not. The final file is
            locked down again, because Replace keeps the old file's permissions.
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
        [AllowEmptyString()][string]$Content = "",
        [byte[]]$Bytes = $null
    )
    $dir = Split-Path -Parent $Path
    $leaf = Split-Path -Leaf $Path
    $folder = Test-BastionDataFolderTrusted -Path $dir
    if (-not $folder.Ok) { throw ("the Bastion data folder {0} is not safe to write to ({1})" -f $dir, $folder.Reason) }
    $id = [guid]::NewGuid().ToString("N")
    $tmp = Join-Path $dir ("{0}.saving-{1}.tmp" -f $leaf, $id)
    $bak = Join-Path $dir ("{0}.replaced-{1}.tmp" -f $leaf, $id)
    try {
        if ($null -ne $Bytes) {
            $fs = New-BastionProtectedFileStream -Path $tmp
            try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
        } else {
            Write-BastionProtectedNewFile -Path $tmp -Content $Content
        }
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
    param([Parameter(Mandatory)][string]$Path, $Security = $null)
    try {
        $facts = Get-BastionFileAclFacts -Path $Path -Security $Security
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

function Read-BastionTrustedRecordText {
    <#
    .SYNOPSIS
      Open a record file ONCE, check it through that open handle, and read it from that handle.
    .DESCRIPTION
      WHAT: (1) Unless SkipFolderCheck (only for copying from an older folder), the folder it is
            in must pass Test-BastionDataFolderTrusted. (2) The file must not be a link. (3) It is
            opened for reading with sharing "read only", so nobody can write to it while Bastion
            has it open, and the open fails if someone already has it open for writing.
            (4) Owner and writers are read from that handle (Get-BastionStreamSecurity), not by
            path again, and checked like Test-BastionRecordFileTrusted. (5) The bytes are read
            from the same handle.
      WHY (16.0.2 review 3): checking a file by path and then opening it by path again left a
            gap in which the file could be swapped.
      RETURN: PSCustomObject @{ State = Missing|Ok|Untrusted|Unreadable; Text; Bytes; Detail }.
            Never throws.
    #>
    param([Parameter(Mandatory)][string]$Path, [switch]$SkipFolderCheck)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [PSCustomObject]@{ State = "Missing"; Text = $null; Bytes = $null; Detail = $null }
    }
    if (-not $SkipFolderCheck) {
        $folder = Test-BastionDataFolderTrusted -Path (Split-Path -Parent $Path)
        if (-not $folder.Ok) {
            return [PSCustomObject]@{ State = "Untrusted"; Text = $null; Bytes = $null; Detail = ("the folder it is in is not safe: {0}" -f $folder.Reason) }
        }
    }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (([int]$item.Attributes -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return [PSCustomObject]@{ State = "Untrusted"; Text = $null; Bytes = $null; Detail = "it is a link to another file" }
        }
    } catch {
        return [PSCustomObject]@{ State = "Unreadable"; Text = $null; Bytes = $null; Detail = [string]$_.Exception.Message }
    }
    $fs = $null
    try {
        try {
            $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        } catch {
            $why = $_.Exception.Message
            if ($_.Exception.InnerException) { $why = $_.Exception.InnerException.Message }
            return [PSCustomObject]@{ State = "Unreadable"; Text = $null; Bytes = $null; Detail = ("it could not be opened, or another program has it open for writing ({0})" -f $why) }
        }
        $sec = $null
        try { $sec = Get-BastionStreamSecurity -Stream $fs } catch {
            return [PSCustomObject]@{ State = "Untrusted"; Text = $null; Bytes = $null; Detail = ("Bastion could not check who owns it ({0})" -f $_.Exception.Message) }
        }
        $trust = Test-BastionRecordFileTrusted -Path $Path -Security $sec
        if (-not $trust.Ok) {
            return [PSCustomObject]@{ State = "Untrusted"; Text = $null; Bytes = $null; Detail = [string]$trust.Reason }
        }
        if ($fs.Length -gt 16MB) {
            return [PSCustomObject]@{ State = "Unreadable"; Text = $null; Bytes = $null; Detail = "the file is far larger than any Bastion record" }
        }
        $buf = New-Object byte[] ([int]$fs.Length)
        $off = 0
        while ($off -lt $buf.Length) {
            $n = $fs.Read($buf, $off, $buf.Length - $off)
            if ($n -le 0) { break }
            $off += $n
        }
        $ms = New-Object System.IO.MemoryStream(, $buf)
        $sr = New-Object System.IO.StreamReader($ms, (New-Object System.Text.UTF8Encoding($false)), $true)
        $text = $sr.ReadToEnd()
        $sr.Dispose()
        return [PSCustomObject]@{ State = "Ok"; Text = $text; Bytes = $buf; Detail = $null }
    } catch {
        return [PSCustomObject]@{ State = "Unreadable"; Text = $null; Bytes = $null; Detail = [string]$_.Exception.Message }
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

# (16.0.2 review 3) Set-BastionSensitiveDirectoryAcl, which locked a data folder AFTER it existed,
# is gone: the data folder is created with its permissions (Initialize-BastionDataFolder) and a
# folder that fails the check is moved aside, never relocked and adopted.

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
        Write-Status ("Bastion could not save your choices. {0} {1}" -f $kept, (Get-BastionDataFolderWriteProblemText -Exception $_.Exception -Folder ([string]$script:Config.LogDirectory))) "Warn"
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
    # Owner check first (16.0.2), through one open handle (review 3): a config another account
    # owns or can change is not used. It is moved aside (kept for support) so Bastion starts from
    # its defaults and saves a fresh one.
    $cfgState = Get-BastionJsonFileState -Path $script:configFile
    if ($cfgState.State -eq "Missing") { return }
    if ($cfgState.State -eq "Untrusted") {
        $aside = Backup-BastionUnreadableFile -Path $script:configFile -Tag "untrusted"
        $where = if ($aside) { ("It was moved to {0} for support." -f (Split-Path -Leaf $aside)) } else { "It could not be moved aside and was left as it is." }
        Write-Status ("Bastion did not use your saved choices ({0}): {1}. Another Windows account may have written that file. Bastion starts with its default choices for this session; nothing on your PC was changed. {2} Check your choices in main menu 4 before you run Apply." -f $script:configFile, $cfgState.Detail, $where) "Warn"
        return
    }
    if ($cfgState.State -ne "Ok") {
        Write-Log ("Saved choices could not be read: {0}" -f $cfgState.Detail) -Level Warning -NoConsole
        Write-Status ("Bastion could not read your saved choices ({0}): the file is damaged or incomplete. Bastion starts with its default choices for this session; nothing on your PC was changed. Check your choices in main menu 4 before you run Apply." -f $script:configFile) "Warn"
        return
    }
    try {
        $data = $cfgState.Data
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

function Test-BastionMutexOwnerTrusted {
    <#
    .SYNOPSIS
      True only when the single-instance mutex is owned by Administrators or SYSTEM. Pure.
    .DESCRIPTION
      Review 5: an owner Bastion cannot read (empty or $null) counts as another account's, so a
      standard account holding the name cannot stop Bastion from starting.
    #>
    param([string]$OwnerSid)
    if ([string]::IsNullOrWhiteSpace($OwnerSid)) { return $false }
    return (@("S-1-5-32-544", "S-1-5-18") -contains $OwnerSid)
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
            Undo turns on only the group's rules that Windows turns on by default (review 5),
            because the file cannot say which rules were off before.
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
            whole-group records). A legacy plaintext RdpHostPrior is dropped (review 4).
      SIDE EFFECTS: Overwrites undo file. Never invents file without caller Apply.
      RETURN (16.0.2 review 3): $true only when the record was written; $false otherwise (with a
            plain message). Apply changes nothing in a part whose record was not saved.
      SECURITY: Plaintext DNS/RDP priors never written. An earlier blob this Windows
            user cannot decrypt is kept as it is, never replaced by a later capture
            (another administrator may still restore it); no plaintext fallback.
    #>
    if (-not (Ensure-BastionPaths)) { return $false }
    $hadRecord = $false
    try {
        if ($Data -isnot [hashtable]) {
            Write-Log "Save-UndoData expected hashtable" -Level Warning
            return $false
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
                Write-Status ("Bastion's earlier undo record ({0}) {1}, and it could not be moved aside, so it was left as it is. The undo record for this Apply was NOT saved, so Bastion does not change the parts it could not record. System Restore can still take the PC back if you need it." -f $script:undoFile, $problem) "Failed"
                return $false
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
        # hardened state). Legacy plaintext priors are not used (review 4).
        $wroteNewRdp = $false
        if ($Data.ContainsKey("RdpHostPrior") -and $Data["RdpHostPrior"]) {
            $prior = $Data["RdpHostPrior"]
            $keepEarlierBlob = $false
            if ($existing -and $existing.RdpHostPriorProtected) {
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
            }
            # A plaintext RdpHostPrior from an intermediate build is untrusted and never carried
            # into the DPAPI record (16.0.2 review 4).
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
        return $true
    } catch {
        # VM finding 4: the raw exception (with its .tmp path) goes to the log only, and the
        # customer sees the message once per Apply, not once per part that tries to save.
        Write-Log ("Undo record save failed: {0}" -f $_.Exception.Message) -Level Warning -NoConsole
        if (-not $script:BastionUndoSaveProblemShown) {
            $script:BastionUndoSaveProblemShown = $true
            $kept = ""
            if ($hadRecord) { $kept = " The earlier undo record was kept as it was." }
            Write-Status ("Bastion could not save the undo record for this Apply.{0} Bastion does not change the parts it could not record. System Restore can still take the PC back if you need it. {1}" -f $kept, (Get-BastionDataFolderWriteProblemText -Exception $_.Exception -Folder ([string]$script:Config.LogDirectory))) "Failed"
        }
        return $false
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
      Decrypt the RDP host prior from undo (DPAPI only).
    .DESCRIPTION
      WHAT: Reads RdpHostPriorProtected only.
      WHY (16.0.2 review 4): a plaintext RdpHostPrior (intermediate builds) is not trusted and is
            never used or re-saved. Undo never turns Remote Desktop on anyway.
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
    # One open handle: checked, then read (Read-BastionTrustedRecordText, review 3).
    $read = Read-BastionTrustedRecordText -Path $Path
    if ($read.State -ne "Ok") {
        return [PSCustomObject]@{ State = $read.State; Data = $null; Detail = $read.Detail }
    }
    try {
        $raw = $read.Text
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
    # VM finding 9: the parser's own text (for example "Invalid object passed in ...") goes to the
    # log only.
    Write-Log ("Record could not be read: {0}" -f $FileState.Detail) -Level Warning -NoConsole
    return "could not be read (the file is damaged or incomplete)"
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
    param([Parameter(Mandatory)][string]$Path, [ValidateSet("unreadable", "untrusted", "unprotected")][string]$Tag = "unreadable")
    try {
        $dir = Split-Path -Parent $Path
        # Review 3: when the data folder itself fails its check, nothing in it is moved or
        # written (the caller then saves nothing and says so).
        $folder = Test-BastionDataFolderTrusted -Path $dir
        if (-not $folder.Ok) { throw ("the Bastion data folder is not safe ({0})" -f $folder.Reason) }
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

# One Apply (or DNS Apply, or CVE fix) at a time (16.0.2 review 3): the answer to the older-record
# question is asked ONCE and used for both the undo record and the CVE undo record, and a "set
# aside" waits here until the owner types YES. Cancel = nothing renamed.
$script:BastionOlderRecordSession = $null

function Start-BastionOlderRecordSession {
    <#
    .SYNOPSIS
      Start a new Apply-style run: forget any earlier answer and any waiting "set aside".
    #>
    $script:BastionOlderRecordSession = @{ Answer = $null; Pending = [System.Collections.Generic.List[object]]::new() }
}

function Stop-BastionOlderRecordSession {
    <#
    .SYNOPSIS
      End the run without renaming anything (cancel, or any early stop before YES).
    #>
    $script:BastionOlderRecordSession = $null
}

function Complete-BastionOlderRecordSession {
    <#
    .SYNOPSIS
      After the owner typed YES (and before anything changes): set aside the older records the
      owner chose Y for. RETURN @{ Ok; Message }. Not Ok: the caller must stop and change nothing.
    #>
    $s = $script:BastionOlderRecordSession
    $script:BastionOlderRecordSession = $null
    if ($null -eq $s -or $s.Pending.Count -eq 0) { return @{ Ok = $true; Message = $null } }
    $done = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @($s.Pending)) {
        if (-not (Test-Path -LiteralPath $p.Path)) { continue }
        try {
            $dest = Get-BastionRetiredRecordPath -Path $p.Path
            Move-Item -LiteralPath $p.Path -Destination $dest -ErrorAction Stop
            Set-BastionSensitiveFileAcl -Path $dest
            Write-Log ("Owner chose to set aside the {0}; set aside as {1}" -f $p.What, $dest) -NoConsole
            [void]$done.Add(("The old {0} was set aside as {1} (kept for support)." -f $p.What, (Split-Path -Leaf $dest)))
        } catch {
            return @{ Ok = $false; Message = ("Nothing was changed. Bastion could not set the old {0} aside ({1}). Move the file {2} out of that folder (for example to your Desktop), then try again." -f $p.What, $_.Exception.Message, $p.Path) }
        }
    }
    return @{ Ok = $true; Message = ($done -join " ") }
}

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
            YES prompt of Apply, Undo or the CVE fixes (16.0.2 review 2, BL1; wording review 3):
              Y = set the old record aside (renamed to <name>.undone-<time>.json, locked down,
                  kept for support) and start fresh;
              N = keep using it (remembered for this record for the rest of the session);
              anything else re-asks; 12 invalid answers cancel.
            Each answer says what it MEANS for Undo. If unsure, N is recommended: it keeps the
            only way Bastion has to turn back on what that version turned off, and the owner can
            still check each setting; Y throws that away for good (review 3).
            -Defer (Apply, DNS Apply, CVE fixes): Y only queues the rename until the owner types
            YES (Complete-BastionOlderRecordSession); cancel leaves the file as it was. Inside one
            session the first answer is reused, so the owner is asked once.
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
        $Data,
        [switch]$Defer
    )
    if (-not (Test-BastionRecordFromOlderVersion -Data $Data)) { return @{ Ok = $true; Decision = "Current"; Message = $null } }
    $what = $(if ($Kind -eq "Undo") { "undo record" } else { "CVE undo record" })
    $session = $null
    if ($Defer) {
        if ($null -eq $script:BastionOlderRecordSession) { Start-BastionOlderRecordSession }
        $session = $script:BastionOlderRecordSession
    }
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
    $answer = $null
    if ($session -and $session.Answer) {
        # Asked once per Apply: the same answer covers the undo record and the CVE undo record.
        $answer = $session.Answer
    } else {
        Write-Host ""
        if ($Kind -eq "Undo") {
            Write-Host ("  Bastion found an undo record from an older version ({0})." -f $ver) -ForegroundColor Yellow
            Write-Host "  That version did not mark its record as used after Undo, so Bastion cannot tell" -ForegroundColor Yellow
            Write-Host "  whether you already ran Undo with it. You choose what happens to it:" -ForegroundColor Yellow
        } else {
            Write-Host ("  Bastion found a CVE undo record from an older version ({0})." -f $ver) -ForegroundColor Yellow
            Write-Host "  That version did not mark its record as used after you reverted the CVE fixes, so" -ForegroundColor Yellow
            Write-Host "  Bastion cannot tell whether you already reverted them. You choose what happens to it:" -ForegroundColor Yellow
        }
        Write-Host ""
        Write-Host ("    N = keep the record (recommended if you are not sure). Undo can still turn back on what Bastion {0} turned off." -f $ver) -ForegroundColor White
        Write-Host "        If you already ran Undo with that version, a later Undo may also reverse changes you made" -ForegroundColor White
        Write-Host "        yourself since then (for example turn a service you switched off back on). Undo shows the list first." -ForegroundColor White
        Write-Host ("    Y = set the record aside. Undo will no longer turn back on what Bastion {0} turned off; only" -f $ver) -ForegroundColor White
        Write-Host "        System Restore can. Choose Y only if you are sure you already ran Undo. The file is kept for support." -ForegroundColor White
        if ($Defer) {
            Write-Host "  Nothing is changed until you type YES at the next step." -ForegroundColor DarkGray
        }
        $answer = Read-BastionExactYesNo -Prompt "  Type N or Y (capital letter)"
        if ($session -and ($answer -ceq "N" -or $answer -ceq "Y")) { $session.Answer = $answer }
    }
    if ($answer -ceq "N") {
        $script:BastionLegacyRecordKept[$key] = $true
        Write-Log ("Owner chose to keep the {0} from {1}: {2}" -f $what, $ver, $Path) -NoConsole
        return @{ Ok = $true; Decision = "Keep"; Message = $null }
    }
    if ($answer -cne "Y") {
        Write-Log ("Question about the {0} from {1} was cancelled; nothing changed." -f $what, $ver) -NoConsole
        return @{ Ok = $false; Decision = "Cancel"; Message = "Nothing was changed. No answer was given to the question about the older record; run it again and type N or Y." }
    }
    if ($session) {
        [void]$session.Pending.Add(@{ Path = $Path; What = ("{0} from {1}" -f $what, $ver) })
        return @{ Ok = $true; Decision = "SetAside"; Message = ("The old {0} will be set aside (kept for support) when you type YES. If you cancel, it stays as it is." -f $what) }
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
            -Defer: a "set aside" waits for YES (Complete-BastionOlderRecordSession).
      RETURN: @{ Ok = [bool]; Message = [string] or $null }.
    #>
    param([switch]$Defer)
    $st = Read-BastionUndoRecordState
    if ($st.State -eq "Ok") {
        if (-not (Test-BastionUndoRecordHasWork -UndoData $st.Data)) { return @{ Ok = $true; Message = $null } }
        $q = Resolve-BastionOlderVersionRecord -Kind Undo -Path $script:undoFile -Data $st.Data -Defer:$Defer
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
