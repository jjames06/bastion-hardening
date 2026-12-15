#Requires -Version 5.1
# CODEMAP FILE: tests/RealAcl.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Pure tests that run Bastion's REAL permission checks (Get-BastionFileAclFacts and the
#       folder checks built on it) against real folders, read only: the system drive root, the
#       real ProgramData folder, and TestDrive folders given real permission rules. Every other
#       test file mocks Get-BastionFileAclFacts; review 3 found a blocker (a parameter and a local
#       variable that differ only in case) that those mocks hid, so this file never mocks it.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Get-BastionFileAclFacts, Get-BastionInstallPathProblem, New-BastionInstallRootFolder,
#        Get-BastionDataFolderProblem, Initialize-BastionDataFolder, New-BastionProtectedDirectory,
#        Write-BastionRecordFileAtomic, Read-BastionTrustedRecordText (TestDrive only),
#        Enter-BastionSingleInstance (test-only lock names).
# Invariants: Safety net installed first. Outside TestDrive only Get-Acl and Get-Item run (read
#             only). Permission changes are made only on TestDrive folders, with the real Set-Acl
#             cmdlet called directly (the safety net keeps Set-Acl a no-op for Bastion's own calls).
# Map: docs/TESTING.md.

BeforeDiscovery {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $script:Elevated = (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    # -RealAclReader: every other test file mocks the ACL reader. This one never does.
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion") -RealAclReader
    Mock Write-Host { }
    Mock Write-EventLog { }
    Mock New-EventLog { }

    $script:RealSetAcl = Get-Command -Name Set-Acl -CommandType Cmdlet
    $script:RealNewItem = Get-Command -Name New-Item -CommandType Cmdlet
    $script:Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    function New-TestFolderWithRule {
        <# A TestDrive folder that keeps its inherited rules plus one extra rule (real Set-Acl). #>
        param([string]$Path, [string]$Sid, [System.Security.AccessControl.FileSystemRights]$Rights,
            [string]$Type = "Allow", [string]$Inherit = "None", [string]$Propagate = "None")
        & $script:RealNewItem -ItemType Directory -Path $Path -Force | Out-Null
        if ($Sid) {
            $acl = Get-Acl -LiteralPath $Path
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier($Sid)), $Rights,
                [System.Security.AccessControl.InheritanceFlags]$Inherit,
                [System.Security.AccessControl.PropagationFlags]$Propagate,
                [System.Security.AccessControl.AccessControlType]$Type)
            $acl.AddAccessRule($rule)
            & $script:RealSetAcl -LiteralPath $Path -AclObject $acl
        }
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "The real ACL reader is used here (nothing mocked)" {
    It "Get-BastionFileAclFacts is the real function, not a mock" {
        (Get-Command -Name Get-BastionFileAclFacts).CommandType | Should -Be "Function"
        (Get-Command -Name Get-BastionFileAclFacts).ScriptBlock.ToString() | Should -Match "GetAccessRules"
    }
}

Describe "Install folders: the real system drive root (read only)" {
    BeforeAll {
        $script:SysRoot = ($env:SystemDrive.TrimEnd('\') + '\')
        # What a default Windows install gives other accounts on the system drive root: create
        # folders (and read). Only then is the expectation below meaningful on this machine.
        $acl = Get-Acl -LiteralPath $script:SysRoot
        $trustedRoot = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
        $script:RootLooksDefault = $true
        foreach ($r in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ([string]$r.AccessControlType -ne "Allow") { continue }
            if (([int]$r.PropagationFlags -band 2) -ne 0) { continue }
            if ($trustedRoot -contains $r.IdentityReference.Value) { continue }
            $rights = [int64]([int]$r.FileSystemRights); if ($rights -lt 0) { $rights += 4294967296 }
            # Allowed on a default root: list/read/execute/synchronise (0x1200A9) and create folders (0x4).
            if (($rights -band (-bnot [int64]0x1200AD)) -ne 0) { $script:RootLooksDefault = $false }
        }
    }

    It "a new folder on a default system drive root is NOT refused (review 3 blocker)" {
        if (-not $script:RootLooksDefault) { Set-ItResult -Skipped -Because "this machine's system drive root is not the Windows default"; return }
        $p = Join-Path $script:SysRoot ("BastionApps-test-{0}" -f [guid]::NewGuid().ToString("N"))
        Test-Path -LiteralPath $p | Should -BeFalse
        Get-BastionInstallPathProblem -Path $p | Should -BeNullOrEmpty
    }

    It "the suggested name on the system drive is NOT refused when it does not exist yet" {
        if (-not $script:RootLooksDefault) { Set-ItResult -Skipped -Because "this machine's system drive root is not the Windows default"; return }
        $p = Join-Path $script:SysRoot "BastionApps"
        if (Test-Path -LiteralPath $p) { Set-ItResult -Skipped -Because "$p already exists on this machine"; return }
        Get-BastionInstallPathProblem -Path $p | Should -BeNullOrEmpty
    }

    It "reads the real root: 'create folders' for Authenticated Users is reported only with a mask that asks for it" {
        $facts = Get-BastionFileAclFacts -Path $script:SysRoot -WriteMask 0x4
        $facts.OwnerSid | Should -Not -BeNullOrEmpty
        if ($script:RootLooksDefault) {
            @($facts.Writers) | Should -Contain "S-1-5-11"
            # The caller's mask must be honoured: without 0x4 nobody but administrators is a writer.
            @((Get-BastionFileAclFacts -Path $script:SysRoot -WriteMask 0x40000).Writers).Count | Should -Be 0
        }
    }
}

Describe "Install folders: TestDrive folders with real permission rules" -Skip:(-not $script:Elevated) {
    BeforeAll {
        # The account running the tests stands in for the administrator running Bastion (its
        # profile folders hold TestDrive). Get-BastionElevatedUserSid is real when elevated.
        $script:Base = Join-Path $TestDrive "acl"
        & $script:RealNewItem -ItemType Directory -Path $script:Base -Force | Out-Null
    }

    It "the test folder itself is accepted (owned by the administrator running the tests)" {
        Get-BastionInstallPathProblem -Path (Join-Path $script:Base "NotYet") | Should -BeNullOrEmpty
    }

    It "a parent folder where Users may only create folders is accepted (they cannot rename or replace what Bastion creates)" {
        $p = Join-Path $script:Base "createonly"
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-545" -Rights "CreateDirectories"
        Get-BastionInstallPathProblem -Path (Join-Path $p "Apps") | Should -BeNullOrEmpty
    }

    It "an existing install folder where Users may create folders is refused (they could pre-create an app folder)" {
        $p = Join-Path $script:Base "leafcreate"
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-545" -Rights "CreateDirectories"
        Get-BastionInstallPathProblem -Path $p | Should -Match "can change the folder"
    }

    It "a parent folder Users can Modify is refused (Modify includes delete, so they could rename it and put another folder in its place)" {
        $p = Join-Path $script:Base "modify"
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-545" -Rights "Modify"
        Get-BastionInstallPathProblem -Path (Join-Path $p "Apps") | Should -Match ([regex]::Escape(("can change the folder {0}" -f $p)))
    }

    It "a Deny rule never counts as a writer" {
        $p = Join-Path $script:Base "deny"
        # Guests, not Users: the account running the tests is in Users, and a Deny for it would
        # stop Pester from cleaning TestDrive up (seen on the GitHub runner, review 3).
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-546" -Rights "Modify" -Type "Deny"
        Get-BastionInstallPathProblem -Path $p | Should -BeNullOrEmpty
    }

    It "an inherit-only rule does not apply to the folder itself" {
        $p = Join-Path $script:Base "inheritonly"
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-545" -Rights "Modify" -Inherit "ContainerInherit, ObjectInherit" -Propagate "InheritOnly"
        Get-BastionInstallPathProblem -Path (Join-Path $p "Apps") | Should -BeNullOrEmpty
    }

    It "New-BastionInstallRootFolder creates every missing folder with Program Files style permissions at creation" {
        $top = Join-Path $script:Base "made"
        $leaf = Join-Path $top "Sub\Apps"
        New-BastionInstallRootFolder -Path $leaf
        foreach ($p in @($top, (Join-Path $top "Sub"), $leaf)) {
            $acl = Get-Acl -LiteralPath $p
            $acl.AreAccessRulesProtected | Should -BeTrue -Because "$p must not inherit from its parent"
            $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be "S-1-5-32-544"
            $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
            $sids | Should -Be @("S-1-5-18", "S-1-5-32-544", "S-1-5-32-545")
        }
        Get-BastionInstallPathProblem -Path $leaf | Should -BeNullOrEmpty
    }

    It "New-BastionInstallRootFolder refuses a folder that already exists with permissions a standard account can change" {
        $p = Join-Path $script:Base "precreated"
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-545" -Rights "Modify"
        { New-BastionInstallRootFolder -Path $p } | Should -Throw "*can change the folder*"
    }
}

Describe "Data folder: the REAL folder check on TestDrive folders (review 3)" -Skip:(-not $script:Elevated) {
    BeforeAll {
        $script:DBase = Join-Path $TestDrive "data"
        & $script:RealNewItem -ItemType Directory -Path $script:DBase -Force | Out-Null
        function Get-RuleSids([string]$Path) {
            $acl = Get-Acl -LiteralPath $Path
            return @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
        }
    }

    It "a folder Bastion creates passes, and Windows really gave it SYSTEM and Administrators only, not inherited, owner Administrators" {
        $p = Join-Path $script:DBase "made\Bastion"
        & $script:RealNewItem -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
        New-BastionProtectedDirectory -Path $p -Kind Data | Should -BeTrue
        $acl = Get-Acl -LiteralPath $p
        $acl.AreAccessRulesProtected | Should -BeTrue
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be "S-1-5-32-544"
        (Get-RuleSids $p) -join "," | Should -Be "S-1-5-18,S-1-5-32-544"
        Get-BastionDataFolderProblem -Path $p | Should -BeNullOrEmpty
    }

    It "a folder made the normal way (permissions inherited from above) is refused" {
        $p = Join-Path $script:DBase "plain\Bastion"
        & $script:RealNewItem -ItemType Directory -Path $p -Force | Out-Null
        # Refused as inherited, or as owned by the account (depends on the PC's default owner for admins).
        Get-BastionDataFolderProblem -Path $p | Should -Match "takes its permissions from the folder above it|is owned by"
    }

    It "a locked folder with one extra entry (Users read) is refused" {
        $p = Join-Path $script:DBase "extra\Bastion"
        & $script:RealNewItem -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
        [void](New-BastionProtectedDirectory -Path $p -Kind Data)
        $acl = Get-Acl -LiteralPath $p
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "ReadAndExecute", "Allow")))
        & $script:RealSetAcl -LiteralPath $p -AclObject $acl
        Get-BastionDataFolderProblem -Path $p | Should -Match "has permissions on it"
    }

    It "a parent that Users can Modify is refused (they could rename the data folder and put another in its place)" {
        $parent = Join-Path $script:DBase "modparent"
        New-TestFolderWithRule -Path $parent -Sid "S-1-5-32-545" -Rights "Modify" -Inherit "None"
        $p = Join-Path $parent "Bastion"
        [void](New-BastionProtectedDirectory -Path $p -Kind Data)
        Get-BastionDataFolderProblem -Path $p | Should -Match "can rename or change the folder"
    }

    It "a parent where Users may only create folders is accepted (like ProgramData)" {
        $parent = Join-Path $script:DBase "createparent"
        New-TestFolderWithRule -Path $parent -Sid "S-1-5-32-545" -Rights "CreateDirectories, CreateFiles"
        $p = Join-Path $parent "Bastion"
        [void](New-BastionProtectedDirectory -Path $p -Kind Data)
        Get-BastionDataFolderProblem -Path $p | Should -BeNullOrEmpty
    }

    It "a junction is refused, as the data folder or anywhere above it" {
        $target = Join-Path $script:DBase "jt\Bastion"
        & $script:RealNewItem -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
        [void](New-BastionProtectedDirectory -Path $target -Kind Data)
        $leafLink = Join-Path $script:DBase "jleaf"
        & $script:RealNewItem -ItemType Junction -Path $leafLink -Target $target | Out-Null
        Get-BastionDataFolderProblem -Path $leafLink | Should -Match "is a link"
        $parentLink = Join-Path $script:DBase "jparent"
        & $script:RealNewItem -ItemType Junction -Path $parentLink -Target (Split-Path -Parent $target) | Out-Null
        Get-BastionDataFolderProblem -Path (Join-Path $parentLink "Bastion") | Should -Match "is a link"
    }

    It "Initialize never adopts a pre-made folder: it moves it aside and makes a fresh locked one" {
        $p = Join-Path $script:DBase "planted\Bastion"
        & $script:RealNewItem -ItemType Directory -Path $p -Force | Out-Null
        '{"planted":true}' | Out-File -LiteralPath (Join-Path $p "Bastion-LastApply.json") -Encoding utf8
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeTrue
        $r.Message | Should -Match "cannot trust"
        Test-Path -LiteralPath (Join-Path $p "Bastion-LastApply.json") | Should -BeFalse
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $p) -Directory -Filter "Bastion.untrusted-*").Count | Should -Be 1
        Get-BastionDataFolderProblem -Path $p | Should -BeNullOrEmpty
        $script:BastionDataFolderNotice = $null
    }

    It "a record written into the checked folder is created locked (real permissions of the new file)" {
        $p = Join-Path $script:DBase "rec\Bastion"
        & $script:RealNewItem -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
        [void](New-BastionProtectedDirectory -Path $p -Kind Data)
        $f = Join-Path $p "Bastion-Test.json"
        Write-BastionRecordFileAtomic -Path $f -Content '{"a":1}'
        $acl = Get-Acl -LiteralPath $f
        $acl.AreAccessRulesProtected | Should -BeTrue
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be "S-1-5-32-544"
        (Get-RuleSids $f) -join "," | Should -Be "S-1-5-18,S-1-5-32-544"
        $read = Read-BastionTrustedRecordText -Path $f
        $read.State | Should -Be "Ok"
        $read.Text | Should -Be '{"a":1}'
    }

    It "a record is not written into a folder that fails the real check" {
        $p = Join-Path $script:DBase "plain2\Bastion"
        & $script:RealNewItem -ItemType Directory -Path $p -Force | Out-Null
        { Write-BastionRecordFileAtomic -Path (Join-Path $p "Bastion-Test.json") -Content '{}' } | Should -Throw "*is not safe to write to*"
        Test-Path -LiteralPath (Join-Path $p "Bastion-Test.json") | Should -BeFalse
    }

    It "a record another program still has open for writing is not used (a handle opened before the lock)" {
        $p = Join-Path $script:DBase "handle\Bastion"
        & $script:RealNewItem -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
        [void](New-BastionProtectedDirectory -Path $p -Kind Data)
        $f = Join-Path $p "Bastion-LastApply.json"
        Write-BastionRecordFileAtomic -Path $f -Content '{"ScriptVersion":"16.0.2"}'
        $w = New-Object System.IO.FileStream($f, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
        try {
            $read = Read-BastionTrustedRecordText -Path $f
            $read.State | Should -Not -Be "Ok"
            $read.Detail | Should -Match "open for writing"
        } finally { $w.Dispose() }
        (Read-BastionTrustedRecordText -Path $f).State | Should -Be "Ok"
    }

    It "a record file with an extra writer is refused through the open handle" {
        $p = Join-Path $script:DBase "writer\Bastion"
        & $script:RealNewItem -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
        [void](New-BastionProtectedDirectory -Path $p -Kind Data)
        $f = Join-Path $p "Bastion-LastApply.json"
        Write-BastionRecordFileAtomic -Path $f -Content '{}'
        $acl = Get-Acl -LiteralPath $f
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "Modify", "Allow")))
        & $script:RealSetAcl -LiteralPath $f -AclObject $acl
        (Read-BastionTrustedRecordText -Path $f).State | Should -Be "Untrusted"
    }
}

Describe "The real ProgramData folder is read, never changed (review 3)" {
    It "the parents of %ProgramData%\Bastion pass the parent check on this PC (read only)" {
        $root = Get-BastionDataRoot
        $pd = Split-Path -Parent $root
        Test-Path -LiteralPath $pd | Should -BeTrue
        # Only the parents: the Bastion folder itself may not exist on a test PC, and is never made here.
        $probe = Join-Path $pd "Bastion-review3-never-created-$([guid]::NewGuid().ToString('N'))"
        Test-Path -LiteralPath $probe | Should -BeFalse
        Get-BastionDataFolderProblem -Path $probe | Should -Match "does not exist" -Because "every parent passed; only the folder itself is missing"
    }
}

Describe "One Bastion window at a time (review 3, item 6)" -Skip:(-not $script:Elevated) {
    BeforeAll {
        $script:SavedMutexName = $script:BastionInstanceMutexName
        function New-TestMutexName { "Global\OperationLockedIn.Bastion.Test.{0}" -f ([guid]::NewGuid().ToString("N")) }
        # A mutex made like Bastion makes it (owner Administrators), on another thread.
        function New-BastionLikeMutexSecurity {
            $sec = New-Object System.Security.AccessControl.MutexSecurity
            $sec.SetAccessRuleProtection($true, $false)
            foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
                $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), [System.Security.AccessControl.MutexRights]::FullControl, "Allow")))
            }
            $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
            return $sec
        }
        $script:OpenLikeBastion = {
            param($n, $sec)
            $c = $false
            if ($PSVersionTable.PSEdition -eq "Desktop") { return (New-Object System.Threading.Mutex($false, $n, [ref]$c, $sec)) }
            return [System.Threading.MutexAcl]::Create($false, $n, [ref]$c, $sec)
        }
        function Reset-Instance {
            if ($script:BastionInstanceMutex) {
                try { $script:BastionInstanceMutex.ReleaseMutex() } catch {}
                $script:BastionInstanceMutex.Dispose()
                $script:BastionInstanceMutex = $null
            }
            if ($script:BastionInstanceLockStream) {
                $script:BastionInstanceLockStream.Dispose()
                $script:BastionInstanceLockStream = $null
            }
        }
        # Review 4: the primary lock is a file in a checked admin-only data folder (real check here).
        $lockParent = Join-Path $TestDrive "lockdir"
        & $script:RealNewItem -ItemType Directory -Path $lockParent -Force | Out-Null
        $init = Initialize-BastionDataFolder -Path (Join-Path $lockParent "Bastion")
        $init.Ok | Should -BeTrue -Because ("the test lock folder must pass the real check: " + $init.Message)
        $script:LockDir = $init.Path
        $script:LockFile = Join-Path $script:LockDir "Bastion.instance.lock"
    }
    AfterEach { Reset-Instance }
    AfterAll { $script:BastionInstanceMutexName = $script:SavedMutexName }

    It "the first window gets the lock, owned by Administrators with SYSTEM and Administrators only" {
        $script:BastionInstanceMutexName = New-TestMutexName
        $r = Enter-BastionSingleInstance -LockDirectory $script:LockDir
        $r.Ok | Should -BeTrue
        $script:BastionInstanceLockStream | Should -Not -BeNullOrEmpty -Because "the lock file is the primary lock (review 4)"
        if ($PSVersionTable.PSEdition -eq "Desktop") { $sec = $script:BastionInstanceMutex.GetAccessControl() } else { $sec = [System.Threading.ThreadingAclExtensions]::GetAccessControl($script:BastionInstanceMutex) }
        $sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be "S-1-5-32-544"
        $ids = @($sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
        ($ids -join ",") | Should -Be "S-1-5-18,S-1-5-32-544"
    }

    It "a second window is told plainly that another Bastion window is open" {
        $name = New-TestMutexName
        $script:BastionInstanceMutexName = $name
        $held = New-Object System.Threading.ManualResetEvent($false)
        $release = New-Object System.Threading.ManualResetEvent($false)
        $ps = [powershell]::Create()
        [void]$ps.AddScript({
                param($n, $held, $release, $sec, $open)
                $m = & ([scriptblock]::Create($open)) $n $sec
                [void]$m.WaitOne()
                [void]$held.Set()
                [void]$release.WaitOne(30000)
                $m.ReleaseMutex(); $m.Dispose()
            }).AddArgument($name).AddArgument($held).AddArgument($release).AddArgument((New-BastionLikeMutexSecurity)).AddArgument([string]$script:OpenLikeBastion)
        $h = $ps.BeginInvoke()
        try {
            $held.WaitOne(15000) | Should -BeTrue
            $r = Enter-BastionSingleInstance -LockDirectory $script:LockDir
            $r.Ok | Should -BeFalse
            $r.Message | Should -Match "Another Bastion window is already open on this PC"
            $r.Message | Should -Match "sign out the other accounts"
            $script:BastionInstanceMutex | Should -BeNullOrEmpty
            $script:BastionInstanceLockStream | Should -BeNullOrEmpty -Because "the lock file is let go again when Bastion does not start"
        } finally {
            [void]$release.Set(); [void]$ps.EndInvoke($h); $ps.Dispose()
        }
    }

    It "a lock left by a Bastion that crashed is taken over" {
        $name = New-TestMutexName
        $script:BastionInstanceMutexName = $name
        $ps = [powershell]::Create()
        # The thread ends while it holds the lock: Windows marks it abandoned.
        [void]$ps.AddScript({ param($n, $sec, $open) $m = & ([scriptblock]::Create($open)) $n $sec; [void]$m.WaitOne(); $script:KeepAlive = $m }).AddArgument($name).AddArgument((New-BastionLikeMutexSecurity)).AddArgument([string]$script:OpenLikeBastion)
        [void]$ps.Invoke()
        try {
            (Enter-BastionSingleInstance -LockDirectory $script:LockDir).Ok | Should -BeTrue
        } finally { $ps.Dispose() }
    }

    It "review 4: a mutex name another account made first no longer blocks an administrator who holds the lock file; it is mentioned once" {
        $name = New-TestMutexName
        $script:BastionInstanceMutexName = $name
        $sec = New-Object System.Security.AccessControl.MutexSecurity
        $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule((New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")), [System.Security.AccessControl.MutexRights]::FullControl, "Allow")))
        $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:Me)))
        $created = $false
        if ($PSVersionTable.PSEdition -eq "Desktop") { $squat = New-Object System.Threading.Mutex($false, $name, [ref]$created, $sec) } else { $squat = [System.Threading.MutexAcl]::Create($false, $name, [ref]$created, $sec) }
        try {
            $r = Enter-BastionSingleInstance -LockDirectory $script:LockDir
            $r.Ok | Should -BeTrue
            $r.Notice | Should -Match "another account"
            $r.Notice | Should -Match "cannot stop Bastion"
            $script:BastionInstanceLockStream | Should -Not -BeNullOrEmpty
            $script:BastionInstanceMutex | Should -BeNullOrEmpty -Because "a mutex another account owns is never used"
        } finally { $squat.Dispose() }
    }

    It "review 5: a held mutex whose owner Bastion cannot read (another account's) no longer blocks Bastion; the lock file still decides" {
        # What a real standard account did in the review 5 sandbox: it created and held the name
        # first. Windows PowerShell 5.1 (.NET Framework) then opens the existing mutex with wait
        # rights only, so its owner cannot be read. Here: the name is held on another thread, and
        # its permissions let this account wait on it but not read it (OWNER RIGHTS limits the
        # owner too), which gives the same "owner unreadable" result.
        $name = New-TestMutexName
        $script:BastionInstanceMutexName = $name
        $sec = New-Object System.Security.AccessControl.MutexSecurity
        $sec.SetAccessRuleProtection($true, $false)
        $waitOnly = [System.Security.AccessControl.MutexRights]([int][System.Security.AccessControl.MutexRights]::Synchronize -bor [int][System.Security.AccessControl.MutexRights]::Modify)
        $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule((New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")), $waitOnly, "Allow")))
        $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule((New-Object System.Security.Principal.SecurityIdentifier("S-1-3-4")), [System.Security.AccessControl.MutexRights]::Synchronize, "Allow")))
        $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:Me)))
        $held = New-Object System.Threading.ManualResetEvent($false)
        $release = New-Object System.Threading.ManualResetEvent($false)
        $ps = [powershell]::Create()
        [void]$ps.AddScript({
                param($n, $held, $release, $sec, $open)
                $m = & ([scriptblock]::Create($open)) $n $sec
                [void]$m.WaitOne()
                [void]$held.Set()
                [void]$release.WaitOne(30000)
                $m.ReleaseMutex(); $m.Dispose()
            }).AddArgument($name).AddArgument($held).AddArgument($release).AddArgument($sec).AddArgument([string]$script:OpenLikeBastion)
        $h = $ps.BeginInvoke()
        try {
            $held.WaitOne(15000) | Should -BeTrue
            $r = Enter-BastionSingleInstance -LockDirectory $script:LockDir
            $r.Ok | Should -BeTrue -Because "a mutex Bastion cannot read is treated as another account's; the admin-only lock file is the real lock"
            $r.Notice | Should -Match "another account"
            $r.Notice | Should -Match "cannot stop Bastion"
            $script:BastionInstanceLockStream | Should -Not -BeNullOrEmpty
            $script:BastionInstanceMutex | Should -BeNullOrEmpty -Because "a mutex whose owner cannot be read is never used"
            # A second administrator window is still refused, by the lock file.
            $script:BastionInstanceMutexName = New-TestMutexName
            $second = Enter-BastionSingleInstance -LockDirectory $script:LockDir
            $second.Ok | Should -BeFalse
            $second.Message | Should -Match "Another Bastion window is already open"
        } finally {
            [void]$release.Set(); [void]$ps.EndInvoke($h); $ps.Dispose()
        }
    }

    It "review 4: a lock file already held (another Bastion window) stops Bastion, with 'sign out other accounts'" {
        $script:BastionInstanceMutexName = New-TestMutexName
        $other = [System.IO.File]::Open($script:LockFile, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try {
            $r = Enter-BastionSingleInstance -LockDirectory $script:LockDir
            $r.Ok | Should -BeFalse
            $r.Message | Should -Match "Another Bastion window is already open"
            $r.Message | Should -Match "sign out the other accounts on this PC"
            $script:BastionInstanceLockStream | Should -BeNullOrEmpty
        } finally { $other.Dispose() }
        (Enter-BastionSingleInstance -LockDirectory $script:LockDir).Ok | Should -BeTrue -Because "the lock is free once the other window closes"
    }

    It "review 4: the lock file is created inside the admin-only folder with only SYSTEM and Administrators" {
        $script:BastionInstanceMutexName = New-TestMutexName
        (Enter-BastionSingleInstance -LockDirectory $script:LockDir).Ok | Should -BeTrue
        $ids = @((Get-Acl -LiteralPath $script:LockFile).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
        ($ids -join ",") | Should -Be "S-1-5-18,S-1-5-32-544"
    }

    It "VM finding 3: a lock file the folder's permissions refuse is explained plainly (permissions, not another window)" {
        $script:BastionInstanceMutexName = New-TestMutexName
        if (Test-Path -LiteralPath $script:LockFile) { [System.IO.File]::Delete($script:LockFile) }
        $saved = Get-Acl -LiteralPath $script:LockDir
        $acl = Get-Acl -LiteralPath $script:LockDir
        # The VM step 31 deny: on the folder only, add file and add folder, for Administrators.
        $deny = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")),
            ([System.Security.AccessControl.FileSystemRights]::CreateFiles -bor [System.Security.AccessControl.FileSystemRights]::CreateDirectories),
            [System.Security.AccessControl.InheritanceFlags]::None, [System.Security.AccessControl.PropagationFlags]::None, "Deny")
        $acl.AddAccessRule($deny)
        & $script:RealSetAcl -LiteralPath $script:LockDir -AclObject $acl
        try {
            $r = Enter-BastionSingleInstance -LockDirectory $script:LockDir
            $r.Ok | Should -BeFalse
            $r.Message | Should -Match "permissions"
            $r.Message | Should -Match "Full control"
            $r.Message | Should -Not -Match "Exception calling"
            $r.Message | Should -Not -Match "Another Bastion window"
            $r.Message | Should -Not -Match "sign out the other accounts"
        } finally {
            & $script:RealSetAcl -LiteralPath $script:LockDir -AclObject $saved
        }
    }

    It "review 4: a data folder that fails the check never gets a lock file (fail closed)" {
        $script:BastionInstanceMutexName = New-TestMutexName
        $plain = Join-Path $TestDrive "plainlock\Bastion"
        & $script:RealNewItem -ItemType Directory -Path $plain -Force | Out-Null
        $r = Enter-BastionSingleInstance -LockDirectory $plain
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "nothing on your PC was changed"
        Test-Path -LiteralPath (Join-Path $plain "Bastion.instance.lock") | Should -BeFalse
    }
}
