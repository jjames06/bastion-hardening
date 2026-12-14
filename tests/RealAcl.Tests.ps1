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
#        Get-BastionDataFolderProblem, New-BastionProtectedDirectory (TestDrive only).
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
        New-TestFolderWithRule -Path $p -Sid "S-1-5-32-545" -Rights "Modify" -Type "Deny"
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
