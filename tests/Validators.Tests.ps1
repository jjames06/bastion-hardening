#Requires -Version 5.1
# CODEMAP FILE: tests/Validators.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for input validators: install-root paths, catalog-only winget IDs, interface GUIDs.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Test-SafeInstallRoot, Test-CatalogPackageId, Format-BastionInterfaceGuid (string checks only).
# Invariants: Safety net installed first. No winget, no volumes queried (volumes are passed in).
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    Mock Write-Host { }

    $script:Volumes = @(
        [PSCustomObject]@{ Root = "C:\"; Label = "OS"; FreeGB = 100 }
        [PSCustomObject]@{ Root = "D:\"; Label = "Data"; FreeGB = 500 }
    )
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Test-SafeInstallRoot" {
    BeforeAll {
        # The folder checks read the real disk; they have their own tests below.
        Mock Get-BastionInstallPathProblem { $null }
    }

    It "accepts <Path> and normalises it to <Expected>" -ForEach @(
        @{ Path = "D:\Apps"; Expected = "D:\Apps" }
        @{ Path = "D:\Apps\"; Expected = "D:\Apps" }
        @{ Path = '"C:\Tools\Portable"'; Expected = "C:\Tools\Portable" }
        @{ Path = "  C:\Program Files\Vendor  "; Expected = "C:\Program Files\Vendor" }
        @{ Path = "D:\"; Expected = "D:" }
        # Only the Windows folder is blocked, not names that merely start with "Windows".
        @{ Path = "D:\WindowsApps-Backup"; Expected = "D:\WindowsApps-Backup" }
        @{ Path = "D:\Games\Windows Tools"; Expected = "D:\Games\Windows Tools" }
    ) {
        $r = Test-SafeInstallRoot -Path $Path -AllowedVolumes $script:Volumes
        $r.Ok | Should -BeTrue -Because $r.Reason
        $r.Path | Should -Be $Expected
    }

    It "refuses <Why>" -ForEach @(
        @{ Why = "an empty path"; Path = "" }
        @{ Why = "a UNC share"; Path = "\\nas\share\apps" }
        @{ Why = "a relative path"; Path = "Apps\Tools" }
        @{ Why = "a drive-relative path"; Path = "D:Apps" }
        @{ Why = "wildcards"; Path = "D:\Apps\*" }
        @{ Why = "a pipe"; Path = "D:\Apps|calc" }
        @{ Why = "a volume not in the allowed list"; Path = "E:\Apps" }
        @{ Why = "System32"; Path = "C:\Windows\System32\Apps" }
        @{ Why = "SysWOW64"; Path = "C:\Windows\SysWOW64" }
        @{ Why = "WinSxS"; Path = "C:\Windows\WinSxS\x" }
        @{ Why = "WindowsApps"; Path = "C:\Program Files\WindowsApps\x" }
        @{ Why = "the recycle bin"; Path = 'D:\$Recycle.Bin\x' }
        @{ Why = "System Volume Information"; Path = "D:\System Volume Information\x" }
        @{ Why = "traversal back into System32"; Path = "D:\..\Windows\System32" }
        # 16.0.1 and earlier accepted the Windows folder itself and its other subfolders.
        @{ Why = "the Windows folder itself"; Path = "C:\Windows" }
        @{ Why = "the Windows folder with a trailing slash"; Path = "C:\Windows\" }
        @{ Why = "the Windows folder in other letter case"; Path = "c:\WINDOWS" }
        @{ Why = "Windows\Temp"; Path = "C:\Windows\Temp\Apps" }
        @{ Why = "Windows\Fonts"; Path = "C:\Windows\Fonts" }
        @{ Why = "traversal into the Windows folder"; Path = "C:\Apps\..\Windows" }
        @{ Why = "a Windows folder on another allowed volume"; Path = "D:\Windows" }
        # Review of 16.0.2: names Windows resolves to a different folder than they show.
        @{ Why = "an NTFS stream suffix into the Windows folder"; Path = 'C:\Windows::$INDEX_ALLOCATION\System32' }
        @{ Why = "a stream suffix on any folder"; Path = 'D:\Apps:hidden' }
        @{ Why = "a trailing space in a folder name"; Path = "C:\Windows \Temp" }
        @{ Why = "trailing dots in a folder name"; Path = "C:\Windows...\Temp" }
        @{ Why = "a trailing dot on the last folder"; Path = "D:\Apps." }
        @{ Why = "an 8.3 short name"; Path = "C:\PROGRA~1\WINDOW~1" }
        @{ Why = "an 8.3 short name for Windows"; Path = "C:\WINDOW~1\Temp" }
    ) {
        $r = Test-SafeInstallRoot -Path $Path -AllowedVolumes $script:Volumes
        $r.Ok | Should -BeFalse
        $r.Path | Should -BeNullOrEmpty
    }

    It "refuses everything when no volumes are allowed" {
        (Test-SafeInstallRoot -Path "C:\Apps" -AllowedVolumes @()).Ok | Should -BeFalse
    }
}

Describe "Install folders a standard account could change are refused (review 2, S7)" {
    Context "C:\Users\Public and the folder checks, through Test-SafeInstallRoot" {
        BeforeAll { Mock Get-BastionInstallPathProblem { $null } }

        It "refuses <Path>" -ForEach @(
            @{ Path = "C:\Users\Public" }
            @{ Path = "C:\Users\Public\Apps" }
            @{ Path = "c:\USERS\public\Documents\x" }
        ) {
            $r = Test-SafeInstallRoot -Path $Path -AllowedVolumes $script:Volumes
            $r.Ok | Should -BeFalse
            $r.Reason | Should -Match "C:\\Users\\Public, which every account on this PC can change"
            $r.Reason | Should -Match "BastionApps"
        }

        It "passes on the reason from the folder check and does not accept the path" {
            Mock Get-BastionInstallPathProblem { "Authenticated Users can change the folder D:\Apps (test)" }
            $r = Test-SafeInstallRoot -Path "D:\Apps" -AllowedVolumes $script:Volumes
            $r.Ok | Should -BeFalse
            $r.Path | Should -BeNullOrEmpty
            $r.Reason | Should -Be "Authenticated Users can change the folder D:\Apps (test)"
        }
    }

    Context "Get-BastionInstallPathProblem (folders mocked)" {
        BeforeEach {
            $script:Exists = @("D:\", "D:\Apps", "D:\Apps\Tools")
            $script:Facts = @{}
            $script:Masks = @{}
            $script:Reparse = @()
            Mock Get-BastionElevatedUserSid { "S-1-5-21-9-9-9-500" }
            Mock Test-Path { $script:Exists -contains $LiteralPath }
            Mock Get-Item {
                $a = [System.IO.FileAttributes]::Directory
                if ($script:Reparse -contains $LiteralPath) { $a = $a -bor [System.IO.FileAttributes]::ReparsePoint }
                [PSCustomObject]@{ Attributes = $a; PSIsContainer = $true }
            }
            Mock Get-BastionFileAclFacts {
                $script:Masks[$Path] = $WriteMask
                if ($script:Facts.ContainsKey($Path)) { return $script:Facts[$Path] }
                [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @() }
            }
        }

        It "accepts folders only administrators can change" {
            Get-BastionInstallPathProblem -Path "D:\Apps\Tools" | Should -BeNullOrEmpty
        }

        It "accepts a folder the administrator running Bastion owns" {
            $script:Facts["D:\Apps"] = [PSCustomObject]@{ OwnerSid = "S-1-5-21-9-9-9-500"; Writers = @() }
            Get-BastionInstallPathProblem -Path "D:\Apps\Tools" | Should -BeNullOrEmpty
        }

        It "refuses a folder a standard account owns, naming the folder and what to choose" {
            $script:Facts["D:\Apps"] = [PSCustomObject]@{ OwnerSid = "S-1-5-21-1-2-3-1001"; Writers = @() }
            $r = Get-BastionInstallPathProblem -Path "D:\Apps\Tools"
            $r | Should -Match ([regex]::Escape("the folder D:\Apps is owned by"))
            $r | Should -Match "standard account"
            $r | Should -Match ([regex]::Escape("D:\BastionApps"))
            $r | Should -Match "0 for the vendor default"
        }

        It "refuses a folder other accounts can change (inherited Authenticated Users Modify)" {
            $script:Facts["D:\Apps\Tools"] = [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @("S-1-5-11") }
            $r = Get-BastionInstallPathProblem -Path "D:\Apps\Tools"
            $r | Should -Match ([regex]::Escape("can change the folder D:\Apps\Tools, so a standard account could swap the programs in it"))
        }

        It "refuses a link (junction) anywhere in the path" {
            $script:Reparse = @("D:\Apps")
            Get-BastionInstallPathProblem -Path "D:\Apps\Tools" | Should -Match ([regex]::Escape("the folder D:\Apps is a link (junction or symbolic link)"))
        }

        It "refuses when the permissions cannot be read" {
            Mock Get-BastionFileAclFacts { throw "access denied (test)" } -ParameterFilter { $Path -eq "D:\Apps" }
            Get-BastionInstallPathProblem -Path "D:\Apps\Tools" | Should -Match ([regex]::Escape("could not read who can change the folder D:\Apps (access denied (test))"))
        }

        It "on the drive root counts only delete child and permission changes (review 3), and checks only folders that exist" {
            $script:Exists = @("D:\")
            Get-BastionInstallPathProblem -Path "D:\New\Apps" | Should -BeNullOrEmpty
            ($script:Masks["D:\"] -band 0x4) | Should -Be 0
            ($script:Masks["D:\"] -band 0x2) | Should -Be 0
            ($script:Masks["D:\"] -band 0x10000) | Should -Be 0
            ($script:Masks["D:\"] -band 0x40) | Should -Be 0x40
            ($script:Masks["D:\"] -band 0x40000) | Should -Be 0x40000
            $script:Masks.ContainsKey("D:\New") | Should -BeFalse
        }

        It "on a parent folder counts delete but not create files or folders; on the install folder counts everything" {
            Get-BastionInstallPathProblem -Path "D:\Apps\Tools" | Should -BeNullOrEmpty
            ($script:Masks["D:\Apps"] -band 0x6) | Should -Be 0
            ($script:Masks["D:\Apps"] -band 0x10000) | Should -Be 0x10000
            ($script:Masks["D:\Apps"] -band 0x40) | Should -Be 0x40
            ($script:Masks["D:\Apps\Tools"] -band 0x6) | Should -Be 6
            ($script:Masks["D:\Apps\Tools"] -band 0x10040) | Should -Be 0x10040
        }

        It "never suggests the folder it just refused (review 3)" {
            $script:Exists = @("D:\", "D:\BastionApps")
            $script:Facts["D:\BastionApps"] = [PSCustomObject]@{ OwnerSid = "S-1-5-21-1-2-3-1001"; Writers = @() }
            $r = Get-BastionInstallPathProblem -Path "D:\BastionApps"
            $r | Should -Match ([regex]::Escape("such as D:\BastionApps2 (a new folder Bastion creates)"))
            $r | Should -Not -Match ([regex]::Escape("such as D:\BastionApps,"))
            $r | Should -Not -Match ([regex]::Escape("such as D:\BastionApps "))
        }

        It "suggests only the vendor default when no BastionApps name on that drive is allowed" {
            $script:Facts["D:\"] = [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @("S-1-5-11") }
            Get-BastionInstallPathProblem -Path "D:\Apps\Tools" | Should -Match ([regex]::Escape("choose 0 for the vendor default (Program Files)"))
        }

        It "the picker suggests the first BastionApps name that is allowed" {
            $script:Exists = @("D:\", "D:\BastionApps")
            $script:Facts["D:\BastionApps"] = [PSCustomObject]@{ OwnerSid = "S-1-5-21-1-2-3-1001"; Writers = @() }
            Get-BastionSuggestedInstallRoot -Drive "D:\" | Should -Be "D:\BastionApps2"
        }
    }

    Context "A real junction in TestDrive (cleanup never follows it)" {
        BeforeAll {
            $script:JTarget = Join-Path $TestDrive "jtarget"
            New-Item -ItemType Directory -Path $script:JTarget -Force | Out-Null
            New-Item -ItemType File -Path (Join-Path $script:JTarget "sentinel.txt") -Force | Out-Null
            $script:JLink = Join-Path $TestDrive "jlink"
            New-Item -ItemType Junction -Path $script:JLink -Value $script:JTarget | Out-Null
        }
        AfterAll {
            # Remove the link itself only: Directory.Delete on a junction deletes the reparse
            # point, never what it points to.
            if (Test-Path -LiteralPath $script:JLink) { [System.IO.Directory]::Delete($script:JLink, $false) }
        }

        It "is refused as a link (only the reparse check runs for real)" {
            Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @() } }
            $r = Get-BastionInstallPathProblem -Path (Join-Path $script:JLink "Apps")
            $r | Should -Match ([regex]::Escape(("the folder {0} is a link" -f $script:JLink)))
        }

        It "a plain folder next to it is accepted" {
            Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @() } }
            Get-BastionInstallPathProblem -Path (Join-Path $script:JTarget "Apps") | Should -BeNullOrEmpty
        }

        It "removing the link leaves the target and its file in place" {
            [System.IO.Directory]::Delete($script:JLink, $false)
            Test-Path -LiteralPath $script:JLink | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $script:JTarget "sentinel.txt") | Should -BeTrue
        }
    }

    Context "New-BastionInstallRootFolder (permissions at creation: tests/RealAcl.Tests.ps1)" {
        It "asks for Program Files style permissions (Users read and run, nothing inherited)" {
            $sec = New-BastionFolderSecurity -Kind Install
            $sec.AreAccessRulesProtected | Should -BeTrue
            $rules = @($sec.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
            @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object) | Should -Be @("S-1-5-18", "S-1-5-32-544", "S-1-5-32-545")
            ([string]@($rules | Where-Object { $_.IdentityReference.Value -eq "S-1-5-32-545" })[0].FileSystemRights) | Should -Match "ReadAndExecute"
            $sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be "S-1-5-32-544"
        }

        It "creates every missing folder through the protected create, never New-Item -Force" {
            $script:Made = [System.Collections.Generic.List[string]]::new()
            Mock New-BastionProtectedDirectory { [void]$script:Made.Add($Path); $true }
            Mock Get-BastionInstallPathProblem { $null }
            Mock New-Item { throw "New-Item must not be used here (test)" }
            New-BastionInstallRootFolder -Path "D:\A\B\Apps"
            @($script:Made) | Should -Be @("D:\A", "D:\A\B", "D:\A\B\Apps")
        }

        It "says what happened, in plain words, when a folder cannot be created" {
            Mock New-BastionProtectedDirectory { throw "denied (test)" }
            { New-BastionInstallRootFolder -Path (Join-Path $TestDrive "NewRoot2") } | Should -Throw "*could not create the folder*denied (test)*"
        }

        It "refuses, and removes what it made, when the finished path fails the check" {
            $p = Join-Path $TestDrive "NewRoot3"
            Mock New-BastionProtectedDirectory { if (Test-Path -LiteralPath $Path) { return $false }; & (Get-Command -Name New-Item -CommandType Cmdlet) -ItemType Directory -Path $Path | Out-Null; $true }
            Mock Get-BastionInstallPathProblem { "Users can change the folder (test)" }
            { New-BastionInstallRootFolder -Path $p } | Should -Throw "*did not use the folder*Users can change the folder (test)*"
            Test-Path -LiteralPath $p | Should -BeFalse
        }
    }
}
Describe "Test-CatalogPackageId (catalog-only winget)" {
    BeforeAll {
        $script:WingetApp = $null
        $script:ManualApp = $null
        foreach ($k in $script:ProgramDefs.Keys) {
            $d = $script:ProgramDefs[$k]
            if ($d.ManualInstallOnly -and -not $script:ManualApp) { $script:ManualApp = $k }
            if (-not $d.ManualInstallOnly -and $d.WingetId -and -not $script:WingetApp) { $script:WingetApp = $k }
        }
    }

    It "accepts a catalog app with its exact catalog ID" {
        $id = $script:ProgramDefs[$script:WingetApp].WingetId
        (Test-CatalogPackageId -AppName $script:WingetApp -WingetId $id).Ok | Should -BeTrue
    }

    It "every winget ID in the catalog passes its own format check" {
        foreach ($k in $script:ProgramDefs.Keys) {
            $d = $script:ProgramDefs[$k]
            if ($d.ManualInstallOnly) { continue }
            $r = Test-CatalogPackageId -AppName $k -WingetId $d.WingetId
            $r.Ok | Should -BeTrue -Because ("{0}: {1}" -f $k, $r.Detail)
        }
    }

    It "refuses an app that is not in the catalog" {
        (Test-CatalogPackageId -AppName "Totally Not In Catalog" -WingetId "Evil.Package").Ok | Should -BeFalse
    }

    It "refuses a catalog app with a different (free-typed) ID" {
        (Test-CatalogPackageId -AppName $script:WingetApp -WingetId "Evil.Package").Ok | Should -BeFalse
    }

    It "refuses a manual-install-only app" {
        if (-not $script:ManualApp) { Set-ItResult -Skipped -Because "catalog has no manual-only app"; return }
        $r = Test-CatalogPackageId -AppName $script:ManualApp -WingetId $script:ProgramDefs[$script:ManualApp].WingetId
        $r.Ok | Should -BeFalse
        $r.Manual | Should -BeTrue
    }
}

Describe "Format-BastionInterfaceGuid" {
    It "normalises '<Raw>'" -ForEach @(
        @{ Raw = "{ABCDEF01-2345-6789-ABCD-EF0123456789}"; Expected = "{abcdef01-2345-6789-abcd-ef0123456789}" }
        @{ Raw = "abcdef01-2345-6789-abcd-ef0123456789"; Expected = "{abcdef01-2345-6789-abcd-ef0123456789}" }
        @{ Raw = "  {abcdef01-2345-6789-abcd-ef0123456789}  "; Expected = "{abcdef01-2345-6789-abcd-ef0123456789}" }
    ) {
        Format-BastionInterfaceGuid -Raw $Raw | Should -BeExactly $Expected
    }

    It "refuses '<Raw>'" -ForEach @(
        @{ Raw = "" }
        @{ Raw = "not-a-guid" }
        @{ Raw = "{abcdef01-2345-6789-abcd-ef0123456789}\..\..\Tcpip" }
        @{ Raw = "{abcdef01-2345-6789-abcd-ef01234567}" }
    ) {
        Format-BastionInterfaceGuid -Raw $Raw | Should -BeNullOrEmpty
    }
}
