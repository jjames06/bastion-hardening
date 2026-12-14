#Requires -Version 5.1
# CODEMAP FILE: tests/Validators.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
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
