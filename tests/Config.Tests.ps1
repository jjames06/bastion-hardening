#Requires -Version 5.1
# CODEMAP FILE: tests/Config.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for Bastion.Config.ps1: DPAPI Protect/Unprotect round trip (CurrentUser, in
#       memory) and Bastion-Config.json save/load inside TestDrive.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Protect-BastionBlob, Unprotect-BastionBlob, Save-BastionConfig, Load-BastionConfig.
# Invariants: Data directory is under TestDrive. Set-Acl is a recorded no-op there (never applied).
#             Volume and installed-app probes are mocked so results do not depend on this PC.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    Mock Write-Host { }
    # Load-BastionConfig asks Windows which volumes exist and which catalog apps are installed.
    Mock Get-AvailableInstallVolumes { @([PSCustomObject]@{ Root = "C:\"; Label = "OS"; FreeGB = 100 }) }
    Mock Sync-ProgramInstallQueue { }

    function Reset-BastionPreferenceState {
        foreach ($k in @($script:DefaultSections.Keys)) { $script:Sections[$k] = [bool]$script:DefaultSections[$k] }
        foreach ($k in @($script:BrowserPolicyModes.Keys)) { $script:BrowserPolicyModes[$k] = "Default" }
        foreach ($k in @($script:BrowserEchLocks.Keys)) { $script:BrowserEchLocks[$k] = $false }
        $script:DnsProviderId = "Quad9"
        $script:SelectedApps.Clear()
        $script:GlobalInstallRoot = $null
        $script:ProgramInstallRoots = @{}
        $script:ConfigLoaded = $false
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "DPAPI undo helpers" {
    It "round-trips <Name>" -ForEach @(
        @{ Name = "ASCII JSON"; Text = '{"Adapters":[{"Name":"Ethernet","Servers":["192.168.1.1"]}]}' }
        @{ Name = "Unicode"; Text = ("caf" + [char]0x00E9 + " " + [char]0x65E5 + [char]0x672C) }
        @{ Name = "a single space"; Text = " " }
        @{ Name = "a large blob"; Text = ("x" * 100000) }
    ) {
        $blob = Protect-BastionBlob -PlainText $Text
        $blob | Should -Not -BeNullOrEmpty
        Unprotect-BastionBlob -Base64 $blob | Should -BeExactly $Text
    }

    It "stores base64 ciphertext, never the plaintext" {
        $secret = "192.168.77.53 DNS-SNAPSHOT-MARKER"
        $blob = Protect-BastionBlob -PlainText $secret
        { [Convert]::FromBase64String($blob) } | Should -Not -Throw
        $blob | Should -Not -Match "DNS-SNAPSHOT-MARKER"
        [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($blob)) | Should -Not -Match "DNS-SNAPSHOT-MARKER"
    }

    It "uses fresh randomness (same input, different blobs)" {
        (Protect-BastionBlob -PlainText "same") | Should -Not -Be (Protect-BastionBlob -PlainText "same")
    }

    It "fails soft (null) with different entropy" {
        $blob = Protect-BastionBlob -PlainText "entropy-bound"
        $saved = $script:BastionDpapiEntropy
        try {
            $script:BastionDpapiEntropy = [System.Text.Encoding]::UTF8.GetBytes("not-the-bastion-salt")
            Unprotect-BastionBlob -Base64 $blob | Should -BeNullOrEmpty
        } finally {
            $script:BastionDpapiEntropy = $saved
        }
        Unprotect-BastionBlob -Base64 $blob | Should -Be "entropy-bound"
    }

    It "fails soft (null) on damaged or non-base64 input" {
        $blob = Protect-BastionBlob -PlainText "damage me"
        $bytes = [Convert]::FromBase64String($blob)
        $bytes[$bytes.Length - 5] = $bytes[$bytes.Length - 5] -bxor 0xFF
        Unprotect-BastionBlob -Base64 ([Convert]::ToBase64String($bytes)) | Should -BeNullOrEmpty
        Unprotect-BastionBlob -Base64 "%%% not base64 %%%" | Should -BeNullOrEmpty
        Unprotect-BastionBlob -Base64 "   " | Should -BeNullOrEmpty
    }

    It "has a non-empty entropy salt" {
        $script:BastionDpapiEntropy | Should -Not -BeNullOrEmpty
        $script:BastionDpapiEntropy.Length | Should -BeGreaterThan 8
    }
}

Describe "Bastion-Config.json save and load" {
    BeforeEach {
        Reset-BastionPreferenceState
        if (Test-Path -LiteralPath $script:configFile) { Remove-Item -LiteralPath $script:configFile -Force }
    }

    It "writes the config inside TestDrive and requests the ACL lockdown on it" {
        Save-BastionConfig
        Test-Path -LiteralPath $script:configFile | Should -BeTrue
        Test-BastionPathInSandbox -Path $script:configFile | Should -BeTrue
        Should -Invoke Set-Acl -Times 1 -ParameterFilter { $LiteralPath -eq $script:configFile }
        # By SID, so it works on Windows in any language (names are localized).
        Should -Invoke Set-Acl -Times 1 -ParameterFilter {
            if ($LiteralPath -ne $script:configFile) { return $false }
            $ids = @($AclObject.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object)
            ($ids -join ",") -eq "S-1-5-18,S-1-5-32-544"
        }
        $json = Get-Content -LiteralPath $script:configFile -Raw | ConvertFrom-Json
        $json.Version | Should -Be $script:Config.ScriptVersion
    }

    It "round-trips sections, browser modes, ECH, DNS provider and catalog apps" {
        $script:Sections["BloatApps"] = $true
        $script:Sections["Firewall"] = $false
        $script:BrowserPolicyModes["Firefox"] = "Strict"
        $script:BrowserPolicyModes["Chrome"] = "Medium"
        $script:BrowserEchLocks["Firefox"] = $true
        $script:DnsProviderId = "Cloudflare"
        $app = @($script:ProgramDefs.Keys)[0]
        [void]$script:SelectedApps.Add($app)
        Save-BastionConfig

        Reset-BastionPreferenceState
        Load-BastionConfig

        $script:ConfigLoaded | Should -BeTrue
        $script:Sections["BloatApps"] | Should -BeTrue
        $script:Sections["Firewall"] | Should -BeFalse
        $script:BrowserPolicyModes["Firefox"] | Should -Be "Strict"
        $script:BrowserPolicyModes["Chrome"] | Should -Be "Medium"
        $script:BrowserEchLocks["Firefox"] | Should -BeTrue
        $script:DnsProviderId | Should -Be "Cloudflare"
        @($script:SelectedApps) | Should -Contain $app
    }

    It "ignores unknown keys, bad values and non-catalog apps from a hand-edited file" {
        $data = @{
            Sections           = @{ Firewall = $false; NotARealSection = $true }
            BrowserPolicyModes = @{ Firefox = "Evil"; Brave = "Strict"; Netscape = "Strict" }
            BrowserEchLocks    = @{ Chrome = $true; Brave = $true }
            DnsProviderId      = "attacker-dns"
            SelectedApps       = @("Not In Catalog", "calc.exe")
            GlobalInstallRoot  = "C:\Windows\System32"
        }
        ($data | ConvertTo-Json -Depth 5) | Out-File -LiteralPath $script:configFile -Encoding utf8
        Load-BastionConfig

        $script:Sections.Contains("NotARealSection") | Should -BeFalse
        $script:Sections["Firewall"] | Should -BeFalse
        $script:BrowserPolicyModes["Firefox"] | Should -Be "Default"
        $script:BrowserPolicyModes.Contains("Netscape") | Should -BeFalse
        $script:BrowserPolicyModes["Brave"] | Should -Be "Strict"
        # ECH is honoured only where that browser's saved mode is Strict.
        $script:BrowserEchLocks["Chrome"] | Should -BeFalse
        $script:BrowserEchLocks["Brave"] | Should -BeTrue
        $script:DnsProviderId | Should -Be "Quad9"
        @($script:SelectedApps).Count | Should -Be 0
        $script:GlobalInstallRoot | Should -BeNullOrEmpty
    }

    It "turns the DNS section off when the saved provider is None" {
        @{ DnsProviderId = "None"; Sections = @{ DNS = $true } } | ConvertTo-Json | Out-File -LiteralPath $script:configFile -Encoding utf8
        Load-BastionConfig
        $script:DnsProviderId | Should -Be "None"
        $script:Sections["DNS"] | Should -BeFalse
    }

    It "migrates the legacy single BrowserPolicyMode to every browser" {
        @{ BrowserPolicyMode = "Medium" } | ConvertTo-Json | Out-File -LiteralPath $script:configFile -Encoding utf8
        Load-BastionConfig
        foreach ($k in $script:BrowserPolicyModes.Keys) { $script:BrowserPolicyModes[$k] | Should -Be "Medium" }
    }

    It "leaves defaults alone and does not throw on a corrupt file" {
        "{ this is not json" | Out-File -LiteralPath $script:configFile -Encoding utf8
        { Load-BastionConfig } | Should -Not -Throw
        $script:ConfigLoaded | Should -BeFalse
        $script:Sections["Firewall"] | Should -Be $script:DefaultSections["Firewall"]
    }

    It "is a quiet no-op when no config exists" {
        { Load-BastionConfig } | Should -Not -Throw
        $script:ConfigLoaded | Should -BeFalse
    }
}

Describe "The data folder is created locked, checked, and never adopted when unsafe (review 3)" {
    BeforeAll {
        Mock Write-EventLog { }
        Mock New-EventLog { }
        $script:RealNewItem = Get-Command -Name New-Item -CommandType Cmdlet
        Mock New-BastionProtectedDirectory {
            if (Test-Path -LiteralPath $Path) { return $false }
            & $script:RealNewItem -ItemType Directory -Path $Path | Out-Null
            return $true
        }
        function New-InitDir([string]$Name) {
            $parent = Join-Path $TestDrive $Name
            & $script:RealNewItem -ItemType Directory -Path $parent -Force | Out-Null
            return (Join-Path $parent "Bastion")
        }
    }
    AfterAll { Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion") }
    BeforeEach { $script:BastionDataFolderNotice = $null }

    It "creates a missing data folder with its permissions given at creation (Kind Data), then checks it" {
        $p = New-InitDir "init-new"
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeTrue
        Should -Invoke New-BastionProtectedDirectory -Times 1 -Exactly -ParameterFilter { $Path -eq $p -and $Kind -eq "Data" }
        Should -Invoke Test-BastionDataFolderTrusted -Times 1 -Exactly -ParameterFilter { $Path -eq $p }
        $script:BastionDataFolderVerified | Should -Be $p.ToLowerInvariant()
    }

    It "uses an existing folder that passes the check as it is" {
        $p = New-InitDir "init-trusted"
        & $script:RealNewItem -ItemType Directory -Path $p | Out-Null
        'keep' | Out-File -LiteralPath (Join-Path $p "keep.txt") -Encoding utf8
        (Initialize-BastionDataFolder -Path $p).Ok | Should -BeTrue
        Should -Invoke New-BastionProtectedDirectory -Times 0 -Exactly -ParameterFilter { $Path -eq $p }
        Test-Path -LiteralPath (Join-Path $p "keep.txt") | Should -BeTrue
    }

    It "never adopts an unsafe folder: moves it aside untouched, makes a fresh one, says so plainly" {
        $p = New-InitDir "init-planted"
        & $script:RealNewItem -ItemType Directory -Path $p | Out-Null
        '{"planted":true}' | Out-File -LiteralPath (Join-Path $p "Bastion-LastApply.json") -Encoding utf8
        $script:InitChecks = 0
        Mock Test-BastionDataFolderTrusted {
            $script:InitChecks++
            if ($script:InitChecks -eq 1) { return [PSCustomObject]@{ Ok = $false; Reason = "it is owned by a standard account (test)" } }
            [PSCustomObject]@{ Ok = $true; Reason = $null }
        }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeTrue
        $aside = @(Get-ChildItem -LiteralPath (Split-Path -Parent $p) -Directory -Filter "Bastion.untrusted-*")
        $aside.Count | Should -Be 1
        Test-Path -LiteralPath (Join-Path $aside[0].FullName "Bastion-LastApply.json") | Should -BeTrue -Because "kept for support, not deleted"
        Test-Path -LiteralPath (Join-Path $p "Bastion-LastApply.json") | Should -BeFalse -Because "nothing from the unsafe folder is used or copied"
        Should -Invoke New-BastionProtectedDirectory -Times 1 -Exactly -ParameterFilter { $Path -eq $p }
        $r.Message | Should -Match "cannot trust"
        $r.Message | Should -Match "owned by a standard account \(test\)"
        $r.Message | Should -Match ([regex]::Escape($aside[0].Name))
        $script:BastionDataFolderNotice | Should -Be $r.Message
    }

    It "stops (fail closed) with plain words when an unsafe folder cannot be moved aside" {
        $p = New-InitDir "init-stuck"
        & $script:RealNewItem -ItemType Directory -Path $p | Out-Null
        Mock Test-BastionDataFolderTrusted { [PSCustomObject]@{ Ok = $false; Reason = "a link (test)" } }
        # Review 4 (M2): one rename (Directory.Move); when Windows refuses it nothing changes.
        Mock Move-BastionFolderAside { throw "The process cannot access the file because it is being used by another process (test)" }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "stopped before changing anything"
        $r.Message | Should -Match "would not let Bastion move it aside"
        $r.Message | Should -Match "sign out every other account on this PC \(or restart it\)"
        $r.Message | Should -Match ("delete the folder " + [regex]::Escape($p))
        $r.Message | Should -Match "Nothing was changed"
        $script:BastionDataFolderVerified | Should -BeNullOrEmpty
        Should -Invoke New-BastionProtectedDirectory -Times 0 -Exactly -ParameterFilter { $Path -eq $p }
        Test-Path -LiteralPath $p | Should -BeTrue -Because "the folder was left where it was"
    }

    It "16.0.3: the move-aside stop message is plain words only, without Windows' own error text" {
        $p = New-InitDir "init-stuck-plain"
        & $script:RealNewItem -ItemType Directory -Path $p | Out-Null
        Mock Test-BastionDataFolderTrusted { [PSCustomObject]@{ Ok = $false; Reason = "a link (test)" } }
        Mock Move-BastionFolderAside { throw "Access to the path 'C:\ProgramData\Bastion' is denied." }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeFalse
        $r.Message | Should -Not -Match "Access to the path" -Because "Windows' own reason is not plain words (PR #119 follow-up)"
        $r.Message | Should -Not -Match "is denied"
        $r.Message | Should -Match "would not let Bastion move it aside"
        $r.Message | Should -Match "Nothing was changed"
    }

    It "16.0.3: an unexpected error while setting up the data folder gives plain words only" {
        $p = New-InitDir "init-throw-plain"
        Mock Get-Item { throw "Exception calling GetAccessControl with 1 argument(s): Attempted to perform an unauthorized operation." } -ParameterFilter { $LiteralPath -eq $p }
        Mock New-BastionProtectedDirectory { throw "Exception calling GetAccessControl with 1 argument(s): Attempted to perform an unauthorized operation." }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "stopped before changing anything"
        $r.Message | Should -Not -Match "Exception calling|unauthorized operation" -Because "exception text is not plain words"
    }

    It "review 4 (M2): the move aside is Directory.Move (one rename), not Move-Item" {
        (Get-Command Move-BastionFolderAside).ScriptBlock.ToString() | Should -Match ([regex]::Escape("[System.IO.Directory]::Move("))
        (Get-Command Initialize-BastionDataFolder).ScriptBlock.ToString() | Should -Not -Match "Move-Item"
    }

    It "review 4 (L4): a folder another account creates between the check and the create is moved aside on the same run" {
        $p = New-InitDir "init-race"
        # Bastion looks: no folder. Then, before Bastion's create, another account makes it.
        Mock New-BastionProtectedDirectory {
            if (-not (Test-Path -LiteralPath $Path)) {
                & (Get-Command -Name New-Item -CommandType Cmdlet) -ItemType Directory -Path $Path | Out-Null
                if (-not $script:RaceDone) { $script:RaceDone = $true; 'planted' | Out-File -LiteralPath (Join-Path $Path "Bastion-LastApply.json") -Encoding utf8; return $false }
                return $true
            }
            return $false
        }
        $script:RaceDone = $false
        $script:InitChecks = 0
        Mock Test-BastionDataFolderTrusted {
            $script:InitChecks++
            if ($script:InitChecks -le 2) { return [PSCustomObject]@{ Ok = $false; Reason = "it is owned by a standard account (test)" } }
            [PSCustomObject]@{ Ok = $true; Reason = $null }
        }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeTrue -Because $r.Message
        $aside = @(Get-ChildItem -LiteralPath (Split-Path -Parent $p) -Directory -Filter "Bastion.untrusted-*")
        $aside.Count | Should -Be 1
        Test-Path -LiteralPath (Join-Path $aside[0].FullName "Bastion-LastApply.json") | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $p "Bastion-LastApply.json") | Should -BeFalse
        $r.Message | Should -Match "cannot trust"
    }

    It "review 4 (L4): when the folder is still not safe after the second try, Bastion stops (fail closed)" {
        $p = New-InitDir "init-race-stuck"
        Mock Test-BastionDataFolderTrusted { [PSCustomObject]@{ Ok = $false; Reason = "Users has permissions on it (test)" } }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "stopped before changing anything"
        $script:BastionDataFolderVerified | Should -BeNullOrEmpty
    }

    It "stops (fail closed) when the folder it just made still fails the check" {
        $p = New-InitDir "init-bad-new"
        Mock Test-BastionDataFolderTrusted { [PSCustomObject]@{ Ok = $false; Reason = "Users has permissions on it (test)" } }
        $r = Initialize-BastionDataFolder -Path $p
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Users has permissions on it \(test\)"
        $script:BastionDataFolderVerified | Should -BeNullOrEmpty
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}
