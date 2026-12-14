#Requires -Version 5.1
# CODEMAP FILE: tests/Config.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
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

Describe "Data folder lockdown runs once per folder per session" {
    # Write-Log calls Ensure-BastionPaths on every line, and Ensure-BastionPaths locks the data
    # folder. 16.0.2 drafts read and rewrote the folder ACL (Get-Acl + Set-Acl) on every log line.
    # The lockdown must still happen: the first time a folder is used, and again if the folder is
    # deleted and Bastion creates it anew.
    BeforeAll {
        Mock Write-EventLog { }
        Mock New-EventLog { }
        function Use-FreshDataFolder {
            param([string]$Name)
            $p = Join-Path (Join-Path $TestDrive $Name) "Bastion"
            Set-BastionTestDataDirectory -Path $p
            return $p
        }
    }

    AfterAll {
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    }

    It "locks a data folder once, however many lines are logged" {
        $dir = Use-FreshDataFolder -Name "acl-once"
        1..5 | ForEach-Object { Write-Log ("acl-once line {0}" -f $_) -NoConsole }
        Should -Invoke Set-Acl -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $dir }
        @(Select-String -LiteralPath $script:logFile -Pattern "acl-once line").Count | Should -Be 5
    }

    It "asks for SYSTEM and Administrators only (by SID), owned by Administrators, protected, inherited by new files" {
        $dir = Use-FreshDataFolder -Name "acl-shape"
        Write-Log "acl-shape line" -NoConsole
        Should -Invoke Set-Acl -Times 1 -Exactly -ParameterFilter {
            if ($LiteralPath -ne $dir) { return $false }
            if (-not $AclObject.AreAccessRulesProtected) { return $false }
            # Owner Administrators: a standard user who created the folder first cannot rewrite the ACL.
            if ($AclObject.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne "S-1-5-32-544") { return $false }
            $rules = @($AclObject.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
            $ids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object)
            $inheritOk = @($rules | Where-Object {
                    $_.InheritanceFlags -ne ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -or
                    $_.AccessControlType -ne "Allow" -or $_.FileSystemRights -ne "FullControl" }).Count -eq 0
            ($ids -join ",") -eq "S-1-5-18,S-1-5-32-544" -and $inheritOk
        }
    }

    It "locks each different data folder once" {
        $a = Use-FreshDataFolder -Name "acl-a"
        Write-Log "a1" -NoConsole
        $b = Use-FreshDataFolder -Name "acl-b"
        Write-Log "b1" -NoConsole
        Write-Log "b2" -NoConsole
        Should -Invoke Set-Acl -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $a }
        Should -Invoke Set-Acl -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $b }
    }

    It "locks the folder again when it was deleted and Bastion creates it anew" {
        $dir = Use-FreshDataFolder -Name "acl-recreate"
        Write-Log "before delete" -NoConsole
        Remove-Item -LiteralPath $dir -Recurse -Force
        # Ensure-BastionPaths re-resolves a missing folder; keep it on the same TestDrive path.
        Mock Resolve-BastionLogDirectory { $dir }
        Write-Log "after delete" -NoConsole
        Write-Log "after delete 2" -NoConsole
        Test-Path -LiteralPath $dir -PathType Container | Should -BeTrue
        Should -Invoke Set-Acl -Times 2 -Exactly -ParameterFilter { $LiteralPath -eq $dir }
    }

    It "reports a failed lockdown once, in plain words, and does not retry on every line" {
        $dir = Use-FreshDataFolder -Name "acl-fail"
        Mock Get-Acl { throw "Access is denied (test)" } -ParameterFilter { $LiteralPath -eq $dir }
        1..4 | ForEach-Object { Write-Log ("acl-fail line {0}" -f $_) -NoConsole }
        Should -Invoke Get-Acl -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $dir }
        Should -Invoke Set-Acl -Times 0 -Exactly -ParameterFilter { $LiteralPath -eq $dir }
        $notes = @(Select-String -LiteralPath $script:logFile -Pattern "could not restrict the Bastion data folder")
        $notes.Count | Should -Be 1
        $notes[0].Line | Should -Match "Access is denied \(test\)"
    }

    It "made no system change outside TestDrive" {
        Assert-BastionNoSystemChange -Except @("Write-EventLog", "New-EventLog") -Scope Describe
    }
}
