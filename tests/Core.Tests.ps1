#Requires -Version 5.1
# CODEMAP FILE: tests/Core.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for Bastion.Core.ps1: https link validation and the validated input helpers
#       (Read-MenuChoice, Read-YesNo, Read-ConfirmYes).
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: ConvertTo-BastionSafeHttpsUri and Read-* with Read-Host mocked. Nothing is opened.
# Invariants: Safety net installed first. Open-UrlSafe is only called with Start-Process mocked.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
    Mock Write-Host { }

    function Set-ReadHostAnswers {
        param([object[]]$Answers)
        $script:ReadHostQueue = New-Object System.Collections.Queue
        foreach ($a in $Answers) { $script:ReadHostQueue.Enqueue($a) }
    }
    Mock Read-Host {
        if ($script:ReadHostQueue.Count -eq 0) { throw "test ran out of Read-Host answers" }
        $next = $script:ReadHostQueue.Dequeue()
        if ($next -is [System.Management.Automation.ErrorRecord]) { throw $next }
        return $next
    }

    # Every https:// string constant in src (vendor support pages, DoH templates, ...).
    $script:SrcHttpsLiterals = New-Object System.Collections.Generic.List[string]
    foreach ($f in Get-ChildItem -LiteralPath $script:BastionSrcDir -Filter "*.ps1") {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
        foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -like "https://*" }, $true)) {
            if (-not $script:SrcHttpsLiterals.Contains($s.Value)) { [void]$script:SrcHttpsLiterals.Add($s.Value) }
        }
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "ConvertTo-BastionSafeHttpsUri" {
    It "finds the vendor and resolver links in src to check" {
        $script:SrcHttpsLiterals.Count | Should -BeGreaterThan 10
    }

    It "accepts every https link that ships in src" {
        foreach ($url in $script:SrcHttpsLiterals) {
            $uri = ConvertTo-BastionSafeHttpsUri $url
            $uri | Should -Not -BeNullOrEmpty -Because "$url ships in Bastion and must stay openable"
            $uri | Should -BeOfType [System.Uri]
            $uri.Scheme | Should -Be "https"
        }
    }

    It "accepts <Url>" -ForEach @(
        @{ Url = "https://www.asus.com/support/" }
        @{ Url = "https://support.hp.com" }
        @{ Url = "https://www.intel.com/content/www/us/en/download-center/home.html" }
        @{ Url = "https://www.nvidia.com/Download/index.aspx?lang=en-us" }
        @{ Url = "HTTPS://WWW.MSI.COM/support" }
        @{ Url = "https://www.dell.com:443/support" }
    ) {
        ConvertTo-BastionSafeHttpsUri $Url | Should -Not -BeNullOrEmpty
    }

    It "refuses <Why>" -ForEach @(
        @{ Why = "plain http"; Url = "http://www.asus.com/support/" }
        @{ Why = "ftp"; Url = "ftp://example.com/file" }
        @{ Why = "file: scheme"; Url = "file:///C:/Windows/win.ini" }
        @{ Why = "UNC file"; Url = "file://server/share/x.exe" }
        @{ Why = "javascript:"; Url = "javascript:alert(1)" }
        @{ Why = "data:"; Url = "data:text/html,<script>alert(1)</script>" }
        @{ Why = "ms-settings: handler"; Url = "ms-settings:windowsupdate" }
        @{ Why = "user and password"; Url = "https://user:pass@example.com/" }
        @{ Why = "user name only"; Url = "https://user@example.com/" }
        @{ Why = "lookalike userinfo"; Url = "https://www.asus.com@evil.example/" }
        @{ Why = "non-default port"; Url = "https://example.com:8443/" }
        @{ Why = "port 80 on https"; Url = "https://example.com:80/" }
        @{ Why = "IPv4 literal"; Url = "https://192.168.1.1/" }
        @{ Why = "public IPv4 literal"; Url = "https://1.1.1.1/dns-query" }
        @{ Why = "decimal IPv4 literal"; Url = "https://16843009/" }
        @{ Why = "IPv6 literal"; Url = "https://[::1]/" }
        @{ Why = "space in host"; Url = "https://exa mple.com/" }
        @{ Why = "space in path"; Url = "https://example.com/a b" }
        @{ Why = "leading space"; Url = " https://example.com/" }
        @{ Why = "trailing newline"; Url = "https://example.com/`n" }
        @{ Why = "tab"; Url = "https://example.com/`t" }
        @{ Why = "NUL"; Url = ("https://example.com/" + [char]0) }
        @{ Why = "double quote"; Url = 'https://example.com/"&calc' }
        @{ Why = "angle brackets"; Url = "https://example.com/<x>" }
        @{ Why = "caret (cmd escape)"; Url = "https://example.com/^calc" }
        @{ Why = "pipe"; Url = "https://example.com/|calc" }
        @{ Why = "backtick"; Url = 'https://example.com/`calc' }
        @{ Why = "braces"; Url = "https://example.com/{0}" }
        @{ Why = "backslash"; Url = "https://example.com\evil" }
        @{ Why = "relative"; Url = "/support" }
        @{ Why = "scheme-relative"; Url = "//example.com/" }
        @{ Why = "empty"; Url = "" }
        @{ Why = "whitespace only"; Url = "   " }
        @{ Why = "null"; Url = $null }
    ) {
        ConvertTo-BastionSafeHttpsUri $Url | Should -BeNullOrEmpty
    }

    It "Open-UrlSafe never starts a refused link and starts a safe one exactly once" {
        Mock Start-Process { }
        Open-UrlSafe "javascript:alert(1)"
        Open-UrlSafe "https://user@example.com/"
        Should -Invoke Start-Process -Times 0 -Exactly
        Open-UrlSafe "https://www.asus.com/support/"
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq "https://www.asus.com/support/" }
    }
}

Describe "Write-Log and the data folder check (review 3)" {
    # Write-Log calls Ensure-BastionPaths on every line. The full folder check (every parent,
    # permissions, links) must run once per session, not on every line, and a log line must
    # never be written into a folder that was not checked. 16.0.1 also recursed here until
    # PowerShell's call depth limit; the counter below fails a regression after a few levels.
    BeforeAll {
        $script:CheckDir = Join-Path $TestDrive "CheckOnce\Bastion"
        & (Get-Command -Name New-Item -CommandType Cmdlet) -ItemType Directory -Path $script:CheckDir -Force | Out-Null
        Mock Initialize-BastionDataFolder {
            $script:InitCalls++
            if ($script:InitCalls -gt 5) { throw "recursion guard (test)" }
            $script:BastionDataFolderVerified = $Path.TrimEnd('\').ToLowerInvariant()
            @{ Ok = $true; Path = $Path; Message = $null }
        }
    }
    AfterAll { Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion") }

    It "checks the folder the first time and not again for later log lines" {
        Bind-BastionDataPaths -LogDirectory $script:CheckDir
        $script:InitCalls = 0
        Write-Log "one" -NoConsole
        Write-Log "two" -NoConsole
        Write-Log "three" -NoConsole
        $script:InitCalls | Should -Be 1
        @(Select-String -LiteralPath $script:logFile -Pattern "^.*(one|two|three)$").Count | Should -Be 3
    }

    It "checks again after the folder is bound again" {
        Bind-BastionDataPaths -LogDirectory $script:CheckDir
        $script:InitCalls = 0
        Write-Log "four" -NoConsole
        $script:InitCalls | Should -Be 1
    }

    It "never writes a log line into a folder that failed the check, and does not recurse" {
        Bind-BastionDataPaths -LogDirectory $script:CheckDir
        if (Test-Path -LiteralPath $script:logFile) { Remove-Item -LiteralPath $script:logFile -Force }
        $script:InitCalls = 0
        Mock Initialize-BastionDataFolder {
            $script:InitCalls++
            if ($script:InitCalls -gt 5) { throw "recursion guard (test)" }
            @{ Ok = $false; Path = $Path; Message = "not safe (test)" }
        }
        Mock Write-Host { }
        Write-Log "unchecked-line" -NoConsole
        Test-Path -LiteralPath $script:logFile | Should -BeFalse
        $script:InitCalls | Should -BeLessOrEqual 2
    }
}

Describe "Read-MenuChoice" {
    It "returns an exact match" {
        Set-ReadHostAnswers @("2")
        Read-MenuChoice -Prompt "x" -Valid @("0", "1", "2") | Should -Be "2"
    }

    It "matches case-insensitively and returns the Valid entry's casing" {
        Set-ReadHostAnswers @("q")
        Read-MenuChoice -Prompt "x" -Valid @("0", "Q") | Should -BeExactly "Q"
    }

    It "trims surrounding spaces" {
        Set-ReadHostAnswers @("  1  ")
        Read-MenuChoice -Prompt "x" -Valid @("0", "1") | Should -Be "1"
    }

    It "re-prompts after empty, too long, control-character, unknown and errored input" {
        $bell = "1" + [char]7
        $err = New-Object System.Management.Automation.ErrorRecord (New-Object System.Exception "host gone"), "x", "NotSpecified", $null
        Set-ReadHostAnswers @("", "   ", ("1" * 33), $bell, "9", $err, "1")
        Read-MenuChoice -Prompt "x" -Valid @("0", "1") | Should -Be "1"
        Should -Invoke Read-Host -Times 7 -Exactly
    }

    It "gives up after 20 bad answers and returns 0 when 0 is allowed" {
        Set-ReadHostAnswers (1..20 | ForEach-Object { "bad" })
        Read-MenuChoice -Prompt "x" -Valid @("1", "0") | Should -Be "0"
    }

    It "gives up after 20 bad answers and returns the first choice when 0 is not allowed" {
        Set-ReadHostAnswers (1..20 | ForEach-Object { "bad" })
        Read-MenuChoice -Prompt "x" -Valid @("A", "B") | Should -Be "A"
    }

    It "returns 0 without prompting when no choices are configured" {
        Set-ReadHostAnswers @()
        Read-MenuChoice -Prompt "x" -Valid @() | Should -Be "0"
        Should -Invoke Read-Host -Times 0 -Exactly
    }
}

Describe "Read-YesNo" {
    It "returns <Expected> for '<Answer>'" -ForEach @(
        @{ Answer = "y"; Expected = "Y" }
        @{ Answer = "Y"; Expected = "Y" }
        @{ Answer = " n "; Expected = "N" }
        @{ Answer = "N"; Expected = "N" }
    ) {
        Set-ReadHostAnswers @($Answer)
        Read-YesNo "x" | Should -BeExactly $Expected
    }

    It "does not accept 'yes' or 'no' words, then takes the next valid letter" {
        Set-ReadHostAnswers @("yes", "no", "", "n")
        Read-YesNo "x" | Should -Be "N"
        Should -Invoke Read-Host -Times 4 -Exactly
    }

    It "defaults to N (cancel) after 12 bad answers" {
        Set-ReadHostAnswers (1..12 | ForEach-Object { "maybe" })
        Read-YesNo "x" | Should -Be "N"
    }
}

Describe "Read-ConfirmYes" {
    It "is true for YES" {
        Set-ReadHostAnswers @("YES")
        Read-ConfirmYes | Should -BeTrue
    }

    # The prompt and help say "Type YES (all caps)". It guards destructive actions (Apply without a
    # restore point, Undo, Appx removal), so only the exact word confirms. 16.0.1 and earlier also
    # accepted "yes" and "Yes" because PowerShell -eq ignores case.
    It "refuses yes in other letter cases and re-prompts until exact YES" {
        Set-ReadHostAnswers @("yes", "Yes", "yEs", "YES")
        Read-ConfirmYes | Should -BeTrue
        Should -Invoke Read-Host -Times 4 -Exactly
    }

    It "does not confirm when only lower-case yes is ever typed" {
        Set-ReadHostAnswers (1..12 | ForEach-Object { "yes" })
        Read-ConfirmYes | Should -BeFalse
    }

    It "re-prompts on Y, OK and blank, then cancels on NO" {
        Set-ReadHostAnswers @("Y", "OK", "", "NO")
        Read-ConfirmYes | Should -BeFalse
        Should -Invoke Read-Host -Times 4 -Exactly
    }

    It "cancels on n" {
        Set-ReadHostAnswers @("n")
        Read-ConfirmYes | Should -BeFalse
    }

    It "cancels after 12 bad answers" {
        Set-ReadHostAnswers (1..12 | ForEach-Object { "ok" })
        Read-ConfirmYes | Should -BeFalse
    }
}
