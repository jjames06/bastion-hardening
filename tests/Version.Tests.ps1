#Requires -Version 5.1
# CODEMAP FILE: tests/Version.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Pure release-rule tests: ScriptVersion (src/Bastion.Init.ps1) matches the CHANGELOG top entry,
#       README "Version **x**", CODEMAP, SECURITY current row, every CODEMAP FILE header, and the
#       version tools/pack-release.ps1 derives for the zip name.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: File reads and the PowerShell parser only. pack-release.ps1 is parsed, never run.
# Invariants: One version everywhere (docs/ARCHITECTURE.md "Release rules").
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    $script:Version = $script:Config.ScriptVersion

    function Read-RepoText([string]$Relative) {
        return [System.IO.File]::ReadAllText((Join-Path $script:BastionRepoRoot $Relative))
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Version consistency" {
    It "ScriptVersion is a dotted number" {
        $script:Version | Should -Match '^\d+\.\d+(\.\d+)?$'
    }

    It "CHANGELOG.md top entry is ScriptVersion" {
        $m = [regex]::Match((Read-RepoText "CHANGELOG.md"), '(?m)^##\s+(\d+(?:\.\d+)+)\s')
        $m.Success | Should -BeTrue
        $m.Groups[1].Value | Should -Be $script:Version
    }

    It "README.md says Version **ScriptVersion**" {
        $m = [regex]::Match((Read-RepoText "README.md"), 'Version \*\*([^*]+)\*\*')
        $m.Success | Should -BeTrue
        $m.Groups[1].Value | Should -Be $script:Version
    }

    It "docs/CODEMAP.md says Version **ScriptVersion**" {
        $m = [regex]::Match((Read-RepoText "docs\CODEMAP.md"), 'Version \*\*([^*]+)\*\*')
        $m.Groups[1].Value | Should -Be $script:Version
    }

    It "SECURITY.md marks ScriptVersion as current" {
        $m = [regex]::Match((Read-RepoText "SECURITY.md"), '(?m)^\|\s*([\d.]+)\s*\|\s*Yes \(current\)')
        $m.Success | Should -BeTrue
        $m.Groups[1].Value | Should -Be $script:Version
    }

    It "tools/pack-release.ps1 derives ScriptVersion from Init with its own pattern" {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:BastionRepoRoot "tools\pack-release.ps1"), [ref]$tokens, [ref]$errors)
        $sel = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq "Select-String" }, $true) | Select-Object -First 1
        $sel | Should -Not -BeNullOrEmpty
        $elements = @($sel.CommandElements)
        $pattern = $null
        for ($i = 0; $i -lt $elements.Count - 1; $i++) {
            if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $elements[$i].ParameterName -eq "Pattern") {
                $pattern = $elements[$i + 1].Value
            }
        }
        $pattern | Should -Not -BeNullOrEmpty
        $hit = Select-String -LiteralPath (Join-Path $script:BastionSrcDir "Bastion.Init.ps1") -Pattern $pattern | Select-Object -First 1
        $hit.Matches[0].Groups[1].Value | Should -Be $script:Version
        "bastion-hardening-v$($hit.Matches[0].Groups[1].Value)" | Should -Be "bastion-hardening-v$script:Version"
    }

    It "every CODEMAP FILE header names ScriptVersion" {
        $files = @()
        $files += Get-ChildItem -LiteralPath $script:BastionSrcDir -Filter "*.ps1"
        $files += Get-ChildItem -LiteralPath $script:BastionRepoRoot -File | Where-Object { $_.Extension -in @(".ps1", ".bat") }
        $files += Get-ChildItem -LiteralPath (Join-Path $script:BastionRepoRoot "tools") -Filter "*.ps1" -File
        $files += Get-ChildItem -LiteralPath $PSScriptRoot -Filter "*.ps1" -File
        $files.Count | Should -BeGreaterThan 20
        foreach ($f in $files) {
            $head = (Get-Content -LiteralPath $f.FullName -TotalCount 6) -join "`n"
            $m = [regex]::Match($head, 'Bastion Hardening Framework v([\d.]+)')
            $m.Success | Should -BeTrue -Because "$($f.Name) needs a CODEMAP FILE header with the product version"
            $m.Groups[1].Value | Should -Be $script:Version -Because $f.Name
        }
    }

    It "the bootstrap help names ScriptVersion" {
        (Read-RepoText "Bastion-Hardening.ps1") | Should -Match ("Version {0} FINAL" -f [regex]::Escape($script:Version))
    }
}

Describe "Release workflow never publishes (review 3, item 8)" {
    BeforeAll { $script:Rel = Read-RepoText ".github/workflows/release.yml" }

    It "runs only on a pushed v* tag" {
        $script:Rel | Should -Match "(?m)^on:\s*\n\s+push:\s*\n\s+tags: \['v\*'\]\s*$"
        $script:Rel | Should -Not -Match "(?m)^\s+(pull_request|workflow_dispatch|schedule|branches):"
    }

    It "creates a draft only and never publishes, edits or deletes a release" {
        $script:Rel | Should -Match "gh release create .*--draft"
        $script:Rel | Should -Not -Match "gh release (edit|delete|upload)"
        $script:Rel | Should -Not -Match "draft=false|--draft=false|make_latest|--latest"
    }

    It "refuses a tag whose release already exists (never replaces a published file)" {
        $script:Rel | Should -Match "already exists"
    }

    It "pins every action by a full commit SHA" {
        $uses = @([regex]::Matches($script:Rel, '(?m)^\s*(-\s*)?uses:\s*(\S+)') | ForEach-Object { $_.Groups[2].Value })
        $uses.Count | Should -BeGreaterThan 0
        foreach ($u in $uses) { $u | Should -Match '^[\w.-]+/[\w.-]+@[0-9a-f]{40}$' }
    }

    It "is read-only by default and grants write only to the draft job" {
        $script:Rel | Should -Match "(?m)^permissions:\s*\n\s+contents: read"
        @([regex]::Matches($script:Rel, '(?m)^\s+contents: write\s*$')).Count | Should -Be 1
    }

    It "checks the tag against ScriptVersion, runs the full suite and lint before building" {
        $script:Rel | Should -Match "does not match ScriptVersion"
        $script:Rel | Should -Match "Invoke-BastionTests.ps1"
        $script:Rel | Should -Match "needs: \[version, test, lint\]"
        $script:Rel | Should -Match "SHA256SUMS.txt"
        $script:Rel | Should -Match 'tools\\pack-release\.ps1 -OutputDir \$dist -SkipManifestRegen'
    }
}
