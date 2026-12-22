#Requires -Version 5.1
# CODEMAP FILE: tests/Version.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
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
        $script:Rel | Should -Match ([regex]::Escape("& ./tools/Test-BastionReleaseTag.ps1 -Tag ([string]`$env:TAG) -ScriptVersion ([string]`$code) -ChangelogPath CHANGELOG.md"))
        $script:Rel | Should -Match "Invoke-BastionTests.ps1"
        $script:Rel | Should -Match "needs: \[version, test, lint\]"
        $script:Rel | Should -Match "SHA256SUMS.txt"
        $script:Rel | Should -Match 'tools\\pack-release\.ps1 -OutputDir \$dist -SkipManifestRegen'
    }

    It "review 4 (L1): no \d and no culture-dependent -ne/-eq on strings in the workflow" {
        $script:Rel | Should -Not -Match ([regex]::Escape('\d'))
        $script:Rel | Should -Not -Match "-notmatch|-ne '|-ne \(|-ne \$"
        @([regex]::Matches($script:Rel, '\[StringComparison\]::Ordinal\)')).Count | Should -BeGreaterOrEqual 2
    }
}

Describe "Release tag guard (review 4, L1): tools/Test-BastionReleaseTag.ps1" {
    BeforeAll {
        $script:Guard = Join-Path $script:BastionRepoRoot "tools\Test-BastionReleaseTag.ps1"
        # Arabic-Indic digits one, six, zero, two (U+0661 U+0666 U+0660 U+0662), built from code points.
        $script:ArabicTag = "v" + [char]0x0661 + [char]0x0666 + "." + [char]0x0660 + "." + [char]0x0662
    }

    It "accepts exactly v<ScriptVersion> and returns the version" {
        & $script:Guard -Tag ("v" + $script:Version) -ScriptVersion $script:Version | Should -BeExactly $script:Version
    }

    It "refuses a tag in Arabic-Indic digits (\d would have accepted it)" {
        { & $script:Guard -Tag $script:ArabicTag -ScriptVersion "16.0.2" } | Should -Throw "*is not a release tag*"
        ($script:ArabicTag -match '^v(\d+(\.\d+)*)$') | Should -BeTrue -Because "this is why \d is not used"
    }

    It "refuses <Label>" -ForEach @(
        @{ Label = "a release-candidate suffix"; Tag = "v16.0.2-rc1" }
        @{ Label = "a trailing newline"; Tag = "v16.0.2`n" }
        @{ Label = "a capital V"; Tag = "V16.0.2" }
        @{ Label = "two parts"; Tag = "v16.0" }
        @{ Label = "four parts"; Tag = "v16.0.2.1" }
        @{ Label = "full-width digits"; Tag = ("v" + [char]0xFF11 + [char]0xFF16 + ".0.2") }
        @{ Label = "a soft hyphen (U+00AD)"; Tag = ("v16.0" + [char]0x00AD + ".2") }
        @{ Label = "a zero-width space (U+200B)"; Tag = ("v16.0.2" + [char]0x200B) }
        @{ Label = "a trailing carriage return and newline"; Tag = "v16.0.2`r`n" }
        @{ Label = "a leading space"; Tag = " v16.0.2" }
        @{ Label = "an empty tag"; Tag = "" }
    ) {
        { & $script:Guard -Tag $Tag -ScriptVersion "16.0.2" } | Should -Throw "*is not a release tag*"
    }

    It "refuses a tag that differs from ScriptVersion, compared byte for byte" {
        { & $script:Guard -Tag "v16.0.3" -ScriptVersion "16.0.2" } | Should -Throw "*does not match ScriptVersion*"
        { & $script:Guard -Tag "v16.00.2" -ScriptVersion "16.0.2" } | Should -Throw "*does not match ScriptVersion*"
    }

    It "refuses to release while CHANGELOG.md has an Unreleased heading: <Label>" -ForEach @(
        @{ Label = "## Unreleased on top"; Lines = @("# Changelog", "", "## Unreleased (ships with the next version)", "", "## 16.0.3 - 2026-12-20") }
        @{ Label = "lowercase"; Lines = @("# Changelog", "", "## unreleased", "", "## 16.0.3 - 2026-12-20") }
        @{ Label = "indented 3 spaces"; Lines = @("# Changelog", "", "   ## Unreleased", "", "## 16.0.3 - 2026-12-20") }
        @{ Label = "no space after the hashes"; Lines = @("# Changelog", "", "##Unreleased", "", "## 16.0.3 - 2026-12-20") }
        @{ Label = "level 3"; Lines = @("# Changelog", "", "### Unreleased", "", "## 16.0.3 - 2026-12-20") }
        @{ Label = "bracketed, below the version entry"; Lines = @("# Changelog", "", "## 16.0.3 - 2026-12-20", "", "## [Unreleased]") }
        @{ Label = "setext with dashes"; Lines = @("# Changelog", "", "Unreleased", "----------", "", "## 16.0.3 - 2026-12-20") }
        @{ Label = "setext with equals signs"; Lines = @("# Changelog", "", "Unreleased", "==========", "", "## 16.0.3 - 2026-12-20") }
    ) {
        $p = Join-Path $TestDrive "CHANGELOG-unreleased.md"
        Set-Content -LiteralPath $p -Encoding UTF8 -Value $Lines
        { & $script:Guard -Tag "v16.0.3" -ScriptVersion "16.0.3" -ChangelogPath $p } | Should -Throw "*still has an Unreleased section*Move its notes into the 16.0.3 entry and remove the Unreleased heading*"
    }

    It "refuses to release when the first CHANGELOG entry is not exactly this version with a date: <Label>" -ForEach @(
        @{ Label = "an older version on top"; Version = "16.0.3"; Lines = @("# Changelog", "", "## 16.0.2 - 2026-12-14") }
        @{ Label = "16.0.20 when releasing 16.0.2"; Version = "16.0.2"; Lines = @("# Changelog", "", "## 16.0.20 - 2026-12-20") }
        @{ Label = "no date"; Version = "16.0.3"; Lines = @("# Changelog", "", "## 16.0.3") }
        @{ Label = "words instead of a date"; Version = "16.0.3"; Lines = @("# Changelog", "", "## 16.0.3 (not released yet)") }
        @{ Label = "a date in another format"; Version = "16.0.3"; Lines = @("# Changelog", "", "## 16.0.3 - 20 December 2026") }
    ) {
        $p = Join-Path $TestDrive "CHANGELOG-first.md"
        Set-Content -LiteralPath $p -Encoding UTF8 -Value $Lines
        { & $script:Guard -Tag "v$Version" -ScriptVersion $Version -ChangelogPath $p } | Should -Throw "*The first entry in CHANGELOG.md*"
    }

    It "refuses a CHANGELOG with <Label> in plain words" -ForEach @(
        @{ Label = "no entries"; Lines = @("# Changelog", "", "Every version of Bastion.") }
        @{ Label = "nothing in it"; Lines = @() }
    ) {
        $p = Join-Path $TestDrive "CHANGELOG-empty.md"
        if ($Lines.Count -eq 0) { [System.IO.File]::WriteAllText($p, "") } else { Set-Content -LiteralPath $p -Encoding UTF8 -Value $Lines }
        { & $script:Guard -Tag "v16.0.3" -ScriptVersion "16.0.3" -ChangelogPath $p } | Should -Throw "CHANGELOG.md has no '## <version> - <date>' entry. Add it at the top. Nothing was built."
    }

    It "refuses a CHANGELOG path that does not exist" {
        { & $script:Guard -Tag "v16.0.3" -ScriptVersion "16.0.3" -ChangelogPath (Join-Path $TestDrive "no-such-CHANGELOG.md") } | Should -Throw "*was not found. Nothing was built.*"
    }

    It "accepts a CHANGELOG whose first entry is this version with a date and has no Unreleased section" {
        $p = Join-Path $TestDrive "CHANGELOG-ready.md"
        Set-Content -LiteralPath $p -Encoding UTF8 -Value @("# Changelog", "", "## 16.0.3 - 2026-12-20", "", "## 16.0.2 - 2026-12-14")
        & $script:Guard -Tag "v16.0.3" -ScriptVersion "16.0.3" -ChangelogPath $p | Should -BeExactly "16.0.3"
    }

    It "accepts the real CHANGELOG.md once the Unreleased notes are folded in (first entry is ScriptVersion with a date)" {
        # The repository's own file, minus everything from an Unreleased heading to the next "## "
        # entry: that is the file as a release of ScriptVersion sees it. Read from ScriptVersion, not
        # a fixed number, so the next release PR (which renames Unreleased) still passes.
        $real = @(Get-Content -LiteralPath (Join-Path $script:BastionRepoRoot "CHANGELOG.md") -Encoding UTF8)
        $kept = [System.Collections.Generic.List[string]]::new(); $skip = $false
        foreach ($l in $real) {
            if ($l -imatch '^##\s+Unreleased') { $skip = $true; continue }
            if ($skip -and $l -cmatch '^##\s') { $skip = $false }
            if (-not $skip) { [void]$kept.Add($l) }
        }
        $p = Join-Path $TestDrive "CHANGELOG-folded.md"
        Set-Content -LiteralPath $p -Encoding UTF8 -Value @($kept)
        @($kept | Where-Object { $_ -cmatch '^##\s' })[0] | Should -Match ('^## ' + [regex]::Escape($script:Version) + ' - \d{4}-\d{2}-\d{2}$')
        & $script:Guard -Tag ("v" + $script:Version) -ScriptVersion $script:Version -ChangelogPath $p | Should -BeExactly $script:Version
    }

    It "refuses a ScriptVersion that is not a plain version" {
        { & $script:Guard -Tag "v16.0.2" -ScriptVersion ("16.0." + [char]0x0662) } | Should -Throw "*is not a version like*"
    }
}
