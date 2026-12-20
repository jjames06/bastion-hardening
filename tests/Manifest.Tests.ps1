#Requires -Version 5.1
# CODEMAP FILE: tests/Manifest.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Pure tests for tools/Test-BastionManifest.ps1 and the bootstrap's own integrity check
#       (Test-BastionSourceIntegrity): pass, hash mismatch, unlisted module, malformed line.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: Test-BastionManifest.ps1 in a child process of the same PowerShell, on copies of src in
#        TestDrive. The bootstrap function is parsed out of Bastion-Hardening.ps1, never run whole.
# Invariants: Never edits the real src\ or MANIFEST. Copies only.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    # No Bastion module is loaded here, but the net still goes in first (house rule for every file).
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    $script:ManifestTool = Join-Path $script:BastionRepoRoot "tools\Test-BastionManifest.ps1"
    $script:HostExe = (Get-Process -Id $PID).Path

    function New-SrcCopy {
        param([string]$Name)
        $dst = Join-Path $TestDrive $Name
        [void][System.IO.Directory]::CreateDirectory($dst)
        foreach ($f in Get-ChildItem -LiteralPath $script:BastionSrcDir -File) {
            [System.IO.File]::Copy($f.FullName, (Join-Path $dst $f.Name), $true)
        }
        return $dst
    }

    function Invoke-ManifestTool {
        param([string]$SrcDir)
        # Windows PowerShell 5.1 turns child stderr into errors under "Stop"; the exit code is the result.
        $ErrorActionPreference = "Continue"
        $out = & $script:HostExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script:ManifestTool -SrcDir $SrcDir 2>&1
        return [PSCustomObject]@{ ExitCode = $LASTEXITCODE; Output = (($out | ForEach-Object { "$_" }) -join "`n") }
    }

    # Load only Test-BastionSourceIntegrity from the bootstrap (parsing, not running, the file).
    $tokens = $null
    $errors = $null
    $bootAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:BastionRepoRoot "Bastion-Hardening.ps1"), [ref]$tokens, [ref]$errors)
    $fn = $bootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "Test-BastionSourceIntegrity" }, $true) | Select-Object -First 1
    . ([scriptblock]::Create($fn.Extent.Text))
    $script:BastionRoot = $script:BastionRepoRoot

    function Add-ByteToFile {
        param([string]$Path)
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Append)
        try { $fs.WriteByte(32) } finally { $fs.Dispose() }
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "tools/Test-BastionManifest.ps1" {
    It "passes on the repository src folder" {
        $r = Invoke-ManifestTool -SrcDir $script:BastionSrcDir
        $r.ExitCode | Should -Be 0 -Because $r.Output
        $r.Output | Should -Match "MANIFEST OK: 13 files match"
    }

    It "passes on an exact copy" {
        $r = Invoke-ManifestTool -SrcDir (New-SrcCopy "copy-ok")
        $r.ExitCode | Should -Be 0 -Because $r.Output
    }

    It "fails on a one-byte change to a module" {
        $dir = New-SrcCopy "copy-mismatch"
        Add-ByteToFile (Join-Path $dir "Bastion.Apply.ps1")
        $r = Invoke-ManifestTool -SrcDir $dir
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match "Hash mismatch: Bastion.Apply.ps1"
    }

    It "fails on LF line endings (a copy that skipped .gitattributes)" {
        $dir = New-SrcCopy "copy-lf"
        $p = Join-Path $dir "Bastion.Core.ps1"
        $text = [System.IO.File]::ReadAllText($p)
        [System.IO.File]::WriteAllText($p, $text.Replace("`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
        $r = Invoke-ManifestTool -SrcDir $dir
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match "Hash mismatch: Bastion.Core.ps1"
    }

    It "fails when a module is not listed (it would load unchecked)" {
        $dir = New-SrcCopy "copy-unlisted"
        [System.IO.File]::WriteAllText((Join-Path $dir "Bastion.Extra.ps1"), "# extra`r`n")
        $r = Invoke-ManifestTool -SrcDir $dir
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match "Module not listed in MANIFEST.*Bastion.Extra.ps1"
    }

    It "ignores underscore-prefixed scratch files" {
        $dir = New-SrcCopy "copy-underscore"
        [System.IO.File]::WriteAllText((Join-Path $dir "_scratch.ps1"), "# scratch`r`n")
        (Invoke-ManifestTool -SrcDir $dir).ExitCode | Should -Be 0
    }

    It "fails on a malformed line" {
        $dir = New-SrcCopy "copy-malformed"
        [System.IO.File]::AppendAllText((Join-Path $dir "MANIFEST.sha256"), "not-a-hash  Bastion.Apply.ps1`r`n")
        $r = Invoke-ManifestTool -SrcDir $dir
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match "Malformed MANIFEST line"
    }

    It "fails when a listed file is missing" {
        $dir = New-SrcCopy "copy-missing"
        [System.IO.File]::Delete((Join-Path $dir "Bastion.Menus.ps1"))
        $r = Invoke-ManifestTool -SrcDir $dir
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match "missing file: Bastion.Menus.ps1"
    }

    It "fails when the manifest is missing" {
        $dir = New-SrcCopy "copy-nomanifest"
        [System.IO.File]::Delete((Join-Path $dir "MANIFEST.sha256"))
        (Invoke-ManifestTool -SrcDir $dir).ExitCode | Should -Not -Be 0
    }
}

Describe "Bootstrap Test-BastionSourceIntegrity (same format as the tool)" {
    It "passes on the repository src folder" {
        $r = Test-BastionSourceIntegrity -SrcDir $script:BastionSrcDir -ManifestPath (Join-Path $script:BastionSrcDir "MANIFEST.sha256")
        $r.Ok | Should -BeTrue -Because $r.Message
        $r.Count | Should -Be 13
    }

    It "hard-fails on a hash mismatch" {
        $dir = New-SrcCopy "boot-mismatch"
        Add-ByteToFile (Join-Path $dir "Bastion.Recovery.ps1")
        $r = Test-BastionSourceIntegrity -SrcDir $dir -ManifestPath (Join-Path $dir "MANIFEST.sha256")
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Hash mismatch for Bastion.Recovery.ps1"
    }

    It "hard-fails on a malformed line" {
        $dir = New-SrcCopy "boot-malformed"
        [System.IO.File]::AppendAllText((Join-Path $dir "MANIFEST.sha256"), "garbage line`r`n")
        $r = Test-BastionSourceIntegrity -SrcDir $dir -ManifestPath (Join-Path $dir "MANIFEST.sha256")
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "Malformed MANIFEST line"
    }

    It "hard-fails on a missing manifest" {
        $dir = New-SrcCopy "boot-nomanifest"
        $r = Test-BastionSourceIntegrity -SrcDir $dir -ManifestPath (Join-Path $dir "nope.sha256")
        $r.Ok | Should -BeFalse
    }

    It "hard-fails on a manifest with only comments" {
        $dir = New-SrcCopy "boot-empty"
        [System.IO.File]::WriteAllText((Join-Path $dir "MANIFEST.sha256"), "# nothing`r`n")
        $r = Test-BastionSourceIntegrity -SrcDir $dir -ManifestPath (Join-Path $dir "MANIFEST.sha256")
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match "no verifiable file entries"
    }
}

Describe "Line endings are pinned for every file a copy of the source can carry (16.0.3)" {
    BeforeAll {
        $script:AttrLines = @([System.IO.File]::ReadAllLines((Join-Path $script:BastionRepoRoot ".gitattributes")) | ForEach-Object { ($_ -replace '\s+', ' ').Trim() })
    }

    It "keeps CRLF for <Pattern> (the MANIFEST and cmd.exe depend on it)" -ForEach @(
        @{ Pattern = "*.ps1" }, @{ Pattern = "*.psd1" }, @{ Pattern = "*.bat" }, @{ Pattern = "*.sha256" }, @{ Pattern = "src/**" }
    ) {
        $script:AttrLines | Should -Contain ("{0} text eol=crlf" -f $Pattern)
    }

    It "pins <Pattern> to CRLF, so a clone, the GitHub zip and the release zip give the same bytes" -ForEach @(
        @{ Pattern = "*.md" }, @{ Pattern = "LICENSE" }, @{ Pattern = "NOTICE" }
    ) {
        $script:AttrLines | Should -Contain ("{0} text eol=crlf" -f $Pattern)
    }
}
