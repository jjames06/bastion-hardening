#Requires -Version 5.1
# CODEMAP FILE: tests/System.CveRevertKeys.Tests.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: System-tagged (CI only). A CVE revert removes a registry key that Bastion's own CVE fix
#       created, once it is empty again (16.0.3, small item P10). Before 16.0.3 the empty key
#       stayed (harmless: an empty policy key means "not configured", but it is clutter). A key that
#       was there before, or that still holds anything, is never removed.
# Called by: Invoke-Pester on GitHub Actions (or BASTION_TESTS_ALLOW_SYSTEM=1). Skipped elsewhere.
# Calls: Invoke-BastionCveRemediateBatch, Invoke-BastionCveRevertAll (Recovery hub 7).
#        Every registry write is re-mocked as a recorder on a fake key; nothing reaches Windows.
# Invariants: Skipped unless Test-BastionSystemTestsAllowed. Never set the allow variable in code.
# Map: docs/TESTING.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:AllowSystem = Test-BastionSystemTestsAllowed
}

Describe "CVE revert removes an empty key that Bastion's fix created" -Tag "System" -Skip:(-not $script:AllowSystem) {
    BeforeAll {
        . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
        if (-not (Test-BastionSystemTestsAllowed)) { throw "System tests are CI-only" }
        $script:BastionRoot = $script:BastionRepoRoot
        foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
        Install-BastionTestSafetyNet -SandboxRoot $TestDrive
        Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")
        Mock Write-EventLog { }
        Mock New-EventLog { }
        Mock Write-Host { }
        Mock Read-BastionExactYesNo { "N" }
        $script:PpKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
        $script:Entries = @(Get-BastionCveCatalog | Where-Object { $_.Id -eq "PRINTNIGHTMARE" })
        $script:Writes = @("Write-EventLog", "New-EventLog", "New-Item", "New-ItemProperty", "Remove-ItemProperty", "Remove-Item")
    }

    AfterAll {
        Remove-BastionTestSafetyNetStubs
    }

    BeforeEach {
        $script:PpExists = $false
        $script:PpValues = @{}
        $script:OtherSubKeys = 0
        $script:KeyRemovals = [System.Collections.Generic.List[object]]::new()
        Remove-Item -LiteralPath $script:cveUndoFile -Force -ErrorAction SilentlyContinue
        Add-BastionPassthroughMock -CommandName Test-Path
        Add-BastionPassthroughMock -CommandName Get-ItemProperty
        Add-BastionPassthroughMock -CommandName Get-Item
        Mock Test-Path { $script:PpExists } -ParameterFilter { ([string]$LiteralPath + [string]$Path) -eq $script:PpKey }
        Mock Get-ItemProperty {
            if (-not $script:PpExists) { return $null }
            if ($Name) {
                $n = [string]@($Name)[0]
                if ($script:PpValues.ContainsKey($n)) { return [PSCustomObject]@{ $n = $script:PpValues[$n] } }
                return $null
            }
            if ($script:PpValues.Count -gt 0) { return [PSCustomObject]$script:PpValues }
            return $null
        } -ParameterFilter { $LiteralPath -eq $script:PpKey }
        Mock Get-Item {
            if (-not $script:PpExists) { throw "Cannot find path because it does not exist." }
            [PSCustomObject]@{ ValueCount = $script:PpValues.Count; SubKeyCount = $script:OtherSubKeys }
        } -ParameterFilter { $LiteralPath -eq $script:PpKey }
        Mock New-Item { $script:PpExists = $true } -ParameterFilter { $Path -eq $script:PpKey }
        Mock New-ItemProperty { $script:PpValues[[string]$Name] = $Value } -ParameterFilter { $LiteralPath -eq $script:PpKey }
        Mock Remove-ItemProperty { [void]$script:PpValues.Remove([string]@($Name)[0]) } -ParameterFilter { $LiteralPath -eq $script:PpKey }
        Mock Remove-Item { [void]$script:KeyRemovals.Add(@{ Recurse = [bool]$Recurse }); $script:PpExists = $false } -ParameterFilter { $LiteralPath -eq $script:PpKey }
    }

    It "the catalog has the Point and Print remediation under test" {
        $script:Entries.Count | Should -Be 1
    }

    It "a key the fix created is removed by the revert once it is empty, without -Recurse" {
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        $script:PpExists | Should -BeTrue -Because "the fix created the Point and Print policy key"
        Invoke-BastionCveRevertAll
        $script:PpValues.Count | Should -Be 0
        @($script:KeyRemovals).Count | Should -Be 1 -Because "the key was not there before the fix and is empty again"
        @($script:KeyRemovals)[0].Recurse | Should -BeFalse -Because "Bastion never removes anything below the key"
        $script:PpExists | Should -BeFalse
        Assert-BastionNoSystemChange -Except $script:Writes
    }

    It "a key that was already there before the fix is kept" {
        $script:PpExists = $true
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        Invoke-BastionCveRevertAll
        @($script:KeyRemovals).Count | Should -Be 0
        $script:PpExists | Should -BeTrue
        Assert-BastionNoSystemChange -Except $script:Writes
    }

    It "a key the fix created is kept when something else was added to it since" {
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        $script:PpValues["UpdatePromptSettings"] = 2   # another program or the owner set a value
        Invoke-BastionCveRevertAll
        @($script:KeyRemovals).Count | Should -Be 0
        $script:PpValues.ContainsKey("UpdatePromptSettings") | Should -BeTrue
        Assert-BastionNoSystemChange -Except $script:Writes
    }

    It "a key the fix created is kept when it has a subkey" {
        Invoke-BastionCveRemediateBatch -Entries $script:Entries -NoConfirm
        $script:OtherSubKeys = 1
        Invoke-BastionCveRevertAll
        @($script:KeyRemovals).Count | Should -Be 0
        Assert-BastionNoSystemChange -Except $script:Writes
    }
}
