#Requires -Version 5.1
# CODEMAP FILE: tests/SafetyNet.Tests.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Proves the deny-by-default safety net covers every command src\ uses, so new Bastion code
#       cannot reach Windows from a test without a deliberate re-mock.
# Called by: Invoke-Pester (pure: safe on any PC, no System tag).
# Calls: The PowerShell parser over src\ (no execution), Pester Mock via the helper.
# Invariants: Never invokes a real system-changing command. Probes use names that cannot exist.
# Map: docs/TESTING.md.

BeforeAll {
    . (Join-Path $PSScriptRoot "Bastion.TestHelpers.ps1")
    $script:BastionRoot = $script:BastionRepoRoot
    foreach ($modulePath in (Get-BastionSourceModulePaths)) { . $modulePath }
    Install-BastionTestSafetyNet -SandboxRoot $TestDrive
    Set-BastionTestDataDirectory -Path (Join-Path $TestDrive "Bastion")

    $script:SrcAsts = @{}
    foreach ($f in Get-ChildItem -LiteralPath $script:BastionSrcDir -Filter "*.ps1") {
        $tokens = $null
        $errors = $null
        $script:SrcAsts[$f.Name] = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    }
    $script:SrcFunctionNames = @{}
    foreach ($ast in $script:SrcAsts.Values) {
        foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $script:SrcFunctionNames[$fn.Name] = $true
        }
    }
}

AfterAll {
    Remove-BastionTestSafetyNetStubs
}

Describe "Module load mirrors the bootstrap" {
    It "uses the bootstrap's module order with Init first and Menus last" {
        $order = @(Get-BastionBootstrapModuleOrder)
        $order[0] | Should -Be "Bastion.Init.ps1"
        $order[-1] | Should -Be "Bastion.Menus.ps1"
        $order.Count | Should -Be @(Get-ChildItem -LiteralPath $script:BastionSrcDir -Filter "Bastion.*.ps1").Count
    }

    It "defines every command the bootstrap requires after load" {
        $tokens = $null
        $errors = $null
        $boot = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:BastionRepoRoot "Bastion-Hardening.ps1"), [ref]$tokens, [ref]$errors)
        $assign = $boot.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:BastionRequiredCommands' }, $true) | Select-Object -First 1
        $required = @($assign.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
        $required.Count | Should -BeGreaterThan 5
        foreach ($name in $required) {
            Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because "$name must survive script-scope load"
        }
    }

    It "binds every data path under TestDrive" {
        foreach ($p in @($script:logFile, $script:undoFile, $script:cveUndoFile, $script:configFile, $script:sessionFile)) {
            Test-BastionPathInSandbox -Path $p | Should -BeTrue -Because "$p must be inside TestDrive"
        }
        $script:Config.LogDirectory | Should -BeLike "$TestDrive*"
    }
}

Describe "Safety net covers every command in src" {
    It "classifies every external command src uses (deny net, sandboxed, or reviewed read-only)" {
        $known = @{}
        foreach ($n in $script:BastionDenyNetCommands + $script:BastionDenyNetNativeCommands + $script:BastionSandboxedFileCommands + $script:BastionNoOpInSandboxCommands + $script:BastionReviewedReadOnlyCommands) {
            $known[$n] = $true
        }
        $unclassified = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $script:SrcAsts.GetEnumerator()) {
            foreach ($cmd in $entry.Value.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $cmd.GetCommandName()
                if (-not $name) {
                    $text = $cmd.CommandElements[0].Extent.Text
                    if ($script:BastionReviewedDynamicInvocations -notcontains $text) {
                        [void]$unclassified.Add(("{0}:{1} dynamic invocation {2}" -f $entry.Key, $cmd.Extent.StartLineNumber, $text))
                    }
                    continue
                }
                if ($script:SrcFunctionNames.ContainsKey($name)) { continue }
                if (-not $known.ContainsKey($name)) {
                    [void]$unclassified.Add(("{0}:{1} {2}" -f $entry.Key, $cmd.Extent.StartLineNumber, $name))
                }
            }
        }
        $unclassified | Should -BeNullOrEmpty -Because "add each new command to the safety net (if it changes Windows) or to the reviewed read-only list in tests/Bastion.TestHelpers.ps1"
    }

    It "has reviewed every static .NET call in src" {
        $unreviewed = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $script:SrcAsts.GetEnumerator()) {
            $calls = $entry.Value.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Static }, $true)
            foreach ($call in $calls) {
                $key = "{0}::{1}" -f $call.Expression.Extent.Text, $call.Member.Extent.Text
                if (-not $script:BastionReviewedStaticCalls.ContainsKey($key)) {
                    [void]$unreviewed.Add(("{0}:{1} {2}" -f $entry.Key, $call.Extent.StartLineNumber, $key))
                }
            }
        }
        $unreviewed | Should -BeNullOrEmpty -Because "a Pester mock cannot intercept a static .NET call; review it and add it to BastionReviewedStaticCalls"
    }

    It "does not run any command when the modules are dot-sourced (definitions and assignments only)" {
        $offenders = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $script:SrcAsts.GetEnumerator()) {
            foreach ($st in $entry.Value.EndBlock.Statements) {
                if ($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) { continue }
                $cmds = @($st.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
                        Where-Object { $_.GetCommandName() -ne "Get-Date" })
                if ($cmds.Count -gt 0) {
                    [void]$offenders.Add(("{0}:{1} {2}" -f $entry.Key, $st.Extent.StartLineNumber, (($cmds | ForEach-Object { $_.GetCommandName() }) -join ",")))
                }
            }
        }
        $offenders | Should -BeNullOrEmpty -Because "loading Bastion for tests must never touch Windows"
    }

    It "resolves every safety-net command to a Pester mock in this scope" {
        foreach ($name in (Get-BastionSafetyNetCommandNames)) {
            $resolved = Get-Command -Name $name -ErrorAction Stop | Select-Object -First 1
            $resolved.CommandType | Should -BeIn @("Alias", "Function") -Because "$name must be shadowed by the safety net, not the real command"
        }
    }

    It "throws on a deny-net call (probe targets that cannot exist)" {
        $probe = "BastionTestNoSuchService_{0}" -f ([guid]::NewGuid().ToString("N"))
        { Set-Service -Name $probe -StartupType Manual } | Should -Throw "*BASTION TEST SAFETY NET*"
        { Stop-Service -Name $probe } | Should -Throw "*BASTION TEST SAFETY NET*"
        { Set-ItemProperty -Path ("HKCU:\Software\{0}" -f $probe) -Name x -Value 1 } | Should -Throw "*BASTION TEST SAFETY NET*"
        { Start-Process -FilePath ("{0}.exe" -f $probe) } | Should -Throw "*BASTION TEST SAFETY NET*"
    }
}

Describe "Static checks on src" {
    It "never assigns to an automatic variable such as `$args or `$input" {
        # Same idea as PSScriptAnalyzer PSAvoidAssignmentToAutomaticVariable, as a hard gate.
        # Assigning `$args inside a function hides the real arguments and confuses review.
        # `$null = ... is the normal way to discard output, so it is not in this list.
        $automatic = @("args", "input", "_", "PSItem", "this", "foreach", "switch", "PSCmdlet",
            "MyInvocation", "PSBoundParameters", "Error", "Host", "true", "false", "PID", "PSScriptRoot", "PSCommandPath")
        $offenders = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $script:SrcAsts.GetEnumerator()) {
            $assigns = $entry.Value.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
            foreach ($a in $assigns) {
                $left = $a.Left
                if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
                if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    $name = $left.VariablePath.UserPath
                    if ($automatic -contains $name) {
                        [void]$offenders.Add(("{0}:{1} `${2}" -f $entry.Key, $a.Extent.StartLineNumber, $name))
                    }
                }
            }
        }
        $offenders | Should -BeNullOrEmpty -Because "rename the local variable (behaviour-neutral)"
    }

    It "never assigns a local variable that differs from a parameter only in letter case (review 3 blocker)" {
        # PowerShell variable names ignore case: "$writeMask = ..." overwrote the parameter
        # $WriteMask and refused every custom install folder. Checks src, the bootstrap and tools.
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:BastionRepoRoot "src") -Filter "Bastion.*.ps1" | ForEach-Object { $_.FullName })
        $files += @(Join-Path $script:BastionRepoRoot "Bastion-Hardening.ps1")
        $files += @(Get-ChildItem -LiteralPath (Join-Path $script:BastionRepoRoot "tools") -Filter "*.ps1" | ForEach-Object { $_.FullName })
        Get-BastionCaseCollisions -Paths $files | Should -BeNullOrEmpty -Because "rename the local (for example `$mask), never reuse a parameter name in another case"
    }

    It "the case check finds the 16.0.2 blocker pattern (self-test on a sample)" {
        $sample = Join-Path $TestDrive "case-sample.ps1"
        Set-Content -LiteralPath $sample -Value @(
            'function Get-Sample { param([int64]$WriteMask = 0)',
            '    $writeMask = 6',
            '    foreach ($writemask in 1) { }',
            '    $WriteMask = 1',
            '    $other = 2',
            '}')
        $hits = @(Get-BastionCaseCollisions -Paths @($sample))
        $hits.Count | Should -Be 2
        $hits[0] | Should -Match ([regex]::Escape('case-sample.ps1:2 $writeMask (parameter $WriteMask of Get-Sample)'))
    }
}

Describe "Sandbox path checks" {
    It "accepts paths inside TestDrive" {
        Test-BastionPathInSandbox -Path (Join-Path $TestDrive "a\b.json") | Should -BeTrue
        Test-BastionPathInSandbox -Path ("Microsoft.PowerShell.Core\FileSystem::" + (Join-Path $TestDrive "x")) | Should -BeTrue
    }

    It "refuses registry, other drives, relative, UNC and traversal paths" {
        foreach ($p in @(
                "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
                "HKCU:\Software\Microsoft",
                "Registry::HKEY_CLASSES_ROOT\ms-msdt",
                "C:\Temp\Bastion\Bastion-Config.json",
                "C:\Windows\System32\drivers\etc\hosts",
                "relative\file.txt",
                "\\server\share\x",
                (Join-Path $TestDrive "..\escape.txt"),
                "",
                $null
            )) {
            Test-BastionPathInSandbox -Path $p | Should -BeFalse -Because "'$p' is outside TestDrive"
        }
    }

    It "fails closed when no path parameter is bound" {
        Test-BastionBoundPathsInSandbox -BoundParameters @{ Value = "x" } | Should -BeFalse
        Test-BastionBoundPathsInSandbox -BoundParameters @{ Path = (Join-Path $TestDrive "ok"); Name = "..\..\escape" } | Should -BeFalse
    }

    It "lets real file writes happen inside TestDrive only" {
        $inside = Join-Path $TestDrive "probe.txt"
        Set-Content -LiteralPath $inside -Value "ok"
        Get-Content -LiteralPath $inside | Should -Be "ok"
        Remove-Item -LiteralPath $inside
        Test-Path -LiteralPath $inside | Should -BeFalse
        # Parent folder cannot exist, so even a missed mock could not create the file.
        $outside = "C:\Temp\Bastion\{0}\never\probe.txt" -f ([guid]::NewGuid().ToString("N"))
        { Set-Content -LiteralPath $outside -Value "x" } | Should -Throw "*BASTION TEST SAFETY NET*"
    }
}

Describe "System tests run only on a GitHub-hosted runner or by explicit opt-in" {
    BeforeAll {
        $script:SavedGate = @{}
        foreach ($n in "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "BASTION_TESTS_ALLOW_SYSTEM") {
            $script:SavedGate[$n] = [Environment]::GetEnvironmentVariable($n, "Process")
        }
        function Set-GateEnv([string]$Actions, [string]$Runner, [string]$Allow) {
            [Environment]::SetEnvironmentVariable("GITHUB_ACTIONS", $Actions, "Process")
            [Environment]::SetEnvironmentVariable("RUNNER_ENVIRONMENT", $Runner, "Process")
            [Environment]::SetEnvironmentVariable("BASTION_TESTS_ALLOW_SYSTEM", $Allow, "Process")
        }
    }
    AfterAll {
        foreach ($n in $script:SavedGate.Keys) { [Environment]::SetEnvironmentVariable($n, $script:SavedGate[$n], "Process") }
    }

    It "allows <Why>" -ForEach @(
        @{ Why = "a GitHub-hosted runner"; A = "true"; R = "github-hosted"; S = $null }
        @{ Why = "the explicit opt-in on a throwaway machine"; A = $null; R = $null; S = "1" }
    ) {
        Set-GateEnv $A $R $S
        Test-BastionSystemTestsAllowed | Should -BeTrue
    }

    It "refuses <Why>" -ForEach @(
        @{ Why = "a self-hosted runner (it may be a real PC)"; A = "true"; R = "self-hosted"; S = $null }
        @{ Why = "GITHUB_ACTIONS alone (easy to set by hand)"; A = "true"; R = $null; S = $null }
        @{ Why = "nothing set (a normal PC)"; A = $null; R = $null; S = $null }
        @{ Why = "an opt-in value other than 1"; A = $null; R = $null; S = "yes" }
    ) {
        Set-GateEnv $A $R $S
        Test-BastionSystemTestsAllowed | Should -BeFalse
    }
}
