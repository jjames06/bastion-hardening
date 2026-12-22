#Requires -Version 5.1
# CODEMAP FILE: tests/Bastion.TestHelpers.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Shared Pester helpers. Module paths in the bootstrap's load order, the deny-by-default
#       safety net, the TestDrive data directory, and the System-test gate.
# Called by: Every tests/*.Tests.ps1 (dot-sourced in BeforeDiscovery and BeforeAll).
# Calls: Pester Mock only. Never calls a Bastion function that changes Windows.
# Invariants: Install-BastionTestSafetyNet runs in every BeforeAll BEFORE any Bastion function is
#             called. Every system-changing command Bastion uses throws unless a test re-mocks it.
#             The data directory is always under $TestDrive. tests/SafetyNet.Tests.ps1 fails if a
#             command in src\ is neither in the net nor on the reviewed read-only list below.
# Map: docs/CODEMAP.md and docs/TESTING.md - read those first.

$script:BastionRepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).ProviderPath
$script:BastionSrcDir = Join-Path $script:BastionRepoRoot "src"

# -----------------------------------------------------------------------------
# Safety net command lists (reviewed against every command src\ uses)
# -----------------------------------------------------------------------------

# Always throw. Each one changes Windows state (services, firewall, DNS, registry, Defender,
# mitigations, features, Appx, tasks, restore points, processes, event log, network devices).
# Some are not used by src\ today; they stay in the net so new code cannot reach them unmocked.
$script:BastionDenyNetCommands = @(
    # Services
    "Set-Service", "Start-Service", "Stop-Service", "Restart-Service", "Suspend-Service", "New-Service",
    # Registry values (Bastion only uses these on the registry)
    "Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Rename-ItemProperty", "Clear-ItemProperty",
    # Firewall
    "Set-NetFirewallRule", "Enable-NetFirewallRule", "Disable-NetFirewallRule", "New-NetFirewallRule",
    "Remove-NetFirewallRule", "Set-NetFirewallProfile",
    # DNS client and DoH
    "Set-DnsClientServerAddress", "Set-DnsClientDohServerAddress", "Add-DnsClientDohServerAddress",
    "Remove-DnsClientDohServerAddress", "Clear-DnsClientCache", "Set-DnsClient",
    # Network adapters, SMB, NetBIOS (CIM method), LAN gateway POST
    "Set-NetAdapterAdvancedProperty", "Set-NetAdapterPowerManagement", "Set-SmbServerConfiguration",
    "Invoke-CimMethod", "Set-CimInstance", "Invoke-WebRequest", "Invoke-RestMethod",
    # Defender and exploit protection
    "Set-MpPreference", "Add-MpPreference", "Remove-MpPreference", "Update-MpSignature", "Set-ProcessMitigation",
    # Optional features and Appx
    "Disable-WindowsOptionalFeature", "Enable-WindowsOptionalFeature",
    "Remove-AppxPackage", "Remove-AppxProvisionedPackage", "Add-AppxPackage",
    # Scheduled tasks
    "Register-ScheduledTask", "Unregister-ScheduledTask", "Disable-ScheduledTask", "Enable-ScheduledTask",
    "Set-ScheduledTask", "Start-ScheduledTask",
    # System restore, processes, power, event log
    "Checkpoint-Computer", "Start-Process", "Stop-Process", "Restart-Computer", "Stop-Computer",
    "New-EventLog", "Write-EventLog", "Remove-EventLog"
)

# Native executables Bastion calls (or could call) with & / directly. Mocked when present on this host.
# sc.exe is deliberately absent: Pester cannot mock it on Windows PowerShell 5.1 (the read-only
# "sc" alias for Set-Content clashes). src\ does not use it; if it ever does, the coverage test in
# tests/SafetyNet.Tests.ps1 fails until it is handled.
$script:BastionDenyNetNativeCommands = @(
    "reg.exe", "netsh.exe", "bcdedit.exe", "winget.exe", "schtasks.exe", "powercfg.exe", "dism.exe"
)

# Allowed only when every path argument is inside $TestDrive (the real cmdlet then runs there).
# Anything else (registry, C:\Temp\Bastion, ProgramData, relative paths) throws.
$script:BastionSandboxedFileCommands = @(
    "New-Item", "Remove-Item", "Set-Content", "Add-Content", "Out-File", "Copy-Item", "Move-Item", "Rename-Item"
)

# Set-Acl is never executed: inside $TestDrive it is a recorded no-op (so tests can assert the
# ACL lockdown was requested); anywhere else it throws.
$script:BastionNoOpInSandboxCommands = @("Set-Acl")

# Reviewed read-only (or in-memory only) commands that src\ uses. Not mocked by the net.
# Adding a command to src\ that is in none of these lists fails tests/SafetyNet.Tests.ps1.
$script:BastionReviewedReadOnlyCommands = @(
    "Add-Member", "Add-Type", "Clear-Host", "ConvertFrom-Json", "ConvertTo-Json", "ForEach-Object",
    "Get-Acl", "Get-AppxPackage", "Get-AppxProvisionedPackage", "Get-AuthenticodeSignature",
    "Get-ChildItem", "Get-CimInstance", "Get-Command", "Get-ComputerRestorePoint", "Get-Content", "Get-Date",
    "Get-DnsClientDohServerAddress", "Get-DnsClientServerAddress", "Get-HotFix", "Get-Item",
    "Get-ItemProperty", "Get-MpComputerStatus", "Get-MpPreference", "Get-NetAdapter",
    "Get-NetAdapterAdvancedProperty", "Get-NetFirewallProfile", "Get-NetFirewallRule", "Get-NetRoute",
    "Get-NetTCPConnection", "Get-Process", "Get-ProcessMitigation", "Get-Random", "Get-ScheduledTask",
    "Get-Service", "Get-Volume", "Get-WindowsOptionalFeature", "Get-WinEvent", "Join-Path", "New-Object",
    # In-memory task definitions only; Register-ScheduledTask (denied) is what writes them.
    "New-ScheduledTaskAction", "New-ScheduledTaskPrincipal", "New-ScheduledTaskSettingsSet", "New-ScheduledTaskTrigger",
    "Out-Null", "Read-Host", "Select-Object", "Sort-Object", "Split-Path", "Start-Sleep", "Test-Path",
    "Where-Object", "Write-Host"
)

# Dynamic invocations (& $x) in src\ that were reviewed: each runs a Bastion scriptblock, not a program.
$script:BastionReviewedDynamicInvocations = @('$m.Test', '$m.GetMode', '$Producer')

# Static .NET calls in src\ that were reviewed. A Pester mock cannot intercept a static .NET call,
# so each one that writes is listed with where it is reached; tests never call those paths.
$script:BastionReviewedStaticCalls = @{
    "[BastionNative.ConsoleWin]::GetConsoleWindow"            = "read: console handle"
    "[BastionNative.ConsoleWin]::ShowWindow"                  = "console window maximise only (Maximize-BastionConsole; not called by tests)"
    "[Convert]::FromBase64String"                             = "pure"
    "[Convert]::ToBase64String"                               = "pure"
    "[datetime]::Parse"                                       = "pure"
    "[guid]::NewGuid"                                         = "pure"
    "[Math]::Max"                                             = "pure"
    "[Math]::Min"                                             = "pure"
    "[Math]::Round"                                           = "pure"
    "[regex]::Escape"                                         = "pure"
    "[regex]::Matches"                                        = "pure"
    "[Security.Cryptography.SHA512]::Create"                  = "pure"
    "[string]::IsNullOrEmpty"                                 = "pure"
    "[string]::IsNullOrWhiteSpace"                            = "pure"
    "[System.Collections.Generic.HashSet[string]]::new"       = "pure"
    "[System.Collections.Generic.List[object]]::new"          = "pure"
    "[System.Collections.Generic.List[string]]::new"          = "pure"
    "[System.Console]::ReadKey"                               = "input (Wait-ForKey is mocked in System tests)"
    "[System.Diagnostics.EventLog]::SourceExists"             = "read"
    "[System.Diagnostics.Process]::Start"                     = "winget source list (read-only listing) in Test-WingetSecurityPreflight; not called by tests"
    "[System.Exception]::new"                                 = "pure"
    "[System.IO.File]::ReadAllBytes"                          = "read"
    "[System.IO.File]::WriteAllText"                          = "Firefox policies.json (Set-FirefoxPolicyMode); not called by tests"
    "[Environment]::GetFolderPath"                            = "read: the ProgramData known folder (Get-BastionDataRoot)"
    "[System.Threading.MutexAcl]::Create"                     = "Enter-BastionSingleInstance only (PowerShell 7): the named single-instance lock, released when the process ends"
    "[System.Threading.ThreadingAclExtensions]::GetAccessControl" = "read: owner of the single-instance lock (PowerShell 7)"
    "[System.IO.Path]::GetExtension"                          = "pure"
    "[System.IO.Path]::GetFileNameWithoutExtension"           = "pure"
    "[System.IO.Path]::GetFullPath"                           = "pure"
    "[System.Management.ManagementDateTimeConverter]::ToDateTime" = "pure"
    "[System.Net.IPAddress]::TryParse"                        = "pure"
    "[array]::Reverse"                                        = "pure (in-memory list)"
    "[System.IO.Directory]::CreateDirectory"                  = "New-BastionProtectedDirectory only (Windows PowerShell 5.1): one folder with its permissions given at creation; data folder (TestDrive in tests) or an install folder (TestDrive in tests/RealAcl.Tests.ps1)"
    "[System.IO.FileSystemAclExtensions]::CreateDirectory"    = "New-BastionProtectedDirectory only (PowerShell 7): same as above"
    "[System.IO.FileSystemAclExtensions]::Create"             = "New-BastionProtectedFileStream only (PowerShell 7): a NEW record file with locked permissions in the Bastion data folder (TestDrive in tests)"
    "[System.IO.FileSystemAclExtensions]::GetAccessControl"   = "read: permissions of an open record file (PowerShell 7)"
    "[System.IO.File]::Replace"                               = "Write-BastionRecordFileAtomic only: swaps a temporary file into a record path in the Bastion data folder (TestDrive in tests)"
    "[System.IO.File]::Move"                                  = "Write-BastionRecordFileAtomic only: same folder as above, temporary file to record, or backup name back to record after a failed Replace"
    "[System.Security.Principal.WindowsIdentity]::GetCurrent" = "read: the account running Bastion (Get-BastionElevatedUserSid)"
    "[System.Security.Cryptography.ProtectedData]::Protect"   = "DPAPI CurrentUser, in memory"
    "[System.Security.Cryptography.ProtectedData]::Unprotect" = "DPAPI CurrentUser, in memory"
    "[System.Uri]::TryCreate"                                 = "pure"
    "[string]::Equals"                                        = "pure (ordinal comparisons, review 4)"
    "[int64]::TryParse"                                       = "pure"
    "[System.IO.File]::Open"                                  = "Enter-BastionSingleInstance only: opens (or creates) Bastion.instance.lock in the checked data folder with no sharing, as the single-instance lock (TestDrive in tests)"
    "[System.IO.Directory]::Move"                             = "Move-BastionFolderAside only: renames an untrusted data folder aside (TestDrive in tests, or mocked)"
}

# -----------------------------------------------------------------------------
# Gate and module order
# -----------------------------------------------------------------------------

function Test-BastionSystemTestsAllowed {
    <#
    .SYNOPSIS
      True only on a GitHub-hosted Actions runner, or when the operator set BASTION_TESTS_ALLOW_SYSTEM=1.
    .DESCRIPTION
      System-tagged tests run Dry Run, Apply and Undo code paths (fully mocked). They are
      written for disposable CI runners. A self-hosted runner may be a real PC, so
      GITHUB_ACTIONS alone is not enough: RUNNER_ENVIRONMENT must be github-hosted.
      Tests never set the variables themselves.
    #>
    $hosted = ($env:GITHUB_ACTIONS -eq "true") -and ($env:RUNNER_ENVIRONMENT -eq "github-hosted")
    return ($hosted -or ($env:BASTION_TESTS_ALLOW_SYSTEM -eq "1"))
}

function Get-BastionBootstrapModuleOrder {
    <#
    .SYNOPSIS
      Read $script:BastionSourceModules from Bastion-Hardening.ps1 with the parser (no execution).
    .DESCRIPTION
      Keeps tests on the exact order the bootstrap uses instead of a second hand-kept copy.
    #>
    $bootstrap = Join-Path $script:BastionRepoRoot "Bastion-Hardening.ps1"
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($bootstrap, [ref]$tokens, [ref]$errors)
    $assign = $ast.FindAll({
            param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left.Extent.Text -eq '$script:BastionSourceModules'
        }, $true) | Select-Object -First 1
    if (-not $assign) { throw "Could not find `$script:BastionSourceModules in Bastion-Hardening.ps1" }
    $names = @($assign.Right.FindAll({
                param($n)
                $n -is [System.Management.Automation.Language.StringConstantExpressionAst]
            }, $true) | ForEach-Object { $_.Value })
    if ($names.Count -lt 1) { throw "BastionSourceModules is empty" }
    return $names
}

function Get-BastionSourceModulePaths {
    <#
    .SYNOPSIS
      Full paths of src\Bastion.*.ps1 in bootstrap load order.
    .DESCRIPTION
      The caller dot-sources each path at its own scope, the same way Bastion-Hardening.ps1 does:
        foreach ($p in (Get-BastionSourceModulePaths)) { . $p }
      Dot-sourcing inside this function would scope the functions to the function and lose them
      (the v15.9.1 bug the bootstrap comments describe).
    #>
    foreach ($name in (Get-BastionBootstrapModuleOrder)) {
        $path = Join-Path $script:BastionSrcDir $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing module $path" }
        $path
    }
}

# -----------------------------------------------------------------------------
# Sandbox path checks (used by the sandboxed file-command mocks)
# -----------------------------------------------------------------------------

function Test-BastionPathInSandbox {
    <#
    .SYNOPSIS
      True only when Path is an absolute file-system path inside the current $TestDrive.
    .DESCRIPTION
      Registry drives (HKLM:, HKCU:, Registry::), other providers, relative paths, UNC paths
      and anything that cannot be resolved are all outside the sandbox.
    #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $root = $global:BastionTestSandboxRoot
    if ([string]::IsNullOrWhiteSpace($root)) { return $false }
    $p = $Path.Trim()
    if ($p -match '^Microsoft\.PowerShell\.Core\\FileSystem::(.+)$') { $p = $Matches[1] }
    elseif ($p.Contains("::")) { return $false }
    if ($p -match '^TestDrive:(.*)$') { $p = $root.TrimEnd('\') + $Matches[1] }
    if ($p -notmatch '^[A-Za-z]:[\\/]') { return $false }
    try { $full = [System.IO.Path]::GetFullPath($p) } catch { return $false }
    $rootFull = $root.TrimEnd('\') + '\'
    return (($full.TrimEnd('\') + '\').StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase))
}

function Test-BastionBoundPathsInSandbox {
    <#
    .SYNOPSIS
      True when every path-like bound parameter of a file command is inside the sandbox.
    .DESCRIPTION
      Looks at Path, LiteralPath, FilePath, Destination and PSPath. No path bound means False
      (fail closed). New-Item -Path X -Name Y is checked as X\Y.
    #>
    param($BoundParameters)
    if ($null -eq $BoundParameters) { return $false }
    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($key in @("Path", "LiteralPath", "FilePath", "Destination", "PSPath")) {
        if ($BoundParameters.ContainsKey($key)) {
            foreach ($v in @($BoundParameters[$key])) { [void]$paths.Add([string]$v) }
        }
    }
    if ($BoundParameters.ContainsKey("Name") -and $BoundParameters.ContainsKey("Path")) {
        foreach ($v in @($BoundParameters["Path"])) { [void]$paths.Add((Join-Path ([string]$v) ([string]$BoundParameters["Name"]))) }
    }
    if ($paths.Count -eq 0) { return $false }
    foreach ($p in $paths) {
        if (-not (Test-BastionPathInSandbox -Path $p)) { return $false }
    }
    return $true
}

# -----------------------------------------------------------------------------
# Safety net
# -----------------------------------------------------------------------------

function New-BastionSafetyNetThrow {
    param([string]$Name)
    return [scriptblock]::Create(
        "throw 'BASTION TEST SAFETY NET: unexpected system change via $Name. Re-mock it in the test if the call is expected.'"
    )
}

function Get-BastionSafetyNetCommandNames {
    <#
    .SYNOPSIS
      Every command name the safety net mocks on this host (deny + native present + sandboxed).
    #>
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($n in $script:BastionDenyNetCommands) { [void]$names.Add($n) }
    foreach ($n in $script:BastionDenyNetNativeCommands) {
        if (Get-Command -Name $n -CommandType Application -ErrorAction SilentlyContinue) { [void]$names.Add($n) }
    }
    foreach ($n in $script:BastionSandboxedFileCommands) { [void]$names.Add($n) }
    foreach ($n in $script:BastionNoOpInSandboxCommands) { [void]$names.Add($n) }
    return @($names)
}

function Install-BastionTestSafetyNet {
    <#
    .SYNOPSIS
      Mock every system-changing command so it throws unless a test re-mocks it.
    .DESCRIPTION
      Call from BeforeAll after the modules are loaded and before any Bastion function runs.
      Commands missing on this host (for example Checkpoint-Computer on PowerShell 7) get a
      throwing stub first so Pester can mock and count them like the rest.
      InputObject type constraints are removed so tests can pass simple objects to re-mocks.
    .PARAMETER SandboxRoot
      Usually $TestDrive. File commands may only touch paths under it.
    #>
    param([Parameter(Mandatory)][string]$SandboxRoot)

    $global:BastionTestSandboxRoot = [System.IO.Path]::GetFullPath($SandboxRoot)
    if (-not $global:BastionTestStubbedCommands) {
        $global:BastionTestStubbedCommands = New-Object System.Collections.Generic.List[string]
    }

    foreach ($name in $script:BastionDenyNetCommands) {
        if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
            Set-Item -LiteralPath ("function:global:{0}" -f $name) -Value (New-BastionSafetyNetThrow -Name $name)
            [void]$global:BastionTestStubbedCommands.Add($name)
        }
        $splat = @{ CommandName = $name; MockWith = (New-BastionSafetyNetThrow -Name $name) }
        $cmd = Get-Command -Name $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Parameters -and $cmd.Parameters.ContainsKey("InputObject")) {
            $splat.RemoveParameterType = @("InputObject")
        }
        Mock @splat
    }

    foreach ($name in $script:BastionDenyNetNativeCommands) {
        if (Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue) {
            Mock -CommandName $name -MockWith (New-BastionSafetyNetThrow -Name $name)
        }
    }

    # Pester 6 has no implicit fall-through to the real command, so each sandboxed command gets a
    # default mock (runs the real cmdlet inside TestDrive, re-checked) plus a filtered mock that
    # throws for anything outside TestDrive.
    foreach ($name in $script:BastionSandboxedFileCommands) {
        Mock -CommandName $name -MockWith ([scriptblock]::Create(
                "Invoke-BastionRealFileCommand -Name '$name' -BoundParameters `$PesterBoundParameters"))
        Mock -CommandName $name -MockWith (New-BastionSafetyNetThrow -Name $name) -ParameterFilter {
            -not (Test-BastionBoundPathsInSandbox -BoundParameters $PesterBoundParameters)
        }
    }

    foreach ($name in $script:BastionNoOpInSandboxCommands) {
        Mock -CommandName $name -MockWith { }
        Mock -CommandName $name -MockWith (New-BastionSafetyNetThrow -Name $name) -ParameterFilter {
            -not (Test-BastionBoundPathsInSandbox -BoundParameters $PesterBoundParameters)
        }
    }
}

function Invoke-BastionRealFileCommand {
    <#
    .SYNOPSIS
      Run the real file cmdlet for a call the safety net already found inside TestDrive.
    .DESCRIPTION
      Re-checks the sandbox (fail closed), drops parameter aliases Pester reports alongside the
      real names (for example LP next to LiteralPath), then calls the CmdletInfo directly so no
      mock or alias is involved.
    #>
    param([string]$Name, $BoundParameters)
    if (-not (Test-BastionBoundPathsInSandbox -BoundParameters $BoundParameters)) {
        throw "BASTION TEST SAFETY NET: $Name outside TestDrive"
    }
    $cmd = Get-Command -Name $Name -CommandType Cmdlet -ErrorAction Stop
    $splat = @{}
    foreach ($key in $BoundParameters.Keys) {
        if ($cmd.Parameters.ContainsKey($key)) { $splat[$key] = $BoundParameters[$key] }
    }
    & $cmd @splat
}

function Add-BastionPassthroughMock {
    <#
    .SYNOPSIS
      Default mock that runs the real READ-ONLY cmdlet, so a test can add filtered mocks for it.
    .DESCRIPTION
      Pester 6 does not fall through to the real command when no -ParameterFilter matches. Call
      this before Mock Test-Path { ... } -ParameterFilter { ... } so other Test-Path calls behave
      normally. Refuses any command that is in the safety net.
    #>
    param([Parameter(Mandatory)][string]$CommandName)
    if ((Get-BastionSafetyNetCommandNames) -contains $CommandName) {
        throw "Add-BastionPassthroughMock refuses safety-net command $CommandName"
    }
    if ($script:BastionReviewedReadOnlyCommands -notcontains $CommandName) {
        throw "Add-BastionPassthroughMock only accepts reviewed read-only commands ($CommandName)"
    }
    Mock -CommandName $CommandName -MockWith ([scriptblock]::Create(
            "Invoke-BastionRealReadOnlyCommand -Name '$CommandName' -BoundParameters `$PesterBoundParameters"))
}

function Invoke-BastionRealReadOnlyCommand {
    param([string]$Name, $BoundParameters)
    $cmd = Get-Command -Name $Name -CommandType Cmdlet -ErrorAction Stop
    $splat = @{}
    foreach ($key in $BoundParameters.Keys) {
        if ($cmd.Parameters.ContainsKey($key)) { $splat[$key] = $BoundParameters[$key] }
    }
    & $cmd @splat
}

function Remove-BastionTestSafetyNetStubs {
    <#
    .SYNOPSIS
      Remove throwing stub functions created for commands missing on this host (AfterAll).
    #>
    if ($global:BastionTestStubbedCommands) {
        foreach ($name in @($global:BastionTestStubbedCommands)) {
            if (Test-Path -LiteralPath ("function:global:{0}" -f $name)) {
                # Call the real cmdlet object so the sandboxed Remove-Item mock is not involved.
                & (Get-Command -Name Remove-Item -CommandType Cmdlet) -LiteralPath ("function:global:{0}" -f $name) -Force
            }
        }
        $global:BastionTestStubbedCommands.Clear()
    }
}

function Assert-BastionNoSystemChange {
    <#
    .SYNOPSIS
      Assert every safety-net command recorded zero offending calls in the given Pester scope.
    .PARAMETER Except
      Names the calling test re-mocked on purpose (documented in that test).
    #>
    param(
        [string[]]$Except = @(),
        [string]$Scope = "It"
    )
    foreach ($name in (Get-BastionSafetyNetCommandNames)) {
        if ($Except -contains $name) { continue }
        if ($script:BastionSandboxedFileCommands -contains $name -or $script:BastionNoOpInSandboxCommands -contains $name) {
            Should -Invoke -CommandName $name -Times 0 -Exactly -Scope $Scope -ParameterFilter {
                -not (Test-BastionBoundPathsInSandbox -BoundParameters $PesterBoundParameters)
            } -Because "$name outside TestDrive is a system change"
        } else {
            Should -Invoke -CommandName $name -Times 0 -Exactly -Scope $Scope -Because "$name changes Windows"
        }
    }
}

# -----------------------------------------------------------------------------
# Case collisions (16.0.2 review 3 blocker)
# -----------------------------------------------------------------------------

function Get-BastionCaseCollisions {
    <#
    .SYNOPSIS
      Every place a function assigns a variable whose name equals one of its parameters except
      for letter case (for example "$writeMask = ..." in a function with "$WriteMask").
    .DESCRIPTION
      PowerShell variable names ignore case, so that assignment overwrites the parameter. In
      Get-BastionFileAclFacts it threw away every caller's folder mask and made every custom
      install folder fail. Assignments (including "[int]$x = ..."), foreach loop variables and
      the parameters of nested functions are checked; a nested function is checked on its own.
      PSScriptAnalyzer has no rule for this, so it is a test.
    .OUTPUTS
      [string[]] "file:line `$local (parameter `$Param of Function)".
    #>
    param([Parameter(Mandatory)][string[]]$Paths)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($file in $Paths) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        $functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
        foreach ($f in $functions) {
            $params = @()
            if ($f.Parameters) { $params += @($f.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
            if ($f.Body.ParamBlock) { $params += @($f.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
            if ($params.Count -eq 0) { continue }
            $owned = $f.Body.FindAll({ param($n)
                    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -or
                    $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)
            foreach ($n in $owned) {
                # Skip nodes inside a nested function: that function is checked on its own.
                $p = $n.Parent; $nested = $false
                while ($p -and $p -ne $f) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $nested = $true; break }; $p = $p.Parent }
                if ($nested) { continue }
                $v = $null
                if ($n -is [System.Management.Automation.Language.ForEachStatementAst]) { $v = $n.Variable } else {
                    $left = $n.Left
                    if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
                    if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) { $v = $left }
                }
                if ($null -eq $v) { continue }
                $name = $v.VariablePath.UserPath
                foreach ($pn in $params) {
                    if ($name -ieq $pn -and $name -cne $pn) {
                        [void]$out.Add(("{0}:{1} `${2} (parameter `${3} of {4})" -f (Split-Path -Leaf $file), $n.Extent.StartLineNumber, $name, $pn, $f.Name))
                    }
                }
            }
        }
    }
    return @($out)
}

# -----------------------------------------------------------------------------
# Data directory under TestDrive
# -----------------------------------------------------------------------------

function Find-BastionCveUnrecordedRegistryWrite {
    <#
      Purpose:
        List registry writes in a parsed Bastion.Cve.ps1 that do not go through the recorded
        helpers (Set-BastionRegDword, Restore-BastionRegDword, Remove-BastionEmptyCveKey), so the
        round-trip rows would not follow them. Finds PowerShell registry cmdlets, reg.exe (called
        directly or through Start-Process) with a writing verb, and .NET registry writes
        (SetValue, DeleteValue, CreateSubKey, DeleteSubKey, DeleteSubKeyTree, SetAccessControl).
        16.0.3 (P11): the check before only knew the cmdlets.
      Return:
        [string[]] one line per write found ("line N: what in function").
    #>
    param([Parameter(Mandatory)]$Ast)
    $writers = @("New-ItemProperty", "Set-ItemProperty", "Remove-ItemProperty", "New-Item", "Set-Item", "Remove-Item", "Rename-ItemProperty", "Copy-ItemProperty", "Clear-ItemProperty")
    $allowed = @("Set-BastionRegDword", "Restore-BastionRegDword", "Remove-BastionEmptyCveKey")
    $regVerbs = '^(?i)(add|delete|import|copy|restore|load|unload)$'
    $netWrites = @("SetValue", "DeleteValue", "CreateSubKey", "DeleteSubKey", "DeleteSubKeyTree", "SetAccessControl")
    $found = [System.Collections.Generic.List[string]]::new()
    $fnOf = {
        param($n)
        $fn = $n.Parent
        while ($fn -and -not ($fn -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $fn = $fn.Parent }
        if ($fn) { $fn.Name } else { "(top level)" }
    }
    foreach ($c in @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))) {
        $name = [string]$c.GetCommandName()
        $fname = & $fnOf $c
        $text = $c.Extent.Text
        if ($name -eq "Set-BastionRegDword" -and $fname -ne "Invoke-BastionCveRegFix") { [void]$found.Add("line $($c.Extent.StartLineNumber): Set-BastionRegDword called from $fname"); continue }
        if ($allowed -contains $fname) { continue }
        # reg.exe, called directly: the first plain word after it is the verb.
        if ($name -match '^(?i)reg(\.exe)?$') {
            $verb = ""
            foreach ($e in @($c.CommandElements | Select-Object -Skip 1)) { if ($e -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $verb = [string]$e.Value; break } }
            if ($verb -match $regVerbs) { [void]$found.Add("line $($c.Extent.StartLineNumber): reg.exe $verb in $fname") }
            continue
        }
        # reg.exe through Start-Process: a writing verb anywhere in the arguments.
        if ($name -ieq "Start-Process" -and $text -match '(?i)reg(\.exe)?["'']?\s') {
            if ($text -match '(?i)["''\s](add|delete|import|copy|restore|load|unload)["''\s,)]') {
                # Known and accounted for: the Follina revert imports Bastion's own checked copy (not covered).
                if ($fname -eq "Invoke-BastionCveRevertItem" -and $text -match '"import", \$copy') { continue }
                [void]$found.Add("line $($c.Extent.StartLineNumber): reg.exe through Start-Process in $fname")
            }
            continue
        }
        if ($writers -notcontains $name) { continue }
        # Known and accounted for: the Follina key removal (not covered) and temporary files in the data folder.
        if ($fname -eq "Invoke-BastionCveRemediate" -and $text -match '-LiteralPath \$key -Recurse') { continue }
        if ($fname -eq "Invoke-BastionCveRevertItem" -and $text -match '-LiteralPath \$copy ') { continue }
        [void]$found.Add("line $($c.Extent.StartLineNumber): $name in $fname")
    }
    foreach ($m in @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))) {
        $member = ""
        try { $member = [string]$m.Member.Value } catch {}
        if ($netWrites -notcontains $member) { continue }
        $fname = & $fnOf $m
        if ($allowed -contains $fname) { continue }
        [void]$found.Add("line $($m.Extent.StartLineNumber): .NET $member in $fname")
    }
    return @($found)
}

function Set-BastionTestDataDirectory {
    <#
    .SYNOPSIS
      Bind every Bastion data path (log, config, undo, CVE undo, session) under the sandbox.
    .DESCRIPTION
      Uses the real Bind-BastionDataPaths. Never calls Resolve-BastionLogDirectory, which would
      set up the real %ProgramData%\Bastion.
      The leaf must be "Bastion" (like the real store). Up to 16.0.1 any other leaf made the
      product recurse: Write-Log -> Ensure-BastionPaths -> Set-BastionSensitiveDirectoryAcl (skip
      branch) -> Write-Log ... (fixed in 16.0.2, covered by tests/Core.Tests.ps1). The rule stays
      so the shared data directory always looks like the real store.
      Set-Acl stays a no-op here, so the directory ACL is requested but never applied.
      Record trust (16.0.2): files the tests write are owned by the test account and inherit its
      permissions, so the real owner check would refuse every one of them. Get-BastionFileAclFacts
      is therefore mocked to report each file as Bastion's own (owned by Administrators, nobody
      else can change it). tests/RecordTrust.Tests.ps1 re-mocks it with a planted file's facts and
      also runs the real reader on a TestDrive file. The legacy flat folder Bastion copies from
      (normally C:\Temp) is moved into the sandbox as well.
    #>
    param([Parameter(Mandatory)][string]$Path, [switch]$RealAclReader)
    if (-not (Test-BastionPathInSandbox -Path $Path)) { throw "Refusing a data directory outside TestDrive: $Path" }
    if ((Split-Path -Leaf $Path) -ne "Bastion") { throw "Test data directory leaf must be Bastion (see help)" }
    if (-not (Test-Path -LiteralPath $Path)) {
        & (Get-Command -Name New-Item -CommandType Cmdlet) -ItemType Directory -Path $Path -Force | Out-Null
    }
    # -RealAclReader (tests/RealAcl.Tests.ps1): keep the real reader, never mock it.
    if (-not $RealAclReader) {
        Mock Get-BastionFileAclFacts { [PSCustomObject]@{ OwnerSid = "S-1-5-32-544"; Writers = @() } }
        # Review 3: the data folder (TestDrive here) is owned by the test account and inherits
        # its permissions, so the real folder check would refuse it. RealAcl.Tests runs it for real.
        Mock Test-BastionDataFolderTrusted { [PSCustomObject]@{ Ok = $true; Reason = $null } }
    }
    # Creating with permissions needs an administrator (owner Administrators). Not elevated: plain
    # TestDrive folders and files instead (RealAcl.Tests covers the real ones, elevated only).
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Mock New-BastionProtectedDirectory {
            if (Test-Path -LiteralPath $Path) { return $false }
            & (Get-Command -Name New-Item -CommandType Cmdlet) -ItemType Directory -Path $Path | Out-Null
            return $true
        }
        Mock New-BastionProtectedFileStream {
            return (New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None))
        }
    }
    $script:BastionLegacyFlatTempDir = Join-Path (Split-Path -Parent $Path) "LegacyFlatTemp"
    # The older Bastion folders (C:\Temp\Bastion, %LOCALAPPDATA%\Bastion, %TEMP%\Bastion) too.
    $script:BastionLegacyDataDirs = @((Join-Path (Split-Path -Parent $Path) "LegacyTemp\Bastion"))
    Bind-BastionDataPaths -LogDirectory $Path
    foreach ($p in @($script:logFile, $script:undoFile, $script:cveUndoFile, $script:configFile, $script:sessionFile, $script:tempDir)) {
        if (-not (Test-BastionPathInSandbox -Path $p)) { throw "Bastion data path escaped TestDrive: $p" }
    }
}
