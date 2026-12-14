# CODEMAP FILE: tools/PSScriptAnalyzerSettings.psd1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: PSScriptAnalyzer rules for the lint gate. Error and Warning severities, every default rule
#       on except the ones excluded below, each with its reason.
# Called by: .github/workflows/ci.yml job "lint" (Invoke-ScriptAnalyzer -Settings this file) and developers.
# Invariants: CI fails on any Error. Warnings are reported as a baseline, not a gate (yet).
#             Add an exclusion only with a written reason here and in the pull request.
# Map: docs/TESTING.md.
@{
    Severity     = @("Error", "Warning")

    ExcludeRules = @(
        # Bastion is an interactive, colour-coded console program. Write-Host is the deliberate
        # output channel (coloured menus, status lines, Help pages); its output is not meant to be
        # piped. Switching to Write-Output would print menus into return values and break callers.
        "PSAvoidUsingWriteHost"
    )
}
