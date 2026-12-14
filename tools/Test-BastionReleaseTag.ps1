# CODEMAP FILE: tools/Test-BastionReleaseTag.ps1
# Product: Bastion Hardening Framework v16.0.2 - selective Windows 10/11 hardening
# Role: Release tag guard used by .github/workflows/release.yml (16.0.2 review 4, L1). A tag is
#       accepted only when it is exactly v<major>.<minor>.<patch> in ASCII digits and equals
#       ScriptVersion, compared ordinally (byte for byte). No suffix (no -rc1): a suffix would
#       build a zip whose name does not match the tag, so release candidates are not supported.
# Called by: release.yml (version job), tests/Version.Tests.ps1.
# Calls: nothing (string checks only). Never builds, tags or publishes anything.
# Why [0-9] and not \d: in .NET \d matches every Unicode decimal digit (\p{Nd}), for example
#       Arabic-Indic digits ("Character classes in regular expressions", learn.microsoft.com,
#       updated 2026-04-15, read December 14, 2026). \z, not $, because $ also matches before a
#       final newline.
# Map: docs/CODEMAP.md.
param(
    [Parameter(Mandatory)][AllowEmptyString()][string]$Tag,
    [Parameter(Mandatory)][AllowEmptyString()][string]$ScriptVersion
)
$ErrorActionPreference = 'Stop'
if (-not ($ScriptVersion -cmatch '^[0-9]+\.[0-9]+\.[0-9]+\z')) {
    throw "ScriptVersion '$ScriptVersion' in src/Bastion.Init.ps1 is not a version like 16.0.2. Nothing was built."
}
if (-not ($Tag -cmatch '^v[0-9]+\.[0-9]+\.[0-9]+\z')) {
    throw "Tag '$Tag' is not a release tag like v16.0.2 (ASCII digits, no suffix). Nothing was built."
}
$version = $Tag.Substring(1)
if (-not [string]::Equals($version, $ScriptVersion, [StringComparison]::Ordinal)) {
    throw "Tag '$Tag' does not match ScriptVersion '$ScriptVersion' in src/Bastion.Init.ps1. Nothing was built."
}
return $version
