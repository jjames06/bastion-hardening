# CODEMAP FILE: tools/Test-BastionReleaseTag.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Release tag guard used by .github/workflows/release.yml (16.0.2 review 4, L1). A tag is
#       accepted only when it is exactly v<major>.<minor>.<patch> in ASCII digits and equals
#       ScriptVersion, compared ordinally (byte for byte). No suffix (no -rc1): a suffix would
#       build a zip whose name does not match the tag, so release candidates are not supported.
#       With -ChangelogPath it also refuses to release while CHANGELOG.md has any heading named
#       Unreleased (any level, indented, bracketed or setext), has no "## " entry, or when its first
#       "## " heading is not exactly "## <version> - YYYY-MM-DD": the release PR must move the
#       Unreleased notes into the new version's entry (PR #123 reviews).
# Called by: release.yml (version job), tests/Version.Tests.ps1.
# Calls: nothing (string checks only). Never builds, tags or publishes anything.
# Why [0-9] and not \d: in .NET \d matches every Unicode decimal digit (\p{Nd}), for example
#       Arabic-Indic digits ("Character classes in regular expressions", learn.microsoft.com,
#       updated 2026-04-15, read December 14, 2026). \z, not $, because $ also matches before a
#       final newline.
# Map: docs/CODEMAP.md.
param(
    [Parameter(Mandatory)][AllowEmptyString()][string]$Tag,
    [Parameter(Mandatory)][AllowEmptyString()][string]$ScriptVersion,
    [string]$ChangelogPath = ""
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
if (-not [string]::IsNullOrEmpty($ChangelogPath)) {
    if (-not (Test-Path -LiteralPath $ChangelogPath -PathType Leaf)) {
        throw "CHANGELOG '$ChangelogPath' was not found. Nothing was built."
    }
    $lines = @(Get-Content -LiteralPath $ChangelogPath -Encoding UTF8 | ForEach-Object { [string]$_ })
    # Any heading named Unreleased, at any level, indented up to 3 spaces, with or without a space
    # after the hashes or [brackets] ("## Unreleased", "##Unreleased", "### [Unreleased]"), or a
    # setext heading (the word on its own line, underlined with --- or ===). Case-insensitive.
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $atx = $lines[$i] -imatch '^\s{0,3}#{1,6}\s*\[?Unreleased\b'
        $setext = ($lines[$i] -imatch '^\s{0,3}\[?Unreleased\b') -and ($i + 1 -lt $lines.Count) -and ($lines[$i + 1] -match '^\s{0,3}(=+|-+)\s*$')
        if ($atx -or $setext) {
            throw "CHANGELOG.md still has an Unreleased section (line $($i + 1)). Move its notes into the $version entry and remove the Unreleased heading, then tag again. Nothing was built."
        }
    }
    $first = @($lines | Where-Object { $_ -cmatch '^\s{0,3}##\s' }) | Select-Object -First 1
    if ($null -eq $first) {
        throw "CHANGELOG.md has no '## <version> - <date>' entry. Add it at the top. Nothing was built."
    }
    if (-not ($first -cmatch ('^## ' + [regex]::Escape($version) + ' - [0-9]{4}-[0-9]{2}-[0-9]{2}\s*$'))) {
        throw "The first entry in CHANGELOG.md is '$first', not '## $version - <date>' (date as YYYY-MM-DD). Add the $version entry at the top. Nothing was built."
    }
}
return $version
