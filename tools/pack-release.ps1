#Requires -Version 5.1
# CODEMAP FILE: tools/pack-release.ps1
# Product: Bastion Hardening Framework v16.0.3 - selective Windows 10/11 hardening
# Role: Build dist/bastion-hardening-v<Version>.zip with src, bat, licence, docs/wiki, CHANGELOG. Verify the staged MANIFEST.
# Called by: Operator for GitHub release assets.
# Calls: New-BastionSourceManifest, System.IO.Compression (forward-slash entry names per ZIP APPNOTE 4.4.17).
# Invariants: Default Version matches ScriptVersion in src/Bastion.Init.ps1. Never re-upload a different zip under a published version. Do not include tools/archive monolith.
# Sisters: Rampart inspects a public hostname; this program never points at a URL. bastion-web hosts the official zip. Do not encrypt these modules (GPLv3 + independent audit).
# Map: docs/CODEMAP.md - read that file first for the run/load graph.
<#
.SYNOPSIS
  Build the official Bastion release zip so Extract creates one folder.

.DESCRIPTION
  Layout inside the zip:

    bastion-hardening-v16.0.3/
      Bastion-Hardening.bat
      Bastion-Hardening.ps1
      tools-elevate-self.ps1
      tools-run-bootstrap.ps1
      CHANGELOG.md
      src/
        Bastion.*.ps1
        MANIFEST.sha256
      ...
      docs/

  Windows Explorer "Extract All" then yields a single folder with everything
  together (not loose files at the extract root).

.PARAMETER Version
  Version label without leading v (e.g. 16.0.2). Default: BASTION_RELEASE_VERSION env, else
  ScriptVersion read from src/Bastion.Init.ps1 (so the zip name can never drift from the program).

.PARAMETER OutputDir
  Where to write the zip. Default: repo root \dist

.PARAMETER SkipManifestRegen
  Do not regenerate src\MANIFEST.sha256 before packing (use existing).

.PARAMETER SkipSmokeLoad
  Skip the elevated smoke load of the staged copy (only for non-elevated dry packs; never publish such a zip).

.NOTES
  Reproducible zip (review 3): entries are added in ordinal (culture-independent) path order,
  every entry gets the same timestamp (SOURCE_DATE_EPOCH seconds if set, which the release
  workflow sets to the tagged commit's time; otherwise 2000-01-01 00:00 UTC) and no file
  attributes. Two packs of the same checkout on the same PowerShell edition give the same
  bytes. Across editions (Windows PowerShell 5.1 vs PowerShell 7) the compressed bytes can
  differ, because .NET Framework and .NET use different deflate code; the files inside are
  identical either way. The release workflow always packs with Windows PowerShell 5.1.

.EXAMPLE
  pwsh -File tools/pack-release.ps1
#>
[CmdletBinding()]
param(
  [string]$Version = $(if ($env:BASTION_RELEASE_VERSION) { $env:BASTION_RELEASE_VERSION } else { "" }),
  [string]$OutputDir = "",
  [switch]$SkipManifestRegen,
  [switch]$SkipSmokeLoad
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# pack-release.ps1 (body)
#   Stage a single top-level folder bastion-hardening-vX.Y.Z\ with product
#   files, modular src\, and docs\, then zip it for GitHub Releases.
#   Goals: Explorer "Extract All" yields one folder; no flat zip root; no
#   monolith archive or _legacy scratch under src\.
# ---------------------------------------------------------------------------

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
if (-not $OutputDir) {
  $OutputDir = Join-Path $RepoRoot "dist"
}

# The program's own version (src/Bastion.Init.ps1 ScriptVersion) is the single
# source of truth. The zip name must never drift from what the program prints.
$initPath = Join-Path $RepoRoot "src\Bastion.Init.ps1"
$initMatch = Select-String -LiteralPath $initPath -Pattern '^\s*ScriptVersion\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $initMatch) {
  throw "Could not read ScriptVersion from $initPath"
}
$ScriptVersion = $initMatch.Matches[0].Groups[1].Value

# Normalize "v15.9.7" and bare "15.9.7" to the same folder/zip names.
if ([string]::IsNullOrWhiteSpace($Version)) {
  $Version = $ScriptVersion
}
$Version = $Version.Trim().TrimStart("v", "V")
if ($Version -notmatch '^\d+(\.\d+)*([A-Za-z0-9._-]+)?$') {
  throw "Invalid Version '$Version' (expected like 15.9.0)."
}
# Pre-release labels (16.1-rc1) may extend ScriptVersion; the numeric part must match.
if (($Version -split '-', 2)[0] -ne $ScriptVersion) {
  throw "Version '$Version' does not match ScriptVersion '$ScriptVersion' in src/Bastion.Init.ps1. Bump ScriptVersion first."
}

$FolderName = "bastion-hardening-v$Version"
$ZipName = "$FolderName.zip"
# Unique temp stage so concurrent packs do not clobber each other.
$StageRoot = Join-Path $env:TEMP ("bastion-pack-" + [guid]::NewGuid().ToString("n"))
$StageDir = Join-Path $StageRoot $FolderName

# Copy one required path (file or directory) into the stage, preserving relative layout.
function Copy-Required {
  param([string]$RelativePath)
  $src = Join-Path $RepoRoot $RelativePath
  if (-not (Test-Path -LiteralPath $src)) {
    throw "Missing required path: $RelativePath"
  }
  $dest = Join-Path $StageDir $RelativePath
  $destParent = Split-Path -Parent $dest
  if (-not (Test-Path -LiteralPath $destParent)) {
    New-Item -ItemType Directory -Path $destParent -Force | Out-Null
  }
  if (Test-Path -LiteralPath $src -PathType Container) {
    Copy-Item -LiteralPath $src -Destination $dest -Recurse -Force
  }
  else {
    Copy-Item -LiteralPath $src -Destination $dest -Force
  }
}

try {
  # Refresh integrity hashes so the packed MANIFEST matches shipped src
  if (-not $SkipManifestRegen) {
    $manifestTool = Join-Path $PSScriptRoot "New-BastionSourceManifest.ps1"
    if (Test-Path -LiteralPath $manifestTool) {
      & $manifestTool
    }
  }

  New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

  # Runtime + legal + docs (handbook ships under docs/). tools\ is not shipped.
  $paths = @(
    "Bastion-Hardening.bat",
    "Bastion-Hardening.ps1",
    "tools-elevate-self.ps1",
    "tools-run-bootstrap.ps1",
    "Bastion-Banner.utf8.txt",
    "LICENSE",
    "NOTICE",
    "README.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs",
    "src"
  )

  foreach ($p in $paths) {
    Copy-Required $p
  }

  # Strip non-product leftovers if present under staged src
  $legacy = Join-Path $StageDir "src\_legacy"
  if (Test-Path -LiteralPath $legacy) {
    Remove-Item -LiteralPath $legacy -Recurse -Force
  }
  Get-ChildItem -LiteralPath (Join-Path $StageDir "src") -File -Filter "_*" -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue

  # Do not ship packaging tools or git metadata inside the product zip
  # Keep docs\images if they exist (README may reference them); no-op if missing.

  if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
  }

  $zipPath = Join-Path $OutputDir $ZipName
  if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
  }

  # Verify the STAGED copy exactly as a customer would run it: every MANIFEST
  # entry must hash-match, then the real bootstrap must smoke-load from the stage.
  $stagedSrc = Join-Path $StageDir "src"
  $manifestLines = Get-Content -LiteralPath (Join-Path $stagedSrc "MANIFEST.sha256")
  $checked = 0
  foreach ($line in $manifestLines) {
    if ($line -notmatch '^\s*([0-9A-Fa-f]{64})\s+\*?(\S+)\s*$') { continue }
    $expected = $Matches[1].ToUpperInvariant()
    $rel = $Matches[2]
    $actual = (Get-FileHash -LiteralPath (Join-Path $stagedSrc $rel) -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
      throw "Staged integrity failed for src/${rel}: MANIFEST $expected, file $actual. Regenerate the MANIFEST (omit -SkipManifestRegen)."
    }
    $checked++
  }
  if ($checked -lt 1) {
    throw "Staged MANIFEST contained no file entries."
  }
  Write-Host "Staged integrity OK ($checked files)."

  if ($SkipSmokeLoad) {
    Write-Warning "Smoke load skipped (-SkipSmokeLoad). Do not publish a zip that was not smoke-loaded."
  }
  else {
    # Smoke load needs an elevated process (the bootstrap's admin gate runs first).
    # It only dot-sources modules and probes commands; it changes nothing on the PC.
    $winPs = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $smokeOut = & $winPs -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $StageDir "Bastion-Hardening.ps1") -BastionSmokeLoadOnly 2>&1
    $smokeCode = $LASTEXITCODE
    $smokeOut | ForEach-Object { Write-Host "  smoke: $_" }
    if ($smokeCode -ne 0 -or -not ($smokeOut -match "Bastion smoke load OK v$([regex]::Escape($ScriptVersion)) ")) {
      throw "Smoke load of the staged release failed (exit $smokeCode). Run elevated, or fix the error above."
    }
  }

  # Build the zip with System.IO.Compression so every entry name uses forward
  # slashes (ZIP APPNOTE 4.4.17.1). Windows PowerShell 5.1 Compress-Archive
  # writes backslashes, which non-Windows extractors turn into literal file names.
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  # Enumerate with the same root string we strip, so the prefix always matches.
  # (Get-ChildItem returns long paths while %TEMP% can be an 8.3 short path such
  # as C:\Users\RUNNER~1\..., which made entry names start with stray characters.)
  $stageFull = $StageRoot.TrimEnd('\') + '\'
  # Ordinal order (not the PC's language rules), so every pack lists files the same way.
  [string[]]$fileNames = [System.IO.Directory]::GetFiles($StageDir, '*', [System.IO.SearchOption]::AllDirectories)
  [System.Array]::Sort($fileNames, [System.StringComparer]::Ordinal)
  $files = $fileNames | ForEach-Object { [PSCustomObject]@{ FullName = $_ } }
  # One fixed time for every entry (see .NOTES), so the zip does not depend on when it was built.
  $entryTime = New-Object System.DateTimeOffset(2000, 1, 1, 0, 0, 0, ([System.TimeSpan]::Zero))
  if ($env:SOURCE_DATE_EPOCH) {
    $epoch = [int64]0
    if (-not [int64]::TryParse($env:SOURCE_DATE_EPOCH, [ref]$epoch) -or $epoch -lt 315532800) {
      throw "SOURCE_DATE_EPOCH must be whole seconds since 1970, from 1980 on (zip dates start in 1980)."
    }
    $entryTime = [System.DateTimeOffset]::FromUnixTimeSeconds($epoch)
  }
  # Zip times have no time zone: write the UTC clock time so the result is the same on every PC.
  $entryTime = New-Object System.DateTimeOffset($entryTime.UtcDateTime.Ticks, ([System.TimeSpan]::Zero))
  foreach ($f in $files) {
    if (-not $f.FullName.StartsWith($stageFull, [StringComparison]::OrdinalIgnoreCase)) {
      throw "Staged file outside the stage root: $($f.FullName)"
    }
  }
  $fs = [System.IO.File]::Open($zipPath, [System.IO.FileMode]::CreateNew)
  try {
    $archive = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
      foreach ($f in $files) {
        $entryName = $f.FullName.Substring($stageFull.Length).Replace('\', '/')
        # CreateEntry (not CreateEntryFromFile): no file attributes or file times leak into the zip.
        $entry = $archive.CreateEntry($entryName, [System.IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = $entryTime
        $in = [System.IO.File]::OpenRead($f.FullName)
        try {
          $out = $entry.Open()
          try { $in.CopyTo($out) } finally { $out.Dispose() }
        }
        finally {
          $in.Dispose()
        }
      }
    }
    finally {
      $archive.Dispose()
    }
  }
  finally {
    $fs.Dispose()
  }

  # Sanity: required product entry points and modular src must exist inside FolderName/
  $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
  try {
    $withBackslash = @($zip.Entries | Where-Object { $_.FullName.Contains('\') })
    if ($withBackslash.Count -gt 0) {
      throw "Zip sanity failed: entry names must use forward slashes: $($withBackslash[0].FullName)"
    }
    $norm = @($zip.Entries | ForEach-Object { $_.FullName.TrimStart('/') })
    $bat = "$FolderName/Bastion-Hardening.bat"
    $ps1 = "$FolderName/Bastion-Hardening.ps1"
    $elev = "$FolderName/tools-elevate-self.ps1"
    $run = "$FolderName/tools-run-bootstrap.ps1"
    $core = "$FolderName/src/Bastion.Core.ps1"
    $manifest = "$FolderName/src/MANIFEST.sha256"
    if ($norm -notcontains $bat) {
      $sample = ($norm | Select-Object -First 8) -join ', '
      throw "Zip sanity failed: expected entry $bat. Sample: $sample"
    }
    if ($norm -notcontains $ps1) {
      throw "Zip sanity failed: expected entry $ps1"
    }
    if ($norm -notcontains $elev) {
      throw "Zip sanity failed: expected entry $elev"
    }
    if ($norm -notcontains $run) {
      throw "Zip sanity failed: expected entry $run"
    }
    if ($norm -notcontains $core) {
      throw "Zip sanity failed: expected entry $core (modular sources)"
    }
    if ($norm -notcontains $manifest) {
      throw "Zip sanity failed: expected entry $manifest"
    }
    # Flat root means Compress-Archive was pointed at files instead of StageDir.
    if ($norm -contains "Bastion-Hardening.bat") {
      throw "Zip sanity failed: flat root layout detected (Bastion-Hardening.bat at zip root)."
    }
    # Must not ship monolith archive inside product zip
    $badArchive = $norm | Where-Object { $_ -match 'archive/.*monolith' -or $_ -match '_legacy/' }
    if ($badArchive) {
      throw "Zip sanity failed: archive/monolith must not ship: $($badArchive -join ', ')"
    }
  }
  finally {
    $zip.Dispose()
  }

  $item = Get-Item -LiteralPath $zipPath
  Write-Host "OK: $($item.FullName) ($([math]::Round($item.Length / 1KB, 1)) KB)"
  Write-Host "Extract yields folder: $FolderName\"
  Write-Host "Upload this file as the GitHub Release asset (name must match bastion-hardening-v*.zip)."
}
finally {
  # Always remove temp stage, even on throw, so %TEMP% does not fill with packs.
  if (Test-Path -LiteralPath $StageRoot) {
    Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
}
