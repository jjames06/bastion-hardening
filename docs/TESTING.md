# Testing Bastion

Bastion changes firewall rules, services, DNS, the registry, Defender and scheduled tasks. The test suite is built so that running it can never do any of that, on your own PC or anywhere else.

## Quick start (safe on your own PC)

From the repository root, in Windows PowerShell 5.1 or PowerShell 7:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Invoke-BastionTests.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File tests/Invoke-BastionTests.ps1
```

Or call Pester yourself:

```powershell
Invoke-Pester -Path tests -ExcludeTagFilter System -Output Detailed
```

Needs Pester 5.5 or later (CI pins **6.3.0**: `Install-Module Pester -RequiredVersion 6.3.0 -Scope CurrentUser -SkipPublisherCheck`). The built-in Pester 3.4 that ships with Windows is too old.

On a normal PC the runner runs the **pure** tests only. Lint:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-BastionLint.ps1
```

## What runs where

| Tests | Tag | Your PC | CI (GitHub Actions) |
|-------|-----|---------|---------------------|
| `SafetyNet`, `Core`, `Validators`, `Manifest`, `Version`, `Config`, `Undo`, `ErrorPaths`, `UndoLifecycle`, `RecordTrust`, `RecordWrites`, `LegacyRecord`, `NeverLower`, `RealAcl`, `Wording` | none (pure) | Yes | Yes, on 5.1 and 7 |
| `System.DryRun`, `System.Apply`, `System.Undo`, `System.UndoMerge`, `System.ErrorPaths`, `System.NeverLower`, `System.RoundTrip`, `System.UndoEncryptedDns`, `System.DnsAutomatic`, `System.CveRevertKeys` (except the round-trip inventory tests, which are pure) | `System` | **No** (skipped) | Yes, on 5.1 and 7 |

Pure tests call functions that only parse, validate or read: link validation, the input prompts (with `Read-Host` mocked), DPAPI round trips in memory, `Bastion-Config.json` save and load inside a temporary folder, the integrity manifest on copies of `src`, and version consistency.

System tests run the real Dry Run, Apply and Recovery Undo code. Every write is mocked, but they still drive the same functions that harden Windows, so they only run where a mistake cannot hurt anyone: a disposable GitHub-hosted runner. They run when `GITHUB_ACTIONS` is `true` and `RUNNER_ENVIRONMENT` is `github-hosted` (a self-hosted runner may be a real PC, so it does not count), or when you deliberately set `BASTION_TESTS_ALLOW_SYSTEM=1` on a throwaway virtual machine. Never set that variable on a PC you care about. The test code never sets it.

## Manual test before a release

The automated tests use fake Windows objects. Before a release the owner also runs Apply and Undo by hand on a spare Windows PC, following the manual checklist for that version. The checklists are in the source repository, not in the release zip: https://github.com/jjames06/bastion-hardening/tree/main/tests/manual (for 16.0.3, `MANUAL-TEST-16.0.3.md`, which adds to `MANUAL-TEST-16.0.2.md`).

## The safety net (deny by default)

Every test file's `BeforeAll` loads the modules exactly as `Bastion-Hardening.ps1` does (same order, read from the bootstrap with the parser, dot-sourced at script scope, without running the bootstrap) and then calls `Install-BastionTestSafetyNet` from `tests/Bastion.TestHelpers.ps1` before any Bastion function runs.

- **Always throws:** every system-changing command Bastion uses, and a few it could use: services (`Set-Service`, `Start-Service`, `Stop-Service`, ...), registry values (`Set-ItemProperty`, `New-ItemProperty`, `Remove-ItemProperty`, ...), firewall (`Set-NetFirewallRule`, `Set-NetFirewallProfile`, `New-NetFirewallRule`, ...), DNS and DoH, network adapters, `Invoke-CimMethod`, `Invoke-WebRequest`, Defender (`Set-MpPreference`, `Add-MpPreference`, `Update-MpSignature`), `Set-ProcessMitigation`, optional features, Appx removal, scheduled tasks, `Checkpoint-Computer`, `Start-Process`, `Stop-Process`, `Restart-Computer`, the event log, and the native tools `reg.exe`, `netsh.exe`, `bcdedit.exe`, `winget.exe`, `schtasks.exe`, `powercfg.exe`, `dism.exe` (when present). The full list is in `tests/Bastion.TestHelpers.ps1`.
- **TestDrive only:** `New-Item`, `Remove-Item`, `Set-Content`, `Add-Content`, `Out-File`, `Copy-Item`, `Move-Item`, `Rename-Item` run for real only when every path is inside Pester's `$TestDrive`. Registry paths, `C:\Temp\Bastion`, ProgramData and relative paths throw.
- **Never applied:** `Set-Acl` is a recorded no-op inside `$TestDrive` and throws anywhere else.
- **Data directory:** `Set-BastionTestDataDirectory` binds the log, config, undo and session files under `$TestDrive\Bastion`. The tests never call `Resolve-BastionLogDirectory`, which would set up the real `%ProgramData%\Bastion`. The folder check (`Test-BastionDataFolderTrusted`) is mocked as passed there, because TestDrive is owned by the test account; `tests/RealAcl.Tests.ps1` runs the real folder check, the real file creation with permissions, the real record reader and the single-instance lock on TestDrive folders (elevated only), and reads the real ProgramData parents (read only).

A test that expects a write re-mocks that one command as a recorder (for example `Mock Set-Service { }`) and asserts the exact values it received. `Assert-BastionNoSystemChange` then checks that every other command in the net was called zero times, including calls Bastion caught and swallowed.

`tests/SafetyNet.Tests.ps1` parses every file in `src` and fails if a command is in none of the lists (deny net, TestDrive-only, or reviewed read-only), if a static .NET call has not been reviewed (Pester cannot mock those), or if loading a module would run a command. New Bastion code therefore cannot reach Windows from a test without someone deciding how to handle it.

## What the System tests prove

- **Dry Run** with every section on, and with every section off: zero system-changing calls, a report line for each section, the summary counters, and no undo file.
- **Apply gate:** with no restore point, Apply stops unless the user types YES; cancelling, a failed restore-point create, or restore points that cannot be checked all stop it too. With YES (or after a restore point is created) it proceeds and writes undo data.
- **Undo round trip:** the real Apply records services, firewall groups, the DNS snapshot and the RDP host prior; the DNS and RDP values are DPAPI-protected (no plaintext on disk); the real Recovery Undo hands the **prior** values back to `Set-Service`, `Set-NetFirewallRule`, `Set-DnsClientServerAddress` and `Set-ItemProperty`.
- **CVE undo:** `Bastion-CveUndo.json` holds only `ItemsProtected` (DPAPI), revert restores prior registry values and removes values that were absent, and a DPAPI failure never falls back to plaintext.
- **Repeated Apply (16.0.2):** Apply twice (the second time with everything already hardened and another DNS provider), then Undo: services, each firewall rule, DNS and the RDP host are back to their state from before the FIRST Apply, and a rule that was off before stays off. Undo from a 16.0.1 undo file still works (whole-group firewall restore, as 16.0.1 did). CVE fixes run twice then reverted give back the original values.
- **Undo life cycle (16.0.2 review):** Apply, Undo, a change by the owner, Apply, Undo leaves the owner's change in place (the record is retired after each Undo); Print Spooler goes back to its recorded start type; firewall profiles are restored; an Undo step that fails is counted, listed and kept for next time; with no record Undo asks nothing and changes nothing; a crash part way through Apply keeps what was recorded; a CVE revert retires its record and a batch with another account's CVE record changes nothing.
- **Damaged or foreign undo records (16.0.2):** Undo with an undo file that cannot be read stops before asking for YES and changes nothing; Undo with DNS and RDP records from another Windows user restores the services and leaves DNS and RDP alone, saying why. CVE revert with a damaged or foreign record changes nothing. Each prints what happened and what to do.

The pure `Undo` tests cover the same merge rules on the undo files directly, plus the 16.0 and 16.0.1 file formats in `tests/fixtures` (their DPAPI blobs are placeholders, wrapped for the current Windows user when the test runs).

## Round-trip tests

`tests/System.RoundTrip.Tests.ps1` (System, CI only) runs the real Apply and the real Undo against a fake clean Windows 11 (services, firewall rules and profiles, DNS and DNS-over-HTTPS per adapter, registry values, scheduled tasks, SMBv1). The table in `tests/Bastion.RoundTripData.ps1` has one row per setting Bastion changes and per starting state: as Windows ships it, set to another value by the owner, already off, and not on this PC. For each row:

- **Undo(Apply(x)) = x**: Apply, then Undo, and every followed setting (not only the row's own) must be back to its value from before, except where the owner rule "we never lower security" says otherwise. Those exceptions are written out by hand in the row: the firewall always ends on with incoming connections blocked by default, Remote Desktop and the remote access and file sharing firewall groups stay off, Remote Desktop Services never ends above Manual, Remote Registry stays Disabled, and risky CVE values are kept secure.
- **Apply(Apply(x)) = Apply(x)**: a second Apply changes nothing, and Undo after two Applies still gives back the state from before the first.
- The CVE registry fixes are checked the same way through the CVE revert. Settings Undo does not reverse by design (LSA protection, Delivery Optimization, PowerShell logging, scheduled tasks, SMBv1, suggestions) are checked for Apply twice and for Undo leaving them alone; the suggestions also through the Recovery restore.
- The Recovery network screens never turn remote access rules on, and lock then open of a LAN group gives back exactly the Windows defaults.

A failure names the setting in plain words, the stage, why that value is expected, and every setting that differs. The fake PC is strict: a registry value write or removal that is not in the table, or a lookup of a service or firewall group the table does not model, fails the test and is named, so nothing Bastion changes can slip past the comparison.

The table's inventory tests are pure and run everywhere. They fail when an Apply section, service, firewall group, scheduled task, suggestion value or CVE registry value (found in the source) has no row, when a CVE catalog entry has neither rows nor a reason in `$script:RoundTripCveNotCovered`, and when `src/Bastion.Cve.ps1` writes the registry anywhere other than the recorded helpers used by `Invoke-BastionCveRegFix`.

Not covered by this layer: the CVE entries FOLLINA (removes the ms-msdt key with reg.exe), SMBV1 (the SMBv1 feature, covered by Apply's SMBv1 rows but not by the CVE revert) and FIREWALL-LAN (covered through the Recovery helpers it calls), VLC-2026 (uninstalls VLC with winget; not reversed), BIGDISKBUSTER (may delete suspected disk-fill files; not reversed), the CVE entries that only start an update (WIN-SEP2026, OFFICE-SEP2026, DEFENDER-UNDEFEND, DEFENDER-REDSUN), Defender, Exploit Protection, OneDrive, Bloat apps, browser policies, Copilot, LAN hygiene and program installs (see `$script:RoundTripSectionCoverage`), whether a service is running (Undo restores start types), and the real Windows registry layout for DNS-over-HTTPS. The manual test on a spare PC or virtual machine still covers the real Apply and Undo.

## Known bad patches

`tools/Invoke-BastionMutationCheck.ps1` proves the tests can fail. Each deliberate bug in `tests/mutations/KnownBadPatches.psd1` (for example Undo skips a service, Apply writes the wrong value, a guard that refuses unsafe folders is removed, the integrity check is skipped, Dry Run writes something) is applied alone to a throwaway copy of the repository, and the suite must then fail. A bug the suite does not notice is named as "survived" and the run fails. A patch whose text no longer matches the code exactly once is "broken" and also fails the run, so the list cannot go stale quietly. So is a patch whose test run does not finish, or where no test fails but a test file cannot load: a crash proves nothing about the tests. The whole suite must pass on the unchanged copy first. Each patch runs its own tests first (by name when the patch gives `FullName`), then the whole suite only if those pass; a patch caught only outside its own test files gets a warning. On a normal PC, patches that only the System tests can catch are reported as "not checked here"; on CI every patch must be checked, and a skipped one fails the run.

```powershell
pwsh -NoProfile -File tools/Invoke-BastionMutationCheck.ps1
```

When you add a test for a bug class the list does not have, add a patch for it too.

## CI

`.github/workflows/ci.yml`:

- `release-safety`: MANIFEST, smoke load and the real packer (unchanged).
- `pester`: all tests on `windows-latest`, once with `shell: powershell` (5.1) and once with `shell: pwsh` (7). NUnit XML results are uploaded as the `pester-results-powershell` and `pester-results-pwsh` artifacts.
- `mutation`: the known bad patches, on `windows-latest` with `pwsh` (7) and `powershell` (5.1), System tests included. Fails when a patch survives or no longer applies; the result table is in the job summary.
- `dash-check`: `tools/check_dashes.py` on `ubuntu-latest` with the runner's Python 3. Fails on any em or en dash in a tracked text file, naming the file and line. No file is skipped today. If one ever must keep a dash (for example third-party text copied word for word), list it in a `.dash-allowlist` file at the repository root with the reason after `#`. Run it yourself with `python -I tools/check_dashes.py` from the repository root.
- `lint`: PSScriptAnalyzer 1.25.0 with `tools/PSScriptAnalyzerSettings.psd1`. Fails on any Error. Warnings are printed as a baseline by rule.

## Adding a test

1. Start the file with a `CODEMAP FILE:` header and the same `BeforeAll` lines as the existing files (helper, module load, `Install-BastionTestSafetyNet`, `Set-BastionTestDataDirectory`).
2. If it runs Dry Run, Apply, Quick Harden, DNS apply or any Recovery path, even fully mocked, tag it `System` and gate it with `-Skip:(-not $script:AllowSystem)` from `BeforeDiscovery`, like `tests/System.*.Tests.ps1`.
3. Re-mock only the writes you expect, assert their arguments, and finish with `Assert-BastionNoSystemChange -Except <those names>`.
4. Never edit `src` to make a test pass. If you change `src` for a real fix, regenerate `src\MANIFEST.sha256` with `tools\New-BastionSourceManifest.ps1` and follow the release rules in `docs/ARCHITECTURE.md`.
