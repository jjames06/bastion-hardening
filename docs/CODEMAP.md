# Bastion code map

Selective Windows 10/11 hardening for a PC you administer. GNU GPLv3. Version **16.0.3** (see CHANGELOG.md).

Not Rampart (hostname checker, [jjames06/Rampart](https://github.com/jjames06/Rampart)) and not the practice website. This program never points at a URL.

Every `src\Bastion.*.ps1`, the bootstrap, the `.bat`, and `tools\*.ps1` starts with a `CODEMAP FILE:` header. Domain modules already had function-level comment-based help (`Purpose` / `When called` / `Side effects` / `Undo`); those remain under the file header.

## Entry

`Bastion-Hardening.bat` elevates, then `Bastion-Hardening.ps1` dot-sources `src\*.ps1` in a fixed order into **this** runspace so `$script:` state is shared. Integrity: `src\MANIFEST.sha256` (rebuild with `tools\New-BastionSourceManifest.ps1` after editing source).

## Load order (`src`)

1. `Bastion.Init.ps1`: paths, stats, catalogs. No functions.
2. `Bastion.Core.ps1`: log, menu primitives, `Open-UrlSafe` (https-only, validated by `ConvertTo-BastionSafeHttpsUri`).
3. `Bastion.Config.ps1`: JSON config, DPAPI undo secrets.
4. `Bastion.Programs.ps1`: catalog-only winget.
5. `Bastion.Services.ps1`: services, firewall groups, tasks.
6. `Bastion.Browsers.ps1`: policy modes, optional ECH (never default).
7. `Bastion.Dns.ps1`: preferred DNS + DoH.
8. `Bastion.Network.ps1`: optional LAN hygiene.
9. `Bastion.Harden.ps1`: Game DVR, OneDrive, CFA, Defender health, WoW StrictHandle exceptions, RDP host.
10. `Bastion.Cve.ps1`: detect/compensating controls on this PC.
11. `Bastion.Apply.ps1`: the only module that should persist most system changes (after Dry Run).
12. `Bastion.Recovery.ps1`: undo using Config snapshots. System Restore is still the strongest rollback.
13. `Bastion.Menus.ps1`: main loop.

## What encryption is (and is not)

- Modular source: **never** encrypted (GPLv3 + independent audit).
- `MANIFEST.sha256`: integrity only.
- DPAPI: undo payloads only (DNS snapshot, RDP prior, CVE undo) in `Bastion.Config.ps1`.

## Do not

- Run domain modules standalone.
- Treat this as a pentest tool.
- Skip Dry Run on a machine you have not snapshotted.
- Point Bastion at a hostname; that is Rampart's job.
- Rely on `net session` for elevation after Apply (LanmanServer may be disabled).
- Claim Bastion patches Microsoft kernel / ALPC / Update Stack CVEs.

## File index

| File | Role |
|------|------|
| `Bastion-Hardening.bat` | Official end-user launcher. Self-elevates, Unblock-File / MOTW, starts Bastion-Hardening.ps1 with Process Bypass. |
| `Bastion-Hardening.ps1` | Thin elevated bootstrap. Dot-sources src\Bastion.*.ps1 in fixed order into THIS runspace so $script: state is shared. Then enters menus (or smoke-load). |
| `src/Bastion.Apply.ps1` | ONLY module that should persist most system changes after Dry Run: Security Audit, Apply, Quick Harden, System Restore Point create/check. |
| `src/Bastion.Browsers.ps1` | Per-browser policy modes and optional ECH locks. Writes on confirm (NOW), not only at Apply. |
| `src/Bastion.Config.ps1` | Bastion-Config.json load/save, ACL on the config file, DPAPI Protect/Unprotect for undo blobs (DNS snapshot, RDP prior, CVE undo). Save-UndoData merges with the existing undo file: earlier priors always win. Complete-BastionUndoRecord retires the record after Undo (kept as .undone-<time>.json) with only the unrestored parts left; Test-BastionApplyUndoReady checks the record before YES. Records store ApplyAccount. ACLs by SID; the data folder is owned by Administrators. |
| `src/Bastion.Core.ps1` | Log, menu primitives, Open-UrlSafe, write helpers, pause/header. Shared by every later module. |
| `src/Bastion.Cve.ps1` | Workstation CVE catalog Bastion can DETECT on this PC, and reversible remediations where they exist. Main menu C. Optional Apply section off by default. |
| `src/Bastion.Dns.ps1` | Preferred DNS provider catalog, per-interface DoH (DohFlags=17 + template), apply/restore of DNS. Snapshot is DPAPI-protected in undo. |
| `src/Bastion.Harden.ps1` | Section helpers: Game DVR, OneDrive, bloat Appx, Defender CFA paths, Defender update health, WoW StrictHandle exceptions, registry soft-set, RDP host status and deny. |
| `src/Bastion.Init.ps1` | First module. Declares $script: paths, stats, catalogs, DPAPI entropy salt. No functions. |
| `src/Bastion.Menus.ps1` | Interactive UI. Most menus save preferences only. Windows changes when Apply (8) or the documented NOW paths run (browsers, uninstall, DNS A, Recovery). |
| `src/Bastion.Network.ps1` | Optional workstation LAN hygiene (outbound leak-ish settings). Recovery fingerprints the live gateway; it does not assume a Bell GigaHub. |
| `src/Bastion.Programs.ps1` | Catalog-only winget installs (no free-typed package IDs) and uninstall-on-confirm. |
| `src/Bastion.Recovery.ps1` | Undo using Config snapshots: services, firewall, DNS/DoH, RDP, StrictHandle exceptions, CVE remediations, browser policies. Firewall Undo turns back on only the rules in FirewallRulePriors (for 16.0.1 and earlier files, only the group's rules Windows turns on by default) and restores FirewallProfilePriors. Undo reports restored N / could not restore M, keeps Print Spooler's recorded start type, and retires the record when done. |
| `src/Bastion.Services.ps1` | High-risk and Xbox service lists, firewall groups, scheduled-task paths. Disable/restore with undo. |
| `tools-elevate-self.ps1` | Relaunch the current script elevated via UAC (used if someone starts the .ps1 directly). |
| `tools-run-bootstrap.ps1` | Unblock-File on the extracted tree (Mark of the Web) then launch Bastion-Hardening.ps1 with Process Bypass. |
| `tools/New-BastionSourceManifest.ps1` | Rebuild src/MANIFEST.sha256 after editing any Bastion.*.ps1. |
| `tools/Split-BastionMonolith.ps1` | Historical one-time splitter that created the modular src\ layout from v15.8.4 monolith. Do not run against current tree. |
| `tools/archive/Bastion-Hardening-v15.8.4-monolith.ps1` | Frozen pre-modular Bastion (v15.8.4) kept so reviewers can diff the split. Not shipped in the user zip. |
| `tools/pack-release.ps1` | Build dist/bastion-hardening-v<ScriptVersion>.zip (forward-slash entries) with src, bat, licence, CHANGELOG, docs/wiki. Verifies the staged MANIFEST and smoke-loads the staged copy first. |
| `tools/Test-BastionManifest.ps1` | Read-only check that src\MANIFEST.sha256 matches a src folder and lists every module. Used by CI and before a PR. |
| `tools/Invoke-BastionMutationCheck.ps1` | Known bad patch check: applies each deliberate bug in tests/mutations/KnownBadPatches.psd1, alone, to a throwaway copy of the repository and requires the suite to fail; a bug the suite does not notice is named and fails the run. Never edits the real repository. Used by CI job mutation. |
| `tools/BastionMutationVerdict.ps1` | Dot-sourced by the known bad patch check: decides Caught, Survived or Broken for one patch run. Only a test with its own failed assertion or error counts as caught (16.0.3); tests failed only because a setup block crashed count as broken. |
| `tools/Invoke-BastionLint.ps1` | PSScriptAnalyzer gate: fails on any Error, prints the Warning baseline by rule. Skips tools/archive. Used by CI job lint. |
| `tools/check_dashes.py` | Company dash checker, copied byte for byte (SHA-256 6c6cc40f8430ad8821982d228eb12d8c6787e329c05b06addb4aa45923465c1d), so it has no CODEMAP header of its own. Fails on an em or en dash in any tracked text file, naming the file and line. Run `python -I tools/check_dashes.py` from the repository root. `.gitattributes` keeps it LF so the hash holds on every checkout. Used by CI job dash-check. Not shipped in the user zip. |
| `tools/PSScriptAnalyzerSettings.psd1` | Lint rules: Error + Warning severities; only PSAvoidUsingWriteHost excluded (interactive coloured console), with the reason in the file. |
| `.github/workflows/ci.yml` | CI: release-safety (MANIFEST vs checkout and vs a git-archive copy, smoke load on 5.1 and 7, real packer run), pester (all tests on 5.1 and 7, NUnit XML artifacts), mutation (known bad patches on 7 and 5.1: each deliberate bug must make the suite fail), lint (PSScriptAnalyzer), dash-check (no em or en dashes, on Linux). Apply / Dry Run / Undo run only inside the mocked System tests on the disposable runner. |
| `.github/workflows/release.yml` | Release candidate (review 3): only on a pushed `v*` tag. Checks the tag matches ScriptVersion, runs the full suite (5.1 and 7, pure and System) and lint, packs with `tools/pack-release.ps1` (fixed entry order and timestamps), checks the zip's src against its MANIFEST, writes `SHA256SUMS.txt`, and uploads both to a DRAFT release. It never publishes, and refuses a tag that already has a release (draft or published). Guarded by `tests/Version.Tests.ps1`. |
| `tests/Bastion.TestHelpers.ps1` | Shared Pester helpers: module paths in bootstrap order, the deny-by-default safety net, TestDrive data directory, System-test gate. Read docs/TESTING.md first. |
| `tests/Invoke-BastionTests.ps1` | Runs the suite. Pure tests only unless on a GitHub-hosted runner (GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted) or BASTION_TESTS_ALLOW_SYSTEM=1. Optional NUnit XML output. |
| `tests/SafetyNet.Tests.ps1` | Pure. Proves the safety net covers every command and static .NET call in src, that module load runs no command, and that System tests run only on GitHub-hosted runners or by opt-in. |
| `tests/Core.Tests.ps1` | Pure. https link validation (ConvertTo-BastionSafeHttpsUri, Open-UrlSafe) and Read-MenuChoice / Read-YesNo / Read-ConfirmYes. |
| `tests/Validators.Tests.ps1` | Pure. Install-root paths (including stream names, trailing dots or spaces and 8.3 short names), catalog-only winget IDs, interface GUID normalising. |
| `tests/Manifest.Tests.ps1` | Pure. tools/Test-BastionManifest.ps1 and the bootstrap integrity check on copies of src (pass, mismatch, LF copy, unlisted, malformed, missing). |
| `tests/Version.Tests.ps1` | Pure. ScriptVersion matches CHANGELOG, README, CODEMAP, SECURITY, every CODEMAP FILE header and the pack-release derivation. The release tag guard refuses a CHANGELOG that still has an Unreleased section or whose first entry is another version. |
| `tests/Config.Tests.ps1` | Pure. DPAPI Protect/Unprotect round trip, Bastion-Config.json save/load in TestDrive, and the data folder lockdown (once per folder per session, again if the folder is recreated). |
| `tests/System.DryRun.Tests.ps1` | System (CI only). Dry Run makes zero system-changing calls and prints its report. |
| `tests/System.Apply.Tests.ps1` | System (CI only). Apply refuses without a restore point unless YES is typed. |
| `tests/System.Undo.Tests.ps1` | System (CI only). Apply undo records (services, firewall, DNS, RDP) restored by Recovery Undo; CVE undo DPAPI-only. |
| `tests/Undo.Tests.ps1` | Pure. Save-UndoData and Save-BastionCveUndo merge: earlier priors (services, firewall rules, DNS per adapter, RDP host, CVE values) always win; 16.0 and 16.0.1 undo files still load and merge; secrets DPAPI-only. |
| `tests/System.RoundTrip.Tests.ps1` | System (CI only). The round-trip table: for every setting Apply and the CVE fixes change, and each starting state (Windows default, set by the owner, already off, not on this PC), Undo or the CVE revert gives back the state from before, except where the never-lower rule says otherwise; a second Apply changes nothing; Recovery network screens never open remote access. Its inventory tests (pure) fail when a section, service, firewall group, task, suggestion or CVE value has no row. |
| `tests/Bastion.RoundTripData.ps1` | Data only: the fake clean Windows 11 and the round-trip rows, with the expected result after Apply and after Undo written out by hand. |
| `tests/mutations/KnownBadPatches.psd1` | Data only: the deliberate bugs for tools/Invoke-BastionMutationCheck.ps1 (file, exact text, replacement, the tests expected to catch it). |
| `tests/System.UndoMerge.Tests.ps1` | System (CI only). Apply twice then Undo returns a fake PC to its state from before the first Apply (firewall rule by rule and profiles); Apply, Undo, change, Apply, Undo keeps the change; Print Spooler restore; Undo failure summary and no-record Undo; a crash mid-Apply keeps the record; a CVE revert retires its record; Undo from a 16.0.1 file; CVE fixes twice then revert; revert from 16.0 and 16.0.1 CVE files. |
| `tests/System.DnsAutomatic.Tests.ps1` | System (CI only). 16.0.3 (S45): the DNS snapshot tells servers set by hand (Tcpip NameServer) from servers the network hands out (DhcpNameServer). Automatic DNS is recorded as automatic and Undo resets it to automatic, pins nothing and adds no encrypted DNS for a server the network handed out; the owner's own encrypted DNS entry for that connection comes back; hand-set servers (comma or space separated) keep the 16.0.2 behaviour; an unreadable key keeps what Windows reports. |
| `tests/System.CveRevertKeys.Tests.ps1` | System (CI only). 16.0.3 (P10): a CVE revert removes a registry key Bastion's own fix created once it is empty again (never with -Recurse), and keeps a key that was there before, has another value, or has a subkey. |
| `tests/MutationVerdict.Tests.ps1` | Pure. 16.0.3 (P11): a known bad patch counts as caught only when a test failed on its own; tests that fail only because a setup block crashed make it broken. Runs one tiny Pester probe in a child PowerShell. |
| `tests/System.UndoEncryptedDns.Tests.ps1` | System (CI only). The real DNS-over-HTTPS write path on Undo: for a DNS server Bastion knows, Undo turns encrypted DNS on even if it was off, with no fallback to plain DNS (DnsClient list, netsh including its 'add' retry, and the adapter key, DohFlags 17), also for a server only Windows' own list knows; none is added for unknown servers or when the record has no DNS servers for the adapter. Every restore must report 1 restored and 0 failed. Customer text: CHANGELOG and the Recovery cookbook. |
| `tests/ErrorPaths.Tests.ps1` | Pure. 16.0.2 error paths: an unreadable undo or CVE undo file is moved aside, never overwritten blind; a failed undo save is listed in the Apply summary; DPAPI blobs from another Windows user, refused saved install locations and a lower-case yes each give plain-words messages. |
| `tests/System.ErrorPaths.Tests.ps1` | System (CI only). Undo and CVE revert with a damaged record change nothing; Undo with DNS and RDP priors from another Windows user restores the services only, names that account, and keeps the DNS and RDP parts. |
| `tests/UndoLifecycle.Tests.ps1` | Pure. 16.0.2 review: a finished Undo retires the record (Apply, Undo, change, Apply, Undo), partial Undo keeps only unrestored parts, ApplyAccount in records and messages, Apply and CVE checks before YES, a 16.0.1 record that looks undone is set aside, merge edge cases, a saved install choice on an unplugged drive is kept. |
| `tests/manual/MANUAL-TEST-16.0.2.md` | Hands-on checklist for the owner on a real PC before release (Apply twice, Undo, second cycle, error messages, upgrade from 16.0). In the source repository only (https://github.com/jjames06/bastion-hardening/tree/main/tests/manual), not in the release zip. |
| `tests/manual/MANUAL-TEST-16.0.3.md` | Hands-on checklist for 16.0.3 additions (automatic DNS after Undo, hand-set DNS with encrypted DNS, CVE revert key removal, LAN screen on another language). Source repository only, not in the release zip. |
| `tests/fixtures/*.json` | Undo files in the exact 16.0 / 16.0.1 formats (Bastion-LastApply.json, Bastion-CveUndo.json). DPAPI blobs are placeholders, wrapped for the current user at test time. No CODEMAP header (JSON has no comments). |
| `docs/TESTING.md` | How to run tests safely, what is CI-only and why, how the safety net works. |
| `.gitattributes` | Pins CRLF for scripts and src\ so every way of getting the source matches the MANIFEST. Do not remove. |
| `CHANGELOG.md` | Customer-facing list of what changed in each published version. Ships in the zip. |
| `tools/publish-wiki.ps1` | Sync docs/wiki to the GitHub wiki remote. |
