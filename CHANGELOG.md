# Changelog

Every version of Bastion that is published, and what changed in it, in plain language.
The newest version is at the top.

From 16.0.1 on, every change that ships gets a new version number and an entry here.
A published release zip is never replaced. The version you see in the Bastion banner
always matches the zip name and this file.

## 16.0.1 - 2026-12-14

**What this means for your PC:** nothing new is changed on your PC. 16.0.1 makes no new
system changes and keeps every 16.0 setting, menu and undo record. Updating is safe and
recommended.

### Security
- Links that Bastion opens for you (motherboard, graphics driver and vendor support pages)
  are now fully checked before Windows opens them. Bastion only opens a plain `https://`
  web address with a normal host name: no other kinds of link, no addresses with spaces,
  hidden user names, unusual ports or special characters. All of these links are built
  into Bastion; this is an extra safety layer, not a fix for a known attack.

### Fixed
- Getting Bastion straight from GitHub (`git clone`, or **Code > Download ZIP**) no longer
  stops at startup with "Bastion source integrity check failed". The cause was Windows and
  Linux line endings, not a change to the code. The official release zip was not affected.
- The release zip now uses standard folder separators, so it extracts correctly with any
  zip tool, not only Windows Explorer.
- If Bastion's files are damaged or incomplete, Bastion now says in plain words that it stopped
  before changing anything, and shows the three steps to fix it, including where to download
  a fresh copy. The technical details are still shown below for support.

### Changed
- The release build now checks every file against its integrity hash and test-loads the
  exact files that go into the zip before the zip is created.
- This changelog is new and is included in the release zip.

### A note about 16.0
The 16.0 zip first published on 23 September 2026 was replaced on 27 September 2026 with a
corrected build, still named 16.0. The corrected build added: LAN firewall posture
(including SMB Direct), an Office Click-to-Run reminder, SMBv3 compression off, RDP Network
Level Authentication, "finish it yourself" banners, Windows-protected (DPAPI) undo data for
known CVE fixes, a locked-down Bastion data folder, and faster scans. If you downloaded 16.0
between 23 and 27 September 2026, you have the earlier build; 16.0.1 includes everything.
Replacing a published zip without a new version number should not have happened. Our release
rules now forbid it, and GitHub now locks every published Bastion release so its files cannot
be changed: every change ships as a new version with its own changelog entry.

## 16.0 - 2026-09-23

- Known CVE checks: main menu **C** scans this PC against a catalogue of known Windows 10/11
  issues and, where a reliable fix exists, fixes them after you confirm (Recovery hub **7**
  to undo).
- Defender update health checks.
- See the 16.0 notes above for the corrected build of 27 September 2026.

## Earlier versions

Versions 15.8 to 15.9.8 are summarised in the version history at the top of
`Bastion-Hardening.ps1` and in [SECURITY.md](SECURITY.md).
