# Changelog

Every version of Bastion that is published, and what changed in it, in plain language.
The newest version is at the top.

From 16.0.2 on, every change that ships gets a new version number and an entry here.
A published release zip is never replaced. The version you see in the Bastion banner
always matches the zip name and this file.

## 16.0.2 - 2026-12-14

**What this means for your PC:** 16.0.2 does not harden anything new. It changes how Apply
records your settings from before Bastion changed them (the undo record), and how Undo puts
them back. Installing 16.0.2 changes no Windows setting: your current settings, your Bastion
choices and your saved undo record are all kept. Updating is safe and recommended,
especially if you run Apply more than once or use Undo. Check the list under "Who should
check what" if you ran Apply or the known CVE fixes more than once with 16.0, or if you use
Print Spooler.

16.0.1 was prepared but not released on its own; its changes are included here.

### Who should check what
- **You ran Apply only once, or never used Undo:** nothing to check. Update to 16.0.2.
- **You ran Apply two or more times with 16.0 or earlier:** your saved undo record may be
  missing services and firewall groups, and your Remote Desktop and DNS "before" values may
  be Bastion's own settings. 16.0.2 cannot recover what 16.0 already overwrote. Your
  options: use **System Restore** to a restore point from before your first Apply (the
  strongest rollback, and it still works), or use the Recovery hubs (main menu 9) to turn on
  only the services, firewall groups, Remote Desktop or DNS you need.
- **You ran known CVE fixes more than once with 16.0:** Recovery hub 7 may miss fixes from
  earlier runs, or put back Bastion's value instead of your original one. Use System Restore
  if you need the originals.
- **You use a printer:** Undo no longer turns Print Spooler on by itself. It puts Print
  Spooler back the way Bastion recorded it before Apply. If the undo record does not say,
  Undo leaves it as it is and tells you how to turn printing back on (Recovery, main menu 9 >
  2 Services > Print Spooler).
- **Undo records from 16.0 keep working.** For firewall groups saved by 16.0, Undo still
  turns on every incoming rule in the group, as 16.0 did, because those records do not say
  which rules were already off. Records from 16.0 also do not hold the firewall profile
  settings, so after Undo Windows Firewall stays on with incoming connections blocked by
  default; Undo says so. Records made by 16.0.2 are exact.

### Security
- Links that Bastion opens for you (motherboard, graphics driver and vendor support pages)
  are now fully checked before Windows opens them. Bastion only opens a plain `https://`
  web address with a normal host name: no other kinds of link, no addresses with spaces,
  hidden user names, unusual ports or special characters. All of these links are built
  into Bastion; this is an extra safety layer, not a fix for a known attack.
- A custom install location can no longer be the Windows folder itself or anything inside
  it (for example `C:\Windows` or `C:\Windows\Temp`), including names Windows reads
  differently than they look: a `:` after the drive letter, a folder name ending in a dot or
  a space, or a short name such as `C:\PROGRA~1`. If you saved one with an earlier version,
  Bastion now says so when it starts and uses the app's default location instead. A saved
  location on a drive that is not connected is kept for when the drive is back.
- Undo records that hold your DNS, Remote Desktop and CVE settings stay protected by Windows
  (DPAPI) for the account that ran Apply. When Bastion cannot read a record, it never
  replaces it with a weaker copy.
- Bastion's data folder and undo files are locked to SYSTEM and Administrators in a way that
  also works on Windows in other languages, and the data folder is now owned by
  Administrators, so a standard account that created the folder first cannot unlock it.

### Fixed
- **Undo after running Apply more than once.** Each Apply replaced the undo record instead
  of adding to it. A second Apply found your services and firewall rules already turned
  off, so it recorded nothing for them, and Undo could no longer turn them back on. A
  second Apply with Remote Desktop lock on recorded the locked state as "before", and a
  second Apply with a different DNS provider recorded Bastion's DNS as "before". Bastion now
  keeps what it recorded the first time and only adds new things, so Undo restores the
  services, firewall rules, DNS and Remote Desktop settings it recorded before your first
  Apply.
- **Apply again after Undo.** When Undo finishes, Bastion now sets the undo record aside
  (renamed, kept for support), so your next Apply starts a fresh record. Before, a later
  Undo could bring back settings from before an earlier Apply you had already undone, and
  undo changes you made yourself in between. Anything Undo could not restore stays recorded,
  so you can try again. If an undo record from 16.0 looks already undone (none of the
  services it lists is off now), the next Apply sets it aside too.
- **Firewall profiles after Undo.** Apply turns Windows Firewall on for every network type
  and blocks incoming connections by default, but Undo never put those settings back. Apply
  now records them and Undo restores them.
- **Undo now tells you what it did.** Undo used to say "Undo finished" even when parts of it
  failed. It now checks every service, firewall rule, DNS and Remote Desktop step, ends with
  "restored N, could not restore M", and lists each item it could not restore with what to
  do. With no undo record, Undo says there is nothing to undo, asks nothing and changes
  nothing.
- **Undo of known CVE fixes (main menu C).** Each fix run replaced the whole CVE undo
  record, so fixes from an earlier run dropped out of it, and running the same fix again
  saved the value Bastion had set as the "original". CVE undo now keeps every earlier
  record and the first value it saw for each setting, says how many fixes it reverted, and
  sets its record aside after a revert like Undo does.
- **Firewall rules after Undo.** Undo turned on every incoming rule in a group, including
  rules that were already off before you ever ran Bastion. Bastion now records each rule it
  turns off and Undo turns back on only those.
- **A damaged undo record.** If the undo record could not be read (for example after a
  power cut while it was being saved), the next Apply or CVE fix saved over it without a
  word, and Undo did part of its work without saying why. Bastion now checks the record
  before it asks you to type YES. It moves a damaged record aside (kept for support) and
  tells you; if it cannot, it stops and says that nothing was changed. Undo and CVE revert
  stop before changing anything and tell you what to do instead.
- **Apply stopped part way.** Bastion now saves the undo record after each part of Apply
  that changes services, firewall, DNS or Remote Desktop, so if Apply is interrupted, Undo
  still knows what was already changed.
- **Undo records from another Windows account.** The undo record now stores the name of the
  Windows account that ran Apply (for example `PC-NAME\Sam`) and nothing else about you.
  When the DNS or Remote Desktop settings were saved by another account, Undo names that
  account and says what to do; the rest of Undo still runs. When the record is simply
  damaged, Bastion says that instead. Known CVE fixes and CVE revert change nothing in that
  case and say why.
- **A failed undo save** is now listed in the Apply summary, with what it means and what to
  do, instead of a technical line in the log.
- **One network adapter listed twice** in the saved DNS settings after an Apply with an
  older record. Fixed.
- **Older data folders.** If Bastion keeps its data directly in `C:\Temp` (the layout used by
  older versions), writing a log line could loop hundreds of times, slowing Bastion down and
  filling the log. Fixed.
- **Typing YES.** Prompts that guard a big change say "Type YES (all caps)", but `yes` in
  lower case was also accepted. Now only `YES` confirms. `NO` or `N` still cancels.
- **Getting Bastion straight from GitHub** (`git clone`, or **Code > Download ZIP**) no
  longer stops at startup with "Bastion source integrity check failed". The cause was
  Windows and Linux line endings, not a change to the code. The official release zip was not
  affected.
- **The release zip** now uses standard folder separators, so it extracts correctly with any
  zip tool, not only Windows Explorer.
- **Damaged or incomplete Bastion files.** Bastion now says in plain words that it stopped
  before changing anything, and shows the three steps to fix it, including where to download
  a fresh copy. The technical details are still shown below for support.

### Changed
- **Print Spooler and Undo:** Undo restores Print Spooler to its recorded start type instead
  of always turning it on (see "Who should check what").
- Bastion restricts its data folder to SYSTEM and Administrators once per session instead of
  on every log line, so long runs are faster. If the folder is deleted while Bastion runs,
  Bastion restricts it again when it creates it anew.
- Every change to Bastion is now checked by automated tests on Windows PowerShell 5.1 and
  PowerShell 7, and by a code checker. The tests that drive Apply and Undo run only on
  throwaway GitHub machines, never on a real PC.
- The release build now checks every file against its integrity hash and test-loads the
  exact files that go into the zip before the zip is created.
- This changelog is new and is included in the release zip.

### A note about 16.0
The 16.0 zip first published on 23 September 2026 was replaced on 27 September 2026 with a
corrected build, still named 16.0. The corrected build added: LAN firewall posture
(including SMB Direct), an Office Click-to-Run reminder, SMBv3 compression off, RDP Network
Level Authentication, "finish it yourself" banners, Windows-protected (DPAPI) undo data for
known CVE fixes, a locked-down Bastion data folder, and faster scans. If you downloaded 16.0
between 23 and 27 September 2026, you have the earlier build; 16.0.2 includes everything.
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
