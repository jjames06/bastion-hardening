# Changelog

Every version of Bastion that is published, and what changed in it, in plain language.
The newest version is at the top.

From 16.0.2 on, every change that ships gets a new version number and an entry here.
A published release zip is never replaced. The version you see in the Bastion banner
always matches the zip name and this file.

## 16.0.3 - 2026-12-19

**What this means for your PC:** 16.0.3 does not harden anything new. It fixes how Undo puts
back DNS on a connection that got its DNS servers automatically from your network, tidies up
after the known CVE fixes are reversed, makes the Recovery LAN screen work on Windows in other
languages, and makes one error message plainer. Installing 16.0.3 changes no Windows setting.
Updating is recommended, especially if you use Undo after a DNS Apply.

### Fixed
- **Undo now puts automatic DNS back as automatic.** Before 16.0.3, if your connection got its
  DNS servers automatically from your network (most home networks work this way), Apply saved
  the servers your network handed out as if you had typed them in yourself. Undo then set those
  servers by hand, so the connection no longer followed your network's DNS. If your network
  handed out a server Bastion knows as an encrypted DNS server (for example Google's 8.8.8.8),
  Undo also turned encrypted DNS on for it with no fallback to plain DNS, which you never chose.
  Bastion now tells servers you set yourself from servers the network hands out, and Undo sets
  an automatic connection back to automatic. If you had turned encrypted DNS on for that
  connection yourself, that setting comes back too. We confirmed the old behaviour, and the
  fix, on Windows 11.
  This also works when the undo record was saved by an older version: if the servers it lists
  are exactly the ones your network hands out now, Undo sets the connection back to automatic.
  If you set IPv6 DNS servers yourself on that connection, Undo keeps the older behaviour (it
  puts back the IPv4 servers only), because setting a connection to automatic would also remove
  your IPv6 servers.
  **If you already ran Undo with an older version** and DNS on a connection now shows servers
  you did not type in, set it back to automatic: in Bastion choose Recovery (main menu **9**) >
  **3** Network > **3** (DNS to automatic), or in Windows Settings set **DNS server
  assignment** to **Automatic (DHCP)**.
- **Reversing the known CVE fixes now removes the empty registry keys those fixes created.**
  Some fixes create a Windows policy key that was not there before (for example the Point and
  Print key). Before 16.0.3, reversing the fix removed the values but left the empty key. An
  empty key changes nothing in Windows, but it should not stay behind. Bastion now removes such
  a key only when Bastion's own fix created it and it is empty again. A key that was there
  before, or that now holds anything else, is kept. Keys above it in the registry are kept.
- **The LAN firewall groups are found on Windows in other languages.** Turning Network
  Discovery, mDNS or File and Printer Sharing on or off in Recovery (main menu **9** > **3**
  Network) used to stop with "no firewall group named ..." on Windows that is not in English,
  because Windows names these groups in its own language. For the same reason, Apply's firewall
  section did not lock these groups there, and Undo and the security audit did not see them.
  Bastion now also finds them by Windows' own group id, which is the same in every language, in
  Dry Run, Apply, Undo, the audit and Recovery alike. Recovery still turns on only the rules
  Windows itself turns on by default. The remote access groups (Remote Desktop, Remote
  Assistance, Windows Remote Management) are still looked up by their English name only; see
  "Good to know".
- **A plainer stop message for the data folder.** When Windows will not let Bastion set its
  data folder aside at startup, the message no longer shows Windows' own technical error text.
  It says in plain words what happened and that nothing was changed.

### Good to know
- **Undo keeps encrypted DNS on (Windows 11).** This is how 16.0.2 already worked; these notes
  now say it. On Windows 11, when Undo puts back DNS servers you had set yourself, and Bastion
  knows them as encrypted DNS servers (Quad9, Cloudflare, Google or OpenDNS, or one already in
  Windows' own list), Undo turns DNS over HTTPS on for them, even if it was off before Apply.
  It also turns **Fallback to plaintext** off, so Windows never sends those lookups
  unencrypted. If you had set encrypted DNS with fallback on yourself before Apply, that
  connection's setting comes back, but Windows' own list of encrypted DNS servers still has
  fallback off for that server. We do this because encrypted DNS stops other people on the
  network from reading or changing the names your PC looks up. Undo does not add encrypted DNS
  for a DNS server Bastion does not know (for example your router's own address), or for a
  connection that got its DNS servers automatically from the network. Windows 10 does not use
  encrypted DNS for your network connections, so this does not affect it.
- **If websites stop loading after Undo** on Windows 11, on a workplace, school, hotel or other
  public network: some of these networks block encrypted DNS, and with fallback off, websites
  will not open by name. Turn **Fallback to plaintext** on for that connection in Windows
  Settings (we tested on Windows 11 that allowing fallback on the connection makes websites load
  again, even though Windows' own list keeps fallback off), set DNS over HTTPS to **Off**, or set DNS back to automatic in Recovery (main
  menu 9 > 3 Network > 3). The steps are in the Recovery cookbook
  (`docs/wiki/Recovery-cookbook.md`), under "If websites stop loading after Undo".
- **Windows in other languages: remote access groups.** On Windows that is not in English,
  Recovery's remote access screen can show the Remote Desktop, Remote Assistance and Windows
  Remote Management firewall groups as not present, and cannot lock them from there. We have not
  yet checked their group ids on a real Windows, so 16.0.3 does not change this. To check them,
  open Windows Security > Firewall & network protection > Allow an app through firewall.
- **What Bastion trusts.** Recovery's LAN screen turns on only the firewall rules Windows' own
  list of default rules turns on. If an administrator changed that list, Bastion trusts the
  changed list: an administrator already controls the whole PC. This is now written down in
  `docs/KNOWN-ISSUES.md`.

### Tests
- New checks lock each fix above: automatic DNS is recorded and restored as automatic (and the
  owner's own encrypted DNS setting comes back), an empty key Bastion's CVE fix created is
  removed and every other key is kept, LAN groups are found by group id on Windows in another
  language (and Dry Run, Apply, Undo and the audit all look them up the same way), a record from
  an older version that lists the network's own servers is restored as automatic, IPv6 servers
  you set yourself are never reset, and the data folder message has no Windows error text. New known bad patches prove
  these checks fail if that changes.
- The check that CVE fixes change the registry only through Bastion's recorded helpers now also
  finds changes made with reg.exe or with .NET registry calls.
- The known bad patch check no longer counts a patch as caught when tests fail only because a
  test file's setup crashed; that now counts as broken. Its time limit on CI is now 90 minutes.
- Line endings for the documents (`*.md`, `LICENSE`, `NOTICE`) are now fixed, so every way of
  getting the source gives the same files.
- New checks lock the encrypted DNS behaviour of Undo: Undo turns encrypted DNS on, with no
  fallback to plain DNS, for a known server you set yourself, and adds none for a server
  Bastion does not know or for automatic DNS.
- The release check refuses to build while this file still has an "Unreleased" section, or
  when its first entry is not the version being released.

## 16.0.2 - 2026-12-14

**What this means for your PC:** 16.0.2 does not harden anything new. It changes how Apply
records your settings from before Bastion changed them (the undo record), how Undo puts
them back, and where Bastion keeps its files. Installing 16.0.2 changes no Windows setting.
Bastion now keeps its files in `C:\ProgramData\Bastion`, a folder only administrators can
open. The first time it starts, it copies your saved choices and undo records there from
the older folder (usually `C:\Temp\Bastion`), one file at a time, and only files that it
can confirm no other Windows account could have changed. A file that fails that check is
left where it was and not used, and Bastion tells you on screen, also when none of the files
in that older folder pass: for saved choices that means Bastion starts with its default
choices, and for an undo record it means Undo cannot reverse that older Apply (System Restore
still can; or run Apply again so Bastion starts a new undo record it can trust). Updating is safe and recommended,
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
  Spooler back the way Bastion recorded it before Apply. If the record lists Print Spooler
  but not how it was set, Undo sets it to Manual (Windows ships it Automatic) and tells you
  printing may not start by itself after a restart, and how to set it back to Automatic in
  Services. If the record does not list Print Spooler at all, Undo leaves it as it is and
  tells you how to turn printing back on (Recovery, main menu 9 > 2 Services > Print Spooler).
- **You used Apply with 16.0 or 16.0.1 before:** those versions did not mark their undo
  record as used after Undo, so the first time 16.0.2 finds one (or a CVE undo record) it
  asks you what to do with it, once per Apply, before the YES prompt:
  - **N, keep it** (recommended if you are not sure): Undo can still turn back on what that
    version turned off. If you already ran Undo with that version, a later Undo may also
    reverse changes you made yourself since then; Undo shows you its list first.
  - **Y, set it aside:** Undo will no longer turn back on what that version turned off; only
    System Restore can. Choose Y only if you are sure you already ran Undo. The file is kept
    for support.
  Nothing is renamed until you type YES for Apply; if you cancel, everything stays as it was.
- **Undo records from 16.0 keep working.** Firewall groups saved by 16.0 or 16.0.1 do not say
  which of their rules were on before Apply, so Undo turns on only the rules Windows itself
  turns on by default, never the whole group (for Network Discovery that is 12 of its 27
  incoming rules, almost all for private networks), and says how many it left off. 16.0
  turned on every rule in the group, including ones Windows keeps off. If Bastion cannot read
  Windows' own list of default rules, it turns none of them on, keeps them in the record for
  a later Undo, and tells you where to turn network discovery on yourself (Settings > Network
  and internet > Advanced network settings > Advanced sharing settings). The exception is remote access and file sharing (Remote
  Desktop, Windows Remote Management, Remote Assistance, File and Printer Sharing): Undo
  leaves those off and tells you how to turn them on yourself (see Security). Records from
  16.0 also do not hold the firewall profile settings, so Undo turns Windows Firewall on for
  every network type and leaves incoming connections blocked by default; Undo says so.
  Records made by 16.0.2 are exact.
- **You set up the daily Defender health check** (Recovery, main menu 9 > 6 > Defender > 5,
  option 4) with an older version: it runs as SYSTEM (full control of the PC) from a script
  in the old folder, which another account may be able to change. The first time 16.0.2
  starts, it explains this and asks you to type a capital Y or N. **Y** (recommended) puts a
  locked copy of the script in `C:\ProgramData\Bastion`, checks it, and points the task
  there. **N** turns the old task off; install it again any time from Recovery (main menu 9 >
  6 > Defender > 5, option 4). If the move cannot be checked, or no answer is given, Bastion turns the
  task off rather than leave it pointing at the old folder.

### Security
- **Bastion's data folder moved to `C:\ProgramData\Bastion`.** Bastion creates it with only
  SYSTEM and Administrators allowed, set at the moment it is created, and before each use it
  checks the folder and every folder above it: no links (junctions or symbolic links),
  owned by Administrators or SYSTEM, and nobody else can rename or change it. If a folder
  with that name is already there and fails the check, Bastion never uses it: it renames it
  to `Bastion.untrusted-<date>` (kept for support), makes a new one and tells you. If it
  cannot, Bastion stops before changing anything and says what to do. Before, Bastion used
  `C:\Temp\Bastion`, which another Windows account could create first.
- **Undo records are much harder to plant.** Before it uses an undo record, a CVE undo record
  or your saved choices, Bastion opens the file once and checks, through that same open
  file, that Administrators, SYSTEM or TrustedInstaller owns it, that no other account can
  change it, and that no other program has it open for writing. If not, Bastion does not use
  it and tells you: Undo and the CVE revert stop and change nothing, Apply moves the file
  aside and starts a new record, and the file is kept for support. Every value in a record
  is also checked before use (firewall settings, service and firewall group names from
  Bastion's own lists, DNS addresses, Remote Desktop), and anything invalid is skipped with a
  warning. Bastion writes each record to a new file that is locked from the moment it
  exists, then swaps it in.
- **We never lower your security.** Undo, Recovery and the CVE revert put your own settings
  back, but never below what Windows itself ships with, and they no longer ask you to choose
  a weaker setting. If you want one, you change it yourself in Windows; Bastion tells you
  where and why it did not do it for you.
  - **Windows Firewall stays on** for every network type after Undo, and incoming
    connections stay blocked by default even if the record says they were allowed. Your
    outgoing setting and your own firewall rules are put back as recorded. (This replaces
    the "type OFF" question in earlier 16.0.2 builds.)
  - **Remote Desktop stays off.** Undo and Recovery never turn Remote Desktop on or start its
    service; Remote Desktop Services is set back no higher than Manual. If Remote Desktop was
    on before Apply, Bastion says so; to use it again, turn it on in Settings > System >
    Remote Desktop, and give access only to accounts you trust.
    The old helper that could switch Remote Desktop on is removed from Bastion, the help
    text and guides now say the same, and a test fails if anything in Bastion writes the
    setting that allows Remote Desktop.
  - **Remote access rules stay off.** Undo never turns on the firewall rules for Remote
    Desktop, Windows Remote Management, Remote Assistance or File and Printer Sharing, and
    says how to turn each on yourself. Recovery's Remote access screens (main menu 9 > 3 > 1)
    no longer turn them on either: for Remote Desktop and Remote Assistance they explain the
    risk and open Windows' own setting (Settings > System > Remote Desktop, or System
    Properties > Remote), so Windows turns on only what it needs. Windows Remote Management
    has no Settings page, so Bastion shows the administrator's step (`winrm quickconfig`) and
    does not turn it on. Locking all three is still one choice.
  - **Risky CVE settings stay secure.** The CVE revert (Recovery hub 7) never puts back
    AlwaysInstallElevated, WDigest password caching, Remote Desktop without Network Level
    Authentication, or the two Point and Print settings that let anyone install printer
    drivers. It leaves the secure setting (removing the value only where Microsoft documents
    that "not set" is secure) and says what it kept and why. CVE undo records written by 16.0 (in
    plain text) are never merged into a new protected record; they are set aside.
  - **Services** with no recorded start type go back to Manual, never Automatic. Windows
    ships file sharing (Server) and Print Spooler Automatic, so after such an Undo they may
    not start by themselves after a restart; Undo says so and how to set them back to
    Automatic in Services. Remote Registry always ends Disabled, as Windows ships it, even
    when the record says it was Manual or Automatic, and Undo says how to turn it on if you
    need it. Remote Desktop Services is never set to Automatic.
- **The old Defender health task** (see "Who should check what") is never left running as
  SYSTEM from a folder another account may be able to change.
- **Older files are copied one by one.** Your files from the older folder are not trusted
  because of where they are: each file is checked on its own and copied into a new locked
  file. The Follina backup (`ms-msdt-follina-backup.reg`) is restored only from a fresh,
  locked copy that Bastion makes in its own folder right before it uses it.
- **One Bastion window at a time.** If Bastion is already open on the PC (even for another
  signed-in user), a second window says so plainly and does not start, so two windows can
  never change settings or records at the same time. The lock is a file in Bastion's
  admin-only folder, so a standard account cannot block Bastion by holding the lock first. If
  another account holds the name older versions used for this lock, Bastion says so and
  carries on (tested with a real standard account; an earlier 16.0.2 build still stopped
  there). If the lock is really
  held, sign out the other accounts on the PC (or restart it) and start Bastion again. A
  standard account cannot take the lock first, but before Bastion's first start it can still
  make a `C:\ProgramData\Bastion` folder of its own and keep a file in it open. Bastion then
  does not trust or use that folder, stops before changing anything, and says what to do:
  sign out the other accounts (or restart the PC), delete that folder, and start Bastion
  again.
- **An unsafe data folder is moved aside in one step.** Bastion renames it with a single
  Windows rename, so nothing in it is copied or changed. If Windows will not allow the
  rename (for example a file in it is open), Bastion changes nothing and tells you: sign out
  every other account (or restart), sign in as an administrator, delete
  `C:\ProgramData\Bastion`, then start Bastion again. A folder another account creates in the
  moment between Bastion's check and Bastion creating it is caught and moved aside on the same
  start.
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
- **Install folders.** A custom install location can no longer be inside `C:\Users\Public`,
  go through a link (junction or symbolic link), be an existing folder that another account
  owns or can change, or sit inside a folder another account could rename or replace.
  Bastion names the folder, suggests one it would accept (for example `D:\BastionApps`) or
  the app's default location, and gives you steps if programs are already installed in an
  unsafe folder. A new install folder Bastion creates is locked from the moment it is
  created: administrators can change it, everyone can read and run what is in it, like
  Program Files. On a second drive (for example `D:`) whose top level every user may change,
  Bastion can still create its own folder there, because they cannot rename or change the
  folder Bastion made. A saved folder that fails these checks is not used: Bastion says so
  when it starts, and that app uses its default location.
- Undo records that hold your DNS, Remote Desktop and CVE settings stay protected by Windows
  (DPAPI) for the account that ran Apply. When Bastion cannot read a record, it never
  replaces it with a weaker copy.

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
  so you can try again. For records made by 16.0 and 16.0.1, Bastion asks you (see "Who
  should check what"). Only a capital N or Y is accepted; anything else asks again, and
  nothing changes until you answer.
- **Apply's screen.** The line "DNS/DoH were applied during this run" appeared even when no
  network adapter was changed (for example with no network connected). It now appears only
  when Bastion really changed an adapter's DNS. A stray "True" no longer appears after the
  DNS and Remote Desktop steps.
- **Recovery's LAN screen turns on only what Windows turns on.** In Recovery > 3 > 2 (LAN /
  discovery), turning a group on, or all three, turned on every incoming rule of File and
  Printer Sharing, Network Discovery and mDNS, including rules Windows keeps off. It now turns
  on only the rules Windows itself turns on by default (for Network Discovery, 12 of its 27,
  almost all for private networks) and says how many it left off. Windows turns none of the
  File and Printer Sharing rules on by default, so Bastion leaves them off and tells you where
  Windows turns sharing on for private networks. If Bastion cannot read Windows' own list of
  default rules, it turns nothing on and says so. If Windows has no group by that name (for
  example Windows in another language), Bastion says so in plain words and changes nothing.
- **Firewall profiles after Undo.** Apply turns Windows Firewall on for every network type
  and blocks incoming connections by default, but Undo never put those settings back. Apply
  now records them and Undo restores them, never turning the firewall off or allowing
  incoming connections by default (see Security).
- **Undo now tells you what it did.** Undo used to say "Undo finished" even when parts of it
  failed. It now checks every service, firewall rule, DNS and Remote Desktop step, ends with
  "restored N, could not restore M", and lists each item it could not restore with what to
  do. With no undo record, Undo says there is nothing to undo, asks nothing and changes
  nothing.
- **Undo of known CVE fixes (main menu C).** Each fix run replaced the whole CVE undo
  record, so fixes from an earlier run dropped out of it, and running the same fix again
  saved the value Bastion had set as the "original". CVE undo now keeps every earlier
  record and the first value it saw for each setting, says how many fixes it reverted, and
  sets its record aside after a revert like Undo does. Each fix now saves its undo record
  before it changes a setting, the same way Apply does; if that save fails, Bastion skips that
  fix and says so.
- **Follina workaround.** Bastion removes `ms-msdt` only after Windows confirms the backup
  export worked and a new backup file is there. Otherwise it changes nothing and says so.
- **Firewall rules after Undo.** Undo turned on every incoming rule in a group, including
  rules that were already off before you ever ran Bastion. Bastion now records each rule it
  turns off and Undo turns back on only those.
- **A damaged undo record.** If the undo record could not be read (for example after a
  power cut while it was being saved), the next Apply or CVE fix saved over it without a
  word, and Undo did part of its work without saying why. Bastion now checks the record
  before it asks you to type YES. It moves a damaged record aside (kept for support) and
  tells you; if it cannot, it stops and says that nothing was changed. Undo and CVE revert
  stop before changing anything and tell you what to do instead.
- **Apply saves as it goes, and stops a part it cannot record.** Bastion saves what
  services, firewall, DNS and Remote Desktop were like before it changes each of them, so if
  Apply is interrupted (Ctrl+C, a crash or a power cut), Undo still knows how to put back
  what was already changed. If that save does not work, Bastion does not change that part,
  tells you in plain words what happened and what to do (restart the PC and run Apply
  again), and lists it in the Apply summary.
- **Undo stopped part way.** Each part Undo restores is taken out of the undo record, and
  only what is left is kept, even if Undo is interrupted. Running Undo again restores the
  rest and does not set again what you changed in between.
- **A save cut off by a crash or power cut.** If Bastion was stopped in the middle of
  swapping in a new record, the record could be missing. At the next start Bastion now puts
  back the last complete copy, if it passes the same checks, and tells you.
- **Undo and firewall rules that are gone.** If Windows no longer has a firewall rule
  Bastion recorded (for example an update or an uninstall removed it), there is nothing to
  turn back on: Undo now lists it once and takes it out of the undo record, instead of
  saying "could not restore" every time. A group whose rules Bastion cannot read is listed
  with the reason and kept, so you can try again.
- **Restoring DNS from Recovery** (main menu 9 > Network > 4) now takes the restored DNS
  out of the undo record, as Undo does, so a later Undo does not set those old servers again.
- **Saving records safely.** The undo record, the CVE undo record and your Bastion choices
  are now written to a new file first and swapped in only when complete. If saving fails
  (for example the disk is full), the earlier file stays as it was and Bastion says so.
- **Known CVE fixes revert.** A setting Windows refused to remove was counted as reverted.
  It is now listed as not reverted and kept in the record.
- **Undo records from another Windows account.** The undo record now stores the name of the
  Windows account that ran Apply (for example `PC-NAME\Sam`) and nothing else about you.
  DNS and Remote Desktop each keep their own account, so when one of them was saved by
  another account, Undo names the right account and says what to do; the rest of Undo still
  runs. When the record is simply damaged, Bastion says that instead. Known CVE fixes and CVE
  revert change nothing in that case and say why.
- A message that comes up more than once in the Apply summary is shown once, with how many
  times it happened.
- **One network adapter listed twice** in the saved DNS settings after an Apply with an
  older record. Fixed.
- **Older data folders.** If Bastion kept its data directly in `C:\Temp` (the layout used by
  older versions), writing a log line could loop hundreds of times, slowing Bastion down and
  filling the log. Fixed (and Bastion no longer uses that folder, see Security).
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
  a fresh copy. The technical details are still shown below for support, and they no longer
  mention developer steps.
- **Plain error messages.** When Windows refuses Bastion access to its own data folder, or a
  restore point cannot be created, or a saved record is damaged, Bastion now says in plain
  words what happened, the most likely cause (for example the folder's permissions, or System
  Protection turned off) and what to do. The raw Windows error text goes to the Bastion log
  only. If the undo record cannot be saved during Apply, that message now appears once, not
  once for each part of Apply.
- **Messages that say what really happened.** Dry Run no longer says it would change DNS when
  no network adapter is eligible, and no longer marks Remote Desktop "Already OK" while it is
  on. Apply now checks Remote Desktop Services after its change and reports what Windows
  shows (it can be started again by Windows; Remote Desktop itself stays off). Undo's list
  before YES, and its result lines, now show the setting Undo really keeps when it keeps one
  stronger than the record (Remote Registry stays Disabled; a firewall profile that was off is
  "kept stronger", not "restored"). The CVE revert counts a setting it kept secure as "kept
  secure", not "reverted".

### Changed
- **Print Spooler and Undo:** Undo restores Print Spooler to its recorded start type instead
  of always turning it on (see "Who should check what").
- Bastion checks its data folder in full once per session and before each record it reads
  or writes, instead of on every log line, so long runs are faster. If the folder is
  deleted while Bastion runs, Bastion creates it again, locked from the start.
- Every change to Bastion is now checked by automated tests on Windows PowerShell 5.1 and
  PowerShell 7, and by a code checker. The tests that drive Apply and Undo run only on
  throwaway GitHub machines, never on a real PC. New tests also run Bastion's real
  permission checks on real folders, so a mistake in them cannot hide behind test stand-ins.
- The release build now checks every file against its integrity hash and test-loads the
  exact files that go into the zip before the zip is created. The zip is built the same way
  every time (same file order and file dates); the bytes are identical only when it is built
  with Windows PowerShell 5.1, which the release build uses (PowerShell 7 compresses
  differently, with the same files inside). The release build accepts only a plain version
  tag such as `v16.0.2` that matches Bastion's version exactly. An automated build from the
  version tag
  puts it, with a `SHA256SUMS.txt` file to check your download, on a draft release that we
  review before we publish it.
- This changelog is new and is included in the release zip.

### A note about 16.0
The 16.0 zip first published on 23 September 2026 was replaced on 27 September 2026 with a
corrected build, still named 16.0. The corrected build added: LAN firewall posture
(including SMB Direct), an Office Click-to-Run reminder, SMBv3 compression off, RDP Network
Level Authentication, "finish it yourself" banners, Windows-protected (DPAPI) undo data for
known CVE fixes, a locked-down Bastion data folder, and faster scans. If you downloaded 16.0
between 23 and 27 September 2026, you have the earlier build; 16.0.2 includes everything.
Replacing a published zip without a new version number should not have happened. Our release
rules now forbid it, and GitHub now locks every Bastion release we publish from 16.0.2 on, so
its files cannot be changed: every change ships as a new version with its own changelog entry.

## 16.0 - 2026-09-23

- Known CVE checks: main menu **C** scans this PC against a catalogue of known Windows 10/11
  issues and, where a reliable fix exists, fixes them after you confirm (Recovery hub **7**
  to undo).
- Defender update health checks.
- See the 16.0 notes above for the corrected build of 27 September 2026.

## Earlier versions

Versions 15.8 to 15.9.8 are summarised in the version history at the top of
`Bastion-Hardening.ps1` and in [SECURITY.md](SECURITY.md).
