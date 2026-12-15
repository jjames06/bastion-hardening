# Bastion 16.0.2 manual test checklist

This is the hands-on check of 16.0.2 before release. It is for the Bastion team, not for
customers, so it is not in the release zip. The automated tests already cover the undo logic
with fake Windows objects on throwaway GitHub machines. This checklist proves the same thing on
a real Windows PC:

- Apply twice, then Undo, and the PC is back to how it was before the first Apply, except
  that Undo never leaves the PC less protected than Windows does by default: Remote Desktop
  and the remote-access firewall rules stay off, and Windows Firewall stays on.
- Change something yourself, Apply, Undo again, and the PC is back to how it was before the
  **second** cycle. Your own change is not undone.
- The old Defender health task, the CVE revert, and the firewall rule above ("we never lower
  security") behave as the changelog says.

Follow the steps in order. Each step says what you should see. Text in quotes marked **should
look like** comes from Bastion: the exact words or numbers may differ a little, but the meaning
must be the same. If you see something different, stop, write down what you saw (a photo of the
screen is fine) and carry on only if the step says you can.

## How you will know Undo put everything back

Step 5 gives you two commands. `Save-TestState <name>` saves what Bastion can change (service
start types, the incoming firewall rules of the groups Bastion locks, the firewall on/off and
default settings, each network adapter's DNS servers, and whether Remote Desktop is allowed)
into five small files in `C:\BastionTest\<name>`. `Compare-TestState <a> <b>` compares two saves
and prints one line per file: `same`, or how many lines differ and which.

You save before Apply and again after Undo, then compare. Every file must say `same`, with only
these planned exceptions, which each step names again:

- Remote Desktop stays **off** after Undo, even if it was on before (`rdp.csv`).
- Firewall rules for Remote Desktop, Remote Assistance, Windows Remote Management and File and
  Printer Sharing stay **off** after Undo, even if they were on before (`firewall.csv`).
- Remote Registry ends **Disabled**, the way Windows ships it (`services.csv`).

Anything else that differs is a finding: write it down and do not release until it is
explained.

## Before you start

- **Use a PC you can afford to reset.** Apply really changes Windows. A spare PC, or a PC whose
  files are backed up, is best. Do not use a PC someone else depends on today.
- **Use Windows 10 or 11 Pro, in English.** Step 6 turns Remote Desktop on, which Home editions
  cannot do. The firewall commands below use the English group names.
- **Sit at the PC itself.** Apply turns off Remote Desktop on purpose. If you reach this PC
  through Remote Desktop, you will lose the connection.
- **Sign in with one Windows account and stay on it** for the whole test. Bastion protects its
  undo record so only the account that ran Apply can read it.
- You need: the release zip `bastion-hardening-v16.0.2.zip`, about an hour and a half, and a
  notes file (see "Recording results" at the end). Part G also needs the 16.0 zip; step 33 says
  where to get it.
- Every PowerShell command below is typed into **Windows PowerShell opened as administrator**
  (press Start, type `powershell`, right-click **Windows PowerShell**, choose **Run as
  administrator**). Keep that window open for the whole test. If you close it, paste the block
  from step 5 again before you use `Save-TestState` or `Compare-TestState`.
- **Where Bastion keeps its files:** from 16.0.2, `C:\ProgramData\Bastion` (only SYSTEM and
  Administrators can open it). Older versions used `C:\Temp\Bastion`.

## Part A: get a clean copy

1. **Make a test folder.** In the administrator PowerShell window, run:

   ```powershell
   New-Item -ItemType Directory -Path C:\BastionTest -Force | Out-Null
   Set-Location C:\BastionTest
   ```

   Expected: no output, and the prompt now ends in `C:\BastionTest>`.

2. **Check the zip is the one you mean to test.** Copy `bastion-hardening-v16.0.2.zip` into
   `C:\BastionTest`, then run:

   ```powershell
   Get-FileHash .\bastion-hardening-v16.0.2.zip -Algorithm SHA256
   ```

   Expected: the long `Hash` value is exactly the SHA256 given with the zip you were sent (the
   release pull request, or `SHA256SUMS.txt` once the release is published). Record it in your
   notes.

3. **Extract the zip (fresh extract).** In File Explorer, right-click the zip, choose
   **Extract All...**, set the folder to `C:\BastionTest`, and click **Extract**.

   Expected: a folder `C:\BastionTest\bastion-hardening-v16.0.2` that contains
   `Bastion-Hardening.bat`, `Bastion-Hardening.ps1`, `CHANGELOG.md` and a `src` folder.

4. **Make a spare copy for Part F.** Run:

   ```powershell
   Copy-Item .\bastion-hardening-v16.0.2 .\spare-copy -Recurse
   ```

   Expected: a second folder `C:\BastionTest\spare-copy` with the same files.

## Part B: set up the PC so Undo is really tested

5. **Load the two test commands.** Copy this whole block into the administrator PowerShell
   window and press Enter. It only defines two commands; it changes nothing.

   The commands save and compare only what Bastion's Firewall, HighRiskServices, DNS and
   RdpHostLock sections touch. Other services change on their own (Windows updates, and
   per-user services with names like `CDPUserSvc_1a2b3`), and comparing them would show
   differences that are not Bastion's.

   ```powershell
   $BastionServices = "LanmanServer","CDPSvc","SSDPSRV","upnphost","Spooler","bowser","RemoteRegistry","SharedAccess","Fax","TermService"
   $BastionGroups = "File and Printer Sharing","File and Printer Sharing over SMBDirect","Network Discovery","Remote Assistance","Remote Desktop","Windows Remote Management","mDNS"
   function Save-TestState([string]$Name) {
       $d = Join-Path C:\BastionTest $Name
       New-Item -ItemType Directory -Path $d -Force | Out-Null
       $(foreach ($s in $BastionServices) {
           $svc = Get-Service -Name $s -ErrorAction SilentlyContinue
           if ($svc) { [PSCustomObject]@{ Name = $s; StartType = [string]$svc.StartType } }
       }) | Export-Csv (Join-Path $d services.csv) -NoTypeInformation
       $(foreach ($g in $BastionGroups) {
           Get-NetFirewallRule -DisplayGroup $g -Direction Inbound -ErrorAction SilentlyContinue
       }) | Sort-Object Name | Select-Object Name, DisplayName, DisplayGroup, @{ n = "Enabled"; e = { [string]$_.Enabled } } |
           Export-Csv (Join-Path $d firewall.csv) -NoTypeInformation
       Get-NetFirewallProfile | Sort-Object Name |
           Select-Object Name, @{ n = "Enabled"; e = { [string]$_.Enabled } }, @{ n = "In"; e = { [string]$_.DefaultInboundAction } }, @{ n = "Out"; e = { [string]$_.DefaultOutboundAction } } |
           Export-Csv (Join-Path $d profiles.csv) -NoTypeInformation
       Get-DnsClientServerAddress -AddressFamily IPv4, IPv6 | Sort-Object InterfaceAlias, AddressFamily |
           Select-Object InterfaceAlias, AddressFamily, @{ n = "Servers"; e = { $_.ServerAddresses -join "," } } |
           Export-Csv (Join-Path $d dns.csv) -NoTypeInformation
       $ts = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
       [PSCustomObject]@{ fDenyTSConnections = $ts.fDenyTSConnections } |
           Export-Csv (Join-Path $d rdp.csv) -NoTypeInformation
       "Saved $Name"
   }
   function Compare-TestState([string]$A, [string]$B) {
       foreach ($f in "services.csv", "firewall.csv", "profiles.csv", "dns.csv", "rdp.csv") {
           $x = @(Import-Csv (Join-Path C:\BastionTest\$A $f) | ForEach-Object { $_.PSObject.Properties.Value -join " | " })
           $y = @(Import-Csv (Join-Path C:\BastionTest\$B $f) | ForEach-Object { $_.PSObject.Properties.Value -join " | " })
           $diff = Compare-Object $x $y
           if ($diff) { "${f}: $(@($diff).Count) line(s) differ"; $diff | Format-Table -AutoSize | Out-String -Width 220 }
           else { "${f}: same" }
       }
   }
   ```

   Expected: no output.

6. **Turn Remote Desktop on.** Press Start, open **Settings > System > Remote Desktop**, and set
   **Remote Desktop** to **On** (confirm when asked).

   Expected: the switch shows **On**. This checks that Undo does **not** turn Remote Desktop
   back on (16.0.2 never does; it tells you how to turn it on yourself).

7. **Turn one Network Discovery rule on and another off.** In PowerShell run:

   ```powershell
   $nd = @(Get-NetFirewallRule -DisplayGroup "Network Discovery" -Direction Inbound | Sort-Object Name)
   $nd[0] | Enable-NetFirewallRule
   $nd[1] | Disable-NetFirewallRule
   $nd[0..1] | Select-Object Name, Enabled
   ```

   Expected: two lines, the first with `Enabled` `True`, the second with `False`. Write both
   names down. After Undo the first must be on again and the second must still be off (Bastion
   must not turn on a rule that was off before it ran).

8. **Turn Print Spooler off.** In PowerShell run:

   ```powershell
   Set-Service -Name Spooler -StartupType Disabled
   (Get-Service -Name Spooler).StartType
   ```

   Expected: one line, `Disabled`. Bastion's HighRiskServices section also turns Print Spooler
   off. Earlier versions turned it back **on** at Undo even when it was off before Apply; 16.0.2
   must leave it off.

9. **Save the starting point.** Run `Save-TestState before`.

   Expected: `Saved before`, and a folder `C:\BastionTest\before` with five `.csv` files.

## Part C: start Bastion and preview

10. **Start Bastion.** In File Explorer, open `C:\BastionTest\bastion-hardening-v16.0.2` and
   double-click `Bastion-Hardening.bat`. Click **Yes** when Windows asks for administrator
   permission.

   Expected: a black console window opens, shows the Bastion banner with **16.0.2**, and then the
   main menu with groups REVIEW, CONFIGURE, EXECUTE, MAINTAIN, SAFETY and SYSTEM. There is no red
   "Bastion stopped" message. The data folder shown is `C:\ProgramData\Bastion`. If this PC
   had an older Bastion, a line should look like "Bastion now keeps its records in
   C:\ProgramData\Bastion, a folder only administrators can change. It copied ... from the older
   folder C:\Temp\Bastion." Write it down.

11. **Only one Bastion window.** Leave that window open and double-click
   `Bastion-Hardening.bat` again (click **Yes**).

   Expected: the second window shows a line that should look like "Another Bastion window is
   already open on this PC (it may belong to another signed-in user). Bastion did not start
   here, ..." and "Press any key to exit...". It never shows the main menu. Press a key to
   close it. The first window still works.

12. **(Optional, needs a second Windows account that is a standard user.) A standard account
   cannot stop Bastion.** Exit Bastion with `0`. Sign in to the standard account with **Switch
   user** (do not sign out of the administrator account), open Windows PowerShell (not as
   administrator) and run:

   ```powershell
   $c = $false; $m = New-Object System.Threading.Mutex($true, "Global\OperationLockedIn.Bastion.SingleInstance", [ref]$c); "held: $c"; Start-Sleep -Seconds 300
   ```

   Expected: `held: True`. Within 5 minutes, switch back to the administrator account and start
   `Bastion-Hardening.bat`. Expected: Bastion shows the main menu (it does not stop), and a line
   should look like "A program running as another account has taken the name Bastion used, in
   earlier versions, to keep to one window. That cannot stop Bastion now ...". While that window
   is open, start `Bastion-Hardening.bat` a second time: it must still say "Another Bastion
   window is already open". Exit both, then close the standard account's PowerShell window.

13. **Choose only the sections Undo can reverse.** Press `4` and Enter (Hardening sections).
    Then: press `N` and Enter (all off); press `1` (Firewall), `2` (HighRiskServices), `6` (DNS)
    and `18` (RdpHostLock), each followed by Enter; then `C` and Enter to save.

    Expected: before you press `C`, exactly these four lines show `[X]`: Firewall,
    HighRiskServices, DNS (with a provider name after it, for example `-> Quad9`) and
    RdpHostLock. All others show `[ ]`. After `C`, you are back at the main menu (a line
    should look like "Sections saved."). Write down the DNS provider name.

    Why: sections such as OneDrive and LSA protection are not reversed by Undo (System Restore
    covers them), so they would make the "back to before" check fail for reasons that are not
    bugs.

14. **Dry Run.** Press `1` and Enter.

    Expected: a report that lists each of the four sections and what Apply would change, and a
    summary line with counts. The report says it is a preview. Remote Desktop is on (step 6),
    so the `[RDP triad (live)]` line must **not** say `Already OK`; it should look like "Remote
    Desktop is on or partly open now ...". If no network adapter is eligible for DNS (for
    example a virtual machine's adapter), the DNS line should look like "Skipped: Live adapters:
    none eligible (same as main menu D), so Apply would not change DNS", not "Would change".
    Press a key to return to the menu.

    Check it changed nothing: in PowerShell run `Save-TestState after-dryrun` and then
    `Compare-TestState before after-dryrun`. Expected: five lines that each end in `same`.

## Part D: Apply twice, then Undo

15. **Create a restore point.** Press `13` and Enter, and follow the prompts to create a named
    restore point (for example `Before Bastion 16.0.2 test`).

    Expected: a message that the restore point was created. Back at the main menu, the restore
    status line should look like "Restore status: recent point OK (...)". If Windows refuses
    (System Protection off), the red line should look like "Windows did not create the restore
    point. Nothing else was changed.", followed by the likely cause (System Protection off) and
    the steps to turn it on, with no raw Windows error text. Turn it on: press Start, type
    `sysdm.cpl`, open **System Protection**, select the system drive, **Configure**, **Turn on
    system protection**, then create the restore point again.

16. **First Apply.** Press `8` and Enter. Answer the prompts and type `YES` (capitals) when
   asked. (If Bastion first says "Bastion found an undo record from an older version", this PC
    still has a record from an earlier Bastion. This test needs a fresh record, so type `Y` and
    Enter, then carry on. Write it down.)

    Expected: a line for each of the four sections, ending in a SUMMARY with Applied, Already
    and Failed counts. Failed should be 0; if it is not, write down each line under
    "Failures". One line should look like "Captured DNS snapshot for 1 eligible adapter(s)
    (stored encrypted)", and, because DNS really changed, "DNS/DoH were applied during this
    run". No line shows only the word `True` (record a FAIL if one does). The Remote Desktop
    lock line should look like "Remote Desktop Services (TermService): stopped, start type
    Manual", or, if Windows started it again at once, "... start type Manual; Windows shows it
    running ... Remote Desktop itself stays off". Write down which one. When asked "Run
    security audit now (Y/N)?", answer `N`.

    Then, in PowerShell: `Save-TestState after-apply1` and
    `Compare-TestState before after-apply1`. Expected: `services.csv`, `firewall.csv`,
    `dns.csv` and `rdp.csv` each show some lines that differ (Bastion changed them);
    `profiles.csv` may show differences too. Write down the counts.

17. **Second Apply with another DNS provider.** In Bastion press `D` and Enter, pick a
    **different** provider from the one in step 13 (for example Cloudflare if you had Quad9),
    and go back to the main menu without pressing `A` in the DNS menu. Then press `8` and Enter
    again, answer the prompts the same way and type `YES`.

    Expected: most lines now say the setting is already in place; DNS is set to the new
    provider ("DNS/DoH were applied during this run" shows again, because the provider
    changed). Failed is 0. This is the case 16.0.2 fixes: earlier versions forgot your real
    settings here.

18. **The YES prompt refuses lower-case yes.** Press `9` and Enter (Recovery / fix), then `1`
    and Enter (Undo last Apply). At `Type YES to attempt Undo`, type `yes` (lower case) and
    press Enter.

    Expected: a red line that should look like "Invalid input. Type YES (all caps) to confirm,
    or NO to cancel." and the same prompt again. Type `NO` and press Enter. Expected: you are
    back at the Recovery menu and nothing was undone. (Optional check: `Save-TestState
    after-no` and `Compare-TestState after-apply1 after-no`: `services.csv`, `firewall.csv`,
    `profiles.csv` and `rdp.csv` end in `same`; only `dns.csv` differs, because of the provider
    change in step 17.)

19. **Undo.** Still in Recovery, press `1` and Enter, type `YES` (capitals) and press Enter.

    Expected: lines that should look like "Service LanmanServer start type restored to
    Automatic", "Firewall profile Public restored (...)", "[DNS] Restoring prior DNS from
    encrypted snapshot...", "[RDP host] Remote Desktop stays off; setting its service start
    type..." and "Remote Desktop kept off; Remote Desktop Services start type Manual", then a
    green line that should look like **"Undo
    finished: restored 25, could not restore 0."** (the first number depends on the PC; the
    second must be 0). There is **no** line saying Print Spooler was restored. A cyan line
    should look like "Note: Print Spooler (printing) is off, and this record did not say how it
    was before Apply, so Undo left it as it is." That is expected: it was off before Apply
    (step 8), so Bastion had nothing to record. Two more notes are expected: one that should
    look like "Remote Desktop was on before Apply. Bastion leaves it off ... Settings > System >
    Remote Desktop ... accounts you trust", and one that should look like "Bastion left these
    firewall rules off: Remote Desktop ..." with how to turn each on. Write down any other
    "Note:" line. There is no
    line saying the DNS or Remote Desktop settings could not be read. Press a key, then `0` and
    Enter to return to the main menu.

20. **Confirm the PC is back to before the FIRST Apply.** In PowerShell run:

    ```powershell
    Save-TestState after-undo
    Compare-TestState before after-undo
    ```

    Expected: three lines that end in `same`, and two that differ only as described:
    - `services.csv` same (every Bastion service has its start type from step 9, except that
      Remote Registry ends Disabled if step 9 showed it Manual or Automatic; Print Spooler
      is still Disabled, as you set it in step 8).
    - `profiles.csv` same (Windows Firewall on, and default inbound and outbound, as before).
    - `dns.csv` same (each network adapter has the DNS servers it had in step 9, not the
      provider from step 13 or step 17).
    - `firewall.csv` differs **only** in rules of the Remote Desktop, Windows Remote Management,
      Remote Assistance and File and Printer Sharing groups that were on before: they stay off.
      Every Network Discovery and mDNS rule is exactly as before (the rule you turned off in
      step 7 is still off). Any other difference is a FAIL.
    - `rdp.csv` differs: Remote Desktop is now **off** (`fDenyTSConnections` 1). That is the
      16.0.2 rule, not a bug. Remote Desktop Services (TermService) is Manual; it may still be
      running, because Windows (or a virtual machine's console) can start it by itself. That is
      fine: with `fDenyTSConnections` 1 nobody can sign in with Remote Desktop.

    If anything else differs, copy the whole output into your notes. That is a finding: do not
    release until it is explained.

21. **Flip the Windows Remote Desktop switch once and see what Windows turns on.** Bastion's
    note and its Recovery screen send you to this switch instead of turning Remote Desktop on
    themselves, so check that the switch alone is enough. In PowerShell run
    `Save-TestState before-switch`. Then press Start, open **Settings > System > Remote
    Desktop**, set **Remote Desktop** to **On** and confirm. In PowerShell run:

    ```powershell
    Save-TestState after-switch
    Compare-TestState before-switch after-switch
    Get-NetFirewallRule -DisplayGroup "Remote Desktop" -Direction Inbound | Select-Object DisplayName, Enabled
    (Get-Service -Name TermService).Status
    ```

    Expected:
    - `rdp.csv` differs: `fDenyTSConnections` went from 1 to 0 (Remote Desktop is allowed).
    - `firewall.csv` differs **only** in Remote Desktop rules that are now `True`. Write down
      which ones Windows turned on (the list printed below the compare). No Remote Assistance,
      Windows Remote Management, File and Printer Sharing or Network Discovery rule changed.
    - `services.csv`, `profiles.csv` and `dns.csv` say `same`.
    - The last line says `Running` (Windows started Remote Desktop Services by itself).

    Now set the switch back to **Off** and confirm, then run `Save-TestState after-switch-off`
    and `Compare-TestState before-switch after-switch-off`. Expected: `rdp.csv` says `same`.
    Write down what `firewall.csv` says: if Windows left any Remote Desktop rule on, turn them
    off with `Get-NetFirewallRule -DisplayGroup "Remote Desktop" | Disable-NetFirewallRule`
    (that is how Windows behaves, not a Bastion bug, but we want to know it).

22. **Undo with nothing left to undo.** In Bastion press `9`, then `1`.

    Expected: a line that should look like "There is nothing to undo: Bastion has no record of
    an Apply on this PC since the last Undo." and "Nothing was changed". Bastion does **not**
    ask for YES. Press a key and `0` to return to the main menu.

## Part E: change something, Apply, Undo again (second cycle)

This proves Undo brings back the state from before the **latest** Apply and does not undo a
change you made yourself after the first Undo.

23. **Make your own changes.** If you closed PowerShell since step 7, paste the block from
    step 5 and the first line of step 7 (`$nd = ...`) again. Make sure **Remote Desktop** is
    **Off** in **Settings > System > Remote Desktop**. Then in PowerShell run:

    ```powershell
    Set-Service -Name SSDPSRV -StartupType Disabled
    $nd[0] | Disable-NetFirewallRule
    $nic = Get-NetAdapter | Where-Object Status -eq "Up" | Sort-Object ifIndex | Select-Object -First 1
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 8.8.4.4
    $nic.Name
    Save-TestState before2
    Compare-TestState before before2
    ```

    Expected: the name of your network adapter (for example `Ethernet` or `Wi-Fi`; write it
    down), `Saved before2`, then `services.csv` (SSDPSRV, SSDP Discovery, which Windows ships
    as Manual), `firewall.csv` (the first rule
    from step 7), `dns.csv` (your adapter now shows `8.8.4.4`, a server you set by hand) and
    `rdp.csv` each show differences. That is your own change.

24. **Apply again.** In Bastion press `8` and Enter, answer the prompts and type `YES`.

    Expected: a SUMMARY with Failed 0.

25. **Undo again.** Press `9`, then `1`, type `YES`.

    Expected: a green line that should look like "Undo finished: restored N, could not restore
    0."

26. **Confirm the PC is back to before the SECOND Apply.** In PowerShell run:

    ```powershell
    Save-TestState after-undo2
    Compare-TestState before2 after-undo2
    ```

    Expected: five lines that each end in `same` (if a Remote Desktop, Remote Assistance or File
    and Printer Sharing rule was on in `before2`, it stays off: that is expected, as in step 20).
    In particular Remote Desktop is still **Off**,
    SSDPSRV is still **Disabled** (your change), Print Spooler is still **Disabled**, the first rule
    from step 7 is still off, and your adapter's DNS is `8.8.4.4` again (not the DNS from step 9
    and not Bastion's provider). If Remote Desktop came back **On** or the DNS is not `8.8.4.4`,
    that is the bug 16.0.2 fixes: record it as a FAIL.

27. **Reboot and check again.** Restart the PC, open administrator PowerShell, paste the block
    from step 5 again, then run `Save-TestState after-reboot` and
    `Compare-TestState before2 after-reboot`.

    Expected: the same result as step 26.

28. **Put your own changes back.** In PowerShell run:

    ```powershell
    Set-Service -Name SSDPSRV -StartupType Manual
    Set-Service -Name Spooler -StartupType Automatic
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses
    ```

    These are the start types Windows ships (SSDP Discovery Manual, Print Spooler Automatic).
    If this PC used other start types before you began the test, use those instead. Do not copy
    Print Spooler from `before\services.csv`: it shows Disabled there, because you turned it off
    in step 8, before step 9 saved `before`. Leave Remote Registry as it is: Windows ships it
    Disabled. Turn Remote Desktop back
    to how you like it. Expected: no output. If you closed PowerShell since step 23, run the
    `$nic = ...` line from step 23 first.

## Part F: error messages

29. **A damaged copy stops safely.** Close Bastion if it is open. In File Explorer open
    `C:\BastionTest\spare-copy\src`, right-click `Bastion.Dns.ps1`, choose **Open with** >
    **Notepad**, change one letter in any comment line (a line that starts with `#`), save and
    close. Then double-click `C:\BastionTest\spare-copy\Bastion-Hardening.bat` and click
    **Yes**.

    Expected, in this order (each should look like this):
    - red: "Bastion stopped before changing any settings on your PC."
    - yellow: "Some Bastion files do not match the official release, so Bastion will not run
      them."
    - "To fix this:" followed by three numbered steps: download again from
      `https://www.operationlockedin.com/bastion` (or the GitHub releases page), extract the
      whole zip into a new, empty folder, and start `Bastion-Hardening.bat` from that folder.
    - "Details for support:" with a line naming `Bastion.Dns.ps1` that ends "To fix it,
      download a fresh copy of the official release and extract it into a new, empty folder."
      (it must not say "regenerate MANIFEST"), and the folder path.
    - "Press any key to exit...". The main menu never appears.

    Press a key to close it. Then delete the spare copy:
    `Remove-Item C:\BastionTest\spare-copy -Recurse -Force`.

30. **Optional: a damaged undo record.** Bastion shows its data folder when you exit (main
    menu `0`: a line should look like "Exiting Bastion. Files under: C:\ProgramData\Bastion").
    In PowerShell run:

    ```powershell
    Set-Content "C:\ProgramData\Bastion\Bastion-LastApply.json" "{ damaged"
    ```

    Start Bastion from `C:\BastionTest\bastion-hardening-v16.0.2`, press `9`, then `1`.

    Expected: red "Bastion's undo record could not be read (the file is damaged or
    incomplete)." with no parser text such as "Invalid object passed in", then "Nothing was
    changed.", how to use Windows System Restore or the Recovery hubs instead, and that the
    file was left in place. Bastion does **not** ask for YES. Press a key, then `0` to exit.
    Then delete the test file: `Remove-Item "C:\ProgramData\Bastion\Bastion-LastApply.json"`.

31. **A save that does not work: Apply changes nothing in that part.** Close Bastion. In
    PowerShell, first save the data folder's permissions exactly as they are, then stop
    administrators from adding files to that folder (the folder only, not the files in it):

    ```powershell
    icacls C:\ProgramData\Bastion /save C:\BastionTest\bastion-acl.txt
    $aclBefore = icacls C:\ProgramData\Bastion
    icacls C:\ProgramData\Bastion /deny "*S-1-5-32-544:(WD,AD)"
    Save-TestState before-savefail
    ```

    Expected: the two `icacls` lines that change or save something each say they processed 1
    file. Why `/save` and `/restore`: Microsoft's
    icacls page says `/deny` adds a deny entry "and the same permissions in any explicit grant
    are removed", so removing the deny later (`/remove:d`) would not give Administrators those
    rights back. Restoring the saved copy puts the permissions back exactly. Why the deny has no
    `(OI)(CI)`: with them, the files inside are refused too and Bastion stops at start (see the
    second half of this step), so Apply's save is never reached.

    Start Bastion, check the four sections from step 13 are chosen, press `8`, type `YES`.

    Expected: **once**, a red line that should look like "Bastion could not save the undo record
    for this Apply. ... Windows refused to let Bastion add or change files in its data folder
    (C:\ProgramData\Bastion). The most likely cause is that the folder's permissions were
    changed. What to do: ... make sure Administrators and SYSTEM have Full control ...". It
    must not contain raw text such as `Exception calling` or a `.tmp` file name. Then, for each
    part, a red line that should look like "Windows Firewall: nothing was changed. Bastion saves
    what it is about to change before it changes it, so Undo can put it back, and that save did
    not work this time (the message about the undo record above says why and what to do). Then
    run Apply again." (the same for High-risk services and Remote Desktop lock; DNS shows such a
    line only if a network adapter is eligible for DNS). The SUMMARY lists them under Failures.
    Exit Bastion (`0`).

    **Second half: the start-up message.** In PowerShell:

    ```powershell
    icacls C:\ProgramData /restore C:\BastionTest\bastion-acl.txt
    icacls C:\ProgramData\Bastion /deny "*S-1-5-32-544:(OI)(CI)(WD,AD)"
    ```

    Start Bastion. Expected: it does not start, and a line should look like "Bastion did not
    start, and nothing on your PC was changed. It could not open the file it uses to keep to
    one window. Windows refused to let Bastion add or change files in its data folder ... The
    most likely cause is that the folder's permissions were changed ...". It must not say
    another Bastion window is open, and it must not contain `Exception calling`. Press a key to
    close it. Then put the permissions back and check:

    ```powershell
    icacls C:\ProgramData /restore C:\BastionTest\bastion-acl.txt
    Compare-Object $aclBefore (icacls C:\ProgramData\Bastion)
    Save-TestState after-savefail
    Compare-TestState before-savefail after-savefail
    ```

    Expected: the `icacls` line says it processed 1 file, then nothing from `Compare-Object`
    (the permissions are exactly as before), then five lines that each end in `same` (Apply
    changed nothing). If
    anything differs, that is a finding. (`icacls <folder> /restore <file>` applies the saved
    permissions to the matching names inside `<folder>`, so it is given `C:\ProgramData`.)

32. **Optional: a data folder Bastion did not make is never used.** Close Bastion. In
    PowerShell:

    ```powershell
    Rename-Item C:\ProgramData\Bastion Bastion-real
    New-Item -ItemType Directory -Path C:\ProgramData\Bastion | Out-Null
    ```

    Start Bastion. Expected: a yellow line that should look like "Bastion found a folder
    C:\ProgramData\Bastion that it cannot trust: ... Bastion renamed it to Bastion.untrusted-(date)
    and does not use anything in it". The main menu appears. Exit (`0`), then put the real
    folder back:

    ```powershell
    Remove-Item C:\ProgramData\Bastion -Recurse -Force
    Rename-Item C:\ProgramData\Bastion-real Bastion
    ```

    (The renamed `Bastion.untrusted-(date)` folder can be deleted after the test.)

## Part G: upgrade from 16.0 (the new question about older records)

16.0 and 16.0.1 kept their undo record after Undo, and the record does not say whether Undo
ran. 16.0.2 therefore asks you, once, before it uses such a record. This part checks the
question appears and that both answers do what they say. Do Parts A to F first.

33. **Get 16.0.** Open https://github.com/jjames06/bastion-hardening/releases/tag/v16.0 in a
    browser, download `bastion-hardening-v16.0.zip` and `SHA256SUMS.txt` into `C:\BastionTest`,
    then in PowerShell run:

    ```powershell
    Get-FileHash C:\BastionTest\bastion-hardening-v16.0.zip -Algorithm SHA256
    Get-Content C:\BastionTest\SHA256SUMS.txt
    ```

    Expected: the `Hash` value matches the line for `bastion-hardening-v16.0.zip` in
    `SHA256SUMS.txt` (letter case does not matter). Extract the zip with **Extract All...** into
    `C:\BastionTest`. Expected: a folder `C:\BastionTest\bastion-hardening-v16.0`.

34. **Apply and Undo with 16.0.** Close Bastion 16.0.2 if it is open. Start
    `C:\BastionTest\bastion-hardening-v16.0\Bastion-Hardening.bat` (click **Yes**). Choose the
    same four sections as in step 13, then press `8`, type `YES`. Then press `9`, `1`, type
    `YES`. Exit with `0`.

    Expected: the banner shows **16.0**; Apply and Undo both finish. (16.0 may print things
    16.0.2 fixes; that is fine here.) 16.0 uses `C:\ProgramData\Bastion` here, not
    `C:\Temp\Bastion`: it uses an existing Bastion data folder when it finds one, and Parts A to
    F made that folder. So its undo record from this step is in `C:\ProgramData\Bastion`, where
    16.0.2 finds it in step 36.

35. **Change something yourself.** In PowerShell (paste the block from step 5 first if you
    closed the window):

    ```powershell
    Set-Service -Name SSDPSRV -StartupType Disabled
    Save-TestState before3
    ```

    Expected: `Saved before3`. (The 16.0 record from step 34 says SSDP Discovery was Manual, so
    if Bastion wrongly used that old record, Undo would set it back to Manual.)

36. **Apply with 16.0.2 and answer the question with a wrong letter, then Y.** Start
    `C:\BastionTest\bastion-hardening-v16.0.2\Bastion-Hardening.bat`, check the same four
    sections are chosen (step 13) and press `8`.

    (There is no "It copied ... from the older folder C:\Temp\Bastion" line here: 16.0 already
    wrote its record into `C:\ProgramData\Bastion` in step 34. That one-time copy is what a PC
    that had only 16.0 before sees, at its first 16.0.2 start, as described in step 10.)

    Expected, before the YES prompt, yellow lines that should look like:
    "Bastion found an undo record from an older version (16.0)." and "That version did not mark
    its record as used after Undo, so Bastion cannot tell whether you already ran Undo with it.",
    then "N = keep the record (recommended if you are not sure). Undo can still turn back on what
    Bastion 16.0 turned off." with the note that a later Undo may also reverse changes you made
    yourself, and "Y = set the record aside. Undo will no longer turn back on what Bastion 16.0
    turned off; only System Restore can. Choose Y only if you are sure you already ran Undo.",
    and "Nothing is changed until you type YES at the next step."

    Type `y` (lower case) and Enter. Expected: a line that should look like "Type a capital Y or
    capital N" and the question again. Nothing has changed yet.

    Type `Y` and Enter (you did run Undo in step 34, so Y is right here). Expected: a line that
    should look like "The old undo record will be set aside (kept for support) when you type
    YES. If you cancel, it stays as it is." Then the restore point question and the YES prompt.

    **Cancel first:** at the YES prompt type `NO`. In File Explorer, check that
    `C:\ProgramData\Bastion` has **no** `.undone-` file and `Bastion-LastApply.json` is still
    there. Press `8` again: the question comes again; type `Y`, then `YES`. Expected: a line that
    should look like "The old undo record from 16.0 was set aside as
    Bastion-LastApply.undone-(date and time).json (kept for support)." before anything changes,
    then Apply finishes with Failed 0. Check that the `.undone-` file is now in
    `C:\ProgramData\Bastion`.

37. **Undo with 16.0.2 and check your change was kept.** Press `9`, `1`. Bastion does **not**
    ask the older-record question again. Before the YES prompt it lists what it will put back
    (a line should look like "Undo will put back what Bastion recorded before Apply:" followed by
    services, firewall rules, DNS and Remote Desktop). Type `YES`. Then in PowerShell:

    ```powershell
    Save-TestState after-undo3
    Compare-TestState before3 after-undo3
    ```

    Expected: five lines that end in `same` (remote-access firewall rules that were on before
    stay off, as in step 20). SSDPSRV is still **Disabled** (your change from step 35).
    If SSDPSRV is back to Manual, record a FAIL.

38. **Now the N answer.** In PowerShell run
    `Set-Service -Name RemoteRegistry -StartupType Manual`. Repeat step 34 (Apply and Undo with
    16.0). Then make your own change again and save it:

    ```powershell
    Set-Service -Name RemoteRegistry -StartupType Disabled
    Save-TestState before4
    ```

    Start 16.0.2 and press `8`. Expected: the same question as in step 36. Type `N` and Enter.
    Expected: no "set aside" line; the YES prompt comes next. Type `YES`. Apply finishes with
    Failed 0. (In real use N is the recommended answer when you are not sure, because it keeps
    your only undo; this step shows what N costs when you did already run Undo.)

39. **Undo after N.** Press `9`, `1`, type `YES`. Then in PowerShell:

    ```powershell
    Save-TestState after-undo4
    Compare-TestState before4 after-undo4
    ```

    Expected: before YES, the list Undo shows includes a line that should look like
    "RemoteRegistry (Disabled, never weaker than Windows' default; the record says Manual)", and
    Undo then prints "Service RemoteRegistry kept Disabled (the record says Manual; see the note
    below)", not "restored". After Undo,
    `services.csv` ends in `same`: RemoteRegistry is still **Disabled**. The 16.0 record says
    RemoteRegistry was Manual before the 16.0 Apply, but Windows ships Remote Registry
    Disabled, and Undo never sets it weaker than that. After the line "Undo finished", a cyan
    line should look like "Note: Service RemoteRegistry: Remote Registry lets other computers
    read and change this PC's settings. Windows ships it Disabled, so Undo kept it Disabled. If
    you need it, open Services ...". If RemoteRegistry is Manual now, record a FAIL.
    `dns.csv`, `rdp.csv` and `profiles.csv` end in `same`. `firewall.csv` may also list Network
    Discovery rules that are on in `before4` but off now: 16.0's own Undo (step 38) turned on
    every rule in the group, while 16.0.2 turns on only the rules Windows itself turns on by
    default, because a 16.0 record does not say which were on (step 40 checks this). Any other
    difference is a finding. After the line "Undo finished" (not before YES), another cyan line
    should look like "Note: Firewall group 'Network Discovery': this undo record is from an
    older Bastion and does not say which of its rules were on, so Bastion turned on only the
    12 rule(s) Windows itself turns on by default and left the other 15 off." (the numbers can
    differ on another Windows build). A third line, for mDNS, should look like "Note: Firewall
    group 'mDNS': ... so Bastion turned on the 3 rule(s) Windows itself turns on by default
    (that is every rule in this group). To change these rules: press Start, type wf.msc ...".
    It must not say "left the other 0 off" or "To change network discovery".
40. **The group equals Windows' own default.** In PowerShell run:

    ```powershell
    $def = Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Defaults\FirewallPolicy\FirewallRules"
    foreach ($g in "Network Discovery","mDNS") { Get-NetFirewallRule -DisplayGroup $g -Direction Inbound | ForEach-Object { $want = if ([string]$def.GetValue($_.Name) -match '\|Active=TRUE\|') { "True" } else { "False" }; if ([string]$_.Enabled -ne $want) { "{0} ({1}): now {2}, Windows default {3}" -f $_.Name, $g, $_.Enabled, $want } } }
    ```

    Expected: no output (every Network Discovery and mDNS incoming rule is exactly as Windows
    ships it). Any line printed is a FAIL; paste it.
41. **Recovery's LAN screen turns on only Windows' default rules.** In PowerShell run
    `Get-NetFirewallRule -DisplayGroup "Network Discovery","mDNS","File and Printer Sharing" -Direction Inbound | Disable-NetFirewallRule`.
    In Bastion press `9`, `3`, `2`, `4`, type `YES`, press a key, then `0` back to the main menu.
    Expected: Bastion says "only the ones Windows turns on by default" for Network Discovery
    (left 15 off) and mDNS, and for File and Printer Sharing that Windows turns none on by
    default and where to turn sharing on (Advanced sharing settings > Private networks). Run
    the step 40 command again, adding "File and Printer Sharing" to the list of groups.
    Expected: no output. Any line printed is a FAIL; paste it.
42. **Remote access screens open Windows' own setting and turn nothing on.** In PowerShell run
    `$rb = Get-NetFirewallRule -DisplayGroup "Remote Desktop","Remote Assistance","Windows Remote Management" -Direction Inbound | Where-Object Enabled -eq True | Measure-Object | ForEach-Object Count; $rb`
    and write the number down. In Bastion press `9`, `3`, `1` (Remote access), then `1`
    (Remote Desktop), `1`. Expected: Bastion explains that other computers could sign in, and
    Windows Settings opens at **System > Remote Desktop**. Do **not** change it; close Settings,
    press a key, then `0`. Press `2` (Remote Assistance), `1`. Expected: **System Properties**
    opens at the **Remote** tab and Bastion names the box "Allow Remote Assistance connections to
    this computer". Click **Cancel**, press a key, then `0`. Press `3` (WinRM), `1`. Expected:
    nothing opens; Bastion says it does not turn it on and shows `winrm quickconfig` as the
    administrator's step. Press a key, `0`, `0`, `0` back to the main menu. Run the PowerShell
    line above again. Expected: the same number as before. A higher number is a FAIL.
43. **Put things back.** Run `Set-Service -Name SSDPSRV -StartupType Manual` and
    `Set-Service -Name RemoteRegistry -StartupType Disabled` (or the start types
    `before\services.csv` shows). Expected: no output.

## Part H: Undo never turns Windows Firewall off or lets incoming connections in

44. **Turn the firewall off for Public networks and allow incoming connections, Apply, then
    Undo.** In PowerShell:

    ```powershell
    Set-NetFirewallProfile -Profile Public -Enabled False -DefaultInboundAction Allow -DefaultOutboundAction Block
    ```

    In Bastion (same four sections), press `8`, type `YES`. Apply turns the firewall back on.
    Then press `9`, `1`.

    Expected: Bastion does **not** ask about the firewall (earlier 16.0.2 builds asked you to
    type `OFF`; that question is gone). Before the YES prompt a grey line should look like
    "Never: turn the firewall off, allow incoming connections by default, or turn on Remote
    Desktop, remote management or file sharing." Type `YES`. Undo finishes, and a note should
    look like "Windows Firewall for Public networks: the record says the firewall was off and
    incoming connections were allowed by default before Apply. Bastion kept the firewall on and
    blocking incoming connections ... Windows Security > Firewall and network protection."
    The Undo line for that profile should look like "Firewall profile Public kept stronger than
    the record (on: True, inbound: Block, outbound: Block); see the note below", not
    "restored".

    Check: `Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction,
    DefaultOutboundAction` shows `True` for all three, Public inbound `Block`, and Public
    outbound `Block` (your own outbound setting is restored as recorded).

45. **Put it back.** `Set-NetFirewallProfile -Profile Public -DefaultOutboundAction NotConfigured`.
    Expected: no output.

## Part I: the old Defender health task from an older Bastion

46. **Set up the old task with 16.0.** 16.0 uses `C:\ProgramData\Bastion` when it exists (see
    step 34), and a task there is already safe, so 16.0.2 would rightly ask nothing. To set up
    the case this part tests (a PC that had 16.0 first, with its files in `C:\Temp\Bastion`),
    hold the 16.0.2 folder aside while 16.0 runs. Close every Bastion window. In PowerShell:

    ```powershell
    Rename-Item C:\ProgramData\Bastion Bastion-held
    ```

    Start Bastion 16.0 (from Part G), open Recovery (main menu `9`) > `6` > `2` (Defender) >
    `5`, choose `4` and answer `Y` to install the daily Defender health task. Close Bastion. In
    PowerShell run:

    ```powershell
    (Get-ScheduledTask -TaskName BastionDefenderUpdateHealth).Actions.Arguments
    Test-Path C:\ProgramData\Bastion
    Rename-Item C:\ProgramData\Bastion-held Bastion
    ```

    Expected: a path under `C:\Temp\Bastion`, then `False` (16.0 did not make a new
    `C:\ProgramData\Bastion`), and no output from the last line (the 16.0.2 folder is back). If
    the second line says `True`, stop and write it down: do not delete either folder.

47. **Start 16.0.2 and answer Y.** Expected, right after start: a yellow line "Important: a
    security risk from an older Bastion", the old script path, and "Type Y to move it, or N to
    turn it off". Type `y` (small). Expected: "Invalid input. Type a capital Y or capital N".
    Type `Y`. Expected: a line that should look like "The daily Defender health task now runs a
    locked copy from C:\ProgramData\Bastion." Check the arguments again (step 46 command):
    the path is now `C:\ProgramData\Bastion\Bastion-DefenderUpdateHealth.ps1`. Close and start
    Bastion again: no question this time.

48. **Answer N.** Repeat step 46 exactly, including holding the folder aside and putting it
    back (16.0 installs the task again in `C:\Temp\Bastion`), start 16.0.2 and type `N`.
    Expected: "The old daily Defender health task is turned off." Check:
    `(Get-ScheduledTask -TaskName BastionDefenderUpdateHealth).State` shows `Disabled`. Start
    16.0.2 again: only an information line, no question. Remove the task in Recovery (main menu
    `9`) > `6` > `2` (Defender) > `5`, option `5`.

## Part J: the CVE revert never puts back a risky setting

49. **Turn WDigest password caching on, fix it, then revert.** In PowerShell:

    ```powershell
    Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -Name UseLogonCredential -Value 1 -Type DWord
    ```

    In Bastion use menu C to run the WDigest fix, then Recovery (main menu 9) > 7 to revert the
    CVE fixes. Expected: a line that should look like "Kept secure: WDigest sign-in caching was
    on before; it keeps Windows passwords readable in memory. Bastion kept it off (0).", then
    "CVE revert finished: reverted 0, kept secure 1, could not revert 0." (not "reverted 1").
    Check:
    `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -Name UseLogonCredential -ErrorAction SilentlyContinue`
    shows `UseLogonCredential : 0`. If it shows `1`, record a FAIL.

## Recording results

Make a text file `C:\BastionTest\RESULTS-16.0.2.txt` and write one line per step:

```text
Bastion 16.0.2 manual test
Date and time:
PC (make/model) and Windows edition and version (Start > Settings > System > About):
Zip SHA256 (step 2):
Step 1: PASS
Step 2: PASS
...
Step 20: FAIL - firewall.csv: 1 line differs (paste output below)
```

- Write PASS only when you saw what the step expects.
- For a FAIL, paste the PowerShell output or attach a photo of the screen, and note the step.
- Keep the `C:\BastionTest\before`, `before2` and `after-*` folders and the Bastion log (in the
  data folder, `Bastion-Log-*.txt`) until the results are reviewed.
- When finished, if you want the PC back exactly as it was in every respect, Windows System
  Restore to the point from step 15 is always available.
