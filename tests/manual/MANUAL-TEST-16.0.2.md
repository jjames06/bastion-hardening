# Bastion 16.0.2 manual test checklist

This is the hands-on check of 16.0.2 before release. It is for the Bastion team, not for
customers, so it is not in the release zip. The automated tests already cover the undo logic
with fake Windows objects on throwaway GitHub machines. This checklist proves the same thing on
a real Windows PC:

- Apply twice, then Undo, and the PC is back to how it was before the first Apply.
- Change something yourself, Apply, Undo again, and the PC is back to how it was before the
  **second** cycle. Your own change is not undone.

Follow the steps in order. Each step says what you should see. Text in quotes marked **should
look like** comes from Bastion: the exact words or numbers may differ a little, but the meaning
must be the same. If you see something different, stop, write down what you saw (a photo of the
screen is fine) and carry on only if the step says you can.

## Before you start

- **Use a PC you can afford to reset.** Apply really changes Windows. A spare PC, or a PC whose
  files are backed up, is best. Do not use a PC someone else depends on today.
- **Use Windows 10 or 11 Pro, in English.** Step 6 turns Remote Desktop on, which Home editions
  cannot do. The firewall commands below use the English group names.
- **Sit at the PC itself.** Apply turns off Remote Desktop on purpose. If you reach this PC
  through Remote Desktop, you will lose the connection.
- **Sign in with one Windows account and stay on it** for the whole test. Bastion protects its
  undo record so only the account that ran Apply can read it.
- You need: the release zip `bastion-hardening-v16.0.2.zip`, about one hour, and a notes file
  (see "Recording results" at the end).
- Every PowerShell command below is typed into **Windows PowerShell opened as administrator**
  (press Start, type `powershell`, right-click **Windows PowerShell**, choose **Run as
  administrator**). Keep that window open for the whole test. If you close it, paste the block
  from step 5 again before you use `Save-TestState` or `Compare-TestState`.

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

   Expected: the switch shows **On**. This makes sure Undo has to turn Remote Desktop back on.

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

8. **Save the starting point.** Run `Save-TestState before`.

   Expected: `Saved before`, and a folder `C:\BastionTest\before` with five `.csv` files.

## Part C: start Bastion and preview

9. **Start Bastion.** In File Explorer, open `C:\BastionTest\bastion-hardening-v16.0.2` and
   double-click `Bastion-Hardening.bat`. Click **Yes** when Windows asks for administrator
   permission.

   Expected: a black console window opens, shows the Bastion banner with **16.0.2**, and then the
   main menu with groups REVIEW, CONFIGURE, EXECUTE, MAINTAIN, SAFETY and SYSTEM. There is no red
   "Bastion stopped" message.

10. **Choose only the sections Undo can reverse.** Press `4` and Enter (Hardening sections).
    Then: press `N` and Enter (all off); press `1` (Firewall), `2` (HighRiskServices), `6` (DNS)
    and `18` (RdpHostLock), each followed by Enter; then `C` and Enter to save.

    Expected: before you press `C`, exactly these four lines show `[X]`: Firewall,
    HighRiskServices, DNS (with a provider name after it, for example `-> Quad9`) and
    RdpHostLock. All others show `[ ]`. After `C`, you are back at the main menu (a line
    should look like "Sections saved."). Write down the DNS provider name.

    Why: sections such as OneDrive and LSA protection are not reversed by Undo (System Restore
    covers them), so they would make the "back to before" check fail for reasons that are not
    bugs.

11. **Dry Run.** Press `1` and Enter.

    Expected: a report that lists each of the four sections and what Apply would change, and a
    summary line with counts. The report says it is a preview. Press a key to return to the
    menu.

    Check it changed nothing: in PowerShell run `Save-TestState after-dryrun` and then
    `Compare-TestState before after-dryrun`. Expected: five lines that each end in `same`.

## Part D: Apply twice, then Undo

12. **Create a restore point.** Press `13` and Enter, and follow the prompts to create a named
    restore point (for example `Before Bastion 16.0.2 test`).

    Expected: a message that the restore point was created. Back at the main menu, the restore
    status line should look like "Restore status: recent point OK (...)". If Windows refuses
    (System Protection off), turn it on first: press Start, type `sysdm.cpl`, open **System
    Protection**, select the system drive, **Configure**, **Turn on system protection**.

13. **First Apply.** Press `8` and Enter. Answer the prompts and type `YES` (capitals) when
    asked.

    Expected: a line for each of the four sections, ending in a SUMMARY with Applied, Already
    and Failed counts. Failed should be 0; if it is not, write down each line under
    "Failures". One line should look like "Captured DNS snapshot for 1 eligible adapter(s)
    (stored encrypted)". When asked "Run security audit now (Y/N)?", answer `N`.

    Then, in PowerShell: `Save-TestState after-apply1` and
    `Compare-TestState before after-apply1`. Expected: `services.csv`, `firewall.csv`,
    `dns.csv` and `rdp.csv` each show some lines that differ (Bastion changed them);
    `profiles.csv` may show differences too. Write down the counts.

14. **Second Apply with another DNS provider.** In Bastion press `D` and Enter, pick a
    **different** provider from the one in step 10 (for example Cloudflare if you had Quad9),
    and go back to the main menu without pressing `A` in the DNS menu. Then press `8` and Enter
    again, answer the prompts the same way and type `YES`.

    Expected: most lines now say the setting is already in place; DNS is set to the new
    provider. Failed is 0. This is the case 16.0.2 fixes: earlier versions forgot your real
    settings here.

15. **The YES prompt refuses lower-case yes.** Press `9` and Enter (Recovery / fix), then `1`
    and Enter (Undo last Apply). At `Type YES to attempt Undo`, type `yes` (lower case) and
    press Enter.

    Expected: a red line that should look like "Invalid input. Type YES (all caps) to confirm,
    or NO to cancel." and the same prompt again. Type `NO` and press Enter. Expected: you are
    back at the Recovery menu and nothing was undone. (Optional check: `Save-TestState
    after-no` and `Compare-TestState after-apply1 after-no`: `services.csv`, `firewall.csv`,
    `profiles.csv` and `rdp.csv` end in `same`; only `dns.csv` differs, because of the provider
    change in step 14.)

16. **Undo.** Still in Recovery, press `1` and Enter, type `YES` (capitals) and press Enter.

    Expected: lines that should look like "Service LanmanServer start type restored to
    Automatic", "Firewall profile Public restored (...)", "[DNS] Restoring prior DNS from
    encrypted snapshot...", "[RDP host] Restoring prior system RDP / TermService state..." and
    "fDenyTSConnections restored to 0", then a green line that should look like **"Undo
    finished: restored 25, could not restore 0."** (the first number depends on the PC; the
    second must be 0). Undo may also print a "Note:" line; write it down. There is no line saying the DNS or Remote Desktop settings could not be
    read. Press a key, then `0` and Enter to return to the main menu.

17. **Confirm the PC is back to before the FIRST Apply.** In PowerShell run:

    ```powershell
    Save-TestState after-undo
    Compare-TestState before after-undo
    ```

    Expected: five lines that each end in `same`:
    - `services.csv` (every Bastion service has its start type from step 8, Print Spooler
      included).
    - `firewall.csv` (every rule in Bastion's groups is on or off exactly as before; the rule you
      turned off in step 7 is still off).
    - `profiles.csv` (Windows Firewall on, and default inbound and outbound, as before).
    - `dns.csv` (each network adapter has the DNS servers it had in step 8, not the provider
      from step 10 or step 14).
    - `rdp.csv` (Remote Desktop on, as you set it in step 6).

    Also check in **Settings > System > Remote Desktop** that the switch is **On**.

    If any line differs, copy the whole output into your notes. That is a finding: do not
    release until it is explained.

18. **Undo with nothing left to undo.** In Bastion press `9`, then `1`.

    Expected: a line that should look like "There is nothing to undo: Bastion has no record of
    an Apply on this PC since the last Undo." and "Nothing was changed". Bastion does **not**
    ask for YES. Press a key and `0` to return to the main menu.

## Part E: change something, Apply, Undo again (second cycle)

This proves Undo brings back the state from before the **latest** Apply and does not undo a
change you made yourself after the first Undo.

19. **Make your own changes.** If you closed PowerShell since step 7, paste the block from
    step 5 and the first line of step 7 (`$nd = ...`) again. Turn **Remote Desktop** **Off** in **Settings > System > Remote
    Desktop**. Then in PowerShell run:

    ```powershell
    Set-Service -Name RemoteRegistry -StartupType Disabled
    $nd[0] | Disable-NetFirewallRule
    Save-TestState before2
    Compare-TestState before before2
    ```

    Expected: `Saved before2`, then `services.csv` (RemoteRegistry), `firewall.csv` (the first
    rule from step 7) and `rdp.csv` each show differences. That is your own change.

20. **Apply again.** In Bastion press `8` and Enter, answer the prompts and type `YES`.

    Expected: a SUMMARY with Failed 0.

21. **Undo again.** Press `9`, then `1`, type `YES`.

    Expected: a green line that should look like "Undo finished: restored N, could not restore
    0."

22. **Confirm the PC is back to before the SECOND Apply.** In PowerShell run:

    ```powershell
    Save-TestState after-undo2
    Compare-TestState before2 after-undo2
    ```

    Expected: five lines that each end in `same`. In particular Remote Desktop is still **Off**,
    RemoteRegistry is still **Disabled**, and the first rule from step 7 is still off. If
    Remote Desktop came back **On**, that is the bug 16.0.2 fixes: record it as a FAIL.

23. **Reboot and check again.** Restart the PC, open administrator PowerShell, paste the block
    from step 5 again, then run `Save-TestState after-reboot` and
    `Compare-TestState before2 after-reboot`.

    Expected: the same result as step 22.

24. **Put your own changes back.** In PowerShell run
    `Set-Service -Name RemoteRegistry -StartupType Manual` (or the start type `before\services.csv`
    shows), and turn Remote Desktop back to how you like it.

## Part F: error messages

25. **A damaged copy stops safely.** Close Bastion if it is open. In File Explorer open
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
    - "Details for support:" with a line naming `Bastion.Dns.ps1`, and the folder path.
    - "Press any key to exit...". The main menu never appears.

    Press a key to close it. Then delete the spare copy:
    `Remove-Item C:\BastionTest\spare-copy -Recurse -Force`.

26. **Optional: a damaged undo record.** Bastion shows its data folder when you exit (main
    menu `0`: a line should look like "Exiting Bastion. Files under: ..."; usually
    `C:\Temp\Bastion`). In PowerShell run, using that folder:

    ```powershell
    Set-Content "C:\Temp\Bastion\Bastion-LastApply.json" "{ damaged"
    ```

    Start Bastion from `C:\BastionTest\bastion-hardening-v16.0.2`, press `9`, then `1`.

    Expected: red "Bastion's undo record could not be read (...)", then "Nothing was
    changed.", how to use Windows System Restore or the Recovery hubs instead, and that the
    file was left in place. Bastion does **not** ask for YES. Press a key, then `0` to exit.
    Then delete the test file: `Remove-Item "C:\Temp\Bastion\Bastion-LastApply.json"`.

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
Step 17: FAIL - firewall.csv: 1 line differs (paste output below)
```

- Write PASS only when you saw what the step expects.
- For a FAIL, paste the PowerShell output or attach a photo of the screen, and note the step.
- Keep the `C:\BastionTest\before`, `before2` and `after-*` folders and the Bastion log (in the
  data folder, `Bastion-Log-*.txt`) until the results are reviewed.
- When finished, if you want the PC back exactly as it was in every respect, Windows System
  Restore to the point from step 12 is always available.
