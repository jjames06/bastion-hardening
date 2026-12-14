# Bastion 16.0.2 manual test checklist

This is the hands-on check of 16.0.2 before release. The automated tests already cover the undo
logic with fake Windows objects on disposable GitHub machines. This checklist proves the same
thing on a real Windows PC: Apply twice, then Undo, and the PC is back to how it was before the
first Apply.

Follow the steps in order. Each step says exactly what you should see. If you see something
different, stop, write down what you saw (a photo of the screen is fine) and carry on only if the
step says you can.

## Before you start

- **Use a PC you can afford to reset.** Apply really changes Windows. A spare PC, or a PC whose
  files are backed up, is best. Do not use a PC someone else depends on today.
- **Sit at the PC itself.** Step 9 turns off Remote Desktop on purpose. If you reach this PC
  through Remote Desktop, you will lose the connection.
- **Sign in with one Windows account and stay on it** for the whole test. Bastion protects its
  undo record so only the account that ran Apply can read it.
- You need: the release zip `bastion-hardening-v16.0.2.zip`, about 45 minutes, and a notes file
  (see "Recording results" at the end).
- Every PowerShell command below is typed into **Windows PowerShell opened as administrator**
  (press Start, type `powershell`, right-click **Windows PowerShell**, choose **Run as
  administrator**). Keep that window open for the whole test.

## Part A: get a clean copy

1. **Make a test folder.** In the administrator PowerShell window, run:

   ```powershell
   New-Item -ItemType Directory -Path C:\BastionTest -Force | Out-Null
   Set-Location C:\BastionTest
   ```

   Expected: no output, and the prompt now ends in `C:\BastionTest>`.

2. **Check the zip is the official one.** Copy `bastion-hardening-v16.0.2.zip` and
   `SHA256SUMS.txt` into `C:\BastionTest`, then run:

   ```powershell
   Get-FileHash .\bastion-hardening-v16.0.2.zip -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ```

   Expected: the long `Hash` value from the first command is exactly the same as the value next
   to `bastion-hardening-v16.0.2.zip` in the second. Record both in your notes.

3. **Extract the zip (fresh extract).** In File Explorer, right-click the zip, choose
   **Extract All...**, set the folder to `C:\BastionTest`, and click **Extract**.

   Expected: a folder `C:\BastionTest\bastion-hardening-v16.0.2` that contains
   `Bastion-Hardening.bat`, `Bastion-Hardening.ps1`, `CHANGELOG.md` and a `src` folder.

4. **Make a spare copy for Part E.** Run:

   ```powershell
   Copy-Item .\bastion-hardening-v16.0.2 .\spare-copy -Recurse
   ```

   Expected: a second folder `C:\BastionTest\spare-copy` with the same files.

## Part B: record how the PC is now ("before")

5. **Save the current settings.** Copy this whole block into the administrator PowerShell window
   and press Enter. It only reads settings; it changes nothing.

   ```powershell
   function Save-TestState([string]$Name) {
       $d = Join-Path C:\BastionTest $Name
       New-Item -ItemType Directory -Path $d -Force | Out-Null
       Get-Service | Sort-Object Name | Select-Object Name, StartType |
           Export-Csv (Join-Path $d services.csv) -NoTypeInformation
       Get-NetFirewallRule -Direction Inbound | Sort-Object Name |
           Select-Object Name, DisplayName, DisplayGroup, Enabled |
           Export-Csv (Join-Path $d firewall.csv) -NoTypeInformation
       Get-DnsClientServerAddress -AddressFamily IPv4, IPv6 | Sort-Object InterfaceAlias, AddressFamily |
           Select-Object InterfaceAlias, AddressFamily, @{ n = "Servers"; e = { $_.ServerAddresses -join "," } } |
           Export-Csv (Join-Path $d dns.csv) -NoTypeInformation
       $ts = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
       [PSCustomObject]@{ fDenyTSConnections = $ts.fDenyTSConnections; TermService = (Get-Service TermService).StartType } |
           Export-Csv (Join-Path $d rdp.csv) -NoTypeInformation
       "Saved $Name"
   }
   function Compare-TestState([string]$A, [string]$B) {
       foreach ($f in "services.csv", "firewall.csv", "dns.csv", "rdp.csv") {
           $x = Import-Csv (Join-Path C:\BastionTest\$A $f) | ForEach-Object { $_.PSObject.Properties.Value -join " | " }
           $y = Import-Csv (Join-Path C:\BastionTest\$B $f) | ForEach-Object { $_.PSObject.Properties.Value -join " | " }
           $diff = Compare-Object $x $y
           if ($diff) { "${f}: $(@($diff).Count) line(s) differ"; $diff | Format-Table -AutoSize | Out-String -Width 220 }
           else { "${f}: same" }
       }
   }
   Save-TestState before
   ```

   Expected: `Saved before`, and a folder `C:\BastionTest\before` with four `.csv` files.

## Part C: start Bastion and preview

6. **Start Bastion.** In File Explorer, open `C:\BastionTest\bastion-hardening-v16.0.2` and
   double-click `Bastion-Hardening.bat`. Click **Yes** when Windows asks for administrator
   permission.

   Expected: a black console window opens, shows the Bastion banner with **16.0.2**, and then the
   main menu with groups REVIEW, CONFIGURE, EXECUTE, MAINTAIN, SAFETY and SYSTEM. There is no red
   "Bastion stopped" message.

7. **Choose only the sections Undo can reverse.** Press `4` and Enter (Hardening sections). Then:
   press `N` and Enter (all off); press `1` (Firewall), `2` (HighRiskServices), `6` (DNS) and
   `18` (RdpHostLock), each followed by Enter; then `C` and Enter to save.

   Expected: before you press `C`, exactly these four lines show `[X]`: Firewall,
   HighRiskServices, DNS (with a provider name after it, for example `-> Quad9`) and
   RdpHostLock. All others show `[ ]`. After `C`: "Sections saved." and you are back at the main
   menu. Write down the DNS provider name.

   Why: sections such as OneDrive and LSA protection are not reversed by Undo (System Restore
   covers them), so they would make the "back to before" check fail for reasons that are not
   bugs.

8. **Dry Run.** Press `1` and Enter.

   Expected: a report that lists each of the four sections and what Apply would change, and a
   summary line with counts. The report says it is a preview. Nothing on the PC changes. Press a
   key to return to the menu.

   Check it changed nothing: in the PowerShell window run `Save-TestState after-dryrun` and then
   `Compare-TestState before after-dryrun`. Expected: four lines that each end in `same`.

## Part D: Apply twice, then Undo

9. **Create a restore point.** Press `13` and Enter, and follow the prompts to create a named
   restore point (for example `Before Bastion 16.0.2 test`).

   Expected: a message that the restore point was created. Back at the main menu, the restore
   status line reads `Restore status: recent point OK (...)`. If Windows refuses (System
   Protection off), turn it on first: press Start, type `sysdm.cpl`, open **System Protection**,
   select the system drive, **Configure**, **Turn on system protection**.

10. **First Apply.** Press `8` and Enter. Answer the prompts.

    Expected: a line for each of the four sections, ending in a SUMMARY with Applied, Already
    and Failed counts. Failed should be 0; if it is not, write down each line under "Failures".
    One line reads `Captured DNS snapshot for N eligible adapter(s) (stored encrypted)`. When
    asked "Run security audit now (Y/N)?", answer `N`.

    Then, in the PowerShell window: `Save-TestState after-apply1` and
    `Compare-TestState before after-apply1`. Expected: `services.csv`, `firewall.csv`, `dns.csv`
    and `rdp.csv` each show some lines that differ (Bastion changed them). Write down the counts.

11. **Second Apply with another DNS provider.** In Bastion press `D` and Enter, pick a
    **different** provider from the one in step 7 (for example Cloudflare if you had Quad9),
    and go back to the main menu without pressing `A` in the DNS menu. Then press `8` and Enter
    again and answer the prompts the same way.

    Expected: most lines now say the setting is already in place; DNS is set to the new provider.
    Failed is 0. This is the case 16.0.2 fixes: earlier versions forgot your real settings here.

    Then: `Save-TestState after-apply2`. (No compare needed yet.)

12. **The YES prompt refuses lower-case yes.** Press `9` and Enter (Recovery / fix), then `1`
    and Enter (Undo last Apply). At `Type YES to attempt Undo`, type `yes` (lower case) and
    press Enter.

    Expected: a red line `Invalid input. Type YES (all caps) to confirm, or NO to cancel.` and
    the same prompt again. Type `NO` and press Enter. Expected: you are back at the Recovery
    menu and nothing was undone. (Optional check: `Save-TestState after-no` and
    `Compare-TestState after-apply2 after-no` show four lines ending in `same`.)

13. **Undo.** Still in Recovery, press `1` and Enter, type `YES` (capitals) and press Enter.

    Expected: `[DNS] Restoring prior DNS from encrypted snapshot...`, `[RDP host] Restoring
    prior system RDP / TermService state...`, `fDenyTSConnections restored to ...` and
    `TermService start type restored to ...`, then `Undo finished (partial by design)`. There is no line saying the DNS or Remote Desktop
    settings could not be read. Press a key, then `0` and Enter to return to the main menu.

14. **Confirm the PC is back to before the FIRST Apply.** In the PowerShell window run:

    ```powershell
    Save-TestState after-undo
    Compare-TestState before after-undo
    ```

    Expected:
    - `services.csv: same` (every service has its start type from before step 10).
    - `firewall.csv: same` (every inbound rule is on or off exactly as before; a rule that was
      already off before step 10 is still off).
    - `dns.csv: same` (each network adapter has the DNS servers it had before step 10, not the
      provider from step 7 or step 11).
    - `rdp.csv: same` (Remote Desktop on or off, and the TermService start type, as before).

    One known exception: Undo always sets **Print Spooler** (`Spooler`) to Automatic so printing
    works again. If Spooler was Manual or Disabled before step 10, one `services.csv` line for
    Spooler is expected; write it down as "Spooler, expected".

    If any other line differs, copy the whole output into your notes. That is a
    finding: do not release until it is explained.

15. **Reboot and check again.** Restart the PC, open administrator PowerShell, paste the block
    from step 5 again (it defines the two commands), then run `Save-TestState after-reboot` and
    `Compare-TestState before after-reboot`.

    Expected: the same result as step 14.

## Part E: error messages

16. **A damaged copy stops safely.** Close Bastion if it is open. In File Explorer open
    `C:\BastionTest\spare-copy\src`, right-click `Bastion.Dns.ps1`, choose **Open with** >
    **Notepad**, change one letter in any comment line (a line that starts with `#`), save and
    close. Then double-click `C:\BastionTest\spare-copy\Bastion-Hardening.bat` and click **Yes**.

    Expected, in this order:
    - red: `Bastion stopped before changing any settings on your PC.`
    - yellow: `Some Bastion files do not match the official release, so Bastion will not run them.`
    - `To fix this:` followed by three numbered steps: download again from
      `https://www.operationlockedin.com/bastion` (or the GitHub releases page), extract the whole
      zip into a new, empty folder, and start `Bastion-Hardening.bat` from that folder.
    - `Details for support:` with a line naming `Bastion.Dns.ps1`, and the folder path.
    - `Press any key to exit...`. The main menu never appears.

    Press a key to close it. Then delete the spare copy: `Remove-Item C:\BastionTest\spare-copy -Recurse -Force`.

17. **Optional: a damaged undo record.** Do this only after step 14 passed. Bastion shows its
    data folder when you exit (main menu `0`: `Exiting Bastion. Files under: ...`; usually
    `C:\Temp\Bastion`). In PowerShell run, using that folder:

    ```powershell
    $u = "C:\Temp\Bastion\Bastion-LastApply.json"
    Copy-Item $u C:\BastionTest\LastApply-good.json
    Set-Content $u "{ damaged"
    ```

    Start Bastion from `C:\BastionTest\bastion-hardening-v16.0.2`, press `9`, then `1`.

    Expected: red `Bastion's undo record could not be read (...)`, then `Nothing was changed.`,
    how to use Windows System Restore or the Recovery hubs instead, and that the file was left
    in place. Bastion does **not** ask for YES. Press a key, exit Bastion with `0`, then put the
    good file back: `Copy-Item C:\BastionTest\LastApply-good.json $u -Force`.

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
Step 14: FAIL - firewall.csv: 1 line differs (paste output below)
```

- Write PASS only when you saw exactly what the step expects.
- For a FAIL, paste the PowerShell output or attach a photo of the screen, and note the step.
- Keep the `C:\BastionTest\before`, `after-*` folders and the Bastion log (in the data folder,
  `Bastion-Log-*.txt`) until the results are reviewed.
- When finished, if you want the PC back exactly as it was in every respect (including the
  restore point step), Windows System Restore to the point from step 9 is always available.
