# Known issues

Public tracker: [GitHub Issues](https://github.com/jjames06/bastion-hardening/issues) ·  
**Game reports:** [Issue #18](https://github.com/jjames06/bastion-hardening/issues/18) · [Discussions #23 - Game compatibility reports](https://github.com/jjames06/bastion-hardening/discussions/23)

---

## Before you enable ExploitProtection (StrictHandle)

**Setting:** Windows **StrictHandle** (strict handle checks), applied **system-wide** as part of Bastion **ExploitProtection** (on by default / included in Quick Harden).

**What it does:** Makes Windows stricter about invalid process handles. That hardens many programs against a class of memory/handle abuse.

**Why some programs can break:** Under default Windows policy, using a closed or recycled handle is often ignored or handled softly. With **StrictHandle ON**, the same pattern can **terminate the process**. Custom game loaders, multi-process launch (store agent to game), integrity checks, and IPC frequently use handles during early startup. That is a normal **mitigation compatibility** problem across the industry - not evidence of wrongdoing by a publisher.

| Program / client | Status (maintainer-tested) |
|---------------|----------------------------|
| **World of Warcraft** (`Wow.exe`, Classic Era `WowClassic.exe`, Forever / Classic Beta `Wow*.exe` such as `WowB.exe`) | **Documented example** that **was broken** (Eidolon crash reporter / `INVALID_HANDLE` in `*_loader.dll`) without an exception. Bastion **auto-excepts** discovered `Wow*.exe` in known product folders (`_retail_`, `_classic_era_`, `_classic_beta_`, `_forever_`, and any other `_…_` child of the WoW root). Installing Classic or Forever after Apply does **not** inherit the retail exception - refresh / re-Apply. |
| **Counter-Strike 2** | **Tested - not an issue** under the same system StrictHandle profile. |
| **Other titles** | **Unknown.** No Bastion exception means they **may still break** until reported and we ship one. |

**What Bastion does**

1. Enables system-wide: DEP, SEHOP, BottomUp, HighEntropy, **StrictHandle**.
2. Turns **StrictHandle OFF only** for **known exception EXEs** (discovered `Wow*.exe` including `Wow.exe`, `WowClassic.exe`, `WowB.exe`, plus any EXE next to a `*_loader.dll`, plus any full paths in `StrictHandleExceptionPaths`).
3. Leaves StrictHandle **ON** for everything else.

**If a program fails after Apply**

1. **Revert (preferred):** Recovery -> **6 Security mitigations** -> **StrictHandle** -> **disable system StrictHandle**, then **reboot**.
   Or keep system protection: add the full `.exe` under `StrictHandleExceptionPaths` in `Bastion-Config.json`, then refresh exceptions / re-Apply.

   Manual whole-PC off (elevated PowerShell, then reboot):

   ```powershell
   Set-ProcessMitigation -System -Disable StrictHandle
   ```

2. Confirm the program launches again.

3. **Report it** so we can add an automatic exception (same pattern as WoW):
   - [Issue #18](https://github.com/jjames06/bastion-hardening/issues/18), or
   - [Discussions #23 - Game compatibility reports](https://github.com/jjames06/bastion-hardening/discussions/23)

   Include: **name**, how it fails, **full path to the `.exe`**, and whether the launcher still works.

4. **Until that exception ships in Bastion**, keep system StrictHandle off (or keep your manual path exception). After an update includes it, re-Apply or Recovery -> 6 -> re-enable system StrictHandle + exceptions.

Do **not** assume every crash is StrictHandle, but if the launcher works and only the game dies at start, check crash logs and StrictHandle first. Use Bastion Recovery when you can so status and reverse paths stay accurate.

---

## World of Warcraft detail - [#18](https://github.com/jjames06/bastion-hardening/issues/18)

### Symptoms (without exception)

- Battle.net UI works.  
- **Play** or direct `Wow.exe` / Classic Era `WowClassic.exe` -> Blizzard **Eidolon** (that window is `BlizzardError.exe`, the crash reporter - not the process that needs the exception).  
- Crash.txt:

```text
<BlizzardError.Summary:>
INVALID_HANDLE
```

Stack typically includes **`Wow_loader.dll`** (retail) or **`WowClassic_loader.dll`** (Classic Era) and `ntdll.dll` very early.

### Cause (what we know)

System-wide **StrictHandle** from ExploitProtection, without a per-app exception for that flavor's EXE. Disabling StrictHandle for `Wow.exe` or `WowClassic.exe` (or system-wide) restored launch. That is the verified causal chain.

Retail, Classic Era, Classic Beta, and Forever are **separate image paths**. An exception on `_retail_\Wow.exe` does **not** cover `_classic_era_\WowClassic.exe` or `_classic_beta_\WowB.exe` (Forever Beta currently uses the Classic Beta product folder). If you install Classic or Forever after Apply, refresh exceptions (Recovery -> **6** -> StrictHandle -> option **2**) or re-Apply.

### How we describe it (and what we do *not* claim)

**Accurate technical framing:**

- StrictHandle changes Windows behavior so certain invalid handle uses are fatal.  
- WoW's **early load path** (`Wow_loader.dll` or Classic Era `WowClassic_loader.dll`) triggers that under a system-wide policy.  
- Battle.net is a separate, lighter process and was unaffected.  
- **Plausible, ordinary explanations** (not mutually exclusive, not proven in reverse-engineering detail) include:
  - custom loader behavior  
  - **Agent -> game** process handoff and inherited/temporary handles  
  - multi-process client architecture  
  - early integrity / anti-cheat / IPC handle use  
  - code that is fine under default Windows defaults  

**We do not claim** that this proves internal GM tooling, misconduct, or any specific Blizzard product feature. Crash dumps and policy changes alone do not support that. Documentation should stay on **mitigation compatibility**, not accusations.

### Path discovery (not only default C:\ folders)

1. Battle.net Agent `product.db` / `aggregate.json`  
2. Uninstall registry  
3. Well-known folders on all fixed drives  
4. Optional `Bastion-Config.json`: `WowInstallRoots`, `StrictHandleExceptionPaths`  

### Custom config example

```json
{
  "WowInstallRoots": [ "D:\\Games\\World of Warcraft" ],
  "StrictHandleExceptionPaths": [
    "D:\\Games\\World of Warcraft\\_retail_\\Wow.exe",
    "D:\\Games\\World of Warcraft\\_classic_era_\\WowClassic.exe",
    "D:\\Games\\World of Warcraft\\_classic_\\WowClassic.exe",
    "E:\\Games\\SomeOtherTitle\\game.exe"
  ]
}
```

Re-run Bastion (load config) and **Apply** with ExploitProtection enabled. Paths must exist on disk when loaded.

### If you install WoW or Classic after Apply

Re-Apply, or Recovery -> **6** -> StrictHandle -> **refresh known exception EXEs**, so discovery runs again (metadata + folders). Classic Era is a new `WowClassic.exe` path; it does not reuse the retail `Wow.exe` exception.

### Emergency (disables StrictHandle for the whole PC)

```powershell
Set-ProcessMitigation -System -Disable StrictHandle
```

Then reboot.

### Reporting other games

Comment on [issue #18](https://github.com/jjames06/bastion-hardening/issues/18) or [Discussions #23](https://github.com/jjames06/bastion-hardening/discussions/23) with game name, fail mode, and full EXE path so we can extend the same exception pattern.

### Related

- Section docs: **ExploitProtection**  
- README: [Known issues](../README.md#known-issues)  

---

## `ms-gamingoverlay` / "Get an app to open this link" when launching games

**Symptom:** A Windows dialog: *Get an app to open this `ms-gamingoverlay` link* (or similar) when starting Steam/Battle.net games.

**Cause (typical after Xbox cleanup):**

| Piece | State |
|-------|--------|
| Games | Still try to open **Xbox Game Bar** via the `ms-gamingoverlay:` protocol |
| **Game DVR** | Still **enabled** in the user profile (`GameDVR_Enabled = 1`) |
| **Xbox Gaming Overlay** package | Missing (removed via BloatApps or never installed) |
| Xbox services | Often disabled if **XboxGaming** was applied |

This is **not** a mysterious service "failing to start." It is a **protocol open with no handler app**.

**What Bastion does now**

- **XboxGaming** Apply: disables Xbox services **and** silences Game DVR / Game Bar capture flags so games stop prompting.  
- **BloatApps** when Xbox Gaming Overlay is removed (or already gone): same Game DVR silence.  
- **Recovery -> 6 Game Bar / ms-gamingoverlay prompt**: silence or re-enable Game DVR flags.

**Manual silence (current user):**

```powershell
Set-ItemProperty "HKCU:\System\GameConfigStore" -Name GameDVR_Enabled -Value 0 -Type DWord -Force
New-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR" -Force | Out-Null
Set-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR" -Name AppCaptureEnabled -Value 0 -Type DWord -Force
```

(Admin Apply also sets `HKLM\...\Policies\Microsoft\Windows\GameDVR\AllowGameDVR = 0`.)

**If you want Game Bar back:** Recovery -> **5 Apps and UI** -> Game Bar -> re-enable flags, then install **Xbox Game Bar** from Microsoft Store (`Microsoft.XboxGamingOverlay`).

### Related

- Section docs: **XboxGaming**, **BloatApps**

---

## Remote Desktop / Remote Assistance / WinRM / LAN discovery blocked after Firewall Apply

**Symptom:** Cannot RDP, Remote Assistance, WinRM, host file shares, or discover devices after Bastion Firewall Apply.

**Cause (by design):** Firewall Apply disables inbound rule groups for **Remote Desktop**, **Remote Assistance**, **Windows Remote Management**, **File and Printer Sharing**, **Network Discovery**, and **mDNS**. Profile defaults stay **Inbound=Block**.

**What Bastion does *not* do on Firewall Apply:** It does not rewrite `fDenyTSConnections` or force-stop **TermService**. Optional section **RdpHostLock** (off by default) can deny the OS RDP host on Apply. Bastion and Undo never turn it back on; to use Remote Desktop, turn it on in **Settings > System > Remote Desktop** (Recovery Network -> Remote access explains the risk and opens it).

**Recovery (preferred):** Main menu **9 -> 3 Network**

| Need | Action |
|------|--------|
| RDP / Assistance / WinRM | Network -> **Remote access**: lock the groups, or open Windows' own setting to turn one on (Bastion never turns them on; WinRM: an administrator runs `winrm quickconfig`) |
| File shares / discovery / mDNS | Network -> **LAN / discovery** |
| DNS back to DHCP | Network -> **Reset DNS to automatic** |
| DNS back to pre-Bastion servers | Network -> **Restore prior DNS from last Apply snapshot** (v15.8+; encrypted snapshot required) |
| Print / SMB service stack | Recovery -> **2 Services** (Spooler, LanmanServer, ...) |
| Return to Bastion posture | Lock groups again from the same hubs |

**Honest limits**

- Opening remote or LAN paths **increases attack surface**. Keep them locked when idle.  
- Windows **Home** often cannot host full RDP the way Pro/Enterprise can.  
- Hosting shares may need both **firewall OPEN** and **LanmanServer** enabled.  
- DNS snapshot restore is best-effort if adapters were renamed or removed after Apply; decrypt requires the same elevating Windows user.  
- Windows in another language (16.0.3): **File and Printer Sharing**, **Network Discovery** and **mDNS** are also found by Windows' own group id, so Dry Run, Apply, Undo, the audit and Recovery work on them. **Remote Desktop**, **Remote Assistance** and **Windows Remote Management** are still found by their English name only, so on such a Windows Bastion may show them as not present and cannot lock them. Check them in Windows Security > Firewall & network protection > Allow an app through firewall. Their group ids are not yet confirmed on a real Windows.  
- System Restore remains the strongest full rollback.

### Related

- Section docs: **Firewall**, **HighRiskServices**  
- In-app Help page 11 (Recovery hubs)  

---

## StrictHandle / game launch failures

**Recovery (preferred):** Main menu **9 > 6 Security mitigations > StrictHandle**

- **Disable system StrictHandle** (reboot recommended) when a program without an exception fails, or
- **Refresh known exception EXEs** only (keeps system ON; helps after installing WoW or adding config paths), or
- **Re-enable** Bastion-style profile + exceptions after you can run your software again

**Honest scope:** World of Warcraft retail and Classic Era are **documented examples** with automatic exceptions (`Wow.exe`, `WowClassic.exe`). **Other programs may break** until you report them and we ship an exception. Until then, leave system StrictHandle off or use a manual `StrictHandleExceptionPaths` entry. Installing Classic after Apply needs option **2** (refresh) even if retail already had an exception.

Also see the [notice above](#before-you-enable-exploitprotection-stricthandle) and GitHub issue #18.

---

## Controlled Folder Access / Network Protection false positives

**Recovery:** Main menu **9 > 6 > Defender**: soften NP and/or CFA, or re-harden with CFA allow-path refresh. Allow a trusted app path before turning protections off permanently when you can.

---

## Defender signatures stale while the service still looks "on"

Public write-ups (Sep 2026, "BigDiskBuster") describe filling the system drive so Defender **platform and definition updates fail** while the antivirus service keeps running. There is no Microsoft patch in those write-ups. Bastion cannot fix Windows Update. It can **show** C: free space, signature age, oversized hidden TEMP files, blocking update policies, and recent 0x80070643-style events, then **offer** to delete those files (you confirm) and request `Update-MpSignature`. Apply (Defender section on) turns on check-signatures-before-scan and requests an update when signatures are already stale and C: has headroom. An **opt-in daily task** (Recovery option **4** on that same screen) logs health and requests an update; it never deletes files.

**Recovery:** Main menu **9 > 6 > Defender > 5**. Security audit (option **2**) also warns when C: is under 5 GiB or signatures are old.

This is a compensating control. Keep headroom on C:. A green shield with week-old signatures is not healthy. If delete fails, a process may still hold the fill file; reboot and try again.

The same row lives in the **v16.0 known CVE checks** catalog (main menu **C**, Recovery **9 → 7**). That catalog also covers September 2026 Windows Update floors, Defender UnDefend/RedSun platform versions, SMBv1, PrintNightmare Point and Print, optional Follina protocol workaround, Wintrust cert padding, WDigest, AlwaysInstallElevated, and VLC 3.0.0 to 3.0.23. Bastion cannot patch Microsoft kernel CVEs; those rows start Windows Update. See [Cve-checks](wiki/Cve-checks.md).

---

## September 2026 Windows Update (KB5124008) plus a consumer VPN

**Symptom:** After the 8 September 2026 cumulative update (KB5124008, Windows 11 25H2 build 26200.9445 / 24H2 26100.9445), names fail while ping by IP still works. DNS Client (Dnscache) may log event 7023 Access denied. `nslookup` to 127.0.0.1 may have no listener on UDP 53. Windows Update / DISM can then fail with 0x800f0915.

**What Microsoft has confirmed for that package:** Always On VPN automatic IKEv2/SSTP failover ("port already in use"); Machine Identity Isolation enforcement (registry value 2) breaking domain trust on older DCs; RDS hangs, Plan9/WSL shares, and part of USB Audio Class 1.0 (those three are addressed by out-of-band **KB5129195**, build 9457). Microsoft has **not** listed DNS Client 7023 as a known issue. That last symptom is a field observation.

**What Bastion does *not* do:** DNS Apply never sets the DNS Client logon account and never stops Dnscache. HighRiskServices does not include Dnscache. VPN adapters are excluded from DNS Apply. A connected VPN overriding adapter DNS is expected ([SECURITY.md](../SECURITY.md)).

**What to do** (full staged write-up: [September 2026 Windows update](wiki/Windows-September-2026.md))

1. Confirm names are dead: `ping` by IP works, `ping` by name fails, `nslookup` to 127.0.0.1 has no UDP 53 listener. Store, Windows Update, DISM **0x800f0915**, and troubleshooters fail until names work.
2. Do **not** start with `netsh winsock reset`, `netsh int ip reset`, or `Restart-Service Dnscache`. Do not uninstall KB5124008.
3. Use **one** network path. Disconnect the VPN only to test the physical adapter.
4. DNS Client Running/Automatic; Event **7023** is Access denied. Point the active adapter at a public resolver **by IP**. `ipconfig /flushdns` is safe.
5. Then install **KB5129195** (UBR 9457). Bastion menu **C** row WIN-SEP2026 already uses that floor. Recovery **9 → 3** restores prior DNS or DHCP.
6. If Store and Update stay dead after names still will not hold, **Keep Files** reinstall restored this computer. Reinstall programs. Take 5129195 when Update offers it.
7. Domain-joined PCs with `MachineIdentityIsolation = 2`: set to `0`, restart, then `Test-ComputerSecureChannel -Repair`.

Full handbook: [September 2026 Windows update](wiki/Windows-September-2026.md).

---

## LanHygiene (opt-in) and home gateways

**LanHygiene is off by default** and is **not** in Quick Harden. When enabled, Apply changes **the Windows PC running Bastion only**: LLMNR off, WPAD override, mDNS off, NetBIOS-over-TCP off, common NIC power-save properties Disabled when present, optional outbound UDP 137/138/5353 rules.

Bastion **does not assume** a named ISP modem, mesh kit, or LAN IP. Apply never logs in to a modem/router and does not lock NIC speed. Gateway handling is live-fingerprint only.

**Side effects:** printers, NAS, Chromecast, and some Apple discovery can break.

**Recovery:** Main menu **9 → 3 Network → 5** removes the Bastion outbound 137/138/5353 rules only. Policies may need System Restore.

**Home gateway probe (Recovery 9 → 3 → 6):** HTTP GET of **the live IPv4 default gateway on the computer running Bastion**. Vendor JSON is offered only if that admin speaks a known JSON gateway protocol. Any other CPE: identify only. Password is never saved. Most homes will not match. See [LAN hygiene](wiki/LAN-hygiene.md).

## What Bastion trusts on your PC (Windows' own default firewall rules)

When you turn LAN sharing back on in Recovery (main menu 9 > 3 Network), Bastion turns on only the rules Windows itself turns on by default. It reads that list from Windows' own copy of its default firewall rules (`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Defaults\FirewallPolicy\FirewallRules`). Only administrators and Windows can change that list.

If an administrator, or a program running as administrator, has changed that list, Bastion trusts the changed list and turns on what it says. We do not try to detect this: an administrator already controls the whole PC and could change any firewall rule directly, so a changed list is outside what Bastion can protect against. If you think someone changed it, turn the rules on in Windows Settings instead (Network and internet > Advanced network settings > Advanced sharing settings), and check the PC for programs you did not install.

Since 16.0.3 the LAN screen also finds these firewall groups on Windows in another language, by Windows' own group id instead of the English name.
