# Recovery cookbook

Main menu **9 Recovery / fix** opens a set of **modular hubs**. When you know what broke, use the matching hub instead of a full **Undo**. For the recommended pre-Apply path (right build, restore point, Dry Run, section defaults), see [Hardening workflow](Hardening-workflow).

## Hub map

| Menu | Hub | When to use it |
|------|-----|----------------|
| **1** | Undo last hardening | Best-effort restore of **tracked** services, firewall groups, **encrypted DNS snapshot** (when present), and the Remote Desktop Services start type (when RdpHostLock was applied; Remote Desktop itself stays off) |
| **2** | Services | Printing stopped; you need file-share host, discovery helpers, or Xbox services again |
| **3** | Network | RDP, Remote Assistance, or WinRM; LAN sharing, discovery, or mDNS; DNS reset to DHCP; **restore prior DNS**; **LAN hygiene reverse**; **home gateway probe** (fingerprint only unless a known CPE GUI is detected) |
| **4** | Browser policies | Sites break after Strict or ECH settings; set that browser back to **Default** |
| **5** | Apps and UI | Copilot or M365, Widgets or Suggestions, Game Bar or the ms-gamingoverlay prompt |
| **6** | Security mitigations | StrictHandle and games, Defender NP/CFA, Defender updates and disk (stale signatures, TEMP fill files, optional daily health task), Delivery Optimization, PowerShell logging, LSA, CEIP tasks |
| **7** | Known CVE checks | Scan this PC; reverse Bastion-recorded CVE registry/protocol changes; same catalog as main menu **C** |

**Note:** Appx bloat and OneDrive removal are **not** reinstalled from Recovery. Use System Restore or the vendor/Store installers.

## Symptom to action

| Symptom | Go to | What to do |
|---------|-------|------------|
| Cannot print | **9 → 2 →** Print Spooler | Re-enable Spooler as Automatic and start it |
| Cannot host or reach Windows shares | **9 → 3 →** LAN/discovery **and** **9 → 2** Services | Turn file sharing on in Windows (**Settings > Network and internet > Advanced network settings > Advanced sharing settings**); re-enable `LanmanServer` if it is disabled |
| Cannot RDP / Remote Assistance / WinRM | **9 → 3 →** Remote access | Bastion does not turn these on. The screen explains the risk and opens Windows' own setting (Remote Desktop: Settings > System > Remote Desktop; Remote Assistance: System Properties > Remote); Windows turns on only what it needs. WinRM has no Settings page: an administrator runs `winrm quickconfig`. Lock remote access again when you are done |
| Name resolution wrong after Bastion DNS | **9 → 3 →** Reset DNS **or** Restore prior DNS | Option **3** resets eligible adapters to automatic (DHCP). Option **4** restores the encrypted pre-Apply snapshot when present (best-effort). Menu **D** intent is unchanged; the next DNS Apply may set public DNS again. A VPN may override DNS while connected |
| Websites stop loading after Undo, on a work, school, hotel or other public network | Windows **Settings**, or **9 → 3 →** option **3** | See [If websites stop loading after Undo](#if-websites-stop-loading-after-undo) below |
| Names fail, ping by IP works, after September 2026 Windows Update | Main **C** row WIN-SEP2026, then **9 → 3** Network | See [September 2026 Windows update](Windows-September-2026). Install KB5129195. Check DNS Client. Use one network path. Do not start with `netsh winsock reset`. |
| Browser sites broken after policies | **9 → 4** or main **6** | Set that browser to **Default** (best-effort). System Restore remains the surest rollback |
| ms-gamingoverlay "get an app" dialog | **9 → 5 →** Game Bar | Silence Game DVR (or re-enable flags and install Xbox Game Bar from the Store) |
| Game or program fails after Apply (instant exit) | **9 → 6 →** StrictHandle | See [Games and StrictHandle](Games-and-StrictHandle) |
| Controlled Folder Access blocks a trusted app | **9 → 6 →** Defender | Prefer allow-listing the app (Windows Security → Ransomware protection → Allow an app) |
| Defender looks on but signatures are old / C: is full | **9 → 6 →** Defender **→ 5** or main **C** | Disk, signature age, TEMP fill files; optional delete + signature update. Catalog row BIGDISKBUSTER. |
| Want a known CVE scan without full Apply | Main **C** or **9 → 7** | Live scan, then confirm remediations. Recovery **7** reverses Bastion registry/protocol changes only. FIREWALL-LAN group locks reverse under **9 → 3** Network. |
| Printers or Chromecast died after LanHygiene | **9 → 3 →** option **5** | Removes Bastion outbound 137/138/5353 rules only; policies may need System Restore |
| Curious about the ISP modem | **9 → 3 →** option **6** | Identifies the default gateway on the computer running Bastion. CPE commands only if the live admin speaks a known JSON gateway protocol. Most homes will not match. |
| Need Widgets or suggestions back | **9 → 5** | Restore Widgets/Suggestions defaults |
| Need Copilot UI tools | **9 → 5 →** Copilot / M365 | Status plus policy and Appx helpers |

## If websites stop loading after Undo

**What Undo does with encrypted DNS (Windows 11).** When Undo puts back DNS servers you had set yourself, and Bastion knows them as encrypted DNS servers (Quad9, Cloudflare, Google or OpenDNS, or one already in Windows' own list), Undo turns **DNS over HTTPS** on for them, even if it was off before Apply. It also turns **Fallback to plaintext** off. If you had set encrypted DNS with fallback on yourself before Apply, that connection's setting comes back, but Windows' own list of encrypted DNS servers still has fallback off for that server. Undo does not add encrypted DNS for a DNS server Bastion does not know (for example your router's own address), or for a connection that got its DNS servers automatically from the network. Since 16.0.3, a connection that had automatic DNS before Apply goes back to automatic DNS on Undo, even when the network hands out a server Bastion knows (such as 8.8.8.8); if you had turned encrypted DNS on for that connection yourself, that setting comes back too.

**Why we keep it on.** Every time you open a website, your PC first looks up the site's name. Encrypted DNS stops other people on the same network from reading those lookups or changing the answers to send you to a fake site. With fallback off, Windows never quietly sends them unencrypted instead.

**Why websites might stop loading.** Some workplace, school, hotel and other public networks block encrypted DNS. With fallback off, your PC then cannot look up names, so websites do not open by name, even though the network is connected. You can fix this in Windows Settings.

**Option 1 (recommended): allow plain DNS when encrypted DNS is blocked.** Your PC still uses encrypted DNS wherever it works. We tested this on Windows 11 in December 2026: with fallback allowed on the connection, websites load again on a network that blocks encrypted DNS, even though Windows' own list of encrypted DNS servers still has fallback off for that server. The setting on the connection is the one that counts.

1. Select **Start** > **Settings** > **Network & internet**.
2. Select **Wi-Fi** and then the network you are connected to, or select **Ethernet**.
3. Next to **DNS server assignment** (on some Windows versions **DNS settings**), select **Edit**.
4. Under **DNS over HTTPS**, turn **Fallback to plaintext** on. If there is a second **DNS over HTTPS** setting (for the Alternate DNS), turn its **Fallback to plaintext** on too. On some Windows versions this is one list called **DNS encryption** instead: choose **Encrypted preferred, unencrypted allowed**.
5. Select **Save**. If IPv6 is also on and shows the same settings, do the same there.

**Option 2: turn encrypted DNS off.** Follow steps 1 to 3 above, then set each **DNS over HTTPS** setting to **Off** and select **Save**. Your lookups are then sent unencrypted on every network this setting applies to.

**Option 3: use your network's own DNS.** In Bastion, choose **Recovery** (main menu **9**) > **3** Network > **3** (DNS to automatic). This sets DNS back to automatic on every network connection Bastion manages (not VPN connections), so they use the DNS servers your network hands out, and removes the encrypted DNS settings on those connections, including any you had set yourself. Windows' own list of encrypted DNS servers keeps the entries Bastion added or changed (for example Cloudflare's); Windows uses one only if your network hands out that same server.

When you are back on a network you trust (for example at home), you can set it back the same way: in Settings choose **On (automatic template)** and turn **Fallback to plaintext** off, or apply DNS again from Bastion's DNS menu (main menu **D**, then **A**). A VPN may set its own DNS while it is connected.

**On Windows 10** this is not the cause: Windows 10 does not use encrypted DNS for your network connections, and it has no **DNS over HTTPS** setting in Settings. If websites stop loading after Undo on Windows 10, something else is blocking name lookups; start with the [Symptom to action](#symptom-to-action) table above (for example "Name resolution wrong after Bastion DNS").

## Honesty rules

- **OPEN** firewall groups and **enabled** high-risk services **increase** attack surface. Prefer **LOCKED** or disabled when you do not need them.  
- Firewall hubs toggle **named groups**; they do not flip overall profile Inbound=Block by themselves.  
- Bastion never turns Remote Desktop, Remote Assistance or WinRM on. To host Remote Desktop, turn it on in **Settings > System > Remote Desktop**; Windows then allows connections, starts its service and turns on only the firewall rules it needs. Windows **Home** cannot host Remote Desktop.  
- **Undo** restores tracked services, firewall groups, encrypted DNS snapshot (when saved), and the Remote Desktop Services start type (when RdpHostLock ran; Remote Desktop itself stays off). It does not reinstall Appx or OneDrive, and does not clear browser enterprise policies (use browser **Default** for policies).  
- DNS snapshot and RDP host prior are stored with **Windows DPAPI** (CurrentUser of the elevating account) plus a tight file ACL. A full compromise of that account can still decrypt. Missing or foreign-user blobs cannot be restored.  
- **Two different "encrypted" ideas:** (1) Bastion **DPAPI** protects the snapshot file on disk. (2) Windows Settings **Encrypted** on DNS servers means **DNS-over-HTTPS (DoH)** on the network. From **v15.8.4**, Apply/restore writes the same per-interface DoH path Settings Edit DNS uses so known resolvers (Quad9, Cloudflare, Google, OpenDNS) should show **Encrypted** without a manual Settings click. **Verified path:** Apply a DoH provider (menu **D** then **A**, or main **8**) -> Settings shows Encrypted -> Network option **4** restores the prior snapshot and keeps Encrypted for known resolvers. Older snapshots that only stored IP addresses still restore IPs; DoH is re-applied from known templates when possible.  
- Optional **RdpHostLock** (off by default) denies the OS RDP host switch on Apply. Bastion and Undo do not turn it back on; use **Settings > System > Remote Desktop** (Recovery Remote access opens it).  
- System Restore (menu **13** / **R**, or Safe Mode then `rstrui.exe`) remains the strongest full rollback.

For live paths on your machine, open in-app Help (main menu **11**). For more detail in the repository, see [KNOWN-ISSUES.md](https://github.com/jjames06/bastion-hardening/blob/main/docs/KNOWN-ISSUES.md). You can also use the site [Help](https://www.operationlockedin.com/bastion/help) page from another device.
