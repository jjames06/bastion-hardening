# Bastion data directory

Bastion is **not** a silent installer that scatters files across Windows without documentation. On every elevated launch it uses a single **data directory** for logs, menu preferences, and Apply undo data. The path is shown on the **main menu** and again when you exit.

This document explains **what** is created, **why**, and what is **not** invented.

---

## Why a data directory exists

| Need | Why files exist |
|------|-----------------|
| Session logs | Support, review, and honest post-run inspection |
| Menu preferences | Remember section toggles, DNS choice, program queue, browser *wanted* modes between runs |
| Live posture snapshot | Prove the store is real; record live vs wanted browser state each launch |
| Apply undo | Track services / firewall groups from the **last real Apply** only |
| Browser policy safety | Backups before Bastion overwrites browser enterprise policies |

**State-aware Apply and Dry Run do not depend on these files to invent "already hardened."** They read **live Windows state** (services, firewall, registry, features, browser policy files/keys). JSON files are memory for *your choices* and *Bastion's own Apply undo* - not a fake claim that Windows was hardened if you never Applied. Bastion **does not invent** Apply history on first run.

---

## Where the directory lives

Bastion picks the first **writable** location that works. If Bastion state files already exist somewhere on the list, that location is reused (preferring the newest `Bastion-Config.json`).

### Prefer existing Bastion state (if present and writable)

1. `C:\Temp\Bastion`
2. `%ProgramData%\Bastion`
3. `%LOCALAPPDATA%\Bastion`
4. `%TEMP%\Bastion` (last; can be wiped by Disk Cleanup)

From 16.0.2 Bastion never uses the flat `C:\Temp` folder itself (the layout of older builds):
any signed-in account can write there. Once, Bastion copies `Bastion-Config.json`,
`Bastion-LastApply.json`, `Bastion-CveUndo.json` and `Bastion-BrowserPolicies-State.json` from
`C:\Temp` into its data folder, only those that pass the file check below and that the data
folder does not have yet, and says so. The originals are left in `C:\Temp`.

### New install (no prior Bastion state)

1. `C:\Temp\Bastion` (preferred durable machine-local path)
2. `%ProgramData%\Bastion`
3. `%LOCALAPPDATA%\Bastion`
4. `%TEMP%\Bastion` (last resort only)

Each candidate is **write-probed** (create folder if needed, write a short temporary file, delete it). If nothing is writable, Bastion warns and will not pretend a store exists. During a session the chosen folder is probed once, not on every log line.

### Files Bastion reads must be Bastion's own (16.0.2)

Before Bastion reads `Bastion-LastApply.json`, `Bastion-CveUndo.json` or `Bastion-Config.json`, it checks that the file is owned by Administrators, SYSTEM or TrustedInstaller and that no other account can change it. A file that fails is not used: Bastion says why, Undo and the CVE revert change nothing, Apply moves the file aside (`.untrusted-<time>`, kept for support) and starts a new record. Every value read from a record is then checked (firewall profile values and names, service and firewall group names from Bastion's own lists, DNS addresses, the Remote Desktop value); invalid parts are skipped with a warning.

Bastion writes these files to a temporary file in the same folder first, locks it down, and only then swaps it in, so a failed save leaves the earlier file as it was.

### Undo records from 16.0 and 16.0.1

Those versions kept the undo record after Undo and did not record which account ran Apply. When 16.0.2 finds such a record (or such a CVE undo record) it asks once, before the YES prompt of Apply, Undo or the CVE fixes, whether Undo (or the CVE revert) already ran. **Y** renames it to `.undone-<time>.json` (kept for support) and starts fresh; **N** keeps using it. Only a capital Y or N is accepted.

---

## What is created (and when)

| Path under the data directory | When | Purpose |
|-------------------------------|------|---------|
| *(the directory itself)* | First elevated launch that can write | Root for all Bastion runtime files |
| `BastionInstallers/` | First launch (path ensure) | Staging area for optional winget-related install work |
| `browser-policy-backups/` | First launch (path ensure); files added when menu **6** changes policies | Snapshots of browser policy material before Bastion overwrites it |
| `Bastion-Config.json` | **Seeded on first run** (or after a full wipe of the store) | Section toggles, selected catalog apps, install roots, per-browser **wanted** modes, ECH Yes/No flags, DNS provider; optional **`WowInstallRoots`** (folders) and **`StrictHandleExceptionPaths`** (full `.exe` paths) for custom game layouts / extra StrictHandle exceptions. **Not secret**, but on save Bastion applies an ACL of **SYSTEM + Administrators** (same posture as the undo file) so local standard users cannot casually read custom paths / choices. |
| `Bastion-Session.json` | **Rewritten every launch** | Live browser posture vs wanted modes, whether prior config/Apply files existed, data directory path. Proves the store is real; **not** Apply history |
| `Bastion-BrowserPolicies-State.json` | Created/updated when browser policy state is saved (every launch after init, and after menu **6** changes) | Wanted modes, live detection, last policy change summary |
| `Bastion-Log-yyyyMMdd-HHmmss.txt` | Each session | Transcript lines for that run |
| `Bastion-LastApply.json` | **Only after a real Apply** (Quick Harden / Apply that completes undo tracking) | Timestamp, sections run, tracked undo for services and firewall groups. **DNS snapshot** and **RDP host prior** are **DPAPI-encrypted** (`DnsSnapshotProtected`, `RdpHostPriorProtected`; no plaintext servers or prior RDP values on disk). File ACL restricted to SYSTEM + Administrators when Bastion can set it. |
| `Bastion-DefenderUpdateHealth.ps1` | **Only if you install** Recovery **9 → 6 → Defender → 5** option **4** | Helper run by the opt-in daily `BastionDefenderUpdateHealth` scheduled task. Logs disk/signature health and may request `Update-MpSignature`. Does not delete files. Removed with option **5**. |
| `Bastion-CveUndo.json` | **Only after** a CVE remediate that changes registry or the ms-msdt protocol | Prior DWORD values (and optional .reg backup path). **ItemsProtected** is DPAPI CurrentUser, same pattern as LastApply DNS/RDP. Values are policy integers, not credentials; wrap so a copied file off this Windows account is not plaintext. Recovery **9 → 7** restores these. ACL SYSTEM + Administrators. Legacy plaintext `Items` still reads. |
| `ms-msdt-follina-backup.reg` | **Only if** you confirm the Follina protocol workaround on main menu **C** | `reg export` of HKCR\ms-msdt before delete. Recovery **7** imports it back. |
| `Bastion-Report-*.html` | Only if you export from Help and Reports | Optional HTML snapshot |

### What is **not** created on first run

| Item | Why |
|------|-----|
| `Bastion-LastApply.json` | There is no Bastion Apply undo until you Apply. Missing file = no Bastion Apply history, **not** "Windows is stock" |
| System-wide product registration | Bastion is not an MSI; it does not add itself to Programs and Features |
| Encrypted Client Hello (ECH) policy | ECH is never written unless you opt in under Strict in menu **6** (see [BROWSER-POLICIES-AND-ECH.md](BROWSER-POLICIES-AND-ECH.md)) |

---

## First run vs later runs

### First elevated launch (or after you delete the whole data folder)

1. Resolve or create a writable data directory.
2. Seed `Bastion-Config.json` with **safe defaults** (menu preferences only).
3. Write `Bastion-Session.json` and browser policy state from **live** detection.
4. Main menu shows the data directory path and a **first run / wiped store** style message when appropriate.
5. Dry Run still reports **Would change** / **Already OK** from Windows itself.

### Later launches (files still present)

1. Load `Bastion-Config.json` (your last menu choices).
2. Load last browser-policy change metadata if present.
3. Rewrite session + browser state from live detection again.
4. Show **Last Bastion Apply** only if `Bastion-LastApply.json` exists.

### If you delete only some files

| Deleted | Next launch behavior |
|---------|----------------------|
| Whole data directory | Clean seed again; no invented Apply history |
| `Bastion-Config.json` only | Defaults re-seeded; Apply file kept if still present |
| `Bastion-LastApply.json` only | Menu shows no Bastion Apply recorded; Undo has nothing from Bastion; Dry Run still uses live OS |
| `Bastion-Session.json` only | Rewritten automatically on next launch |

Deleting Bastion's data directory **does not** undo Windows hardening, browser enterprise policies, or winget installs. Use Recovery, per-browser **Default**, Uninstall, or **System Restore** for those.

---

## Files Bastion may change *outside* the data directory

These are intentional system changes when you choose the related feature - not secret sidecars.

| Area | Typical locations (examples) | When |
|------|------------------------------|------|
| Firefox policies | `C:\Program Files\Mozilla Firefox\distribution\policies.json` | Menu **6** / browser policy Apply |
| Chrome / Brave policies | `HKLM\SOFTWARE\Policies\Google\Chrome`, `HKLM\SOFTWARE\Policies\BraveSoftware\Brave` (and related) | Menu **6** / browser policy Apply |
| Hardening sections | Services, firewall, registry, optional features, Defender, DNS adapters, AppX, etc. | **Apply** / **Quick Harden** for enabled sections |
| Windows Event Log | Application log, source `BastionHardening` | Logging (best-effort) |
| System Restore points | Windows restore catalog | Menu **13** / **R** when you create a point |

Full section behavior is documented in the in-app Help (menu **11**) and the main [README](../README.md).

---

## Privacy and support

- Bastion does **not** upload your logs or config to a network service as part of normal operation.
- Logs may include paths, hostnames of local adapters, and status lines useful for debugging.
- **Winget preflight / Security Audit** report whether trusted sources exist; they do **not** print the full winget binary path (that path often sits under a user profile). Custom install roots you configure still appear in config when you set them.
- When filing an Issue or Discussion, you may attach **redacted** log lines; avoid pasting secrets if you ever put them in custom paths.

### Encrypted Apply undo fields (honest limits)

| Mechanism | What it does | What it does **not** claim |
|-----------|--------------|----------------------------|
| **Windows DPAPI** (`CurrentUser` of the elevating account) + Bastion-fixed entropy | DNS snapshot and RDP host prior in `Bastion-LastApply.json`, and CVE undo **ItemsProtected** in `Bastion-CveUndo.json`, are unreadable as plaintext | Not a password manager; not remote attestation |
| **File ACL** (SYSTEM + Administrators) | Stops standard local users from reading undo / config / session / browser-state files when ACL apply succeeds | Does not stop a full admin compromise of the same machine/account |
| **Directory ACL** (same identities, with inheritance) | When the data folder leaf is `Bastion`, new logs and JSON inherit SYSTEM + Administrators | Never applied to a folder not named `Bastion` (16.0.2 no longer uses flat `C:\Temp`) |
| Same elevating user | Bastion can decrypt and restore (Undo / Network recovery option **4** / Recovery hub **7**) | A different Windows user, or a stolen offline copy without that user profile/keys, cannot decrypt |

If encryption fails on save, Bastion **does not** fall back to writing plaintext DNS, RDP prior, or CVE undo items; the previous file is left unchanged.

### What we encrypt vs what we do not

Assessed against the same DPAPI helper used for LastApply:

| On disk | Protection | Why |
|---------|------------|-----|
| DNS snapshot / RDP host prior | **DPAPI** + file ACL | Prior adapter servers and RDP host values |
| CVE undo items | **DPAPI** + file ACL | Policy DWORDs and the Follina backup path; wrap so a copied file is not readable JSON |
| `ms-msdt-follina-backup.reg` | File ACL only | Protocol-handler export, not a credential. Recovery imports it with `reg.exe`; wrapping it would need a decrypt-to-temp step |
| Config / session / browser-state JSON | File ACL + directory ACL | Preferences and posture, not secrets |
| Session logs and HTML reports | Directory ACL (inheritance) | Operator needs them readable for support. They may name adapters; they are not a vault |
| Home-gateway / CPE password | **Never stored** | Session-only `Read-Host`; discarded after the optional JSON action |
| `src\*.ps1` product source | **Never encrypted** | GPLv3; `MANIFEST.sha256` is integrity only |

BitLocker (full-disk) remains the right control for offline disk theft. Bastion DPAPI does not replace it.

### Config ACL (preferences, not secrets)

`Bastion-Config.json` stores menu choices (sections, DNS preference, catalog queue, optional custom paths). Those values are **not** treated as credentials, but Bastion still applies the same **SYSTEM + Administrators** ACL when saving so other local accounts cannot casually inspect custom install roots or StrictHandle exception paths. Full threat model: [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Related documentation

- [README - How to install](../README.md#how-to-install-properly)
- [Architecture (modular src, integrity)](ARCHITECTURE.md)
- [Browser policies and Encrypted Client Hello (ECH)](BROWSER-POLICIES-AND-ECH.md)
- [SECURITY.md](../SECURITY.md)
- In-app **Help → page 12 (Files and logs)** shows the **live path for this session**
