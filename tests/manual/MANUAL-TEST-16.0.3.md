# Bastion 16.0.3 manual test checklist

This is the hands-on check of 16.0.3 before release. It is for the Bastion team, not for
customers, so it is not in the release zip. Run it on a spare Windows 11 PC or a test virtual
machine, never on a PC you rely on. The full 16.0.2 checklist (`MANUAL-TEST-16.0.2.md`) still
applies; this list adds only what 16.0.3 changed.

Text marked **should look like** comes from Bastion: the exact words may differ a little, but
the meaning must be the same. If you see something different, stop and write down what you saw.

## 1. Automatic DNS comes back as automatic

1. In Windows Settings, set the network connection's **DNS server assignment** to
   **Automatic (DHCP)**. In an administrator PowerShell, run
   `Get-DnsClientServerAddress -AddressFamily IPv4` and note the servers (they come from your
   network).
2. Start Bastion with the `.bat`, run a DNS Apply (main menu **D**, then **A**, Quad9).
3. Run Undo. **Should look like:** "prior DNS was automatic/empty; reset to DHCP".
4. Settings shows **DNS server assignment: Automatic (DHCP)** again, and no DNS server is set
   by hand. In the registry, `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\<adapter>`
   has an empty `NameServer`.

## 2. Hand-set DNS still comes back with encrypted DNS

1. Set the connection's DNS by hand to `1.1.1.1` and `1.0.0.1`.
2. DNS Apply (Quad9), then Undo.
3. Settings shows `1.1.1.1` and `1.0.0.1` again, each with **DNS over HTTPS** on and
   **Fallback to plaintext** off (as in 16.0.2).
4. Turn **Fallback to plaintext** on in Settings and save. Confirm that websites still load.

## 3. CVE revert removes only the empty keys it created

1. Check that `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint` does not exist.
2. Main menu **C**, apply the PrintNightmare fix. The key now exists with its values.
3. Recovery **7**, reverse all. The key is gone.
4. Repeat with the key created by hand first (empty). After the revert the key is still there.

## 4. Recovery LAN screen on Windows in another language

On Windows with another display language (for example French), Recovery (main menu **9**) >
**3** Network > LAN screen: turning Network Discovery on turns on only the rules Windows turns
on by default, and turning it off locks them again. It must not say "no firewall group named".
