# LLMNR / NBT-NS Poisoning (Responder)

This is the key finding of the project: the hardening in
[`01-gpo-hardening.md`](01-gpo-hardening.md) — anonymous enumeration
lockdown, NTLMv2-only, SMB1 disabled — has **zero effect** on this attack,
because it targets a completely different layer: fallback name resolution,
not SMB/RPC authentication.

## Why it works

When a Windows host tries to resolve a hostname that isn't in DNS, it falls
back to broadcast/multicast name resolution:

1. LLMNR (Link-Local Multicast Name Resolution)
2. NBT-NS (NetBIOS Name Service)
3. mDNS

Any host on the local segment can answer these broadcast queries. If an
attacker answers first claiming to be the requested host, the victim
proceeds to authenticate to the attacker — handing over an NTLMv2 hash in
the process.

## Attack steps

1. Identify the host-only interface on Kali:
   ```
   ip a
   ```
   (`vboxnet0`, IP `192.168.56.1`)

2. Start Responder:
   ```
   sudo responder -I vboxnet0 -wrf
   ```

3. On the Windows target, trigger a lookup for a name that doesn't exist on
   the network (simulating a typo'd UNC path, a common real-world trigger):
   ```
   \\fileserver\test
   ```

4. Responder answers the LLMNR/NBT-NS/mDNS broadcast, the Windows host
   authenticates via WebDAV, and an NTLMv2 hash is captured:
   ```
   [WebDAV] NTLMv2 Username : MASTER\<redacted>
   [WebDAV] NTLMv2 Hash     : <redacted>
   ```
   (Hash value redacted here — it represents real captured credential
   material, even in a lab, and should never be committed to a public repo.)


![Responder poisoning LLMNR/mDNS/NBT-NS answers](../screenshots/12-responder-poisoning.jpg)

![Captured NTLMv2 hash (redacted)](../screenshots/13-responder-hash-redacted.png)

## Why the earlier hardening didn't stop this

| Control applied | Does it affect LLMNR/NBT-NS poisoning? |
|---|---|
| Anonymous SAM/share enumeration disabled | No — this is a different protocol entirely |
| NTLMv2-only | No — NTLMv2 is exactly what gets captured here |
| SMB1 disabled | No |
| SMB signing | Partially related to relay, not to the initial capture |

This is the core lesson: hardening SMB/RPC authentication does not secure
name resolution. They're separate attack surfaces and need separate fixes.

## Remediation applied

### 1. Disable LLMNR (GPO)

`Computer Configuration → Policies → Administrative Templates → Network →
DNS Client → Turn off multicast name resolution` → **Enabled**


![GPO: Turn off multicast name resolution = Enabled](../screenshots/14-llmnr-gpo-disabled.jpg)

Verified on the target:
```powershell
Get-DnsClientGlobalSetting | Select EnableMulticast
# False
```

### 2. Disable NBT-NS (GPO Startup Script)

There's no built-in Administrative Template toggle for NBT-NS, since it's
per-adapter. Applied via a GPO startup script instead:

```powershell
# disable-netbios.ps1
Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled = True" |
  ForEach-Object { $_.SetTcpipNetbios(2) }
```

Linked under `Computer Configuration → Policies → Windows Settings →
Scripts (Startup/Shutdown) → Startup`. Requires a reboot to apply (WMI/NetBT
parameters are read at boot).

Verified after reboot:
```powershell
Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
  Select Description, TcpipNetbiosOptions
# TcpipNetbiosOptions = 2
```

### 3. (Optional, not yet applied) Block mDNS

Outbound firewall rule blocking UDP/5353 via GPO, to close the third
fallback path.

## Re-test

After applying both fixes and re-running Responder with the same trigger
(`\\fileserver\test`), no `[LLMNR]` or `[NBT-NS]` poisoned-answer lines
should appear, and no hash should be captured — confirming the fix.
