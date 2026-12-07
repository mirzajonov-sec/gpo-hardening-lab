# Detection: Reading the Attack Back Out of the Windows Event Log

All queries run locally on the target (`DESKTOP-3LDMJPJ`) via PowerShell,
after enabling the Advanced Audit Policy subcategories listed in
[`01-gpo-hardening.md`](01-gpo-hardening.md) plus `Filtering Platform
Connection` / `Filtering Platform Packet Drop` (temporarily, for the port
scan correlation — these generate a high volume of events and were disabled
again afterward).

Attacker IP in all logs: `192.168.56.1` (shows up as workstation name
`MASTER`, the Kali hostname).

## Query used

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,4776,4624,5140} `
  -MaxEvents 200 |
  Format-List TimeCreated,Id,Message
```

For the port-scan correlation:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=5152,5156} -MaxEvents 5000 |
  ForEach-Object {
    $m = $_.Message
    [pscustomobject]@{
      Id   = $_.Id
      Src  = [regex]::Match($m,'Source Address:\s+(\S+)').Groups[1].Value
    }
  } | Where-Object { $_.Src -eq '192.168.56.1' } |
  Group-Object Id | Select Name, Count
```

## Results

| Event ID | Count | What it showed |
|---|---|---|
| 4625 | 5 | Logon Type 3, `Sub Status 0xC0000064` (account does not exist). Includes both the Kali Linux shell username (via `smbclient -N`) and the deliberately wrong `fakeuser`. |
| 4624 (ANONYMOUS LOGON) | 6 | Logon Type 3, NTLM. The anonymous session authenticated at the logon level but could not reach any resource. |
| 5140 | 0 | No share access was ever logged — anonymous access never got far enough to touch `IPC$` or any share. |
| 5152 | 1994 | Packets dropped by Windows Firewall — corresponds almost exactly to 997 filtered ports × 2 SYN retries from `nmap -sS -p 1-1000`. |
| 5156 | 38 | Allowed connections — to the 3 open ports (135, 139, 445). |


![Event 4625 - failed logon (fakeuser)](../screenshots/10-event-4625.jpg)

![Event 5152/5156 counts](../screenshots/11-event-5152-5156-count.jpg)

## Detection rules derived from this

- **≥100 unique destination ports from one source IP within 60 seconds,
  Event ID 5152** → port scan.
- **4625 (Logon Type 3, Sub Status 0xC0000064) immediately followed by 4624
  with ANONYMOUS LOGON from the same source** → enumeration attempt.
- Any **ANONYMOUS LOGON (Logon Type 3)** from the network should be reviewed
  regardless of whether it succeeded in accessing a resource.
- **5140 with an anonymous or unexpected account accessing `IPC$`** → high
  severity signal (would indicate the anonymous-enumeration hardening had
  failed).

## Known limitations of this exercise

- Scans run before audit policy was enabled were not captured.
- 4776 (NTLM credential validation) did not appear in the sampled window —
  4625/4624 were sufficient evidence for this exercise.
- Filtering Platform auditing (5152/5156) is very high-volume and was
  disabled again after the correlation test — not recommended to run
  permanently without a SIEM to offload the log volume.
