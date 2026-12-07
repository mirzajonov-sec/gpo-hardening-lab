# Enumeration Against the Hardened Target

Target: `DESKTOP-3LDMJPJ` (Windows 10, build 19041), domain member of
`master.local`, IP `192.168.56.102`. Attacker: Kali Linux, IP `192.168.56.1`.

## Commands and results

| Command | Result |
|---|---|
| `nmap -sV -sC -p- 192.168.56.102` | Open: 135, 139, 445, 5040, 5357, 49664–49670. **65,523 ports filtered** (Windows Firewall silently drops). No LDAP/RDP/WinRM exposed. |
| `enum4linux-ng -A 192.168.56.102` | Null session: `STATUS_ACCESS_DENIED`. SMB1 disabled. Unauthenticated info still leaked: hostname, domain (`master.local`), FQDN, OS build, MAC address. |
| `nxc smb 192.168.56.102` | Confirmed Windows 10 / Server 2019 build 19041 x64. |
| `nmap -p445 --script smb2-security-mode 192.168.56.102` | **"Message signing enabled but not required"** — residual weakness, not addressed by the initial hardening pass. |
| `smbclient -L //192.168.56.102 -N` | `NT_STATUS_ACCESS_DENIED` — anonymous share listing blocked. |
| `rpcclient -U "" -N 192.168.56.102 -c "enumdomusers"` | `NT_STATUS_ACCESS_DENIED` — anonymous user enumeration blocked. |
| `smbclient -L //192.168.56.102 -U fakeuser%wrongpass` | `NT_STATUS_LOGON_FAILURE` — deliberate bad-credential attempt, used later to correlate against the event log. |
| `nmap -sS -p 1-1000 192.168.56.102` | 3 ports open, 997 filtered — re-run specifically to generate a clean log sample for the detection phase. |

## Screenshots

![nmap full scan](../screenshots/07-nmap-full-scan.jpg)

![SMB signing enabled but not required](../screenshots/08-nmap-smb-signing.jpg)

![smbclient / rpcclient: access denied](../screenshots/09-smbclient-rpcclient-denied.jpg)

## Takeaways

- **Anonymous enumeration hardening worked**: no share list, no user list
  could be pulled without credentials.
- **Basic host/domain info is still exposed** via SMB/NetBIOS negotiation
  itself — this is protocol behavior, not something Group Policy alone
  removes.
- **SMB signing being "enabled but not required"** is a real gap: it still
  allows SMB relay attacks. `enum4linux-ng` reported the opposite
  (`required: true`), which turned out to be inaccurate — `nmap`'s result was
  treated as authoritative since it comes from direct protocol negotiation.
