# Windows Server GPO Hardening & Attack Simulation Lab

A hands-on home lab project covering Windows Server / Active Directory hardening
through Group Policy, followed by a red-team style enumeration and credential
capture exercise against the hardened environment, with detection via Windows
Security event logs.

> Lab environment only. All testing was performed against virtual machines on
> an isolated host-only VirtualBox network. No real/production systems were
> involved.

## Lab Topology

| Host | Role | OS | Notes |
|---|---|---|---|
| WINSERVER | Domain Controller | Windows Server 2019 (Evaluation) | domain: `master.local` |
| DESKTOP-3LDMJPJ | Target workstation | Windows 10 (build 19041) | domain member |
| Kali Linux | Attacker | Kali rolling | host-only interface `vboxnet0` |

Network: VirtualBox Host-Only adapter, isolated from the internet.

## What's in this repo

- [`docs/01-gpo-hardening.md`](docs/01-gpo-hardening.md) — GPO configuration:
  User Rights Assignment, Security Options, Advanced Audit Policy, and the
  Domain Controllers GPO link-order fix.
- [`docs/02-enumeration.md`](docs/02-enumeration.md) — Kali-side enumeration
  against the hardened workstation (nmap, enum4linux-ng, smbclient, rpcclient)
  and what the hardening blocked vs. what it didn't.
- [`docs/03-detection.md`](docs/03-detection.md) — Correlating the attack
  commands with Windows Security event IDs (4625, 4624, 5152, 5156) via
  `Get-WinEvent` / `auditpol`.
- [`docs/04-llmnr-nbtns-attack.md`](docs/04-llmnr-nbtns-attack.md) — LLMNR/NBT-NS
  poisoning with Responder: why the earlier GPO hardening didn't stop it, and
  the remediation applied.
- [`scripts/`](scripts) — PowerShell helper scripts used during the lab
  (audit checks, log queries).

## Summary of results

**Hardening applied (GPO: `user rights assignment`)**
- User Rights Assignment: `Debug programs`, `Take ownership`, `Back up/Restore
  files` restricted to Administrators; `Deny log on locally` / `Deny access
  from network` applied to Guests.
- Security Options: anonymous SAM/share enumeration disabled, NTLMv2-only,
  UAC Admin Approval Mode enabled.
- Advanced Audit Policy: Logon, Credential Validation, File Share, Security
  Group Management, Sensitive Privilege Use, Special Logon.
- Fixed a GPO precedence issue where `Default Domain Controllers Policy` was
  overriding the custom GPO on the Domain Controller (link order).

**Attack simulation results**
- Anonymous SMB/RPC enumeration (`smbclient -N`, `rpcclient`, `enum4linux-ng`)
  was **blocked** (`STATUS_ACCESS_DENIED`) — confirming the hardening worked.
- `nmap` confirmed **SMB signing was enabled but not required**, a residual
  weakness (SMB relay risk) not covered by the initial hardening pass.
- **LLMNR/NBT-NS poisoning (Responder)** succeeded and captured an NTLMv2
  hash, demonstrating that SMB/RPC-level hardening does **not** protect
  against name-resolution poisoning — a different attack surface entirely.
- Remediation: disabled LLMNR via GPO (`Turn off multicast name resolution`)
  and NBT-NS via a GPO startup script.

**Detection**
- Every attack step left a corresponding trace in the Security event log:
  port scan → 5152/5156 (Filtering Platform), failed/anonymous auth → 4625 /
  4624 (`ANONYMOUS LOGON`), confirming that even blocked attacks are visible
  with the right audit policy enabled.

## Why this project

This was built to practice the full loop a defender/analyst goes through:
**harden → attack your own hardening → read the logs → find what's still
missing → fix it → re-test.** The LLMNR finding in particular is the key
takeaway: hardening one protocol (SMB/RPC) does not automatically secure
adjacent ones (name resolution).

## Disclaimer

Everything here was performed in a personal, isolated lab for learning
purposes. No credentials, hashes, or real hostnames from any production
environment are included. Captured hash values have been redacted in all
documentation.
