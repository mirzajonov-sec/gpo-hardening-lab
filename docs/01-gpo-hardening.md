# GPO Hardening

GPO name: `user rights assignment`
Linked to: `master.local` domain root, and the `Domain Controllers` OU.

## 1. GPO precedence issue on the Domain Controller

Initially the custom GPO was linked only at the domain root. `gpresult /h`
showed that for the Domain Controller, several settings (Back up files,
Restore files, Take ownership) were actually being won by the built-in
**Default Domain Controllers Policy**, not by our GPO — because GPOs linked
directly to the `Domain Controllers` OU take precedence over ones inherited
from the domain root, unless link order says otherwise.

**Fix:**
1. Linked `user rights assignment` directly to the `Domain Controllers` OU.
2. In the OU's **Linked Group Policy Objects** tab, moved it above
   `Default Domain Controllers Policy` in link order (lower number wins).
3. Re-ran `gpresult /h` and confirmed `Winning GPO` was now
   `user rights assignment` for all six settings below.

## 2. User Rights Assignment

`Computer Configuration → Policies → Windows Settings → Security Settings →
Local Policies → User Rights Assignment`

| Right | Value | Purpose |
|---|---|---|
| Debug programs | Administrators | Prevents arbitrary process memory access (credential dumping risk) |
| Take ownership of files or other objects | Administrators | Limits ability to seize ownership of arbitrary objects |
| Back up files and directories | Administrators | Prevents using backup privilege as an ACL bypass |
| Restore files and directories | Administrators | Same, for restore |
| Deny log on locally | Guests | Blocks local interactive logon for Guest accounts |
| Deny access to this computer from the network | Guests | Blocks network logon for Guest accounts |

![User Rights Assignment in GPMC](../screenshots/01-user-rights-assignment.jpg)

`Allow log on locally` and `Allow log on through Remote Desktop Services`
were intentionally left untouched, since this GPO also applies to the Domain
Controller — a misconfiguration there could lock out legitimate admin access.

## 3. Security Options

| Setting | Value |
|---|---|
| Network access: Do not allow anonymous enumeration of SAM accounts and shares | Enabled |
| Network security: LAN Manager authentication level | Send NTLMv2 response only. Refuse LM & NTLM |
| User Account Control: Run all administrators in Admin Approval Mode | Enabled |
| Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings | Enabled |

The last setting is required for Advanced Audit Policy (below) to actually
take effect, instead of being overridden by the legacy Audit Policy.

![Network access / Network security options](../screenshots/02-security-options-network.jpg)

![Force audit policy subcategory settings: Enabled](../screenshots/03-security-options-audit-force.jpg)

![UAC: Run all administrators in Admin Approval Mode: Enabled](../screenshots/04-security-options-uac.jpg)

## 4. Advanced Audit Policy

`Computer Configuration → Policies → Windows Settings → Security Settings →
Advanced Audit Policy Configuration → Audit Policies`

| Category / Subcategory | Setting | Event IDs |
|---|---|---|
| Account Management → Audit Security Group Management | Success, Failure | 4728, 4732, 4756 |
| Privilege Use → Audit Sensitive Privilege Use | Success, Failure | 4673, 4674 |
| Logon/Logoff → Audit Special Logon | Success | 4672 |
| Logon/Logoff → Audit Logon | Success, Failure | 4624, 4625 |
| Account Logon → Audit Credential Validation | Success, Failure | 4776 |
| Object Access → Audit File Share | Success, Failure | 5140 |


![Advanced Audit Policy summary](../screenshots/05-advanced-audit-policy.jpg)

Verified with:
```powershell
auditpol /get /subcategory:"Logon","Credential Validation","File Share"
```

![auditpol output](../screenshots/06-auditpol-verify.jpg)

## 5. Remaining items (not covered in this pass)

- Password Policy (Default Domain Policy currently: 7 chars min, 42-day max age)
- Account Lockout Policy
- Screen lock policy
- Windows Firewall policy via GPO (firewall was on by default, not GPO-managed)
- Removable media restrictions
- PowerShell logging (Script Block / Module / Transcription)
- WSUS / Defender ASR policy
