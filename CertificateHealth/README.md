# Test-CertificateHealth

A read-only check of the **machine certificates** of a Windows PC. These
services depend on them: ConfigMgr HTTPS, 802.1X EAP-TLS, VPN (IKEv2 / Always
On VPN), Wi-Fi and TLS. The script makes no changes and uses only parts that
are built into Windows (.NET X509 classes, certificate stores, ADSI, `certutil`).

## Run

Open PowerShell **as administrator** (the machine private keys need it):

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Test-CertificateHealth.ps1
.\Test-CertificateHealth.ps1 -SkipRevocation -IncludeUser   # fast, offline, also user certificates
.\Test-CertificateHealth.ps1 -ReportPath C:\Temp
```

Exit codes: `0` = all checks passed, `1` = warnings, `2` = failures.

## What it checks

| Section | Checks |
| --- | --- |
| 1. Time | Difference to a domain controller (a wrong time makes valid certificates "not yet valid" or "expired") |
| 2. Certificates | For each certificate in `LocalMachine\My` (and `CurrentUser\My` with `-IncludeUser`): days to expiry, **replacement** (a newer certificate with the same template), **private key opened** (finds "keyset does not exist" 0x80090016 and missing key rights), **chain with online revocation** (Revoked, UntrustedRoot, PartialChain, RevocationStatusUnknown, ...), RSA < 2048 bit, SHA-1, and for client authentication certificates: subject/SAN names this computer. Summary: one valid machine **Client Authentication** certificate |
| 3. ConfigMgr | `LocalMachine\SMS` certificates: expiry |
| 4. URLs | Every **CRL**, **OCSP** and **CA issuer** URL of the certificates and their CA certificates is tested with HTTP (direct, then through the WinHTTP proxy). A CRL is downloaded and read: its **next update** must be in the future. An expired CRL means that the CA does not publish, and all revocation checks fail |
| 5. Enrollment | Autoenrollment Group Policy (`AEPolicy`), task `CertificateServicesClient\SystemTask`, autoenrollment events (errors), **enterprise CAs from AD**: TCP 135 and `certutil -ping` |

### Special certificates

| Certificate | Check |
| --- | --- |
| Self-signed (subject = issuer), for example IIS Express or WinRM | Expiry only (a self-signed chain is not trusted by design) |
| Microsoft device identity (`MS-Organization-Access`, Intune MDM Device CA) | Expiry only. Entra ID and Intune renew them |
| Expired, with a newer replacement | INFO only |

### Typical findings

| Finding | Meaning / fix |
| --- | --- |
| `private key: Keyset does not exist` | The key is lost or has no access rights (0x80090016). Enroll the certificate again |
| `chain: RevocationStatusUnknown / OfflineRevocation` | The CRL or OCSP server cannot be reached from this network (see section 4) |
| **CRL EXPIRED** | The CA did not publish a new CRL. Fix it on the CA (publish the CRL, check the CDP location) |
| `chain: UntrustedRoot / PartialChain` | The root or intermediate CA is missing on the PC. Deploy it (GPO/Intune) |
| `expires in N day(s), no replacement yet` | Autoenrollment does not renew it: check section 5 |
| CA: TCP 135 closed / `certutil -ping` failed | Enrollment and renewal cannot reach the CA from this network (for example on VPN) |

## Notes

- The URLs are read from the DER data of the certificate extensions. The
  result is the same in all Windows languages.
- LDAP CRL URLs work only in the domain network. They are listed but not tested.
- `Repair-SccmClient.ps1` makes new ConfigMgr SMS certificates when they are expired.
