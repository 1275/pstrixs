# Test-SccmConnectivity

A read-only check of the connection from a Windows PC to Configuration
Manager (SCCM/MECM). It covers the management points (MP), distribution
points (DP), software update points (SUP), the site server, the time,
the boundaries and the connection history.

The script **makes no changes**. It uses only parts that are built into
Windows: CIM/WMI, the registry, ADSI, .NET and `w32tm.exe`.
It does **not** install or import modules from the internet.

## Run

Open PowerShell **as administrator**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Test-SccmConnectivity.ps1
```

More examples:

```powershell
# Also test the site server, save a .txt and .json report
.\Test-SccmConnectivity.ps1 -SiteServer cm01.contoso.com -ReportPath C:\Temp

# Client not installed: test a known MP and DP
.\Test-SccmConnectivity.ps1 -ManagementPoint mp01.contoso.com -DistributionPoint dp01.contoso.com

# Only DNS/ping/TCP, no HTTP, no AD
.\Test-SccmConnectivity.ps1 -SkipHttp -SkipActiveDirectory

# Use in another script
$r = .\Test-SccmConnectivity.ps1 -PassThru
$r.Results | Where-Object Status -eq 'FAIL'
```

Exit codes: `0` = all OK, `1` = warnings, `2` = failures.

## What it checks

| Section | Checks |
| --- | --- |
| 1. Client | CcmExec service, client version, assigned site, current MP, client ID, SMS certificates (expiry), PKI client certificate, CcmEval result |
| 2. Time | Local time and time zone, W32Time service, time source, time difference to a domain controller. The time difference to each MP (HTTP `Date` header) is in section 4. 5 minutes or more = FAIL (Kerberos) |
| 3. Network and boundaries | Domain, AD site, IPv4 subnets, the boundary group cache of the client (`BoundaryGroupCache`), boundaries published in AD (subnets, AD sites, IP ranges), AD site in `LocationServices.log` compared to the real AD site |
| 4. Servers | Finds servers from all sources (see below). Then for each server: DNS, ping, TCP ports and an HTTP test for each role |
| 5. Connection history | Last heartbeat / hardware / software inventory / file collection report (proof of a successful upload), last machine policy request, registration, CcmMessaging errors (24 h), and a table of all servers in the logs with first seen / last seen / last error |
| 6. Summary | All warnings and failures, server results, exit code |

### Where the server lists come from

| Source | Roles |
| --- | --- |
| Parameters `-ManagementPoint`, `-DistributionPoint`, `-SiteServer`, `-SoftwareUpdatePoint` | as given |
| WMI `SMS_Authority` (current MP), `SMS_ActiveMPCandidate`, `SMS_MPProxyInformation`, `SMS_LookupMP` | MP |
| Registry `HKLM\SOFTWARE\Microsoft\CCMSetup\LastValidMP` | MP |
| Registry WSUS policy `WUServer` | SUP |
| Active Directory, System Management container (`mSSMSManagementPoint`) | MP |
| Client logs: URLs in LocationServices, ClientLocation, CAS, ContentTransferManager, DataTransferService, CcmMessaging, PolicyAgent, ClientIDManagerStartup, WUAHandler, ScanAgent (with rolled-over copies) | MP, DP, SUP, CMG, cloud DP |
| `ccmsetup.log`: UNC install source (`\\server\SMS_XXX` = site server) | SiteServer, InstallSource |
| **The MP list of each MP that answers** (`/SMS_MP/.sms_aut?mplist`). New MPs from this list are also tested | MP |

### Tests for each role

| Role | TCP | HTTP |
| --- | --- | --- |
| MP | 80, 443, 10123 | `/SMS_MP/.sms_aut?mplist` must give an MP list. The `Date` header is used for the time check |
| DP | 80, 443, 445 (info) | `/SMS_DP_SMSPKG$/`: 200, 401 or 403 = IIS and DP folder answer |
| SUP | port from the WSUS URL (or 8530/8531) | `/ClientWebService/client.asmx` |
| Site server | 135, 445 (info only: clients do not connect to the site server; client push uses these ports) | — |
| CMG / cloud DP | 443 | — |

## Notes

- **Log activity is not the same as success.** "Last seen" means that the
  server is in a log line. Use the inventory and heartbeat report dates for
  proof of a successful connection.
- AD only contains the boundaries of boundary groups that are used for
  **site assignment**. A WARN here is not always a problem. The boundary
  group cache (section 3) shows what the MP told the client.
- An HTTPS MP that requires a client certificate gives HTTP 403 to this
  script. The result is then WARN, not FAIL: the TLS connection works.
- HTTPS tests use the certificate validation of Windows. A certificate
  error is shown as "no answer" with the reason.
- The HTTP tests use a direct connection. Use `-UseProxy` to use the system proxy.
- Run as administrator, or some WMI classes and logs cannot be read.
