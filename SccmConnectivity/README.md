# Test-SccmConnectivity

A read-only check of the connection from a Windows PC to Configuration
Manager (SCCM/MECM). It covers the management points (MP), distribution
points (DP), software update points (SUP), the site server, the time,
the boundaries and the connection history.

The script **makes no changes**. To repair the problems that it finds, use
[Repair-SccmClient](../SccmClientRepair/README.md). It uses only parts that are built into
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
| 2. Client and Windows health | Services (WMI, CryptSvc, BITS, Windows Update), **provisioning mode** and SystemTaskExcludes (left over after a failed OSD), WMI repository (`winmgmt /verifyrepository`), pending reboot, free disk space, client cache size and use, last ccmsetup return code |
| 3. Time | Local time and time zone, W32Time service, time source, time difference to a domain controller. The time difference to each MP (HTTP `Date` header) is in section 5. 5 minutes or more = FAIL (Kerberos) |
| 4. Network and boundaries | Domain, **secure channel** (`nltest /sc_query`), AD site, IPv4 subnets, own DNS record, **WinHTTP proxy**, the boundary group cache of the client (`BoundaryGroupCache`), boundaries published in AD (subnets, AD sites, IP ranges), AD site in `LocationServices.log` compared to the real AD site |
| 5. Servers | Finds servers from all sources (see below). Then for each server: DNS, ping, TCP ports with connect time, WinHTTP proxy bypass, and an HTTP test for each role |
| 6. Connection history | Last heartbeat / hardware / software inventory / file collection report (proof of a successful upload), last machine policy request, registration, CcmMessaging errors (24 h), MP rotations, **error codes in all client logs with their meaning**, and a table of all servers in the logs with first seen / last seen / last error |
| 7. Summary | All warnings and failures, server results, exit code |

### Where the server lists come from

| Source | Roles |
| --- | --- |
| Parameters `-ManagementPoint`, `-DistributionPoint`, `-SiteServer`, `-SoftwareUpdatePoint` | as given |
| WMI `SMS_Authority` (current MP), `SMS_ActiveMPCandidate`, `SMS_MPProxyInformation`, `SMS_LookupMP` | MP |
| Registry `HKLM\SOFTWARE\Microsoft\CCMSetup\LastValidMP` | MP |
| Registry WSUS policy `WUServer` | SUP |
| Registry `HKLM\SOFTWARE\Microsoft\CCM\FSP\HostName` | FSP |
| Active Directory, System Management container (`mSSMSManagementPoint`) | MP |
| Client logs: URLs in LocationServices, ClientLocation, CAS, ContentTransferManager, DataTransferService, CcmMessaging, PolicyAgent, ClientIDManagerStartup, WUAHandler, ScanAgent (with rolled-over copies) | MP, DP, SUP, CMG, cloud DP |
| `ccmsetup.log`: UNC install source (`\\server\SMS_XXX` = site server) | SiteServer, InstallSource |
| **The MP list of each MP that answers** (`/SMS_MP/.sms_aut?mplist`). New MPs from this list are also tested | MP |

### Tests for each role

| Role | TCP | HTTP |
| --- | --- | --- |
| MP | 80, 443, 10123 | `/SMS_MP/.sms_aut?mplist` must give an MP list (with version and capabilities), `/SMS_MP/.sms_aut?mpcert` must give the MP certificate. The `Date` header is used for the time check |
| DP | 80, 443, 445 (info) | `/SMS_DP_SMSPKG$/`: 200, 401 or 403 = IIS and DP folder answer |
| SUP | port from the WSUS URL (or 8530/8531) | `/ClientWebService/client.asmx` |
| Site server | 135, 445 (info only: clients do not connect to the site server; client push uses these ports) | — |
| CMG / cloud DP | 443 | — |
| FSP | 80, 443 | — |

### Error codes in the logs

The script reads the error lines of all client logs of the last `-LogDays`
days (default 7) and counts each error code (`0x8.......`). It shows the 15
most frequent codes with the log, the last time and a sample line.

Meanings: a table of frequent codes (WinHTTP timeouts and connection errors,
TLS/certificate errors, CRL errors, keyset errors, access denied, content not
found), plus `0x8019xxxx` = BITS HTTP status and `0x8007xxxx` = Windows error
text. Network and certificate errors (`0x80072Exx`, `0x80072Fxx`, `0x8009xxxx`,
`0x8019xxxx`) also give a WARN.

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
  If a WinHTTP proxy is set, each server that is not in its bypass list gets a WARN,
  because the client traffic can go through the proxy.
- Provisioning mode **on** is a FAIL: the client then does not request policy.
  The result line shows the command to end it. The script itself changes nothing.
- Run as administrator, or some WMI classes and logs cannot be read.
