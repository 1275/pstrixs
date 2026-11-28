# Test-RemoteNetwork

A read-only check of the network of a PC that works **remote or on VPN**.
It shows where the PC is, if the VPN works, and **which interface Windows
really uses** to reach each company server. It makes no changes and uses
only parts that are built into Windows.

## Run

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Test-RemoteNetwork.ps1
.\Test-RemoteNetwork.ps1 -Target fs01.contoso.com:445, https://intranet.contoso.com -ReportPath C:\Temp
```

Administrator rights are not necessary for most checks. Run the script as the
signed-in user to see the user proxy settings. Exit codes: `0` = all checks
passed, `1` = warnings, `2` = failures.

## What it checks

| Section | Checks |
| --- | --- |
| 1. Location | Network profiles (DomainAuthenticated / Private / Public). Result: **in the company network**, **remote with VPN** or **remote without VPN**. VPN connected but no DomainAuthenticated profile = WARN (domain firewall profile and Group Policy). Wi-Fi details and weak signal |
| 2. VPN | Windows VPN profiles (tunnel type, split tunneling, DNS suffix), VPN adapters of other vendors (Cisco, Palo Alto GlobalProtect, Fortinet, Ivanti/Pulse, Zscaler, WireGuard, OpenVPN, Check Point, ...), **RasClient errors with the meaning of the code** (691, 809, 812, 868, 13801, 13806, ...) |
| 3. Routes | Default routes with route and interface metric: **full tunnel** or **split tunnel** |
| 4. DNS | DNS servers and suffix per interface, suffix search list, NRPT rules, resolution of the domain and of the DC SRV records |
| 5. Company servers | Domain controllers (from SRV, ports 88, 389, 445, 135), ConfigMgr MP (80, 443), SUP (WSUS port), your `-Target` values. For each: DNS, **the interface that Windows uses** (`Find-NetRoute`), TCP ports with connect time, HTTP for URLs. An internal address that is **not reached through the VPN** = WARN (split tunnel route missing, or the home network uses the same address range) |
| 6. Proxy | WinHTTP proxy, user or machine proxy, **PAC file** (download, must contain `FindProxyForURL`), WPAD names |
| 7. Internet | NCSI web probe (`msftconnecttest.com`) and DNS probe (`dns.msftncsi.com`): finds captive portals and DNS filters. Active probing disabled = WARN |
| 8. MTU | Interface MTU and the **path MTU** to a company server (ping with "do not fragment"). Below 1300 = WARN: TLS, SMB and downloads can hang |
| 9. Firewall | Profiles on or off |

### Typical findings

| Finding | Meaning / fix |
| --- | --- |
| Internal address not reached through the VPN | Add the network to the split tunnel routes of the VPN profile. Or the home network uses the same range (for example 192.168.1.0/24) |
| VPN error 809 | UDP 500/4500 (IKEv2) or TCP 443 (SSTP) is blocked on the local network or the hotel Wi-Fi |
| VPN error 13801 / 13806 | Machine certificate problem: run `Test-CertificateHealth.ps1` |
| No DomainAuthenticated profile on VPN | The DCs cannot be reached for the network location check: check DNS (NRPT) and the routes to the DCs |
| Path MTU low | Set a lower MTU on the VPN interface, or MSS clamping on the VPN gateway |
| NCSI web probe gives other content | A captive portal: open a browser and sign in, then connect the VPN |

## Notes

- `-SkipInternet` skips the Microsoft NCSI probes (the same probes that Windows uses itself).
- The script runs `Find-NetRoute` with the IPv4 address of each server. IPv6-only targets are not tested.
- As SYSTEM, the "user" proxy settings are the settings of the SYSTEM account, and the script says so.
