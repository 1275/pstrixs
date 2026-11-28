# pstrixs

PowerShell tools for Windows endpoints in a managed company environment
(ConfigMgr/SCCM, co-management, 802.1X, VPN, docks).

All tools:

- use only parts that are built into Windows (no modules from the internet)
- run on Windows 10/11 with Windows PowerShell 5.1 (PowerShell 7 also works)
- have full help: `Get-Help .\<script>.ps1 -Full`
- write a `.txt` and `.json` report with `-ReportPath` (the check scripts)
- use the exit codes `0` = OK, `1` = warnings, `2` = failures

| Tool | Type | Purpose |
| --- | --- | --- |
| [DockMacSync](DockMacSync/README.md) | changes settings (scheduled task) | Gives the dock network adapter the laptop MAC address, turns off EEE / power saving, flaps the adapter when the network does not work |
| [Test-SccmConnectivity](SccmConnectivity/README.md) | read-only check | ConfigMgr client health, time, boundaries, MP/DP/SUP/site server tests, server lists, connection history, error codes in the client logs |
| [Repair-SccmClient](SccmClientRepair/README.md) | repairs (with `-WhatIf`) | Services, WMI, provisioning mode, time, secure channel, SMS certificates, policy reset, cache, identity reset, reinstall |
| [New-SupportBundle](SupportBundle/README.md) | collects (read-only) | One zip with logs, event logs, command output, registry, WMI and the reports of the check scripts |
| [Test-Wired8021X](Wired8021X/README.md) | read-only check | Wired 802.1X: services, profiles per adapter (built-in and dock), EAP method, trusted root CAs, certificates, state, events |
| [Test-CertificateHealth](CertificateHealth/README.md) | read-only check | Machine certificates: expiry and renewal, private keys, chain and revocation, CRL/OCSP access, autoenrollment, CAs |
| [Test-RemoteNetwork](RemoteNetwork/README.md) | read-only check | Remote/VPN: location, VPN, full/split tunnel, DNS/NRPT, route to company servers, proxy/PAC, NCSI, MTU, firewall |

## Helpdesk workflow

```powershell
# 1. Find the problem (ConfigMgr client)
.\SccmConnectivity\Test-SccmConnectivity.ps1

# 2. Repair it (first look at the plan with -WhatIf)
.\SccmClientRepair\Repair-SccmClient.ps1 -WhatIf
.\SccmClientRepair\Repair-SccmClient.ps1 -RunCheckAfter

# 3. Network, 802.1X, VPN or certificate problem?
.\Wired8021X\Test-Wired8021X.ps1
.\RemoteNetwork\Test-RemoteNetwork.ps1
.\CertificateHealth\Test-CertificateHealth.ps1

# 4. Escalate: one zip for the ticket (it runs the checks too)
.\SupportBundle\New-SupportBundle.ps1 -TicketId INC0012345
```

Keep the folder structure of this repository: `New-SupportBundle.ps1` and
`Repair-SccmClient.ps1 -RunCheckAfter` find the check scripts in the
neighbour folders.

## Security notes

- The scripts that run as administrator or SYSTEM write only to folders that
  only SYSTEM and Administrators can change. The owner of these folders is
  Administrators, and a folder that is a link (junction) is refused.
- Repair-SccmClient starts ccmsetup.exe only with a valid Microsoft signature.
- The scripts are ASCII text: Windows PowerShell 5.1 reads a file without a
  BOM as ANSI. Keep them ASCII when you edit them (or save with a UTF-8 BOM).

## Status

The scripts were checked with a static structure check (brackets, strings,
here-strings, line continuation, format operator, ASCII). They were **not
run on Windows yet**. Test them first on one PC, with `-WhatIf` where
available.
