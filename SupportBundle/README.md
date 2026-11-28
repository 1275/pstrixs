# New-SupportBundle

Collects the logs and diagnostic data of a PC into **one zip file** for a
support ticket. Helpdesk runs one command and attaches one file.

The script only reads and copies. It changes nothing on the PC except the
output folder. It uses only parts that are built into Windows.

## Run

Open PowerShell **as administrator**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\New-SupportBundle.ps1 -TicketId INC0012345
```

The zip file is written to `%ProgramData%\SupportBundle\`, for example
`INC0012345_PC042_20261129-101500.zip`. The script shows the path, the size
and the SHA256 hash.

More examples:

```powershell
# Copy the zip to a support share (as SYSTEM: the computer account needs write access)
.\New-SupportBundle.ps1 -CopyTo \\fs01\SupportBundles$

# Faster: no check scripts, events of 3 days only
.\New-SupportBundle.ps1 -SkipChecks -EventLogDays 3

# Also decode WindowsUpdate.log (takes some minutes)
.\New-SupportBundle.ps1 -IncludeWindowsUpdateLog
```

Exit codes: `0` = zip created, `1` = zip created but some items failed,
`2` = no zip created.

## Contents

| Folder | Contents |
| --- | --- |
| `00_README.txt`, `manifest.csv` | What is in the bundle; each item with its result (`OK`, `Missing`, `Skipped`, `Failed`, `Timeout`), size and time |
| `system\` | `summary.txt` (Windows version, model, serial, domain, AD site, ConfigMgr client, IPs, disks, pending reboot) and CSV files: services, processes, installed software, hotfixes, drivers, **problem devices**, disks, certificates (no keys), network adapters, **advanced adapter properties** (EEE etc.), network profiles, VPN connections |
| `commands\` | `ipconfig /all`, `route print`, `netstat -ano`, `netsh` (WinHTTP proxy, LAN/802.1X, WLAN, firewall, NRPT, MTU), `nltest`, `w32tm`, `dsregcmd /status`, `gpresult` (HTML), `manage-bde -status`, `bitsadmin`, `systeminfo` |
| `logs\` | ConfigMgr client logs (also task sequence logs), ccmsetup, Intune Management Extension, `C:\_SMSTaskSequence\Logs`, Windows Update ETL + ReportingEvents, CBS, DISM, **setupapi** (driver installs, docks), Panther, and the logs of DockMacSync and Repair-SccmClient |
| `eventlogs\` | `.evtx` of the last `-EventLogDays` days: System, Application, Group Policy, NetworkProfile, NCSI, DHCP, Wired-AutoConfig (802.1X), WLAN, Time-Service, BITS, Windows Update, MDM, Entra ID (AAD), Device Registration, certificate lifecycle, CAPI2, Netlogon, Kernel-PnP, BitLocker. With locale data, so they open on another PC |
| `registry\` | `.reg` exports: CCM, CCMSetup, SMS, Windows Update policy, MDM PolicyManager, Enrollments, WinHTTP proxy, autoenrollment policy, Netlogon parameters |
| `wmi\` | JSON snapshot of the ConfigMgr client: client, authority, MP candidates, boundary groups, cache, inventory status, schedules, software updates |
| `checks\` | Reports of the check scripts of this repository, if they are found next to the script or in the repository: Test-SccmConnectivity, Test-CertificateHealth, Test-Wired8021X, Test-RemoteNetwork |

## Limits

| Parameter | Default | Effect |
| --- | --- | --- |
| `-LogDays` | 14 | Only log files changed in the last 14 days |
| `-EventLogDays` | 7 | Only events of the last 7 days |
| `-MaxFileMB` | 200 | A larger single file is skipped (shown in the manifest) |
| `-MaxTotalMB` | 2048 | The script stops to copy log files at this total |

Each command has a timeout (for example 240 s for `gpresult`). A command that
does not end in time is stopped and marked `Timeout`.

## Privacy

**Not collected:** the Security event log, process command lines,
passwords, private keys.

**Collected:** computer and user names, IP addresses, installed software,
log text, policy settings. Handle the bundle like other internal support data.

## Notes

- Logs that the ConfigMgr client has open are copied with shared read
  access, so the copy works while the client runs.
- The default output folder gets Administrators as owner and an ACL that
  only allows SYSTEM and Administrators to change it. A folder that is a link
  (junction) is refused.
- Without administrator rights, many items are `Missing` or `Failed`.
  The manifest shows which.
