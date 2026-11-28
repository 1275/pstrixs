# Repair-SccmClient

Finds and repairs common problems of the Configuration Manager (SCCM/MECM)
client. Each step first checks for a problem, and changes something **only
when there is a problem**. It is the partner of
[Test-SccmConnectivity](../SccmConnectivity/README.md):

1. `Test-SccmConnectivity.ps1` – find the problem
2. `Repair-SccmClient.ps1` – repair it
3. `Test-SccmConnectivity.ps1` – confirm (or use `-RunCheckAfter`)

The script uses only parts that are built into Windows and the client
(WMI/CIM, the registry, `sc.exe`, `winmgmt.exe`, `w32tm.exe`, `nltest.exe`).

## Run

Open PowerShell **as administrator**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass

.\Repair-SccmClient.ps1 -WhatIf          # dry run: shows problems and fixes, changes nothing
.\Repair-SccmClient.ps1                  # find and fix the common problems
.\Repair-SccmClient.ps1 -RunCheckAfter   # same, then run the connection check
```

More examples:

```powershell
# Also reset the policy (for example when deployments do not arrive)
.\Repair-SccmClient.ps1 -Action Auto, ResetPolicy

# Delete cache content that was not used for 30 days
.\Repair-SccmClient.ps1 -Action ClearCache -CacheOlderThanDays 30

# Cloned PC with a duplicate GUID: new client identity
.\Repair-SccmClient.ps1 -Action ResetIdentity

# Install the client again if the other steps cannot repair it
.\Repair-SccmClient.ps1 -AllowReinstall -ManagementPoint mp01.contoso.com

# Always install again, from a share
.\Repair-SccmClient.ps1 -Action Reinstall -CcmSetupPath \\cm01\SMS_ABC\Client
```

Exit codes: `0` = no problem / all repaired / `-WhatIf`, `1` = a step failed
or needs manual work, `2` = the script stopped (task sequence runs, fatal error).

## Steps

Steps of `-Action Auto` (default), in this sequence:

| Step | Check | Repair |
| --- | --- | --- |
| `Services` | Winmgmt, CryptSvc, BITS, wuauserv, CcmExec are not disabled; Winmgmt, CryptSvc, CcmExec run | Set the default start type (`sc.exe config`), start the service |
| `Wmi` | `winmgmt /verifyrepository` is consistent; `root\ccm` can be read | `winmgmt /salvagerepository`. **Never** `/resetrepository` (it deletes all WMI data) |
| `ProvisioningMode` | Provisioning mode is off, `SystemTaskExcludes` is empty (both stay set after a failed OSD) | `SetClientProvisioningMode($false)`, clear `SystemTaskExcludes` |
| `TimeSync` | Time difference to a domain controller < `-MaxTimeSkewSeconds` (60) | Start W32Time, `w32tm /resync /rediscover` |
| `SecureChannel` | `nltest /sc_query:<domain>` works | `nltest /sc_reset:<domain>` |
| `Certificates` | SMS certificates are not expired or missing | Delete them, restart CcmExec, wait for new certificates |
| `TriggerActions` | – | Machine policy request + evaluation, heartbeat, refresh MP and locations, send state messages |

Steps that run **only when you ask for them** (`-Action <name>`):

| Step | What it does |
| --- | --- |
| `ResetPolicy` | Hard policy reset (`ResetPolicy`, uFlags 1): all policy is deleted and requested again |
| `ClearCache` | Deletes cache content that is not in use (and older than `-CacheOlderThanDays`) |
| `ResetIdentity` | Deletes `SMSCFG.ini` and the SMS certificates: the client gets a new GUID. Delete the old record in the console |
| `RestartClient` | Restarts CcmExec |
| `Reinstall` | `ccmsetup.exe /mp:<MP> /forceinstall SMSSITECODE=<site> SMSMP=<MP>` (or your `-InstallArguments`) |

With `-Action Auto -AllowReinstall`, `Reinstall` runs only when the client is
still broken at the end (not installed, CcmExec does not run, or `root\ccm`
cannot be read).

ccmsetup.exe source, in this sequence: `-CcmSetupPath`,
`%WINDIR%\ccmsetup\ccmsetup.exe`, then a download from the MP
(`https://<MP>/CCM_Client/ccmsetup.exe`, then `http://`).

## Safety

- `-WhatIf` shows each change and does not do it.
- The script **stops when a task sequence runs** (TSManager / smstsmgr).
  Provisioning mode is normal during OSD. Use `-Force` only for a stuck task sequence.
- On a **site system** (site server, MP, DP, ...) the steps `Certificates`,
  `ResetIdentity` and `Reinstall` are not done (unless `-Force`).
- **ccmsetup.exe must have a valid Microsoft signature**, or it is not started.
  A downloaded file is checked before it runs.
- The log and the setup files are in `%ProgramData%\SccmClientRepair`. The
  script makes Administrators the owner of this folder and allows only SYSTEM
  and Administrators to change it. A folder that is a link (junction) is
  refused. This prevents that a normal user prepares the folder to make
  the script (as administrator) write or run files in another place.
- A start type set by a Group Policy comes back at the next policy refresh.
  Then fix the policy.

## Log

`%ProgramData%\SccmClientRepair\Logs\Repair-SccmClient.log`, in CMTrace
format (open it with CMTrace or OneTrace). At 2 MB the log is renamed to
`.lo_`. With `-RunCheckAfter`, the report of the check is saved in the same folder.

## Notes

- `ResetIdentity` makes a new client record in ConfigMgr. Delete the old
  record (and check the duplicate hardware ID settings of the site).
- After `Reinstall` with return code 7, a reboot is necessary.
- `TimeSync` cannot repair a very large time difference when the time
  service refuses it (`MaxPosPhaseCorrection` / `MaxNegPhaseCorrection`).
  Look at the System event log (Time-Service).
