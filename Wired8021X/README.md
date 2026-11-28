# Test-Wired8021X

A read-only check of **wired 802.1X** (port authentication with NPS/RADIUS
or another NAC) on a Windows PC. It covers the built-in adapter and dock
adapters. It makes no changes and uses only parts that are built into Windows.

## Run

Open PowerShell **as administrator** (needed for `netsh lan export` and the
secure channel test):

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Test-Wired8021X.ps1
.\Test-Wired8021X.ps1 -EventDays 30 -ReportPath C:\Temp
```

Exit codes: `0` = all checks passed, `1` = warnings, `2` = failures.

## What it checks

| Section | Checks |
| --- | --- |
| 1. Services | Wired AutoConfig (`dot3svc`) runs and starts **Automatic**; EAP (`EapHost`) is not disabled; a Group Policy wired network policy exists or not |
| 2. Wired adapters | Status, bus (**USB = dock/dongle**), link speed, current MAC and permanent MAC (a changed MAC, for example by DockMacSync, is what MAB/NAC sees) |
| 3. 802.1X profiles | For each adapter, from the exported profile XML (`netsh lan export profile`): 802.1X on/off, enforced, authentication mode (machine, user, machineOrUser, guest), EAP method (EAP-TLS, PEAP + MSCHAPv2/TLS, TTLS, ...), **trusted root CA thumbprints must be in the Root/AuthRoot store**, server names |
| 4. Computer account | Secure channel (`nltest /sc_query`), needed for PEAP-MSCHAPv2 machine authentication; list of machine certificates with Client Authentication |
| 5. Authentication state | `netsh lan show interfaces`: succeeded, failed, authenticating, network does not support authentication |
| 6. Events | `Microsoft-Windows-Wired-AutoConfig/Operational` of the last `-EventDays` days: errors, warnings, adapter, reason codes (newest 25 in a table) |

### Typical findings

| Finding | Meaning / fix |
| --- | --- |
| **Dock adapter without 802.1X profile** while the built-in adapter has one | Profiles that were added per interface (`netsh lan add profile ... interface=`) do not move to a new adapter. Each new dock is a new adapter. Use a **Group Policy wired network policy** (it applies to all wired adapters), or add the profile to the dock adapter |
| Trusted root CA not in the store | Server validation of the NPS certificate fails. Deploy the root CA (GPO or Intune) |
| No machine certificate (EAP-TLS) | Check the autoenrollment with `Test-CertificateHealth.ps1` |
| Secure channel fails (PEAP-MSCHAPv2 machine auth) | The computer password is wrong: `Repair-SccmClient.ps1 -Action SecureChannel`, or join the domain again |
| dot3svc not Automatic | After a restart, 802.1X does not start until the service starts |
| "Network does not support authentication" | The switch port does not use 802.1X (or uses MAB only) |

## Deep analysis

Collect a trace while you reproduce the problem:

```powershell
netsh ras set tracing * enabled
# reproduce (unplug/plug the cable, dock again)
netsh ras set tracing * disabled
# files: %WINDIR%\tracing
```

`New-SupportBundle.ps1` collects the Wired-AutoConfig event log and the
`netsh lan` output too.

## Notes

- The netsh and event texts are in the language of Windows. The script reads
  the XML profiles and the reason codes, which are the same in all
  languages. Some state texts are classified in English only; in other
  languages they are shown as INFO.
- The script does not check the switch or the RADIUS server. It shows the
  client side, which is the most frequent cause of problems with docks.
