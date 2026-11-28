# DockMacSync

PowerShell scripts for Windows laptops with a docking station (USB-C,
Thunderbolt or USB Ethernet dongle).

When a dock is connected, a scheduled task:

1. Gives the dock network adapter the **MAC address of the laptop** (the
   permanent MAC of the built-in Ethernet adapter, or a MAC that you set).
   This is like "MAC address pass-through", but it works with all docks
   whose driver supports a locally administered address.
2. Turns off **Energy-Efficient Ethernet (EEE)**, Green Ethernet, selective
   suspend and other power saving features that cause link drops.
3. **Restarts the adapter** one time when a setting changed.
4. Does a **health check**. If the link is up but there is no valid IPv4
   address (or, optional, no ping reply), it **flaps** the adapter (disable,
   then enable). A cooldown prevents a flap loop.

Why: DHCP reservations, 802.1X / NAC, port security and asset tools often
know the laptop by its MAC address. Without pass-through, each dock has a
different MAC.

## Files

| File | Purpose |
| --- | --- |
| `Install-DockMacSync.ps1` | Installs the script, writes the config, creates the scheduled task. |
| `Invoke-DockMacSync.ps1` | The worker. The task runs it as SYSTEM. You can also run it manually. |
| `Uninstall-DockMacSync.ps1` | Deletes the task and files. Can put the original adapter settings back. |

## Install

1. Copy the three `.ps1` files into one folder.
2. **Recommended:** disconnect the dock. Then the detection of the built-in
   adapter is easy.
3. Open PowerShell **as administrator** and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-DockMacSync.ps1 -RunNow
```

The installer shows the adapters and their roles, saves the laptop MAC in
the config, creates the task and (with `-RunNow`) runs it one time.

Other examples:

```powershell
# Laptop with no built-in Ethernet: give the MAC yourself
.\Install-DockMacSync.ps1 -LaptopMac 'C8-5B-76-12-34-56'

# Thunderbolt dock with an Intel I225 chip (PCIe, not USB) + ping test
.\Install-DockMacSync.ps1 -DockAdapterPatterns '*I225*' -PingTarget gateway

# Set the MAC only, keep EEE, no flap
.\Install-DockMacSync.ps1 -KeepEee -NoFlap
```

You can run the installer again at any time. It replaces the task and the
script and keeps your config (use `-ResetConfig` to start with defaults).

## Installed files

| Path | Content |
| --- | --- |
| `%ProgramData%\DockMacSync\Invoke-DockMacSync.ps1` | Worker script |
| `%ProgramData%\DockMacSync\config.json` | Configuration (see below) |
| `%ProgramData%\DockMacSync\state.json` | Original values of changed settings, time of last flap |
| `%ProgramData%\DockMacSync\Logs\DockMacSync.log` | Log (rotated at 1 MB, one old file kept) |

Only SYSTEM and Administrators can change files in this folder. This is
important: the task runs the script as SYSTEM.

## Scheduled task

The task `DockMacSync` runs as **SYSTEM** with these triggers:

| Trigger | Why |
| --- | --- |
| At startup (+30 s) | Dock already connected at boot |
| At logon (+15 s) | Safety |
| NetworkProfile event 10000 (+10 s) | A network connected |
| Power-Troubleshooter event 1 (+20 s) | Wake from sleep |
| Kernel-PnP event 410 (+20 s) | A device started (dock connected) |
| Every 5 minutes (`-IntervalMinutes`) | Safety net |

Only one instance runs at a time. The script is idempotent: when all
settings are correct, it changes nothing and does not restart the adapter.
If Windows does not accept the event triggers, the installer uses only the
time-based triggers and shows a warning.

## How the script finds the adapters

Only wired (802.3), physical, present adapters are used. The first rule that
applies sets the role:

1. Name or description matches `ExcludeAdapterPatterns` → **Ignored**
   (for example a phone that shares its connection over USB)
2. Permanent MAC = `LaptopMac` → **Laptop**
3. Matches `LaptopAdapterName` → **Laptop**
4. Device is on the USB bus → **Dock**
5. Description matches `DockAdapterPatterns` → **Dock**
6. All others: the first one (PCI bus first) → **Laptop**, the rest → **Other**

Check the result:

```powershell
& "$env:ProgramData\DockMacSync\Invoke-DockMacSync.ps1" -ListAdapters | Format-Table
```

If there is more than one dock adapter, only one gets the laptop MAC (the one
with a link first). The script removes the laptop MAC from the others.

## Configuration (`config.json`)

Edit the file as administrator. The next run uses the new values.
JSON has no comments, so the keys are described here.

| Key | Default | Description |
| --- | --- | --- |
| `LaptopMac` | auto | MAC to give to the dock adapter. The installer fills it in. |
| `LaptopAdapterName` | `""` | Name/description (wildcards) of the built-in adapter. Empty = auto. |
| `DockAdapterPatterns` | `*USB*`, `*Dock*`, `*Thunderbolt*`, `*ASIX*`, `*DisplayLink*` | Description patterns for dock adapters that are not on the USB bus. |
| `ExcludeAdapterPatterns` | `*Virtual*`, `*Hyper-V*`, `*VPN*`, `*RNDIS*`, `*iPhone*`, `*Thunderbolt*Networking*`, ... | Adapters that the script never touches (virtual adapters, phone tethering, Thunderbolt IP networking). This rule has priority over all other rules. |
| `DockDevicePatterns` | `[]` | Optional. A PnP device with a matching friendly name must be present (for example `*WD19*`). |
| `SetMac` | `true` | Set the laptop MAC on the dock adapter. |
| `SkipIfLaptopAdapterUp` | `true` | Do not set the MAC when the built-in adapter also has a link (prevents a duplicate MAC on the network). |
| `DisableEee` | `true` | Turn off EEE and related power saving features. |
| `PowerSavingKeywords` | `*EEE`, `EEELinkAdvertisement`, `AdvancedEEE`, `EnableGreenEthernet`, `*SelectiveSuspend`, ... | Driver keywords to turn off. These do not change with the Windows language. |
| `PowerSavingDisplayPattern` | regex | More properties to turn off, by English display name. |
| `DisableDevicePowerManagement` | `true` | Clear "Allow the computer to turn off this device to save power". |
| `FlapIfUnhealthy` | `true` | Do the health check and flap when necessary. |
| `LinkWaitSeconds` | `30` | Wait for the link after a restart or flap. |
| `DhcpGraceSeconds` | `20` | Wait for a valid IPv4 address before "unhealthy". |
| `FlapDownSeconds` | `5` | Time the adapter stays disabled during a flap. |
| `MaxFlapAttempts` | `2` | Maximum flaps in one run. |
| `FlapCooldownMinutes` | `15` | Minimum time between two health-check flaps. |
| `PingTarget` | `""` | `""` = no ping, `gateway` = default gateway, or a host/IP. |
| `LogPath` | `%ProgramData%\DockMacSync\Logs\DockMacSync.log` | Log file. |
| `LogMaxKB` | `1024` | Log size before rotation. |
| `StatePath` | `%ProgramData%\DockMacSync\state.json` | State file. |
| `DebugLog` | `false` | Write adapter details to the log. |

The script only sets a power saving property to a value that means "off"
(for example `Disabled`, `Off`, or registry value `0` for a known keyword).
A property with no "off" value (for example "EEE Max Support Speed") is not
changed.

## Test and troubleshoot

```powershell
$w = "$env:ProgramData\DockMacSync\Invoke-DockMacSync.ps1"

& $w -ListAdapters | Format-Table   # roles of the adapters, no changes
& $w -WhatIf                        # dry run: shows what would change
& $w -Verbose                       # normal run with details
Get-Content "$env:ProgramData\DockMacSync\Logs\DockMacSync.log" -Tail 50
Get-ScheduledTaskInfo -TaskName DockMacSync   # LastTaskResult 0 = OK, 1 = error
```

| Problem | What to do |
| --- | --- |
| "No dock network adapter found" | Look at `-ListAdapters`. Add the adapter description to `DockAdapterPatterns`. |
| Wrong adapter is "Laptop" | Set `LaptopMac` or `LaptopAdapterName`. |
| "uses MAC ..., not ..." after restart | The driver does not support a changed MAC. Install a newer driver, or use "MAC Address Pass-Through" in the BIOS/UEFI. |
| "The built-in adapter also has a link" | Disconnect the built-in Ethernet cable, or set `SkipIfLaptopAdapterUp` to `false` (not recommended). |
| "Cannot read the config file" | `config.json` is not valid JSON. Fix it, or run the installer again with `-ResetConfig`. |
| Flaps but still no IP address | The problem is not the adapter: check cable, switch port, DHCP, 802.1X. The cooldown stops repeated flaps. |

## Uninstall

```powershell
# Connect the dock first, so the settings can be put back.
& "$env:ProgramData\DockMacSync\Uninstall-DockMacSync.ps1" -RevertChanges
```

Without `-RevertChanges`, the adapter settings stay as they are. If a dock
adapter is not present, the uninstaller keeps the files so you can connect
that dock and run it again.

## Important

- Do not connect the built-in Ethernet port and the dock to the same network
  at the same time: two adapters with one MAC cause problems
  (`SkipIfLaptopAdapterUp` protects against this).
- Each dock gets its settings when it is first seen. The settings stay on the
  device in the registry, so the next connection is fast.
- Requirements: Windows 10/11, Windows PowerShell 5.1, administrator rights
  for installation.
