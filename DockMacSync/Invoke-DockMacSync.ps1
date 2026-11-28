#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Gives the docking station network adapter the MAC address of the laptop,
    turns off Energy-Efficient Ethernet (EEE) and related power saving, and
    restarts ("flaps") the adapter when the network does not work.

.DESCRIPTION
    This is the worker script. The scheduled task that Install-DockMacSync.ps1
    creates runs this script as SYSTEM. You can also run it manually.

    Each run does these steps, in this sequence:

      1. Find the wired, physical network adapters.
      2. Put each adapter in a role:
           Laptop  - the built-in Ethernet adapter of the laptop.
           Dock    - an adapter in a dock or a USB/Thunderbolt Ethernet dongle.
           Other   - an adapter that the script does not touch.
           Ignored - an adapter that matches ExcludeAdapterPatterns.
      3. If there is no Dock adapter, stop. (No dock is connected.)
      4. Find the laptop MAC address (from config.json, or from the
         permanent (burned-in) MAC address of the Laptop adapter).
      5. Select one Dock adapter as the target (the adapter with a link
         is selected first).
      6. Make sure that no other Dock adapter also uses the laptop MAC
         address. Two adapters with the same MAC address on one network
         cause problems.
      7. Turn off EEE, Green Ethernet, selective suspend and other power
         saving features on all Dock adapters.
      8. Set the "NetworkAddress" (locally administered address) of the
         target adapter to the laptop MAC address.
      9. If step 6, 7 or 8 changed a setting, restart the adapter one time.
     10. Make sure that the adapter now uses the laptop MAC address.
     11. Do a health check. If the link is up but the adapter has no valid
         IPv4 address (or, optional, no ping reply), disable and enable the
         adapter ("flap"). There is a cooldown to prevent a flap loop.

    The script is idempotent: when all settings are already correct, it
    changes nothing and does not restart the adapter.

    All settings come from config.json (next to this script by default).
    Run the script with -InitConfig to write a config file that contains all
    keys with their default values. See README.md for a description of each key.

    The script records the original value of each setting that it changes
    in state.json. Uninstall-DockMacSync.ps1 -RevertChanges uses these
    records to put the original values back.

.PARAMETER ConfigPath
    Path of the JSON configuration file. Default: config.json in the same
    folder as this script. If the file does not exist, the defaults are used.

.PARAMETER ListAdapters
    Show how the script classifies each wired adapter, then stop.
    The script makes no changes. Use this to troubleshoot detection.

.PARAMETER InitConfig
    Write the configuration file (defaults plus the values that are already
    in the file), then stop. The script makes no changes to adapters.

.PARAMETER NoFlap
    Do not do the health check and do not flap the adapter in this run.

.PARAMETER WhatIf
    Show what the script would change, but do not change it.

.EXAMPLE
    .\Invoke-DockMacSync.ps1 -ListAdapters
    Shows the role of each adapter (Laptop, Dock, Other, Ignored).

.EXAMPLE
    .\Invoke-DockMacSync.ps1 -WhatIf -Verbose
    Dry run. Shows the changes that the script would make.

.EXAMPLE
    .\Invoke-DockMacSync.ps1
    Normal run. This is what the scheduled task does.

.NOTES
    Exit codes : 0 = success, or no dock found, or another instance is running.
                 1 = an error occurred. Look in the log file.
    Log file   : %ProgramData%\DockMacSync\Logs\DockMacSync.log (default).
    Requires   : Windows 10/11, Windows PowerShell 5.1 (or PowerShell 7),
                 the NetAdapter module, administrator or SYSTEM rights.

    About the MAC address:
      Windows uses the "NetworkAddress" registry value of an adapter as a
      locally administered MAC address. Not all drivers support it. If the
      driver does not support it, the script logs an error after the
      restart because the MAC address did not change. Most Realtek and ASIX
      USB Ethernet chips (used in most docks) support it.

    About EEE:
      Driver keyword names are different for each vendor. The script finds
      the settings by keyword (PowerSavingKeywords) and by display name
      (PowerSavingDisplayPattern). It only sets a value that means "off".
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ConfigPath = (Join-Path -Path $PSScriptRoot -ChildPath 'config.json'),
    [switch]$ListAdapters,
    [switch]$InitConfig,
    [switch]$NoFlap
)

$ErrorActionPreference = 'Stop'

#region ---------------------------------------------------------------- Defaults
# Default configuration. config.json overrides these values key by key.
# A key that is not in config.json keeps its default value.
$DefaultConfig = [ordered]@{
    # Laptop MAC address to give to the dock adapter. 12 hex digits, any
    # separators (for example "AA-BB-CC-DD-EE-FF"). Empty = auto-detect from
    # the permanent MAC address of the built-in Ethernet adapter.
    # The installer fills this in automatically.
    LaptopMac                    = ''

    # Name or description (wildcards allowed) of the built-in adapter.
    # Empty = auto-detect (a wired adapter on the PCI bus that is not a dock).
    LaptopAdapterName            = ''

    # An adapter on the USB bus is always a dock adapter. An adapter on
    # another bus (for example a Thunderbolt dock with a PCIe Ethernet chip)
    # is a dock adapter only when its description matches one of these.
    DockAdapterPatterns          = @('*USB*', '*Dock*', '*Thunderbolt*', '*ASIX*', '*DisplayLink*')

    # Adapters that match one of these (name or description) are never touched.
    # This list has priority over all other rules. It contains virtual adapters,
    # phone tethering (USB, RNDIS) and Thunderbolt IP networking.
    ExcludeAdapterPatterns       = @('*Virtual*', '*Hyper-V*', '*VPN*', '*TAP-*', '*Wintun*', '*WireGuard*', '*Bluetooth*',
                                     '*Loopback*', '*Npcap*', '*Remote NDIS*', '*RNDIS*', '*Mobile Device*', '*iPhone*',
                                     '*Android*', '*Thunderbolt*Networking*')

    # Optional. If not empty, a PnP device whose friendly name matches one of
    # these must be present, or the script thinks that no dock is connected.
    # Example: @('*WD19*', '*ThinkPad USB-C Dock*')
    DockDevicePatterns           = @()

    # Give the dock adapter the laptop MAC address.
    SetMac                       = $true

    # Do not set the MAC when the built-in adapter also has a link. Two
    # adapters with the same MAC address on one network cause problems.
    SkipIfLaptopAdapterUp        = $true

    # Turn off EEE and the other power saving features below.
    DisableEee                   = $true

    # Driver keywords for EEE and related power saving features.
    # These names do not change with the Windows language.
    PowerSavingKeywords          = @('*EEE', 'EEE', 'EEELinkAdvertisement', 'AdvancedEEE', 'EnableGreenEthernet',
                                     'GreenEthernet', 'PowerSavingMode', 'ReduceSpeedOnPowerDown', 'SipsEnabled',
                                     'ULPMode', 'EnableGigaLite', 'GigaLite', '*SelectiveSuspend', 'IdlePowerSaving')

    # Regular expression for display names of more power saving features
    # (English driver names only).
    PowerSavingDisplayPattern    = 'Energy[\s-]?Efficient|\bEEE\b|Green Ethernet|Power Saving Mode|Selective Suspend|Gigabit Lite|Ultra Low Power|System Idle Power|Idle Power Saving'

    # Clear "Allow the computer to turn off this device to save power".
    DisableDevicePowerManagement = $true

    # Do the health check and flap the adapter if it is not healthy.
    FlapIfUnhealthy              = $true

    # Seconds to wait for the link after a restart or a flap.
    LinkWaitSeconds              = 30

    # Seconds to wait for a valid IPv4 address before the adapter is unhealthy.
    DhcpGraceSeconds             = 20

    # Seconds the adapter stays disabled during a flap.
    FlapDownSeconds              = 5

    # Maximum number of flaps in one run.
    MaxFlapAttempts              = 2

    # Minimum minutes between two health-check flaps (prevents a flap loop,
    # for example when the network itself is down).
    FlapCooldownMinutes          = 15

    # Optional ping test in the health check:
    #   ''        = no ping test (default; some gateways block ping)
    #   'gateway' = ping the default gateway of the dock adapter
    #   any other = host name or IP address to ping
    PingTarget                   = ''

    # Log file, maximum size before rotation, and state file.
    # Environment variables such as %ProgramData% are expanded.
    LogPath                      = '%ProgramData%\DockMacSync\Logs\DockMacSync.log'
    LogMaxKB                     = 1024
    StatePath                    = '%ProgramData%\DockMacSync\state.json'

    # Write DEBUG lines (adapter details) to the log file.
    DebugLog                     = $false
}

# Regular expression for driver display values that mean "off".
# \u00E9 = the letter e with an acute accent. The script file must stay ASCII:
# Windows PowerShell 5.1 reads a file without a BOM as ANSI, not as UTF-8.
$OffValuePattern = '^\s*(Disabled?|Off|Deaktiviert|Aus|D[e\u00E9]sactiv[e\u00E9]|Desactivado|Disattivato|Uitgeschakeld)\s*$'

# NdisPhysicalMedium values of wireless adapters (WLAN, WWAN, native 802.11, Bluetooth).
$WirelessMediums = @(1, 8, 9, 10)

# Keyword of the locally administered MAC address.
$MacKeyword = 'NetworkAddress'
#endregion

#region ----------------------------------------------------------------- Logging
function Write-Log {
    <#
    .SYNOPSIS
        Writes a line to the log file and to the console.
        DEBUG lines go to the log file only when DebugLog is true.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('DEBUG', 'INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    if ($Level -eq 'DEBUG' -and -not $script:Config.DebugLog) {
        Write-Verbose -Message $Message
        return
    }
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogFile) {
        # -WhatIf:$false: the log must also be written during a dry run.
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -WhatIf:$false -ErrorAction Stop } catch { }
    }
    switch ($Level) {
        'ERROR' { Write-Host $line -ForegroundColor Red }
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        'DEBUG' { Write-Host $line -ForegroundColor DarkGray }
        default { Write-Host $line }
    }
}

function Initialize-Log {
    <#
    .SYNOPSIS
        Creates the log folder and rotates the log file when it is too large.
        One old file (<name>.1) is kept.
    #>
    param([string]$Path, [int]$MaxKB)
    $script:LogFile = $Path
    try {
        $dir = Split-Path -Path $Path -Parent
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null
        }
        if ((Test-Path -LiteralPath $Path) -and ((Get-Item -LiteralPath $Path).Length -gt ($MaxKB * 1KB))) {
            Move-Item -LiteralPath $Path -Destination ($Path + '.1') -Force -WhatIf:$false
        }
    }
    catch {
        Write-Warning "Cannot prepare the log file '$Path': $($_.Exception.Message)"
    }
}
#endregion

#region ------------------------------------------------------------------ Helpers
function ConvertTo-NormalizedMac {
    <#
    .SYNOPSIS
        Converts a MAC address to 12 upper-case hex digits without separators
        ("aa-bb-cc-dd-ee-ff" -> "AABBCCDDEEFF").
        With -AllowEmpty, an empty or bad value gives '' (no exception).
    #>
    param([string]$Mac, [switch]$AllowEmpty)
    $clean = ([string]$Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($clean.Length -eq 12) { return $clean }
    if ($AllowEmpty) { return '' }
    throw "'$Mac' is not a valid MAC address (12 hex digits are necessary)."
}

function Test-UsableMac {
    <#
    .SYNOPSIS
        True if the MAC is a unicast address and is not all zeros.
        A multicast MAC (lowest bit of the first byte set) does not work as
        an adapter address.
    #>
    param([string]$Mac)
    if ($Mac -eq '000000000000') { return $false }
    $firstByte = [Convert]::ToInt32($Mac.Substring(0, 2), 16)
    return (($firstByte -band 1) -eq 0)
}

function Format-Mac {
    # "AABBCCDDEEFF" -> "AA-BB-CC-DD-EE-FF" (for readable log lines).
    param([string]$Mac)
    if ($Mac.Length -ne 12) { return $Mac }
    return (($Mac -split '(..)' | Where-Object { $_ }) -join '-')
}

function Test-WildcardMatch {
    # True if $Value matches one of the wildcard patterns (case-insensitive).
    param([string]$Value, [string[]]$Patterns)
    foreach ($p in @($Patterns)) {
        if ($p -and $Value -like $p) { return $true }
    }
    return $false
}

function Remove-ArrayTypeData {
    # Windows PowerShell 5.1 can write arrays as {"value":[...],"Count":n}
    # in ConvertTo-Json. Removing this type data prevents that.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
    }
}

function ConvertTo-UtcDate {
    # Reads a date from state.json. PowerShell 7 already converts ISO
    # strings to [datetime]; Windows PowerShell 5.1 does not.
    param($Value)
    if (-not $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    try {
        return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    }
    catch { return $null }
}
#endregion

#region ---------------------------------------------------------- Config / state
function Get-Config {
    <#
    .SYNOPSIS
        Returns the configuration: defaults, then the values from the JSON
        file. Each value is converted to the type of its default value.
    #>
    param([string]$Path)
    $cfg = [ordered]@{}
    foreach ($key in $DefaultConfig.Keys) { $cfg[$key] = $DefaultConfig[$key] }

    if (Test-Path -LiteralPath $Path) {
        try {
            $text = Get-Content -LiteralPath $Path -Raw
            if (-not $text -or -not $text.Trim()) { throw 'The file is empty.' }
            $json = $text | ConvertFrom-Json
        }
        catch {
            throw "Cannot read the config file '$Path': $($_.Exception.Message) Fix the file, or run the installer with -ResetConfig."
        }
        foreach ($prop in $json.PSObject.Properties) {
            if (-not $cfg.Contains($prop.Name)) {
                Write-Warning "Unknown key '$($prop.Name)' in '$Path'. It is ignored."
                continue
            }
            $default = $DefaultConfig[$prop.Name]
            $value = $prop.Value
            if ($default -is [array])    { $cfg[$prop.Name] = [string[]]@($value | Where-Object { $null -ne $_ }) }
            elseif ($default -is [bool]) { $cfg[$prop.Name] = [bool]$value }
            elseif ($default -is [int])  { $cfg[$prop.Name] = [int]$value }
            else                         { $cfg[$prop.Name] = [string]$value }
        }
    }
    return $cfg
}

function Save-Config {
    # Writes the full configuration (all keys) to the JSON file.
    param([string]$Path)
    $dir = Split-Path -Path $Path -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null
    }
    Remove-ArrayTypeData
    $script:Config | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $Path -Encoding UTF8 -WhatIf:$false
}

function Get-State {
    <#
    .SYNOPSIS
        Reads state.json. The state contains:
          LastFlapUtc - time of the last health-check flap (for the cooldown).
          Changes     - original values of the settings that this script
                        changed (used by Uninstall-DockMacSync.ps1 -RevertChanges).
    #>
    $state = @{ LastFlapUtc = $null; Changes = New-Object System.Collections.ArrayList }
    if (Test-Path -LiteralPath $script:StateFile) {
        try {
            $json = Get-Content -LiteralPath $script:StateFile -Raw | ConvertFrom-Json
            $state.LastFlapUtc = $json.LastFlapUtc
            if ($json.Changes) {
                foreach ($c in @($json.Changes)) { [void]$state.Changes.Add($c) }
            }
        }
        catch {
            Write-Log -Level WARN "Cannot read the state file '$($script:StateFile)': $($_.Exception.Message). A new state is used."
        }
    }
    return $state
}

function Save-State {
    try {
        $dir = Split-Path -Path $script:StateFile -Parent
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null
        }
        Remove-ArrayTypeData
        $out = [ordered]@{ LastFlapUtc = $script:State.LastFlapUtc; Changes = @($script:State.Changes) }
        $out | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:StateFile -Encoding UTF8 -WhatIf:$false
    }
    catch {
        Write-Log -Level WARN "Cannot write the state file '$($script:StateFile)': $($_.Exception.Message)"
    }
}

function Add-OriginalSetting {
    <#
    .SYNOPSIS
        Records the original value of a setting before the script changes it.
        Only the first value is kept: a later run does not replace the true
        original with a value that this script set.
        The adapter is identified by its permanent MAC, or by its PnP device
        ID when the driver reports no permanent MAC (DeviceKey).
    #>
    param(
        $Item,
        [ValidateSet('Advanced', 'PowerManagement')][string]$Kind,
        [string]$Keyword,
        [string]$OldValue
    )
    $exists = @($script:State.Changes | Where-Object {
            ($_.DeviceKey -eq $Item.DeviceKey -or (-not $_.DeviceKey -and $_.PermanentMac -and $_.PermanentMac -eq $Item.PermanentMac)) -and
            $_.Keyword -eq $Keyword
        })
    if ($exists.Count -gt 0) { return }
    [void]$script:State.Changes.Add([pscustomobject]@{
        DeviceKey    = $Item.DeviceKey
        PermanentMac = $Item.PermanentMac
        PnPDeviceID  = $Item.PnPDeviceID
        Description  = $Item.Description
        Kind         = $Kind
        Keyword      = $Keyword
        OldValue     = $OldValue
        RecordedUtc  = (Get-Date).ToUniversalTime().ToString('o')
    })
}
#endregion

#region -------------------------------------------------------- Adapter detection
function Get-AdapterInventory {
    <#
    .SYNOPSIS
        Returns one object for each wired, physical, present adapter, with a
        Role (Laptop, Dock, Other, Ignored) and the Reason for that role.

    .DESCRIPTION
        Rules, in this sequence (the first rule that applies sets the role):
          1. Name or description matches ExcludeAdapterPatterns -> Ignored
          2. Permanent MAC is the same as LaptopMac in the config -> Laptop
          3. Name or description matches LaptopAdapterName       -> Laptop
          4. The device is on the USB bus                         -> Dock
          5. Description matches DockAdapterPatterns              -> Dock
          6. All other adapters are laptop candidates. If no adapter has the
             Laptop role yet, the first candidate (PCI bus first) becomes
             Laptop. The other candidates become Other.
    #>
    $cfg = $script:Config
    $cfgMac = ConvertTo-NormalizedMac -Mac $cfg.LaptopMac -AllowEmpty

    $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
            $_.Status -ne 'Not Present' -and
            $_.MediaType -eq '802.3' -and
            ($WirelessMediums -notcontains [int]$_.NdisPhysicalMedium)
        })

    $items = @(foreach ($a in $adapters) {
            $desc = [string]$a.InterfaceDescription
            $name = [string]$a.Name
            $pnp = [string]$a.PnPDeviceID
            $perm = ConvertTo-NormalizedMac -Mac ([string]$a.PermanentAddress) -AllowEmpty
            $cur = ConvertTo-NormalizedMac -Mac ([string]$a.MacAddress) -AllowEmpty

            $bus = 'Other'
            if ($pnp -like 'USB\*') { $bus = 'USB' }
            elseif ($pnp -like 'PCI\*') { $bus = 'PCI' }

            if ((Test-WildcardMatch -Value $desc -Patterns $cfg.ExcludeAdapterPatterns) -or
                (Test-WildcardMatch -Value $name -Patterns $cfg.ExcludeAdapterPatterns)) {
                $role = 'Ignored'; $reason = 'Matches ExcludeAdapterPatterns'
            }
            elseif ($cfgMac -and $perm -eq $cfgMac) {
                $role = 'Laptop'; $reason = 'Permanent MAC is LaptopMac from config'
            }
            elseif ($cfg.LaptopAdapterName -and ($name -like $cfg.LaptopAdapterName -or $desc -like $cfg.LaptopAdapterName)) {
                $role = 'Laptop'; $reason = 'Matches LaptopAdapterName'
            }
            elseif ($bus -eq 'USB') {
                $role = 'Dock'; $reason = 'Device is on the USB bus'
            }
            elseif (Test-WildcardMatch -Value $desc -Patterns $cfg.DockAdapterPatterns) {
                $role = 'Dock'; $reason = 'Description matches DockAdapterPatterns'
            }
            else {
                $role = 'LaptopCandidate'; $reason = "Built-in type adapter ($bus bus)"
            }

            $deviceKey = $perm
            if (-not $deviceKey) { $deviceKey = $pnp }

            [pscustomobject]@{
                Name           = $name
                Role           = $role
                Reason         = $reason
                Status         = [string]$a.Status
                Bus            = $bus
                MacAddress     = $cur
                PermanentMac   = $perm
                Description    = $desc
                InterfaceIndex = $a.InterfaceIndex
                PnPDeviceID    = $pnp
                DeviceKey      = $deviceKey
            }
        })

    # Rule 6: select one laptop adapter from the candidates.
    if (-not ($items | Where-Object { $_.Role -eq 'Laptop' })) {
        $candidates = @($items | Where-Object { $_.Role -eq 'LaptopCandidate' } |
                Sort-Object -Property @{ Expression = { if ($_.Bus -eq 'PCI') { 0 } else { 1 } } }, Name)
        if ($candidates.Count -gt 0) {
            $candidates[0].Role = 'Laptop'
            $candidates[0].Reason += ', auto-selected'
            if ($candidates.Count -gt 1) {
                $names = ($candidates | ForEach-Object { $_.Name }) -join ', '
                Write-Log -Level WARN (("More than one adapter can be the built-in adapter ({0}). '{1}' is used. " +
                    'Set LaptopMac or LaptopAdapterName in the config to be sure.') -f $names, $candidates[0].Name)
            }
        }
    }
    foreach ($i in $items) {
        if ($i.Role -eq 'LaptopCandidate') {
            $i.Role = 'Other'
            $i.Reason = 'Not a dock adapter and not selected as the laptop adapter'
        }
    }
    return $items
}

function Test-DockDevicePresent {
    # True if DockDevicePatterns is empty, or a matching PnP device is present.
    $patterns = @($script:Config.DockDevicePatterns | Where-Object { $_ })
    if ($patterns.Count -eq 0) { return $true }
    $found = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
            Where-Object { Test-WildcardMatch -Value ([string]$_.FriendlyName) -Patterns $patterns })
    if ($found.Count -gt 0) {
        Write-Log -Level DEBUG "Dock device found: $($found[0].FriendlyName)"
        return $true
    }
    return $false
}

function Resolve-LaptopMac {
    # Returns the MAC address to give to the dock adapter (12 hex digits).
    param($Inventory)
    if ($script:Config.LaptopMac) {
        return (ConvertTo-NormalizedMac -Mac $script:Config.LaptopMac)
    }
    $laptop = @($Inventory | Where-Object { $_.Role -eq 'Laptop' })
    if ($laptop.Count -eq 0 -or -not $laptop[0].PermanentMac) {
        throw ('Cannot find the built-in Ethernet adapter, so the laptop MAC address is unknown. ' +
            'Set LaptopMac in the config file (for example "AA-BB-CC-DD-EE-FF").')
    }
    return $laptop[0].PermanentMac
}
#endregion

#region ------------------------------------------------------- Adapter settings
function Get-AdvancedPropertySafe {
    # Returns one advanced property (also hidden ones), or $null.
    param([string]$AdapterName, [string]$Keyword)
    Get-NetAdapterAdvancedProperty -Name $AdapterName -AllProperties -RegistryKeyword $Keyword -ErrorAction SilentlyContinue |
        Select-Object -First 1
}

function Set-AdapterMac {
    <#
    .SYNOPSIS
        Sets the NetworkAddress (locally administered MAC) of an adapter.
        Returns $true if a change was made (a restart is then necessary).

    .DESCRIPTION
        If the driver shows "Network Address" in its advanced properties, that
        property is set. If not, the script creates the NetworkAddress
        registry value. Many drivers read it although they do not show it.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Item, [string]$Mac)

    $prop = Get-AdvancedPropertySafe -AdapterName $Item.Name -Keyword $MacKeyword
    $old = ''
    if ($prop) { $old = [string](@($prop.RegistryValue) | Select-Object -First 1) }

    if (-not $PSCmdlet.ShouldProcess("$($Item.Name) ($($Item.Description))", "Set MAC address to $(Format-Mac $Mac)")) {
        return $false
    }

    Add-OriginalSetting -Item $Item -Kind Advanced -Keyword $MacKeyword -OldValue $old

    if ($prop) {
        try {
            Set-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $MacKeyword -RegistryValue $Mac -NoRestart -ErrorAction Stop
        }
        catch {
            # Hidden value that Set- cannot change: remove it and create it again.
            Remove-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $MacKeyword -AllProperties -NoRestart -ErrorAction Stop
            New-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $MacKeyword -RegistryValue $Mac -RegistryDataType String -NoRestart -ErrorAction Stop | Out-Null
        }
    }
    else {
        Write-Log "Driver does not show 'Network Address'. Creating the NetworkAddress registry value."
        New-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $MacKeyword -RegistryValue $Mac -RegistryDataType String -NoRestart -ErrorAction Stop | Out-Null
    }
    Write-Log "Set MAC address of '$($Item.Name)' to $(Format-Mac $Mac) (was: $(if ($old) { Format-Mac $old } else { 'hardware default' }))."
    return $true
}

function Clear-MacOverride {
    <#
    .SYNOPSIS
        Removes the NetworkAddress override, so the adapter uses its own
        hardware MAC again. Returns $true if a change was made.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Item)
    $prop = Get-AdvancedPropertySafe -AdapterName $Item.Name -Keyword $MacKeyword
    if (-not $prop -or -not (@($prop.RegistryValue) | Where-Object { $_ })) { return $false }
    if (-not $PSCmdlet.ShouldProcess("$($Item.Name) ($($Item.Description))", 'Remove MAC address override')) { return $false }
    try {
        Reset-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $MacKeyword -NoRestart -ErrorAction Stop
    }
    catch {
        Remove-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $MacKeyword -AllProperties -NoRestart -ErrorAction Stop
    }
    Write-Log "Removed MAC address override from '$($Item.Name)'."
    return $true
}

function Disable-PowerSaving {
    <#
    .SYNOPSIS
        Turns off EEE and related power saving features on one adapter.
        Returns $true if a change was made (a restart is then necessary).

    .DESCRIPTION
        A property is processed when its keyword is in PowerSavingKeywords,
        or its display name matches PowerSavingDisplayPattern.
        The "off" value is found like this:
          1. A display value that means off (Disabled, Off, ...).
          2. Keyword match only: the registry value "0".
        If no "off" value is found, the property is not changed
        (for example "EEE Max Support Speed", which has no off value).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Item)
    $cfg = $script:Config
    $changed = $false

    $props = @(Get-NetAdapterAdvancedProperty -Name $Item.Name -ErrorAction SilentlyContinue)
    foreach ($p in $props) {
        $byKeyword = $cfg.PowerSavingKeywords -contains $p.RegistryKeyword
        # An empty pattern matches everything, so it is used only when it is set.
        $byName = $false
        if ($cfg.PowerSavingDisplayPattern) { $byName = [string]$p.DisplayName -match $cfg.PowerSavingDisplayPattern }
        if (-not ($byKeyword -or $byName)) { continue }

        $displayValues = @($p.ValidDisplayValues)
        $registryValues = @($p.ValidRegistryValues)
        $offIndex = -1
        for ($i = 0; $i -lt $displayValues.Count; $i++) {
            if ([string]$displayValues[$i] -match $OffValuePattern) { $offIndex = $i; break }
        }
        if ($offIndex -lt 0 -and $byKeyword) {
            $offIndex = [array]::IndexOf([string[]]$registryValues, '0')
        }
        if ($offIndex -lt 0 -or $offIndex -ge $registryValues.Count) {
            Write-Log -Level DEBUG "'$($p.DisplayName)' ($($p.RegistryKeyword)) on '$($Item.Name)' has no 'off' value. Not changed."
            continue
        }

        $offValue = [string]$registryValues[$offIndex]
        $current = [string](@($p.RegistryValue) | Select-Object -First 1)
        if ($current -eq $offValue) {
            Write-Log -Level DEBUG "'$($p.DisplayName)' on '$($Item.Name)' is already off."
            continue
        }

        if ($PSCmdlet.ShouldProcess("$($Item.Name): $($p.DisplayName)", "Change '$($p.DisplayValue)' to off ($offValue)")) {
            try {
                Add-OriginalSetting -Item $Item -Kind Advanced -Keyword $p.RegistryKeyword -OldValue $current
                Set-NetAdapterAdvancedProperty -Name $Item.Name -RegistryKeyword $p.RegistryKeyword -RegistryValue $offValue -NoRestart -ErrorAction Stop
                Write-Log "Turned off '$($p.DisplayName)' ($($p.RegistryKeyword)) on '$($Item.Name)' (was '$($p.DisplayValue)')."
                $changed = $true
            }
            catch {
                Write-Log -Level WARN "Cannot change '$($p.DisplayName)' on '$($Item.Name)': $($_.Exception.Message)"
            }
        }
    }

    # "Allow the computer to turn off this device to save power"
    if ($cfg.DisableDevicePowerManagement) {
        $pm = Get-NetAdapterPowerManagement -Name $Item.Name -ErrorAction SilentlyContinue
        if ($pm -and [string]$pm.AllowComputerToTurnOffDevice -eq 'Enabled') {
            if ($PSCmdlet.ShouldProcess($Item.Name, 'Do not allow the computer to turn off this device')) {
                try {
                    Add-OriginalSetting -Item $Item -Kind PowerManagement -Keyword 'AllowComputerToTurnOffDevice' -OldValue 'Enabled'
                    Set-NetAdapterPowerManagement -Name $Item.Name -AllowComputerToTurnOffDevice Disabled -NoRestart -ErrorAction Stop
                    Write-Log "Cleared 'Allow the computer to turn off this device' on '$($Item.Name)'."
                    $changed = $true
                }
                catch {
                    Write-Log -Level WARN "Cannot change power management on '$($Item.Name)': $($_.Exception.Message)"
                }
            }
        }
    }
    return $changed
}
#endregion

#region ------------------------------------------------- Restart / health / flap
function Wait-AdapterUp {
    # Waits until the adapter status is 'Up' or the time is over.
    # Returns the last adapter object (or $null if the adapter is gone).
    param([string]$AdapterName, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $a = $null
    do {
        Start-Sleep -Seconds 2
        $a = Get-NetAdapter -Name $AdapterName -ErrorAction SilentlyContinue
        if ($a -and $a.Status -eq 'Up') { return $a }
    } while ((Get-Date) -lt $deadline)
    return $a
}

function Restart-AdapterAndWait {
    # Restarts the adapter one time so that new settings are used.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$AdapterName, [int]$TimeoutSeconds, [string]$Reason)
    if (-not $PSCmdlet.ShouldProcess($AdapterName, "Restart adapter ($Reason)")) { return }
    Write-Log "Restarting '$AdapterName' ($Reason)."
    Restart-NetAdapter -Name $AdapterName -Confirm:$false -ErrorAction Stop
    $a = Wait-AdapterUp -AdapterName $AdapterName -TimeoutSeconds $TimeoutSeconds
    if ($a) { Write-Log "'$AdapterName' status after restart: $($a.Status)." }
}

function Invoke-AdapterFlap {
    # Disables the adapter, waits FlapDownSeconds, enables it, waits for link.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$AdapterName)
    if (-not $PSCmdlet.ShouldProcess($AdapterName, 'Flap adapter (disable, then enable)')) { return }
    Disable-NetAdapter -Name $AdapterName -Confirm:$false -ErrorAction Stop
    Start-Sleep -Seconds $script:Config.FlapDownSeconds
    Enable-NetAdapter -Name $AdapterName -Confirm:$false -ErrorAction Stop
    $script:State.LastFlapUtc = (Get-Date).ToUniversalTime().ToString('o')
    [void](Wait-AdapterUp -AdapterName $AdapterName -TimeoutSeconds $script:Config.LinkWaitSeconds)
}

function Test-AdapterHealth {
    <#
    .SYNOPSIS
        Returns an object with Healthy ($true/$false) and Reason.
        Healthy means: link is up, there is a valid IPv4 address (not
        169.254.x.x) and, if PingTarget is set, the ping target answers.
    #>
    param([string]$AdapterName)
    $a = Get-NetAdapter -Name $AdapterName -ErrorAction SilentlyContinue
    if (-not $a) { return [pscustomobject]@{ Healthy = $false; Reason = 'Adapter is gone' } }
    if ($a.Status -ne 'Up') { return [pscustomobject]@{ Healthy = $false; Reason = "Link status is $($a.Status)" } }

    # Wait for DHCP for a short time.
    $deadline = (Get-Date).AddSeconds($script:Config.DhcpGraceSeconds)
    $ip = $null
    while ($true) {
        $ip = Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '169.254.*' -and [string]$_.AddressState -eq 'Preferred' } |
            Select-Object -First 1
        if ($ip -or (Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $ip) {
        return [pscustomobject]@{ Healthy = $false; Reason = 'No valid IPv4 address (no address, or APIPA 169.254.x.x)' }
    }

    $target = [string]$script:Config.PingTarget
    if ($target -eq 'gateway') {
        $route = Get-NetRoute -InterfaceIndex $a.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Sort-Object -Property RouteMetric | Select-Object -First 1
        $target = ''
        if ($route -and $route.NextHop -ne '0.0.0.0') { $target = [string]$route.NextHop }
    }
    if ($target) {
        $ok = Test-Connection -ComputerName $target -Count 2 -Quiet -ErrorAction SilentlyContinue
        if (-not $ok) { return [pscustomobject]@{ Healthy = $false; Reason = "No ping reply from $target" } }
    }
    return [pscustomobject]@{ Healthy = $true; Reason = "IPv4 address $($ip.IPAddress)" }
}

function Invoke-HealthCheck {
    <#
    .SYNOPSIS
        Checks the adapter. If it is not healthy, flaps it up to
        MaxFlapAttempts times. Respects FlapCooldownMinutes.
        Returns $true if the adapter is healthy at the end.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$AdapterName)
    $cfg = $script:Config

    $a = Get-NetAdapter -Name $AdapterName -ErrorAction SilentlyContinue
    if (-not $a -or $a.Status -ne 'Up') {
        # No cable, or disabled by the user: a flap does not help.
        Write-Log "Health check skipped: '$AdapterName' status is $(if ($a) { $a.Status } else { 'gone' })."
        return $true
    }

    $health = Test-AdapterHealth -AdapterName $AdapterName
    if ($health.Healthy) {
        Write-Log "Health check OK: $($health.Reason)."
        return $true
    }
    Write-Log -Level WARN "Health check failed: $($health.Reason)."

    $last = ConvertTo-UtcDate -Value $script:State.LastFlapUtc
    if ($last) {
        $minutes = ((Get-Date).ToUniversalTime() - $last).TotalMinutes
        if ($minutes -lt $cfg.FlapCooldownMinutes) {
            Write-Log -Level WARN ('Last flap was {0:N0} minute(s) ago (cooldown {1} min). No flap now.' -f $minutes, $cfg.FlapCooldownMinutes)
            return $false
        }
    }

    for ($attempt = 1; $attempt -le $cfg.MaxFlapAttempts; $attempt++) {
        Write-Log "Flap attempt $attempt of $($cfg.MaxFlapAttempts) on '$AdapterName'."
        Invoke-AdapterFlap -AdapterName $AdapterName
        if ($WhatIfPreference) { return $true }
        $health = Test-AdapterHealth -AdapterName $AdapterName
        if ($health.Healthy) {
            Write-Log "Adapter is healthy after flap: $($health.Reason)."
            return $true
        }
        Write-Log -Level WARN "Still not healthy after flap $($attempt): $($health.Reason)."
    }
    Write-Log -Level ERROR "Adapter '$AdapterName' is not healthy after $($cfg.MaxFlapAttempts) flap(s). Check the cable, the dock and the network (802.1X, DHCP)."
    return $false
}
#endregion

#region ------------------------------------------------------------- Entry point
$script:LogFile = $null
$script:State = $null
try {
    $script:Config = Get-Config -Path $ConfigPath
}
catch {
    # The config is broken: write the error to the default log, then stop.
    $script:Config = $DefaultConfig
    Initialize-Log -Path ([Environment]::ExpandEnvironmentVariables($DefaultConfig.LogPath)) -MaxKB $DefaultConfig.LogMaxKB
    Write-Log -Level ERROR $_.Exception.Message
    exit 1
}
$script:StateFile = [Environment]::ExpandEnvironmentVariables($script:Config.StatePath)

if ($InitConfig) {
    Save-Config -Path $ConfigPath
    Write-Host "Configuration written to '$ConfigPath'."
    return
}

if ($ListAdapters) {
    Get-AdapterInventory | Select-Object Name, Role, Reason, Status, Bus,
        @{ Name = 'MacAddress'; Expression = { Format-Mac $_.MacAddress } },
        @{ Name = 'PermanentMac'; Expression = { Format-Mac $_.PermanentMac } },
        Description
    return
}

Initialize-Log -Path ([Environment]::ExpandEnvironmentVariables($script:Config.LogPath)) -MaxKB $script:Config.LogMaxKB

$exitCode = 0
$mutex = $null
$hasLock = $false
try {
    # Only one instance at a time (the task, the installer and a manual run
    # can start at the same time).
    try {
        $mutex = New-Object System.Threading.Mutex($false, 'Global\DockMacSync')
        try { $hasLock = $mutex.WaitOne(0) }
        catch [System.Threading.AbandonedMutexException] { $hasLock = $true }
    }
    catch {
        # The lock exists and belongs to another account (for example the task
        # that runs as SYSTEM): that instance is running.
        $hasLock = $false
    }
    if (-not $hasLock) {
        Write-Log 'Another instance is running. Stop.'
        return
    }

    $script:State = Get-State
    $whatIfText = ''
    if ($WhatIfPreference) { $whatIfText = ' (WhatIf: no changes)' }
    Write-Log "----- Run start. User: $env:USERNAME$whatIfText -----"

    # --- 1-2: inventory ------------------------------------------------------
    $inventory = @(Get-AdapterInventory)
    foreach ($i in $inventory) {
        Write-Log -Level DEBUG ("Adapter '{0}': role={1} ({2}), status={3}, bus={4}, mac={5}, permanent={6}, '{7}'" -f
            $i.Name, $i.Role, $i.Reason, $i.Status, $i.Bus, (Format-Mac $i.MacAddress), (Format-Mac $i.PermanentMac), $i.Description)
    }

    # --- 3: is a dock connected? ---------------------------------------------
    $docks = @($inventory | Where-Object { $_.Role -eq 'Dock' })
    if ($docks.Count -eq 0) {
        Write-Log 'No dock network adapter found. Nothing to do.'
        return
    }
    if (-not (Test-DockDevicePresent)) {
        Write-Log 'Dock adapter found, but no device matches DockDevicePatterns. Nothing to do.'
        return
    }

    # --- 4: laptop MAC -------------------------------------------------------
    $laptopMac = Resolve-LaptopMac -Inventory $inventory
    if (-not (Test-UsableMac -Mac $laptopMac)) {
        throw "Laptop MAC $(Format-Mac $laptopMac) is a multicast or zero address. It cannot be used."
    }
    $laptop = $inventory | Where-Object { $_.Role -eq 'Laptop' } | Select-Object -First 1

    # --- 5: select the target dock adapter (link up first, then by name) -----
    $target = $docks | Sort-Object -Property @{ Expression = {
            switch ($_.Status) { 'Up' { 0 } 'Disconnected' { 1 } default { 2 } } } }, Name |
        Select-Object -First 1
    Write-Log ("Dock adapter: '{0}' ({1}), status {2}, MAC {3}. Laptop MAC: {4}." -f
        $target.Name, $target.Description, $target.Status, (Format-Mac $target.MacAddress), (Format-Mac $laptopMac))
    if ($docks.Count -gt 1) {
        Write-Log -Level WARN "$($docks.Count) dock adapters found. Only '$($target.Name)' gets the laptop MAC."
    }

    $restart = [ordered]@{}   # adapter name -> reason for restart

    # --- 6: only one adapter can use the laptop MAC --------------------------
    if ($script:Config.SetMac) {
        foreach ($d in $docks) {
            if ($d.Name -ne $target.Name -and $d.MacAddress -eq $laptopMac) {
                try {
                    if (Clear-MacOverride -Item $d) { $restart[$d.Name] = 'duplicate MAC removed' }
                }
                catch { Write-Log -Level WARN "Cannot remove MAC override from '$($d.Name)': $($_.Exception.Message)" }
            }
        }
    }

    # --- 7: EEE and power saving ---------------------------------------------
    if ($script:Config.DisableEee) {
        foreach ($d in $docks) {
            try {
                if (Disable-PowerSaving -Item $d) {
                    if ($restart.Contains($d.Name)) { $restart[$d.Name] += ', power saving off' }
                    else { $restart[$d.Name] = 'power saving off' }
                }
            }
            catch { Write-Log -Level WARN "Cannot change power saving on '$($d.Name)': $($_.Exception.Message)" }
        }
    }

    # --- 8: MAC address ------------------------------------------------------
    $expectLaptopMac = $false
    if ($script:Config.SetMac) {
        if ($target.MacAddress -eq $laptopMac) {
            Write-Log "'$($target.Name)' already uses the laptop MAC."
            $expectLaptopMac = $true
        }
        elseif ($script:Config.SkipIfLaptopAdapterUp -and $laptop -and $laptop.Status -eq 'Up' -and $laptop.MacAddress -eq $laptopMac) {
            Write-Log -Level WARN (("The built-in adapter '{0}' also has a link. The MAC is not changed, because two adapters " +
                'with the same MAC on one network cause problems. Disconnect the built-in cable, or set SkipIfLaptopAdapterUp to false.') -f $laptop.Name)
        }
        else {
            try {
                if (Set-AdapterMac -Item $target -Mac $laptopMac) {
                    $expectLaptopMac = $true
                    if ($restart.Contains($target.Name)) { $restart[$target.Name] += ', MAC changed' }
                    else { $restart[$target.Name] = 'MAC changed' }
                }
            }
            catch {
                Write-Log -Level ERROR "Cannot set the MAC address on '$($target.Name)': $($_.Exception.Message)"
                $exitCode = 1
            }
        }
    }

    # --- 9: restart the changed adapters (one time each) ---------------------
    foreach ($name in @($restart.Keys)) {
        $item = $docks | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($item.Status -eq 'Disabled') {
            Write-Log "'$name' is disabled. The new settings apply when it is enabled."
            continue
        }
        # Without a cable there is no link to wait for: use a short wait.
        $wait = 5
        if ($item.Status -eq 'Up') { $wait = $script:Config.LinkWaitSeconds }
        try { Restart-AdapterAndWait -AdapterName $name -TimeoutSeconds $wait -Reason $restart[$name] }
        catch {
            Write-Log -Level ERROR "Cannot restart '$name': $($_.Exception.Message)"
            $exitCode = 1
        }
    }

    # --- 10: verify the MAC address ------------------------------------------
    if ($expectLaptopMac -and -not $WhatIfPreference -and $target.Status -ne 'Disabled') {
        $now = Get-NetAdapter -Name $target.Name -ErrorAction SilentlyContinue
        $nowMac = ''
        if ($now) { $nowMac = ConvertTo-NormalizedMac -Mac ([string]$now.MacAddress) -AllowEmpty }
        if ($nowMac -eq $laptopMac) {
            Write-Log "Verified: '$($target.Name)' uses MAC $(Format-Mac $laptopMac)."
        }
        else {
            Write-Log -Level ERROR (("'{0}' uses MAC {1}, not {2}. The driver possibly does not support a changed MAC. " +
                'Try a newer driver, or the "MAC Address Pass-Through" setting in the BIOS/UEFI.') -f $target.Name, (Format-Mac $nowMac), (Format-Mac $laptopMac))
            $exitCode = 1
        }
    }

    # --- 11: health check and flap -------------------------------------------
    if ($script:Config.FlapIfUnhealthy -and -not $NoFlap) {
        try {
            if (-not (Invoke-HealthCheck -AdapterName $target.Name)) { $exitCode = 1 }
        }
        catch {
            Write-Log -Level ERROR "Health check or flap failed: $($_.Exception.Message)"
            $exitCode = 1
        }
    }

    Write-Log "----- Run end. Exit code $exitCode -----"
}
catch {
    Write-Log -Level ERROR "Error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    $exitCode = 1
}
finally {
    # Save the state also after an error, so recorded original values are kept.
    if ($script:State -and $hasLock) { Save-State }
    if ($mutex) {
        if ($hasLock) { try { $mutex.ReleaseMutex() } catch { } }
        $mutex.Dispose()
    }
}
exit $exitCode
#endregion
