#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs DockMacSync: copies the worker script to a protected folder,
    writes the configuration and creates the scheduled task.

.DESCRIPTION
    The installer does these steps:

      1. Creates the install folder (default: %ProgramData%\DockMacSync).
         Only SYSTEM and Administrators can change files in this folder.
         This is important: the task runs the script as SYSTEM. If a normal
         user could change the script, that user could run code as SYSTEM.
      2. Copies Invoke-DockMacSync.ps1 (and Uninstall-DockMacSync.ps1) to
         the install folder.
      3. Writes config.json with all keys. The values that are already in an
         existing config.json are kept (use -ResetConfig to start again).
         The parameters of this installer are written into the config.
      4. Finds the laptop MAC address (permanent MAC of the built-in Ethernet
         adapter) and writes it into the config. It is then fixed: the
         script works also when the built-in adapter is disabled later.
         TIP: run the installer when the laptop is NOT docked. Then the
         detection of the built-in adapter is easy.
      5. Creates the scheduled task. The task runs as SYSTEM with these
         triggers:
           - At startup (30 seconds delay).
           - At logon of any user.
           - When a network connects (NetworkProfile event 10000).
           - When the computer wakes from sleep (Power-Troubleshooter event 1).
           - When a device starts (Kernel-PnP event 410), for example when
             the dock is connected.
           - Every -IntervalMinutes minutes, as a safety net.
         Only one instance runs at a time. A new start while the task runs
         is ignored. The event triggers have a short delay, so the link can
         come up first.
      6. With -RunNow, starts the task and shows the last log lines.

    You can run the installer again at any time (for example after you change
    a parameter). It replaces the task and the script, and keeps the config.

.PARAMETER InstallPath
    Folder for the script, config, state and logs.
    Default: %ProgramData%\DockMacSync

.PARAMETER TaskName
    Name of the scheduled task. Default: DockMacSync

.PARAMETER LaptopMac
    MAC address to give to the dock adapter, for example AA-BB-CC-DD-EE-FF.
    Use this when the laptop has no built-in Ethernet adapter, or when you
    want a specific MAC (for example the "pass-through" MAC on the label or
    in the BIOS). If you do not give it, the installer detects it.

.PARAMETER LaptopAdapterName
    Name or description (wildcards allowed) of the built-in Ethernet adapter.
    Use this when the auto-detection selects the wrong adapter.

.PARAMETER DockAdapterPatterns
    More description patterns (wildcards) for dock adapters. They are added
    to the default patterns. Use this for a Thunderbolt dock with a PCIe
    Ethernet chip, for example '*I225*'.

.PARAMETER DockDevicePatterns
    Optional friendly-name patterns of a PnP device that must be present
    to say "a dock is connected", for example '*WD19*'.

.PARAMETER IntervalMinutes
    Minutes between the repeated runs (safety net). Default: 5.

.PARAMETER KeepEee
    Do not turn off EEE and the other power saving features.

.PARAMETER NoFlap
    Do not do the health check and do not flap the adapter.

.PARAMETER PingTarget
    Optional ping test for the health check: 'gateway' or a host name/IP.

.PARAMETER ResetConfig
    Delete the existing config.json and start with the defaults.

.PARAMETER RunNow
    Start the task after the installation and show the result.

.EXAMPLE
    .\Install-DockMacSync.ps1 -RunNow
    Installs with auto-detection and runs the task one time.

.EXAMPLE
    .\Install-DockMacSync.ps1 -LaptopMac 'C8-5B-76-12-34-56' -RunNow
    Installs with a fixed laptop MAC address.

.EXAMPLE
    .\Install-DockMacSync.ps1 -DockAdapterPatterns '*I225*' -PingTarget gateway
    Thunderbolt dock with an Intel I225 chip, and a ping test to the gateway.

.NOTES
    Run from an elevated PowerShell (Run as administrator).
    Keep Invoke-DockMacSync.ps1 in the same folder as this installer.
    To remove: Uninstall-DockMacSync.ps1 (see its help).
#>
[CmdletBinding()]
param(
    [string]$InstallPath = (Join-Path -Path $env:ProgramData -ChildPath 'DockMacSync'),
    [string]$TaskName = 'DockMacSync',
    [string]$LaptopMac,
    [string]$LaptopAdapterName,
    [string[]]$DockAdapterPatterns,
    [string[]]$DockDevicePatterns,
    [ValidateRange(1, 1440)][int]$IntervalMinutes = 5,
    [switch]$KeepEee,
    [switch]$NoFlap,
    [string]$PingTarget,
    [switch]$ResetConfig,
    [switch]$RunNow
)

$ErrorActionPreference = 'Stop'

#region ------------------------------------------------------------------ Helpers
function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Set-SecureFolderAcl {
    <#
    .SYNOPSIS
        Gives SYSTEM and Administrators full control, and Users read access.
        Inheritance from the parent folder is removed. Files in the folder
        inherit these rules.
        SIDs are used, so this works with all Windows languages.
        The owner is set to Administrators. A folder that is a link is refused.
    #>
    param([string]$Path)
    # A link (junction or symbolic link) could send the files that the task
    # writes as SYSTEM to another place: refuse it.
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "The folder '$Path' is a link (junction or symbolic link). Remove it, then run the installer again."
    }
    $acl = Get-Acl -LiteralPath $Path
    # Owner = Administrators. If a normal user made the folder before, that
    # user is no longer the owner and cannot change the rules again.
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    # Stop inheritance and remove the inherited rules.
    $acl.SetAccessRuleProtection($true, $false)
    # Remove all explicit rules (for example CREATOR OWNER).
    foreach ($old in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void]$acl.RemoveAccessRuleSpecific($old)
    }
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    $rules = @(
        @{ Sid = 'S-1-5-18';     Rights = 'FullControl' }      # SYSTEM
        @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl' }      # Administrators
        @{ Sid = 'S-1-5-32-545'; Rights = 'ReadAndExecute' }   # Users
    )
    foreach ($r in $rules) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($r.Sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $r.Rights, $inherit, $propagate, 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Save-JsonConfig {
    param($Config, [string]$Path)
    # Windows PowerShell 5.1: prevent arrays written as {"value":[...],"Count":n}.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
    }
    $Config | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function New-EventTrigger {
    <#
    .SYNOPSIS
        Creates a scheduled task trigger for an event log event.
        New-ScheduledTaskTrigger cannot do this, so the CIM class is used.
    .PARAMETER Subscription
        Event log XML query.
    .PARAMETER Delay
        ISO 8601 duration to wait after the event, for example PT15S.
    #>
    param([string]$Subscription, [string]$Delay = 'PT15S')
    $class = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace 'Root/Microsoft/Windows/TaskScheduler'
    $trigger = New-CimInstance -CimClass $class -ClientOnly
    $trigger.Subscription = $Subscription
    $trigger.Delay = $Delay
    $trigger.Enabled = $true
    return $trigger
}

function New-EventQuery {
    # Builds the XML query for one event log channel, provider (optional) and event ID.
    param([string]$Channel, [int]$EventId, [string]$Provider)
    $filter = "EventID=$EventId"
    if ($Provider) { $filter = "Provider[@Name='$Provider'] and $filter" }
    return ('<QueryList><Query Id="0" Path="{0}"><Select Path="{0}">*[System[{1}]]</Select></Query></QueryList>' -f $Channel, $filter)
}
#endregion

#region ------------------------------------------------------------- 1. Folder
$sourceWorker = Join-Path -Path $PSScriptRoot -ChildPath 'Invoke-DockMacSync.ps1'
$sourceUninstaller = Join-Path -Path $PSScriptRoot -ChildPath 'Uninstall-DockMacSync.ps1'
if (-not (Test-Path -LiteralPath $sourceWorker)) {
    throw "Cannot find '$sourceWorker'. Keep Invoke-DockMacSync.ps1 in the same folder as this installer."
}

$worker = Join-Path -Path $InstallPath -ChildPath 'Invoke-DockMacSync.ps1'
$configPath = Join-Path -Path $InstallPath -ChildPath 'config.json'
$logPath = Join-Path -Path $InstallPath -ChildPath 'Logs\DockMacSync.log'
$statePath = Join-Path -Path $InstallPath -ChildPath 'state.json'

Write-Step "Create the install folder '$InstallPath' and protect it"
New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null
Set-SecureFolderAcl -Path $InstallPath
#endregion

#region -------------------------------------------------------------- 2. Files
Write-Step 'Copy the scripts'
Copy-Item -LiteralPath $sourceWorker -Destination $worker -Force
if (Test-Path -LiteralPath $sourceUninstaller) {
    Copy-Item -LiteralPath $sourceUninstaller -Destination (Join-Path $InstallPath 'Uninstall-DockMacSync.ps1') -Force
}
# Remove the "downloaded from the internet" mark.
Get-ChildItem -LiteralPath $InstallPath -Filter '*.ps1' | Unblock-File
#endregion

#region ------------------------------------------------------------- 3. Config
Write-Step 'Write the configuration'
if ($ResetConfig -and (Test-Path -LiteralPath $configPath)) {
    Remove-Item -LiteralPath $configPath -Force
}
# The worker writes all keys: defaults plus the values already in the file.
$global:LASTEXITCODE = 0
& $worker -InitConfig -ConfigPath $configPath | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $configPath)) {
    throw "Cannot write the config file '$configPath'. If the file is broken, run the installer again with -ResetConfig."
}
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json

# Log and state go into the install folder.
$config.LogPath = $logPath
$config.StatePath = $statePath

if ($PSBoundParameters.ContainsKey('LaptopMac')) {
    $clean = ($LaptopMac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($clean.Length -ne 12) { throw "-LaptopMac '$LaptopMac' is not valid. Use 12 hex digits, for example AA-BB-CC-DD-EE-FF." }
    $config.LaptopMac = $clean
}
if ($PSBoundParameters.ContainsKey('LaptopAdapterName')) { $config.LaptopAdapterName = $LaptopAdapterName }
if ($DockAdapterPatterns) {
    $config.DockAdapterPatterns = [string[]]@(@($config.DockAdapterPatterns) + $DockAdapterPatterns | Select-Object -Unique)
}
if ($PSBoundParameters.ContainsKey('DockDevicePatterns')) { $config.DockDevicePatterns = [string[]]@($DockDevicePatterns) }
if ($PSBoundParameters.ContainsKey('PingTarget')) { $config.PingTarget = $PingTarget }
if ($KeepEee) { $config.DisableEee = $false }
if ($NoFlap) { $config.FlapIfUnhealthy = $false }
Save-JsonConfig -Config $config -Path $configPath
#endregion

#region ---------------------------------------------------------- 4. Laptop MAC
Write-Step 'Detect the network adapters'
$inventory = @(& $worker -ListAdapters -ConfigPath $configPath)
$inventory | Format-Table -AutoSize Name, Role, Status, Bus, MacAddress, PermanentMac, Description | Out-String | Write-Host

if (-not $config.LaptopMac) {
    $laptop = $inventory | Where-Object { $_.Role -eq 'Laptop' } | Select-Object -First 1
    if ($laptop -and $laptop.PermanentMac) {
        $config.LaptopMac = ($laptop.PermanentMac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        Save-JsonConfig -Config $config -Path $configPath
        Write-Host "Laptop MAC from '$($laptop.Name)': $($laptop.PermanentMac). It is saved in the config." -ForegroundColor Green
    }
    else {
        Write-Warning ('Cannot find the built-in Ethernet adapter. The task cannot set the MAC until you set LaptopMac ' +
            "in '$configPath', or run the installer again with -LaptopMac.")
    }
}
else {
    Write-Host "Laptop MAC from the config: $($config.LaptopMac)" -ForegroundColor Green
}
#endregion

#region ----------------------------------------------------- 5. Scheduled task
Write-Step "Create the scheduled task '$TaskName'"
$powershell = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -ConfigPath "{1}"' -f $worker, $configPath
$action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments -WorkingDirectory $InstallPath

# Time-based triggers.
$startup = New-ScheduledTaskTrigger -AtStartup
$startup.Delay = 'PT30S'
$logon = New-ScheduledTaskTrigger -AtLogOn
$logon.Delay = 'PT15S'
# No -RepetitionDuration: on Windows 10/11 the task then repeats with no end.
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$baseTriggers = @($startup, $logon, $repeat)

# Event triggers.
$eventTriggers = @(
    (New-EventTrigger -Subscription (New-EventQuery -Channel 'Microsoft-Windows-NetworkProfile/Operational' -EventId 10000) -Delay 'PT10S')
    (New-EventTrigger -Subscription (New-EventQuery -Channel 'System' -EventId 1 -Provider 'Microsoft-Windows-Power-Troubleshooter') -Delay 'PT20S')
    (New-EventTrigger -Subscription (New-EventQuery -Channel 'Microsoft-Windows-Kernel-PnP/Configuration' -EventId 410) -Delay 'PT20S')
)

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
$description = 'DockMacSync: gives the dock network adapter the laptop MAC address, turns off EEE and flaps the adapter if the network does not work. ' +
    "Script: $worker"

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

try {
    $task = New-ScheduledTask -Action $action -Principal $principal -Settings $settings -Description $description `
        -Trigger ($baseTriggers + $eventTriggers)
    Register-ScheduledTask -TaskName $TaskName -InputObject $task | Out-Null
    Write-Host 'Task created with time and event triggers.' -ForegroundColor Green
}
catch {
    # An event channel can be missing on some Windows editions. Then use
    # only the time-based triggers.
    Write-Warning "Cannot create the task with event triggers ($($_.Exception.Message)). Only time-based triggers are used."
    $task = New-ScheduledTask -Action $action -Principal $principal -Settings $settings -Description $description `
        -Trigger $baseTriggers
    Register-ScheduledTask -TaskName $TaskName -InputObject $task | Out-Null
    Write-Host 'Task created with time-based triggers.' -ForegroundColor Green
}
#endregion

#region -------------------------------------------------------------- 6. Run now
if ($RunNow) {
    Write-Step 'Start the task'
    Start-ScheduledTask -TaskName $TaskName
    $deadline = (Get-Date).AddMinutes(3)
    Start-Sleep -Seconds 2
    while ((Get-ScheduledTask -TaskName $TaskName).State -eq 'Running' -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
    }
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    Write-Host "Last result: $($info.LastTaskResult) (0 = OK)"
    if (Test-Path -LiteralPath $logPath) {
        Write-Host '--- Last log lines ---'
        Get-Content -LiteralPath $logPath -Tail 25 | Write-Host
    }
}
#endregion

Write-Host ''
Write-Host 'DockMacSync is installed.' -ForegroundColor Green
Write-Host "  Script : $worker"
Write-Host "  Config : $configPath"
Write-Host "  Log    : $logPath"
Write-Host "  Task   : $TaskName (runs as SYSTEM)"
Write-Host ''
Write-Host 'Useful commands:'
Write-Host "  Test without changes : & '$worker' -WhatIf"
Write-Host "  Show adapter roles   : & '$worker' -ListAdapters"
Write-Host "  Run the task now     : Start-ScheduledTask -TaskName '$TaskName'"
Write-Host "  Uninstall            : & '$(Join-Path $InstallPath 'Uninstall-DockMacSync.ps1')' -RevertChanges"
