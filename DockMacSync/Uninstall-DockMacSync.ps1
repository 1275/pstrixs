#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes DockMacSync: deletes the scheduled task, can put the original
    adapter settings back, and deletes the install folder.

.DESCRIPTION
    The uninstaller does these steps:

      1. Stops and deletes the scheduled task.
      2. With -RevertChanges: reads state.json and puts back the original
         value of each setting that Invoke-DockMacSync.ps1 changed (MAC
         address override, EEE and other power saving settings, power
         management). Then it restarts each changed adapter one time.
         IMPORTANT: the dock must be connected. An adapter that is not
         present cannot be changed. If an adapter is missing, the install
         folder is kept, so you can connect the dock and run again.
      3. Deletes the install folder (not with -KeepFiles).

.PARAMETER InstallPath
    Install folder. Default: %ProgramData%\DockMacSync

.PARAMETER TaskName
    Name of the scheduled task. Default: DockMacSync

.PARAMETER RevertChanges
    Put the original adapter settings back (see the description).

.PARAMETER KeepFiles
    Do not delete the install folder (script, config, state, logs).

.EXAMPLE
    .\Uninstall-DockMacSync.ps1 -RevertChanges
    Connect the dock first. Removes everything and puts the settings back.

.EXAMPLE
    .\Uninstall-DockMacSync.ps1
    Removes the task and the files. The adapter settings stay as they are.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$InstallPath = (Join-Path -Path $env:ProgramData -ChildPath 'DockMacSync'),
    [string]$TaskName = 'DockMacSync',
    [switch]$RevertChanges,
    [switch]$KeepFiles
)

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function ConvertTo-NormalizedMac {
    # "aa-bb-cc-dd-ee-ff" -> "AABBCCDDEEFF". A bad value gives ''.
    param([string]$Mac)
    $clean = ([string]$Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($clean.Length -eq 12) { return $clean }
    return ''
}

function Restore-AdvancedProperty {
    <#
    .SYNOPSIS
        Puts back one advanced property. An empty old value means "not
        present" (for example no MAC override): then the value is reset or
        removed.
    #>
    param([string]$AdapterName, [string]$Keyword, [string]$OldValue)
    if ($OldValue) {
        Set-NetAdapterAdvancedProperty -Name $AdapterName -RegistryKeyword $Keyword -RegistryValue $OldValue -NoRestart -ErrorAction Stop
        return
    }
    try {
        Reset-NetAdapterAdvancedProperty -Name $AdapterName -RegistryKeyword $Keyword -NoRestart -ErrorAction Stop
    }
    catch {
        Remove-NetAdapterAdvancedProperty -Name $AdapterName -RegistryKeyword $Keyword -AllProperties -NoRestart -ErrorAction Stop
    }
}

#region ------------------------------------------------------------- 1. Task
Write-Step "Remove the scheduled task '$TaskName'"
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($task) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop and delete the scheduled task')) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host 'Task deleted.' -ForegroundColor Green
    }
}
else {
    Write-Host 'Task not found. Nothing to delete.'
}
#endregion

#region ------------------------------------------------- 2. Revert settings
$missing = 0
if ($RevertChanges) {
    Write-Step 'Put the original adapter settings back'
    $statePath = Join-Path -Path $InstallPath -ChildPath 'state.json'
    $configPath = Join-Path -Path $InstallPath -ChildPath 'config.json'
    # The config can move the state file to a different path.
    if (Test-Path -LiteralPath $configPath) {
        try {
            $cfg = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
            if ($cfg.StatePath) { $statePath = [Environment]::ExpandEnvironmentVariables([string]$cfg.StatePath) }
        }
        catch { Write-Warning "Cannot read '$configPath': $($_.Exception.Message)" }
    }

    $changes = @()
    if (Test-Path -LiteralPath $statePath) {
        $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ($state.Changes) { $changes = @($state.Changes) }
    }

    if ($changes.Count -eq 0) {
        Write-Host 'No recorded changes. Nothing to put back.'
    }
    else {
        $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)
        $restart = @{}
        foreach ($c in $changes) {
            # The adapter is found by its permanent MAC, or by its PnP device ID
            # when the driver reports no permanent MAC.
            $adapter = $adapters | Where-Object {
                $perm = ConvertTo-NormalizedMac ([string]$_.PermanentAddress)
                ($c.PermanentMac -and $perm -eq $c.PermanentMac) -or
                (-not $c.PermanentMac -and $c.PnPDeviceID -and [string]$_.PnPDeviceID -eq $c.PnPDeviceID)
            } | Select-Object -First 1
            if (-not $adapter) {
                $id = $c.PermanentMac
                if (-not $id) { $id = $c.PnPDeviceID }
                Write-Warning "Adapter '$($c.Description)' ($id) is not present. Connect the dock and run again. Not changed: $($c.Keyword)."
                $missing++
                continue
            }
            $oldText = [string]$c.OldValue
            if (-not $oldText) { $oldText = '(not present)' }
            if (-not $PSCmdlet.ShouldProcess("$($adapter.Name): $($c.Keyword)", "Put back '$oldText'")) { continue }
            try {
                switch ($c.Kind) {
                    'Advanced' {
                        Restore-AdvancedProperty -AdapterName $adapter.Name -Keyword $c.Keyword -OldValue ([string]$c.OldValue)
                    }
                    'PowerManagement' {
                        Set-NetAdapterPowerManagement -Name $adapter.Name -AllowComputerToTurnOffDevice ([string]$c.OldValue) -NoRestart -ErrorAction Stop
                    }
                }
                Write-Host "Put back $($c.Keyword) = $oldText on '$($adapter.Name)'."
                $restart[$adapter.Name] = $true
            }
            catch {
                Write-Warning "Cannot put back $($c.Keyword) on '$($adapter.Name)': $($_.Exception.Message)"
                $missing++
            }
        }
        foreach ($name in @($restart.Keys)) {
            Write-Host "Restarting '$name'."
            Restart-NetAdapter -Name $name -Confirm:$false
        }
    }
}
#endregion

#region -------------------------------------------------------------- 3. Files
if ($KeepFiles) {
    Write-Host "Files kept in '$InstallPath'."
}
elseif ($missing -gt 0) {
    Write-Warning "$missing setting(s) are not put back. The files in '$InstallPath' are kept, so you can run again with -RevertChanges."
}
elseif (Test-Path -LiteralPath $InstallPath) {
    Write-Step "Delete '$InstallPath'"
    if ($PSCmdlet.ShouldProcess($InstallPath, 'Delete folder')) {
        Remove-Item -LiteralPath $InstallPath -Recurse -Force
        Write-Host 'Folder deleted.' -ForegroundColor Green
    }
}
#endregion

Write-Host 'DockMacSync is uninstalled.' -ForegroundColor Green
