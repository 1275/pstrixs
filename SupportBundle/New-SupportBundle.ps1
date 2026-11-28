#Requires -Version 5.1
<#
.SYNOPSIS
    Collects the logs and diagnostic data of this PC into one zip file for a
    support ticket (ConfigMgr, Intune/co-management, Windows Update, network,
    certificates, docks and drivers).

.DESCRIPTION
    The script only reads and copies. It changes nothing on the PC except the
    output folder. It uses only parts that are built into Windows.

    Contents of the zip:
      00_README.txt        what is in the bundle, and the options
      manifest.csv         each item with its result (OK, Missing, Skipped,
                           Failed, Timeout), size and time
      system\              summary.txt and CSV files: services, processes
                           (no command lines), installed software, hotfixes,
                           drivers, problem devices, disks, certificates,
                           network adapters and their advanced properties,
                           network profiles, VPN connections
      commands\            output of ipconfig, route, netsh (winhttp, lan,
                           wlan, firewall, NRPT, MTU), nltest, w32tm,
                           dsregcmd, gpresult (HTML), manage-bde, bitsadmin,
                           netstat, systeminfo
      logs\                ConfigMgr client and ccmsetup logs, Intune
                           Management Extension logs, task sequence logs,
                           Windows Update (ETL), CBS, DISM, setupapi (drivers),
                           Panther, and the logs of the other tools in this
                           repository (DockMacSync, SccmClientRepair)
      eventlogs\           .evtx files of the last -EventLogDays days (System,
                           Application, Group Policy, network, 802.1X, WLAN,
                           time, BITS, Windows Update, MDM, Entra ID, PnP,
                           certificates, ...), with locale data so they open
                           on another PC
      registry\            .reg exports of the ConfigMgr, Windows Update, MDM
                           and proxy keys
      wmi\                 JSON snapshot of the ConfigMgr client WMI classes
      checks\              reports of the check scripts of this repository, if
                           they are found (Test-SccmConnectivity,
                           Test-CertificateHealth, Test-Wired8021X,
                           Test-RemoteNetwork)

    Privacy: the bundle does not contain the Security event log, process
    command lines, passwords or private keys. It contains computer and user
    names, IP addresses, installed software and log text. Handle it like
    other internal support data.

    Logs that a program has open (for example the ConfigMgr logs) are copied
    with shared read access, so the copy works while the client runs.

.PARAMETER OutputPath
    Folder for the zip file. Default: %ProgramData%\SupportBundle. The default
    folder gets an owner and ACL so that only SYSTEM and Administrators can
    change it.

.PARAMETER TicketId
    Optional ticket number. It is added to the file name.

.PARAMETER LogDays
    Copy only log files that changed in the last N days. Default: 14.

.PARAMETER EventLogDays
    Export events of the last N days. Default: 7.

.PARAMETER MaxFileMB
    Do not copy a single file that is larger. Default: 200.

.PARAMETER MaxTotalMB
    Stop to copy log files when the copied files reach this size. Default: 2048.

.PARAMETER SkipChecks
    Do not run the check scripts.

.PARAMETER IncludeWindowsUpdateLog
    Also make WindowsUpdate.log from the ETL files (Get-WindowsUpdateLog).
    This can take some minutes.

.PARAMETER CopyTo
    Also copy the zip to this folder (for example a support share
    \\server\bundles$). Under SYSTEM, the computer account needs write access.

.PARAMETER KeepFolder
    Keep the folder with the collected files next to the zip.

.EXAMPLE
    .\New-SupportBundle.ps1 -TicketId INC0012345
    Collects everything and writes the zip to %ProgramData%\SupportBundle.

.EXAMPLE
    .\New-SupportBundle.ps1 -CopyTo \\fs01\SupportBundles$ -SkipChecks
    Collects without the check scripts and copies the zip to a share.

.NOTES
    Run as administrator: without it, many logs and commands are not
    available (the manifest shows which).
    Exit codes: 0 = zip created, 1 = zip created but some items failed,
                2 = no zip created.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $env:ProgramData 'SupportBundle'),
    [string]$TicketId,
    [ValidateRange(1, 365)][int]$LogDays = 14,
    [ValidateRange(1, 90)][int]$EventLogDays = 7,
    [ValidateRange(1, 4096)][int]$MaxFileMB = 200,
    [ValidateRange(50, 20480)][int]$MaxTotalMB = 2048,
    [switch]$SkipChecks,
    [switch]$IncludeWindowsUpdateLog,
    [string]$CopyTo,
    [switch]$KeepFolder
)

$ErrorActionPreference = 'Stop'
$Invariant = [Globalization.CultureInfo]::InvariantCulture
$started = Get-Date

#region ------------------------------------------------------------ Settings
# Event log channels. A channel that does not exist on this PC is marked "Missing".
$EventChannels = @(
    'System', 'Application',
    'Microsoft-Windows-GroupPolicy/Operational',
    'Microsoft-Windows-NetworkProfile/Operational',
    'Microsoft-Windows-NCSI/Operational',
    'Microsoft-Windows-Dhcp-Client/Admin',
    'Microsoft-Windows-Wired-AutoConfig/Operational',
    'Microsoft-Windows-WLAN-AutoConfig/Operational',
    'Microsoft-Windows-Time-Service/Operational',
    'Microsoft-Windows-Bits-Client/Operational',
    'Microsoft-Windows-WindowsUpdateClient/Operational',
    'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin',
    'Microsoft-Windows-AAD/Operational',
    'Microsoft-Windows-User Device Registration/Admin',
    'Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational',
    'Microsoft-Windows-CAPI2/Operational',
    'Microsoft-Windows-Security-Netlogon/Operational',
    'Microsoft-Windows-Kernel-PnP/Configuration',
    'Microsoft-Windows-BitLocker/BitLocker Management'
)

# Registry keys to export.
$RegistryKeys = @(
    'HKLM\SOFTWARE\Microsoft\CCM',
    'HKLM\SOFTWARE\Microsoft\CCMSetup',
    'HKLM\SOFTWARE\Microsoft\SMS',
    'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate',
    'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device',
    'HKLM\SOFTWARE\Microsoft\Enrollments',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections',
    'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment',
    'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
)

# ConfigMgr client WMI classes for the snapshot (namespace, class).
$WmiClasses = @(
    @('root\ccm', 'SMS_Client'), @('root\ccm', 'SMS_Authority'), @('root\ccm', 'CCM_Client'),
    @('root\ccm\LocationServices', 'SMS_ActiveMPCandidate'), @('root\ccm\LocationServices', 'SMS_MPProxyInformation'),
    @('root\ccm\LocationServices', 'BoundaryGroupCache'),
    @('root\ccm\SoftMgmtAgent', 'CacheConfig'), @('root\ccm\SoftMgmtAgent', 'CacheInfoEx'),
    @('root\ccm\invagt', 'InventoryActionStatus'),
    @('root\ccm\scheduler', 'CCM_Scheduler_History'),
    @('root\ccm\ClientSDK', 'CCM_SoftwareUpdate')
)

# Check scripts of this repository (name, folder in the repository).
$CheckScripts = @(
    @('Test-SccmConnectivity', 'SccmConnectivity'),
    @('Test-CertificateHealth', 'CertificateHealth'),
    @('Test-Wired8021X', 'Wired8021X'),
    @('Test-RemoteNetwork', 'RemoteNetwork')
)
#endregion

#region -------------------------------------------------------------- State
$script:Items = New-Object System.Collections.Generic.List[object]
$script:CopiedBytes = [int64]0
$script:Stage = $null
#endregion

#region ------------------------------------------------------------ Helpers
function Write-Step {
    param([string]$Text)
    Write-Host ('{0} {1}' -f (Get-Date).ToString('HH:mm:ss', $Invariant), $Text) -ForegroundColor Cyan
}

function Add-BundleItem {
    # Records one item of the bundle (for manifest.csv).
    param(
        [string]$Section,
        [string]$Item,
        [ValidateSet('OK', 'Missing', 'Skipped', 'Failed', 'Timeout')][string]$Status,
        [string]$Detail = '',
        [string]$Path = '',
        [double]$Seconds = 0
    )
    $kb = 0
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        $kb = [math]::Round(((Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue |
                        Measure-Object -Property Length -Sum).Sum) / 1KB, 1)
    }
    $script:Items.Add([pscustomobject]@{
        Section = $Section; Item = $Item; Status = $Status; SizeKB = $kb
        Seconds = [math]::Round($Seconds, 1); Detail = $Detail
    })
    if ($Status -in @('Failed', 'Timeout')) { Write-Host "    [$Status] $Section / $Item : $Detail" -ForegroundColor Yellow }
    else { Write-Verbose "[$Status] $Section / $Item : $Detail" }
}

function Get-SafeName {
    # Makes a file name from any text.
    param([string]$Text)
    return (($Text -replace '[\\/:*?"<>|\s]+', '_').Trim('_'))
}

function Initialize-SecureFolder {
    <#
    .SYNOPSIS
        Creates a folder that only SYSTEM and Administrators can change
        (Users can read), with Administrators as owner. A folder that is a
        link (junction or symbolic link) is refused.
    #>
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "The folder '$Path' is a link (junction or symbolic link). Remove it, then run the script again."
        }
    }
    else { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($old in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void]$acl.RemoveAccessRuleSpecific($old)
    }
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($r in @(@{ Sid = 'S-1-5-18'; Rights = 'FullControl' }, @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl' },
            @{ Sid = 'S-1-5-32-545'; Rights = 'ReadAndExecute' })) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($r.Sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $r.Rights, $inherit, $propagate, 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Invoke-Native {
    # Runs a program from System32 (no timeout). Returns Found, ExitCode, Output.
    param([string]$FilePath, [string[]]$Arguments)
    $exe = Join-Path $env:windir "System32\$FilePath"
    if (-not (Test-Path -LiteralPath $exe)) { return [pscustomobject]@{ Found = $false; ExitCode = $null; Output = '' } }
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $exe @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    }
    catch { $out = @($_.Exception.Message); $code = -1 }
    finally { $ErrorActionPreference = $old }
    return [pscustomobject]@{ Found = $true; ExitCode = $code; Output = ((@($out) -join "`r`n").Trim()) }
}

function Invoke-Capture {
    <#
    .SYNOPSIS
        Runs a program from System32 with a timeout and writes its output to
        commands\<Name>. A program that does not end in time is stopped.
    #>
    param([string]$Name, [string]$Exe, [string]$Arguments, [int]$TimeoutSeconds = 120)
    $path = Join-Path $env:windir "System32\$Exe"
    $outFile = Join-Path $script:Stage "commands\$Name"
    if (-not (Test-Path -LiteralPath $path)) { Add-BundleItem 'commands' $Name 'Missing' "$Exe not found"; return }
    $errFile = "$outFile.stderr.txt"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $sp = @{ FilePath = $path; NoNewWindow = $true; PassThru = $true; RedirectStandardOutput = $outFile; RedirectStandardError = $errFile }
        if ($Arguments) { $sp.ArgumentList = $Arguments }
        $p = Start-Process @sp
        $null = $p.Handle   # keeps the exit code available after the process ends
        if ($p.WaitForExit($TimeoutSeconds * 1000)) {
            $p.WaitForExit()
            Add-BundleItem 'commands' $Name 'OK' "$Exe $Arguments (exit code $($p.ExitCode))" $outFile $sw.Elapsed.TotalSeconds
        }
        else {
            try { $p.Kill() } catch { }
            Add-BundleItem 'commands' $Name 'Timeout' "$Exe $Arguments (stopped after $TimeoutSeconds s)" $outFile $sw.Elapsed.TotalSeconds
        }
    }
    catch { Add-BundleItem 'commands' $Name 'Failed' $_.Exception.Message '' $sw.Elapsed.TotalSeconds }
    finally {
        if ((Test-Path -LiteralPath $errFile) -and (Get-Item -LiteralPath $errFile).Length -eq 0) {
            Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
        }
    }
}

function Copy-SharedFile {
    # Copies a file that another program has open for writing (shared read).
    param([string]$Source, [string]$Destination)
    $in = New-Object System.IO.FileStream($Source, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]'ReadWrite, Delete')
    try {
        $out = [System.IO.File]::Create($Destination)
        try { $in.CopyTo($out) } finally { $out.Dispose() }
    }
    finally { $in.Dispose() }
    try { [System.IO.File]::SetLastWriteTime($Destination, [System.IO.File]::GetLastWriteTime($Source)) } catch { }
}

function Copy-LogSet {
    <#
    .SYNOPSIS
        Copies log files from a folder (or one file) to logs\<Target>.
        Only files changed in the last -LogDays days, not larger than
        -MaxFileMB, and as long as the total is below -MaxTotalMB.
    #>
    param([string]$Source, [string]$Target, [string[]]$Patterns = @('*'), [switch]$Recurse, [switch]$AllAges)
    $label = "$Target ($Source)"
    if (-not (Test-Path -LiteralPath $Source)) { Add-BundleItem 'logs' $label 'Missing'; return }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $dest = Join-Path $script:Stage "logs\$Target"
    New-Item -ItemType Directory -Path $dest -Force | Out-Null

    # The relative path of each file comes from the resolved folder name.
    $item = Get-Item -LiteralPath $Source -Force
    if ($item.PSIsContainer) {
        $baseDir = $item.FullName
        $files = @(Get-ChildItem -LiteralPath $item.FullName -File -Force -Recurse:$Recurse -ErrorAction SilentlyContinue)
    }
    else {
        $baseDir = $item.DirectoryName
        $files = @($item)
    }
    $since = (Get-Date).AddDays(-$LogDays)
    $copied = 0; $tooOld = 0; $tooBig = 0; $failed = 0; $overTotal = 0
    foreach ($f in $files) {
        $match = $false
        foreach ($p in $Patterns) { if ($f.Name -like $p) { $match = $true; break } }
        if (-not $match) { continue }
        if (-not $AllAges -and $f.LastWriteTime -lt $since) { $tooOld++; continue }
        if ($f.Length -gt ($MaxFileMB * 1MB)) { $tooBig++; continue }
        if (($script:CopiedBytes + $f.Length) -gt ($MaxTotalMB * 1MB)) { $overTotal++; continue }
        $relative = $f.FullName.Substring($baseDir.TrimEnd('\').Length).TrimStart('\')
        $to = Join-Path $dest $relative
        $toDir = Split-Path -Path $to -Parent
        if (-not (Test-Path -LiteralPath $toDir)) { New-Item -ItemType Directory -Path $toDir -Force | Out-Null }
        try {
            Copy-SharedFile -Source $f.FullName -Destination $to
            $script:CopiedBytes += $f.Length
            $copied++
        }
        catch { $failed++ }
    }
    $detail = "$copied copied"
    if ($tooOld) { $detail += ", $tooOld older than $LogDays days" }
    if ($tooBig) { $detail += ", $tooBig larger than $MaxFileMB MB" }
    if ($overTotal) { $detail += ", $overTotal not copied (total limit $MaxTotalMB MB)" }
    if ($failed) { $detail += ", $failed failed" }
    $status = 'OK'
    if ($failed -gt 0 -and $copied -eq 0) { $status = 'Failed' }
    elseif ($copied -eq 0) { $status = 'Skipped' }
    Add-BundleItem 'logs' $label $status $detail $dest $sw.Elapsed.TotalSeconds
}

function Export-DataSet {
    # Runs a script block and writes its objects to system\<Name> (.csv or .json).
    param([string]$Name, [scriptblock]$Script)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $file = Join-Path $script:Stage "system\$Name"
    try {
        $data = @(& $Script)
        if ($Name -like '*.json') {
            Remove-ArrayTypeData
            ConvertTo-Json -InputObject $data -Depth 4 | Set-Content -LiteralPath $file -Encoding UTF8
        }
        else { $data | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8 }
        Add-BundleItem 'system' $Name 'OK' "$($data.Count) row(s)" $file $sw.Elapsed.TotalSeconds
    }
    catch { Add-BundleItem 'system' $Name 'Failed' $_.Exception.Message '' $sw.Elapsed.TotalSeconds }
}

function Remove-ArrayTypeData {
    # Windows PowerShell 5.1: prevent arrays written as {"value":[...],"Count":n} by ConvertTo-Json.
    if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue }
}

function ConvertTo-PlainObject {
    # Converts a CIM instance to a simple object (dates as ISO text) for JSON.
    param($Instance)
    $o = [ordered]@{}
    foreach ($p in $Instance.CimInstanceProperties) {
        $v = $p.Value
        if ($v -is [datetime]) { $v = $v.ToString('o', $Invariant) }
        elseif ($v -is [Microsoft.Management.Infrastructure.CimInstance]) { $v = [string]$v }
        elseif ($v -is [array] -and $v.Count -gt 0 -and $v[0] -is [Microsoft.Management.Infrastructure.CimInstance]) {
            $v = @($v | ForEach-Object { [string]$_ })
        }
        $o[$p.Name] = $v
    }
    return [pscustomobject]$o
}

function Get-CertificateRows {
    # Certificates of the machine stores, without private keys.
    foreach ($store in @('My', 'SMS', 'CA', 'Root')) {
        foreach ($c in @(Get-ChildItem -Path "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue)) {
            $eku = @($c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } |
                    ForEach-Object { if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } }) -join '; '
            $template = ''
            $ext = $c.Extensions | Where-Object { $_.Oid.Value -in @('1.3.6.1.4.1.311.21.7', '1.3.6.1.4.1.311.20.2') } | Select-Object -First 1
            if ($ext) { $template = $ext.Format($false) }
            [pscustomobject]@{
                Store = $store; Subject = $c.Subject; Issuer = $c.Issuer; Thumbprint = $c.Thumbprint
                NotBefore = $c.NotBefore.ToString('yyyy-MM-dd HH:mm', $Invariant); NotAfter = $c.NotAfter.ToString('yyyy-MM-dd HH:mm', $Invariant)
                HasPrivateKey = $c.HasPrivateKey; EKU = $eku; Template = $template; FriendlyName = $c.FriendlyName
            }
        }
    }
}

function Get-InstalledSoftware {
    # Installed programs (64-bit and 32-bit uninstall keys).
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($k in $keys) {
        Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
            [pscustomobject]@{
                Name = $_.DisplayName; Version = $_.DisplayVersion; Publisher = $_.Publisher
                InstallDate = $_.InstallDate; SystemComponent = $_.SystemComponent
                Architecture = $(if ($k -like '*WOW6432Node*') { 'x86' } else { 'x64' })
            }
        }
    }
}

function Write-Summary {
    # Writes system\summary.txt with the most important facts.
    $lines = New-Object System.Collections.Generic.List[string]
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $lines.Add("Computer        : $env:COMPUTERNAME")
    $lines.Add("Collected by    : $env:USERDOMAIN\$env:USERNAME at $($started.ToString('yyyy-MM-dd HH:mm:ss', $Invariant)) (UTC offset $([TimeZoneInfo]::Local.GetUtcOffset($started)))")
    if ($os) {
        $lines.Add("Windows         : $($os.Caption) $($cv.DisplayVersion) build $($os.BuildNumber).$($cv.UBR) ($($os.OSArchitecture))")
        $lines.Add("Last boot       : $($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss', $Invariant)) (up $([math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)) h)")
    }
    if ($cs) {
        $lines.Add("Model           : $($cs.Manufacturer) $($cs.Model)")
        $joined = 'Workgroup'
        if ($cs.PartOfDomain) { $joined = 'Domain' }
        $lines.Add("$($joined.PadRight(16)): $($cs.Domain)")
    }
    if ($bios) { $lines.Add("Serial / BIOS   : $($bios.SerialNumber) / $($bios.SMBIOSBIOSVersion)") }
    $site = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).DynamicSiteName
    if ($site) { $lines.Add("AD site         : $site") }
    $lines.Add("Time zone       : $([TimeZoneInfo]::Local.Id)")
    try {
        $c = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Client' -ErrorAction Stop | Select-Object -First 1
        $a = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Authority' -ErrorAction Stop | Select-Object -First 1
        $lines.Add("ConfigMgr client: $($c.ClientVersion), site $(([string]$a.Name) -replace '^SMS:', ''), MP $($a.CurrentManagementPoint)")
    }
    catch { $lines.Add('ConfigMgr client: not installed, or WMI cannot be read') }
    $ips = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' -ErrorAction SilentlyContinue |
            ForEach-Object { "$($_.Description): $(@($_.IPAddress) -join ', ')" })
    foreach ($i in $ips) { $lines.Add("IP              : $i") }
    foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' -ErrorAction SilentlyContinue)) {
        $lines.Add(('Disk {0}         : {1:N1} GB free of {2:N0} GB' -f $d.DeviceID, ($d.FreeSpace / 1GB), ($d.Size / 1GB)))
    }
    $reboot = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reboot += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reboot += 'Windows Update' }
    if ($reboot.Count -gt 0) { $lines.Add("Pending reboot  : $($reboot -join ', ')") } else { $lines.Add('Pending reboot  : no (CBS, Windows Update)') }
    $lines | Set-Content -LiteralPath (Join-Path $script:Stage 'system\summary.txt') -Encoding UTF8
    Add-BundleItem 'system' 'summary.txt' 'OK' '' (Join-Path $script:Stage 'system\summary.txt')
}
#endregion

#region ========================================================== Preparation
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$isSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
if (-not $isAdmin) { Write-Warning 'Not running as administrator: many logs and commands are not available.' }

$name = '{0}_{1}' -f $env:COMPUTERNAME, $started.ToString('yyyyMMdd-HHmmss', $Invariant)
if ($TicketId) { $name = '{0}_{1}' -f (Get-SafeName $TicketId), $name }

try {
    $defaultOutput = Join-Path $env:ProgramData 'SupportBundle'
    if ($isAdmin -and $OutputPath.TrimEnd('\') -eq $defaultOutput) { Initialize-SecureFolder -Path $OutputPath }
    elseif (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $script:Stage = Join-Path $OutputPath $name
    foreach ($sub in @('system', 'commands', 'logs', 'eventlogs', 'registry', 'wmi', 'checks')) {
        New-Item -ItemType Directory -Path (Join-Path $script:Stage $sub) -Force | Out-Null
    }
}
catch {
    Write-Error "Cannot prepare the output folder '$OutputPath': $($_.Exception.Message)" -ErrorAction Continue
    exit 2
}
Write-Step "Support bundle $name"
#endregion

#region ======================================================= 1. System data
Write-Step 'System data'
Write-Summary
Export-DataSet 'services.csv' { Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName }
Export-DataSet 'processes.csv' {
    Get-CimInstance -ClassName Win32_Process | Select-Object Name, ProcessId, ParentProcessId, ExecutablePath,
    @{ n = 'Started'; e = { if ($_.CreationDate) { $_.CreationDate.ToString('yyyy-MM-dd HH:mm:ss', $Invariant) } } }
}
Export-DataSet 'software.csv' { Get-InstalledSoftware | Sort-Object Name }
Export-DataSet 'hotfixes.csv' { Get-CimInstance -ClassName Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn, InstalledBy }
Export-DataSet 'drivers.csv' {
    Get-CimInstance -ClassName Win32_PnPSignedDriver | Where-Object { $_.DeviceName } |
        Select-Object DeviceName, DeviceClass, Manufacturer, DriverVersion,
        @{ n = 'DriverDate'; e = { if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd', $Invariant) } } }, InfName, DeviceID
}
Export-DataSet 'problem_devices.csv' {
    Get-CimInstance -ClassName Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' |
        Select-Object Name, PNPClass, ConfigManagerErrorCode, Status, DeviceID
}
Export-DataSet 'disks.csv' { Get-CimInstance -ClassName Win32_LogicalDisk | Select-Object DeviceID, DriveType, FileSystem, Size, FreeSpace, VolumeName }
Export-DataSet 'certificates.csv' { Get-CertificateRows }
Export-DataSet 'network_adapters.csv' {
    Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object Name, InterfaceDescription, Status, MacAddress, PermanentAddress,
    LinkSpeed, MediaType, NdisPhysicalMedium, DriverVersion, DriverDate, DriverProvider, PnPDeviceID, InterfaceIndex, Virtual, Hidden
}
Export-DataSet 'network_adapter_properties.csv' {
    Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object {
        $n = $_.Name
        Get-NetAdapterAdvancedProperty -Name $n -AllProperties -ErrorAction SilentlyContinue |
            Select-Object @{ n = 'Adapter'; e = { $n } }, DisplayName, DisplayValue, RegistryKeyword, @{ n = 'RegistryValue'; e = { @($_.RegistryValue) -join ';' } }
    }
}
Export-DataSet 'network_profiles.csv' { Get-NetConnectionProfile -ErrorAction Stop | Select-Object Name, InterfaceAlias, InterfaceIndex, NetworkCategory, IPv4Connectivity, IPv6Connectivity }
Export-DataSet 'vpn_connections.csv' {
    @(Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue) + @(Get-VpnConnection -ErrorAction SilentlyContinue) |
        Where-Object { $_ } | Select-Object Name, ServerAddress, TunnelType, ConnectionStatus, SplitTunneling, AuthenticationMethod, DnsSuffix, AllUserConnection
}
#endregion

#region ========================================================= 2. Commands
Write-Step 'Commands'
Invoke-Capture 'ipconfig_all.txt' 'ipconfig.exe' '/all'
Invoke-Capture 'route_print.txt' 'route.exe' 'print'
Invoke-Capture 'netstat_ano.txt' 'netstat.exe' '-ano' 60
Invoke-Capture 'netsh_winhttp_proxy.txt' 'netsh.exe' 'winhttp show proxy'
Invoke-Capture 'netsh_lan_interfaces.txt' 'netsh.exe' 'lan show interfaces'
Invoke-Capture 'netsh_lan_profiles.txt' 'netsh.exe' 'lan show profiles'
Invoke-Capture 'netsh_wlan_interfaces.txt' 'netsh.exe' 'wlan show interfaces'
Invoke-Capture 'netsh_firewall_profiles.txt' 'netsh.exe' 'advfirewall show allprofiles'
Invoke-Capture 'netsh_nrpt_effective.txt' 'netsh.exe' 'namespace show effectivepolicy'
Invoke-Capture 'netsh_ipv4_subinterfaces.txt' 'netsh.exe' 'interface ipv4 show subinterfaces'
Invoke-Capture 'nltest_dsgetdc.txt' 'nltest.exe' '/dsgetdc:'
$domain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain
if ($domain) { Invoke-Capture 'nltest_sc_query.txt' 'nltest.exe' "/sc_query:$domain" }
Invoke-Capture 'w32tm_status.txt' 'w32tm.exe' '/query /status /verbose'
Invoke-Capture 'w32tm_configuration.txt' 'w32tm.exe' '/query /configuration'
Invoke-Capture 'w32tm_peers.txt' 'w32tm.exe' '/query /peers'
Invoke-Capture 'dsregcmd_status.txt' 'dsregcmd.exe' '/status'
$gpScope = ''
if ($isSystem) { $gpScope = ' /scope computer' }
Invoke-Capture 'gpresult.txt' 'gpresult.exe' ('/h "{0}" /f{1}' -f (Join-Path $script:Stage 'commands\gpresult.html'), $gpScope) 240
Invoke-Capture 'manage-bde_status.txt' 'manage-bde.exe' '-status'
Invoke-Capture 'bitsadmin_jobs.txt' 'bitsadmin.exe' '/list /allusers /verbose'
Invoke-Capture 'systeminfo.txt' 'systeminfo.exe' '' 180
#endregion

#region ============================================================= 3. Logs
Write-Step 'Logs'
$ccmLogs = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\CCM\Logging\@Global' -ErrorAction SilentlyContinue).LogDirectory
if (-not $ccmLogs) { $ccmLogs = Join-Path $env:windir 'CCM\Logs' }
Copy-LogSet -Source $ccmLogs -Target 'CCM' -Patterns @('*.log', '*.lo_') -Recurse
Copy-LogSet -Source (Join-Path $env:windir 'CCM\CcmEvalReport.xml') -Target 'CCM' -AllAges
Copy-LogSet -Source (Join-Path $env:windir 'ccmsetup\Logs') -Target 'ccmsetup' -Patterns @('*.log') -Recurse
Copy-LogSet -Source (Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs') -Target 'IntuneManagementExtension' -Patterns @('*.log')
Copy-LogSet -Source "$env:SystemDrive\_SMSTaskSequence\Logs" -Target 'TaskSequence' -Patterns @('*.log') -Recurse
Copy-LogSet -Source (Join-Path $env:windir 'Logs\WindowsUpdate') -Target 'WindowsUpdate' -Patterns @('*.etl')
Copy-LogSet -Source (Join-Path $env:windir 'SoftwareDistribution\ReportingEvents.log') -Target 'WindowsUpdate'
Copy-LogSet -Source (Join-Path $env:windir 'Logs\CBS\CBS.log') -Target 'CBS'
Copy-LogSet -Source (Join-Path $env:windir 'Logs\DISM\dism.log') -Target 'DISM'
Copy-LogSet -Source (Join-Path $env:windir 'INF') -Target 'setupapi' -Patterns @('setupapi.dev.log', 'setupapi.app.log')
Copy-LogSet -Source (Join-Path $env:windir 'Panther') -Target 'Panther' -Patterns @('setupact.log', 'setuperr.log') -AllAges
# Logs, configuration and reports of the other tools in this repository.
Copy-LogSet -Source (Join-Path $env:ProgramData 'DockMacSync') -Target 'tools\DockMacSync' -Patterns @('*.log', '*.1', '*.json') -Recurse
Copy-LogSet -Source (Join-Path $env:ProgramData 'SccmClientRepair\Logs') -Target 'tools\SccmClientRepair' -Patterns @('*.log', '*.lo_', '*.txt', '*.json')

if ($IncludeWindowsUpdateLog) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $wuFile = Join-Path $script:Stage 'logs\WindowsUpdate\WindowsUpdate.log'
    try {
        New-Item -ItemType Directory -Path (Split-Path $wuFile -Parent) -Force | Out-Null
        Get-WindowsUpdateLog -LogPath $wuFile -ErrorAction Stop *> $null
        Add-BundleItem 'logs' 'WindowsUpdate.log (Get-WindowsUpdateLog)' 'OK' '' $wuFile $sw.Elapsed.TotalSeconds
    }
    catch { Add-BundleItem 'logs' 'WindowsUpdate.log (Get-WindowsUpdateLog)' 'Failed' $_.Exception.Message '' $sw.Elapsed.TotalSeconds }
}
#endregion

#region ======================================================= 4. Event logs
Write-Step "Event logs (last $EventLogDays days)"
$ms = [int64]$EventLogDays * 86400000
foreach ($channel in $EventChannels) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $file = Join-Path $script:Stage ("eventlogs\{0}.evtx" -f (Get-SafeName $channel))
    $r = Invoke-Native 'wevtutil.exe' @('epl', $channel, $file, "/q:*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]", '/ow:true')
    if (-not $r.Found) { Add-BundleItem 'eventlogs' $channel 'Missing' 'wevtutil.exe not found'; continue }
    if ($r.ExitCode -ne 0) {
        # 15007 = ERROR_EVT_CHANNEL_NOT_FOUND: the channel does not exist on this PC.
        $status = 'Failed'
        if ($r.ExitCode -eq 15007 -or $r.Output -match '(?i)channel could not be found') { $status = 'Missing' }
        Add-BundleItem 'eventlogs' $channel $status $r.Output '' $sw.Elapsed.TotalSeconds
        continue
    }
    # Locale data, so that the messages show on another PC.
    [void](Invoke-Native 'wevtutil.exe' @('al', $file, '/l:en-US'))
    Add-BundleItem 'eventlogs' $channel 'OK' '' $file $sw.Elapsed.TotalSeconds
}
#endregion

#region ========================================================= 5. Registry
Write-Step 'Registry'
foreach ($key in $RegistryKeys) {
    $file = Join-Path $script:Stage ("registry\{0}.reg" -f (Get-SafeName $key))
    $r = Invoke-Native 'reg.exe' @('export', $key, $file, '/y')
    if ($r.ExitCode -eq 0) { Add-BundleItem 'registry' $key 'OK' '' $file }
    else { Add-BundleItem 'registry' $key 'Missing' $r.Output }
}
#endregion

#region ============================================================== 6. WMI
Write-Step 'ConfigMgr WMI snapshot'
$snapshot = [ordered]@{}
foreach ($pair in $WmiClasses) {
    $ns = $pair[0]; $class = $pair[1]
    try {
        $snapshot["$ns`:$class"] = @(Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction Stop | ForEach-Object { ConvertTo-PlainObject $_ })
    }
    catch { $snapshot["$ns`:$class"] = "not available: $($_.Exception.Message)" }
}
try {
    $wmiFile = Join-Path $script:Stage 'wmi\configmgr_client.json'
    Remove-ArrayTypeData
    ConvertTo-Json -InputObject $snapshot -Depth 5 | Set-Content -LiteralPath $wmiFile -Encoding UTF8
    Add-BundleItem 'wmi' 'configmgr_client.json' 'OK' "$($WmiClasses.Count) classes" $wmiFile
}
catch { Add-BundleItem 'wmi' 'configmgr_client.json' 'Failed' $_.Exception.Message }
#endregion

#region ============================================================ 7. Checks
if (-not $SkipChecks) {
    Write-Step 'Check scripts'
    $psExe = (Get-Process -Id $PID).Path
    foreach ($pair in $CheckScripts) {
        $scriptName = $pair[0]; $folder = $pair[1]
        $path = @((Join-Path $PSScriptRoot "$scriptName.ps1"), (Join-Path $PSScriptRoot "..\$folder\$scriptName.ps1")) |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $path) { Add-BundleItem 'checks' $scriptName 'Missing' 'Script not found next to this script or in the repository.'; continue }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $console = Join-Path $script:Stage "checks\$scriptName.console.txt"
        try {
            $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ReportPath "{1}"' -f (Resolve-Path -LiteralPath $path).Path, (Join-Path $script:Stage 'checks')
            $p = Start-Process -FilePath $psExe -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $console -RedirectStandardError "$console.stderr.txt"
            $null = $p.Handle
            if ($p.WaitForExit(600000)) {
                $p.WaitForExit()
                Add-BundleItem 'checks' $scriptName 'OK' "exit code $($p.ExitCode) (0 = OK, 1 = warnings, 2 = failures)" $console $sw.Elapsed.TotalSeconds
            }
            else {
                try { $p.Kill() } catch { }
                Add-BundleItem 'checks' $scriptName 'Timeout' 'Stopped after 10 minutes.' $console $sw.Elapsed.TotalSeconds
            }
            $errFile = "$console.stderr.txt"
            if ((Test-Path -LiteralPath $errFile) -and (Get-Item -LiteralPath $errFile).Length -eq 0) { Remove-Item -LiteralPath $errFile -Force }
        }
        catch { Add-BundleItem 'checks' $scriptName 'Failed' $_.Exception.Message '' $sw.Elapsed.TotalSeconds }
    }
}
#endregion

#region ===================================================== 8. Manifest, zip
Write-Step 'Manifest and zip file'
$script:Items | Export-Csv -LiteralPath (Join-Path $script:Stage 'manifest.csv') -NoTypeInformation -Encoding UTF8
$counts = $script:Items | Group-Object Status | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name }
$readme = @(
    "Support bundle of $env:COMPUTERNAME"
    "Created  : $($started.ToString('yyyy-MM-dd HH:mm:ss', $Invariant)) by $env:USERDOMAIN\$env:USERNAME (administrator: $isAdmin)"
    "Ticket   : $TicketId"
    "Options  : LogDays $LogDays, EventLogDays $EventLogDays, MaxFileMB $MaxFileMB, MaxTotalMB $MaxTotalMB, checks $(-not $SkipChecks)"
    "Items    : $($counts -join ', ')"
    ''
    'Folders: system (summary and CSV), commands, logs, eventlogs, registry, wmi, checks.'
    'manifest.csv lists each item with its result. Not collected: Security event log,'
    'process command lines, passwords, private keys.'
)
$readme | Set-Content -LiteralPath (Join-Path $script:Stage '00_README.txt') -Encoding UTF8

$zip = Join-Path $OutputPath "$name.zip"
$exitCode = 0
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($script:Stage, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
}
catch {
    Write-Error "Cannot create the zip file: $($_.Exception.Message). The files stay in '$($script:Stage)'." -ErrorAction Continue
    exit 2
}
if (-not $KeepFolder) { Remove-Item -LiteralPath $script:Stage -Recurse -Force -ErrorAction SilentlyContinue }

$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
$sizeMb = (Get-Item -LiteralPath $zip).Length / 1MB
if (@($script:Items | Where-Object { $_.Status -in @('Failed', 'Timeout') }).Count -gt 0) { $exitCode = 1 }

if ($CopyTo) {
    try {
        Copy-Item -LiteralPath $zip -Destination $CopyTo -Force
        Write-Host "Copied to $CopyTo" -ForegroundColor Green
    }
    catch {
        Write-Warning "Cannot copy the zip to '$CopyTo': $($_.Exception.Message)"
        $exitCode = 1
    }
}

Write-Host ''
Write-Host ('Support bundle: {0} ({1:N1} MB, {2:N0} s)' -f $zip, $sizeMb, ((Get-Date) - $started).TotalSeconds) -ForegroundColor Green
Write-Host "SHA256        : $hash"
Write-Host "Items         : $($counts -join ', ')"
exit $exitCode
#endregion
