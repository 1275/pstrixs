#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Finds and repairs common problems of the Configuration Manager
    (SCCM/MECM) client.

.DESCRIPTION
    The script does the steps below in this sequence. Each step first checks
    if there is a problem. It changes something only when there is a problem.

    Steps of -Action Auto (default):
      Services         Winmgmt, CryptSvc, BITS, wuauserv and CcmExec must not
                       be disabled. Winmgmt, CryptSvc and CcmExec must run.
      Wmi              The WMI repository must be consistent
                       (winmgmt /verifyrepository). If it is not: winmgmt
                       /salvagerepository. The script never uses
                       /resetrepository, because that deletes all WMI data.
      ProvisioningMode Provisioning mode must be off and SystemTaskExcludes
                       must be empty. Both stay set after a failed OSD task
                       sequence; the client then requests no policy.
      TimeSync         The time difference to a domain controller must be
                       less than -MaxTimeSkewSeconds. If not: w32tm /resync.
      SecureChannel    The secure channel to the domain must work
                       (nltest /sc_query). If not: nltest /sc_reset.
      Certificates     The self-signed SMS certificates must not be expired
                       or missing. If they are: the script deletes them and
                       restarts the client. The client makes new ones.
      TriggerActions   At the end: machine policy request and evaluation,
                       heartbeat (DDR), MP and location refresh, and send of
                       unsent state messages.

    Steps that run only when you ask for them (-Action):
      ResetPolicy      Deletes all policy of the client and requests it again.
      ClearCache       Deletes content from the client cache that is not in use.
      ResetIdentity    Gives the client a new identity (new GUID and new
                       certificates). Use it for cloned PCs that have the same
                       GUID. Delete the old record in the console after this.
      RestartClient    Restarts the CcmExec service.
      Reinstall        Installs the client again (ccmsetup.exe /forceinstall).
                       With -Action Auto -AllowReinstall, this step runs only
                       when the client is still broken after the other steps.

    Safety:
      - -WhatIf shows each change and does not do it.
      - The script stops when a task sequence runs (use -Force to continue).
      - On a site system (site server, MP, DP, ...) the steps Certificates,
        ResetIdentity and Reinstall are not done.
      - ccmsetup.exe must have a valid Microsoft signature, or the script
        does not start it.
      - The log and the setup files are in a folder that only SYSTEM and
        Administrators can change. A folder that is a link is refused.

    Log (CMTrace format): %ProgramData%\SccmClientRepair\Logs\Repair-SccmClient.log

.PARAMETER Action
    Steps to do. Default: Auto. You can give more than one value, for
    example: -Action Auto, ResetPolicy

.PARAMETER AllowReinstall
    With -Action Auto: install the client again if it is still broken after
    the other steps (or if it is not installed).

.PARAMETER ManagementPoint
    MP for the reinstall (host name or https:// URL). Default: the current
    MP of the client, or LastValidMP from the registry.

.PARAMETER SiteCode
    Site code for the reinstall. Default: the assigned site, or AUTO.

.PARAMETER CcmSetupPath
    ccmsetup.exe (or a folder that contains it) for the reinstall.
    Default: %WINDIR%\ccmsetup\ccmsetup.exe, then a download from the MP
    (http(s)://<MP>/CCM_Client/ccmsetup.exe).

.PARAMETER InstallArguments
    Complete ccmsetup.exe arguments for the reinstall. They replace the
    default arguments (/mp:<MP> /forceinstall SMSSITECODE=<site> SMSMP=<MP>).

.PARAMETER ReinstallTimeoutMinutes
    Maximum time to wait for ccmsetup. Default: 45.

.PARAMETER MaxTimeSkewSeconds
    The TimeSync step resyncs the time when the difference to a domain
    controller is this or more. Default: 60.

.PARAMETER CacheOlderThanDays
    ClearCache: delete only content that was not used for this number of
    days. Default: 0 (all content that is not in use).

.PARAMETER Force
    Continue when a task sequence runs. Do the steps also on a site system.
    Use this only when you know the reason.

.PARAMETER RunCheckAfter
    Run Test-SccmConnectivity.ps1 after the repair, if it is found next to
    this script or in ..\SccmConnectivity.

.EXAMPLE
    .\Repair-SccmClient.ps1 -WhatIf
    Shows the problems and the fixes, and changes nothing.

.EXAMPLE
    .\Repair-SccmClient.ps1
    Finds and fixes the common problems.

.EXAMPLE
    .\Repair-SccmClient.ps1 -Action Auto, ResetPolicy -RunCheckAfter
    Also resets the policy, then runs the connection check.

.EXAMPLE
    .\Repair-SccmClient.ps1 -AllowReinstall -ManagementPoint mp01.contoso.com
    Installs the client again if the other steps cannot repair it.

.NOTES
    Exit codes: 0 = no problem, or all problems are repaired (or -WhatIf)
                1 = one or more steps failed or need manual work
                2 = the script stopped (task sequence runs, or a fatal error)
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Auto', 'Services', 'Wmi', 'ProvisioningMode', 'TimeSync', 'SecureChannel', 'Certificates',
        'ResetPolicy', 'ClearCache', 'ResetIdentity', 'RestartClient', 'Reinstall', 'TriggerActions')]
    [string[]]$Action = @('Auto'),
    [switch]$AllowReinstall,
    [string]$ManagementPoint,
    [string]$SiteCode,
    [string]$CcmSetupPath,
    [string]$InstallArguments,
    [ValidateRange(5, 240)][int]$ReinstallTimeoutMinutes = 45,
    [ValidateRange(10, 86400)][int]$MaxTimeSkewSeconds = 60,
    [ValidateRange(0, 3650)][int]$CacheOlderThanDays = 0,
    [switch]$Force,
    [switch]$RunCheckAfter
)

$ErrorActionPreference = 'Stop'
$Invariant = [Globalization.CultureInfo]::InvariantCulture

#region ------------------------------------------------------------- Constants
$ToolRoot = Join-Path $env:ProgramData 'SccmClientRepair'
$LogFolder = Join-Path $ToolRoot 'Logs'
$SetupFolder = Join-Path $ToolRoot 'Setup'

# Services that the client needs. StartType is the value for "sc.exe config"
# when the service is disabled. MustRun = the service must run now.
$ServiceRules = [ordered]@{
    Winmgmt  = @{ StartType = 'auto'; MustRun = $true }           # WMI: the client keeps all its data in WMI
    CryptSvc = @{ StartType = 'auto'; MustRun = $true }           # certificates and signatures
    BITS     = @{ StartType = 'demand'; MustRun = $false }        # downloads of content and policy
    wuauserv = @{ StartType = 'demand'; MustRun = $false }        # software updates
    CcmExec  = @{ StartType = 'delayed-auto'; MustRun = $true }   # the ConfigMgr client
}

# Client schedules that the TriggerActions step starts.
$TriggerSchedules = [ordered]@{
    '{00000000-0000-0000-0000-000000000021}' = 'Machine policy request'
    '{00000000-0000-0000-0000-000000000022}' = 'Machine policy evaluation'
    '{00000000-0000-0000-0000-000000000003}' = 'Heartbeat (discovery data)'
    '{00000000-0000-0000-0000-000000000023}' = 'Refresh default MP'
    '{00000000-0000-0000-0000-000000000024}' = 'Refresh locations'
    '{00000000-0000-0000-0000-000000000111}' = 'Send unsent state messages'
}

# Sequence of all steps.
$StepOrder = @('Services', 'Wmi', 'ProvisioningMode', 'TimeSync', 'SecureChannel', 'Certificates',
    'ResetIdentity', 'ResetPolicy', 'ClearCache', 'RestartClient', 'Reinstall', 'TriggerActions')
$AutoSteps = @('Services', 'Wmi', 'ProvisioningMode', 'TimeSync', 'SecureChannel', 'Certificates', 'TriggerActions')
#endregion

#region ---------------------------------------------------------------- State
$script:LogFile = $null
$script:Steps = New-Object System.Collections.Generic.List[object]
$script:NeedClientRestart = $false
$script:ClientRestarted = $false
$script:NeedTriggers = $false
#endregion

#region ------------------------------------------------------- Log and output
function Write-Log {
    <#
    .SYNOPSIS
        Writes a line to the console and to the log file (CMTrace format,
        so the log opens well in CMTrace/OneTrace).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('Info', 'Warning', 'Error')][string]$Level = 'Info',
        [string]$Component = 'Repair'
    )
    $now = Get-Date
    $type = @{ Info = 1; Warning = 2; Error = 3 }[$Level]
    # CMTrace time zone bias: minutes to add to the local time to get UTC.
    $bias = -[int][TimeZoneInfo]::Local.GetUtcOffset($now).TotalMinutes
    $safe = $Message -replace '\]LOG\]!>', ']LOG]'
    $line = '<![LOG[{0}]LOG]!><time="{1}{2}" date="{3}" component="{4}" context="" type="{5}" thread="{6}" file="">' -f
    $safe, $now.ToString('HH:mm:ss.fff', $Invariant), $bias.ToString('+000;-000', $Invariant),
    $now.ToString('MM-dd-yyyy', $Invariant), $Component, $type, $PID
    if ($script:LogFile) {
        # -WhatIf:$false: the log is also written during a dry run.
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -WhatIf:$false -ErrorAction Stop } catch { }
    }
    $color = @{ Info = 'Gray'; Warning = 'Yellow'; Error = 'Red' }[$Level]
    Write-Host ('{0} {1}' -f $now.ToString('HH:mm:ss', $Invariant), $Message) -ForegroundColor $color
}

function Add-Step {
    <#
    .SYNOPSIS
        Records the result of a step.
        OK     = no problem found      Fixed   = problem found and repaired
        Failed = repair did not work   Skipped = not done (reason in Detail)
        WhatIf = would be repaired     Info    = information only
    #>
    param(
        [string]$Step,
        [ValidateSet('OK', 'Fixed', 'Failed', 'Skipped', 'WhatIf', 'Info')][string]$Status,
        [string]$Detail
    )
    $script:Steps.Add([pscustomobject]@{ Step = $Step; Status = $Status; Detail = $Detail })
    $level = 'Info'
    if ($Status -eq 'Failed') { $level = 'Error' }
    elseif ($Status -in @('Skipped', 'WhatIf')) { $level = 'Warning' }
    Write-Log -Message ('[{0}] {1}: {2}' -f $Status.ToUpper(), $Step, $Detail) -Level $level -Component $Step
}
#endregion

#region ------------------------------------------------------------- Helpers
function Get-RegValue {
    # Returns one registry value, or $null.
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function Invoke-Native {
    <#
    .SYNOPSIS
        Runs a Windows program from System32 and returns Found, ExitCode and
        Output (text). Errors on stderr do not stop the script.
    #>
    param([string]$FilePath, [string[]]$Arguments)
    $exe = Join-Path $env:windir "System32\$FilePath"
    if (-not (Test-Path -LiteralPath $exe)) { return [pscustomobject]@{ Found = $false; ExitCode = $null; Output = '' } }
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $exe @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    }
    catch {
        $out = @($_.Exception.Message)
        $code = -1
    }
    finally { $ErrorActionPreference = $old }
    return [pscustomobject]@{ Found = $true; ExitCode = $code; Output = ((@($out) -join "`n").Trim()) }
}

function Initialize-SecureFolder {
    <#
    .SYNOPSIS
        Creates a folder that only SYSTEM and Administrators can change
        (Users can read). The owner is set to Administrators.
        A folder that is a link (junction or symbolic link) is refused: a link
        could send the files that this script writes as administrator to
        another place.
    #>
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "The folder '$Path' is a link (junction or symbolic link). Remove it, then run the script again."
        }
    }
    else {
        New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false | Out-Null
    }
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
    Set-Acl -LiteralPath $Path -AclObject $acl -WhatIf:$false
}

function New-SafeSubFolder {
    # Creates a subfolder of the secure tool folder. Refuses links.
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "The folder '$Path' is a link (junction or symbolic link). Remove it, then run the script again."
        }
    }
    else { New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false | Out-Null }
}

function Test-TaskSequenceRunning {
    # True when an OSD task sequence runs now.
    if (Get-Process -Name 'TSManager' -ErrorAction SilentlyContinue) { return $true }
    $svc = Get-Service -Name 'smstsmgr' -ErrorAction SilentlyContinue
    return [bool]($svc -and $svc.Status -eq 'Running')
}

function Test-SiteSystem {
    # True when this computer has ConfigMgr site roles (site server, MP, DP, ...).
    foreach ($name in @('SMS_EXECUTIVE', 'SMS_SITE_COMPONENT_MANAGER')) {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) { return $true }
    }
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\SMS\MP', 'HKLM:\SOFTWARE\Microsoft\SMS\DP', 'HKLM:\SOFTWARE\Microsoft\SMS\Identification')) {
        if (Test-Path -LiteralPath $key) { return $true }
    }
    return $false
}

function Test-ClientInstalled {
    return [bool](Get-Service -Name 'CcmExec' -ErrorAction SilentlyContinue)
}

function Test-ClientWmi {
    # True when the client WMI namespace can be read.
    try {
        $null = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Client' -ErrorAction Stop
        return $true
    }
    catch { return $false }
}

function Get-ClientInfo {
    # Version, site, MP and ID of the client (empty values when unknown).
    $info = [ordered]@{ Version = ''; SiteCode = ''; ManagementPoint = ''; ClientId = '' }
    try {
        $c = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Client' -ErrorAction Stop | Select-Object -First 1
        $info.Version = [string]$c.ClientVersion
    }
    catch { }
    try {
        $a = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Authority' -ErrorAction Stop | Select-Object -First 1
        $info.SiteCode = ([string]$a.Name) -replace '^SMS:', ''
        $info.ManagementPoint = [string]$a.CurrentManagementPoint
    }
    catch { }
    try {
        $id = Get-CimInstance -Namespace 'root\ccm' -ClassName 'CCM_Client' -ErrorAction Stop | Select-Object -First 1
        $info.ClientId = [string]$id.ClientId
    }
    catch { }
    if (-not $info.SiteCode) { $info.SiteCode = [string](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\SMS\Mobile Client' 'AssignedSiteCode') }
    return [pscustomobject]$info
}

function Wait-ServiceRunning {
    # Starts a service (if necessary) and waits until it runs.
    param([string]$Name, [int]$TimeoutSeconds = 90)
    $svc = Get-Service -Name $Name -ErrorAction Stop
    if ($svc.Status -ne 'Running') { Start-Service -Name $Name -ErrorAction Stop -WhatIf:$false }
    $svc.Refresh()
    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($TimeoutSeconds))
}

function Wait-ClientReady {
    # Waits until CcmExec runs and its WMI namespace answers.
    param([int]$TimeoutSeconds = 180)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name 'CcmExec' -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running' -and (Test-ClientWmi)) {
            # The client needs some seconds more before its methods work.
            Start-Sleep -Seconds 15
            return $true
        }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Restart-Client {
    # Restarts CcmExec and waits until the client is ready.
    Write-Log 'Restarting the CcmExec service.'
    Restart-Service -Name 'CcmExec' -Force -ErrorAction Stop -WhatIf:$false
    $script:ClientRestarted = $true
    $script:NeedClientRestart = $false
    return (Wait-ClientReady)
}

function Get-SmsClientCertificate {
    # The self-signed client certificates in LocalMachine\SMS.
    @(Get-ChildItem -Path 'Cert:\LocalMachine\SMS' -ErrorAction SilentlyContinue | Where-Object {
            $_.FriendlyName -like 'SMS*Certificate' -or $_.Subject -like 'CN=SMS,*'
        })
}

function Test-PkiClientCertificate {
    # True when LocalMachine\My has a valid client authentication certificate.
    $now = Get-Date
    $found = @(Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object {
            $_.HasPrivateKey -and $_.NotAfter -gt $now -and
            (@($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } |
                    ForEach-Object { $_.Value }) -contains '1.3.6.1.5.5.7.3.2')
        })
    return ($found.Count -gt 0)
}

function Get-DcTimeSkew {
    # Returns Dc and Seconds (time difference), or $null when there is no DC.
    $dc = ''
    try { $dc = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().FindDomainController().Name } catch { return $null }
    $out = (Invoke-Native 'w32tm.exe' @('/stripchart', "/computer:$dc", '/samples:1', '/dataonly')).Output
    $m = [regex]::Matches($out, '([+-]\d+[.,]\d+)s')
    $seconds = $null
    if ($m.Count -gt 0) { $seconds = [double]::Parse($m[$m.Count - 1].Groups[1].Value.Replace(',', '.'), $Invariant) }
    return [pscustomobject]@{ Dc = $dc; Seconds = $seconds }
}

function Test-MicrosoftSignature {
    # Returns '' when the file has a valid Microsoft signature, else the reason.
    param([string]$Path)
    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne 'Valid') { return "the signature status is $($sig.Status)" }
    if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { return "the signer is '$($sig.SignerCertificate.Subject)'" }
    return ''
}

function Save-HttpFile {
    # Downloads a file with the credentials of this computer/user.
    param([string]$Url, [string]$Path, [switch]$UseProxy)
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.UseDefaultCredentials = $true
    $req.Timeout = 120000
    $req.ReadWriteTimeout = 120000
    $req.UserAgent = 'Repair-SccmClient'
    if (-not $UseProxy) { $req.Proxy = $null }
    $resp = $req.GetResponse()
    try {
        $in = $resp.GetResponseStream()
        $out = [System.IO.File]::Create($Path)
        try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
    }
    finally { $resp.Close() }
}

function Get-ManagementPointForSetup {
    # MP for the reinstall: parameter, current MP, LastValidMP. Returns '' if unknown.
    if ($ManagementPoint) { return $ManagementPoint.Trim() }
    $info = Get-ClientInfo
    if ($info.ManagementPoint) { return $info.ManagementPoint }
    $last = [string](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\CCMSetup' 'LastValidMP')
    if ($last) { return $last.Trim() }
    return ''
}

function Get-CcmSetupExitCode {
    # Reads the last "CcmSetup is exiting with return code N" after $Since.
    param([datetime]$Since)
    $log = Join-Path $env:windir 'ccmsetup\Logs\ccmsetup.log'
    if (-not (Test-Path -LiteralPath $log)) { return $null }
    $text = ''
    try {
        $fs = New-Object System.IO.FileStream($log, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        try { $text = (New-Object System.IO.StreamReader($fs, $true)).ReadToEnd() } finally { $fs.Dispose() }
    }
    catch { return $null }
    $pattern = '<!\[LOG\[CcmSetup is exiting with return code (?<rc>\d+)\]LOG\]!><time="(?<time>\d{1,2}:\d{2}:\d{2})[^"]*" date="(?<date>\d{1,2}-\d{1,2}-\d{4})"'
    $result = $null
    foreach ($m in [regex]::Matches($text, $pattern)) {
        try {
            $when = [datetime]::ParseExact(('{0} {1}' -f $m.Groups['date'].Value, $m.Groups['time'].Value), 'M-d-yyyy H:mm:ss', $Invariant)
            if ($when -ge $Since.AddSeconds(-5)) { $result = [int]$m.Groups['rc'].Value }
        }
        catch { }
    }
    return $result
}
#endregion

#region ----------------------------------------------------------------- Steps
function Invoke-StepServices {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    $all = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)
    foreach ($name in $ServiceRules.Keys) {
        $rule = $ServiceRules[$name]
        $svc = $all | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if (-not $svc) {
            if ($name -eq 'CcmExec') { continue }   # client not installed: see the Reinstall step
            Add-Step "Service $name" 'Failed' 'The service does not exist.'
            continue
        }
        $problems = @()
        if ($svc.StartMode -eq 'Disabled') { $problems += 'disabled' }
        if ($rule.MustRun -and $svc.State -ne 'Running') { $problems += "not running ($($svc.State))" }
        if ($problems.Count -eq 0) {
            Add-Step "Service $name" 'OK' "State $($svc.State), start mode $($svc.StartMode)."
            continue
        }
        $text = $problems -join ', '
        if (-not $PSCmdlet.ShouldProcess("$name ($($svc.DisplayName))", "Repair service: $text")) {
            Add-Step "Service $name" 'WhatIf' "Problem: $text. Would set start type '$($rule.StartType)' and start it."
            continue
        }
        try {
            if ($svc.StartMode -eq 'Disabled') {
                $sc = Invoke-Native 'sc.exe' @('config', $name, 'start=', $rule.StartType)
                if ($sc.ExitCode -ne 0) { throw "sc.exe config failed: $($sc.Output)" }
                Write-Log "Start type of $name set to '$($rule.StartType)'. If a Group Policy disables this service, it is disabled again."
            }
            if ($rule.MustRun) { Wait-ServiceRunning -Name $name }
            Add-Step "Service $name" 'Fixed' "Problem was: $text."
        }
        catch {
            Add-Step "Service $name" 'Failed' "Problem: $text. Repair failed: $($_.Exception.Message)"
        }
    }
}

function Invoke-StepWmi {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    $verify = Invoke-Native 'wbem\winmgmt.exe' @('/verifyrepository')
    if (-not $verify.Found) { Add-Step 'Wmi' 'Skipped' 'winmgmt.exe not found.'; return }
    $consistent = ($verify.ExitCode -eq 0 -and $verify.Output -notmatch '(?i)inconsistent')
    if ($consistent) {
        if ((Test-ClientInstalled) -and -not (Test-ClientWmi)) {
            Add-Step 'Wmi' 'Failed' ('The repository is consistent, but the client namespace root\ccm cannot be read. ' +
                'The client is broken: use -Action Reinstall (or -AllowReinstall).')
            return
        }
        Add-Step 'Wmi' 'OK' $verify.Output
        return
    }
    if (-not $PSCmdlet.ShouldProcess('WMI repository', 'winmgmt /salvagerepository')) {
        Add-Step 'Wmi' 'WhatIf' "Problem: $($verify.Output). Would run winmgmt /salvagerepository."
        return
    }
    $salvage = Invoke-Native 'wbem\winmgmt.exe' @('/salvagerepository')
    Write-Log "winmgmt /salvagerepository: $($salvage.Output) (exit code $($salvage.ExitCode))"
    $again = Invoke-Native 'wbem\winmgmt.exe' @('/verifyrepository')
    if ($again.ExitCode -eq 0 -and $again.Output -notmatch '(?i)inconsistent') {
        $script:NeedClientRestart = $true
        Add-Step 'Wmi' 'Fixed' 'The repository was inconsistent. It is repaired (salvage).'
    }
    else {
        Add-Step 'Wmi' 'Failed' ("The repository is still inconsistent: $($again.Output). " +
            'Do not use /resetrepository without a plan: it deletes all WMI data, and the client must be installed again.')
    }
}

function Invoke-StepProvisioningMode {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    $key = 'HKLM:\SOFTWARE\Microsoft\CCM\CcmExec'
    $prov = [string](Get-RegValue $key 'ProvisioningMode')
    $excludes = [string](Get-RegValue $key 'SystemTaskExcludes')
    if ($prov -ne 'true' -and -not $excludes) { Add-Step 'ProvisioningMode' 'OK' 'Off, and SystemTaskExcludes is empty.'; return }

    $problem = @()
    if ($prov -eq 'true') { $problem += 'provisioning mode is on' }
    if ($excludes) { $problem += "SystemTaskExcludes = '$excludes'" }
    $text = $problem -join ', '
    if (Test-TaskSequenceRunning) {
        Add-Step 'ProvisioningMode' 'Skipped' "Problem: $text. A task sequence runs now: this is normal during OSD."
        return
    }
    if (-not $PSCmdlet.ShouldProcess('ConfigMgr client', "End provisioning mode ($text)")) {
        Add-Step 'ProvisioningMode' 'WhatIf' "Problem: $text. Would end provisioning mode and clear SystemTaskExcludes."
        return
    }
    try {
        if ($prov -eq 'true') {
            try {
                Invoke-CimMethod -Namespace 'root\ccm' -ClassName 'SMS_Client' -MethodName 'SetClientProvisioningMode' `
                    -Arguments @{ bEnable = $false } -ErrorAction Stop -WhatIf:$false | Out-Null
            }
            catch {
                # The WMI method is the normal way. If WMI does not answer, set the
                # registry value and restart the client.
                Write-Log "SetClientProvisioningMode failed ($($_.Exception.Message)). The registry value is set directly." -Level Warning
                Set-ItemProperty -LiteralPath $key -Name 'ProvisioningMode' -Value 'false' -WhatIf:$false
                $script:NeedClientRestart = $true
            }
        }
        if ($excludes) { Set-ItemProperty -LiteralPath $key -Name 'SystemTaskExcludes' -Value '' -WhatIf:$false }
        $after = [string](Get-RegValue $key 'ProvisioningMode')
        if ($after -eq 'true') { throw 'ProvisioningMode is still true.' }
        $script:NeedTriggers = $true
        Add-Step 'ProvisioningMode' 'Fixed' "Problem was: $text."
    }
    catch {
        Add-Step 'ProvisioningMode' 'Failed' "Problem: $text. Repair failed: $($_.Exception.Message)"
    }
}

function Invoke-StepTimeSync {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    if (-not $cs -or -not $cs.PartOfDomain) { Add-Step 'TimeSync' 'Skipped' 'Not domain joined: no domain controller to compare with.'; return }

    $w32 = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'W32Time'" -ErrorAction SilentlyContinue
    if ($w32 -and $w32.State -ne 'Running') {
        if ($PSCmdlet.ShouldProcess('W32Time', 'Start the Windows Time service')) {
            try {
                if ($w32.StartMode -eq 'Disabled') { [void](Invoke-Native 'sc.exe' @('config', 'W32Time', 'start=', 'demand')) }
                Wait-ServiceRunning -Name 'W32Time' -TimeoutSeconds 30
                Write-Log 'The Windows Time service is started.'
            }
            catch { Write-Log "Cannot start W32Time: $($_.Exception.Message)" -Level Warning }
        }
    }

    $skew = Get-DcTimeSkew
    if (-not $skew) { Add-Step 'TimeSync' 'Skipped' 'No domain controller found (no connection to the domain).'; return }
    if ($null -eq $skew.Seconds) { Add-Step 'TimeSync' 'Failed' "No time answer from $($skew.Dc) (UDP 123 blocked?)."; return }
    $abs = [math]::Abs($skew.Seconds)
    if ($abs -lt $MaxTimeSkewSeconds) {
        Add-Step 'TimeSync' 'OK' ('Difference to {0}: {1:N1} s.' -f $skew.Dc, $skew.Seconds)
        return
    }
    if (-not $PSCmdlet.ShouldProcess('Windows time', "Resync (difference {0:N0} s)" -f $skew.Seconds)) {
        Add-Step 'TimeSync' 'WhatIf' ('Difference to {0}: {1:N0} s. Would run w32tm /resync /rediscover.' -f $skew.Dc, $skew.Seconds)
        return
    }
    $r = Invoke-Native 'w32tm.exe' @('/resync', '/rediscover')
    Write-Log "w32tm /resync /rediscover: $($r.Output)"
    Start-Sleep -Seconds 5
    $after = Get-DcTimeSkew
    if ($after -and $null -ne $after.Seconds -and [math]::Abs($after.Seconds) -lt $MaxTimeSkewSeconds) {
        Add-Step 'TimeSync' 'Fixed' ('Difference was {0:N0} s, now {1:N1} s.' -f $skew.Seconds, $after.Seconds)
    }
    else {
        Add-Step 'TimeSync' 'Failed' ('Difference is still large ({0} s). Look at "w32tm /query /status" and the System event log (Time-Service). A very large difference is refused by the time service (MaxPosPhaseCorrection).' -f $(if ($after) { $after.Seconds } else { '?' }))
    }
}

function Invoke-StepSecureChannel {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    if (-not $cs -or -not $cs.PartOfDomain) { Add-Step 'SecureChannel' 'Skipped' 'Not domain joined.'; return }
    $domain = [string]$cs.Domain
    $q = Invoke-Native 'nltest.exe' @("/sc_query:$domain")
    if (-not $q.Found) { Add-Step 'SecureChannel' 'Skipped' 'nltest.exe not found.'; return }
    if ($q.ExitCode -eq 0) { Add-Step 'SecureChannel' 'OK' "The secure channel to $domain works."; return }

    if (-not $PSCmdlet.ShouldProcess($domain, 'Reset the secure channel (nltest /sc_reset)')) {
        Add-Step 'SecureChannel' 'WhatIf' "The secure channel test failed. Would run nltest /sc_reset:$domain."
        return
    }
    $reset = Invoke-Native 'nltest.exe' @("/sc_reset:$domain")
    Write-Log "nltest /sc_reset: $($reset.Output)"
    $again = Invoke-Native 'nltest.exe' @("/sc_query:$domain")
    if ($again.ExitCode -eq 0) { Add-Step 'SecureChannel' 'Fixed' 'The secure channel was broken. It works after a reset.' }
    else {
        Add-Step 'SecureChannel' 'Failed' ('The secure channel still fails. The computer password is possibly wrong. ' +
            'Repair with: Test-ComputerSecureChannel -Repair -Credential (Get-Credential), or join the domain again.')
    }
}

function Invoke-StepCertificates {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    if (-not (Test-ClientInstalled)) { Add-Step 'Certificates' 'Skipped' 'The client is not installed.'; return }
    if ($script:IsSiteSystem -and -not $Force) { Add-Step 'Certificates' 'Skipped' 'This computer is a site system. Its certificates are not changed.'; return }

    $certs = Get-SmsClientCertificate
    $now = Get-Date
    $expired = @($certs | Where-Object { $_.NotAfter -lt $now })
    $problem = ''
    if ($expired.Count -gt 0) { $problem = "$($expired.Count) expired SMS certificate(s)" }
    elseif ($certs.Count -eq 0 -and -not (Test-PkiClientCertificate)) { $problem = 'no SMS certificate and no PKI client certificate' }
    if (-not $problem) {
        Add-Step 'Certificates' 'OK' "$($certs.Count) SMS certificate(s), none expired."
        return
    }
    if (-not $PSCmdlet.ShouldProcess('LocalMachine\SMS certificates', "Delete and let the client make new ones ($problem)")) {
        Add-Step 'Certificates' 'WhatIf' "Problem: $problem. Would delete the SMS certificates and restart the client."
        return
    }
    try {
        Stop-Service -Name 'CcmExec' -Force -ErrorAction Stop -WhatIf:$false
        foreach ($c in $certs) {
            Remove-Item -LiteralPath $c.PSPath -ErrorAction Stop -WhatIf:$false
            Write-Log "Deleted certificate '$($c.FriendlyName)' ($($c.Thumbprint))."
        }
        Wait-ServiceRunning -Name 'CcmExec'
        $script:ClientRestarted = $true
        $script:NeedClientRestart = $false
        $deadline = (Get-Date).AddMinutes(3)
        do {
            Start-Sleep -Seconds 10
            $new = Get-SmsClientCertificate | Where-Object { $_.NotAfter -gt (Get-Date) }
        } while (@($new).Count -eq 0 -and (Get-Date) -lt $deadline)
        if (@($new).Count -gt 0) {
            $script:NeedTriggers = $true
            Add-Step 'Certificates' 'Fixed' "Problem was: $problem. The client made $(@($new).Count) new certificate(s). It registers again (ClientIDManagerStartup.log)."
        }
        else {
            Add-Step 'Certificates' 'Failed' 'No new SMS certificate after 3 minutes. Look in ClientIDManagerStartup.log and CertificateMaintenance.log.'
        }
    }
    catch {
        Add-Step 'Certificates' 'Failed' "Repair failed: $($_.Exception.Message)"
        try { Wait-ServiceRunning -Name 'CcmExec' } catch { }
    }
}

function Invoke-StepResetIdentity {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    if (-not (Test-ClientInstalled)) { Add-Step 'ResetIdentity' 'Skipped' 'The client is not installed.'; return }
    if ($script:IsSiteSystem -and -not $Force) { Add-Step 'ResetIdentity' 'Skipped' 'This computer is a site system. Its identity is not changed.'; return }
    $oldId = (Get-ClientInfo).ClientId
    $smscfg = Join-Path $env:windir 'SMSCFG.ini'
    if (-not $PSCmdlet.ShouldProcess('ConfigMgr client identity', "Make a new identity (old ID: $oldId)")) {
        Add-Step 'ResetIdentity' 'WhatIf' "Would delete $smscfg and the SMS certificates, and restart the client (old ID: $oldId)."
        return
    }
    try {
        Stop-Service -Name 'CcmExec' -Force -ErrorAction Stop -WhatIf:$false
        if (Test-Path -LiteralPath $smscfg) { Remove-Item -LiteralPath $smscfg -Force -WhatIf:$false }
        foreach ($c in (Get-SmsClientCertificate)) { Remove-Item -LiteralPath $c.PSPath -WhatIf:$false }
        Wait-ServiceRunning -Name 'CcmExec'
        $script:ClientRestarted = $true
        $script:NeedClientRestart = $false
        $newId = ''
        $deadline = (Get-Date).AddMinutes(5)
        do {
            Start-Sleep -Seconds 10
            $newId = (Get-ClientInfo).ClientId
        } while ((-not $newId -or $newId -eq $oldId) -and (Get-Date) -lt $deadline)
        if ($newId -and $newId -ne $oldId) {
            $script:NeedTriggers = $true
            Add-Step 'ResetIdentity' 'Fixed' "Old ID $oldId, new ID $newId. Delete the old record in the console."
        }
        else {
            Add-Step 'ResetIdentity' 'Failed' 'No new client ID after 5 minutes. Look in ClientIDManagerStartup.log.'
        }
    }
    catch {
        Add-Step 'ResetIdentity' 'Failed' "Reset failed: $($_.Exception.Message)"
        try { Wait-ServiceRunning -Name 'CcmExec' } catch { }
    }
}

function Invoke-StepResetPolicy {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    if (-not (Test-ClientWmi)) { Add-Step 'ResetPolicy' 'Skipped' 'The client WMI namespace cannot be read.'; return }
    if (-not $PSCmdlet.ShouldProcess('ConfigMgr client policy', 'Delete all policy and request it again')) {
        Add-Step 'ResetPolicy' 'WhatIf' 'Would delete all policy (ResetPolicy, hard) and request it again.'
        return
    }
    try {
        # uFlags 1 = hard reset: all policy is deleted, then the client requests it again.
        Invoke-CimMethod -Namespace 'root\ccm' -ClassName 'SMS_Client' -MethodName 'ResetPolicy' `
            -Arguments @{ uFlags = [uint32]1 } -ErrorAction Stop -WhatIf:$false | Out-Null
        $script:NeedTriggers = $true
        Add-Step 'ResetPolicy' 'Fixed' 'All policy is deleted. The client requests it again (PolicyAgent.log).'
    }
    catch { Add-Step 'ResetPolicy' 'Failed' $_.Exception.Message }
}

function Invoke-StepClearCache {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    if (-not (Test-ClientWmi)) { Add-Step 'ClearCache' 'Skipped' 'The client WMI namespace cannot be read.'; return }
    try {
        $ui = New-Object -ComObject 'UIResource.UIResourceMgr'
        $cache = $ui.GetCacheInfo()
        $elements = @($cache.GetCacheElements())
    }
    catch { Add-Step 'ClearCache' 'Failed' "Cannot read the cache: $($_.Exception.Message)"; return }

    $limit = (Get-Date).AddDays(-$CacheOlderThanDays)
    $deleted = 0
    $freedKb = 0
    $kept = 0
    foreach ($e in $elements) {
        $inUse = $false
        try { $inUse = ([int]$e.ReferenceCount -gt 0) } catch { }
        $recent = $false
        if ($CacheOlderThanDays -gt 0) {
            try { $recent = ([datetime]$e.LastReferenceTime -gt $limit) } catch { }
        }
        if ($inUse -or $recent) { $kept++; continue }
        if (-not $PSCmdlet.ShouldProcess("Cache element $($e.ContentId) ($($e.Location))", 'Delete')) { continue }
        try {
            $cache.DeleteCacheElement([string]$e.CacheElementID)
            $deleted++
            try { $freedKb += [int64]$e.ContentSize } catch { }
        }
        catch { Write-Log "Cannot delete $($e.ContentId): $($_.Exception.Message)" -Level Warning }
    }
    if ($WhatIfPreference) {
        Add-Step 'ClearCache' 'WhatIf' "$($elements.Count) element(s) in the cache; $kept would be kept (in use or recent)."
    }
    else {
        Add-Step 'ClearCache' 'Fixed' ('Deleted {0} element(s), {1:N0} MB. Kept {2} (in use or recent).' -f $deleted, ($freedKb / 1024), $kept)
    }
}

function Invoke-StepReinstall {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Reason)
    if ($script:IsSiteSystem -and -not $Force) { Add-Step 'Reinstall' 'Skipped' 'This computer is a site system. Install the client there by other means.'; return }

    $mp = Get-ManagementPointForSetup
    $mpHost = ($mp -replace '^(?i)https?://', '').TrimEnd('/')
    $site = $SiteCode
    if (-not $site) { $site = (Get-ClientInfo).SiteCode }
    if (-not $site) { $site = 'AUTO' }

    # Source of ccmsetup.exe.
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($CcmSetupPath) {
        if (Test-Path -LiteralPath $CcmSetupPath -PathType Container) { $candidates.Add((Join-Path $CcmSetupPath 'ccmsetup.exe')) }
        else { $candidates.Add($CcmSetupPath) }
    }
    $candidates.Add((Join-Path $env:windir 'ccmsetup\ccmsetup.exe'))

    if (-not $PSCmdlet.ShouldProcess('ConfigMgr client', "Install again ($Reason)")) {
        Add-Step 'Reinstall' 'WhatIf' "Reason: $Reason. Would install the client again (MP '$mpHost', site $site)."
        return
    }
    try {
        New-SafeSubFolder -Path $SetupFolder
        Get-ChildItem -LiteralPath $SetupFolder -Force | Remove-Item -Recurse -Force -WhatIf:$false
        $staged = Join-Path $SetupFolder 'ccmsetup.exe'
        $source = ''
        foreach ($c in $candidates) {
            if (-not (Test-Path -LiteralPath $c -PathType Leaf)) { continue }
            $why = Test-MicrosoftSignature -Path $c
            if ($why) { Write-Log "Not used: '$c' ($why)." -Level Warning; continue }
            Copy-Item -LiteralPath $c -Destination $staged -Force -WhatIf:$false
            $source = $c
            break
        }
        if (-not $source -and $mpHost) {
            foreach ($scheme in @('https', 'http')) {
                $url = "${scheme}://$mpHost/CCM_Client/ccmsetup.exe"
                foreach ($proxy in @($false, $true)) {
                    try {
                        Save-HttpFile -Url $url -Path $staged -UseProxy:$proxy
                        $source = $url
                        break
                    }
                    catch { Write-Log "Download from $url (proxy: $proxy) failed: $($_.Exception.Message)" -Level Warning }
                }
                if ($source) { break }
            }
        }
        if (-not $source) { throw 'No ccmsetup.exe found. Use -CcmSetupPath or -ManagementPoint.' }
        $why = Test-MicrosoftSignature -Path $staged
        if ($why) { throw "ccmsetup.exe from '$source' is not used: $why." }
        Write-Log "ccmsetup.exe from '$source' (valid Microsoft signature)."

        $arguments = $InstallArguments
        if (-not $arguments) {
            $list = @()
            if ($mp) { $list += "/mp:$mp" }
            if (Test-ClientInstalled) { $list += '/forceinstall' }
            $list += "SMSSITECODE=$site"
            if ($mp) { $list += "SMSMP=$mp" }
            $arguments = $list -join ' '
        }
        Write-Log "Starting: ccmsetup.exe $arguments"
        $start = Get-Date
        $p = Start-Process -FilePath $staged -ArgumentList $arguments -PassThru -WindowStyle Hidden
        $p.WaitForExit()

        # ccmsetup.exe starts a second ccmsetup process (or service) and exits.
        # Wait until no ccmsetup process runs in two checks one after the other
        # (there can be a short gap between the processes), and an exit code is logged.
        $deadline = $start.AddMinutes($ReinstallTimeoutMinutes)
        $rc = $null
        $idle = 0
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 15
            $running = @(Get-Process -Name 'ccmsetup' -ErrorAction SilentlyContinue)
            if ($running.Count -eq 0) { $idle++ } else { $idle = 0 }
            $rc = Get-CcmSetupExitCode -Since $start
            if ($null -ne $rc -and $idle -ge 2) { break }
        }
        if ($null -eq $rc) {
            Add-Step 'Reinstall' 'Failed' "ccmsetup did not finish in $ReinstallTimeoutMinutes minutes. Look in %WINDIR%\ccmsetup\Logs\ccmsetup.log."
            return
        }
        if ($rc -eq 0 -or $rc -eq 7) {
            $ready = Wait-ClientReady -TimeoutSeconds 300
            $note = ''
            if ($rc -eq 7) { $note = ' A reboot is necessary.' }
            if ($ready) {
                $script:NeedTriggers = $true
                Add-Step 'Reinstall' 'Fixed' "Reason was: $Reason. ccmsetup return code $rc.$note"
            }
            else { Add-Step 'Reinstall' 'Failed' "ccmsetup return code $rc, but the client does not answer yet.$note" }
        }
        else {
            Add-Step 'Reinstall' 'Failed' "ccmsetup return code $rc. Look in %WINDIR%\ccmsetup\Logs\ccmsetup.log and client.msi.log."
        }
    }
    catch { Add-Step 'Reinstall' 'Failed' $_.Exception.Message }
    finally {
        try { Get-ChildItem -LiteralPath $SetupFolder -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -WhatIf:$false -ErrorAction SilentlyContinue } catch { }
    }
}

function Invoke-StepTriggerActions {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    if (-not (Test-ClientWmi)) { Add-Step 'TriggerActions' 'Skipped' 'The client WMI namespace cannot be read.'; return }
    if (-not $PSCmdlet.ShouldProcess('ConfigMgr client', 'Start policy, heartbeat, location and state message actions')) {
        Add-Step 'TriggerActions' 'WhatIf' "Would start: $(@($TriggerSchedules.Values) -join ', ')."
        return
    }
    $ok = @()
    $failed = @()
    foreach ($id in $TriggerSchedules.Keys) {
        try {
            Invoke-CimMethod -Namespace 'root\ccm' -ClassName 'SMS_Client' -MethodName 'TriggerSchedule' `
                -Arguments @{ sScheduleID = $id } -ErrorAction Stop -WhatIf:$false | Out-Null
            $ok += $TriggerSchedules[$id]
        }
        catch { $failed += "$($TriggerSchedules[$id]) ($($_.Exception.Message))" }
    }
    if ($failed.Count -eq 0) { Add-Step 'TriggerActions' 'OK' "Started: $($ok -join ', ')." }
    elseif ($ok.Count -gt 0) { Add-Step 'TriggerActions' 'Info' "Started: $($ok -join ', '). Not started: $($failed -join '; ')." }
    else { Add-Step 'TriggerActions' 'Failed' "Not started: $($failed -join '; ')." }
}
#endregion

#region ========================================================== Entry point
$exitCode = 0
try {
    # Secure folder for the log and the setup files.
    Initialize-SecureFolder -Path $ToolRoot
    New-SafeSubFolder -Path $LogFolder
    $script:LogFile = Join-Path $LogFolder 'Repair-SccmClient.log'
    if ((Test-Path -LiteralPath $script:LogFile) -and (Get-Item -LiteralPath $script:LogFile).Length -gt 2MB) {
        Move-Item -LiteralPath $script:LogFile -Destination ($script:LogFile -replace '\.log$', '.lo_') -Force -WhatIf:$false
    }
}
catch {
    Write-Warning "Cannot prepare the log folder: $($_.Exception.Message)"
    exit 2
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$whatIfText = ''
if ($WhatIfPreference) { $whatIfText = ' (WhatIf: no changes)' }
Write-Log "===== Repair-SccmClient on $env:COMPUTERNAME, user $env:USERNAME$whatIfText ====="

# Steps to do, in the fixed sequence.
$requested = New-Object System.Collections.Generic.List[string]
foreach ($a in $Action) {
    $add = @($a)
    if ($a -eq 'Auto') { $add = $AutoSteps }
    foreach ($s in $add) { if (-not $requested.Contains($s)) { $requested.Add($s) } }
}
$isAuto = $Action -contains 'Auto'
$plan = @($StepOrder | Where-Object { $requested.Contains($_) })
Write-Log "Steps: $($plan -join ', ')$(if ($isAuto -and $AllowReinstall) { ' (+ Reinstall if the client is still broken)' })"

$script:IsSiteSystem = Test-SiteSystem
if ($script:IsSiteSystem) { Write-Log 'This computer is a ConfigMgr site system.' -Level Warning }

$before = Get-ClientInfo
Write-Log ("Client before: installed {0}, version '{1}', site '{2}', MP '{3}', ID '{4}'." -f
    (Test-ClientInstalled), $before.Version, $before.SiteCode, $before.ManagementPoint, $before.ClientId)

if ((Test-TaskSequenceRunning) -and -not $Force) {
    Write-Log 'A task sequence runs now. The script stops (use -Force only if the task sequence is stuck).' -Level Error
    exit 2
}

try {
    foreach ($step in $plan) {
        switch ($step) {
            'Services' { Invoke-StepServices }
            'Wmi' { Invoke-StepWmi }
            'ProvisioningMode' {
                if (Test-ClientInstalled) { Invoke-StepProvisioningMode } else { Add-Step 'ProvisioningMode' 'Skipped' 'The client is not installed.' }
            }
            'TimeSync' { Invoke-StepTimeSync }
            'SecureChannel' { Invoke-StepSecureChannel }
            'Certificates' { Invoke-StepCertificates }
            'ResetIdentity' { Invoke-StepResetIdentity }
            'ResetPolicy' { Invoke-StepResetPolicy }
            'ClearCache' { Invoke-StepClearCache }
            'RestartClient' {
                if (-not (Test-ClientInstalled)) { Add-Step 'RestartClient' 'Skipped' 'The client is not installed.' }
                elseif ($PSCmdlet.ShouldProcess('CcmExec', 'Restart service')) {
                    if (Restart-Client) { Add-Step 'RestartClient' 'OK' 'CcmExec restarted.' }
                    else { Add-Step 'RestartClient' 'Failed' 'CcmExec restarted, but the client does not answer.' }
                }
                else { Add-Step 'RestartClient' 'WhatIf' 'Would restart CcmExec.' }
            }
            'Reinstall' { Invoke-StepReinstall -Reason 'requested with -Action Reinstall' }
            'TriggerActions' {
                # Restart first if a step asked for it (for example after a WMI salvage).
                if ($script:NeedClientRestart -and (Test-ClientInstalled) -and -not $WhatIfPreference) {
                    if (-not (Restart-Client)) { Write-Log 'The client does not answer after the restart.' -Level Warning }
                }
                # In Auto mode: reinstall when allowed and the client is still broken.
                if ($isAuto -and $AllowReinstall -and $plan -notcontains 'Reinstall') {
                    $reason = ''
                    if (-not (Test-ClientInstalled)) { $reason = 'the client is not installed' }
                    elseif ((Get-Service -Name 'CcmExec').Status -ne 'Running') { $reason = 'CcmExec does not run' }
                    elseif (-not (Test-ClientWmi)) { $reason = 'the client WMI namespace cannot be read' }
                    if ($reason) { Invoke-StepReinstall -Reason $reason }
                }
                if (Test-ClientInstalled) { Invoke-StepTriggerActions }
                else { Add-Step 'TriggerActions' 'Skipped' 'The client is not installed. Use -AllowReinstall or -Action Reinstall.' }
            }
        }
    }

    # Actions after a repair that changed the client, also when TriggerActions was not requested.
    if ($plan -notcontains 'TriggerActions') {
        if ($script:NeedClientRestart -and (Test-ClientInstalled) -and -not $WhatIfPreference) { [void](Restart-Client) }
        if ($script:NeedTriggers -and -not $WhatIfPreference) { Invoke-StepTriggerActions }
    }
}
catch {
    Write-Log "Fatal error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" -Level Error
    $exitCode = 2
}

# ----- Summary
$after = Get-ClientInfo
Write-Log ("Client after: installed {0}, version '{1}', site '{2}', MP '{3}', ID '{4}'." -f
    (Test-ClientInstalled), $after.Version, $after.SiteCode, $after.ManagementPoint, $after.ClientId)
Write-Host ''
Write-Host '===== Summary =====' -ForegroundColor Cyan
$script:Steps | Format-Table -AutoSize -Wrap Step, Status, Detail | Out-String -Width 200 | Write-Host
$failed = @($script:Steps | Where-Object { $_.Status -eq 'Failed' -or ($_.Status -eq 'Skipped' -and $_.Detail -notmatch 'Not domain joined') })
if ($exitCode -eq 0 -and $failed.Count -gt 0) { $exitCode = 1 }
Write-Log "Log: $($script:LogFile). Exit code $exitCode."

if ($RunCheckAfter -and -not $WhatIfPreference) {
    $check = @((Join-Path $PSScriptRoot 'Test-SccmConnectivity.ps1'),
        (Join-Path $PSScriptRoot '..\SccmConnectivity\Test-SccmConnectivity.ps1')) |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($check) {
        Write-Log "Running the check: $check"
        & $check -ReportPath $LogFolder
    }
    else { Write-Log 'Test-SccmConnectivity.ps1 not found next to this script or in ..\SccmConnectivity.' -Level Warning }
}
exit $exitCode
#endregion
