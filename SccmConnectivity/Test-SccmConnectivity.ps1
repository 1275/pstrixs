#Requires -Version 5.1
<#
.SYNOPSIS
    Checks the connection of this PC to Configuration Manager (SCCM/MECM):
    management points (MP), distribution points (DP), software update points
    (SUP) and the site server. Also checks the time, the boundaries and the
    connection history of the client.

.DESCRIPTION
    The script makes no changes. It only reads and tests. It uses only parts
    that are built into Windows: CIM/WMI, the registry, ADSI, .NET classes and
    w32tm.exe. It does not install or import extra modules.

    Sections:

      1. Client
         - CcmExec service, client version, site code, client ID.
         - SMS certificates (expiry), PKI client authentication certificate.
         - Last CcmEval result.

      2. Time
         - Local time, time zone, W32Time service, time source.
         - Time difference to a domain controller (w32tm /stripchart).
         - Time difference to each MP (HTTP "Date" header) in section 4.
         Kerberos and ConfigMgr authentication fail at about 5 minutes.

      3. Network and boundaries
         - Domain, AD site, IPv4 addresses and subnet IDs.
         - Boundary group cache of the client (WMI BoundaryGroupCache):
           if the client is in a boundary group, the MP gives it IDs here.
         - Boundaries that the site published in Active Directory
           (mSSMSRoamingBoundaries, IP ranges): does this PC match one?
         - AD site that LocationServices.log reports, compared to the real one.

      4. Servers
         Servers are collected from these sources ("updated server lists"):
           - Script parameters.
           - WMI: current MP, MP candidates, proxy MPs, lookup MPs.
           - Registry: CCMSetup LastValidMP, WSUS policy (SUP).
           - Active Directory: published MPs (System Management container).
           - Client logs: all MP/DP/SUP/CMG URLs (LocationServices, CAS,
             ContentTransferManager, DataTransferService, CcmMessaging, ...).
           - ccmsetup.log: install source (often the site server).
           - The MP list of each reachable MP (/SMS_MP/.sms_aut?mplist).
             New MPs from this list are also tested.
         For each server: DNS, ping, TCP ports and an HTTP test for the role.

      5. Connection history
         - Last hardware/software inventory, heartbeat (DDR), file collection
           report dates. These prove a successful upload to an MP.
         - Last machine policy request.
         - Registration status (ClientIDManagerStartup.log).
         - Recent errors in CcmMessaging.log.
         - For each server in the logs: first seen, last seen, last error.

      6. Summary and exit code.

    Run the script as administrator. Without admin rights, some WMI classes
    and logs cannot be read.

.PARAMETER ManagementPoint
    More MPs to test (host name or URL).

.PARAMETER DistributionPoint
    More DPs to test (host name or URL).

.PARAMETER SiteServer
    Site server(s) to test. A client does not need to connect to the site
    server, but client push uses TCP 135 and 445.

.PARAMETER SoftwareUpdatePoint
    More SUPs to test, for example http://sup01.contoso.com:8530

.PARAMETER TimeoutMs
    Timeout for each network test in milliseconds. Default: 3000.

.PARAMETER WarnTimeSkewSeconds
    A time difference of this or more gives WARN. Default: 60.

.PARAMETER MaxTimeSkewSeconds
    A time difference of this or more gives FAIL. Default: 300 (Kerberos).

.PARAMETER MaxHeartbeatAgeDays
    Last heartbeat (DDR) older than this gives WARN. Default: 7.

.PARAMETER LogPath
    Folder of the client logs. Default: from the registry, or %WINDIR%\CCM\Logs.

.PARAMETER SkipActiveDirectory
    Do not query Active Directory.

.PARAMETER SkipLogs
    Do not read the client logs.

.PARAMETER SkipHttp
    Do not do the HTTP tests (only DNS, ping and TCP).

.PARAMETER UseProxy
    Use the system proxy for the HTTP tests. Default: direct connection
    (most ConfigMgr servers are internal).

.PARAMETER ReportPath
    Folder for the report. The script writes a .txt and a .json file.

.PARAMETER PassThru
    Return the result object.

.EXAMPLE
    .\Test-SccmConnectivity.ps1
    Full check with auto-discovery.

.EXAMPLE
    .\Test-SccmConnectivity.ps1 -SiteServer cm01.contoso.com -ReportPath C:\Temp
    Also tests the site server and saves the report.

.EXAMPLE
    .\Test-SccmConnectivity.ps1 -ManagementPoint mp01.contoso.com -SkipLogs
    Tests an MP also when the client is not installed.

.NOTES
    Exit codes: 0 = all checks passed
                1 = one or more warnings
                2 = one or more failures
    Requires Windows PowerShell 5.1 (or PowerShell 7) on Windows.
#>
[CmdletBinding()]
param(
    [string[]]$ManagementPoint = @(),
    [string[]]$DistributionPoint = @(),
    [string[]]$SiteServer = @(),
    [string[]]$SoftwareUpdatePoint = @(),
    [ValidateRange(200, 60000)][int]$TimeoutMs = 3000,
    [int]$WarnTimeSkewSeconds = 60,
    [int]$MaxTimeSkewSeconds = 300,
    [int]$MaxHeartbeatAgeDays = 7,
    [string]$LogPath,
    [switch]$SkipActiveDirectory,
    [switch]$SkipLogs,
    [switch]$SkipHttp,
    [switch]$UseProxy,
    [string]$ReportPath,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$Invariant = [Globalization.CultureInfo]::InvariantCulture

#region ------------------------------------------------------------- Constants
# TCP ports for each role.
$RolePorts = @{
    MP            = @(80, 443, 10123)   # HTTP, HTTPS, client notification
    DP            = @(80, 443, 445)     # HTTP, HTTPS, SMB (only for SMB content access)
    SUP           = @(8530, 8531)       # WSUS default ports (replaced by the port in the WSUS URL)
    SiteServer    = @(135, 445)         # RPC and SMB (client push)
    InstallSource = @(445)              # SMB share of the client install files
    CMG           = @(443)              # Cloud management gateway
    CloudDP       = @(443)              # Content in Azure storage
}

# Client logs that contain server URLs.
$ClientLogNames = @('LocationServices', 'ClientLocation', 'CAS', 'ContentTransferManager', 'DataTransferService',
    'CcmMessaging', 'PolicyAgent', 'ClientIDManagerStartup', 'WUAHandler', 'ScanAgent')

# Inventory action IDs (root\ccm\invagt InventoryActionStatus).
$InventoryActions = [ordered]@{
    '{00000000-0000-0000-0000-000000000003}' = 'Heartbeat (DDR)'
    '{00000000-0000-0000-0000-000000000001}' = 'Hardware inventory'
    '{00000000-0000-0000-0000-000000000002}' = 'Software inventory'
    '{00000000-0000-0000-0000-000000000010}' = 'File collection'
}

# One entry of a ConfigMgr client log:
# <![LOG[message]LOG]!><time="hh:mm:ss.fff+bias" date="MM-dd-yyyy" component="x" context="" type="1" ...>
$LogEntryRegex = New-Object System.Text.RegularExpressions.Regex(
    '<!\[LOG\[(?<msg>.*?)\]LOG\]!><time="(?<time>\d{1,2}:\d{2}:\d{2})[^"]*" date="(?<date>\d{1,2}-\d{1,2}-\d{4})" component="(?<comp>[^"]*)"[^>]*?type="(?<type>\d)"',
    [System.Text.RegularExpressions.RegexOptions]::Singleline)
$UrlRegex = New-Object System.Text.RegularExpressions.Regex(
    '(?i)\b(?<scheme>https?)://(?<host>[a-z0-9][a-z0-9.\-]*)(?::(?<port>\d+))?(?<path>/[^\s''"<>\]\)]*)?')
$UncRegex = New-Object System.Text.RegularExpressions.Regex(
    '(?i)\\\\(?<host>[a-z0-9][a-z0-9.\-]*)\\(?<share>[^\\\s''"]+)')
#endregion

#region ---------------------------------------------------------------- State
$script:Results = New-Object System.Collections.Generic.List[object]
$script:ReportLines = New-Object System.Collections.Generic.List[string]
$script:Servers = [ordered]@{}           # host -> server entry
$script:History = @{}                    # host -> log history entry
$script:SupUrls = @{}                    # host -> WSUS base URL
$script:Facts = [ordered]@{}             # collected values for the JSON report
$script:LogEvents = @{}                  # log name -> parsed entries
#endregion

#region -------------------------------------------------------------- Output
function Write-Section {
    param([string]$Title)
    $text = "=== $Title ==="
    Write-Host ''
    Write-Host $text -ForegroundColor Cyan
    $script:ReportLines.Add('')
    $script:ReportLines.Add($text)
}

function Add-Result {
    <#
    .SYNOPSIS
        Records one check result and writes it to the console.
        PASS = OK, WARN = possible problem, FAIL = problem, INFO = information.
    #>
    param(
        [string]$Category,
        [string]$Check,
        [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')][string]$Status,
        [string]$Detail
    )
    $script:Results.Add([pscustomobject]@{ Category = $Category; Check = $Check; Status = $Status; Detail = $Detail })
    $line = '[{0}] {1}: {2}' -f $Status, $Check, $Detail
    $color = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Gray' }[$Status]
    Write-Host $line -ForegroundColor $color
    $script:ReportLines.Add($line)
}

function Write-Info {
    # Indented detail line (not a check result).
    param([string]$Text)
    Write-Host "       $Text"
    $script:ReportLines.Add("       $Text")
}

function Write-Table {
    # Writes objects as a table to the console and the report.
    param($InputObject)
    $text = ($InputObject | Format-Table -AutoSize -Wrap | Out-String -Width 220).TrimEnd()
    if ($text) {
        Write-Host $text
        foreach ($l in ($text -split "`r?`n")) { $script:ReportLines.Add($l) }
    }
}

function Format-Date {
    param($Value)
    if ($null -eq $Value -or $Value -isnot [datetime] -or $Value.Year -lt 2000) { return 'never' }
    return $Value.ToString('yyyy-MM-dd HH:mm:ss')
}

function Format-Age {
    param($Value)
    if ($null -eq $Value -or $Value -isnot [datetime] -or $Value.Year -lt 2000) { return '' }
    $span = (Get-Date) - $Value
    if ($span.TotalDays -ge 1) { return '{0:N0} day(s) ago' -f $span.TotalDays }
    if ($span.TotalHours -ge 1) { return '{0:N0} hour(s) ago' -f $span.TotalHours }
    return '{0:N0} minute(s) ago' -f [math]::Max(0, $span.TotalMinutes)
}
#endregion

#region ------------------------------------------------------------- Helpers
function Get-CimSafe {
    # Returns WMI instances as an array, or an empty array on error.
    param([string]$Namespace, [string]$ClassName, [string]$Filter)
    try {
        $p = @{ Namespace = $Namespace; ClassName = $ClassName; ErrorAction = 'Stop' }
        if ($Filter) { $p.Filter = $Filter }
        return @(Get-CimInstance @p)
    }
    catch { return @() }
}

function Get-RegValue {
    # Returns one registry value, or $null.
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function ConvertTo-HostName {
    <#
    .SYNOPSIS
        Gets a lower-case host name from a host name, URL or UNC path.
        Returns '' for a value that is not a host name.
    #>
    param([string]$Value)
    if (-not $Value) { return '' }
    $v = $Value.Trim()
    if ($v -match '^(?i)[a-z][a-z0-9+.\-]*://(?<h>[^/:\s]+)') { $v = $Matches['h'] }
    elseif ($v -match '^\\\\(?<h>[^\\]+)') { $v = $Matches['h'] }
    $v = ($v -replace ':\d+$', '').TrimEnd('.').ToLowerInvariant()
    if ($v -notmatch '^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$') { return '' }
    if ($v -in @('localhost', '127.0.0.1')) { return '' }
    return $v
}

function Add-Server {
    <#
    .SYNOPSIS
        Adds a server (or a role/source to a known server) to the server list.
        A short name and an FQDN of the same server are merged.
    #>
    param([string]$Name, [string]$Role, [string]$Source)
    $h = ConvertTo-HostName -Value $Name
    if (-not $h) { return }

    $key = $null
    foreach ($k in @($script:Servers.Keys)) {
        if ($k -eq $h) { $key = $k; break }
        if ($h -notlike '*.*' -and $k -like "$h.*") { $key = $k; break }
        if ($k -notlike '*.*' -and $h -like "$k.*") {
            # Known by short name: use the FQDN from now on.
            $entry = $script:Servers[$k]
            $script:Servers.Remove($k)
            $entry.Name = $h
            $script:Servers[$h] = $entry
            $key = $h
            break
        }
    }
    if (-not $key) {
        $key = $h
        $script:Servers[$h] = [pscustomobject]@{
            Name    = $h
            Roles   = New-Object System.Collections.Generic.List[string]
            Sources = New-Object System.Collections.Generic.List[string]
            Tested  = $false
            Result  = ''
        }
    }
    $e = $script:Servers[$key]
    if ($Role -and -not $e.Roles.Contains($Role)) { $e.Roles.Add($Role) }
    if ($Source -and -not $e.Sources.Contains($Source)) { $e.Sources.Add($Source) }
}

function Get-RoleFromUrl {
    # Gets the ConfigMgr role from a URL (host, port, path). '' = unknown.
    param([string]$HostName, [string]$Port, [string]$Path)
    if ($HostName -match '\.blob\.core\.windows\.net$') { return 'CloudDP' }
    if ($HostName -match '\.cloudapp\.(net|azure\.com)$' -or $Path -match '(?i)CCM_Proxy') { return 'CMG' }
    if ($Path -match '(?i)SMS_DP_|NOCERT_SMS_DP|CCMTOKENAUTH_SMS_DP') { return 'DP' }
    if ($Path -match '(?i)SMS_MP|CCM_Incoming|ccm_system|CCM_STS|\.sms_aut|CCM_Client|SMS_MP_AltAuth') { return 'MP' }
    if ($Port -in @('8530', '8531') -or $Path -match '(?i)ClientWebService|SimpleAuthWebService|selfupdate') { return 'SUP' }
    return ''
}

function Read-SharedFile {
    # Reads a file that another process (CcmExec) has open for writing.
    param([string]$Path)
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
            [System.IO.FileShare]'ReadWrite, Delete')
        try {
            $sr = New-Object System.IO.StreamReader($fs, $true)
            return $sr.ReadToEnd()
        }
        finally { $fs.Dispose() }
    }
    catch { return '' }
}

function Read-CMLog {
    <#
    .SYNOPSIS
        Reads a ConfigMgr log and its rolled-over copies (Name-yyyyMMdd-HHmmss.log).
        Returns objects: Time, Message, Component, Type (1 info, 2 warning, 3 error), File.
    #>
    param([string]$Name, [string]$Folder)
    if (-not $Folder -or -not (Test-Path -LiteralPath $Folder)) { return @() }
    $files = @(Get-ChildItem -LiteralPath $Folder -Filter "$Name*.log" -ErrorAction SilentlyContinue |
            Where-Object { $_.BaseName -eq $Name -or $_.BaseName -like "$Name-*" } |
            Sort-Object -Property LastWriteTime)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($f in $files) {
        $text = Read-SharedFile -Path $f.FullName
        foreach ($m in $LogEntryRegex.Matches($text)) {
            $dt = $null
            try {
                $dt = [datetime]::ParseExact(('{0} {1}' -f $m.Groups['date'].Value, $m.Groups['time'].Value), 'M-d-yyyy H:mm:ss', $Invariant)
            }
            catch { }
            $out.Add([pscustomobject]@{
                Time      = $dt
                Message   = $m.Groups['msg'].Value
                Component = $m.Groups['comp'].Value
                Type      = [int]$m.Groups['type'].Value
                File      = $f.Name
            })
        }
    }
    return $out.ToArray()
}

function Add-History {
    # Records that a server is mentioned in a log entry.
    param([string]$HostName, [string]$Role, $Entry, [string]$LogName)
    $h = ConvertTo-HostName -Value $HostName
    if (-not $h -or -not $Entry.Time) { return }
    if (-not $script:History.ContainsKey($h)) {
        $script:History[$h] = [pscustomobject]@{
            Server    = $h
            Roles     = New-Object System.Collections.Generic.List[string]
            FirstSeen = $Entry.Time
            LastSeen  = $Entry.Time
            LastError = $null
            Mentions  = 0
            Logs      = New-Object System.Collections.Generic.List[string]
        }
    }
    $hist = $script:History[$h]
    if ($Role -and -not $hist.Roles.Contains($Role)) { $hist.Roles.Add($Role) }
    if (-not $hist.Logs.Contains($LogName)) { $hist.Logs.Add($LogName) }
    if ($Entry.Time -lt $hist.FirstSeen) { $hist.FirstSeen = $Entry.Time }
    if ($Entry.Time -gt $hist.LastSeen) { $hist.LastSeen = $Entry.Time }
    if ($Entry.Type -eq 3 -and ($null -eq $hist.LastError -or $Entry.Time -gt $hist.LastError)) { $hist.LastError = $Entry.Time }
    $hist.Mentions++
}

function Get-LastLogMatch {
    # Returns the last entry of a parsed log whose message matches the regex.
    param([string]$LogName, [string]$Pattern)
    $entries = $script:LogEvents[$LogName]
    if (-not $entries) { return $null }
    for ($i = $entries.Count - 1; $i -ge 0; $i--) {
        if ($entries[$i].Message -match $Pattern) { return $entries[$i] }
    }
    return $null
}

function Test-TcpPort {
    # True if a TCP connection to the port works within the timeout.
    param([string]$HostName, [int]$Port, [int]$Timeout)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($Timeout, $false) -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    }
    catch { return $false }
    finally { $client.Close() }
}

function Invoke-HttpProbe {
    <#
    .SYNOPSIS
        Sends an HTTP GET. Returns StatusCode (or $null if there was no answer),
        Body (text, only for HTTP 200), Date (server time from the "Date"
        header, UTC) and Error. Uses the credentials of the current account.
    #>
    param([string]$Url, [int]$Timeout)
    $r = [pscustomobject]@{ Url = $Url; StatusCode = $null; Body = ''; Date = $null; Error = '' }
    $resp = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = 'GET'
        $req.Timeout = $Timeout
        $req.ReadWriteTimeout = $Timeout
        $req.AllowAutoRedirect = $false
        $req.UseDefaultCredentials = $true
        $req.UserAgent = 'Test-SccmConnectivity'
        if (-not $UseProxy) { $req.Proxy = $null }
        $resp = $req.GetResponse()
    }
    catch {
        # Find the WebException (PowerShell wraps it in MethodInvocationException).
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
        if ($ex -and $ex.Response) { $resp = $ex.Response }
        $msg = $_.Exception.Message
        if ($ex) { $msg = $ex.Message }
        if ($ex -and $ex.InnerException) { $msg += ' ' + $ex.InnerException.Message }
        $r.Error = $msg
    }
    if ($resp) {
        try {
            $r.StatusCode = [int]$resp.StatusCode
            $dateHeader = $resp.Headers['Date']
            if ($dateHeader) {
                try {
                    $r.Date = [datetime]::ParseExact($dateHeader, 'r', $Invariant,
                        [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
                }
                catch { }
            }
            if ($r.StatusCode -eq 200 -and $resp.ContentLength -lt 2MB) {
                $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
                $r.Body = $sr.ReadToEnd()
                $sr.Dispose()
            }
        }
        finally { $resp.Close() }
    }
    return $r
}

function Add-SkewResult {
    # Evaluates a time difference in seconds.
    param([string]$Check, [double]$Seconds, [string]$Against)
    $abs = [math]::Abs($Seconds)
    $text = 'Difference to {0}: {1:N1} s' -f $Against, $Seconds
    if ($abs -ge $MaxTimeSkewSeconds) {
        Add-Result 'Time' $Check 'FAIL' "$text. $MaxTimeSkewSeconds s or more: Kerberos and ConfigMgr authentication can fail."
    }
    elseif ($abs -ge $WarnTimeSkewSeconds) {
        Add-Result 'Time' $Check 'WARN' "$text. Check the time synchronization."
    }
    else {
        Add-Result 'Time' $Check 'PASS' $text
    }
}

function ConvertTo-IpNumber {
    # IPv4 string -> number (for subnet and range calculations).
    param([string]$Ip)
    $b = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    [Array]::Reverse($b)
    return [int64][BitConverter]::ToUInt32($b, 0)
}

function ConvertFrom-IpNumber {
    # Number -> IPv4 string.
    param([int64]$Value)
    $b = [BitConverter]::GetBytes([uint32]$Value)
    [Array]::Reverse($b)
    return (New-Object System.Net.IPAddress -ArgumentList (, [byte[]]$b)).ToString()
}

function ConvertTo-UnsignedIp {
    # AD stores IP range boundaries as signed 32-bit integers.
    param($Value)
    $n = [int64]$Value
    if ($n -lt 0) { $n += 4294967296 }
    return $n
}

function Find-ADSystemManagement {
    <#
    .SYNOPSIS
        Searches the "System Management" container in Active Directory
        (domain first, then the global catalog of the forest).
        Uses ADSI (.NET), no module.
    #>
    param([string]$Filter, [string[]]$Properties)
    try {
        $rootDse = [ADSI]'LDAP://RootDSE'
        $nc = [string]$rootDse.defaultNamingContext
        $forest = [string]$rootDse.rootDomainNamingContext
    }
    catch { return @() }
    foreach ($base in @("LDAP://CN=System Management,CN=System,$nc", "GC://$forest")) {
        try {
            $searcher = New-Object System.DirectoryServices.DirectorySearcher([ADSI]$base, $Filter, $Properties)
            $searcher.PageSize = 500
            $found = @($searcher.FindAll())
            if ($found.Count -gt 0) { return $found }
        }
        catch { }
    }
    return @()
}
#endregion

#region ===================================================== Preparation
$started = Get-Date
$computer = $env:COMPUTERNAME
Write-Host "Test-SccmConnectivity on $computer, $(Format-Date $started)" -ForegroundColor Cyan
$script:ReportLines.Add("Test-SccmConnectivity on $computer, $(Format-Date $started)")

# Allow TLS 1.2 for the HTTPS tests (Windows PowerShell 5.1 does not always enable it).
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $LogPath) {
    $LogPath = Get-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\CCM\Logging\@Global' -Name 'LogDirectory'
    if (-not $LogPath) { $LogPath = Join-Path $env:windir 'CCM\Logs' }
}
$ccmSetupLogFolder = Join-Path $env:windir 'ccmsetup\Logs'

# Read the logs one time. The sections below use the parsed entries.
if (-not $SkipLogs) {
    Write-Host 'Reading client logs...' -ForegroundColor DarkGray
    foreach ($name in $ClientLogNames) { $script:LogEvents[$name] = @(Read-CMLog -Name $name -Folder $LogPath) }
    $script:LogEvents['ccmsetup'] = @(Read-CMLog -Name 'ccmsetup' -Folder $ccmSetupLogFolder)

    foreach ($name in @($script:LogEvents.Keys)) {
        foreach ($e in $script:LogEvents[$name]) {
            foreach ($m in $UrlRegex.Matches($e.Message)) {
                $role = Get-RoleFromUrl -HostName $m.Groups['host'].Value -Port $m.Groups['port'].Value -Path $m.Groups['path'].Value
                if ($role) { Add-History -HostName $m.Groups['host'].Value -Role $role -Entry $e -LogName "$name.log" }
            }
            if ($e.Message -match '(?i)Current Assigned Management Point is (?<mp>[^\s]+)') {
                Add-History -HostName $Matches['mp'] -Role 'MP' -Entry $e -LogName "$name.log"
            }
            if ($name -eq 'ccmsetup') {
                foreach ($m in $UncRegex.Matches($e.Message)) {
                    $role = 'InstallSource'
                    if ($m.Groups['share'].Value -match '^(?i)SMS_[A-Z0-9]{3}$') { $role = 'SiteServer' }
                    Add-History -HostName $m.Groups['host'].Value -Role $role -Entry $e -LogName 'ccmsetup.log'
                }
            }
        }
    }
}
#endregion

#region ===================================================== 1. Client
Write-Section '1. Configuration Manager client'

if ($isAdmin) { Add-Result 'Client' 'Administrator rights' 'PASS' 'The script runs as administrator.' }
else { Add-Result 'Client' 'Administrator rights' 'WARN' 'Not running as administrator. Some WMI classes and logs cannot be read.' }

$clientInstalled = $false
$svc = Get-Service -Name 'CcmExec' -ErrorAction SilentlyContinue
if (-not $svc) {
    Add-Result 'Client' 'CcmExec service' 'FAIL' 'The ConfigMgr client is not installed (no CcmExec service).'
}
else {
    $clientInstalled = $true
    if ($svc.Status -eq 'Running') { Add-Result 'Client' 'CcmExec service' 'PASS' 'Running.' }
    else { Add-Result 'Client' 'CcmExec service' 'FAIL' "Status is $($svc.Status)." }
}

$siteCode = ''
$currentMp = ''
if ($clientInstalled) {
    $smsClient = Get-CimSafe -Namespace 'root\ccm' -ClassName 'SMS_Client' | Select-Object -First 1
    if ($smsClient) {
        Add-Result 'Client' 'Client version' 'INFO' ([string]$smsClient.ClientVersion)
        $script:Facts.ClientVersion = [string]$smsClient.ClientVersion
    }

    $authority = Get-CimSafe -Namespace 'root\ccm' -ClassName 'SMS_Authority' | Select-Object -First 1
    if ($authority) {
        $siteCode = ([string]$authority.Name) -replace '^SMS:', ''
        $currentMp = [string]$authority.CurrentManagementPoint
    }
    if (-not $siteCode) {
        # COM object of the client (built into the client, not a module).
        try { $siteCode = [string](New-Object -ComObject 'Microsoft.SMS.Client').GetAssignedSite() } catch { }
    }
    if (-not $siteCode) { $siteCode = [string](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\SMS\Mobile Client' 'AssignedSiteCode') }

    if ($siteCode) { Add-Result 'Client' 'Assigned site' 'PASS' $siteCode }
    else { Add-Result 'Client' 'Assigned site' 'FAIL' 'The client is not assigned to a site.' }

    if ($currentMp) {
        Add-Result 'Client' 'Current management point' 'PASS' $currentMp
        Add-Server -Name $currentMp -Role 'MP' -Source 'WMI: current MP'
    }
    else { Add-Result 'Client' 'Current management point' 'FAIL' 'The client has no current MP.' }
    $script:Facts.SiteCode = $siteCode
    $script:Facts.CurrentManagementPoint = $currentMp

    $ccmClient = Get-CimSafe -Namespace 'root\ccm' -ClassName 'CCM_Client' | Select-Object -First 1
    if ($ccmClient -and $ccmClient.ClientId) {
        Add-Result 'Client' 'Client ID' 'PASS' ([string]$ccmClient.ClientId)
        if ($ccmClient.PreviousClientId -and $ccmClient.PreviousClientId -ne $ccmClient.ClientId) {
            Write-Info "Previous client ID: $($ccmClient.PreviousClientId)"
        }
        $script:Facts.ClientId = [string]$ccmClient.ClientId
    }
    else { Add-Result 'Client' 'Client ID' 'WARN' 'No client ID found (client not registered yet, or no rights).' }
}

# Certificates. The self-signed SMS certificates are in LocalMachine\SMS.
$now = Get-Date
$smsCerts = @(Get-ChildItem -Path 'Cert:\LocalMachine\SMS' -ErrorAction SilentlyContinue)
if ($smsCerts.Count -gt 0) {
    foreach ($c in $smsCerts) {
        $label = $c.FriendlyName
        if (-not $label) { $label = $c.Subject }
        if ($c.NotAfter -lt $now) { Add-Result 'Client' "Certificate '$label'" 'FAIL' "Expired $(Format-Date $c.NotAfter)." }
        elseif ($c.NotAfter -lt $now.AddDays(30)) { Add-Result 'Client' "Certificate '$label'" 'WARN' "Expires $(Format-Date $c.NotAfter)." }
        else { Add-Result 'Client' "Certificate '$label'" 'PASS' "Valid until $(Format-Date $c.NotAfter)." }
    }
}
elseif ($clientInstalled) {
    Add-Result 'Client' 'SMS certificates' 'INFO' 'No certificate in LocalMachine\SMS (normal for a PKI-only client, or no rights).'
}

# PKI client authentication certificate (necessary for HTTPS MPs/DPs).
try {
    $pki = @(Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction Stop | Where-Object {
            $_.HasPrivateKey -and $_.NotAfter -gt $now -and
            (@($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } |
                    ForEach-Object { $_.Value }) -contains '1.3.6.1.5.5.7.3.2')
        })
    if ($pki.Count -gt 0) {
        $c = $pki | Sort-Object NotAfter -Descending | Select-Object -First 1
        Add-Result 'Client' 'PKI client certificate' 'INFO' "$($c.Subject), valid until $(Format-Date $c.NotAfter) ($($pki.Count) found)."
    }
    else {
        Add-Result 'Client' 'PKI client certificate' 'INFO' 'None. This is OK for HTTP or Enhanced HTTP sites. HTTPS-only MPs/DPs need one.'
    }
}
catch { }

# CcmEval result (best effort; the file format can change between versions).
$evalFile = Join-Path $env:windir 'CCM\CcmEvalReport.xml'
if (Test-Path -LiteralPath $evalFile) {
    try {
        [xml]$evalXml = Read-SharedFile -Path $evalFile
        $summary = $evalXml.SelectSingleNode('//Summary')
        if ($summary) {
            $text = $summary.InnerText
            $when = $summary.GetAttribute('EvaluationTime')
            if ($text -match '(?i)pass') { Add-Result 'Client' 'CcmEval' 'PASS' "$text ($when)" }
            else { Add-Result 'Client' 'CcmEval' 'WARN' "$text ($when). Look in CcmEval.log." }
        }
    }
    catch { }
}
#endregion

#region ===================================================== 2. Time
Write-Section '2. Time'

$tz = [TimeZoneInfo]::Local
Add-Result 'Time' 'Local time' 'INFO' ('{0} ({1}), UTC {2}' -f (Format-Date (Get-Date)), $tz.Id, (Format-Date ([datetime]::UtcNow)))

$w32 = Get-Service -Name 'W32Time' -ErrorAction SilentlyContinue
if ($w32 -and $w32.Status -eq 'Running') { Add-Result 'Time' 'W32Time service' 'PASS' 'Running.' }
elseif ($w32) { Add-Result 'Time' 'W32Time service' 'WARN' "Status is $($w32.Status). The time is possibly not synchronized." }
else { Add-Result 'Time' 'W32Time service' 'WARN' 'Not found.' }

try {
    $source = ((& w32tm.exe /query /source 2>$null) | Out-String).Trim()
    if ($source) {
        if ($source -match '(?i)Local CMOS Clock|Free-running System Clock') {
            Add-Result 'Time' 'Time source' 'WARN' "$source (no synchronization with a time server)."
        }
        else { Add-Result 'Time' 'Time source' 'INFO' $source }
    }
    $status = (& w32tm.exe /query /status 2>$null) | Where-Object { $_ -match '(?i)Last Successful Sync Time|Stratum' }
    foreach ($line in $status) { Write-Info $line.Trim() }
}
catch { }

$domainController = ''
try { $domainController = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().FindDomainController().Name } catch { }
if ($domainController) {
    try {
        $out = (& w32tm.exe /stripchart /computer:$domainController /samples:1 /dataonly 2>&1) | Out-String
        $m = [regex]::Matches($out, '([+-]\d+[.,]\d+)s')
        if ($m.Count -gt 0) {
            $skew = [double]::Parse($m[$m.Count - 1].Groups[1].Value.Replace(',', '.'), $Invariant)
            Add-SkewResult -Check 'Time vs domain controller' -Seconds $skew -Against $domainController
            $script:Facts.DcTimeSkewSeconds = $skew
        }
        else { Add-Result 'Time' 'Time vs domain controller' 'WARN' "No answer from $domainController (UDP 123)." }
    }
    catch { Add-Result 'Time' 'Time vs domain controller' 'WARN' $_.Exception.Message }
}
else {
    Add-Result 'Time' 'Time vs domain controller' 'INFO' 'No domain controller found (not domain joined, or no connection).'
}
Write-Info 'The time difference to each MP is checked in section 4.'
#endregion

#region ===================================================== 3. Network and boundaries
Write-Section '3. Network and boundaries'

$cs = Get-CimSafe -Namespace 'root\cimv2' -ClassName 'Win32_ComputerSystem' | Select-Object -First 1
if ($cs -and $cs.PartOfDomain) { Add-Result 'Network' 'Domain' 'PASS' ([string]$cs.Domain) }
elseif ($cs) { Add-Result 'Network' 'Domain' 'WARN' "Not domain joined (workgroup $($cs.Domain)). AD-based discovery does not work." }

# AD site of this computer.
$adSite = [string](Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'DynamicSiteName')
if (-not $adSite) { $adSite = [string](Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SiteName') }
if (-not $adSite) { try { $adSite = [System.DirectoryServices.ActiveDirectory.ActiveDirectorySite]::GetComputerSite().Name } catch { } }
$adSite = $adSite.Trim([char]0, ' ')
if ($adSite) { Add-Result 'Network' 'AD site' 'INFO' $adSite } else { Add-Result 'Network' 'AD site' 'INFO' 'Unknown.' }
$script:Facts.AdSite = $adSite

# AD site that the client reported in LocationServices.log.
$siteLine = Get-LastLogMatch -LogName 'LocationServices' -Pattern '(?i)Current AD site of machine is (?<s>\S+)'
if ($siteLine -and $siteLine.Message -match '(?i)Current AD site of machine is (?<s>\S+)') {
    $logSite = $Matches['s'].Trim()
    if ($adSite -and $logSite -ne $adSite) {
        Add-Result 'Network' 'AD site in LocationServices.log' 'WARN' "$logSite ($(Format-Date $siteLine.Time)). This is not the current AD site ($adSite). The client did not refresh its location yet."
    }
    else { Add-Result 'Network' 'AD site in LocationServices.log' 'PASS' "$logSite ($(Format-Date $siteLine.Time))" }
}

# IPv4 addresses and subnet IDs.
$ipInfo = New-Object System.Collections.Generic.List[object]
foreach ($nic in (Get-CimSafe -Namespace 'root\cimv2' -ClassName 'Win32_NetworkAdapterConfiguration' -Filter 'IPEnabled = TRUE')) {
    $ips = @($nic.IPAddress)
    $masks = @($nic.IPSubnet)
    for ($i = 0; $i -lt $ips.Count; $i++) {
        $ip = [string]$ips[$i]
        if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or $ip -like '169.254.*') { continue }
        try {
            $mask = [string]$masks[$i]
            $ipNum = ConvertTo-IpNumber $ip
            $maskNum = ConvertTo-IpNumber $mask
        }
        catch { continue }   # no valid subnet mask for this address
        $netNum = $ipNum -band $maskNum
        $prefix = @([Convert]::ToString([int64]$maskNum, 2).ToCharArray() | Where-Object { $_ -eq '1' }).Count
        $ipInfo.Add([pscustomobject]@{
            Adapter  = [string]$nic.Description
            IP       = $ip
            SubnetId = ConvertFrom-IpNumber $netNum
            Prefix   = $prefix
            IpNumber = $ipNum
            Gateway  = (@($nic.DefaultIPGateway) -join ', ')
            Dns      = (@($nic.DNSServerSearchOrder) -join ', ')
        })
    }
}
if ($ipInfo.Count -gt 0) {
    Add-Result 'Network' 'IPv4 addresses' 'INFO' "$($ipInfo.Count) address(es)."
    Write-Table ($ipInfo | Select-Object Adapter, IP, @{ n = 'Subnet'; e = { '{0}/{1}' -f $_.SubnetId, $_.Prefix } }, Gateway, Dns)
}
else { Add-Result 'Network' 'IPv4 addresses' 'FAIL' 'No valid IPv4 address.' }
$script:Facts.IPv4 = @($ipInfo | Select-Object Adapter, IP, SubnetId, Prefix, Gateway, Dns)

# Boundary group cache: the MP sends the IDs of the boundary groups of the client.
if ($clientInstalled) {
    $bgc = Get-CimSafe -Namespace 'root\ccm\LocationServices' -ClassName 'BoundaryGroupCache' | Select-Object -First 1
    if ($bgc) {
        $ids = @($bgc.BoundaryGroupIDs | Where-Object { $_ })
        $when = Format-Date $bgc.BoundaryGroupListRetrieveTime
        if ($ids.Count -gt 0) {
            Add-Result 'Boundary' 'Boundary groups (client cache)' 'PASS' "In boundary group ID(s) $($ids -join ', '). Received $when."
        }
        else {
            Add-Result 'Boundary' 'Boundary groups (client cache)' 'WARN' "No boundary group (received $when). The PC is possibly outside all boundaries: content only from fallback sources."
        }
        $script:Facts.BoundaryGroupIds = $ids
    }
    else {
        Add-Result 'Boundary' 'Boundary groups (client cache)' 'WARN' 'No BoundaryGroupCache in WMI (client never got its boundary groups, or no rights).'
    }
}

# Boundaries that the sites published in Active Directory.
if (-not $SkipActiveDirectory -and $cs -and $cs.PartOfDomain) {
    $adSites = @(Find-ADSystemManagement -Filter '(objectClass=mSSMSSite)' -Properties @('mSSMSSiteCode', 'mSSMSRoamingBoundaries', 'mSSMSRangedIPLow', 'mSSMSRangedIPHigh'))
    if ($adSites.Count -eq 0) {
        Add-Result 'Boundary' 'AD published boundaries' 'INFO' 'No site found in AD (schema not extended, no publishing, or no rights).'
    }
    else {
        $matched = New-Object System.Collections.Generic.List[string]
        foreach ($s in $adSites) {
            $code = [string]($s.Properties['mssmssitecode'] | Select-Object -First 1)
            $bounds = @($s.Properties['mssmsroamingboundaries'])
            $lows = @($s.Properties['mssmsrangediplow'])
            $highs = @($s.Properties['mssmsrangediphigh'])
            Write-Info "Site $code in AD: $($bounds.Count) subnet/AD site boundaries, $($lows.Count) IP ranges."
            foreach ($b in $bounds) {
                $b = [string]$b
                if ($adSite -and $b -eq $adSite) { $matched.Add("$code (AD site $b)") }
                foreach ($ip in $ipInfo) { if ($b -eq $ip.SubnetId) { $matched.Add("$code (subnet $b)") } }
            }
            for ($i = 0; $i -lt [math]::Min($lows.Count, $highs.Count); $i++) {
                $lo = ConvertTo-UnsignedIp $lows[$i]
                $hi = ConvertTo-UnsignedIp $highs[$i]
                foreach ($ip in $ipInfo) {
                    if ($ip.IpNumber -ge $lo -and $ip.IpNumber -le $hi) {
                        $matched.Add(('{0} (range {1}-{2})' -f $code, (ConvertFrom-IpNumber $lo), (ConvertFrom-IpNumber $hi)))
                    }
                }
            }
        }
        $matched = @($matched | Select-Object -Unique)
        if ($matched.Count -gt 0) {
            Add-Result 'Boundary' 'AD published boundaries' 'PASS' "This PC is in: $($matched -join '; ')."
        }
        else {
            Add-Result 'Boundary' 'AD published boundaries' 'WARN' 'This PC matches no boundary in AD. (Only boundaries for site assignment are published. Check the boundary groups in the console.)'
        }
        $script:Facts.AdBoundaryMatches = $matched
    }
}
#endregion

#region ===================================================== 4. Servers
Write-Section '4. Servers'

# --- Parameters
foreach ($s in $ManagementPoint) { Add-Server $s 'MP' 'Parameter' }
foreach ($s in $DistributionPoint) { Add-Server $s 'DP' 'Parameter' }
foreach ($s in $SiteServer) { Add-Server $s 'SiteServer' 'Parameter' }
foreach ($s in $SoftwareUpdatePoint) {
    Add-Server $s 'SUP' 'Parameter'
    if ($s -match '://') { $script:SupUrls[(ConvertTo-HostName $s)] = $s.TrimEnd('/') }
}

# --- WMI (LocationServices). The client refreshes these lists from the MP.
if ($clientInstalled) {
    foreach ($c in (Get-CimSafe 'root\ccm\LocationServices' 'SMS_ActiveMPCandidate')) {
        Add-Server ([string]$c.MP) 'MP' "WMI: MP candidate ($($c.Type))"
    }
    foreach ($c in (Get-CimSafe 'root\ccm\LocationServices' 'SMS_MPProxyInformation')) {
        Add-Server ([string]$c.Name) 'MP' 'WMI: proxy MP'
    }
    foreach ($c in (Get-CimSafe 'root\ccm\LocationServices' 'SMS_LookupMP')) {
        Add-Server ([string]$c.Name) 'MP' 'WMI: lookup MP'
    }
}

# --- Registry
$lastValidMp = [string](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\CCMSetup' 'LastValidMP')
if ($lastValidMp) { Add-Server $lastValidMp 'MP' 'Registry: CCMSetup LastValidMP' }

$wuPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$wuServer = [string](Get-RegValue $wuPolicy 'WUServer')
$useWu = Get-RegValue "$wuPolicy\AU" 'UseWUServer'
if ($wuServer) {
    $supHost = ConvertTo-HostName $wuServer
    Add-Server $wuServer 'SUP' 'Registry: WSUS policy (WUServer)'
    if ($supHost) { $script:SupUrls[$supHost] = $wuServer.TrimEnd('/') }
    if ($useWu -ne 1) { Write-Info "WUServer is set to $wuServer, but UseWUServer is not 1." }
}

# --- Active Directory: published MPs
if (-not $SkipActiveDirectory -and $cs -and $cs.PartOfDomain) {
    $adMps = @(Find-ADSystemManagement -Filter '(objectClass=mSSMSManagementPoint)' -Properties @('dNSHostName', 'mSSMSSiteCode', 'mSSMSMPName'))
    foreach ($mp in $adMps) {
        $name = [string]($mp.Properties['dnshostname'] | Select-Object -First 1)
        if (-not $name) { $name = [string]($mp.Properties['mssmsmpname'] | Select-Object -First 1) }
        $code = [string]($mp.Properties['mssmssitecode'] | Select-Object -First 1)
        Add-Server $name 'MP' "AD: published MP of site $code"
    }
    if ($adMps.Count -eq 0) { Write-Info 'No MP published in AD (or no rights / schema not extended).' }
}

# --- Logs
foreach ($h in $script:History.Values) {
    foreach ($r in $h.Roles) { Add-Server $h.Server $r ("Log: " + ($h.Logs -join ', ')) }
}

# Last MP list refresh activity in LocationServices.log.
$refresh = Get-LastLogMatch -LogName 'LocationServices' -Pattern '(?i)(refresh|retriev|persist|rotat).*(management point|\bMP\b)'
if ($refresh) { Add-Result 'Servers' 'Last MP list activity (LocationServices.log)' 'INFO' "$(Format-Date $refresh.Time): $($refresh.Message.Trim())" }

# Show the discovered servers.
if ($script:Servers.Count -eq 0) {
    Add-Result 'Servers' 'Discovery' 'FAIL' 'No server found. Use -ManagementPoint, -DistributionPoint or -SiteServer.'
}
else {
    Add-Result 'Servers' 'Discovery' 'INFO' "$($script:Servers.Count) server(s) found."
    Write-Table ($script:Servers.Values | Select-Object Name, @{ n = 'Roles'; e = { $_.Roles -join ', ' } }, @{ n = 'Sources'; e = { $_.Sources -join '; ' } })
}

function Test-Server {
    <#
    .SYNOPSIS
        Tests one server: DNS, ping, TCP ports and HTTP for each role.
        MP list answers add new MPs to the server list.
    #>
    param($Server)
    $h = $Server.Name
    $roles = @($Server.Roles)
    $cat = "Server $h"
    Write-Host ''
    Write-Host "--- $h [$($roles -join ', ')] ---" -ForegroundColor White
    $script:ReportLines.Add("--- $h [$($roles -join ', ')] ---")

    # DNS
    try {
        $addresses = @([System.Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.IPAddressToString })
        Add-Result $cat 'DNS' 'PASS' ($addresses -join ', ')
    }
    catch {
        Add-Result $cat 'DNS' 'FAIL' 'Name cannot be resolved.'
        $Server.Result = 'DNS failed'
        return
    }

    # Ping (only information: ICMP is often blocked)
    try {
        $reply = (New-Object System.Net.NetworkInformation.Ping).Send($h, $TimeoutMs)
        if ($reply.Status -eq 'Success') { Add-Result $cat 'Ping' 'INFO' "Reply in $($reply.RoundtripTime) ms." }
        else { Add-Result $cat 'Ping' 'INFO' "No reply ($($reply.Status)). ICMP can be blocked; this is not always a problem." }
    }
    catch { Add-Result $cat 'Ping' 'INFO' 'No reply.' }

    # TCP ports
    $ports = New-Object System.Collections.Generic.List[int]
    foreach ($r in $roles) {
        $list = $RolePorts[$r]
        if ($r -eq 'SUP' -and $script:SupUrls.ContainsKey($h)) {
            $u = [uri]$script:SupUrls[$h]
            $list = @($u.Port)
        }
        foreach ($p in @($list)) { if ($p -and -not $ports.Contains([int]$p)) { $ports.Add([int]$p) } }
    }
    $open = @{}
    foreach ($p in $ports) { $open[$p] = Test-TcpPort -HostName $h -Port $p -Timeout $TimeoutMs }
    $portText = ($ports | ForEach-Object { '{0}={1}' -f $_, $(if ($open[$_]) { 'open' } else { 'closed' }) }) -join ', '
    Write-Info "TCP: $portText"

    $summary = New-Object System.Collections.Generic.List[string]
    foreach ($r in $roles) {
        switch ($r) {
            'MP' {
                if ($open[80] -or $open[443]) { Add-Result $cat 'MP web ports' 'PASS' "HTTP 80: $($open[80]), HTTPS 443: $($open[443])" }
                else { Add-Result $cat 'MP web ports' 'FAIL' 'TCP 80 and 443 are closed or filtered.'; $summary.Add('MP ports closed') }
                if (-not $open[10123]) { Add-Result $cat 'Client notification (10123)' 'WARN' 'Closed. Client notification uses HTTP polling as fallback (slower).' }
                else { Add-Result $cat 'Client notification (10123)' 'PASS' 'Open.' }

                if (-not $SkipHttp) {
                    $schemes = @()
                    if ($open[443]) { $schemes += 'https' }
                    if ($open[80]) { $schemes += 'http' }
                    $mpOk = $false
                    $answers = @()
                    foreach ($scheme in $schemes) {
                        $probe = Invoke-HttpProbe -Url "${scheme}://$h/SMS_MP/.sms_aut?mplist" -Timeout $TimeoutMs
                        if ($probe.Date) {
                            Add-SkewResult -Check "Time vs MP $h" -Seconds (($probe.Date - [datetime]::UtcNow).TotalSeconds) -Against "MP $h (HTTP Date header)"
                        }
                        if ($probe.StatusCode -eq 200 -and $probe.Body -match '<MPList') {
                            Add-Result $cat 'MP list (.sms_aut?mplist)' 'PASS' "$($scheme.ToUpper()) 200, the MP answers."
                            try {
                                $xml = [xml]$probe.Body
                                foreach ($m in @($xml.MPList.MP)) {
                                    $n = [string]$m.FQDN
                                    if (-not $n) { $n = [string]$m.Name }
                                    Write-Info "MP list entry: $n (version $($m.Version))"
                                    Add-Server $n 'MP' "MP list from $h"
                                }
                            }
                            catch { Write-Info "Cannot read the MP list XML: $($_.Exception.Message)" }
                            $mpOk = $true
                            break
                        }
                        $code = if ($probe.StatusCode) { "HTTP $($probe.StatusCode)" } else { "no answer ($($probe.Error))" }
                        $answers += "$($scheme.ToUpper()): $code"
                    }
                    if (-not $mpOk) {
                        if ($answers -match 'HTTP \d') {
                            Add-Result $cat 'MP list (.sms_aut?mplist)' 'WARN' ("No MP list: $($answers -join '; '). " +
                                'HTTPS can need a client certificate (403). Otherwise check the MP (mpcontrol.log).')
                        }
                        else {
                            Add-Result $cat 'MP list (.sms_aut?mplist)' 'FAIL' "No answer: $($answers -join '; ')"
                            $summary.Add('MP does not answer')
                        }
                    }
                }
            }
            'DP' {
                if ($open[80] -or $open[443]) { Add-Result $cat 'DP web ports' 'PASS' "HTTP 80: $($open[80]), HTTPS 443: $($open[443])" }
                else { Add-Result $cat 'DP web ports' 'FAIL' 'TCP 80 and 443 are closed or filtered.'; $summary.Add('DP ports closed') }
                Write-Info "SMB 445 (only for SMB content access): $($open[445])"
                if (-not $SkipHttp -and ($open[80] -or $open[443])) {
                    $scheme = if ($open[443]) { 'https' } else { 'http' }
                    $probe = Invoke-HttpProbe -Url "${scheme}://$h/SMS_DP_SMSPKG`$/" -Timeout $TimeoutMs
                    if ($probe.StatusCode -in @(200, 401, 403)) {
                        Add-Result $cat 'DP content folder (SMS_DP_SMSPKG$)' 'PASS' "$($scheme.ToUpper()) $($probe.StatusCode): IIS and the DP folder answer."
                    }
                    elseif ($probe.StatusCode -eq 404) {
                        Add-Result $cat 'DP content folder (SMS_DP_SMSPKG$)' 'WARN' 'HTTP 404: IIS answers, but the DP virtual directory is missing.'
                    }
                    elseif ($probe.StatusCode) {
                        Add-Result $cat 'DP content folder (SMS_DP_SMSPKG$)' 'WARN' "HTTP $($probe.StatusCode)."
                    }
                    else {
                        Add-Result $cat 'DP content folder (SMS_DP_SMSPKG$)' 'FAIL' "No answer: $($probe.Error)"
                        $summary.Add('DP does not answer')
                    }
                }
            }
            'SUP' {
                $base = $script:SupUrls[$h]
                if (-not $base) {
                    if ($open[8531]) { $base = "https://${h}:8531" } else { $base = "http://${h}:8530" }
                }
                $port = ([uri]$base).Port
                if ($open[$port]) { Add-Result $cat 'SUP port' 'PASS' "TCP $port open." }
                else { Add-Result $cat 'SUP port' 'FAIL' "TCP $port closed or filtered."; $summary.Add('SUP port closed') }
                if (-not $SkipHttp -and $open[$port]) {
                    $probe = Invoke-HttpProbe -Url "$base/ClientWebService/client.asmx" -Timeout $TimeoutMs
                    if ($probe.StatusCode) { Add-Result $cat 'WSUS web service' 'PASS' "HTTP $($probe.StatusCode) from $base/ClientWebService/client.asmx" }
                    else { Add-Result $cat 'WSUS web service' 'FAIL' "No answer: $($probe.Error)"; $summary.Add('SUP does not answer') }
                }
            }
            'SiteServer' {
                Add-Result $cat 'Site server ports' 'INFO' ("RPC 135: $($open[135]), SMB 445: $($open[445]). " +
                    'Clients do not connect to the site server directly; these ports are for client push.')
            }
            'InstallSource' {
                Add-Result $cat 'Install source (SMB 445)' 'INFO' "SMB 445: $($open[445]) (server of the client install files)."
            }
            { $_ -in @('CMG', 'CloudDP') } {
                if ($open[443]) { Add-Result $cat "$r HTTPS 443" 'PASS' 'Open.' }
                else { Add-Result $cat "$r HTTPS 443" 'FAIL' 'Closed or filtered (check proxy and firewall).'; $summary.Add("$r 443 closed") }
            }
        }
    }
    if ($summary.Count -eq 0) { $Server.Result = 'OK' } else { $Server.Result = $summary -join ', ' }
}

# Test all servers. MP lists can add new servers while the loop runs.
$maxServers = 50
$tested = 0
while ($true) {
    $next = $script:Servers.Values | Where-Object { -not $_.Tested } | Select-Object -First 1
    if (-not $next) { break }
    $next.Tested = $true
    if ($tested -ge $maxServers) {
        $next.Result = 'Not tested (limit)'
        continue
    }
    Test-Server -Server $next
    $tested++
}
#endregion

#region ===================================================== 5. Connection history
Write-Section '5. Connection history'

$everConnected = $false
if ($clientInstalled) {
    $inv = @(Get-CimSafe 'root\ccm\invagt' 'InventoryActionStatus')
    foreach ($id in $InventoryActions.Keys) {
        $label = $InventoryActions[$id]
        $a = $inv | Where-Object { $_.InventoryActionID -eq $id } | Select-Object -First 1
        $last = $null
        if ($a) { $last = $a.LastReportDate }
        if ($last -is [datetime] -and $last.Year -ge 2000) {
            $everConnected = $true
            $text = "Last report $(Format-Date $last) ($(Format-Age $last))."
            if ($id -like '*0003}' -and $last -lt (Get-Date).AddDays(-$MaxHeartbeatAgeDays)) {
                Add-Result 'History' $label 'WARN' "$text Older than $MaxHeartbeatAgeDays days."
            }
            else { Add-Result 'History' $label 'PASS' $text }
        }
        elseif ($id -like '*0003}') {
            Add-Result 'History' $label 'FAIL' 'Never reported. The client possibly never sent data to an MP.'
        }
        else {
            Add-Result 'History' $label 'INFO' 'Never reported (the agent can be disabled).'
        }
    }

    $sched = Get-CimSafe 'root\ccm\scheduler' 'CCM_Scheduler_History' "ScheduleID = '{00000000-0000-0000-0000-000000000021}' AND UserSID = 'Machine'" |
        Select-Object -First 1
    if ($sched) { Add-Result 'History' 'Machine policy request' 'INFO' "Last trigger $(Format-Date $sched.LastTriggerTime) ($(Format-Age $sched.LastTriggerTime))." }
}

if (-not $SkipLogs) {
    $reg = Get-LastLogMatch -LogName 'ClientIDManagerStartup' -Pattern '(?i)\bclient is (not )?(already )?registered'
    if ($reg) {
        if ($reg.Message -match '(?i)\bnot registered') { Add-Result 'History' 'Registration' 'WARN' "$(Format-Date $reg.Time): $($reg.Message.Trim())" }
        else { Add-Result 'History' 'Registration' 'PASS' "$(Format-Date $reg.Time): $($reg.Message.Trim())" }
    }

    $msgErrors = @($script:LogEvents['CcmMessaging'] | Where-Object { $_.Type -eq 3 -and $_.Time -gt (Get-Date).AddHours(-24) })
    if ($msgErrors.Count -gt 0) {
        $lastErr = $msgErrors[-1]
        Add-Result 'History' 'CcmMessaging errors (24 h)' 'WARN' "$($msgErrors.Count) error(s). Last: $(Format-Date $lastErr.Time) $($lastErr.Message.Trim())"
    }
    elseif ($script:LogEvents['CcmMessaging'].Count -gt 0) {
        Add-Result 'History' 'CcmMessaging errors (24 h)' 'PASS' 'No errors.'
    }

    $installed = $script:LogEvents['ccmsetup'] | Where-Object { $_.Message -match '(?i)CcmSetup is exiting with return code 0|Installation succeeded' } |
        Select-Object -Last 1
    if ($installed) { Add-Result 'History' 'Client installation' 'INFO' "Last success in ccmsetup.log: $(Format-Date $installed.Time)." }

    if ($script:History.Count -gt 0) {
        $everConnected = $true
        $lastMp = $script:History.Values | Where-Object { $_.Roles.Contains('MP') } | Sort-Object LastSeen -Descending | Select-Object -First 1
        if ($lastMp) { Add-Result 'History' 'Last MP activity in logs' 'INFO' "$($lastMp.Server) at $(Format-Date $lastMp.LastSeen) ($(Format-Age $lastMp.LastSeen))." }
        $lastDp = $script:History.Values | Where-Object { $_.Roles.Contains('DP') } | Sort-Object LastSeen -Descending | Select-Object -First 1
        if ($lastDp) { Add-Result 'History' 'Last DP activity in logs' 'INFO' "$($lastDp.Server) at $(Format-Date $lastDp.LastSeen) ($(Format-Age $lastDp.LastSeen))." }

        Write-Info 'Servers in the client logs (activity, not always success; "Last error" = last error line with this server):'
        Write-Table ($script:History.Values | Sort-Object LastSeen -Descending | Select-Object Server,
            @{ n = 'Roles'; e = { $_.Roles -join ', ' } },
            @{ n = 'First seen'; e = { Format-Date $_.FirstSeen } },
            @{ n = 'Last seen'; e = { Format-Date $_.LastSeen } },
            @{ n = 'Last error'; e = { if ($_.LastError) { Format-Date $_.LastError } else { '' } } },
            Mentions,
            @{ n = 'Logs'; e = { $_.Logs -join ', ' } })
    }
    else {
        Add-Result 'History' 'Servers in logs' 'INFO' "No MP/DP/SUP URL found in the logs in '$LogPath'."
    }
}

if (-not $everConnected) {
    Add-Result 'History' 'Connection evidence' 'FAIL' 'No evidence that this PC ever connected to a ConfigMgr server.'
}
#endregion

#region ===================================================== 6. Summary
Write-Section '6. Summary'

if ($script:Servers.Count -gt 0) {
    Write-Table ($script:Servers.Values | Select-Object Name, @{ n = 'Roles'; e = { $_.Roles -join ', ' } }, Result)
}

$fails = @($script:Results | Where-Object { $_.Status -eq 'FAIL' })
$warns = @($script:Results | Where-Object { $_.Status -eq 'WARN' })
$passes = @($script:Results | Where-Object { $_.Status -eq 'PASS' })
$line = 'PASS: {0}   WARN: {1}   FAIL: {2}   (duration {3:N0} s)' -f $passes.Count, $warns.Count, $fails.Count, ((Get-Date) - $started).TotalSeconds
Write-Host $line -ForegroundColor $(if ($fails.Count) { 'Red' } elseif ($warns.Count) { 'Yellow' } else { 'Green' })
$script:ReportLines.Add($line)
foreach ($r in ($fails + $warns)) {
    $l = '  [{0}] {1} / {2}: {3}' -f $r.Status, $r.Category, $r.Check, $r.Detail
    Write-Host $l -ForegroundColor $(if ($r.Status -eq 'FAIL') { 'Red' } else { 'Yellow' })
    $script:ReportLines.Add($l)
}

$exitCode = 0
if ($warns.Count -gt 0) { $exitCode = 1 }
if ($fails.Count -gt 0) { $exitCode = 2 }

$resultObject = [pscustomobject]@{
    Computer = $computer
    Started  = $started.ToString('o')
    ExitCode = $exitCode
    Facts    = $script:Facts
    Results  = $script:Results.ToArray()
    Servers  = @($script:Servers.Values | Select-Object Name, @{ n = 'Roles'; e = { @($_.Roles) } }, @{ n = 'Sources'; e = { @($_.Sources) } }, Result)
    History  = @($script:History.Values | Select-Object Server, @{ n = 'Roles'; e = { @($_.Roles) } },
        @{ n = 'FirstSeen'; e = { Format-Date $_.FirstSeen } }, @{ n = 'LastSeen'; e = { Format-Date $_.LastSeen } },
        @{ n = 'LastError'; e = { if ($_.LastError) { Format-Date $_.LastError } else { '' } } }, Mentions, @{ n = 'Logs'; e = { @($_.Logs) } })
}

if ($ReportPath) {
    try {
        if (-not (Test-Path -LiteralPath $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }
        $base = Join-Path $ReportPath ('SccmConnectivity_{0}_{1}' -f $computer, $started.ToString('yyyyMMdd-HHmmss'))
        $script:ReportLines | Set-Content -LiteralPath "$base.txt" -Encoding UTF8
        # Windows PowerShell 5.1: prevent arrays written as {"value":[...],"Count":n}.
        if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue }
        $resultObject | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
        Write-Host "Report: $base.txt / .json" -ForegroundColor Cyan
    }
    catch { Write-Warning "Cannot write the report: $($_.Exception.Message)" }
}

if ($PassThru) { $resultObject }
exit $exitCode
#endregion
