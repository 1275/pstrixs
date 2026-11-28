#Requires -Version 5.1
<#
.SYNOPSIS
    Checks the network of a PC that works remote or on VPN: location, VPN,
    routes (full or split tunnel), DNS and NRPT, the route and ports to the
    company servers, proxy/PAC, Internet access (NCSI), MTU and firewall.

.DESCRIPTION
    The script only reads and tests. It makes no changes. It uses only parts
    that are built into Windows (NetTCPIP, NetConnection, DnsClient,
    VpnClient, NetSecurity, .NET).

    Sections:
      1. Location: network profiles (DomainAuthenticated / Private / Public)
         and the result: in the company network, remote with VPN, or remote
         without VPN. Wi-Fi details.
      2. VPN: Windows VPN profiles, VPN adapters of other vendors (Cisco,
         Palo Alto, Fortinet, Ivanti/Pulse, Zscaler, WireGuard, OpenVPN, ...),
         RasClient errors with the meaning of the error code.
      3. Routes: default routes with metric; full tunnel or split tunnel.
      4. DNS: DNS servers and suffixes per interface, suffix search list,
         NRPT rules, resolution of the domain and its DC SRV records.
      5. Company servers: domain controllers (SRV records), ConfigMgr MP and
         SUP, PAC server and the -Target values. For each: DNS, the interface
         that Windows uses (Find-NetRoute), TCP ports with connect time. An
         internal server that is not reached through the VPN gives a WARN
         (split tunnel route missing).
      6. Proxy: WinHTTP proxy, user/machine proxy, PAC file (download and
         check), WPAD.
      7. Internet: NCSI web and DNS probes (with -SkipInternet: no test).
      8. MTU: interface MTU and the path MTU to a company server (ping with
         "do not fragment"). A low path MTU on VPN causes hangs of TLS and SMB.
      9. Firewall profiles.

.PARAMETER Target
    More targets: "host", "host:port" or a URL (https://host/path).
    Example: -Target fs01.contoso.com:445, https://intranet.contoso.com

.PARAMETER TimeoutMs
    Timeout for each network test in milliseconds. Default: 3000.

.PARAMETER SkipInternet
    Do not test the Microsoft NCSI Internet probes.

.PARAMETER SkipMtu
    Do not test the path MTU.

.PARAMETER EventDays
    Days of RasClient (VPN) events to read. Default: 7.

.PARAMETER ReportPath
    Folder for the report (.txt and .json).

.PARAMETER PassThru
    Return the result object.

.EXAMPLE
    .\Test-RemoteNetwork.ps1
    Runs all checks with automatic targets.

.EXAMPLE
    .\Test-RemoteNetwork.ps1 -Target fs01.contoso.com:445, https://intranet.contoso.com -ReportPath C:\Temp

.NOTES
    Exit codes: 0 = all checks passed, 1 = warnings, 2 = failures.
    Some event and netsh texts are in the language of Windows; error codes
    and the PowerShell network data do not change with the language.
#>
[CmdletBinding()]
param(
    [string[]]$Target = @(),
    [ValidateRange(200, 30000)][int]$TimeoutMs = 3000,
    [switch]$SkipInternet,
    [switch]$SkipMtu,
    [ValidateRange(1, 90)][int]$EventDays = 7,
    [string]$ReportPath,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$Invariant = [Globalization.CultureInfo]::InvariantCulture

#region ------------------------------------------------------------- Constants
# Description patterns of VPN adapters of other vendors. (A Windows VPN is found
# with Get-VpnConnection: the hidden "WAN Miniport" adapters can show "Up"
# without a connection, so they are not used.)
$VpnAdapterPatterns = @('*AnyConnect*', '*Cisco Secure Client*', '*PANGP*', '*GlobalProtect*', '*Fortinet*',
    '*FortiClient*', '*Juniper*', '*Pulse Secure*', '*Ivanti*', '*Zscaler*', '*WireGuard*', '*Wintun*', '*TAP-Windows*',
    '*OpenVPN*', '*Check Point*', '*SonicWall*', '*NetExtender*', '*F5 *', '*Array Networks*', '*NordLynx*', '*Tailscale*')

# Windows VPN (RasClient) error codes.
$RasErrors = @{
    '691'   = 'Authentication failed: wrong user name, password or domain, or the account has no access.'
    '720'   = 'No IP address from the VPN server, or no common PPP protocol.'
    '789'   = 'L2TP: the IPsec security layer failed (certificate or pre-shared key, NAT-T).'
    '800'   = 'The VPN tunnel cannot be made: server not reachable, or the tunnel type is blocked.'
    '809'   = 'No connection to the VPN server: a firewall or NAT blocks the ports (IKEv2: UDP 500/4500; SSTP: TCP 443).'
    '812'   = 'The VPN server (NPS policy) does not allow this connection.'
    '868'   = 'The name of the VPN server cannot be resolved (DNS).'
    '13801' = 'IKE: the credentials are not accepted - machine certificate missing, expired, wrong EKU, or the root CA is not trusted.'
    '13806' = 'IKE: no valid machine certificate found.'
    '13868' = 'IKE: the security settings (proposals) of client and server do not match.'
}

# Ports of the company servers.
$PortsDc = @(88, 389, 445, 135)      # Kerberos, LDAP, SMB (Group Policy/SYSVOL), RPC
$PortsMp = @(443, 80)
#endregion

#region --------------------------------------------------------------- State
$script:Results = New-Object System.Collections.Generic.List[object]
$script:ReportLines = New-Object System.Collections.Generic.List[string]
$script:Facts = [ordered]@{}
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
    # PASS = OK, WARN = possible problem, FAIL = problem, INFO = information.
    param([string]$Category, [string]$Check, [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')][string]$Status, [string]$Detail)
    $script:Results.Add([pscustomobject]@{ Category = $Category; Check = $Check; Status = $Status; Detail = $Detail })
    $line = '[{0}] {1}: {2}' -f $Status, $Check, $Detail
    $color = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Gray' }[$Status]
    Write-Host $line -ForegroundColor $color
    $script:ReportLines.Add($line)
}

function Write-Info {
    param([string]$Text)
    Write-Host "       $Text"
    $script:ReportLines.Add("       $Text")
}

function Write-Table {
    param($InputObject)
    $text = ($InputObject | Format-Table -AutoSize -Wrap | Out-String -Width 220).TrimEnd()
    if ($text) {
        Write-Host $text
        foreach ($l in ($text -split "`r?`n")) { $script:ReportLines.Add($l) }
    }
}
#endregion

#region ------------------------------------------------------------- Helpers
function Test-WildcardMatch {
    param([string]$Value, [string[]]$Patterns)
    foreach ($p in $Patterns) { if ($Value -like $p) { return $true } }
    return $false
}

function Invoke-Native {
    # Runs a program from System32 and returns Found, ExitCode, Output.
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
    return [pscustomobject]@{ Found = $true; ExitCode = $code; Output = ((@($out) -join "`n").Trim()) }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function Test-TcpPort {
    # Connect time in ms, or -1 when the port does not answer in time.
    param([string]$HostName, [int]$Port, [int]$Timeout)
    $client = New-Object System.Net.Sockets.TcpClient
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($Timeout, $false) -and $client.Connected) {
            $client.EndConnect($iar)
            return [int]$sw.ElapsedMilliseconds
        }
        return -1
    }
    catch { return -1 }
    finally { $client.Close() }
}

function Test-PrivateIp {
    # True for RFC 1918 addresses and 100.64.0.0/10 (used by many VPNs).
    param([string]$Ip)
    if ($Ip -notmatch '^(\d+)\.(\d+)\.\d+\.\d+$') { return $false }
    $a = [int]$Matches[1]; $b = [int]$Matches[2]
    return ($a -eq 10 -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or ($a -eq 192 -and $b -eq 168) -or ($a -eq 100 -and $b -ge 64 -and $b -le 127))
}

function Get-RouteInterface {
    # The interface and source address that Windows uses for this IP address.
    param([string]$Ip)
    try {
        $fr = @(Find-NetRoute -RemoteIPAddress $Ip -ErrorAction Stop)
        $src = $fr | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' } | Select-Object -First 1
        $route = $fr | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' } | Select-Object -First 1
        $alias = ''
        if ($src) { $alias = $src.InterfaceAlias } elseif ($route) { $alias = $route.InterfaceAlias }
        return [pscustomobject]@{
            Interface = $alias
            Source    = $(if ($src) { $src.IPAddress } else { '' })
            NextHop   = $(if ($route) { $route.NextHop } else { '' })
            Index     = $(if ($src) { $src.InterfaceIndex } elseif ($route) { $route.InterfaceIndex } else { -1 })
        }
    }
    catch { return [pscustomobject]@{ Interface = ''; Source = ''; NextHop = ''; Index = -1 } }
}

function Invoke-HttpGet {
    # HTTP GET. Returns StatusCode ($null = no answer), Body (text, HTTP 200), Error.
    param([string]$Url, [switch]$UseSystemProxy)
    $r = [pscustomobject]@{ StatusCode = $null; Body = ''; Error = '' }
    $resp = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.AllowAutoRedirect = $false
        $req.UseDefaultCredentials = $true
        $req.UserAgent = 'Test-RemoteNetwork'
        if (-not $UseSystemProxy) { $req.Proxy = $null }
        $resp = $req.GetResponse()
    }
    catch {
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
        if ($ex -and $ex.Response) { $resp = $ex.Response }
        if ($ex) { $r.Error = $ex.Message } else { $r.Error = $_.Exception.Message }
    }
    if ($resp) {
        try {
            $r.StatusCode = [int]$resp.StatusCode
            if ($r.StatusCode -eq 200) {
                $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
                $r.Body = $sr.ReadToEnd()
                $sr.Dispose()
            }
        }
        finally { $resp.Close() }
    }
    return $r
}

function Get-WinHttpProxy {
    # WinHTTP proxy and bypass ('' = direct).
    $r = [pscustomobject]@{ Proxy = ''; Bypass = '' }
    try {
        $bytes = [byte[]](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' 'WinHttpSettings')
        if (-not $bytes -or $bytes.Length -lt 16) { return $r }
        if (([BitConverter]::ToInt32($bytes, 8) -band 2) -eq 0) { return $r }
        $len = [BitConverter]::ToInt32($bytes, 12)
        if ($len -gt 0 -and (16 + $len) -le $bytes.Length) { $r.Proxy = [Text.Encoding]::ASCII.GetString($bytes, 16, $len) }
        $pos = 16 + [math]::Max(0, $len)
        if (($pos + 4) -le $bytes.Length) {
            $bl = [BitConverter]::ToInt32($bytes, $pos)
            if ($bl -gt 0 -and ($pos + 4 + $bl) -le $bytes.Length) { $r.Bypass = [Text.Encoding]::ASCII.GetString($bytes, $pos + 4, $bl) }
        }
    }
    catch { }
    return $r
}

function Get-PathMtu {
    <#
    .SYNOPSIS
        Path MTU to an IPv4 address: ping with "do not fragment" and a binary
        search of the size. Returns the MTU, or $null when ICMP does not answer.
    #>
    param([string]$Ip)
    $ping = New-Object System.Net.NetworkInformation.Ping
    $options = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
    try {
        $small = $ping.Send($Ip, $TimeoutMs, (New-Object byte[] 32), $options)
        if ($small.Status -ne 'Success') { return $null }
        $low = 548; $high = 1472
        $okLow = $ping.Send($Ip, $TimeoutMs, (New-Object byte[] $low), $options)
        if ($okLow.Status -ne 'Success') { return 576 }   # less than the minimum test size
        while ($low -lt $high) {
            $mid = [int][math]::Ceiling(($low + $high) / 2)
            $reply = $ping.Send($Ip, $TimeoutMs, (New-Object byte[] $mid), $options)
            if ($reply.Status -eq 'Success') { $low = $mid } else { $high = $mid - 1 }
        }
        return ($low + 28)   # 20 bytes IP header + 8 bytes ICMP header
    }
    catch { return $null }
    finally { $ping.Dispose() }
}
#endregion

#region ======================================================== Preparation
$started = Get-Date
$computer = $env:COMPUTERNAME
Write-Host "Test-RemoteNetwork on $computer, $($started.ToString('yyyy-MM-dd HH:mm:ss', $Invariant))" -ForegroundColor Cyan
$script:ReportLines.Add("Test-RemoteNetwork on $computer, $($started.ToString('yyyy-MM-dd HH:mm:ss', $Invariant))")
$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$domain = ''
if ($cs -and $cs.PartOfDomain) { $domain = [string]$cs.Domain }
$isSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
#endregion

#region ===================================================== 1. Location
Write-Section '1. Location'
$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
$vpnAdapters = @($adapters | Where-Object { Test-WildcardMatch ([string]$_.InterfaceDescription) $VpnAdapterPatterns })
$vpnIndexes = New-Object System.Collections.Generic.List[int]
$vpnUp = New-Object System.Collections.Generic.List[string]   # names of connected VPNs
foreach ($a in $vpnAdapters) {
    [void]$vpnIndexes.Add([int]$a.ifIndex)
    if ($a.Status -eq 'Up') { $vpnUp.Add([string]$a.Name) }
}
# Windows VPN profiles: a connected profile has an interface with the same name.
$vpnProfiles = @(@(Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue) + @(Get-VpnConnection -ErrorAction SilentlyContinue) | Where-Object { $_ })
foreach ($v in @($vpnProfiles | Where-Object { [string]$_.ConnectionStatus -eq 'Connected' })) {
    $vpnUp.Add([string]$v.Name)
    foreach ($ifc in @(Get-NetIPInterface -InterfaceAlias $v.Name -ErrorAction SilentlyContinue)) {
        if (-not $vpnIndexes.Contains([int]$ifc.ifIndex)) { $vpnIndexes.Add([int]$ifc.ifIndex) }
    }
}

$profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
if ($profiles.Count -gt 0) {
    Write-Table ($profiles | Select-Object InterfaceAlias, Name, NetworkCategory, IPv4Connectivity, IPv6Connectivity,
        @{ n = 'VPN'; e = { if ($vpnIndexes -contains $_.InterfaceIndex) { 'yes' } else { '' } } })
}
else { Add-Result 'Location' 'Network profiles' 'WARN' 'No connected network.' }

$domainProfiles = @($profiles | Where-Object { [string]$_.NetworkCategory -eq 'DomainAuthenticated' })
$domainOnVpn = @($domainProfiles | Where-Object { $vpnIndexes -contains $_.InterfaceIndex })
$location = 'remote without VPN'
if ($domainProfiles.Count -gt $domainOnVpn.Count) { $location = 'in the company network' }
elseif ($domainOnVpn.Count -gt 0 -or $vpnUp.Count -gt 0) { $location = 'remote with VPN' }
$script:Facts.Location = $location
Add-Result 'Location' 'Location' 'INFO' "This PC is $location."

if ($domain) {
    if ($domainProfiles.Count -gt 0) {
        Add-Result 'Location' 'Domain network detected' 'PASS' "Network profile DomainAuthenticated on: $(@($domainProfiles | ForEach-Object { $_.InterfaceAlias }) -join ', ')."
    }
    elseif ($vpnUp.Count -gt 0) {
        Add-Result 'Location' 'Domain network detected' 'WARN' ('VPN is connected, but no network has the profile DomainAuthenticated: the domain firewall profile ' +
            'is not active and Group Policy can fail. Check DNS and the route to the domain controllers (sections 4 and 5).')
    }
    else { Add-Result 'Location' 'Domain network detected' 'INFO' 'No (remote without VPN): company servers are not expected to be reachable.' }
}

# Wi-Fi details (key/value lines of netsh).
$wlan = Invoke-Native 'netsh.exe' @('wlan', 'show', 'interfaces')
if ($wlan.Found -and $wlan.Output -match '(?i)SSID') {
    $keys = '(?i)^\s*(SSID|State|Signal|Radio type|Channel|Receive rate|Transmit rate|Authentication|Band)\s+:'
    $lines = @($wlan.Output -split "`r?`n" | Where-Object { $_ -match $keys } | ForEach-Object { $_.Trim() })
    if ($lines.Count -eq 0) { $lines = @($wlan.Output -split "`r?`n" | Where-Object { $_ -match '\s:\s' } | Select-Object -First 14 | ForEach-Object { $_.Trim() }) }
    Add-Result 'Location' 'Wi-Fi' 'INFO' 'Wi-Fi interface:'
    foreach ($l in $lines) { Write-Info $l }
    $signal = $wlan.Output -split "`r?`n" | Where-Object { $_ -match '(?i)^\s*Signal\s+:\s*(\d+)%' } | Select-Object -First 1
    if ($signal -and [int]($signal -replace '(?i)^\s*Signal\s+:\s*(\d+)%.*$', '$1') -lt 40) {
        Add-Result 'Location' 'Wi-Fi signal' 'WARN' "$($signal.Trim()). A weak signal causes packet loss and VPN drops."
    }
}
#endregion

#region =========================================================== 2. VPN
Write-Section '2. VPN'
if ($vpnProfiles.Count -gt 0) {
    Add-Result 'VPN' 'Windows VPN profiles' 'INFO' "$($vpnProfiles.Count) profile(s)."
    Write-Table ($vpnProfiles | Select-Object Name, ServerAddress, TunnelType, ConnectionStatus, SplitTunneling, AuthenticationMethod, DnsSuffix, AllUserConnection)
}
else { Add-Result 'VPN' 'Windows VPN profiles' 'INFO' 'None.' }

if ($vpnAdapters.Count -gt 0) {
    Add-Result 'VPN' 'VPN adapters (other vendors)' 'INFO' "$($vpnAdapters.Count) adapter(s):"
    Write-Table ($vpnAdapters | Select-Object Name, InterfaceDescription, Status, ifIndex)
}
if ($vpnUp.Count -gt 0) { Add-Result 'VPN' 'VPN connection' 'PASS' "Connected: $(@($vpnUp | Select-Object -Unique) -join ', ')." }
else { Add-Result 'VPN' 'VPN connection' 'INFO' 'No VPN adapter is connected.' }

# RasClient errors (Windows VPN), Application log.
try {
    $ras = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'RasClient'; StartTime = (Get-Date).AddDays(-$EventDays) } -MaxEvents 200 -ErrorAction Stop)
}
catch { $ras = @() }
$rasErrors = @($ras | Where-Object { $_.Level -in @(1, 2) })
if ($rasErrors.Count -gt 0) {
    $rows = foreach ($e in ($rasErrors | Select-Object -First 10)) {
        $code = ''
        if ([string]$e.Message -match '(?i)error code[^\d]{0,40}(?<c>\d{3,5})') { $code = $Matches['c'] }
        elseif ([string]$e.Message -match '(?<c>\b(691|720|789|800|809|812|868|13801|13806|13868)\b)') { $code = $Matches['c'] }
        $meaning = ''
        if ($code -and $RasErrors.ContainsKey($code)) { $meaning = $RasErrors[$code] }
        [pscustomobject]@{ Time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm', $Invariant); Id = $e.Id; Code = $code; Meaning = $meaning }
    }
    Add-Result 'VPN' "Windows VPN errors ($EventDays d)" 'WARN' "$($rasErrors.Count) error(s) (newest first):"
    Write-Table $rows
    $script:Facts.VpnErrors = @($rows)
}
elseif ($ras.Count -gt 0) { Add-Result 'VPN' "Windows VPN errors ($EventDays d)" 'PASS' "$($ras.Count) event(s), no errors." }
#endregion

#region ======================================================== 3. Routes
Write-Section '3. Routes'
$ipIf = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$defaults = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
        $r = $_
        $ifm = ($ipIf | Where-Object { $_.ifIndex -eq $r.ifIndex } | Select-Object -First 1).InterfaceMetric
        [pscustomobject]@{
            Interface = $r.InterfaceAlias; Index = $r.ifIndex; NextHop = $r.NextHop; RouteMetric = $r.RouteMetric
            InterfaceMetric = $ifm; Total = ([int]$r.RouteMetric + [int]$ifm); VPN = $(if ($vpnIndexes -contains $r.ifIndex) { 'yes' } else { '' })
        }
    } | Sort-Object Total)
if ($defaults.Count -eq 0) { Add-Result 'Routes' 'Default route' 'FAIL' 'No IPv4 default route: no Internet and no VPN server access.' }
else {
    Write-Table $defaults
    $primary = $defaults[0]
    if ($vpnUp.Count -gt 0) {
        if ($primary.VPN) { Add-Result 'Routes' 'Tunnel mode' 'INFO' "Full tunnel: the default route uses the VPN ($($primary.Interface))." }
        else { Add-Result 'Routes' 'Tunnel mode' 'INFO' "Split tunnel: the default route uses $($primary.Interface); only some networks use the VPN." }
    }
    else { Add-Result 'Routes' 'Default route' 'PASS' "Through $($primary.Interface) (gateway $($primary.NextHop))." }
}
#endregion

#region =========================================================== 4. DNS
Write-Section '4. DNS'
$dnsServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses })
$dnsClients = @(Get-DnsClient -ErrorAction SilentlyContinue)
if ($dnsServers.Count -gt 0) {
    Write-Table ($dnsServers | ForEach-Object {
            $alias = $_.InterfaceAlias
            $suffix = ($dnsClients | Where-Object { $_.InterfaceAlias -eq $alias } | Select-Object -First 1).ConnectionSpecificSuffix
            [pscustomobject]@{ Interface = $alias; DnsServers = ($_.ServerAddresses -join ', '); Suffix = $suffix
                VPN = $(if ($vpnIndexes -contains $_.InterfaceIndex) { 'yes' } else { '' }) }
        })
}
$global = Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue
if ($global -and @($global.SuffixSearchList).Count -gt 0) { Add-Result 'DNS' 'Suffix search list' 'INFO' (@($global.SuffixSearchList) -join ', ') }
$nrpt = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue)
if ($nrpt.Count -gt 0) {
    Add-Result 'DNS' 'NRPT rules' 'INFO' "$($nrpt.Count) rule(s) (DNS servers per namespace, used by Always On VPN / DirectAccess):"
    Write-Table ($nrpt | Select-Object Namespace, @{ n = 'NameServers'; e = { @($_.NameServers) -join ', ' } }, DirectAccessEnabled)
}

$dcSrv = @()
if ($domain) {
    try {
        $a = @(Resolve-DnsName -Name $domain -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
        Add-Result 'DNS' "Resolve $domain" 'PASS' (@($a | ForEach-Object { $_.IPAddress }) -join ', ')
    }
    catch {
        if ($location -eq 'remote without VPN') { Add-Result 'DNS' "Resolve $domain" 'INFO' 'Not resolved. Expected without VPN.' }
        else { Add-Result 'DNS' "Resolve $domain" 'FAIL' "$($_.Exception.Message). The company DNS is not used (VPN DNS settings, NRPT)." }
    }
    try {
        $dcSrv = @(Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$domain" -Type SRV -DnsOnly -ErrorAction Stop |
                Where-Object { $_.Type -eq 'SRV' } | Sort-Object Priority, @{ e = { - $_.Weight } })
        Add-Result 'DNS' 'Domain controller SRV records' 'PASS' "$($dcSrv.Count) domain controller(s)."
    }
    catch {
        if ($location -eq 'remote without VPN') { Add-Result 'DNS' 'Domain controller SRV records' 'INFO' 'Not resolved. Expected without VPN.' }
        else { Add-Result 'DNS' 'Domain controller SRV records' 'FAIL' "_ldap._tcp.dc._msdcs.$domain cannot be resolved: no DC can be found." }
    }
}
#endregion

#region ================================================ 5. Company servers
Write-Section '5. Company servers'
$targets = New-Object System.Collections.Generic.List[object]
function Add-Target {
    param([string]$Name, [string]$Role, [int[]]$Ports, [string]$Url = '')
    if (-not $Name) { return }
    $n = $Name.Trim().TrimEnd('.').ToLowerInvariant()
    $existing = $targets | Where-Object { $_.Name -eq $n } | Select-Object -First 1
    if ($existing) {
        foreach ($p in $Ports) { if ($existing.Ports -notcontains $p) { $existing.Ports += $p } }
        if ($existing.Role -notlike "*$Role*") { $existing.Role += ", $Role" }
        if ($Url -and -not $existing.Url) { $existing.Url = $Url }
        return
    }
    $targets.Add([pscustomobject]@{ Name = $n; Role = $Role; Ports = @($Ports); Url = $Url })
}

foreach ($dc in ($dcSrv | Select-Object -First 3)) { Add-Target -Name $dc.NameTarget -Role 'DC' -Ports $PortsDc }
# ConfigMgr MP (current MP and LastValidMP) and SUP (WSUS policy).
try {
    $auth = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Authority' -ErrorAction Stop | Select-Object -First 1
    if ($auth.CurrentManagementPoint) { Add-Target -Name ([string]$auth.CurrentManagementPoint) -Role 'MP' -Ports $PortsMp }
}
catch { }
$lastMp = [string](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\CCMSetup' 'LastValidMP')
if ($lastMp -match '^(?i)https?://(?<h>[^/:]+)') { Add-Target -Name $Matches['h'] -Role 'MP' -Ports $PortsMp }
elseif ($lastMp -match '^[A-Za-z0-9][A-Za-z0-9.\-]*$') { Add-Target -Name $lastMp -Role 'MP' -Ports $PortsMp }
$wu = [string](Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer')
if ($wu -match '^(?i)(?<scheme>https?)://(?<h>[^/:]+)(:(?<p>\d+))?') {
    # Keep the groups first: a later -match would replace $Matches.
    $wuHost = $Matches['h']
    $port = 80
    if ($Matches['p']) { $port = [int]$Matches['p'] } elseif ($Matches['scheme'] -eq 'https') { $port = 443 }
    Add-Target -Name $wuHost -Role 'SUP' -Ports @($port)
}
# Values of -Target.
foreach ($t in $Target) {
    if ($t -match '^(?i)(?<scheme>https?)://(?<h>[^/:]+)(:(?<p>\d+))?') {
        $port = 80
        if ($Matches['p']) { $port = [int]$Matches['p'] } elseif ($Matches['scheme'] -eq 'https') { $port = 443 }
        Add-Target -Name $Matches['h'] -Role 'Target' -Ports @($port) -Url $t
    }
    elseif ($t -match '^(?<h>[^:]+):(?<p>\d+)$') { Add-Target -Name $Matches['h'] -Role 'Target' -Ports @([int]$Matches['p']) }
    else { Add-Target -Name $t -Role 'Target' -Ports @(443) }
}

$mtuCandidate = $null
if ($targets.Count -eq 0) {
    Add-Result 'Servers' 'Company servers' 'INFO' 'No company server found (not domain joined, no ConfigMgr client). Use -Target.'
}
$serverRows = New-Object System.Collections.Generic.List[object]
foreach ($t in $targets) {
    $cat = "Server $($t.Name)"
    try { $ips = @([System.Net.Dns]::GetHostAddresses($t.Name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }) }
    catch { $ips = @() }
    if ($ips.Count -eq 0) {
        if ($location -eq 'remote without VPN') { Add-Result $cat "DNS ($($t.Role))" 'INFO' 'The name cannot be resolved. Expected without VPN.' }
        else { Add-Result $cat "DNS ($($t.Role))" 'FAIL' 'The name cannot be resolved (IPv4).' }
        $serverRows.Add([pscustomobject]@{ Server = $t.Name; Role = $t.Role; IP = ''; Interface = ''; VPN = ''; Ports = 'no DNS' })
        continue
    }
    $ip = $ips[0]
    $route = Get-RouteInterface -Ip $ip
    $viaVpn = ($vpnIndexes -contains $route.Index)
    $portText = @()
    $openCount = 0
    foreach ($p in $t.Ports) {
        $ms = Test-TcpPort -HostName $ip -Port $p -Timeout $TimeoutMs
        if ($ms -ge 0) { $portText += "$p open ($ms ms)"; $openCount++ } else { $portText += "$p closed" }
    }
    $serverRows.Add([pscustomobject]@{ Server = $t.Name; Role = $t.Role; IP = $ip; Interface = $route.Interface
            VPN = $(if ($viaVpn) { 'yes' } else { '' }); Ports = ($portText -join ', ') })

    if ($openCount -eq $t.Ports.Count) { Add-Result $cat "Ports ($($t.Role))" 'PASS' (($portText -join ', ') + " via $($route.Interface).") }
    elseif ($openCount -gt 0) { Add-Result $cat "Ports ($($t.Role))" 'WARN' (($portText -join ', ') + " via $($route.Interface).") }
    elseif ($location -eq 'remote without VPN' -and (Test-PrivateIp $ip)) { Add-Result $cat "Ports ($($t.Role))" 'INFO' "Not reachable ($($portText -join ', ')). Expected without VPN." }
    else { Add-Result $cat "Ports ($($t.Role))" 'FAIL' (($portText -join ', ') + " via $($route.Interface).") }

    if ($vpnUp.Count -gt 0 -and (Test-PrivateIp $ip) -and -not $viaVpn -and $location -ne 'in the company network') {
        Add-Result $cat 'Route' 'WARN' ("The internal address $ip is not reached through the VPN (interface $($route.Interface)). " +
            'A split tunnel route for this network is missing, or the local network uses the same address range.')
    }
    if ($t.Url) {
        $h = Invoke-HttpGet -Url $t.Url
        if ($h.StatusCode) { Add-Result $cat 'HTTP' 'PASS' "HTTP $($h.StatusCode) from $($t.Url)" }
        else { Add-Result $cat 'HTTP' 'FAIL' "No answer from $($t.Url): $($h.Error)" }
    }
    if (-not $mtuCandidate -and $openCount -gt 0 -and (Test-PrivateIp $ip)) { $mtuCandidate = $ip }
}
if ($serverRows.Count -gt 0) { Write-Table $serverRows }
#endregion

#region ========================================================== 6. Proxy
Write-Section '6. Proxy'
$winHttp = Get-WinHttpProxy
if ($winHttp.Proxy) { Add-Result 'Proxy' 'WinHTTP proxy (system services, ConfigMgr, CRL)' 'INFO' "$($winHttp.Proxy), bypass '$($winHttp.Bypass)'" }
else { Add-Result 'Proxy' 'WinHTTP proxy (system services, ConfigMgr, CRL)' 'INFO' 'Direct access.' }

$perUser = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxySettingsPerUser'
$ieKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$scope = 'user'
if ($perUser -eq 0) { $ieKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'; $scope = 'machine (ProxySettingsPerUser = 0)' }
$pac = [string](Get-RegValue $ieKey 'AutoConfigURL')
$proxyEnable = Get-RegValue $ieKey 'ProxyEnable'
$proxyServer = [string](Get-RegValue $ieKey 'ProxyServer')
$note = ''
if ($isSystem -and $scope -eq 'user') { $note = ' (the script runs as SYSTEM: these are the SYSTEM user settings, not the settings of the signed-in user)' }
if ($proxyEnable -eq 1 -and $proxyServer) { Add-Result 'Proxy' "Proxy ($scope)" 'INFO' "$proxyServer, bypass '$([string](Get-RegValue $ieKey 'ProxyOverride'))'$note" }
else { Add-Result 'Proxy' "Proxy ($scope)" 'INFO' "No fixed proxy.$note" }
if ($pac) {
    $h = Invoke-HttpGet -Url $pac
    if ($h.StatusCode -eq 200 -and $h.Body -match 'FindProxyForURL') { Add-Result 'Proxy' 'PAC file' 'PASS' "$pac downloaded, contains FindProxyForURL." }
    elseif ($h.StatusCode) { Add-Result 'Proxy' 'PAC file' 'FAIL' "$pac gives HTTP $($h.StatusCode), or the file is not a PAC script." }
    else { Add-Result 'Proxy' 'PAC file' 'FAIL' "$pac cannot be downloaded: $($h.Error). Without the PAC file, browsers can have no Internet." }
}
foreach ($w in @('wpad', $(if ($domain) { "wpad.$domain" }))) {
    if (-not $w) { continue }
    try {
        $wIps = @([System.Net.Dns]::GetHostAddresses($w) | ForEach-Object { $_.IPAddressToString })
        Add-Result 'Proxy' "WPAD name '$w'" 'INFO' "Resolves to $($wIps -join ', '): proxy auto-detection can use it."
    }
    catch { }
}
#endregion

#region ======================================================= 7. Internet
Write-Section '7. Internet'
if ($SkipInternet) { Add-Result 'Internet' 'NCSI probes' 'INFO' 'Skipped (-SkipInternet).' }
else {
    $web = Invoke-HttpGet -Url 'http://www.msftconnecttest.com/connecttest.txt' -UseSystemProxy
    if ($web.StatusCode -eq 200 -and $web.Body -match 'Microsoft Connect Test') { Add-Result 'Internet' 'NCSI web probe' 'PASS' 'Internet access works.' }
    elseif ($web.StatusCode) { Add-Result 'Internet' 'NCSI web probe' 'WARN' "HTTP $($web.StatusCode) with other content: a captive portal (hotel, guest Wi-Fi) or a proxy answers." }
    else { Add-Result 'Internet' 'NCSI web probe' 'WARN' "No answer: $($web.Error)" }
    try {
        $ncsi = @([System.Net.Dns]::GetHostAddresses('dns.msftncsi.com') | ForEach-Object { $_.IPAddressToString })
        if ($ncsi -contains '131.107.255.255') { Add-Result 'Internet' 'NCSI DNS probe' 'PASS' 'dns.msftncsi.com = 131.107.255.255.' }
        else { Add-Result 'Internet' 'NCSI DNS probe' 'WARN' "dns.msftncsi.com = $($ncsi -join ', ') (expected 131.107.255.255): DNS is changed by a portal or filter." }
    }
    catch { Add-Result 'Internet' 'NCSI DNS probe' 'WARN' 'dns.msftncsi.com cannot be resolved.' }
}
$probing = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet' 'EnableActiveProbing'
if ($probing -eq 0) { Add-Result 'Internet' 'NCSI active probing' 'WARN' 'Disabled: Windows can show "No Internet" although the Internet works, and some apps then do not connect.' }
$corpProbe = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator' 'CorporateDNSProbeHostName'
if ($corpProbe) { Add-Result 'Internet' 'Corporate NCSI probe' 'INFO' "Policy: corporate probe host $corpProbe." }
#endregion

#region ============================================================ 8. MTU
Write-Section '8. MTU'
$connected = @($ipIf | Where-Object { [string]$_.ConnectionState -eq 'Connected' -and $_.InterfaceAlias -notlike 'Loopback*' })
if ($connected.Count -gt 0) {
    Write-Table ($connected | Select-Object InterfaceAlias, ifIndex, NlMtu, InterfaceMetric, @{ n = 'VPN'; e = { if ($vpnIndexes -contains $_.ifIndex) { 'yes' } else { '' } } })
}
if ($SkipMtu) { Add-Result 'MTU' 'Path MTU' 'INFO' 'Skipped (-SkipMtu).' }
elseif (-not $mtuCandidate) { Add-Result 'MTU' 'Path MTU' 'INFO' 'No reachable company server for the test.' }
else {
    $pmtu = Get-PathMtu -Ip $mtuCandidate
    if ($null -eq $pmtu) { Add-Result 'MTU' "Path MTU to $mtuCandidate" 'INFO' 'ICMP does not answer: the path MTU cannot be tested.' }
    elseif ($pmtu -lt 1300) {
        Add-Result 'MTU' "Path MTU to $mtuCandidate" 'WARN' ("$pmtu bytes. Large packets are dropped: TLS, SMB and downloads can hang. " +
            'Check the VPN MTU and MSS clamping on the VPN gateway.')
    }
    else { Add-Result 'MTU' "Path MTU to $mtuCandidate" 'PASS' "$pmtu bytes." }
    $script:Facts.PathMtu = $pmtu
}
#endregion

#region ======================================================= 9. Firewall
Write-Section '9. Firewall'
$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
if ($fw.Count -gt 0) {
    Write-Table ($fw | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
    $off = @($fw | Where-Object { -not $_.Enabled })
    if ($off.Count -gt 0) { Add-Result 'Firewall' 'Firewall profiles' 'WARN' "Off: $(@($off | ForEach-Object { $_.Name }) -join ', ')." }
    else { Add-Result 'Firewall' 'Firewall profiles' 'PASS' 'All profiles are on.' }
}
#endregion

#region ======================================================== 10. Summary
Write-Section '10. Summary'
$fails = @($script:Results | Where-Object { $_.Status -eq 'FAIL' })
$warns = @($script:Results | Where-Object { $_.Status -eq 'WARN' })
$passes = @($script:Results | Where-Object { $_.Status -eq 'PASS' })
$line = 'PASS: {0}   WARN: {1}   FAIL: {2}   (location: {3}, duration {4:N0} s)' -f $passes.Count, $warns.Count, $fails.Count, $location, ((Get-Date) - $started).TotalSeconds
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
    Started  = $started.ToString('o', $Invariant)
    ExitCode = $exitCode
    Location = $location
    Servers  = @($serverRows)
    Facts    = $script:Facts
    Results  = $script:Results.ToArray()
}
if ($ReportPath) {
    try {
        if (-not (Test-Path -LiteralPath $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }
        $base = Join-Path $ReportPath ('RemoteNetwork_{0}_{1}' -f $computer, $started.ToString('yyyyMMdd-HHmmss', $Invariant))
        $script:ReportLines | Set-Content -LiteralPath "$base.txt" -Encoding UTF8
        if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue }
        $resultObject | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
        Write-Host "Report: $base.txt / .json" -ForegroundColor Cyan
    }
    catch { Write-Warning "Cannot write the report: $($_.Exception.Message)" }
}
if ($PassThru) { $resultObject }
exit $exitCode
#endregion
