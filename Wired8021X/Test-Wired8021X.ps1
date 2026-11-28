#Requires -Version 5.1
<#
.SYNOPSIS
    Checks wired 802.1X (port authentication) on this PC: services, the
    802.1X profile of each wired adapter (built-in and dock), certificates,
    trusted root CAs for server validation, the authentication state and
    the recent 802.1X events.

.DESCRIPTION
    The script only reads and tests. It makes no changes. It uses only parts
    that are built into Windows (netsh, CIM, certificate stores, event log).

    Checks:
      1. Services: Wired AutoConfig (dot3svc) and EAP (EapHost).
      2. Wired adapters: status, bus (USB = dock), current and permanent MAC
         (a changed MAC, for example by DockMacSync, is what MAB/NAC sees).
      3. 802.1X profile of each adapter (netsh lan export profile, XML):
           - 802.1X on or off, enforced or not, authentication mode
             (machine, user, machineOrUser, guest)
           - EAP method (EAP-TLS, PEAP with MSCHAPv2 or TLS, TTLS, ...)
           - trusted root CAs for server validation: each thumbprint must be
             in the LocalMachine Root or AuthRoot store
           - server names for server validation
         A dock adapter without a profile, while another wired adapter has
         802.1X, gives a WARN: a profile per interface does not move to a
         new adapter (use a Group Policy wired network policy).
      4. Credentials for the profile:
           - EAP-TLS / PEAP-TLS with machine authentication: a valid machine
             certificate with Client Authentication and a private key
           - PEAP-MSCHAPv2 with machine authentication: the secure channel
             to the domain (the machine password is the credential)
      5. Authentication state of each interface (netsh lan show interfaces).
      6. Wired-AutoConfig events of the last -EventDays days: errors,
         warnings, reason codes.

    For a deep analysis, collect a trace:
      netsh ras set tracing * enabled   (reproduce)   netsh ras set tracing * disabled
      The files are in %WINDIR%\tracing.

.PARAMETER EventDays
    Days of Wired-AutoConfig events to read. Default: 7.

.PARAMETER ReportPath
    Folder for the report (.txt and .json).

.PARAMETER PassThru
    Return the result object.

.EXAMPLE
    .\Test-Wired8021X.ps1
    Runs all checks.

.EXAMPLE
    .\Test-Wired8021X.ps1 -EventDays 30 -ReportPath C:\Temp
    Reads 30 days of events and saves the report.

.NOTES
    Run as administrator: netsh lan export and the secure channel test need it.
    Exit codes: 0 = all checks passed, 1 = warnings, 2 = failures.
    The texts of netsh and of the events are in the language of Windows. The
    script reads the XML profiles and the reason codes, which do not change
    with the language; some state texts are only classified in English.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)][int]$EventDays = 7,
    [string]$ReportPath,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$Invariant = [Globalization.CultureInfo]::InvariantCulture

#region ------------------------------------------------------------- Constants
# EAP method numbers (IANA).
$EapNames = @{
    '4' = 'MD5-Challenge'; '13' = 'EAP-TLS'; '18' = 'EAP-SIM'; '21' = 'EAP-TTLS'; '23' = 'EAP-AKA'
    '25' = 'PEAP'; '26' = 'EAP-MSCHAPv2'; '29' = 'EAP-MSCHAPv2 (legacy)'; '43' = 'EAP-FAST'; '50' = "EAP-AKA'"
}
$WirelessMediums = @(1, 8, 9, 10)
$ClientAuthOid = '1.3.6.1.5.5.7.3.2'
#endregion

#region --------------------------------------------------------------- State
$script:Results = New-Object System.Collections.Generic.List[object]
$script:ReportLines = New-Object System.Collections.Generic.List[string]
$script:Facts = [ordered]@{}
$script:NeedSecureChannel = $false   # set when a profile uses PEAP-MSCHAPv2 machine authentication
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

function Format-Date {
    param($Value)
    if ($null -eq $Value -or $Value -isnot [datetime]) { return '' }
    return $Value.ToString('yyyy-MM-dd HH:mm:ss', $Invariant)
}
#endregion

#region ------------------------------------------------------------- Helpers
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

function ConvertTo-Thumbprint {
    # "a8 98 5d ..." -> "A8985D..." (hex only, upper case).
    param([string]$Text)
    return (([string]$Text) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

function Get-XmlValues {
    # All text values of elements with this local name (namespaces ignored).
    param([xml]$Xml, [string]$XPath)
    return @($Xml.SelectNodes($XPath) | ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ })
}

function Get-EapName {
    param([string]$Number)
    if ($EapNames.ContainsKey($Number)) { return "$($EapNames[$Number]) ($Number)" }
    return "EAP type $Number"
}

function Read-LanProfile {
    <#
    .SYNOPSIS
        Reads an exported LAN profile (XML) and returns the 802.1X settings.
    #>
    param([string]$Path)
    [xml]$x = Get-Content -LiteralPath $Path -Raw
    $outer = @(Get-XmlValues $x "//*[local-name()='EapMethod']/*[local-name()='Type']") | Select-Object -First 1
    $eapTypes = @(Get-XmlValues $x "//*[local-name()='Eap']/*[local-name()='Type']")
    $inner = @($eapTypes | Select-Object -Skip 1)
    if (-not $outer -and $eapTypes.Count -gt 0) { $outer = $eapTypes[0] }
    [pscustomobject]@{
        File          = Split-Path -Path $Path -Leaf
        OneXEnabled   = (@(Get-XmlValues $x "//*[local-name()='OneXEnabled']") -contains 'true')
        OneXEnforced  = (@(Get-XmlValues $x "//*[local-name()='OneXEnforced']") -contains 'true')
        AuthMode      = (@(Get-XmlValues $x "//*[local-name()='authMode']") | Select-Object -First 1)
        OuterEap      = [string]$outer
        InnerEap      = @($inner)
        TrustedRoots  = @(Get-XmlValues $x "//*[local-name()='TrustedRootCA']" | ForEach-Object { ConvertTo-Thumbprint $_ } | Where-Object { $_ })
        ServerNames   = (@(Get-XmlValues $x "//*[local-name()='ServerNames']") -join '; ')
        NoServerPrompt = (@(Get-XmlValues $x "//*[local-name()='DisableUserPromptForServerValidation']") -contains 'true')
        CacheUserData = (@(Get-XmlValues $x "//*[local-name()='cacheUserData']") -contains 'true')
    }
}

function Get-NetshBlocks {
    <#
    .SYNOPSIS
        Splits "netsh lan show interfaces" into one hashtable per interface.
        The first "key : value" of a block is the interface name (this is
        also true when the keys are in another language).
    #>
    param([string]$Text)
    $blocks = New-Object System.Collections.Generic.List[object]
    $current = $null
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^\s*(?<k>[^:]+?)\s+:\s(?<v>.*)$') {
            if (-not $current) { $current = [ordered]@{ '_Name' = $Matches['v'].Trim(); '_Lines' = New-Object System.Collections.Generic.List[string] } }
            $current[$Matches['k'].Trim()] = $Matches['v'].Trim()
            $current['_Lines'].Add($line.Trim())
        }
        elseif (-not $line.Trim() -and $current) {
            $blocks.Add($current)
            $current = $null
        }
    }
    if ($current) { $blocks.Add($current) }
    return $blocks
}

function Get-MachineClientCertificates {
    # Valid machine certificates with Client Authentication and a private key.
    $now = Get-Date
    @(Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object {
            $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now -and
            (@($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } |
                    ForEach-Object { $_.Value }) -contains $ClientAuthOid)
        })
}
#endregion

#region ======================================================== Preparation
$started = Get-Date
$computer = $env:COMPUTERNAME
Write-Host "Test-Wired8021X on $computer, $(Format-Date $started)" -ForegroundColor Cyan
$script:ReportLines.Add("Test-Wired8021X on $computer, $(Format-Date $started)")
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running as administrator: the profiles and the secure channel cannot be read.' }
#endregion

#region =========================================================== 1. Services
Write-Section '1. Services'
$gpWired = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WiredL2'
if ($gpWired) { Add-Result 'Services' 'Group Policy wired network policy' 'INFO' 'A wired network (802.3) policy from Group Policy exists.' }

$dot3 = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'dot3svc'" -ErrorAction SilentlyContinue
$eapHost = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'EapHost'" -ErrorAction SilentlyContinue
$dot3Running = [bool]($dot3 -and $dot3.State -eq 'Running')
if (-not $dot3) { Add-Result 'Services' 'Wired AutoConfig (dot3svc)' 'FAIL' 'The service does not exist.' }
elseif ($dot3Running -and $dot3.StartMode -eq 'Auto') { Add-Result 'Services' 'Wired AutoConfig (dot3svc)' 'PASS' 'Running, start mode Automatic.' }
elseif ($dot3Running) {
    Add-Result 'Services' 'Wired AutoConfig (dot3svc)' 'WARN' "Running, but start mode is $($dot3.StartMode). After a restart, 802.1X does not start until the service starts. Use Automatic."
}
else {
    $status = 'INFO'
    if ($gpWired) { $status = 'FAIL' }
    Add-Result 'Services' 'Wired AutoConfig (dot3svc)' $status ("State $($dot3.State), start mode $($dot3.StartMode). Without this service there is no 802.1X on wired " +
        'adapters. If the network uses 802.1X, set the service to Automatic (Group Policy: System Services).')
}
if ($eapHost -and $eapHost.StartMode -eq 'Disabled') { Add-Result 'Services' 'EAP (EapHost)' 'FAIL' 'Disabled. 802.1X with EAP does not work.' }
elseif ($eapHost) { Add-Result 'Services' 'EAP (EapHost)' 'PASS' "State $($eapHost.State), start mode $($eapHost.StartMode)." }
#endregion

#region ===================================================== 2. Wired adapters
Write-Section '2. Wired adapters'
$adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -ne 'Not Present' -and $_.MediaType -eq '802.3' -and ($WirelessMediums -notcontains [int]$_.NdisPhysicalMedium)
    } | Sort-Object Name)
if ($adapters.Count -eq 0) {
    Add-Result 'Adapters' 'Wired adapters' 'WARN' 'No wired physical adapter found.'
}
$adapterRows = foreach ($a in $adapters) {
    $mac = ([string]$a.MacAddress -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $perm = ([string]$a.PermanentAddress -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $bus = 'Other'
    if ([string]$a.PnPDeviceID -like 'USB\*') { $bus = 'USB (dock/dongle)' } elseif ([string]$a.PnPDeviceID -like 'PCI\*') { $bus = 'PCI' }
    [pscustomobject]@{
        Name = $a.Name; Status = [string]$a.Status; Bus = $bus; LinkSpeed = $a.LinkSpeed
        MAC = $a.MacAddress
        MacChanged = $(if ($perm -and $mac -and $perm -ne $mac) { 'yes' } else { 'no' })
        PermanentMAC = $a.PermanentAddress; Description = $a.InterfaceDescription
    }
}
if ($adapters.Count -gt 0) {
    Add-Result 'Adapters' 'Wired adapters' 'INFO' "$($adapters.Count) adapter(s)."
    Write-Table ($adapterRows | Select-Object Name, Status, Bus, LinkSpeed, MAC, MacChanged, PermanentMAC, Description)
    foreach ($r in @($adapterRows | Where-Object { $_.MacChanged -eq 'yes' })) {
        Add-Result 'Adapters' "MAC of '$($r.Name)'" 'INFO' "Changed MAC $($r.MAC) (permanent $($r.PermanentMAC)). MAB and NAC see the changed MAC."
    }
}
#endregion

#region ===================================================== 3. 802.1X profiles
Write-Section '3. 802.1X profiles'
$profiles = @{}   # adapter name -> profile object (or $null)
$machineCerts = @(Get-MachineClientCertificates)
$rootThumbs = @(@(Get-ChildItem -Path 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue) +
    @(Get-ChildItem -Path 'Cert:\LocalMachine\AuthRoot' -ErrorAction SilentlyContinue) | ForEach-Object { $_.Thumbprint.ToUpperInvariant() })

if (-not $dot3Running) {
    Add-Result 'Profiles' 'Profiles' 'INFO' 'Not read: the Wired AutoConfig service does not run.'
}
elseif (-not $isAdmin) {
    Add-Result 'Profiles' 'Profiles' 'WARN' 'Not read: administrator rights are necessary.'
}
else {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('lanprofile_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        foreach ($a in $adapters) {
            $sub = Join-Path $tmp ([string]$a.InterfaceIndex)
            New-Item -ItemType Directory -Path $sub -Force | Out-Null
            [void](Invoke-Native 'netsh.exe' @('lan', 'export', 'profile', "folder=$sub", "interface=$($a.Name)"))
            $file = Get-ChildItem -LiteralPath $sub -Filter '*.xml' -ErrorAction SilentlyContinue | Select-Object -First 1
            $profiles[$a.Name] = $null
            if ($file) {
                try { $profiles[$a.Name] = Read-LanProfile -Path $file.FullName }
                catch { Add-Result 'Profiles' "Profile of '$($a.Name)'" 'WARN' "Cannot read the exported profile: $($_.Exception.Message)" }
            }
        }
    }
    finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

    $anyOneX = @($profiles.Values | Where-Object { $_ -and $_.OneXEnabled }).Count -gt 0
    foreach ($a in $adapters) {
        $p = $profiles[$a.Name]
        $cat = "Adapter $($a.Name)"
        $isDock = [string]$a.PnPDeviceID -like 'USB\*'
        if (-not $p) {
            if ($anyOneX -and $isDock) {
                Add-Result $cat '802.1X profile' 'WARN' ('No 802.1X profile on this dock adapter, but another wired adapter has one. A profile per ' +
                    'interface does not move to a new adapter. Use a Group Policy wired network policy (all adapters), or add the profile: ' +
                    'netsh lan add profile filename="<file>.xml" interface="' + $a.Name + '"')
            }
            elseif ($anyOneX) { Add-Result $cat '802.1X profile' 'WARN' 'No 802.1X profile, but another wired adapter has one.' }
            else { Add-Result $cat '802.1X profile' 'INFO' 'No 802.1X profile (802.1X is not used on this adapter).' }
            continue
        }
        if (-not $p.OneXEnabled) { Add-Result $cat '802.1X profile' 'INFO' 'A profile exists, but 802.1X is off.'; continue }

        $method = Get-EapName $p.OuterEap
        if ($p.InnerEap.Count -gt 0) { $method += ' with ' + (($p.InnerEap | ForEach-Object { Get-EapName $_ }) -join ', ') }
        Add-Result $cat '802.1X profile' 'PASS' ("802.1X on. Method: $method. Authentication mode: $($p.AuthMode). Enforced: $($p.OneXEnforced).")

        # Server validation: the trusted root CAs must be in the machine store.
        if ($p.TrustedRoots.Count -gt 0) {
            $missing = @($p.TrustedRoots | Where-Object { $rootThumbs -notcontains $_ })
            if ($missing.Count -eq 0) {
                Add-Result $cat 'Trusted root CAs' 'PASS' "$($p.TrustedRoots.Count) trusted root CA(s), all in the machine store. Server names: '$($p.ServerNames)'."
            }
            else {
                Add-Result $cat 'Trusted root CAs' 'FAIL' ("Not in the Root/AuthRoot store: $($missing -join ', '). Server validation of the RADIUS (NPS) " +
                    'certificate fails. Deploy the root CA certificate (Group Policy or Intune).')
            }
        }
        elseif ($p.OuterEap -in @('13', '25', '21')) {
            if ($p.NoServerPrompt) { Add-Result $cat 'Trusted root CAs' 'WARN' 'No trusted root CA is set and the user is not asked: authentication can fail. Set the root CA in the profile.' }
            else { Add-Result $cat 'Trusted root CAs' 'WARN' 'No trusted root CA is set: the server certificate is not checked against a fixed CA (security risk), or the user gets a prompt.' }
        }

        # Credentials.
        $usesTls = ($p.OuterEap -eq '13' -or $p.InnerEap -contains '13')
        $usesMsChap = ($p.InnerEap -contains '26' -or $p.OuterEap -eq '26')
        $machineAuth = ($p.AuthMode -in @('machine', 'machineOrUser'))
        if ($usesTls -and $machineAuth) {
            if ($machineCerts.Count -gt 0) {
                $c = $machineCerts | Sort-Object NotAfter -Descending | Select-Object -First 1
                Add-Result $cat 'Machine certificate (EAP-TLS)' 'PASS' "$($machineCerts.Count) valid certificate(s). Newest: $($c.Subject), issuer $($c.Issuer), valid until $(Format-Date $c.NotAfter)."
            }
            else {
                Add-Result $cat 'Machine certificate (EAP-TLS)' 'FAIL' 'No valid machine certificate with Client Authentication and a private key. EAP-TLS machine authentication fails. Check the autoenrollment (Test-CertificateHealth.ps1).'
            }
        }
        elseif ($usesTls) {
            Add-Result $cat 'User certificate (EAP-TLS)' 'INFO' 'User authentication with a certificate: the user certificate of the signed-in user is used (not checked here).'
        }
        if ($usesMsChap -and $machineAuth) {
            $script:NeedSecureChannel = $true
            Add-Result $cat 'Machine password (PEAP-MSCHAPv2)' 'INFO' 'Machine authentication uses the computer account password: the secure channel is checked below.'
        }
    }
}
#endregion

#region ================================================= 4. Domain credentials
Write-Section '4. Computer account'
$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
if ($cs -and $cs.PartOfDomain) {
    if ($isAdmin) {
        $sc = Invoke-Native 'nltest.exe' @("/sc_query:$($cs.Domain)")
        if ($sc.Found -and $sc.ExitCode -eq 0) { Add-Result 'Account' 'Secure channel' 'PASS' "The trust with $($cs.Domain) works." }
        elseif ($sc.Found) {
            $status = 'WARN'
            if ($script:NeedSecureChannel) { $status = 'FAIL' }
            Add-Result 'Account' 'Secure channel' $status 'The secure channel test failed. PEAP-MSCHAPv2 machine authentication fails with a wrong computer password (Repair-SccmClient.ps1 -Action SecureChannel).'
        }
    }
    else { Add-Result 'Account' 'Secure channel' 'INFO' 'Not tested (needs administrator rights).' }
}
else { Add-Result 'Account' 'Domain' 'INFO' 'Not domain joined: machine authentication with a domain account is not possible.' }
if ($machineCerts.Count -gt 0) {
    Write-Info 'Machine certificates with Client Authentication:'
    Write-Table ($machineCerts | Select-Object Subject, Issuer, @{ n = 'Valid until'; e = { Format-Date $_.NotAfter } }, Thumbprint)
}
#endregion

#region ================================================ 5. Authentication state
Write-Section '5. Authentication state'
$show = Invoke-Native 'netsh.exe' @('lan', 'show', 'interfaces')
if (-not $show.Found) { Add-Result 'State' 'netsh lan show interfaces' 'WARN' 'netsh.exe not found.' }
elseif (-not $dot3Running) { Add-Result 'State' 'netsh lan show interfaces' 'INFO' 'The Wired AutoConfig service does not run.' }
else {
    foreach ($b in (Get-NetshBlocks -Text $show.Output)) {
        $name = $b['_Name']
        $state = ''
        foreach ($k in @('State', 'Status')) { if ($b.Contains($k)) { $state = $b[$k]; break } }
        $cat = "Adapter $name"
        if (-not $state) {
            Add-Result $cat 'Authentication state' 'INFO' (($b['_Lines'] | Select-Object -Last 1) -join ' ')
            continue
        }
        if ($state -match '(?i)fail') { Add-Result $cat 'Authentication state' 'FAIL' $state }
        elseif ($state -match '(?i)succeed|is authenticated|authenticated\.') { Add-Result $cat 'Authentication state' 'PASS' $state }
        elseif ($state -match '(?i)authenticating|in progress|restart') { Add-Result $cat 'Authentication state' 'WARN' $state }
        else { Add-Result $cat 'Authentication state' 'INFO' $state }
    }
}
#endregion

#region =========================================================== 6. Events
Write-Section "6. Wired-AutoConfig events ($EventDays days)"
$events = @()
try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Wired-AutoConfig/Operational'; StartTime = (Get-Date).AddDays(-$EventDays) } -MaxEvents 500 -ErrorAction Stop)
}
catch {
    if ($_.Exception.Message -notmatch '(?i)no events') { Write-Info "Cannot read the events: $($_.Exception.Message)" }
}
if ($events.Count -eq 0) {
    Add-Result 'Events' 'Wired-AutoConfig events' 'INFO' 'No events (802.1X was not used, or the log is empty).'
}
else {
    $errors = @($events | Where-Object { $_.Level -in @(1, 2) })
    $warnings = @($events | Where-Object { $_.Level -eq 3 })
    $rows = foreach ($e in ($events | Select-Object -First 25)) {
        $msg = [string]$e.Message
        $adapterName = ''
        if ($msg -match '(?im)^\s*(Network Adapter|Interface Description)\s*:\s*(?<v>.+)$') { $adapterName = $Matches['v'].Trim() }
        $reasons = @([regex]::Matches($msg, '(?im)^\s*(Reason(?: Code)?|Reason Text|Error(?: Code)?|EAP Reason Code|EAP Root cause String)\s*:\s*(?<v>.+)$') |
                ForEach-Object { $_.Groups['v'].Value.Trim() } | Where-Object { $_ -and $_ -ne '0x0' } | Select-Object -First 2)
        $first = (($msg -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 1)
        if ($first.Length -gt 110) { $first = $first.Substring(0, 107) + '...' }
        [pscustomobject]@{
            Time = Format-Date $e.TimeCreated; Id = $e.Id; Level = $e.LevelDisplayName
            Adapter = $adapterName; Reason = ($reasons -join ' / '); Text = $first
        }
    }
    $status = 'PASS'
    if ($errors.Count -gt 0) { $status = 'WARN' }
    Add-Result 'Events' 'Wired-AutoConfig events' $status "$($events.Count) event(s): $($errors.Count) error(s), $($warnings.Count) warning(s). Newest first:"
    Write-Table $rows
    $script:Facts.Events = @($rows)
}
#endregion

#region ========================================================== 7. Summary
Write-Section '7. Summary'
$fails = @($script:Results | Where-Object { $_.Status -eq 'FAIL' })
$warns = @($script:Results | Where-Object { $_.Status -eq 'WARN' })
$passes = @($script:Results | Where-Object { $_.Status -eq 'PASS' })
$line = 'PASS: {0}   WARN: {1}   FAIL: {2}' -f $passes.Count, $warns.Count, $fails.Count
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
    Adapters = @($adapterRows)
    Profiles = @($profiles.Keys | ForEach-Object { [pscustomobject]@{ Adapter = $_; Profile = $profiles[$_] } })
    Facts    = $script:Facts
    Results  = $script:Results.ToArray()
}
if ($ReportPath) {
    try {
        if (-not (Test-Path -LiteralPath $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }
        $base = Join-Path $ReportPath ('Wired8021X_{0}_{1}' -f $computer, $started.ToString('yyyyMMdd-HHmmss', $Invariant))
        $script:ReportLines | Set-Content -LiteralPath "$base.txt" -Encoding UTF8
        if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue }
        $resultObject | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
        Write-Host "Report: $base.txt / .json" -ForegroundColor Cyan
    }
    catch { Write-Warning "Cannot write the report: $($_.Exception.Message)" }
}
if ($PassThru) { $resultObject }
exit $exitCode
#endregion
