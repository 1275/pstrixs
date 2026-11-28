#Requires -Version 5.1
<#
.SYNOPSIS
    Checks the machine certificates of this PC: expiry and renewal, private
    keys, chain and revocation, CRL/OCSP/AIA access, autoenrollment and the
    enterprise CAs.

.DESCRIPTION
    The script only reads and tests. It makes no changes. It uses only parts
    that are built into Windows (.NET X509 classes, certificate stores,
    ADSI, certutil, event log).

    Sections:
      1. Time: the time difference to a domain controller. A wrong time makes
         valid certificates "not yet valid" or "expired".
      2. Certificates of LocalMachine\My (and CurrentUser\My with
         -IncludeUser). For each certificate:
           - days to expiry; an expired or expiring certificate that has a
             newer replacement (same template, or same EKU and issuer) is
             only INFO
           - private key: the key is opened (GetRSAPrivateKey /
             GetECDsaPrivateKey). This finds "keyset does not exist"
             (0x80090016) and keys without access rights.
           - chain: built in machine context with an online revocation check
             (status Revoked, UntrustedRoot, PartialChain, NotTimeValid,
             RevocationStatusUnknown, OfflineRevocation, ...)
           - RSA key size (less than 2048 = WARN) and SHA-1 signature (WARN)
           - for Client Authentication certificates: the subject or SAN must
             name this computer
         Summary check: a valid machine Client Authentication certificate
         (ConfigMgr HTTPS, 802.1X EAP-TLS, VPN).
      3. ConfigMgr certificates (LocalMachine\SMS): expiry.
      4. Revocation and AIA access: every CRL, CA issuer and OCSP URL of the
         certificates and of their CA certificates is tested with HTTP.
         A downloaded CRL is read: its "next update" date must be in the
         future (an old CRL means that the CA does not publish).
         LDAP URLs work only in the domain network (INFO).
      5. Autoenrollment: Group Policy setting (AEPolicy), the scheduled task
         CertificateServicesClient\SystemTask, the autoenrollment events of
         the last -EventDays days, and the enterprise CAs from Active
         Directory (TCP 135 and "certutil -ping").

.PARAMETER WarnDays
    A certificate that expires in this number of days (without a
    replacement) gives a WARN. Default: 30.

.PARAMETER IncludeUser
    Also check CurrentUser\My (the user that runs the script).

.PARAMETER SkipRevocation
    No online revocation check and no URL tests (faster, offline).

.PARAMETER TimeoutMs
    Timeout for each URL and for the revocation check. Default: 8000.

.PARAMETER EventDays
    Days of autoenrollment events to read. Default: 30.

.PARAMETER ReportPath
    Folder for the report (.txt and .json).

.PARAMETER PassThru
    Return the result object.

.EXAMPLE
    .\Test-CertificateHealth.ps1
    Runs all checks.

.EXAMPLE
    .\Test-CertificateHealth.ps1 -SkipRevocation -IncludeUser
    Fast check without network tests, also for the user certificates.

.NOTES
    Run as administrator: the machine private keys need it.
    Exit codes: 0 = all checks passed, 1 = warnings, 2 = failures.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$WarnDays = 30,
    [switch]$IncludeUser,
    [switch]$SkipRevocation,
    [ValidateRange(1000, 60000)][int]$TimeoutMs = 8000,
    [ValidateRange(1, 365)][int]$EventDays = 30,
    [string]$ReportPath,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$Invariant = [Globalization.CultureInfo]::InvariantCulture

#region ------------------------------------------------------------- Constants
$OidClientAuth = '1.3.6.1.5.5.7.3.2'
$OidServerAuth = '1.3.6.1.5.5.7.3.1'
$OidEku = '2.5.29.37'
$OidSan = '2.5.29.17'
$OidCdp = '2.5.29.31'
$OidAia = '1.3.6.1.5.5.7.1.1'
$OidOcsp = '1.3.6.1.5.5.7.48.1'
$OidCaIssuers = '1.3.6.1.5.5.7.48.2'
$OidTemplateV2 = '1.3.6.1.4.1.311.21.7'
$OidTemplateV1 = '1.3.6.1.4.1.311.20.2'
# Chain status values and their result. Values that are not listed are WARN.
$ChainFail = @('Revoked', 'UntrustedRoot', 'PartialChain', 'NotSignatureValid', 'NotTimeValid', 'Cyclic', 'InvalidExtension', 'NotValidForUsage', 'ExplicitDistrust')
$ChainWarn = @('RevocationStatusUnknown', 'OfflineRevocation')
# Microsoft device identity certificates (Entra ID join, Intune MDM). They have
# Client Authentication, but they do not name the computer and their chain is
# not in the Root store. They get only an expiry check.
$DeviceIdentityIssuers = @('*MS-Organization-Access*', '*MS-Organization-P2P-Access*', '*Microsoft Intune MDM Device CA*',
    '*Microsoft Device Management Device CA*', '*Microsoft Intune Root Certification Authority*')
#endregion

#region --------------------------------------------------------------- State
$script:Results = New-Object System.Collections.Generic.List[object]
$script:ReportLines = New-Object System.Collections.Generic.List[string]
$script:Facts = [ordered]@{}
$script:Urls = [ordered]@{}   # URL -> list of uses ("CRL of <subject>", ...)
$script:CaCerts = @{}         # thumbprint -> CA certificate from the chains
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
    return $Value.ToString('yyyy-MM-dd HH:mm', $Invariant)
}

function Test-WildcardMatch {
    param([string]$Value, [string[]]$Patterns)
    foreach ($p in $Patterns) { if ($Value -like $p) { return $true } }
    return $false
}

function Get-ShortName {
    # "CN=pc01.contoso.com, OU=..." -> "pc01.contoso.com" (for tables).
    param([string]$DistinguishedName)
    if ($DistinguishedName -match '(?i)CN=(?<cn>[^,]+)') { return $Matches['cn'].Trim() }
    return $DistinguishedName
}
#endregion

#region ------------------------------------------------------------- Helpers
function Invoke-NativeTimeout {
    <#
    .SYNOPSIS
        Runs a program from System32 with a timeout. Returns ExitCode
        ($null at timeout) and Output.
    #>
    param([string]$Exe, [string]$Arguments, [int]$TimeoutSeconds = 30)
    $path = Join-Path $env:windir "System32\$Exe"
    if (-not (Test-Path -LiteralPath $path)) { return [pscustomobject]@{ ExitCode = $null; Output = "$Exe not found" } }
    $outFile = [IO.Path]::GetTempFileName()
    $errFile = [IO.Path]::GetTempFileName()
    try {
        $p = Start-Process -FilePath $path -ArgumentList $Arguments -NoNewWindow -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        $null = $p.Handle
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            try { $p.Kill() } catch { }
            return [pscustomobject]@{ ExitCode = $null; Output = "timeout after $TimeoutSeconds s" }
        }
        $p.WaitForExit()
        $text = ((Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue))
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = ([string]$text).Trim() }
    }
    finally { Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue }
}

function Get-Eku {
    # The EKU OIDs of a certificate ($null = no EKU extension = all purposes).
    param($Cert)
    $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq $OidEku } | Select-Object -First 1
    if (-not $ext) { return $null }
    return @($ext.EnhancedKeyUsages | ForEach-Object { $_.Value })
}

function Get-EkuText {
    param($Cert)
    $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq $OidEku } | Select-Object -First 1
    if (-not $ext) { return '(all purposes)' }
    return (@($ext.EnhancedKeyUsages | ForEach-Object { if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } }) -join ', ')
}

function Get-TemplateName {
    # Template name (or OID) from the template extension, '' if there is none.
    param($Cert)
    $v2 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq $OidTemplateV2 } | Select-Object -First 1
    if ($v2) {
        $text = $v2.Format($false)
        if ($text -match '=(?<name>[^(,=]+)\((?<oid>[0-9.]+)\)') { return $Matches['name'].Trim() }
        if ($text -match '(?<oid>1\.3\.6\.1\.4\.1\.311\.21\.8[0-9.]+)') { return $Matches['oid'] }
        return $text
    }
    $v1 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq $OidTemplateV1 } | Select-Object -First 1
    if ($v1) { return $v1.Format($false).Trim() }
    return ''
}

function Test-PrivateKey {
    # Opens the private key. Returns 'OK', 'None' or 'Error: <reason>'.
    param($Cert)
    if (-not $Cert.HasPrivateKey) { return 'None' }
    $errors = @()
    foreach ($typeName in @('System.Security.Cryptography.X509Certificates.RSACertificateExtensions',
            'System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions')) {
        try {
            $type = [type]$typeName
            $method = 'GetRSAPrivateKey'
            if ($typeName -like '*ECDsa*') { $method = 'GetECDsaPrivateKey' }
            $key = $type::$method($Cert)
            if ($key) { $key.Dispose(); return 'OK' }
        }
        catch {
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $errors += $ex.Message
        }
    }
    if ($errors.Count -gt 0) { return "Error: $($errors[0])" }
    return 'OK (other key type)'
}

function Get-PublicKeyInfo {
    # Algorithm and key size of the public key.
    param($Cert)
    $alg = [string]$Cert.PublicKey.Oid.FriendlyName
    $size = 0
    try {
        if ($alg -eq 'RSA') { $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert); $size = $k.KeySize; $k.Dispose() }
        else { $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert); if ($k) { $size = $k.KeySize; $k.Dispose() } }
    }
    catch { }
    return [pscustomobject]@{ Algorithm = $alg; Size = $size }
}

function Invoke-ChainCheck {
    <#
    .SYNOPSIS
        Builds the chain of a certificate. Returns Ok, the status values,
        the root subject and the CA certificates of the chain.
    #>
    param($Cert, [bool]$MachineContext = $true)
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain($MachineContext)
    try {
        $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromMilliseconds($TimeoutMs)
        if ($SkipRevocation) { $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck }
        else { $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online }
        $ok = $chain.Build($Cert)
        $status = @($chain.ChainStatus | ForEach-Object { [string]$_.Status } | Select-Object -Unique)
        # Copies of the chain certificates: they stay usable after the chain is disposed
        # (in PowerShell 7, X509Chain.Dispose also disposes the element certificates).
        $elements = @($chain.ChainElements | ForEach-Object {
                New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $_.Certificate.RawData)
            })
        $root = ''
        if ($elements.Count -gt 0) { $root = $elements[$elements.Count - 1].Subject }
        return [pscustomobject]@{ Ok = $ok; Status = $status; Root = $root; Elements = $elements }
    }
    finally { try { $chain.Dispose() } catch { $chain.Reset() } }
}

function Read-DerTlv {
    # Reads one DER tag-length-value at Offset. Returns Tag, Start (of the value), Length, Next.
    param([byte[]]$Bytes, [int]$Offset)
    $tag = [int]$Bytes[$Offset]
    $i = $Offset + 1
    $first = [int]$Bytes[$i]
    $i++
    $len = 0
    if ($first -lt 0x80) { $len = $first }
    else {
        for ($k = 0; $k -lt ($first -band 0x7F); $k++) { $len = ($len * 256) + [int]$Bytes[$i]; $i++ }
    }
    return [pscustomobject]@{ Tag = $tag; Start = $i; Length = $len; Next = $i + $len }
}

function Get-DerChildren {
    # The direct children of a constructed DER element.
    param([byte[]]$Bytes, $Parent)
    $list = New-Object System.Collections.Generic.List[object]
    $pos = $Parent.Start
    $end = $Parent.Start + $Parent.Length
    while ($pos -lt $end) {
        $t = Read-DerTlv -Bytes $Bytes -Offset $pos
        if ($t.Next -gt $end) { break }
        $list.Add($t)
        $pos = $t.Next
    }
    return $list.ToArray()
}

function ConvertFrom-DerOid {
    param([byte[]]$Bytes, $Tlv)
    $first = [int]$Bytes[$Tlv.Start]
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add([string][math]::Floor($first / 40))
    $parts.Add([string]($first % 40))
    $v = [int64]0
    for ($i = $Tlv.Start + 1; $i -lt ($Tlv.Start + $Tlv.Length); $i++) {
        $b = [int]$Bytes[$i]
        $v = ($v * 128) + ($b -band 0x7F)
        if (($b -band 0x80) -eq 0) { $parts.Add([string]$v); $v = 0 }
    }
    return ($parts -join '.')
}

function ConvertFrom-DerTime {
    # UTCTime (0x17) or GeneralizedTime (0x18) -> [datetime] (UTC).
    param([byte[]]$Bytes, $Tlv)
    $s = [Text.Encoding]::ASCII.GetString($Bytes, $Tlv.Start, $Tlv.Length)
    $format = 'yyyyMMddHHmmss\Z'
    if ($Tlv.Tag -eq 0x17) { $format = 'yyMMddHHmmss\Z' }
    try { return [datetime]::ParseExact($s, $format, $Invariant, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') }
    catch { return $null }
}

function Get-DerUris {
    # All URIs (GeneralName [6], tag 0x86) in a DER structure.
    param([byte[]]$Bytes)
    $uris = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Stack
    $stack.Push([pscustomobject]@{ Start = 0; Length = $Bytes.Length })
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        $pos = $node.Start
        $end = $node.Start + $node.Length
        while ($pos -lt $end) {
            $t = Read-DerTlv -Bytes $Bytes -Offset $pos
            if ($t.Next -gt $end -or $t.Length -lt 0) { break }
            if ($t.Tag -eq 0x86) { $uris.Add([Text.Encoding]::ASCII.GetString($Bytes, $t.Start, $t.Length)) }
            elseif (($t.Tag -band 0x20) -ne 0) { $stack.Push($t) }
            $pos = $t.Next
        }
    }
    return $uris.ToArray()
}

function Get-CertificateUrls {
    <#
    .SYNOPSIS
        CRL (CDP), CA issuer and OCSP (AIA) URLs of a certificate.
        Reads the DER data, so the result does not depend on the language.
    #>
    param($Cert)
    $result = New-Object System.Collections.Generic.List[object]
    foreach ($ext in $Cert.Extensions) {
        try {
            if ($ext.Oid.Value -eq $OidCdp) {
                foreach ($u in (Get-DerUris -Bytes $ext.RawData)) { $result.Add([pscustomobject]@{ Kind = 'CRL'; Url = $u }) }
            }
            elseif ($ext.Oid.Value -eq $OidAia) {
                $bytes = $ext.RawData
                $outer = Read-DerTlv -Bytes $bytes -Offset 0
                foreach ($desc in (Get-DerChildren -Bytes $bytes -Parent $outer)) {
                    $parts = @(Get-DerChildren -Bytes $bytes -Parent $desc)
                    if ($parts.Count -lt 2 -or $parts[0].Tag -ne 0x06 -or $parts[1].Tag -ne 0x86) { continue }
                    $oid = ConvertFrom-DerOid -Bytes $bytes -Tlv $parts[0]
                    $kind = 'AIA'
                    if ($oid -eq $OidOcsp) { $kind = 'OCSP' } elseif ($oid -eq $OidCaIssuers) { $kind = 'CA issuer' }
                    $result.Add([pscustomobject]@{ Kind = $kind; Url = [Text.Encoding]::ASCII.GetString($bytes, $parts[1].Start, $parts[1].Length) })
                }
            }
        }
        catch {
            # Fallback: the text form of the extension.
            foreach ($m in [regex]::Matches($ext.Format($false), '(?i)\b(https?|ldap)://[^\s,]+')) {
                $result.Add([pscustomobject]@{ Kind = $(if ($ext.Oid.Value -eq $OidCdp) { 'CRL' } else { 'AIA' }); Url = $m.Value })
            }
        }
    }
    return $result.ToArray()
}

function Add-Url {
    # Remembers a URL and where it is used.
    param([string]$Kind, [string]$Url, [string]$Usage)
    $key = "$Kind|$Url"
    if (-not $script:Urls.Contains($key)) {
        $script:Urls[$key] = [pscustomobject]@{ Kind = $Kind; Url = $Url; Uses = New-Object System.Collections.Generic.List[string] }
    }
    if (-not $script:Urls[$key].Uses.Contains($Usage)) { $script:Urls[$key].Uses.Add($Usage) }
}

function Get-CrlDates {
    # ThisUpdate and NextUpdate of a CRL (DER or PEM). $null if it cannot be read.
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 10) { return $null }
    if ($Bytes[0] -ne 0x30) {
        $text = [Text.Encoding]::ASCII.GetString($Bytes)
        if ($text -match '-----BEGIN X509 CRL-----(?<b>[\s\S]+?)-----END X509 CRL-----') {
            $Bytes = [Convert]::FromBase64String(($Matches['b'] -replace '\s', ''))
        }
        else { return $null }
    }
    $outer = Read-DerTlv -Bytes $Bytes -Offset 0
    $tbs = Read-DerTlv -Bytes $Bytes -Offset $outer.Start
    $times = @()
    foreach ($c in (Get-DerChildren -Bytes $Bytes -Parent $tbs)) {
        if ($c.Tag -eq 0x17 -or $c.Tag -eq 0x18) { $times += (ConvertFrom-DerTime -Bytes $Bytes -Tlv $c) }
        if ($times.Count -ge 2) { break }
    }
    if ($times.Count -eq 0) { return $null }
    $next = $null
    if ($times.Count -ge 2) { $next = $times[1] }
    return [pscustomobject]@{ ThisUpdate = $times[0]; NextUpdate = $next }
}

function Get-WinHttpProxy {
    # WinHTTP proxy (used by CryptoAPI for CRL downloads). '' = direct.
    try {
        $bytes = [byte[]](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -Name 'WinHttpSettings' -ErrorAction Stop).WinHttpSettings
        if (-not $bytes -or $bytes.Length -lt 16) { return '' }
        if (([BitConverter]::ToInt32($bytes, 8) -band 2) -eq 0) { return '' }
        $len = [BitConverter]::ToInt32($bytes, 12)
        if ($len -gt 0 -and (16 + $len) -le $bytes.Length) { return [Text.Encoding]::ASCII.GetString($bytes, 16, $len) }
    }
    catch { }
    return ''
}

function Invoke-UrlTest {
    <#
    .SYNOPSIS
        HTTP GET of a URL. Returns StatusCode ($null = no answer), Bytes (for
        HTTP 200, up to 20 MB), Date (server time, UTC), Error, Via.
    #>
    param([string]$Url, [string]$Proxy)
    $r = [pscustomobject]@{ StatusCode = $null; Bytes = $null; Date = $null; Error = ''; Via = 'direct' }
    $resp = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.UserAgent = 'Test-CertificateHealth'
        $req.Proxy = $null
        if ($Proxy) {
            # "host:port" or "http=host:port;https=host:port": use the first entry.
            $p = ($Proxy -split ';')[0] -replace '^\w+=', ''
            $req.Proxy = New-Object System.Net.WebProxy("http://$p")
            $r.Via = "proxy $p"
        }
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
            $d = $resp.Headers['Date']
            if ($d) { try { $r.Date = [datetime]::ParseExact($d, 'r', $Invariant, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') } catch { } }
            if ($r.StatusCode -eq 200) {
                $ms = New-Object System.IO.MemoryStream
                $stream = $resp.GetResponseStream()
                $buffer = New-Object byte[] 65536
                while (($n = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $ms.Write($buffer, 0, $n)
                    if ($ms.Length -gt 20MB) { break }
                }
                $r.Bytes = $ms.ToArray()
                $stream.Dispose(); $ms.Dispose()
            }
        }
        finally { $resp.Close() }
    }
    return $r
}

function Get-DcTimeSkew {
    # Dc and Seconds (time difference to a domain controller), or $null.
    $dc = ''
    try { $dc = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().FindDomainController().Name } catch { return $null }
    $r = Invoke-NativeTimeout -Exe 'w32tm.exe' -Arguments "/stripchart /computer:$dc /samples:1 /dataonly" -TimeoutSeconds 20
    $m = [regex]::Matches([string]$r.Output, '([+-]\d+[.,]\d+)s')
    $seconds = $null
    if ($m.Count -gt 0) { $seconds = [double]::Parse($m[$m.Count - 1].Groups[1].Value.Replace(',', '.'), $Invariant) }
    return [pscustomobject]@{ Dc = $dc; Seconds = $seconds }
}
#endregion

#region ======================================================== Preparation
$started = Get-Date
$nowUtc = [datetime]::UtcNow
$computer = $env:COMPUTERNAME
Write-Host "Test-CertificateHealth on $computer, $($started.ToString('yyyy-MM-dd HH:mm:ss', $Invariant))" -ForegroundColor Cyan
$script:ReportLines.Add("Test-CertificateHealth on $computer, $($started.ToString('yyyy-MM-dd HH:mm:ss', $Invariant))")
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running as administrator: machine private keys cannot be opened (they show as errors).' }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$fqdn = $computer
if ($cs -and $cs.PartOfDomain) { $fqdn = "$computer.$($cs.Domain)" }
#endregion

#region ============================================================= 1. Time
Write-Section '1. Time'
$skew = $null
if ($cs -and $cs.PartOfDomain) { $skew = Get-DcTimeSkew }
if ($skew -and $null -ne $skew.Seconds) {
    $abs = [math]::Abs($skew.Seconds)
    $text = 'Difference to {0}: {1:N1} s.' -f $skew.Dc, $skew.Seconds
    if ($abs -ge 300) { Add-Result 'Time' 'Time vs domain controller' 'FAIL' "$text Certificate validity and Kerberos depend on the correct time." }
    elseif ($abs -ge 60) { Add-Result 'Time' 'Time vs domain controller' 'WARN' $text }
    else { Add-Result 'Time' 'Time vs domain controller' 'PASS' $text }
}
elseif ($skew) { Add-Result 'Time' 'Time vs domain controller' 'WARN' "No time answer from $($skew.Dc)." }
else { Add-Result 'Time' 'Time vs domain controller' 'INFO' 'No domain controller (not domain joined or no connection). The CRL servers give a second time check below.' }
#endregion

#region ===================================================== 2. Certificates
Write-Section '2. Certificates'
$stores = @(@{ Path = 'Cert:\LocalMachine\My'; Name = 'LocalMachine\My'; Machine = $true })
if ($IncludeUser) { $stores += @{ Path = 'Cert:\CurrentUser\My'; Name = 'CurrentUser\My'; Machine = $false } }

$certRows = New-Object System.Collections.Generic.List[object]
foreach ($store in $stores) {
    $certs = @(Get-ChildItem -Path $store.Path -ErrorAction SilentlyContinue)
    if ($certs.Count -eq 0) { Add-Result 'Certificates' $store.Name 'INFO' 'No certificate in this store.'; continue }
    foreach ($c in $certs) {
        $template = Get-TemplateName $c
        $eku = Get-Eku $c
        $row = [ordered]@{
            Store = $store.Name; Subject = $c.Subject; Issuer = $c.Issuer; Thumbprint = $c.Thumbprint
            Template = $template; Purposes = (Get-EkuText $c); NotAfter = $c.NotAfter
            DaysLeft = [math]::Floor(($c.NotAfter.ToUniversalTime() - $nowUtc).TotalDays)
            ClientAuth = ($null -eq $eku -or $eku -contains $OidClientAuth)
            ServerAuth = ($null -ne $eku -and $eku -contains $OidServerAuth)
            Key = (Test-PrivateKey $c); KeyAlg = ''; KeySize = 0; SigAlg = [string]$c.SignatureAlgorithm.FriendlyName
            Chain = ''; ChainOk = $true; Root = ''; NamesComputer = $true; Replaced = ''; Problems = New-Object System.Collections.Generic.List[string]
            Status = 'PASS'; Machine = $store.Machine; Cert = $c
            # Self-signed and Microsoft device identity certificates: expiry check only.
            Kind = $(if ($c.Subject -eq $c.Issuer) { 'self-signed' } elseif (Test-WildcardMatch $c.Issuer $DeviceIdentityIssuers) { 'device identity' } else { '' })
        }
        $pk = Get-PublicKeyInfo $c
        $row.KeyAlg = $pk.Algorithm
        $row.KeySize = $pk.Size
        $certRows.Add([pscustomobject]$row)
    }
}

# Replacement: a newer valid certificate with the same template (or the same purposes and issuer).
foreach ($r in $certRows) {
    if ($r.DaysLeft -ge $WarnDays) { continue }
    $newer = $certRows | Where-Object {
        $_.Thumbprint -ne $r.Thumbprint -and $_.Store -eq $r.Store -and $_.NotAfter -gt $r.NotAfter -and $_.DaysLeft -ge $WarnDays -and
        (($r.Template -and $_.Template -eq $r.Template) -or (-not $r.Template -and $_.Purposes -eq $r.Purposes -and $_.Issuer -eq $r.Issuer))
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($newer) { $r.Replaced = $newer.Thumbprint }
}

foreach ($r in $certRows) {
    $c = $r.Cert
    $expired = $r.DaysLeft -lt 0
    if ($r.Kind) {
        # Self-signed / Microsoft device identity: only the expiry is checked.
        $r.Chain = "not checked ($($r.Kind))"
        if ($expired) { $r.Status = 'INFO'; $r.Problems.Add("expired ($($r.Kind))") }
        elseif ($r.DaysLeft -lt $WarnDays) { $r.Status = 'INFO'; $r.Problems.Add("expires in $($r.DaysLeft) day(s) ($($r.Kind); renewed by its own service)") }
        continue
    }
    # Chain and URLs only for certificates that are not expired.
    if (-not $expired) {
        try {
            $chain = Invoke-ChainCheck -Cert $c -MachineContext $r.Machine
            $r.Root = Get-ShortName $chain.Root
            $bad = @($chain.Status | Where-Object { $_ -and $_ -ne 'NoError' })
            if ($bad.Count -eq 0) { $r.Chain = 'OK' } else { $r.Chain = $bad -join ', ' }
            $r.ChainOk = ($bad.Count -eq 0)
            foreach ($s in $bad) {
                if ($ChainFail -contains $s) { $r.Problems.Add("chain: $s") ; $r.Status = 'FAIL' }
                elseif ($ChainWarn -contains $s) { $r.Problems.Add("chain: $s (CRL/OCSP not reachable?)"); if ($r.Status -eq 'PASS') { $r.Status = 'WARN' } }
                else { $r.Problems.Add("chain: $s"); if ($r.Status -eq 'PASS') { $r.Status = 'WARN' } }
            }
            # URLs of this certificate and of its CA certificates (not the root).
            $short = Get-ShortName $c.Subject
            foreach ($u in (Get-CertificateUrls $c)) { Add-Url -Kind $u.Kind -Url $u.Url -Usage $short }
            for ($i = 1; $i -lt ($chain.Elements.Count - 1); $i++) {
                $ca = $chain.Elements[$i]
                $script:CaCerts[$ca.Thumbprint] = $ca
                foreach ($u in (Get-CertificateUrls $ca)) { Add-Url -Kind $u.Kind -Url $u.Url -Usage ("CA " + (Get-ShortName $ca.Subject)) }
            }
        }
        catch { $r.Chain = "error: $($_.Exception.Message)"; $r.Problems.Add('chain cannot be built'); if ($r.Status -eq 'PASS') { $r.Status = 'WARN' } }
    }

    if ($expired) {
        if ($r.Replaced) { $r.Status = 'INFO'; $r.Problems.Add("expired, replaced by $($r.Replaced)") }
        else { $r.Status = 'WARN'; $r.Problems.Add('expired, no replacement') }
    }
    elseif ($r.DaysLeft -lt $WarnDays -and -not $r.Replaced) {
        $r.Problems.Add("expires in $($r.DaysLeft) day(s), no replacement yet")
        if ($r.Status -eq 'PASS') { $r.Status = 'WARN' }
    }
    if ($r.Key -like 'Error*') { $r.Problems.Add("private key: $($r.Key -replace '^Error: ', '')"); if (-not $expired) { $r.Status = 'FAIL' } }
    if (-not $expired) {
        if ($r.KeyAlg -eq 'RSA' -and $r.KeySize -gt 0 -and $r.KeySize -lt 2048) { $r.Problems.Add("RSA key $($r.KeySize) bit"); if ($r.Status -eq 'PASS') { $r.Status = 'WARN' } }
        if ($r.SigAlg -match '(?i)sha1|md5') { $r.Problems.Add("signature $($r.SigAlg)"); if ($r.Status -eq 'PASS') { $r.Status = 'WARN' } }
    }
    # A machine Client Authentication certificate must name this computer.
    if ($r.Machine -and $r.ClientAuth -and -not $expired -and $c.HasPrivateKey) {
        $san = ''
        $sanExt = $c.Extensions | Where-Object { $_.Oid.Value -eq $OidSan } | Select-Object -First 1
        if ($sanExt) { $san = $sanExt.Format($false) }
        $names = "$($c.Subject) $san"
        if ($names -notmatch [regex]::Escape($computer)) {
            $r.NamesComputer = $false
            $r.Problems.Add("subject/SAN do not name $computer")
            if ($r.Status -eq 'PASS') { $r.Status = 'WARN' }
        }
    }
}

if ($certRows.Count -gt 0) {
    Write-Table ($certRows | Sort-Object Store, NotAfter | Select-Object Store, @{ n = 'Subject'; e = { Get-ShortName $_.Subject } },
        @{ n = 'Issuer'; e = { Get-ShortName $_.Issuer } }, Template, @{ n = 'Expires'; e = { Format-Date $_.NotAfter } }, DaysLeft, Key, Chain, Status)
    foreach ($r in ($certRows | Where-Object { $_.Status -ne 'PASS' })) {
        Add-Result 'Certificates' ("{0} ({1})" -f (Get-ShortName $r.Subject), $r.Thumbprint.Substring(0, 8)) $r.Status (($r.Problems -join '; ') + ". Purposes: $($r.Purposes).")
    }
    $okCount = @($certRows | Where-Object { $_.Status -eq 'PASS' }).Count
    if ($okCount -gt 0) { Add-Result 'Certificates' 'Certificates without a problem' 'PASS' "$okCount certificate(s)." }
}

# Summary: a valid machine Client Authentication certificate (ConfigMgr HTTPS, 802.1X EAP-TLS, VPN).
$machineClient = @($certRows | Where-Object { $_.Machine -and $_.ClientAuth -and $_.Cert.HasPrivateKey -and -not $_.Kind })
$goodClient = @($machineClient | Where-Object { $_.DaysLeft -ge 0 -and $_.Key -like 'OK*' -and $_.ChainOk })
$validClient = @($machineClient | Where-Object { $_.DaysLeft -ge 0 -and $_.Key -like 'OK*' })
if ($goodClient.Count -gt 0) {
    $best = $goodClient | Sort-Object NotAfter -Descending | Select-Object -First 1
    Add-Result 'Certificates' 'Machine client authentication certificate' 'PASS' ("{0} valid. Newest: {1} ({2}), until {3}." -f $goodClient.Count, (Get-ShortName $best.Subject), $best.Template, (Format-Date $best.NotAfter))
}
elseif ($validClient.Count -gt 0) {
    Add-Result 'Certificates' 'Machine client authentication certificate' 'WARN' 'Valid certificate(s) found, but the chain check has a problem (see above).'
}
elseif ($machineClient.Count -gt 0) {
    Add-Result 'Certificates' 'Machine client authentication certificate' 'FAIL' 'There are client authentication certificates, but none is valid with a usable private key. ConfigMgr HTTPS, EAP-TLS and VPN with certificates fail.'
}
else {
    Add-Result 'Certificates' 'Machine client authentication certificate' 'INFO' 'None. This is OK if no service uses machine certificates (ConfigMgr HTTP/Enhanced HTTP, PEAP-MSCHAPv2).'
}
#endregion

#region ============================================== 3. ConfigMgr certificates
Write-Section '3. ConfigMgr certificates (LocalMachine\SMS)'
$sms = @(Get-ChildItem -Path 'Cert:\LocalMachine\SMS' -ErrorAction SilentlyContinue)
if ($sms.Count -eq 0) { Add-Result 'SMS' 'SMS certificates' 'INFO' 'None (no ConfigMgr client, a PKI client, or no rights).' }
foreach ($c in $sms) {
    $label = $c.FriendlyName
    if (-not $label) { $label = Get-ShortName $c.Subject }
    $days = [math]::Floor(($c.NotAfter.ToUniversalTime() - $nowUtc).TotalDays)
    if ($days -lt 0) { Add-Result 'SMS' $label 'FAIL' "Expired $(Format-Date $c.NotAfter). Repair-SccmClient.ps1 makes new ones (step Certificates)." }
    elseif ($days -lt $WarnDays) { Add-Result 'SMS' $label 'WARN' "Expires $(Format-Date $c.NotAfter)." }
    else { Add-Result 'SMS' $label 'PASS' "Valid until $(Format-Date $c.NotAfter)." }
}
#endregion

#region ======================================== 4. Revocation and AIA access
Write-Section '4. CRL, OCSP and CA issuer URLs'
if ($SkipRevocation) { Add-Result 'URLs' 'URL tests' 'INFO' 'Skipped (-SkipRevocation).' }
elseif ($script:Urls.Count -eq 0) { Add-Result 'URLs' 'URL tests' 'INFO' 'No URL in the certificates (or no certificate in use).' }
else {
    $proxy = Get-WinHttpProxy
    if ($proxy) { Write-Info "WinHTTP proxy (used by Windows for CRL downloads): $proxy" }
    $urlRows = New-Object System.Collections.Generic.List[object]
    $skewDone = $false
    foreach ($u in $script:Urls.Values) {
        $uses = ($u.Uses | Select-Object -First 3) -join ', '
        if ($u.Url -notmatch '^(?i)https?://') {
            $urlRows.Add([pscustomobject]@{ Kind = $u.Kind; Url = $u.Url; Result = 'not tested (LDAP/file: only in the domain network)'; Uses = $uses })
            continue
        }
        $t = Invoke-UrlTest -Url $u.Url
        if (-not $t.StatusCode -and $proxy) { $t = Invoke-UrlTest -Url $u.Url -Proxy $proxy }
        $resultText = ''
        $status = 'PASS'
        if (-not $t.StatusCode) { $status = 'FAIL'; $resultText = "no answer ($($t.Error))" }
        elseif ($u.Kind -eq 'OCSP') { $resultText = "HTTP $($t.StatusCode) (OCSP server answers)" }
        elseif ($t.StatusCode -ne 200) { $status = 'FAIL'; $resultText = "HTTP $($t.StatusCode)" }
        elseif ($u.Kind -eq 'CRL') {
            $dates = $null
            try { $dates = Get-CrlDates -Bytes $t.Bytes } catch { }
            if ($dates -and $dates.NextUpdate) {
                if ($dates.NextUpdate -lt $nowUtc) {
                    $status = 'FAIL'
                    $resultText = "CRL EXPIRED: next update was $(Format-Date $dates.NextUpdate.ToLocalTime()) (the CA does not publish)"
                }
                elseif ($dates.NextUpdate -lt $nowUtc.AddHours(12)) {
                    $status = 'WARN'
                    $resultText = "CRL expires soon: next update $(Format-Date $dates.NextUpdate.ToLocalTime())"
                }
                else { $resultText = "CRL OK, next update $(Format-Date $dates.NextUpdate.ToLocalTime())" }
            }
            else { $status = 'WARN'; $resultText = 'HTTP 200, but the file is not a readable CRL' }
        }
        else { $resultText = "HTTP 200 ($($t.Bytes.Length) bytes)" }
        if ($t.Via -ne 'direct') { $resultText += " via $($t.Via)" }
        $urlRows.Add([pscustomobject]@{ Kind = $u.Kind; Url = $u.Url; Result = $resultText; Uses = $uses })
        if ($status -ne 'PASS') { Add-Result 'URLs' "$($u.Kind) $($u.Url)" $status "$resultText. Used by: $uses." }
        # Second time check: the Date header of the web server.
        if (-not $skewDone -and $t.Date) {
            $diff = ($t.Date - [datetime]::UtcNow).TotalSeconds
            $skewDone = $true
            if ([math]::Abs($diff) -ge 300) { Add-Result 'Time' 'Time vs CRL server' 'WARN' ('Difference to {0}: {1:N0} s (HTTP Date header).' -f ([uri]$u.Url).Host, $diff) }
            else { Add-Result 'Time' 'Time vs CRL server' 'PASS' ('Difference to {0}: {1:N0} s (HTTP Date header).' -f ([uri]$u.Url).Host, $diff) }
        }
    }
    Write-Table $urlRows
    $okUrls = @($urlRows | Where-Object { $_.Result -match '^(CRL OK|HTTP 200|HTTP \d+ \(OCSP)' }).Count
    Add-Result 'URLs' 'URL tests' 'INFO' "$($urlRows.Count) URL(s), $okUrls OK."
    $script:Facts.Urls = @($urlRows)
}
#endregion

#region ======================================================= 5. Enrollment
Write-Section '5. Autoenrollment and CAs'
$ae = $null
try { $ae = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' -Name 'AEPolicy' -ErrorAction Stop).AEPolicy } catch { }
if ($null -eq $ae) { Add-Result 'Enrollment' 'Autoenrollment policy (computer)' 'INFO' 'Not set by Group Policy.' }
elseif ($ae -band 0x8000) { Add-Result 'Enrollment' 'Autoenrollment policy (computer)' 'WARN' "Disabled by Group Policy (AEPolicy $ae). Certificates are not renewed automatically." }
elseif (($ae -band 7) -eq 7) { Add-Result 'Enrollment' 'Autoenrollment policy (computer)' 'PASS' "Enabled with renew and update (AEPolicy $ae)." }
elseif ($ae -band 1) { Add-Result 'Enrollment' 'Autoenrollment policy (computer)' 'WARN' "Enabled, but without 'renew expired certificates / update certificates' (AEPolicy $ae)." }
else { Add-Result 'Enrollment' 'Autoenrollment policy (computer)' 'INFO' "AEPolicy $ae." }

try {
    $task = Get-ScheduledTask -TaskPath '\Microsoft\Windows\CertificateServicesClient\' -TaskName 'SystemTask' -ErrorAction Stop
    if ($task.State -eq 'Disabled') { Add-Result 'Enrollment' 'Task CertificateServicesClient\SystemTask' 'WARN' 'Disabled: machine autoenrollment does not run.' }
    else { Add-Result 'Enrollment' 'Task CertificateServicesClient\SystemTask' 'PASS' "State $($task.State)." }
}
catch { Add-Result 'Enrollment' 'Task CertificateServicesClient\SystemTask' 'INFO' 'Not found.' }

try {
    $aeEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-CertificateServicesClient-AutoEnrollment'; StartTime = (Get-Date).AddDays(-$EventDays) } -MaxEvents 200 -ErrorAction Stop)
}
catch { $aeEvents = @() }
if ($aeEvents.Count -eq 0) { Add-Result 'Enrollment' "Autoenrollment events ($EventDays d)" 'INFO' 'No events.' }
else {
    $aeErrors = @($aeEvents | Where-Object { $_.Level -in @(1, 2) })
    if ($aeErrors.Count -gt 0) {
        $e = $aeErrors[0]
        $first = (([string]$e.Message -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' '
        Add-Result 'Enrollment' "Autoenrollment events ($EventDays d)" 'WARN' "$($aeErrors.Count) error(s) of $($aeEvents.Count). Last: $(Format-Date $e.TimeCreated) (ID $($e.Id)) $first"
    }
    else { Add-Result 'Enrollment' "Autoenrollment events ($EventDays d)" 'PASS' "$($aeEvents.Count) event(s), no errors. Last: $(Format-Date $aeEvents[0].TimeCreated)." }
}

# Enterprise CAs from Active Directory (Enrollment Services container).
if ($cs -and $cs.PartOfDomain) {
    $cas = @()
    try {
        $rootDse = [ADSI]'LDAP://RootDSE'
        $config = [string]$rootDse.configurationNamingContext
        $searcher = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$config",
            '(objectClass=pKIEnrollmentService)', @('cn', 'dNSHostName', 'certificateTemplates'))
        $cas = @($searcher.FindAll())
    }
    catch { Add-Result 'Enrollment' 'Enterprise CAs' 'INFO' "Cannot read AD: $($_.Exception.Message)" }
    $templatesInUse = @($certRows | Where-Object { $_.Machine -and $_.Template } | ForEach-Object { $_.Template } | Select-Object -Unique)
    foreach ($ca in $cas) {
        $caName = [string]($ca.Properties['cn'] | Select-Object -First 1)
        $caHost = [string]($ca.Properties['dnshostname'] | Select-Object -First 1)
        $templates = @($ca.Properties['certificatetemplates'])
        $offered = @($templatesInUse | Where-Object { $templates -contains $_ })
        $client = New-Object System.Net.Sockets.TcpClient
        $rpcOpen = $false
        try { $iar = $client.BeginConnect($caHost, 135, $null, $null); $rpcOpen = ($iar.AsyncWaitHandle.WaitOne(3000, $false) -and $client.Connected) } catch { } finally { $client.Close() }
        $note = "$($templates.Count) template(s) offered"
        if ($offered.Count -gt 0) { $note += "; offers the template(s) of this PC: $($offered -join ', ')" }
        if (-not $rpcOpen) {
            Add-Result 'Enrollment' "CA $caName ($caHost)" 'WARN' "TCP 135 (RPC) closed or filtered: enrollment and renewal fail from this network. $note."
            continue
        }
        $ping = Invoke-NativeTimeout -Exe 'certutil.exe' -Arguments ('-config "{0}\{1}" -ping' -f $caHost, $caName) -TimeoutSeconds 30
        if ($ping.ExitCode -eq 0) { Add-Result 'Enrollment' "CA $caName ($caHost)" 'PASS' "certutil -ping OK. $note." }
        elseif ($null -eq $ping.ExitCode) { Add-Result 'Enrollment' "CA $caName ($caHost)" 'WARN' "certutil -ping: $($ping.Output). $note." }
        else { Add-Result 'Enrollment' "CA $caName ($caHost)" 'WARN' "certutil -ping failed (exit code $($ping.ExitCode)): the CA service does not answer to this PC (RPC/DCOM, firewall). $note." }
    }
    if ($cas.Count -eq 0) { Add-Result 'Enrollment' 'Enterprise CAs' 'INFO' 'No enterprise CA found in Active Directory.' }
}
#endregion

#region ========================================================== 6. Summary
Write-Section '6. Summary'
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
    Computer     = $computer
    Started      = $started.ToString('o', $Invariant)
    ExitCode     = $exitCode
    Certificates = @($certRows | Select-Object Store, Subject, Issuer, Thumbprint, Kind, Template, Purposes,
        @{ n = 'NotAfter'; e = { $_.NotAfter.ToString('o', $Invariant) } }, DaysLeft, Key, KeyAlg, KeySize, SigAlg, Chain, Root, Replaced, Status,
        @{ n = 'Problems'; e = { @($_.Problems) } })
    Facts        = $script:Facts
    Results      = $script:Results.ToArray()
}
if ($ReportPath) {
    try {
        if (-not (Test-Path -LiteralPath $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }
        $base = Join-Path $ReportPath ('CertificateHealth_{0}_{1}' -f $computer, $started.ToString('yyyyMMdd-HHmmss', $Invariant))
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
