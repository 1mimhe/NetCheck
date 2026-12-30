[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('menu', 'full', 'vpn', 'services', 'speed', 'repair', 'info', 'backup')]
    [string]$Mode = 'menu',

    [switch]$Json,
    [switch]$NoColor,
    [switch]$NoReport,
    [switch]$NoSpeed,
    [switch]$NoDnsLeak,
    [switch]$Yes,
    [switch]$RestartAdapter,
    [switch]$Winsock,

    [ValidateRange(4, 30)]
    [int]$TimeoutSec = 10
)

# ===========================================================================
#  NetCheck - Network diagnostics, safe repair, and VPN testing tool
#  Compatible with Windows PowerShell 5.1 and PowerShell 7+
# ===========================================================================

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$script:AppName = 'NetCheck'
$script:AppVersion = '1.0.0'
$script:Inv = [System.Globalization.CultureInfo]::InvariantCulture
$script:ScriptDir = $PSScriptRoot
$script:ServicesPath = Join-Path $PSScriptRoot 'services.json'
$script:LogsDir = Join-Path $PSScriptRoot 'logs'
$script:UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
$script:CurlExe = $null
$script:CurlNoRevoke = $false
$script:EffectiveProxy = ''
$script:TempDir = $null
$script:LogLines = New-Object 'System.Collections.Generic.List[string]'
$script:ColorEnabled = $true
$script:JsonOutput = $false
$script:IsAdmin = $false
$script:NoReportFlag = $false
$script:NoSpeedFlag = $false
$script:NoDnsLeakFlag = $false
$script:YesFlag = $false
$script:RequestTimeout = 10
$script:SavedFiles = New-Object 'System.Collections.Generic.List[string]'

# ---------------------------------------------------------------------------
#  Official supported countries/regions for Google Antigravity
#  Source: official FAQ (Geographical availability section) - December 2026
#  Direct server responses are the primary signal; this list is only supplementary.
# ---------------------------------------------------------------------------
$script:AgCountriesByRegion = [ordered]@{
    Americas = @('AS','AI','AG','AR','AW','BS','BB','BZ','BM','BO','BR','VG','CA','BQ','KY','CL','CO','CR','CW','DM','DO','EC','SV','FK','GL','GD','GT','GY','HT','HN','JM','MX','MS','NI','PA','PY','PE','PR','BL','KN','LC','PM','VC','GS','SR','TT','TC','US','UY','VI','VE')
    Europe   = @('AL','AM','AT','AZ','BE','BA','BG','HR','CY','CZ','DK','EE','FO','FI','FR','GE','DE','GI','GR','GG','HU','IS','IE','IM','IT','JE','XK','LV','LI','LT','LU','MT','ME','NL','MK','NO','PL','PT','RO','RS','SK','SI','ES','SE','CH','UA','GB')
    Africa   = @('DZ','AO','BJ','BW','BF','BI','CV','CM','CF','TD','KM','CI','CD','DJ','EG','GQ','ER','SZ','ET','GA','GM','GH','GN','GW','KE','LS','LR','LY','MG','MW','ML','MR','MU','MA','MZ','NA','NE','NG','CG','RW','SH','ST','SN','SC','SL','SO','ZA','SS','SD','TZ','TG','TN','UG','EH','ZM','ZW')
    Asia     = @('BH','BD','BT','IO','BN','KH','CX','CC','HK','IN','ID','IQ','IL','JP','JO','KZ','KW','KG','LA','LB','MO','MY','MV','MN','NP','OM','PK','PS','PH','QA','SA','SG','KR','LK','TW','TJ','TH','TL','TR','TM','AE','UZ','VN','YE')
    Oceania  = @('AQ','AU','CK','FJ','GU','HM','KI','MH','FM','NR','NC','NZ','NU','NF','MP','PW','PG','PN','WS','SB','TK','TO','TV','UM','VU','WF')
}
$script:AgSupported = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($region in $script:AgCountriesByRegion.Keys) {
    foreach ($cc in $script:AgCountriesByRegion[$region]) { [void]$script:AgSupported.Add($cc) }
}
# Antigravity Mobile is not available in these countries/regions (Desktop/Web/CLI are unaffected)
$script:AgMobileUnsupported = @('AT','BE','BG','HR','CY','CZ','DK','EE','FI','FR','DE','GR','HU','IE','IT','LV','LT','LU','MT','NL','PL','PT','RO','SK','SI','ES','SE','IS','LI','NO','GB','CH')

# ---------------------------------------------------------------------------
#  VPN adapter and virtual adapter detection patterns
# ---------------------------------------------------------------------------
$script:VpnAdapterPattern = 'TAP-Windows|TAP-Win32|OpenVPN|Wintun|WireGuard|WireSock|NordLynx|Proton\s*VPN|ProtonVPN|Mullvad|Tailscale|ZeroTier|Cloudflare\s*WARP|(^|\W)WARP(\W|$)|Clash|Mihomo|sing-?box|v2ray|xray|Amnezia|SSTP|L2TP|IKEv2|(^|\W)PPP(\W|$)|(^|\W)VPN(\W|$)|Fortinet|FortiClient|AnyConnect|GlobalProtect|Pulse\s*Secure|Juniper|SoftEther|Hiddify|Netch|Outline|Shadowsocks|Windscribe|Surfshark|ExpressVPN|CyberGhost|IPVanish|Hotspot\s*Shield|Private\s*Internet\s*Access|TunnelBear|Hide\.me|Kaspersky\s*Secure|AdGuard\s*VPN|Radmin\s*VPN|Hamachi|Streisand|NekoRay|NekoBox|Karing|Clash\s*Verge|FlClash|Hysteria|Tuic|WireVpn|Ivacy|PureVPN|PrivateVPN|AzireVPN|IVPN|Obfs4|Tor\s*Guard|Lantern|Psiphon|Ultrasurf|Betternet|Tunnelblick|Torguard|Astrill|HideMyAss|HMA|VyprVPN|SurfEasy|Speedify|Encrypt\.me|ProxyCap|Proxifier'
$script:VirtualAdapterPattern = 'Hyper-V|VMware|VirtualBox|Loopback|Teredo|ISATAP|Pseudo|Kernel\s*Debug|Npcap|Bluetooth|Microsoft\s*Wi-Fi\s*Direct|Virtual\s*Ethernet|vEthernet|Docker|WSL'

# ---------------------------------------------------------------------------
#  General helper functions
# ---------------------------------------------------------------------------
function Initialize-Console {
    try {
        $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
        [Console]::OutputEncoding = $utf8
        $script:OutputEncodingDefault = $OutputEncoding
        $OutputEncoding = $utf8
    } catch { }

    $script:JsonOutput = [bool]$Json
    $script:NoReportFlag = [bool]$NoReport
    $script:NoSpeedFlag = [bool]$NoSpeed
    $script:NoDnsLeakFlag = [bool]$NoDnsLeak
    $script:YesFlag = [bool]$Yes
    $script:RequestTimeout = $TimeoutSec

    $script:ColorEnabled = $true
    if ($NoColor -or $Json -or $env:NO_COLOR) { $script:ColorEnabled = $false }
    try { if ([Console]::IsOutputRedirected) { $script:ColorEnabled = $false } } catch { }
    if (-not [string]::IsNullOrEmpty($Host.UI.RawUI) -and $Host.Name -eq 'Windows PowerShell ISE Host') { }
}

function Write-Line {
    param(
        [string]$Text = '',
        [string]$Color = 'Gray'
    )
    $script:LogLines.Add($Text)
    if ($script:JsonOutput) { return }
    if ($script:ColorEnabled -and $Color) {
        Write-Host $Text -ForegroundColor $Color
    } else {
        Write-Host $Text
    }
}

function Write-Section {
    param([string]$Title)
    $line = '=' * 66
    Write-Line ''
    Write-Line $line 'DarkCyan'
    Write-Line ("  " + $Title) 'Cyan'
    Write-Line $line 'DarkCyan'
}

function Write-SubSection {
    param([string]$Title)
    Write-Line ''
    Write-Line ("-- " + $Title + " " + ('-' * [Math]::Max(2, 56 - $Title.Length))) 'DarkCyan'
}

function Write-Ok    { param([string]$Text) Write-Line ("  [OK]   " + $Text) 'Green' }
function Write-Warn  { param([string]$Text) Write-Line ("  [WARN] " + $Text) 'Yellow' }
function Write-Fail  { param([string]$Text) Write-Line ("  [FAIL] " + $Text) 'Red' }
function Write-Info  { param([string]$Text) Write-Line ("  " + $Text) 'Gray' }

function Format-Num {
    param($Value, [string]$Format = '0.00')
    if ($null -eq $Value) { return '-' }
    try { return ([double]$Value).ToString($Format, $script:Inv) } catch { return [string]$Value }
}

function Get-Prop {
    param($Object, [string]$Path, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $cur = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $cur) { return $Default }
        $prop = $null
        try { $prop = $cur.PSObject.Properties[$part] } catch { $prop = $null }
        if ($null -eq $prop) { return $Default }
        $cur = $prop.Value
    }
    if ($null -eq $cur) { return $Default }
    return $cur
}

function Test-JsonTrue {
    param($Object, [string]$Path)
    $v = Get-Prop -Object $Object -Path $Path -Default $false
    if ($v -is [bool]) { return $v }
    if ($null -eq $v) { return $false }
    return ([string]$v -match '^(?i:true|1|yes)$')
}

function Get-CountryName {
    param([string]$Code)
    if ([string]::IsNullOrWhiteSpace($Code)) { return '' }
    $c = $Code.Trim().ToUpperInvariant()
    if ($c -eq 'XK') { return 'Kosovo' }
    try {
        $ri = New-Object System.Globalization.RegionInfo -ArgumentList $c
        return $ri.EnglishName
    } catch {
        return $c
    }
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $id
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function ConvertTo-ArgString {
    param([string]$Arg)
    if ($null -eq $Arg) { return '""' }
    if ($Arg.Length -eq 0) { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $s = $Arg -replace '(\\*)"', '$1$1\"'
    $s = $s -replace '(\\+)$', '$1$1'
    return '"' + $s + '"'
}

function Remove-TempDir {
    if ($script:TempDir -and (Test-Path -LiteralPath $script:TempDir)) {
        try { Remove-Item -LiteralPath $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }
}

# Run a process with separate stdout/stderr capture and an optional timeout
function Invoke-ProcessCapture {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [int]$TimeoutMs = 0
    )
    $result = [ordered]@{
        ExitCode = -1
        TimedOut = $false
        StdOut   = ''
        StdErr   = ''
        Started  = $false
    }
    if ($TimeoutMs -le 0) { $TimeoutMs = 60000 }
    $argLine = (@($ArgumentList | ForEach-Object { ConvertTo-ArgString ([string]$_) }) -join ' ')
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $psi.Arguments = $argLine
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        if ($script:ScriptDir) { $psi.WorkingDirectory = [string]$script:ScriptDir }
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $result.Started = $true
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            $result.TimedOut = $true
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(3000) } catch { }
        }
        # Wait without a timeout to make sure output reading has finished
        try { $proc.WaitForExit() } catch { }
        try { $result.ExitCode = [int]$proc.ExitCode } catch { $result.ExitCode = -1 }
        try { $result.StdOut = [string]$outTask.Result } catch { }
        try { $result.StdErr = [string]$errTask.Result } catch { }
    } catch {
        $result.StdErr = [string]$_.Exception.Message
    } finally {
        try { if ($null -ne $proc) { $proc.Dispose() } } catch { }
    }
    return [pscustomobject]$result
}

function Invoke-Curl {
    param(
        [string[]]$Arguments,
        [int]$TimeoutMs = 30000,
        [switch]$Direct
    )
    if (-not $script:CurlExe) {
        return [pscustomobject]@{ ExitCode = 127; TimedOut = $false; StdOut = ''; StdErr = 'curl.exe not found'; Started = $false }
    }
    $finalArgs = @($Arguments)
    # In filtered networks Schannel online certificate revocation checks (CRL/OCSP) often fail; disable when supported
    if ($script:CurlNoRevoke -and ($finalArgs -notcontains '--ssl-no-revoke')) {
        $finalArgs = @('--ssl-no-revoke') + $finalArgs
    }
    # If the system proxy is enabled and listening, tests follow the same path as the browser
    if (-not $Direct -and $script:EffectiveProxy -and ($finalArgs -notcontains '--proxy') -and ($finalArgs -notcontains '--noproxy')) {
        $finalArgs = @('--proxy', [string]$script:EffectiveProxy) + $finalArgs
    }
    return Invoke-ProcessCapture -FilePath $script:CurlExe -ArgumentList $finalArgs -TimeoutMs $TimeoutMs
}

function Get-CurlErrorText {
    param([int]$ExitCode)
    switch ($ExitCode) {
        0  { return 'OK' }
        5  { return 'could not resolve proxy' }
        6  { return 'could not resolve host' }
        7  { return 'failed to connect' }
        22 { return 'HTTP error' }
        28 { return 'timeout' }
        35 { return 'TLS handshake failed' }
        52 { return 'empty reply from server' }
        56 { return 'connection reset / receive error' }
        60 { return 'TLS certificate problem' }
        default { return ("curl exit " + $ExitCode) }
    }
}
# ---------------------------------------------------------------------------
#  Local network information collection
# ---------------------------------------------------------------------------
function Get-NetworkSnapshot {
    $snap = [ordered]@{
        collectedAt          = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        admin                = $script:IsAdmin
        psVersion            = $PSVersionTable.PSVersion.ToString()
        os                   = ''
        adapters             = @()
        defaultRoutes        = @()
        activeRoute          = $null
        defaultRouteInterface = $null
        defaultRouteIsVpn    = $false
        activeAdapterName    = $null
        activeGateway        = $null
        activeDns            = @()
        activeDhcp           = $null
        activeLinkSpeed      = $null
        upVpnAdapters        = @()
        vpnDetected          = $false
        gateway              = $null
        dnsServers           = @()
        proxy                = [ordered]@{
            systemProxyEnabled = $false
            proxyServer        = ''
            pacUrl             = ''
            envProxy           = @()
            winhttpProxy       = ''
            listeningPorts     = @()
            effectiveProxy     = ''
            anyActive          = $false
        }
        tunnelActive         = $false
    }

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $snap.os = ("{0} (build {1})" -f $os.Caption, $os.BuildNumber)
    } catch {
        $snap.os = [string][Environment]::OSVersion.VersionString
    }

    # --- System proxy (registry) ---
    $regProxyEnable = 0
    $regProxyServer = ''
    $regAutoConfig = ''
    try {
        $inet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        if ($null -ne $inet) {
            if ($null -ne $inet.ProxyEnable) { $regProxyEnable = [int]$inet.ProxyEnable }
            if ($null -ne $inet.ProxyServer) { $regProxyServer = [string]$inet.ProxyServer }
            if ($null -ne $inet.AutoConfigURL) { $regAutoConfig = [string]$inet.AutoConfigURL }
        }
    } catch { }
    $snap.proxy.systemProxyEnabled = ($regProxyEnable -eq 1)
    $snap.proxy.proxyServer = $regProxyServer
    $snap.proxy.pacUrl = $regAutoConfig

    # --- Environment variable proxy ---
    $envProxy = New-Object 'System.Collections.Generic.List[string]'
    foreach ($n in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')) {
        $v = [Environment]::GetEnvironmentVariable($n)
        if (-not [string]::IsNullOrWhiteSpace($v)) { $envProxy.Add(("{0}={1}" -f $n, $v)) }
    }
    $snap.proxy.envProxy = @($envProxy)

    # --- WinHTTP proxy ---
    $winhttpServer = ''
    try {
        $wh = Invoke-ProcessCapture -FilePath 'netsh.exe' -ArgumentList @('winhttp', 'show', 'proxy') -TimeoutMs 8000
        if ($wh.ExitCode -eq 0 -and $wh.StdOut) {
            if ($wh.StdOut -notmatch '(?i)Direct access|no proxy server') {
                $m = [regex]::Match($wh.StdOut, '(?i)Proxy Server\(s\)\s*:\s*(\S+)')
                if ($m.Success) { $winhttpServer = $m.Groups[1].Value }
                else {
                    $m2 = [regex]::Match($wh.StdOut, '\b(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}|[A-Za-z0-9\.\-]+:\d{1,5})\b')
                    if ($m2.Success) { $winhttpServer = $m2.Groups[1].Value }
                }
            }
        }
    } catch { }
    $snap.proxy.winhttpProxy = $winhttpServer

    # --- Local proxy ports in Listen state ---
    $listeners = New-Object 'System.Collections.Generic.List[object]'
    try {
        $ports = @(1080, 1081, 1083, 1087, 2080, 2081, 2090, 3128, 7890, 7891, 7892, 7893, 8080, 8081, 8086, 8087, 8118, 8888, 8889, 9050, 9051, 10808, 10809, 10810, 10853, 12333, 12334, 20170, 20171, 20172)
        $procNames = @{}
        foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) {
            $lp = [int]$c.LocalPort
            if ($ports -contains $lp) {
                $procId = [int]$c.OwningProcess
                if (-not $procNames.ContainsKey($procId)) {
                    $pname = ''
                    try { $pname = [string](Get-Process -Id $procId -ErrorAction SilentlyContinue).ProcessName } catch { }
                    $procNames[$procId] = $pname
                }
                $listeners.Add([pscustomobject][ordered]@{
                    port    = $lp
                    process = [string]$procNames[$procId]
                    address = [string]$c.LocalAddress
                })
            }
        }
    } catch { }
    $snap.proxy.listeningPorts = @($listeners | Sort-Object port -Unique)
    # Local ports that appear directly in system proxy/WinHTTP settings are checked too
    try {
        $candidates = New-Object 'System.Collections.Generic.List[int]'
        foreach ($src in @($regProxyServer, $winhttpServer)) {
            if ([string]::IsNullOrEmpty($src)) { continue }
            foreach ($m in [regex]::Matches([string]$src, '(?i)(?:127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})')) {
                $candidates.Add([int]$m.Groups[1].Value)
            }
        }
        $knownPorts = @($snap.proxy.listeningPorts | ForEach-Object { [int]$_.port })
        $extraListeners = New-Object 'System.Collections.Generic.List[object]'
        foreach ($candPort in @($candidates | Select-Object -Unique)) {
            if ($knownPorts -contains $candPort) { continue }
            try {
                foreach ($c in @(Get-NetTCPConnection -State Listen -LocalPort $candPort -ErrorAction SilentlyContinue)) {
                    $pname = ''
                    try { $pname = [string](Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName } catch { }
                    $extraListeners.Add([pscustomobject][ordered]@{ port = $candPort; process = $pname; address = [string]$c.LocalAddress })
                }
            } catch { }
        }
        if ($extraListeners.Count -gt 0) {
            $merged = @($snap.proxy.listeningPorts) + @($extraListeners.ToArray())
            $snap.proxy.listeningPorts = @($merged | Sort-Object port -Unique)
        }
    } catch { }
    $snap.proxy.anyActive = ([bool]$snap.proxy.systemProxyEnabled -or -not [string]::IsNullOrEmpty($regAutoConfig) -or $envProxy.Count -gt 0 -or -not [string]::IsNullOrEmpty($winhttpServer))

    # --- Effective proxy for curl tests: if the system proxy is enabled and alive and no environment proxy is set, use it ---
    $effectiveProxy = ''
    if ($snap.proxy.systemProxyEnabled -and -not [string]::IsNullOrEmpty($regProxyServer) -and $envProxy.Count -eq 0) {
        $firstServer = (@($regProxyServer -split ';') | Where-Object { $_ -match '\S' } | Select-Object -First 1)
        if ($firstServer) {
            $firstServer = ([string]$firstServer).Trim()
            if ($firstServer -match '(?i)^(https?|socks5h?|socks4a?)=(.+)$') {
                $scheme = $Matches[1].ToLowerInvariant()
                $firstServer = $scheme + '://' + $Matches[2]
            } elseif ($firstServer -notmatch '://') {
                $firstServer = 'http://' + $firstServer
            }
            $port = 0
            if ($firstServer -match '(?i)^[a-z0-9]+://(?:\[[^\]]+\]|[^:/\s]+):(\d{1,5})') { $port = [int]$Matches[1] }
            elseif ($firstServer -match '(?i)^https://') { $port = 443 }
            elseif ($firstServer -match '(?i)^http://') { $port = 80 }
            $isLocal = ($firstServer -match '(?i)//(127\.0\.0\.1|localhost|\[::1\])(:|/|$)')
            $alive = $true
            if ($isLocal -and $port -gt 0) {
                $alive = $false
                foreach ($lp in @($snap.proxy.listeningPorts)) { if ([int]$lp.port -eq $port) { $alive = $true; break } }
            }
            if ($alive) { $effectiveProxy = $firstServer }
        }
    }
    $snap.proxy.effectiveProxy = $effectiveProxy
    $script:EffectiveProxy = $effectiveProxy

    # --- Adapters, routes and DNS ---
    if ($script:NetCmdlets) {
        $metricByIndex = @{}
        $dhcpByIndex = @{}
        try {
            foreach ($ipif in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
                $idx = [int]$ipif.ifIndex
                $metricByIndex[$idx] = [int]$ipif.InterfaceMetric
                $dhcpByIndex[$idx] = [string]$ipif.Dhcp
            }
        } catch { }

        $dns4ByIndex = @{}
        $dns6ByIndex = @{}
        try {
            foreach ($d in @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue)) {
                $idx = [int]$d.InterfaceIndex
                if ([int]$d.AddressFamily -eq 2) {
                    if (-not $dns4ByIndex.ContainsKey($idx)) { $dns4ByIndex[$idx] = New-Object 'System.Collections.Generic.List[string]' }
                    foreach ($s in @($d.ServerAddresses)) { if ($s) { $dns4ByIndex[$idx].Add([string]$s) } }
                } elseif ([int]$d.AddressFamily -eq 23) {
                    if (-not $dns6ByIndex.ContainsKey($idx)) { $dns6ByIndex[$idx] = New-Object 'System.Collections.Generic.List[string]' }
                    foreach ($s in @($d.ServerAddresses)) { if ($s) { $dns6ByIndex[$idx].Add([string]$s) } }
                }
            }
        } catch { }

        $routeRows = New-Object 'System.Collections.Generic.List[object]'
        try {
            foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
                $idx = [int]$r.ifIndex
                $im = 0
                if ($metricByIndex.ContainsKey($idx)) { $im = [int]$metricByIndex[$idx] }
                $routeRows.Add([pscustomobject][ordered]@{
                    interfaceIndex  = $idx
                    interfaceAlias  = [string]$r.InterfaceAlias
                    nextHop         = [string]$r.NextHop
                    routeMetric     = [int]$r.RouteMetric
                    interfaceMetric = $im
                    totalMetric     = ([int]$r.RouteMetric + $im)
                    policyStore     = [string]$r.PolicyStore
                })
            }
        } catch { }
        $sortedRoutes = @($routeRows | Sort-Object -Property totalMetric, routeMetric, interfaceMetric)
        $snap.defaultRoutes = @($sortedRoutes)
        $activeRoute = $null
        if ($sortedRoutes.Count -gt 0) { $activeRoute = $sortedRoutes[0] }
        if ($null -ne $activeRoute) {
            $snap.activeRoute = $activeRoute
            $snap.defaultRouteInterface = $activeRoute.interfaceAlias
            $snap.gateway = $activeRoute.nextHop
        }

        $adapterRows = New-Object 'System.Collections.Generic.List[object]'
        try {
            foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
                $idx = [int]$a.ifIndex
                $name = [string]$a.Name
                $desc = [string]$a.InterfaceDescription
                $status = [string]$a.Status
                $fullText = $name + ' ' + $desc
                $isVpn = [bool]($fullText -match $script:VpnAdapterPattern)
                $isVirtual = [bool]($fullText -match $script:VirtualAdapterPattern)

                $v4 = New-Object 'System.Collections.Generic.List[string]'
                try {
                    foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
                        if ([string]$ip.IPAddress -notmatch '^169\.254\.') { $v4.Add([string]$ip.IPAddress) }
                    }
                } catch { }
                $v6 = New-Object 'System.Collections.Generic.List[string]'
                try {
                    foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue)) {
                        if ([string]$ip.IPAddress -notmatch '^(fe80|::1)' -and [string]$ip.AddressState -eq 'Preferred') { $v6.Add([string]$ip.IPAddress) }
                    }
                } catch { }

                $d4 = @(); $d6 = @()
                if ($dns4ByIndex.ContainsKey($idx)) { $d4 = @($dns4ByIndex[$idx]) }
                if ($dns6ByIndex.ContainsKey($idx)) { $d6 = @($dns6ByIndex[$idx]) }
                $dhcp = 'Unknown'
                if ($dhcpByIndex.ContainsKey($idx)) { $dhcp = [string]$dhcpByIndex[$idx] }
                $gws = @()
                foreach ($rr in $sortedRoutes) { if ($rr.interfaceIndex -eq $idx) { $gws += $rr.nextHop } }

                $adapterRows.Add([pscustomobject][ordered]@{
                    name          = $name
                    description   = $desc
                    status        = $status
                    ifIndex       = $idx
                    linkSpeed     = [string]$a.LinkSpeed
                    mac           = [string]$a.MacAddress
                    isVpn         = $isVpn
                    isVirtual     = $isVirtual
                    ipv4          = @($v4)
                    ipv6          = @($v6)
                    gateway       = @($gws | Select-Object -Unique)
                    dnsServers    = @($d4)
                    dnsServersV6  = @($d6)
                    dhcp          = $dhcp
                })
            }
        } catch { }
        $sortedAdapters = @($adapterRows | Sort-Object -Property @{ Expression = { if ($_.status -eq 'Up') { 0 } else { 1 } } }, @{ Expression = { $_.isVpn } }, name)
        $snap.adapters = @($sortedAdapters)

        $upVpn = New-Object 'System.Collections.Generic.List[string]'
        foreach ($ad in $sortedAdapters) { if ($ad.isVpn -and $ad.status -eq 'Up') { $upVpn.Add($ad.name) } }
        $snap.upVpnAdapters = @($upVpn)
        $snap.vpnDetected = ($upVpn.Count -gt 0)

        if ($null -ne $activeRoute) {
            $routeAdapter = $null
            foreach ($ad in $sortedAdapters) { if ($ad.ifIndex -eq $activeRoute.interfaceIndex) { $routeAdapter = $ad; break } }
            if ($null -ne $routeAdapter) {
                $snap.defaultRouteIsVpn = [bool]$routeAdapter.isVpn
                if ($routeAdapter.isVpn) { $snap.vpnDetected = $true }
                $snap.activeAdapterName = $routeAdapter.name
                $snap.activeDns = @($routeAdapter.dnsServers)
                $snap.activeDhcp = $routeAdapter.dhcp
                $snap.activeLinkSpeed = $routeAdapter.linkSpeed
                if (-not $snap.gateway -and $routeAdapter.gateway.Count -gt 0) { $snap.gateway = $routeAdapter.gateway[0] }
            }
        }
        if (-not $snap.activeAdapterName) {
            foreach ($ad in $sortedAdapters) {
                if ($ad.status -eq 'Up' -and -not $ad.isVirtual -and $ad.ipv4.Count -gt 0) {
                    $snap.activeAdapterName = $ad.name
                    $snap.activeDns = @($ad.dnsServers)
                    $snap.activeDhcp = $ad.dhcp
                    $snap.activeLinkSpeed = $ad.linkSpeed
                    if (-not $snap.gateway -and $ad.gateway.Count -gt 0) { $snap.gateway = $ad.gateway[0] }
                    break
                }
            }
        }

        $dnsAll = New-Object 'System.Collections.Generic.List[object]'
        foreach ($ad in $sortedAdapters) {
            if ($ad.status -ne 'Up') { continue }
            foreach ($s in @($ad.dnsServers)) {
                if ($s) { $dnsAll.Add([pscustomobject][ordered]@{ adapter = $ad.name; server = [string]$s; family = 'IPv4' }) }
            }
            foreach ($s in @($ad.dnsServersV6)) {
                if ($s) { $dnsAll.Add([pscustomobject][ordered]@{ adapter = $ad.name; server = [string]$s; family = 'IPv6' }) }
            }
        }
        $snap.dnsServers = $dnsAll.ToArray()
    }

    $snap.tunnelActive = ([bool]$snap.vpnDetected -or [bool]$snap.proxy.anyActive)
    return $snap
}

function Get-TunnelSummary {
    param($Snapshot)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    if ($Snapshot.vpnDetected) {
        if ($Snapshot.upVpnAdapters.Count -gt 0) { $parts.Add(("Active VPN adapter: " + (@($Snapshot.upVpnAdapters) -join ', '))) }
        if ($Snapshot.defaultRouteIsVpn) { $parts.Add("Default route goes through a VPN adapter") }
    }
    if ($Snapshot.proxy.systemProxyEnabled -and $Snapshot.proxy.proxyServer) { $parts.Add(("System proxy enabled: " + $Snapshot.proxy.proxyServer)) }
    if ($Snapshot.proxy.pacUrl) { $parts.Add(("PAC enabled: " + $Snapshot.proxy.pacUrl)) }
    if (@($Snapshot.proxy.envProxy).Count -gt 0) { $parts.Add(("Environment proxy: " + (@($Snapshot.proxy.envProxy) -join ' , '))) }
    if ($Snapshot.proxy.winhttpProxy) { $parts.Add(("WinHTTP proxy: " + $Snapshot.proxy.winhttpProxy)) }
    if ($parts.Count -eq 0) { return 'Direct connection (no active VPN or proxy)' }
    return (@($parts) -join ' | ')
}

function Show-NetworkSnapshot {
    param($Snapshot, [switch]$Detailed)

    Write-SubSection 'System and network information'
    Write-Info ("OS : " + $Snapshot.os + "  |  PowerShell " + $Snapshot.psVersion + "  |  Admin: " + $(if ($Snapshot.admin) { 'yes' } else { 'no' }))
    Write-Info ("Active adapter : " + $(if ($Snapshot.activeAdapterName) { $Snapshot.activeAdapterName } else { 'unknown' }) + "  |  Gateway: " + $(if ($Snapshot.gateway) { $Snapshot.gateway } else { 'unknown' }) + "  |  DHCP: " + $(if ($Snapshot.activeDhcp) { $Snapshot.activeDhcp } else { 'unknown' }))

    $dnsText = 'none'
    if (@($Snapshot.activeDns).Count -gt 0) { $dnsText = (@($Snapshot.activeDns) -join ', ') }
    Write-Info ("Active adapter DNS : " + $dnsText)

    $vpnText = 'no'
    if ($Snapshot.vpnDetected) { $vpnText = 'yes' }
    $proxyText = 'no'
    if ($Snapshot.proxy.anyActive) { $proxyText = 'yes' }
    Write-Info ("VPN/Tunnel detected : " + $vpnText + "  |  Proxy active: " + $proxyText)
    Write-Info ("Egress path : " + (Get-TunnelSummary -Snapshot $Snapshot))
    if ($Snapshot.proxy.effectiveProxy) {
        Write-Info ("HTTP/HTTPS tests go through the system proxy : " + $Snapshot.proxy.effectiveProxy)
    } elseif (@($Snapshot.proxy.envProxy).Count -gt 0) {
        Write-Info 'HTTP/HTTPS tests use the proxy defined in environment variables.'
    } elseif ($Snapshot.proxy.systemProxyEnabled) {
        Write-Info 'System proxy is enabled but its port is not listening; tests run directly (the browser may have no internet).'
    }
    if ($Snapshot.proxy.pacUrl) { Write-Info 'Note: a PAC script is active; curl tests do not follow PAC and may take a different path than the browser.' }

    if ($Snapshot.proxy.proxyServer -or $Snapshot.proxy.pacUrl) {
        Write-Info ("Proxy registry : ProxyEnable=" + [int]$Snapshot.proxy.systemProxyEnabled + " , ProxyServer=" + $(if ($Snapshot.proxy.proxyServer) { $Snapshot.proxy.proxyServer } else { '-' }) + " , AutoConfigURL=" + $(if ($Snapshot.proxy.pacUrl) { $Snapshot.proxy.pacUrl } else { '-' }))
    }
    if ($Snapshot.proxy.winhttpProxy) { Write-Info ("WinHTTP Proxy : " + $Snapshot.proxy.winhttpProxy) }
    if (@($Snapshot.proxy.listeningPorts).Count -gt 0) {
        $lp = @($Snapshot.proxy.listeningPorts | ForEach-Object { "{0}:{1}({2})" -f $_.address, $_.port, $_.process })
        Write-Info ("Local ports in Listen state : " + ($lp -join ' , '))
    }
    if ($Snapshot.upVpnAdapters.Count -gt 0) {
        Write-Info ("VPN adapters in Up state : " + (@($Snapshot.upVpnAdapters) -join ' , '))
    }

    Write-Line ''
    Write-Line ("  {0,-30} {1,-13} {2,-10} {3,-22} {4}" -f 'Adapter', 'Status', 'Type', 'IPv4', 'Gateway / DNS') 'DarkGray'
    Write-Line ("  " + ('-' * 100)) 'DarkGray'
    foreach ($ad in @($Snapshot.adapters)) {
        $kind = 'physical'
        if ($ad.isVpn) { $kind = 'VPN' } elseif ($ad.isVirtual) { $kind = 'virtual' }
        $ip4 = '-'
        if (@($ad.ipv4).Count -gt 0) { $ip4 = (@($ad.ipv4) -join ',') }
        $tail = ''
        if (@($ad.gateway).Count -gt 0) { $tail += "GW " + (@($ad.gateway) -join ',') }
        if (@($ad.dnsServers).Count -gt 0) { $d = @($ad.dnsServers) -join ','; if ($tail) { $tail += ' | ' }; $tail += ("DNS " + $d) }
        $color = 'Gray'
        if ($ad.status -eq 'Up' -and $ad.isVpn) { $color = 'Yellow' }
        elseif ($ad.status -eq 'Up') { $color = 'White' }
        $nameShown = $ad.name
        if ($nameShown.Length -gt 28) { $nameShown = $nameShown.Substring(0, 25) + '...' }
        Write-Line ("  {0,-30} {1,-13} {2,-10} {3,-22} {4}" -f $nameShown, $ad.status, $kind, $ip4, $tail) $color
        if ($Detailed -and $ad.isVpn) { Write-Line ("      desc: " + $ad.description) 'DarkGray' }
    }
    if (@($Snapshot.adapters).Count -eq 0) { Write-Info 'No network adapters were returned by Get-NetAdapter.' }
}

# ---------------------------------------------------------------------------
#  Connectivity tests: Ping, DNS, Captive Portal
# ---------------------------------------------------------------------------
function Test-PingTarget {
    param([string]$Target, [string]$Role, [int]$Count = 3, [int]$TimeoutMs = 1500)
    $res = [ordered]@{
        target       = $Target
        role         = $Role
        sent         = 0
        received     = 0
        lossPercent  = 100
        minMs        = $null
        avgMs        = $null
        maxMs        = $null
        error        = ''
    }
    if ([string]::IsNullOrWhiteSpace($Target)) { $res.error = 'no target'; return $res }
    $times = New-Object 'System.Collections.Generic.List[double]'
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        for ($i = 0; $i -lt $Count; $i++) {
            $res.sent++
            try {
                $reply = $ping.Send($Target, $TimeoutMs)
                if ($null -ne $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $res.received++
                    $times.Add([double]$reply.RoundtripTime)
                }
            } catch {
                if (-not $res.error) { $res.error = [string]$_.Exception.Message }
            }
        }
        try { $ping.Dispose() } catch { }
    } catch {
        $res.error = [string]$_.Exception.Message
    }
    if ($res.sent -gt 0) { $res.lossPercent = [Math]::Round((($res.sent - $res.received) * 100.0 / $res.sent), 0) }
    if ($times.Count -gt 0) {
        $res.minMs = [Math]::Round(($times | Measure-Object -Minimum).Minimum, 1)
        $res.avgMs = [Math]::Round(($times | Measure-Object -Average).Average, 1)
        $res.maxMs = [Math]::Round(($times | Measure-Object -Maximum).Maximum, 1)
    }
    return $res
}

function Get-PingTests {
    param($Gateway)
    $targets = New-Object 'System.Collections.Generic.List[object]'
    if (-not [string]::IsNullOrWhiteSpace([string]$Gateway)) {
        $targets.Add([pscustomobject]@{ target = [string]$Gateway; role = 'gateway'; label = 'Gateway' })
    }
    $targets.Add([pscustomobject]@{ target = '1.1.1.1'; role = 'internet'; label = 'Cloudflare 1.1.1.1' })
    $targets.Add([pscustomobject]@{ target = '8.8.8.8'; role = 'internet'; label = 'Google 8.8.8.8' })
    $targets.Add([pscustomobject]@{ target = '9.9.9.9'; role = 'internet'; label = 'Quad9 9.9.9.9' })
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($t in $targets) {
        $r = Test-PingTarget -Target $t.target -Role $t.role -Count 3 -TimeoutMs 1500
        $out.Add($r)
    }
    return $out.ToArray()
}

function Show-PingTests {
    param($PingTests)
    Write-SubSection 'Ping test (ICMP)'
    foreach ($p in @($PingTests)) {
        $name = $p.role
        foreach ($t in @('gateway', 'internet')) { }
        if ($p.target -eq '1.1.1.1') { $name = 'Cloudflare' }
        elseif ($p.target -eq '8.8.8.8') { $name = 'Google DNS' }
        elseif ($p.target -eq '9.9.9.9') { $name = 'Quad9' }
        if ($p.received -gt 0) {
            $line = "Ping {0} ({1}) : {2}/{3} replies | loss {4}% | min/avg/max = {5}/{6}/{7} ms" -f $name, $p.target, $p.received, $p.sent, $p.lossPercent, (Format-Num $p.minMs '0.0'), (Format-Num $p.avgMs '0.0'), (Format-Num $p.maxMs '0.0')
            if ($p.lossPercent -ge 50) { Write-Warn $line } else { Write-Ok $line }
        } else {
            $extra = ''
            if ($p.error) { $extra = " (" + $p.error + ")" }
            Write-Warn ("Ping {0} ({1}) : no reply{2}" -f $name, $p.target, $extra)
        }
    }
    Write-Info 'Note: some servers/firewalls do not answer ICMP; a failed ping alone does not mean the internet is down.'
}

function Test-DnsResolution {
    param([string[]]$Domains)
    if (-not $Domains -or $Domains.Count -eq 0) {
        $Domains = @('www.google.com', 'cloudflare.com', 'github.com', 'chatgpt.com', 'claude.ai')
    }
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($d in $Domains) {
        $row = [ordered]@{
            domain    = $d
            ok        = $false
            ips       = @()
            elapsedMs = $null
            error     = ''
        }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            if ($script:ResolveDnsCmdlet) {
                $records = @(Resolve-DnsName -Name $d -Type A -DnsOnly -QuickTimeout -ErrorAction Stop)
                $ips = @()
                foreach ($rec in $records) {
                    if ($rec.QueryType -eq 'A' -and $rec.IPAddress) { $ips += [string]$rec.IPAddress }
                    elseif ($rec.Type -eq 'A' -and $rec.IPAddress) { $ips += [string]$rec.IPAddress }
                }
                $row.ips = @($ips | Select-Object -Unique)
                $row.ok = ($row.ips.Count -gt 0)
                if (-not $row.ok) { $row.error = 'no A record' }
            } else {
                $addrs = @([System.Net.Dns]::GetHostAddresses($d) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { $_.IPAddressToString })
                $row.ips = @($addrs | Select-Object -Unique)
                $row.ok = ($row.ips.Count -gt 0)
                if (-not $row.ok) { $row.error = 'no A record' }
            }
        } catch {
            $msg = [string]$_.Exception.Message
            if ($msg.Length -gt 140) { $msg = $msg.Substring(0, 140) + '...' }
            $row.error = $msg
        }
        $sw.Stop()
        $row.elapsedMs = [Math]::Round($sw.Elapsed.TotalMilliseconds, 0)
        $out.Add($row)
    }
    return $out.ToArray()
}

function Show-DnsResolution {
    param($DnsTests)
    Write-SubSection 'DNS test (domain name resolution)'
    foreach ($t in @($DnsTests)) {
        if ($t.ok) {
            Write-Ok ("{0} => {1}  ({2} ms)" -f $t.domain, (@($t.ips) -join ', '), $t.elapsedMs)
        } else {
            Write-Fail ("{0} => failed ({1} ms) {2}" -f $t.domain, $t.elapsedMs, $t.error)
        }
    }
}

function Test-CaptivePortal {
    $res = [ordered]@{
        status       = 'unknown'
        portalSuspect = $false
        httpCode     = 0
        effectiveUrl = ''
        elapsedMs    = $null
        bodyPreview  = ''
        error        = ''
    }
    if (-not $script:CurlExe) { $res.error = 'curl.exe not found'; return $res }
    $bodyFile = Join-Path $script:TempDir ("portal-{0}.txt" -f [guid]::NewGuid().ToString('N'))
    $url = 'http://www.msftconnecttest.com/connecttest.txt'
    $r = Invoke-Curl -Arguments @('-sS', '-L', '--max-time', '7', '--connect-timeout', '4', '-A', $script:UserAgent, '-o', $bodyFile, '-w', '%{http_code}|%{url_effective}|%{time_total}', $url) -TimeoutMs 12000 -Direct
    $parts = ([string]$r.StdOut).Trim().Split('|')
    $code = 0
    if ($parts.Count -ge 1) { [void][int]::TryParse($parts[0], [ref]$code) }
    $res.httpCode = $code
    if ($parts.Count -ge 2) { $res.effectiveUrl = $parts[1] }
    if ($parts.Count -ge 3) { try { $res.elapsedMs = [Math]::Round(([double]::Parse($parts[2], $script:Inv)) * 1000, 0) } catch { } }
    $body = ''
    try { if (Test-Path -LiteralPath $bodyFile) { $body = [System.IO.File]::ReadAllText($bodyFile) } } catch { }
    $res.bodyPreview = $body.Trim()
    if ($res.bodyPreview.Length -gt 120) { $res.bodyPreview = $res.bodyPreview.Substring(0, 120) } elseif ($res.bodyPreview.Length -gt 0 -and $res.bodyPreview.Length -le 120) { }
    if ($code -eq 0) {
        $res.status = 'unknown'
        $res.error = Get-CurlErrorText -ExitCode $r.ExitCode
    } elseif ($code -eq 200 -and $body -match 'Microsoft Connect Test' -and $res.effectiveUrl -match 'msftconnecttest\.com/connecttest\.txt') {
        $res.status = 'ok'
    } else {
        $res.status = 'portal-suspected'
        $res.portalSuspect = $true
    }
    return [pscustomobject]$res
}

function Show-CaptivePortal {
    param($Portal)
    Write-SubSection 'Captive Portal check (Wi-Fi / hotel login page, etc.)'
    if ($Portal.status -eq 'ok') { Write-Ok 'Internet is open; the official Microsoft test response was received unmodified.' }
    elseif ($Portal.status -eq 'portal-suspected') {
        Write-Warn ("Captive Portal suspected. HTTP {0} | final destination: {1}" -f $Portal.httpCode, $Portal.effectiveUrl)
        if ($Portal.bodyPreview) { Write-Info ("Response received: " + $Portal.bodyPreview) }
        Write-Info 'Open a browser and complete the network login page (hotel/university/...).'
    } else {
        Write-Info ("Captive Portal test was inconclusive ({0})." -f $(if ($Portal.error) { $Portal.error } else { 'no response' }))
    }
}
# ---------------------------------------------------------------------------
#  Egress IP, geolocation and VPN/datacenter indicators
# ---------------------------------------------------------------------------
function Format-BoolFa {
    param($Value)
    if ($Value) { return 'yes' }
    return 'no'
}

function Test-IpAddress {
    param([string]$Ip, [ValidateSet('any', 'v4', 'v6')][string]$Family = 'any')
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip.Trim(), [ref]$addr)) { return $false }
    if ($Family -eq 'v4') { return ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) }
    if ($Family -eq 'v6') { return ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) }
    return $true
}

function Test-IPv4 { param([string]$Ip) return (Test-IpAddress -Ip $Ip -Family 'v4') }
function Test-IPv6 { param([string]$Ip) return (Test-IpAddress -Ip $Ip -Family 'v6') }

function Get-JsonFromUrl {
    param([string]$Url, [int]$MaxTime = 0)
    if ($MaxTime -le 0) { $MaxTime = [Math]::Max(4, [Math]::Min(30, [int]$script:RequestTimeout)) }
    $r = Invoke-Curl -Arguments @('-sS', '-L', '--compressed', '--max-time', [string]$MaxTime, '--connect-timeout', '4', '-A', $script:UserAgent, '-H', 'Accept: application/json', $Url) -TimeoutMs (($MaxTime + 4) * 1000)
    if ($r.ExitCode -ne 0) {
        return [pscustomobject]@{ ok = $false; data = $null; error = (Get-CurlErrorText -ExitCode $r.ExitCode); raw = '' }
    }
    $raw = [string]$r.StdOut
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return [pscustomobject]@{ ok = $false; data = $null; error = 'empty response'; raw = $raw }
    }
    try {
        $data = $raw | ConvertFrom-Json -ErrorAction Stop
        return [pscustomobject]@{ ok = $true; data = $data; error = ''; raw = $raw }
    } catch {
        return [pscustomobject]@{ ok = $false; data = $null; error = 'invalid JSON'; raw = $raw }
    }
}

function Get-CloudflareTrace {
    param([ValidateSet('auto', 'v4', 'v6')][string]$Family = 'auto')
    $res = [ordered]@{ ok = $false; ip = ''; loc = ''; colo = ''; warp = ''; http = ''; tls = ''; exitCode = 0; error = '' }
    $cargs = @('-sS', '--max-time', '7', '--connect-timeout', '4', '-A', $script:UserAgent)
    if ($Family -eq 'v4') { $cargs += '-4' }
    elseif ($Family -eq 'v6') { $cargs += '-6' }
    $cargs += 'https://www.cloudflare.com/cdn-cgi/trace'
    # IPv6 checks must run directly without an HTTP proxy so the real IPv6 path of the system is measured
    $directCheck = ($Family -eq 'v6')
    $r = Invoke-Curl -Arguments $cargs -TimeoutMs 12000 -Direct:$directCheck
    $res.exitCode = $r.ExitCode
    if ($r.ExitCode -ne 0) { $res.error = Get-CurlErrorText -ExitCode $r.ExitCode; return [pscustomobject]$res }
    $h = @{}
    foreach ($line in (@([string]$r.StdOut) -split "`r?`n")) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $h[$line.Substring(0, $i).Trim()] = $line.Substring($i + 1).Trim() }
    }
    if (-not $h.ContainsKey('ip')) { $res.error = 'no ip field'; return [pscustomobject]$res }
    $res.ok = $true
    $res.ip = [string]$h['ip']
    $res.loc = [string]$h['loc']
    $res.colo = [string]$h['colo']
    $res.warp = [string]$h['warp']
    $res.http = [string]$h['http']
    $res.tls = [string]$h['tls']
    return [pscustomobject]$res
}

function Get-EgressGeo {
    $result = [ordered]@{
        ok             = $false
        ip             = ''
        countryCode    = ''
        country        = ''
        city           = ''
        region         = ''
        isp            = ''
        org            = ''
        asn            = ''
        asnName        = ''
        timezone       = ''
        connectionType = ''
        ipType         = 'unknown'
        isDatacenter   = $false
        isVpn          = $false
        isProxy        = $false
        isTor          = $false
        isAbuser       = $false
        consistent     = $false
        ipMismatch     = $false
        cloudflare     = $null
        sources        = @()
        errors         = @()
        retrievedAt    = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    }
    $sources = New-Object 'System.Collections.Generic.List[object]'
    $errors = New-Object 'System.Collections.Generic.List[string]'

    # 1) ipwho.is
    $r = Get-JsonFromUrl -Url 'https://ipwho.is/'
    if ($r.ok -and (Test-JsonTrue $r.data 'success')) {
        $ip = [string](Get-Prop $r.data 'ip' '')
        if (Test-IPv4 $ip) {
            $ctype = [string](Get-Prop $r.data 'connection.type' '')
            $sources.Add([pscustomobject][ordered]@{
                provider = 'ipwho.is'; ip = $ip; countryCode = ([string](Get-Prop $r.data 'country_code' '')).ToUpperInvariant(); country = [string](Get-Prop $r.data 'country' '')
                city = [string](Get-Prop $r.data 'city' ''); region = [string](Get-Prop $r.data 'region' '')
                isp = [string](Get-Prop $r.data 'connection.isp' ''); org = [string](Get-Prop $r.data 'connection.org' '')
                asn = [string](Get-Prop $r.data 'connection.asn' ''); asnName = [string](Get-Prop $r.data 'connection.domain' '')
                timezone = [string](Get-Prop $r.data 'timezone.id' ''); connectionType = $ctype
                datacenter = [bool]($ctype -match '(?i)hosting|datacenter'); vpn = $false; proxy = $false; tor = $false; abuser = $false
            })
        } else { $errors.Add('ipwho.is: invalid IP') }
    } else {
        if ($r.error) { $errors.Add('ipwho.is: ' + $r.error) }
        else { $errors.Add('ipwho.is: ' + [string](Get-Prop $r.data 'message' 'failed')) }
    }

    # 2) api.ipapi.is  (includes VPN/Proxy/Tor/Datacenter flags)
    $r = Get-JsonFromUrl -Url 'https://api.ipapi.is/'
    if ($r.ok) {
        $d = $r.data
        $ip = [string](Get-Prop $d 'ip' '')
        if (Test-IPv4 $ip) {
            $asnType = [string](Get-Prop $d 'asn.type' '')
            $connType = [string](Get-Prop $d 'company.type' '')
            $sources.Add([pscustomobject][ordered]@{
                provider = 'api.ipapi.is'; ip = $ip; countryCode = ([string](Get-Prop $d 'location.country_code' '')).ToUpperInvariant(); country = ''
                city = [string](Get-Prop $d 'location.city' ''); region = [string](Get-Prop $d 'location.state' '')
                isp = [string](Get-Prop $d 'asn.org' ''); org = [string](Get-Prop $d 'company.name' '')
                asn = [string](Get-Prop $d 'asn.asn' ''); asnName = ''
                timezone = [string](Get-Prop $d 'location.timezone' ''); connectionType = $asnType
                datacenter = ((Test-JsonTrue $d 'is_datacenter') -or ($asnType -match '(?i)hosting|datacenter') -or ($connType -match '(?i)hosting|datacenter'))
                vpn = (Test-JsonTrue $d 'is_vpn'); proxy = (Test-JsonTrue $d 'is_proxy'); tor = (Test-JsonTrue $d 'is_tor'); abuser = (Test-JsonTrue $d 'is_abuser')
            })
        } else { $errors.Add('api.ipapi.is: invalid IP') }
    } else { $errors.Add('api.ipapi.is: ' + $r.error) }

    # 3) ipregistry.co (trial key tryout)
    $r = Get-JsonFromUrl -Url 'https://ipregistry.co/?key=tryout'
    if ($r.ok) {
        $d = $r.data
        $ip = [string](Get-Prop $d 'ip' '')
        if (Test-IPv4 $ip) {
            $connType = [string](Get-Prop $d 'connection.type' '')
            $asnVal = Get-Prop $d 'connection.asn' ''
            $sources.Add([pscustomobject][ordered]@{
                provider = 'ipregistry.co'; ip = $ip; countryCode = ([string](Get-Prop $d 'location.country.code' '')).ToUpperInvariant(); country = [string](Get-Prop $d 'location.country.name' '')
                city = [string](Get-Prop $d 'location.city' ''); region = [string](Get-Prop $d 'location.region.name' '')
                isp = [string](Get-Prop $d 'connection.isp' ''); org = [string](Get-Prop $d 'connection.organization' '')
                asn = [string]$asnVal; asnName = [string](Get-Prop $d 'connection.domain' '')
                timezone = [string](Get-Prop $d 'location.time_zone.id' ''); connectionType = $connType
                datacenter = ((Test-JsonTrue $d 'security.is_datacenter') -or (Test-JsonTrue $d 'security.is_cloud_provider') -or ($connType -match '(?i)hosting'))
                vpn = (Test-JsonTrue $d 'security.is_vpn'); proxy = (Test-JsonTrue $d 'security.is_proxy'); tor = (Test-JsonTrue $d 'security.is_tor'); abuser = (Test-JsonTrue $d 'security.is_abuser')
            })
        } else { $errors.Add('ipregistry.co: invalid IP') }
    } else { $errors.Add('ipregistry.co: ' + $r.error) }

    # 4) api.ip.sb/geoip (geography only)
    $r = Get-JsonFromUrl -Url 'https://api.ip.sb/geoip'
    if ($r.ok) {
        $d = $r.data
        $ip = [string](Get-Prop $d 'ip' '')
        if (Test-IPv4 $ip) {
            $cc = [string](Get-Prop $d 'country_code' '')
            if (-not $cc) { $cc = [string](Get-Prop $d 'iso_code' '') }
            $asnVal = Get-Prop $d 'asn' ''
            $sources.Add([pscustomobject][ordered]@{
                provider = 'api.ip.sb'; ip = $ip; countryCode = $cc.ToUpperInvariant(); country = [string](Get-Prop $d 'country' '')
                city = [string](Get-Prop $d 'city' ''); region = [string](Get-Prop $d 'region' '')
                isp = [string](Get-Prop $d 'isp' ''); org = [string](Get-Prop $d 'organization' '')
                asn = [string]$asnVal; asnName = ''; timezone = [string](Get-Prop $d 'timezone' ''); connectionType = [string](Get-Prop $d 'asn_type' '')
                datacenter = [bool](([string](Get-Prop $d 'asn_type' '')) -match '(?i)hosting|datacenter' -or ([string](Get-Prop $d 'organization' '')) -match '(?i)hosting|datacenter|cloud')
                vpn = $false; proxy = $false; tor = $false; abuser = $false
            })
        } else { $errors.Add('api.ip.sb: invalid IP') }
    } else { $errors.Add('api.ip.sb: ' + $r.error) }

    # 5) ifconfig.co/json (geography only)
    $r = Get-JsonFromUrl -Url 'https://ifconfig.co/json'
    if ($r.ok) {
        $d = $r.data
        $ip = [string](Get-Prop $d 'ip' '')
        if (Test-IPv4 $ip) {
            $asnVal = Get-Prop $d 'asn' ''
            $sources.Add([pscustomobject][ordered]@{
                provider = 'ifconfig.co'; ip = $ip; countryCode = ([string](Get-Prop $d 'country_iso' '')).ToUpperInvariant(); country = [string](Get-Prop $d 'country' '')
                city = [string](Get-Prop $d 'city' ''); region = [string](Get-Prop $d 'region_name' '')
                isp = [string](Get-Prop $d 'asn_org' ''); org = ''; asn = [string]$asnVal; asnName = ''
                timezone = [string](Get-Prop $d 'time_zone' ''); connectionType = ''
                datacenter = [bool](([string](Get-Prop $d 'asn_org' '')) -match '(?i)hosting|datacenter|cloud')
                vpn = $false; proxy = $false; tor = $false; abuser = $false
            })
        } else { $errors.Add('ifconfig.co: invalid IP') }
    } else { $errors.Add('ifconfig.co: ' + $r.error) }

    # Cloudflare trace as an auxiliary reference (and WARP detection)
    $cf = Get-CloudflareTrace -Family 'auto'
    $result.cloudflare = $cf

    $result.sources = $sources.ToArray()
    $result.errors = @($errors)

    # --- Merge results ---
    $primary = $null
    foreach ($s in $sources) { if ($s.ip -and $s.countryCode) { $primary = $s; break } }
    if ($null -eq $primary -and $sources.Count -gt 0) { $primary = $sources[0] }

    if ($null -ne $primary) {
        $result.ok = $true
        $result.ip = $primary.ip
        $result.countryCode = ([string]$primary.countryCode).ToUpperInvariant()
        $result.country = $primary.country
        $result.city = $primary.city
        $result.region = $primary.region
        $result.isp = $primary.isp
        $result.org = $primary.org
        $result.asn = $primary.asn
        $result.asnName = $primary.asnName
        $result.timezone = $primary.timezone
        $result.connectionType = $primary.connectionType
        # Fill empty fields from other sources
        foreach ($s in $sources) {
            if (-not $result.country -and $s.country) { $result.country = $s.country }
            if (-not $result.city -and $s.city) { $result.city = $s.city }
            if (-not $result.region -and $s.region) { $result.region = $s.region }
            if (-not $result.isp -and $s.isp) { $result.isp = $s.isp }
            if (-not $result.org -and $s.org) { $result.org = $s.org }
            if (-not $result.asn -and $s.asn) { $result.asn = $s.asn }
            if (-not $result.asnName -and $s.asnName) { $result.asnName = $s.asnName }
            if (-not $result.timezone -and $s.timezone) { $result.timezone = $s.timezone }
            if (-not $result.countryCode -and $s.countryCode) { $result.countryCode = ([string]$s.countryCode).ToUpperInvariant() }
        }
    }

    $datacenter = $false; $vpn = $false; $proxy = $false; $tor = $false; $abuser = $false
    $hostingTextPattern = '(?i)hosting|datacenter|data\s*center|cloud|vps|digitalocean|hetzner|(^|\W)ovh|vultr|linode|amazon|\baws\b|google\s*cloud|microsoft\s*azure|oracle|contabo|m247|datacamp|cdn77|leaseweb|choopa|buyvm|frantech|fly\.io|akamai|fastly|cloudflare|scaleway|upcloud|packethub|hostinger|ionos|netcup|psychz|quadranet|colocrossing|interserver|hostwinds|kamatera|tzulo|sharktech|server\s*company|servers?\s*com|vpn|proxy|tor\s*exit'
    $vpnBrandPattern = '(?i)nordvpn|nord\s*vpn|expressvpn|express\s*vpn|mullvad|proton\s*vpn|protonvpn|surfshark|cyberghost|ipvanish|private\s*internet\s*access|tunnelbear|windscribe|hide\.me|kaspersky|adguard|hotspot\s*shield|pia\s*vpn|ivacy|purevpn|privatevpn|azirevpn|\bivpn\b|torguard|astrill|vyprvpn|speedify'
    foreach ($s in $sources) {
        if ($s.datacenter) { $datacenter = $true }
        if ($s.vpn) { $vpn = $true }
        if ($s.proxy) { $proxy = $true }
        if ($s.tor) { $tor = $true }
        if ($s.abuser) { $abuser = $true }
        $txt = (@($s.isp, $s.org, $s.asnName) -join ' ')
        if ($txt -match $hostingTextPattern) { $datacenter = $true }
        if ($txt -match $vpnBrandPattern) { $vpn = $true }
    }
    # Cloudflare WARP = traffic from Cloudflare network
    if ($null -ne $cf -and $cf.ok -and $cf.warp -eq 'on') { $datacenter = $true }

    $result.isDatacenter = $datacenter
    $result.isVpn = $vpn
    $result.isProxy = $proxy
    $result.isTor = $tor
    $result.isAbuser = $abuser

    if ($result.isVpn) { $result.ipType = 'VPN' }
    elseif ($result.isProxy) { $result.ipType = 'Proxy' }
    elseif ($result.isTor) { $result.ipType = 'Tor' }
    elseif ($result.isDatacenter) { $result.ipType = 'Datacenter / Hosting' }
    else { $result.ipType = 'ISP / Residential (or unknown)' }

    if (-not $result.ok -and $null -ne $cf -and $cf.ok -and (Test-IPv4 $cf.ip)) {
        $result.ok = $true
        $result.ip = $cf.ip
        $result.countryCode = ([string]$cf.loc).ToUpperInvariant()
        $result.country = Get-CountryName -Code $result.countryCode
        $result.ipType = 'unknown (Cloudflare Trace only)'
    }
    if ($result.ok -and -not $result.country) { $result.country = Get-CountryName -Code $result.countryCode }

    # --- Consistency of the reported IP across sources ---
    $ips = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($s in $sources) { if ($s.ip) { [void]$ips.Add([string]$s.ip) } }
    if ($null -ne $cf -and $cf.ok -and $cf.ip) { [void]$ips.Add([string]$cf.ip) }
    if ($result.ip) { [void]$ips.Add([string]$result.ip) }
    $result.consistent = ($ips.Count -le 1)
    $result.ipMismatch = ($ips.Count -gt 1)
    return $result
}

function Show-EgressGeo {
    param($Egress)
    Write-SubSection 'Egress IP and geolocation (as seen by external servers)'
    if (-not $Egress.ok) {
        Write-Fail 'Egress IP could not be retrieved from any IP detection service.'
        foreach ($e in @($Egress.errors)) { Write-Info ("  - " + $e) }
        Write-Info 'The egress path (VPN/proxy) is probably broken or the IP detection services are blocked.'
        return
    }
    $loc = @($Egress.city, $Egress.region, $Egress.country) | Where-Object { $_ }
    $locText = ($loc -join ', ')
    if (-not $locText) { $locText = 'unknown' }
    Write-Ok ("Egress IP : {0}  |  Location: {1} ({2})" -f $Egress.ip, $locText, $Egress.countryCode)
    $ispLine = @()
    if ($Egress.isp) { $ispLine += ("ISP: " + $Egress.isp) }
    if ($Egress.org -and $Egress.org -ne $Egress.isp) { $ispLine += ("Org: " + $Egress.org) }
    if ($Egress.asn) { $asnText = "AS" + $Egress.asn; if ($Egress.asnName) { $asnText += " (" + $Egress.asnName + ")" }; $ispLine += ("ASN: " + $asnText) }
    if ($ispLine.Count -gt 0) { Write-Info ($ispLine -join '  |  ') }
    Write-Info ("IP type assessment : " + $Egress.ipType + "  |  VPN: " + (Format-BoolFa $Egress.isVpn) + " , Proxy: " + (Format-BoolFa $Egress.isProxy) + " , Tor: " + (Format-BoolFa $Egress.isTor) + " , Datacenter: " + (Format-BoolFa $Egress.isDatacenter) + " , Abuser: " + (Format-BoolFa $Egress.isAbuser))
    if ($Egress.ipMismatch) {
        $ips = @();
        foreach ($s in @($Egress.sources)) { if ($s.ip) { $ips += ($s.provider + '=' + $s.ip) } }
        if ($null -ne $Egress.cloudflare -and $Egress.cloudflare.ok) { $ips += ('cloudflare=' + $Egress.cloudflare.ip) }
        Write-Warn ("Reported IP differs between sources (normal with rotating proxies): " + ($ips -join ' , '))
    }
    if ($null -ne $Egress.cloudflare -and $Egress.cloudflare.ok) {
        Write-Info ("Cloudflare Trace : ip=" + $Egress.cloudflare.ip + " loc=" + $Egress.cloudflare.loc + " colo=" + $Egress.cloudflare.colo + " warp=" + $Egress.cloudflare.warp)
    }
    if (@($Egress.errors).Count -gt 0) {
        Write-Info ("Failed sources: " + ((@($Egress.errors) | ForEach-Object { ($_ -split ':')[0] }) -join ' , '))
    }
}

# ---------------------------------------------------------------------------
#  IPv6 leak check
# ---------------------------------------------------------------------------
function Test-IPv6Leak {
    param($Egress, [bool]$TunnelActive = $false, [string[]]$LocalIpv6 = @())
    $res = [ordered]@{
        available      = $false
        ip             = ''
        countryCode    = ''
        colo           = ''
        warp           = ''
        localIpv6      = @($LocalIpv6)
        tunnelActive   = $TunnelActive
        leakSuspected  = $false
        verdict        = 'unknown'
        error          = ''
    }
    $cf = Get-CloudflareTrace -Family 'v6'
    if ($cf.ok -and (Test-IPv6 $cf.ip)) {
        $res.available = $true
        $res.ip = $cf.ip
        $res.countryCode = ([string]$cf.loc).ToUpperInvariant()
        $res.colo = $cf.colo
        $res.warp = $cf.warp
        $v4cc = ''
        if ($null -ne $Egress) { $v4cc = [string]$Egress.countryCode }
        $mismatch = ($v4cc -and $res.countryCode -and ($v4cc -ne $res.countryCode))
        if ($TunnelActive -and $mismatch) {
            $res.leakSuspected = $true
            $res.verdict = 'leak-suspected'
        } elseif ($TunnelActive) {
            $res.verdict = 'available-same-country'
        } else {
            $res.verdict = 'available-no-tunnel'
        }
    } else {
        $res.verdict = 'no-ipv6'
        $res.error = [string]$cf.error
    }
    return [pscustomobject]$res
}

function Show-IPv6Leak {
    param($Ipv6)
    Write-SubSection 'IPv6 leak check'
    if ($Ipv6.available) {
        $line = "Egress IPv6 is available : {0} (country {1})" -f $Ipv6.ip, $Ipv6.countryCode
        if ($Ipv6.leakSuspected) {
            Write-Warn ($line + " | IPv6 traffic exits from another country => possible IPv6 leak")
            Write-Info 'If your VPN does not cover IPv6, disable IPv6 in the VPN settings or turn off IPv6 on the physical adapter.'
        } elseif ($Ipv6.tunnelActive) {
            Write-Ok ($line + " | country matches the IPv4 egress (no IPv6 leak seen)")
        } else {
            Write-Info ($line + " | no tunnel/VPN is active; this check is informational only")
        }
    } else {
        Write-Ok ("Egress IPv6 is not available or there is no IPv6 route (" + $(if ($Ipv6.error) { $Ipv6.error } else { 'no response' }) + ")")
        Write-Info 'No egress IPv6 while using a VPN is usually good news: there is no IPv6 leak path.'
    }
    if (@($Ipv6.localIpv6).Count -gt 0) {
        $shown = @($Ipv6.localIpv6 | Select-Object -First 4)
        Write-Info ("Local IPv6 on non-VPN adapters : " + ($shown -join ' , ') + $(if (@($Ipv6.localIpv6).Count -gt 4) { ' ...' } else { '' }))
    }
}

# ---------------------------------------------------------------------------
#  DNS leak test (bash.ws protocol)
# ---------------------------------------------------------------------------
function Test-DnsLeak {
    param([int]$ProbeCount = 20)
    $res = [ordered]@{
        ok              = $false
        id              = ''
        exitIp          = ''
        servers         = @()
        conclusion      = ''
        leakSuspected   = $false
        dnsCountries    = @()
        elapsedSec      = $null
        error           = ''
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $script:CurlExe) { $res.error = 'curl.exe not found'; return [pscustomobject]$res }

    # 1) Get test ID
    $r = Invoke-Curl -Arguments @('-sS', '--max-time', '8', '--connect-timeout', '4', '-A', $script:UserAgent, 'https://bash.ws/id') -TimeoutMs 12000
    $id = ([string]$r.StdOut).Trim()
    if ($r.ExitCode -ne 0 -or $id -notmatch '^[A-Za-z0-9]{4,64}$') {
        $res.error = 'Failed to get test ID from bash.ws: ' + $(if ($r.ExitCode -ne 0) { Get-CurlErrorText -ExitCode $r.ExitCode } else { 'invalid response' })
        $res.elapsedSec = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        return [pscustomobject]$res
    }
    $res.id = $id

    # 2) Register egress IP (optional)
    try { [void](Invoke-Curl -Arguments @('-sS', '--max-time', '6', '-A', $script:UserAgent, ("https://ipv4.bash.ws/myip/test/{0}" -f $id)) -TimeoutMs 9000) } catch { }

    # 3) Trigger DNS resolvers with 20 unique subdomains
    for ($i = 1; $i -le $ProbeCount; $i++) {
        $q = "{0}.{1}.bash.ws" -f $i, $id
        if ($script:ResolveDnsCmdlet) {
            try { $null = Resolve-DnsName -Name $q -Type A -QuickTimeout -ErrorAction SilentlyContinue } catch { }
        } else {
            try { $null = [System.Net.Dns]::GetHostAddresses($q) } catch { }
        }
    }
    Start-Sleep -Milliseconds 700

    # 4) Fetch results
    $url = "https://bash.ws/dnsleak/test/{0}?json=2" -f $id
    $r2 = Invoke-Curl -Arguments @('-sS', '--max-time', '10', '--connect-timeout', '4', '-A', $script:UserAgent, '-H', 'Accept: application/json', $url) -TimeoutMs 15000
    if ($r2.ExitCode -ne 0) {
        $res.error = 'Failed to fetch DNS leak test results: ' + (Get-CurlErrorText -ExitCode $r2.ExitCode)
        $res.elapsedSec = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        return [pscustomobject]$res
    }
    try {
        $data = ([string]$r2.StdOut) | ConvertFrom-Json -ErrorAction Stop
    } catch {
        $res.error = 'bash.ws response could not be read (invalid JSON)'
        $res.elapsedSec = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        return [pscustomobject]$res
    }

    $servers = New-Object 'System.Collections.Generic.List[object]'
    $countries = New-Object 'System.Collections.Generic.List[string]'
    foreach ($rec in @($data)) {
        $type = [string](Get-Prop $rec 'type' '')
        if ($type -eq 'dns') {
            $sip = [string](Get-Prop $rec 'ip' '')
            $scc = [string](Get-Prop $rec 'country' '')
            $servers.Add([pscustomobject][ordered]@{
                ip      = $sip
                country = $scc
            })
            if ($scc) { $countries.Add($scc.ToUpperInvariant()) }
        } elseif ($type -eq 'ip') {
            if (-not $res.exitIp) { $res.exitIp = [string](Get-Prop $rec 'ip' '') }
        } elseif ($type -eq 'conclusion') {
            $c = [string](Get-Prop $rec 'conclusion' '')
            if (-not $c) { $c = [string](Get-Prop $rec 'text' '') }
            $res.conclusion = $c
        }
    }
    $res.servers = $servers.ToArray()
    $res.dnsCountries = @($countries | Select-Object -Unique)
    $res.ok = $true

    $leak = $false
    if ($res.conclusion -match '(?i)leak') { $leak = $true }
    $exitCC = ''
    if ($res.exitIp -and ($res.exitIp -match '^(\d{1,3}\.){3}\d{1,3}$')) { $exitCC = '' }
    $distinct = @($res.dnsCountries)
    if ($distinct.Count -gt 0) {
        $twoLetter = @($distinct | Where-Object { $_ -match '^[A-Z]{2}$' })
        if ($twoLetter.Count -gt 0 -and @($twoLetter | Select-Object -Unique).Count -gt 1) { $leak = $true }
    }
    $res.leakSuspected = $leak
    $res.elapsedSec = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    return [pscustomobject]$res
}

function Show-DnsLeak {
    param($DnsLeak, [bool]$TunnelActive = $false, [string]$ExitCountryCode = '')
    Write-SubSection 'DNS leak test (bash.ws)'
    if (-not $DnsLeak.ok) {
        Write-Warn ("DNS leak test failed: " + $(if ($DnsLeak.error) { $DnsLeak.error } else { 'unknown error' }))
        return
    }
    $servers = @($DnsLeak.servers)
    if ($servers.Count -eq 0) {
        Write-Warn 'No DNS servers were recorded in the bash.ws response (resolvers may not have replied).'
    } else {
        $seen = @{}
        foreach ($s in $servers) {
            $k = [string]$s.ip
            if (-not $seen.ContainsKey($k)) { $seen[$k] = [string]$s.country }
        }
        $lines = @()
        foreach ($k in $seen.Keys) {
            $cc = $seen[$k]
            $cname = $cc
            if ($cc -match '^[A-Za-z]{2}$') { $cname = $cc.ToUpperInvariant() + ' (' + (Get-CountryName -Code $cc) + ')' }
            $lines += ("{0} [{1}]" -f $k, $cname)
        }
        Write-Info ("DNS servers observed (" + $seen.Count + " entries) : " + ($lines -join ' , '))
    }
    if ($DnsLeak.exitIp) { Write-Info ("Egress IP recorded in the test : " + $DnsLeak.exitIp) }
    if ($DnsLeak.conclusion) { Write-Info ("bash.ws conclusion : " + $DnsLeak.conclusion) }

    $countryNote = ''
    if ($DnsLeak.exitIp -and $ExitCountryCode -and $DnsLeak.dnsCountries.Count -gt 0 -and (Test-IPv4 $DnsLeak.exitIp)) {
        $countryNote = "  |  Egress IP country: " + $ExitCountryCode
    }
    if ($DnsLeak.leakSuspected) {
        $prefix = 'DNS leak indicators detected'
        if (-not $TunnelActive) { $prefix = 'Without a VPN, DNS is seen in multiple countries (normal/informational)' }
        Write-Warn ($prefix + "." + $countryNote)
        if ($TunnelActive) {
            Write-Info 'If a VPN is active, route DNS through the VPN tunnel (DNS Leak Protection) or configure the physical adapter DNS so the VPN manages it.'
        }
    } else {
        Write-Ok ("No DNS leak seen by country / bash.ws conclusion." + $countryNote)
    }
    if ($DnsLeak.elapsedSec -ne $null) { Write-Info ("Test duration : " + $DnsLeak.elapsedSec + " seconds") }
}
# ---------------------------------------------------------------------------
#  Direct service server probes (AI / Coding)
# ---------------------------------------------------------------------------
function Get-ServicesConfig {
    if (-not (Test-Path -LiteralPath $script:ServicesPath)) {
        throw ("Services definition file not found: " + $script:ServicesPath)
    }
    $raw = [System.IO.File]::ReadAllText($script:ServicesPath, [System.Text.Encoding]::UTF8)
    $cfg = $raw | ConvertFrom-Json -ErrorAction Stop
    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($svc in @($cfg.services)) {
        $probes = New-Object 'System.Collections.Generic.List[object]'
        foreach ($p in @($svc.probes)) {
            $probes.Add([pscustomobject][ordered]@{
                id          = [string]$p.id
                label       = [string]$p.label
                url         = [string]$p.url
                kind        = [string]$p.kind
                serviceId   = [string]$svc.id
                serviceName = [string]$svc.name
                category    = [string]$svc.category
                special     = [string]$svc.special
            })
        }
        $list.Add([pscustomobject][ordered]@{
            id       = [string]$svc.id
            name     = [string]$svc.name
            category = [string]$svc.category
            special  = [string]$svc.special
            probes   = $probes.ToArray()
        })
    }
    return $list.ToArray()
}

function Get-BodySnippet {
    param([string]$Path, [int]$MaxBytes = 131072)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $len = [int][Math]::Min([long]$MaxBytes, $fs.Length)
            if ($len -le 0) { return '' }
            $buf = New-Object byte[] $len
            $read = $fs.Read($buf, 0, $len)
            if ($read -le 0) { return '' }
            return [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
        } finally { $fs.Dispose() }
    } catch { return '' }
}

function ConvertFrom-ProbeWriteOutParts {
    param([string[]]$Parts, [string]$BodyFile)
    # NETCHECK | id | code | effectiveUrl | time | remoteIp | contentType | size
    $raw = [ordered]@{
        status       = 0
        effectiveUrl = ''
        timeTotal    = 0.0
        remoteIp     = ''
        contentType  = ''
        sizeDownload = [long]0
        exitCode     = 0
        bodyFile     = $BodyFile
    }
    if ($null -eq $Parts -or $Parts.Count -lt 8) { return [pscustomobject]$raw }
    $code = 0
    [void][int]::TryParse($Parts[2], [ref]$code)
    $raw.status = $code
    $raw.effectiveUrl = [string]$Parts[3]
    $t = 0.0
    [void][double]::TryParse($Parts[4], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$t)
    $raw.timeTotal = $t
    $raw.remoteIp = [string]$Parts[5]
    $last = $Parts.Count - 1
    if ($last -gt 7) {
        $raw.contentType = (@($Parts[6..($last - 1)]) -join '|')
    } else {
        $raw.contentType = [string]$Parts[6]
    }
    $sz = [long]0
    [void][long]::TryParse($Parts[$last], [ref]$sz)
    $raw.sizeDownload = $sz
    return [pscustomobject]$raw
}

function Invoke-SingleHttpProbe {
    param($Probe, [string]$BodyDir)
    $bodyFile = Join-Path $BodyDir ($Probe.id + '.body')
    $raw = [ordered]@{
        status       = 0
        effectiveUrl = ''
        timeTotal    = 0.0
        remoteIp     = ''
        contentType  = ''
        sizeDownload = [long]0
        exitCode     = 127
        bodyFile     = $bodyFile
    }
    if (-not $script:CurlExe) { return [pscustomobject]$raw }
    $maxT = [Math]::Max(4, [Math]::Min(30, [int]$script:RequestTimeout))
    $cargs = @('-sS', '--compressed', '-L', '--connect-timeout', '4', '--max-time', [string]$maxT, '-A', $script:UserAgent,
        '-H', 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.9,*/*;q=0.8',
        '-H', 'Accept-Language: en-US,en;q=0.9',
        '-o', $bodyFile,
        '-w', '%{http_code}|%{url_effective}|%{time_total}|%{remote_ip}|%{content_type}|%{size_download}',
        $Probe.url)
    $r = Invoke-Curl -Arguments $cargs -TimeoutMs (($maxT + 5) * 1000)
    $parts = @('NETCHECK', [string]$Probe.id) + @(([string]$r.StdOut).Trim() -split '\|')
    $parsed = ConvertFrom-ProbeWriteOutParts -Parts $parts -BodyFile $bodyFile
    $parsed.exitCode = [int]$r.ExitCode
    return $parsed
}

function Invoke-ServiceProbes {
    param($Services, [int]$MaxTime = 0)
    if ($MaxTime -le 0) { $MaxTime = [Math]::Max(4, [Math]::Min(30, [int]$script:RequestTimeout)) }
    $bodyDir = Join-Path $script:TempDir ('svc-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $bodyDir -Force)

    $probes = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in @($Services)) {
        foreach ($p in @($s.probes)) { $probes.Add($p) }
    }
    $rawMap = @{}
    foreach ($p in $probes) {
        $rawMap[$p.id] = [pscustomobject][ordered]@{
            status = 0; effectiveUrl = ''; timeTotal = 0.0; remoteIp = ''; contentType = ''; sizeDownload = [long]0; exitCode = 0; bodyFile = (Join-Path $bodyDir ($p.id + '.body'))
        }
    }

    if ($script:CurlExe -and $probes.Count -gt 0) {
        $cfgPath = Join-Path $script:TempDir ('curl-probes-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.cfg')
        $lines = New-Object 'System.Collections.Generic.List[string]'
        # Important: curl's next directive resets local options such as proxy and ssl-no-revoke;
        # therefore these options must be written inside each probe's config section.
        $proxyLine = ''
        if ($script:EffectiveProxy) {
            $pv = ([string]$script:EffectiveProxy) -replace '\\', '\\' -replace '"', '\"'
            $proxyLine = 'proxy = "' + $pv + '"'
        }
        for ($i = 0; $i -lt $probes.Count; $i++) {
            $p = $probes[$i]
            if ($i -gt 0) { $lines.Add('next') }
            if ($script:CurlNoRevoke) { $lines.Add('ssl-no-revoke') }
            if ($proxyLine) { $lines.Add($proxyLine) }
            $bodyForCurl = (Join-Path $bodyDir ($p.id + '.body')) -replace '\\', '/'
            $urlForCurl = ([string]$p.url) -replace '"', '\"'
            $lines.Add(('url = "{0}"' -f $urlForCurl))
            $lines.Add(('output = "{0}"' -f $bodyForCurl))
            $lines.Add(('write-out = "NETCHECK|{0}|%{{http_code}}|%{{url_effective}}|%{{time_total}}|%{{remote_ip}}|%{{content_type}}|%{{size_download}}\n"' -f $p.id))
        }
        [System.IO.File]::WriteAllLines($cfgPath, $lines, (New-Object System.Text.UTF8Encoding -ArgumentList $false))

        $cargs = @('-sS', '--compressed', '-L', '--parallel', '--parallel-immediate', '--parallel-max', '8',
            '--connect-timeout', '4', '--max-time', [string]$MaxTime,
            '-A', $script:UserAgent,
            '-H', 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.9,*/*;q=0.8',
            '-H', 'Accept-Language: en-US,en;q=0.9',
            '-K', $cfgPath)
        # The overall timeout must cover multiple parallel waves (one per 8 probes); otherwise the whole batch is killed
        $waves = [Math]::Ceiling($probes.Count / 8.0)
        $parTimeoutMs = [int]($waves * ($MaxTime + 2) * 1000 + 8000)
        if ($parTimeoutMs -gt 90000) { $parTimeoutMs = 90000 }
        $r = Invoke-Curl -Arguments $cargs -TimeoutMs $parTimeoutMs
        foreach ($line in (@([string]$r.StdOut) -split "`r?`n")) {
            $trim = $line.Trim()
            if (-not $trim.StartsWith('NETCHECK|')) { continue }
            $parts = $trim.Split('|')
            if ($parts.Count -lt 8) { continue }
            $pidKey = $parts[1]
            if (-not $rawMap.ContainsKey($pidKey)) { continue }
            $bodyFile = Join-Path $bodyDir ($pidKey + '.body')
            $rawMap[$pidKey] = ConvertFrom-ProbeWriteOutParts -Parts $parts -BodyFile $bodyFile
        }
    }

    # Sequential retry for 3xx responses (redirects not followed in parallel mode) and for probes with no response
    # For no-response probes, time and count caps are applied so slow or heavily filtered networks do not run too long
    $retryDeadline = (Get-Date).AddSeconds(70)
    $zeroRetries = 0
    foreach ($p in $probes) {
        $cur = $rawMap[$p.id]
        $isZero = ($cur.status -eq 0)
        $isRedirect = ($cur.status -ge 300 -and $cur.status -lt 400)
        if (-not $isZero -and -not $isRedirect) { continue }
        if ($isZero) {
            if ($zeroRetries -ge 10) { continue }
            if ((Get-Date) -gt $retryDeadline) { continue }
            $zeroRetries++
        }
        $again = Invoke-SingleHttpProbe -Probe $p -BodyDir $bodyDir
        if ($again.status -ne 0) { $rawMap[$p.id] = $again }
        elseif ($cur.status -eq 0) { $rawMap[$p.id] = $again }
    }

    $serviceResults = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in @($Services)) {
        $probeResults = New-Object 'System.Collections.Generic.List[object]'
        foreach ($p in @($s.probes)) {
            $raw = $rawMap[$p.id]
            $cls = Get-ProbeClassification -Probe $p -Raw $raw
            $probeResults.Add([pscustomobject][ordered]@{
                id           = $p.id
                label        = $p.label
                url          = $p.url
                kind         = $p.kind
                status       = [int]$raw.status
                effectiveUrl = [string]$raw.effectiveUrl
                timeTotalSec = $raw.timeTotal
                remoteIp     = [string]$raw.remoteIp
                contentType  = [string]$raw.contentType
                sizeDownload = [long]$raw.sizeDownload
                exitCode     = [int]$raw.exitCode
                state        = $cls.state
                stateLabel   = $cls.stateLabel
                reason       = $cls.reason
                markers      = @($cls.markers)
            })
        }
        $v = Get-ServiceVerdict -ProbeResults $probeResults
        $serviceResults.Add([pscustomobject][ordered]@{
            id             = $s.id
            name           = $s.name
            category       = $s.category
            special        = $s.special
            verdict        = $v.code
            verdictLabel   = (Get-ServiceVerdictLabel -Code $v.code)
            reachableCount = $v.reachable
            totalCount     = $v.total
            probes         = $probeResults.ToArray()
        })
    }
    return $serviceResults.ToArray()
}

function Get-StateLabel {
    param([string]$State)
    switch ($State) {
        'ok'             { return 'reachable' }
        'auth'           { return 'reachable (API key/login required)' }
        'challenge'      { return 'browser security challenge' }
        'region-blocked' { return 'region blocked' }
        'vpn-blocked'    { return 'blocked for VPN/proxy' }
        'blocked'        { return 'blocked' }
        'server-error'   { return 'server error' }
        'rate-limited'   { return 'rate limited' }
        'unreachable'    { return 'unreachable' }
        default          { return 'unknown' }
    }
}

function New-ProbeClass {
    param([string]$State, [int]$Code, [string]$Note = '', [string[]]$Markers = @())
    $reason = ''
    if ($Note) { $reason = $Note }
    elseif ($Code -gt 0) { $reason = "HTTP " + $Code }
    if ($Code -gt 0 -and $Note -and $Note -notmatch [string]$Code) { $reason = "HTTP " + $Code + " - " + $Note }
    return [pscustomobject]@{
        state      = $State
        stateLabel = (Get-StateLabel -State $State)
        reason     = $reason
        markers    = $Markers
    }
}

function Get-ProbeClassification {
    param($Probe, $Raw)
    $kind = [string]$Probe.kind
    $code = [int]$Raw.status
    $eff = [string]$Raw.effectiveUrl
    $body = ''
    if ($Raw.bodyFile) { $body = Get-BodySnippet -Path ([string]$Raw.bodyFile) }
    $lower = $body.ToLowerInvariant()
    $trim = $body.TrimStart()
    $jsonLike = ($trim.StartsWith('{') -or $trim.StartsWith('['))
    $markers = New-Object 'System.Collections.Generic.List[string]'

    $geoMarker = $false
    if ($lower -match 'app-unavailable-in-region|not available in your (region|country)|unavailable in your (region|country)|not supported in your country|unsupported[_ ]country|country not supported|not available in your location|service is not available in your') { $geoMarker = $true; $markers.Add('geo') }
    if ($eff -match 'app-unavailable-in-region') { $geoMarker = $true; $markers.Add('geo-url') }
    $vpnMarker = $false
    if ($lower -match 'we block vpns|vpn or proxy|unusual activity|blocked because.{0,30}vpn|using a vpn|proxy detected') { $vpnMarker = $true; $markers.Add('vpn') }
    $challengeMarker = $false
    if ($lower -match 'just a moment|cf-chl|challenge-platform|attention required! \| cloudflare|enable javascript and cookies to continue|checking your browser before accessing|verify you are human|cf-browser-verification') { $challengeMarker = $true; $markers.Add('challenge') }
    if ($jsonLike) { $markers.Add('json') }
    if ($lower -match '<html|<!doctype html|<body') { $markers.Add('html') }

    if ($code -eq 0) {
        return (New-ProbeClass -State 'unreachable' -Code 0 -Note 'No response from server (timeout or connection error)' -Markers @($markers))
    }
    if ($code -eq 451) { return (New-ProbeClass -State 'region-blocked' -Code $code -Note 'Legal/regional restriction (HTTP 451)' -Markers @($markers)) }
    if ($code -eq 429) { return (New-ProbeClass -State 'rate-limited' -Code $code -Note 'Request rate limited (HTTP 429)' -Markers @($markers)) }
    if ($code -ge 500) { return (New-ProbeClass -State 'server-error' -Code $code -Note 'Server-side error' -Markers @($markers)) }

    switch ($kind) {
        'region-landing' {
            if ($geoMarker) { return (New-ProbeClass -State 'region-blocked' -Code $code -Note 'Not available in your region page' -Markers @($markers)) }
            if ($code -ge 200 -and $code -lt 400) {
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Cloudflare/browser challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers))
            }
            if ($code -eq 403) {
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Cloudflare security challenge' -Markers @($markers)) }
                if ($vpnMarker) { return (New-ProbeClass -State 'vpn-blocked' -Code $code -Note 'Blocked due to VPN/unusual traffic detection' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'Access denied 403' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
        'vpn-sensitive' {
            if ($vpnMarker) { return (New-ProbeClass -State 'vpn-blocked' -Code $code -Note 'Service explicitly blocks VPN/unusual traffic' -Markers @($markers)) }
            if ($code -ge 200 -and $code -lt 400) {
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'JavaScript/Cloudflare challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers))
            }
            if ($code -eq 403) {
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Cloudflare security challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'Access denied 403' -Markers @($markers))
            }
            if ($code -eq 400 -or $code -eq 401 -or $code -eq 404 -or $code -eq 405) {
                return (New-ProbeClass -State 'auth' -Code $code -Note 'Server response (network path is open; valid request/authentication required)' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
        'anthropic-api' {
            if ($code -ge 200 -and $code -lt 300) { return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers)) }
            if ($code -eq 400 -or $code -eq 401 -or $code -eq 404 -or $code -eq 405) {
                return (New-ProbeClass -State 'auth' -Code $code -Note 'Server response (network path is open; API key and correct method required)' -Markers @($markers))
            }
            if ($code -eq 403) {
                if ($jsonLike) { return (New-ProbeClass -State 'region-blocked' -Code $code -Note 'JSON response "Request not allowed" (usually an Anthropic regional restriction)' -Markers @($markers)) }
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Security challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'Access denied 403' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
        'gated-landing' {
            if ($code -ge 200 -and $code -lt 400) {
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Browser challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers))
            }
            if ($code -eq 404) { return (New-ProbeClass -State 'ok' -Code $code -Note 'Server response (no network-edge block)' -Markers @($markers)) }
            if ($code -eq 401) { return (New-ProbeClass -State 'auth' -Code $code -Note 'Login required' -Markers @($markers)) }
            if ($code -eq 403) {
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Security challenge' -Markers @($markers)) }
                if ($geoMarker) { return (New-ProbeClass -State 'region-blocked' -Code $code -Note 'Regional restriction' -Markers @($markers)) }
                if ($jsonLike) { return (New-ProbeClass -State 'auth' -Code $code -Note 'JSON response from API (authentication required)' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'HTML block at the network edge (common sign of regional blocking)' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
        'gated-api' {
            if ($code -ge 200 -and $code -lt 400) { return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers)) }
            if ($code -eq 404) { return (New-ProbeClass -State 'ok' -Code $code -Note '404 response from server (path not blocked at the network edge)' -Markers @($markers)) }
            if ($code -eq 401 -or $code -eq 405) { return (New-ProbeClass -State 'auth' -Code $code -Note 'Authentication required' -Markers @($markers)) }
            if ($code -eq 403 -or $code -eq 400) {
                if ($jsonLike) { return (New-ProbeClass -State 'auth' -Code $code -Note 'JSON response from API (authentication required)' -Markers @($markers)) }
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Security challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'HTML block at the network edge (Google 403)' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
        'google-api' {
            if ($code -ge 200 -and $code -lt 300) { return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers)) }
            if ($code -eq 404) { return (New-ProbeClass -State 'ok' -Code $code -Note '404 response (network path is open)' -Markers @($markers)) }
            if ($code -eq 400 -or $code -eq 401 -or $code -eq 403) {
                if ($jsonLike) { return (New-ProbeClass -State 'auth' -Code $code -Note 'JSON response from API (API key/authentication required)' -Markers @($markers)) }
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Security challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'HTML block at the network edge (Google 403)' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
        default {
            # kind = api / landing and any unknown type
            if ($code -ge 200 -and $code -lt 300) {
                if ($vpnMarker) { return (New-ProbeClass -State 'vpn-blocked' -Code $code -Note 'VPN/unusual traffic detection page' -Markers @($markers)) }
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Browser security challenge' -Markers @($markers)) }
                return (New-ProbeClass -State 'ok' -Code $code -Markers @($markers))
            }
            if ($code -ge 300 -and $code -lt 400) {
                if ($geoMarker) { return (New-ProbeClass -State 'region-blocked' -Code $code -Note 'Redirect to a regional restriction page' -Markers @($markers)) }
                return (New-ProbeClass -State 'ok' -Code $code -Note 'Redirect (path is open)' -Markers @($markers))
            }
            if ($code -eq 401) { return (New-ProbeClass -State 'auth' -Code $code -Note 'Authentication required (network path is open)' -Markers @($markers)) }
            if ($code -eq 403) {
                if ($vpnMarker) { return (New-ProbeClass -State 'vpn-blocked' -Code $code -Note 'Blocked due to VPN/unusual traffic detection' -Markers @($markers)) }
                if ($challengeMarker) { return (New-ProbeClass -State 'challenge' -Code $code -Note 'Cloudflare/browser security challenge' -Markers @($markers)) }
                if ($geoMarker) { return (New-ProbeClass -State 'region-blocked' -Code $code -Note 'Regional restriction' -Markers @($markers)) }
                if ($jsonLike) { return (New-ProbeClass -State 'auth' -Code $code -Note 'JSON response (access denied; authentication/permission required)' -Markers @($markers)) }
                return (New-ProbeClass -State 'blocked' -Code $code -Note 'HTML block (403) at the network edge' -Markers @($markers))
            }
            if ($code -eq 400 -or $code -eq 404 -or $code -eq 405) {
                return (New-ProbeClass -State 'ok' -Code $code -Note 'Server response (network path is open)' -Markers @($markers))
            }
            return (New-ProbeClass -State 'blocked' -Code $code -Note 'Unexpected response' -Markers @($markers))
        }
    }
}

function Get-ServiceVerdict {
    param($ProbeResults)
    $probes = @($ProbeResults | ForEach-Object { $_ })
    $total = $probes.Count
    $reachable = 0; $blocked = 0; $region = 0; $vpnb = 0; $unreach = 0; $degraded = 0; $challenge = 0
    foreach ($p in $probes) {
        switch ([string]$p.state) {
            'ok'             { $reachable++ }
            'auth'           { $reachable++ }
            'challenge'      { $reachable++; $challenge++ }
            'region-blocked' { $blocked++; $region++ }
            'vpn-blocked'    { $blocked++; $vpnb++ }
            'blocked'        { $blocked++ }
            'unreachable'    { $unreach++ }
            'rate-limited'   { $degraded++ }
            'server-error'   { $degraded++ }
            default          { $unreach++ }
        }
    }
    $code = 'unknown'
    if ($total -eq 0) { $code = 'unknown' }
    elseif ($reachable -eq $total) {
        if ($challenge -gt 0) { $code = 'available-challenge' } else { $code = 'available' }
    }
    elseif ($reachable -gt 0) { $code = 'partial' }
    elseif ($unreach -eq $total) { $code = 'unreachable' }
    elseif ($blocked -gt 0 -and $vpnb -eq $blocked) { $code = 'vpn-blocked' }
    elseif ($region -gt 0) { $code = 'region-blocked' }
    elseif ($blocked -gt 0) { $code = 'blocked' }
    elseif ($degraded -gt 0) { $code = 'degraded' }
    else { $code = 'unreachable' }
    return [pscustomobject]@{ code = $code; reachable = $reachable; total = $total }
}

function Get-ServiceVerdictLabel {
    param([string]$Code)
    switch ($Code) {
        'available'           { return 'reachable' }
        'available-challenge' { return 'reachable (browser challenge)' }
        'partial'             { return 'partial / mixed access' }
        'unreachable'         { return 'unreachable' }
        'vpn-blocked'         { return 'blocked for VPN/proxy' }
        'region-blocked'      { return 'region blocked' }
        'blocked'             { return 'blocked' }
        'degraded'            { return 'server error / rate limited' }
        default               { return 'unknown' }
    }
}

function Get-ServiceVerdictColor {
    param([string]$Code)
    switch ($Code) {
        'available'           { return 'Green' }
        'available-challenge' { return 'Green' }
        'partial'             { return 'Yellow' }
        'degraded'            { return 'Yellow' }
        default               { return 'Red' }
    }
}

function Get-ServiceShortTag {
    param([string]$Code)
    switch ($Code) {
        'available'           { return 'OK' }
        'available-challenge' { return 'OK*' }
        'partial'             { return 'PARTIAL' }
        'unreachable'         { return 'UNREACH' }
        'vpn-blocked'         { return 'VPN-BLOCK' }
        'region-blocked'      { return 'REGION' }
        'blocked'             { return 'BLOCKED' }
        'degraded'            { return 'ERROR' }
        default               { return 'UNKNOWN' }
    }
}

function Show-ServiceResults {
    param($ServiceResults)
    Write-SubSection 'Direct AI / Coding service probes (through the current network path)'
    Write-Info 'Each probe sends an HTTPS request directly to the real service server; the result tells whether the service is reachable from this network path.'
    Write-Line ''
    Write-Line ("  {0,-30} {1,-12} {2}" -f 'Service', 'Result', 'Detail') 'DarkGray'
    Write-Line ("  " + ('-' * 96)) 'DarkGray'
    foreach ($s in @($ServiceResults)) {
        $tag = Get-ServiceShortTag -Code $s.verdict
        $line = "  {0,-30} {1,-12} {2}" -f $s.name, $tag, $s.verdictLabel
        Write-Line $line (Get-ServiceVerdictColor -Code $s.verdict)
    }
    Write-Line ''
    foreach ($s in @($ServiceResults)) {
        Write-Line ("[" + $s.name + "]  =>  " + $s.verdictLabel + "  (" + $s.reachableCount + "/" + $s.totalCount + ")") (Get-ServiceVerdictColor -Code $s.verdict)
        foreach ($p in @($s.probes)) {
            $pcolor = 'Gray'
            if ($p.state -eq 'ok' -or $p.state -eq 'auth') { $pcolor = 'Green' }
            elseif ($p.state -eq 'challenge' -or $p.state -eq 'rate-limited' -or $p.state -eq 'server-error') { $pcolor = 'Yellow' }
            elseif ($p.state -eq 'unreachable' -or $p.state -eq 'blocked' -or $p.state -eq 'region-blocked' -or $p.state -eq 'vpn-blocked') { $pcolor = 'Red' }
            $t = ''
            if ($p.timeTotalSec -and $p.timeTotalSec -gt 0) { $t = " | " + (Format-Num $p.timeTotalSec '0.00') + "s" }
            Write-Line ("   - " + $p.label + " : " + $p.stateLabel + "  [" + $p.reason + "]" + $t) $pcolor
            if ($p.effectiveUrl -and ($p.effectiveUrl -ne $p.url)) {
                Write-Line ("       final: " + $p.effectiveUrl) 'DarkGray'
            }
        }
    }
}
# ---------------------------------------------------------------------------
#  Google Antigravity final verdict
# ---------------------------------------------------------------------------
function Get-AntigravityColor {
    param([string]$Code)
    switch ($Code) {
        'works'                  { return 'Green' }
        'works-with-caveats'     { return 'Yellow' }
        'partial'                { return 'Yellow' }
        'supported-but-blocked'  { return 'Red' }
        'unsupported-country'    { return 'Red' }
        default                  { return 'Yellow' }
    }
}

function Get-AntigravityVerdict {
    param($Egress, $ServiceResults, [bool]$TunnelActive = $false, $Ipv6 = $null, $DnsLeak = $null)

    $res = [ordered]@{
        code               = 'unknown'
        verdictLabel       = ''
        summary            = ''
        countryCode        = ''
        country            = ''
        countrySupported   = $null
        ipType             = ''
        ipFlagged          = $false
        webState           = ''
        webReachable       = $false
        apiReachable       = 0
        apiTotal           = 0
        endpointsReachable = 0
        endpointsTotal     = 0
        mobileUnsupported  = $false
        ipv6LeakSuspected  = $false
        dnsLeakSuspected   = $false
        tunnelActive       = $TunnelActive
        notes              = @()
    }
    $notes = New-Object 'System.Collections.Generic.List[string]'

    $cc = ''
    $country = ''
    $ipType = 'unknown'
    $ipFlagged = $false
    if ($null -ne $Egress -and $Egress.ok) {
        $cc = ([string]$Egress.countryCode).ToUpperInvariant()
        $country = [string]$Egress.country
        if (-not $country) { $country = Get-CountryName -Code $cc }
        $ipType = [string]$Egress.ipType
        $ipFlagged = [bool]($Egress.isVpn -or $Egress.isProxy -or $Egress.isDatacenter -or $Egress.isTor)
        if ($null -ne $Egress.cloudflare -and $Egress.cloudflare.ok -and $Egress.cloudflare.warp -eq 'on') { $ipFlagged = $true }
    }
    $res.countryCode = $cc
    $res.country = $country
    $res.ipType = $ipType
    $res.ipFlagged = $ipFlagged

    $supported = $null
    if ($cc -match '^[A-Z]{2}$') { $supported = $script:AgSupported.Contains($cc) }
    $res.countrySupported = $supported
    $res.mobileUnsupported = ($cc -and ($script:AgMobileUnsupported -contains $cc))

    $svc = $null
    foreach ($s in @($ServiceResults)) { if ($s.id -eq 'antigravity' -or $s.special -eq 'antigravity') { $svc = $s; break } }

    $webState = ''
    $webReachable = $false
    $apiReachable = 0
    $apiTotal = 0
    $totalReachable = 0
    $totalEndpoints = 0
    if ($null -ne $svc) {
        $reachableStates = @('ok', 'auth', 'challenge')
        foreach ($p in @($svc.probes)) {
            if ($p.id -eq 'ag-web') {
                $webState = [string]$p.state
                if ($reachableStates -contains $webState) { $webReachable = $true }
                $totalEndpoints++
            } elseif ($p.kind -eq 'gated-api') {
                $apiTotal++
                $totalEndpoints++
                if ($reachableStates -contains [string]$p.state) { $apiReachable++; $totalReachable++ }
            }
        }
        if ($webReachable) { $totalReachable++ }
    }
    $res.webState = $webState
    $res.webReachable = $webReachable
    $res.apiReachable = $apiReachable
    $res.apiTotal = $apiTotal
    $res.endpointsReachable = $totalReachable
    $res.endpointsTotal = $totalEndpoints
    $res.ipv6LeakSuspected = [bool]($null -ne $Ipv6 -and $Ipv6.leakSuspected)
    $res.dnsLeakSuspected = [bool]($null -ne $DnsLeak -and $DnsLeak.ok -and $DnsLeak.leakSuspected)

    if ($null -eq $svc) {
        $res.code = 'unknown'
        $res.summary = 'The Antigravity service definition was not found in services.json; cannot evaluate.'
    } elseif ($supported -eq $false) {
        $res.code = 'unsupported-country'
        $res.summary = "Your egress IP is in $country ($cc), which is not on Antigravity's official supported-country list. Antigravity (web/desktop/CLI) is unavailable from this country; even if some domains respond, sign-in and service use are blocked."
        if ($totalReachable -eq 0) { $notes.Add('Direct responses from all ' + $totalEndpoints + ' tested endpoints were also blocked/unreachable.') }
        else { $notes.Add('Some domains responded at the network level (' + $totalReachable + ' of ' + $totalEndpoints + '), but the egress IP country is not supported and the service rejects sign-in.') }
    } elseif ($supported -eq $true) {
        if ($webReachable -and $apiReachable -gt 0) {
            if ($ipFlagged) {
                $res.code = 'works-with-caveats'
                $res.summary = "The egress IP country ($country - $cc) is on the official supported list and Antigravity endpoints respond from this path. However, your IP was flagged as VPN/proxy/datacenter and sign-in may be rejected."
            } else {
                $res.code = 'works'
                $res.summary = "The egress IP country ($country - $cc) is on the official supported list and Antigravity endpoints respond from this path. With an eligible Google account, Antigravity should be usable."
            }
        } elseif ($webReachable -or $apiReachable -gt 0) {
            $res.code = 'partial'
            $res.summary = "The egress IP country ($country - $cc) is supported and some Antigravity endpoints respond ($totalReachable of $totalEndpoints), but not all main endpoints are reachable. Sign-in or model calls may fail."
            $notes.Add('Endpoints that did not respond may be affected by network filtering, DNS, or a temporary outage.')
        } else {
            $res.code = 'supported-but-blocked'
            $res.summary = "The egress IP country ($country - $cc) is on the supported list, but none of the $totalEndpoints Antigravity endpoints gave an acceptable response from this network path. The network path/filtering or the VPN connection is probably broken."
        }
    } else {
        $res.code = 'unknown'
        $res.summary = 'The egress IP country could not be determined; Antigravity eligibility cannot be judged conclusively. ' + $(if ($totalReachable -gt 0) { "However, $totalReachable of $totalEndpoints tested endpoints responded." } else { 'None of the tested endpoints responded.' })
    }

    $notes.Add('This test only measures the network path and direct server responses; real sign-in with a Google account and model calls cannot be verified by this tool.')
    $notes.Add('Antigravity also checks the Google account country and age; even with a supported IP, sign-in may be rejected if your account country is not among the supported countries.')
    if ($ipFlagged) {
        $flagText = 'VPN/proxy/datacenter'
        if ($null -ne $Egress -and $Egress.isDatacenter -and -not ($Egress.isVpn -or $Egress.isProxy)) { $flagText = 'datacenter/hosting' }
        $notes.Add("Your egress IP was flagged as $flagText (type: $ipType). Field reports show some users on datacenter/VPN IPs get UNSUPPORTED_LOCATION (1008) at sign-in even in supported countries; a residential IP in a supported country has a better chance.")
    } elseif ($supported -eq $true) {
        $notes.Add("The egress IP country ($cc - $country) is on Antigravity's official supported-country list.")
    }
    if ($res.mobileUnsupported) {
        $notes.Add('According to the official FAQ, the Mobile version is unavailable in this country/region (EEA/UK/Switzerland); Desktop/Web/CLI are unaffected.')
    }
    if ($res.ipv6LeakSuspected) {
        $notes.Add('An IPv6 leak was detected; some traffic may exit via another path/IP and reveal your real location.')
    }
    if ($res.dnsLeakSuspected -and $TunnelActive) {
        $notes.Add('The DNS leak test showed signs of a leak; Google services may also infer your location from DNS.')
    }
    $res.notes = @($notes)

    switch ($res.code) {
        'works'                 { $res.verdictLabel = 'very likely usable' }
        'works-with-caveats'    { $res.verdictLabel = 'reachable, but with important caveats' }
        'partial'               { $res.verdictLabel = 'partial access (some endpoints unreachable)' }
        'supported-but-blocked' { $res.verdictLabel = 'country is supported, but Antigravity endpoints are unreachable' }
        'unsupported-country'   { $res.verdictLabel = 'egress IP country is not supported => Antigravity is unavailable' }
        default                 { $res.verdictLabel = 'unknown (not enough information)' }
    }
    return $res
}

function Show-AntigravityVerdict {
    param($Ag)
    Write-Section 'Google Antigravity final verdict'
    $color = Get-AntigravityColor -Code $Ag.code
    Write-Line ''
    Write-Line ("  Result: " + $Ag.verdictLabel) $color
    Write-Line ("  " + $Ag.summary) 'White'
    Write-Line ''
    if ($Ag.countryCode) {
        $supText = 'unknown'
        if ($Ag.countrySupported -eq $true) { $supText = 'yes' } elseif ($Ag.countrySupported -eq $false) { $supText = 'no' }
        Write-Info ("Egress IP country : " + $Ag.country + " (" + $Ag.countryCode + ")  |  On the official supported list: " + $supText)
    } else {
        Write-Info 'Egress IP country : unknown'
    }
    $webText = 'not tested'
    if ($Ag.webState) { $webText = Get-StateLabel -State $Ag.webState }
    Write-Info ("Endpoints tested : " + $Ag.endpointsReachable + " of " + $Ag.endpointsTotal + " reachable  |  Web/login: " + $webText + "  |  Main APIs: " + $Ag.apiReachable + " of " + $Ag.apiTotal)
    if ($Ag.ipType -and $Ag.ipType -ne 'unknown') { Write-Info ("Egress IP type : " + $Ag.ipType) }
    Write-Line ''
    Write-Line '  Important notes:' 'Cyan'
    foreach ($n in @($Ag.notes)) { Write-Line ("   - " + $n) 'Gray' }
}

# ---------------------------------------------------------------------------
#  Speed test (Cloudflare)
# ---------------------------------------------------------------------------
function New-RandomFile {
    param([string]$Path, [int]$SizeBytes)
    $buf = New-Object byte[] 65536
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $fs = [System.IO.File]::Create($Path)
    try {
        $remaining = $SizeBytes
        while ($remaining -gt 0) {
            $rng.GetBytes($buf)
            $n = [Math]::Min($buf.Length, $remaining)
            $fs.Write($buf, 0, $n)
            $remaining -= $n
        }
    } finally {
        $fs.Dispose()
        try { $rng.Dispose() } catch { }
    }
}

function Test-Speed {
    param([int]$DownBytes = 10000000, [int]$UpBytes = 5000000)
    $res = [ordered]@{
        ok              = $false
        server          = 'speed.cloudflare.com'
        latencyMs       = $null
        downloadMbps    = $null
        uploadMbps      = $null
        downloadSeconds = $null
        uploadSeconds   = $null
        downloadBytes   = [long]0
        uploadBytes     = [long]0
        errors          = @()
        testedAt        = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    }
    $errors = New-Object 'System.Collections.Generic.List[string]'
    if (-not $script:CurlExe) { $res.errors = @('curl.exe not found'); return [pscustomobject]$res }

    # --- Latency (TTFB) ---
    $r = Invoke-Curl -Arguments @('-sS', '-L', '--max-time', '8', '--connect-timeout', '4', '-A', $script:UserAgent, '-o', 'NUL', '-w', '%{http_code}|%{time_starttransfer}|%{time_total}', 'https://speed.cloudflare.com/__down?bytes=0') -TimeoutMs 12000
    if ($r.ExitCode -eq 0) {
        $parts = ([string]$r.StdOut).Trim().Split('|')
        if ($parts.Count -ge 2) {
            $ttfb = 0.0
            if ([double]::TryParse($parts[1], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$ttfb)) { $res.latencyMs = [Math]::Round($ttfb * 1000.0, 1) }
        }
    } else {
        $errors.Add('Latency: ' + (Get-CurlErrorText -ExitCode $r.ExitCode))
    }

    # --- Download ---
    # Some proxies/tunnels cut large downloads; on failure it retries with a smaller size
    $downSizes = @($DownBytes, 4000000, 1500000) | Select-Object -Unique
    $downDone = $false
    $downLastErr = ''
    foreach ($sz in $downSizes) {
        $downUrl = "https://speed.cloudflare.com/__down?bytes={0}" -f $sz
        $r = Invoke-Curl -Arguments @('-sS', '-L', '--max-time', '25', '--connect-timeout', '5', '-A', $script:UserAgent, '-o', 'NUL', '-w', '%{http_code}|%{speed_download}|%{time_total}|%{size_download}', $downUrl) -TimeoutMs 32000
        if ($r.ExitCode -eq 0) {
            $parts = ([string]$r.StdOut).Trim().Split('|')
            $code = 0
            if ($parts.Count -ge 4 -and [int]::TryParse($parts[0], [ref]$code) -and $code -eq 200) {
                $speed = 0.0; $time = 0.0; $size = 0.0
                [void][double]::TryParse($parts[1], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$speed)
                [void][double]::TryParse($parts[2], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$time)
                [void][double]::TryParse($parts[3], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$size)
                if ($size -gt 0 -and $time -gt 0) {
                    $res.downloadBytes = [long]$size
                    $res.downloadSeconds = [Math]::Round($time, 2)
                    $res.downloadMbps = [Math]::Round($speed * 8.0 / 1000000.0, 2)
                    $res.ok = $true
                    $downDone = $true
                    break
                }
                $downLastErr = 'Download: no data received'
            } else {
                $downLastErr = "Download: HTTP response " + $code
            }
        } else {
            $downLastErr = 'Download: ' + (Get-CurlErrorText -ExitCode $r.ExitCode)
        }
    }
    if (-not $downDone) { $errors.Add($downLastErr) }

    # --- Upload ---
    $upFile = Join-Path $script:TempDir ('upload-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.bin')
    try {
        New-RandomFile -Path $upFile -SizeBytes $UpBytes
        $upArg = '@' + ($upFile -replace '\\', '/')
        $r = Invoke-Curl -Arguments @('-sS', '--max-time', '30', '--connect-timeout', '5', '-A', $script:UserAgent, '-X', 'POST', '-H', 'Content-Type: application/octet-stream', '-H', 'Expect:', '--data-binary', $upArg, '-o', 'NUL', '-w', '%{http_code}|%{speed_upload}|%{time_total}|%{size_upload}', 'https://speed.cloudflare.com/__up') -TimeoutMs 37000
        if ($r.ExitCode -eq 0) {
            $parts = ([string]$r.StdOut).Trim().Split('|')
            $code = 0
            if ($parts.Count -ge 4 -and [int]::TryParse($parts[0], [ref]$code) -and ($code -eq 200 -or $code -eq 201 -or $code -eq 204)) {
                $speed = 0.0; $time = 0.0; $size = 0.0
                [void][double]::TryParse($parts[1], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$speed)
                [void][double]::TryParse($parts[2], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$time)
                [void][double]::TryParse($parts[3], [System.Globalization.NumberStyles]::Float, $script:Inv, [ref]$size)
                $res.uploadBytes = [long]$size
                $res.uploadSeconds = [Math]::Round($time, 2)
                $res.uploadMbps = [Math]::Round($speed * 8.0 / 1000000.0, 2)
                $res.ok = $true
            } else {
                $errors.Add("Upload: HTTP response " + $code)
            }
        } else {
            $errors.Add('Upload: ' + (Get-CurlErrorText -ExitCode $r.ExitCode))
        }
    } catch {
        $errors.Add('Upload: ' + [string]$_.Exception.Message)
    } finally {
        try { if (Test-Path -LiteralPath $upFile) { Remove-Item -LiteralPath $upFile -Force -ErrorAction SilentlyContinue } } catch { }
    }

    $res.errors = @($errors)
    return [pscustomobject]$res
}

function Show-Speed {
    param($Speed)
    Write-SubSection 'Speed test (Cloudflare)'
    if ($Speed.latencyMs -ne $null) { Write-Info ("Latency (TTFB) : " + $Speed.latencyMs + " ms") }
    if ($Speed.downloadMbps -ne $null) {
        $mb = [Math]::Round($Speed.downloadBytes / 1MB, 2)
        Write-Ok ("Download : " + $Speed.downloadMbps + " Mbps  (" + $mb + " MB in " + $Speed.downloadSeconds + " s)")
    } else {
        Write-Warn 'Download : failed'
    }
    if ($Speed.uploadMbps -ne $null) {
        $mb = [Math]::Round($Speed.uploadBytes / 1MB, 2)
        Write-Ok ("Upload : " + $Speed.uploadMbps + " Mbps  (" + $mb + " MB in " + $Speed.uploadSeconds + " s)")
    } else {
        Write-Warn 'Upload : failed'
    }
    foreach ($e in @($Speed.errors)) { Write-Info ("  - " + $e) }
    Write-Info 'This test uses the nearest Cloudflare server; while a VPN is active, the VPN tunnel speed is measured.'
}
# ---------------------------------------------------------------------------
#  Backup and safe network repair
# ---------------------------------------------------------------------------
function Confirm-Action {
    param([string]$Prompt)
    if ($script:YesFlag) { return $true }
    if ($script:JsonOutput) { return $false }
    try {
        $ans = Read-Host $Prompt
        if ($null -eq $ans) { return $false }
        return ([string]$ans).Trim() -match '^(?i)(y|yes)$'
    } catch { return $false }
}

function New-NetworkBackup {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $base = Join-Path $script:LogsDir 'backups'
    $dir = Join-Path $base ('backup-' + $stamp)
    $n = 2
    while (Test-Path -LiteralPath $dir) {
        $dir = Join-Path $base ('backup-' + $stamp + '-' + $n)
        $n++
    }
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $utf8Bom = New-Object System.Text.UTF8Encoding -ArgumentList $true
    $utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList $false

    $cmds = @(
        @{ file = 'ipconfig-all.txt';        exe = 'ipconfig.exe'; args = @('/all') },
        @{ file = 'netsh-int-ip-dump.txt';   exe = 'netsh.exe';    args = @('int', 'ip', 'dump') },
        @{ file = 'netsh-int-tcp-dump.txt';  exe = 'netsh.exe';    args = @('int', 'tcp', 'dump') },
        @{ file = 'netsh-int-ipv6-dump.txt'; exe = 'netsh.exe';    args = @('int', 'ipv6', 'dump') },
        @{ file = 'route-print.txt';         exe = 'route.exe';    args = @('print') },
        @{ file = 'arp-a.txt';               exe = 'arp.exe';      args = @('-a') },
        @{ file = 'proxy-registry.txt';      exe = 'reg.exe';      args = @('query', 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings') }
    )
    foreach ($c in $cmds) {
        $outPath = Join-Path $dir $c.file
        $r = Invoke-ProcessCapture -FilePath $c.exe -ArgumentList $c.args -TimeoutMs 30000
        $text = [string]$r.StdOut
        if ($r.StdErr) { $text += "`r`n--- stderr ---`r`n" + [string]$r.StdErr }
        $text += "`r`n--- exit code: " + $r.ExitCode + " ---`r`n"
        [System.IO.File]::WriteAllText($outPath, $text, $utf8Bom)
        $files.Add($outPath)
    }
    try {
        $snap = Get-NetworkSnapshot
        $snapPath = Join-Path $dir 'netcheck-snapshot.json'
        [System.IO.File]::WriteAllText($snapPath, ($snap | ConvertTo-Json -Depth 10), $utf8NoBom)
        $files.Add($snapPath)
    } catch { }

    $readmeLines = @(
        ('NetCheck backup files - ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')),
        '',
        'This folder contains network settings from before the repair:',
        '  ipconfig-all.txt        output of ipconfig /all',
        '  netsh-int-ip-dump.txt   output of netsh int ip dump',
        '  netsh-int-tcp-dump.txt  output of netsh int tcp dump',
        '  netsh-int-ipv6-dump.txt output of netsh int ipv6 dump',
        '  route-print.txt         routing table (route print)',
        '  arp-a.txt               ARP table',
        '  proxy-registry.txt      proxy settings in the registry',
        '  netcheck-snapshot.json  adapter, DNS, route and proxy state',
        '',
        'Possible restore (only if needed, in an Administrator window inside this folder):',
        '  netsh -f netsh-int-ip-dump.txt',
        '  netsh -f netsh-int-ipv6-dump.txt',
        '  netsh -f netsh-int-tcp-dump.txt',
        'If needed, re-enter proxy settings manually from proxy-registry.txt or netcheck-snapshot.json.',
        '',
        'Note: NetCheck never restores anything automatically; these files are for your manual rollback.'
    )
    $readmePath = Join-Path $dir 'RESTORE-README.txt'
    [System.IO.File]::WriteAllText($readmePath, (($readmeLines -join "`r`n") + "`r`n"), $utf8Bom)
    $files.Add($readmePath)

    return [pscustomobject]@{ dir = $dir; files = $files.ToArray(); createdAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
}

function New-RepairStep {
    param([string]$Name, [string]$Command, [string]$Status, [string]$Detail = '')
    return [pscustomobject][ordered]@{ name = $Name; command = $Command; status = $Status; detail = $Detail }
}

function Invoke-SafeRepair {
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [switch]$RestartAdapterFlag,
        [switch]$WinsockFlag
    )

    $res = [ordered]@{
        requestedAt   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        admin         = $script:IsAdmin
        backupDir     = ''
        backupFiles   = @()
        backupOk      = $false
        steps         = @()
        notes         = @()
        needsReboot   = $false
        ok            = $true
    }
    $steps = New-Object 'System.Collections.Generic.List[object]'
    $notes = New-Object 'System.Collections.Generic.List[string]'

    # --- Step 0: Backup (mandatory; if it fails, no changes are applied) ---
    try {
        $bk = New-NetworkBackup
        if (-not (Test-Path -LiteralPath $bk.dir)) { throw 'Backup folder was not created' }
        $res.backupDir = $bk.dir
        $res.backupFiles = @($bk.files)
        $res.backupOk = $true
        $steps.Add((New-RepairStep -Name 'Backup network settings' -Command 'backup' -Status 'ok' -Detail ('Saved to ' + $bk.dir)))
    } catch {
        $res.ok = $false
        $steps.Add((New-RepairStep -Name 'Backup network settings' -Command 'backup' -Status 'failed' -Detail ([string]$_.Exception.Message)))
        $res.steps = $steps.ToArray()
        $res.notes = @('Backup failed; for safety no other changes were applied.')
        return [pscustomobject]$res
    }

    # --- Step 1: Flush DNS cache ---
    $r = Invoke-ProcessCapture -FilePath 'ipconfig.exe' -ArgumentList @('/flushdns') -TimeoutMs 15000
    if ($r.ExitCode -eq 0) {
        $steps.Add((New-RepairStep -Name 'Flush DNS cache' -Command 'ipconfig /flushdns' -Status 'ok' -Detail 'DNS cache flushed'))
    } else {
        $steps.Add((New-RepairStep -Name 'Flush DNS cache' -Command 'ipconfig /flushdns' -Status 'failed' -Detail ('exit code ' + $r.ExitCode)))
    }

    # --- Step 2: Flush ARP / neighbor cache ---
    if ($script:IsAdmin) {
        $r = Invoke-ProcessCapture -FilePath 'netsh.exe' -ArgumentList @('interface', 'ip', 'delete', 'arpcache') -TimeoutMs 15000
        if ($r.ExitCode -eq 0) {
            $steps.Add((New-RepairStep -Name 'Flush ARP cache' -Command 'netsh interface ip delete arpcache' -Status 'ok' -Detail 'ARP cache flushed'))
        } else {
            $steps.Add((New-RepairStep -Name 'Flush ARP cache' -Command 'netsh interface ip delete arpcache' -Status 'failed' -Detail ('exit code ' + $r.ExitCode)))
        }
    } else {
        $steps.Add((New-RepairStep -Name 'Flush ARP cache' -Command 'netsh interface ip delete arpcache' -Status 'needs-admin' -Detail 'Optional; run the tool as Administrator to enable'))
    }

    # --- Step 3: DHCP renew only on the active physical adapter and only when no VPN is active ---
    $activeAdapter = $null
    foreach ($a in @($Snapshot.adapters)) { if ($a.name -eq $Snapshot.activeAdapterName) { $activeAdapter = $a; break } }
    if ($Snapshot.vpnDetected -or [bool]$Snapshot.proxy.anyActive) {
        $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command 'ipconfig /renew' -Status 'skipped' -Detail 'VPN or proxy is active; DHCP was not renewed to avoid disrupting the tunnel'))
    } elseif ($null -eq $activeAdapter) {
        $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command 'ipconfig /renew' -Status 'skipped' -Detail 'No active adapter detected'))
    } elseif ($activeAdapter.isVpn -or $activeAdapter.isVirtual) {
        $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command 'ipconfig /renew' -Status 'skipped' -Detail ('Active adapter is virtual/VPN (' + $activeAdapter.name + ')')))
    } elseif ($activeAdapter.status -ne 'Up') {
        $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command 'ipconfig /renew' -Status 'skipped' -Detail 'Active adapter is not in Up state'))
    } elseif ([string]$activeAdapter.dhcp -ne 'Enabled') {
        $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command 'ipconfig /renew' -Status 'skipped' -Detail ('Adapter "' + $activeAdapter.name + '" is not on DHCP (static IP); renew skipped')))
    } else {
        $r = Invoke-ProcessCapture -FilePath 'ipconfig.exe' -ArgumentList @('/renew', $activeAdapter.name) -TimeoutMs 45000
        if ($r.ExitCode -eq 0) {
            $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command ('ipconfig /renew "' + $activeAdapter.name + '"') -Status 'ok' -Detail 'IP address obtained from DHCP'))
        } else {
            $detail = 'exit code ' + $r.ExitCode
            if ($r.TimedOut) { $detail = 'timed out' }
            elseif ($r.StdErr -match '(?i)elevation|access is denied|denied') { $detail = 'Administrator access required' }
            $steps.Add((New-RepairStep -Name 'Renew DHCP' -Command ('ipconfig /renew "' + $activeAdapter.name + '"') -Status 'failed' -Detail $detail))
        }
    }

    # --- Step 4 (optional): Adapter restart ---
    if ($RestartAdapterFlag) {
        if (-not $script:IsAdmin) {
            $steps.Add((New-RepairStep -Name 'Adapter restart' -Command 'Disable-NetAdapter / Enable-NetAdapter' -Status 'needs-admin' -Detail 'Run the tool as Administrator to enable this operation'))
        } elseif ($Snapshot.vpnDetected -or [bool]$Snapshot.proxy.anyActive) {
            $steps.Add((New-RepairStep -Name 'Adapter restart' -Command 'Disable-NetAdapter / Enable-NetAdapter' -Status 'skipped' -Detail 'VPN or proxy is active; adapter restart skipped'))
        } elseif ($null -eq $activeAdapter -or $activeAdapter.isVpn -or $activeAdapter.isVirtual -or $activeAdapter.status -ne 'Up') {
            $steps.Add((New-RepairStep -Name 'Adapter restart' -Command 'Disable-NetAdapter / Enable-NetAdapter' -Status 'skipped' -Detail 'No suitable active physical adapter found'))
        } else {
            $okConfirm = Confirm-Action -Prompt ("Restarting adapter '" + $activeAdapter.name + "' disconnects the network for a few seconds. Continue? [y/N] ")
            if (-not $okConfirm) {
                $steps.Add((New-RepairStep -Name 'Adapter restart' -Command 'Disable-NetAdapter / Enable-NetAdapter' -Status 'skipped' -Detail 'Not confirmed by user'))
            } else {
                $restartOk = $false
                $restartErr = ''
                try {
                    Disable-NetAdapter -Name $activeAdapter.name -Confirm:$false -ErrorAction Stop
                    Start-Sleep -Seconds 2
                    Enable-NetAdapter -Name $activeAdapter.name -Confirm:$false -ErrorAction Stop
                    Start-Sleep -Seconds 4
                    $restartOk = $true
                } catch {
                    $restartErr = [string]$_.Exception.Message
                } finally {
                    # Guarantee the adapter is re-enabled in any case
                    try { Enable-NetAdapter -Name $activeAdapter.name -Confirm:$false -ErrorAction SilentlyContinue } catch { }
                }
                if ($restartOk) {
                    $steps.Add((New-RepairStep -Name 'Adapter restart' -Command ('Disable/Enable-NetAdapter "' + $activeAdapter.name + '"') -Status 'ok' -Detail 'Adapter disabled and re-enabled'))
                } else {
                    $steps.Add((New-RepairStep -Name 'Adapter restart' -Command ('Disable/Enable-NetAdapter "' + $activeAdapter.name + '"') -Status 'failed' -Detail $restartErr))
                }
            }
        }
    }

    # --- Step 5 (advanced and optional): Winsock reset ---
    if ($WinsockFlag) {
        if (-not $script:IsAdmin) {
            $steps.Add((New-RepairStep -Name 'Winsock reset (advanced)' -Command 'netsh winsock reset' -Status 'needs-admin' -Detail 'Run the tool as Administrator to enable this operation'))
        } else {
            $confirmed = $false
            if ($script:YesFlag) { $confirmed = $true }
            elseif (-not $script:JsonOutput) {
                try {
                    $ans = Read-Host 'Winsock reset resets the Winsock catalog and requires a reboot. Type WINSOCK to confirm'
                    if ([string]$ans -ceq 'WINSOCK') { $confirmed = $true }
                } catch { }
            }
            if (-not $confirmed) {
                $steps.Add((New-RepairStep -Name 'Winsock reset (advanced)' -Command 'netsh winsock reset' -Status 'skipped' -Detail 'Not confirmed (for non-interactive use: -Winsock -Yes)'))
            } else {
                $r = Invoke-ProcessCapture -FilePath 'netsh.exe' -ArgumentList @('winsock', 'reset') -TimeoutMs 25000
                if ($r.ExitCode -eq 0) {
                    $res.needsReboot = $true
                    $steps.Add((New-RepairStep -Name 'Winsock reset (advanced)' -Command 'netsh winsock reset' -Status 'ok' -Detail 'Winsock catalog reset; restart Windows to apply fully'))
                } else {
                    $steps.Add((New-RepairStep -Name 'Winsock reset (advanced)' -Command 'netsh winsock reset' -Status 'failed' -Detail ('exit code ' + $r.ExitCode)))
                }
            }
        }
    }

    $notes.Add('netsh int ip reset, netsh int ipv6 reset and firewall reset are intentionally never executed.')
    if ($res.needsReboot) { $notes.Add('Restart Windows once to fully apply the Winsock reset.') }
    if (@($steps | Where-Object { $_.status -eq 'failed' }).Count -gt 0) {
        $notes.Add('Some steps failed; see the error details. If Administrator access is required, run the tool with Run as administrator.')
    }
    $notes.Add('This operation is not a substitute for checking the cable/Wi-Fi, router settings or VPN connection; it only resets caches and the active adapter DHCP state.')

    $res.steps = $steps.ToArray()
    $res.notes = $notes.ToArray()
    return [pscustomobject]$res
}

function Get-RepairStatusLabel {
    param([string]$Status)
    switch ($Status) {
        'ok'          { return 'done' }
        'skipped'     { return 'skipped' }
        'failed'      { return 'failed' }
        'needs-admin' { return 'Administrator required' }
        default       { return $Status }
    }
}

function Get-RepairStatusColor {
    param([string]$Status)
    switch ($Status) {
        'ok'          { return 'Green' }
        'skipped'     { return 'DarkGray' }
        'failed'      { return 'Red' }
        'needs-admin' { return 'Yellow' }
        default       { return 'Gray' }
    }
}

function Show-RepairResult {
    param($Repair)
    Write-SubSection 'Safe network repair result'
    if ($Repair.backupOk) { Write-Ok ("Backup completed : " + $Repair.backupDir) }
    else { Write-Fail 'Backup failed; no changes were applied.' }
    foreach ($s in @($Repair.steps)) {
        $mark = '[ ]'
        if ($s.status -eq 'ok') { $mark = '[OK]' } elseif ($s.status -eq 'failed') { $mark = '[XX]' } elseif ($s.status -eq 'needs-admin') { $mark = '[ADMIN]' } elseif ($s.status -eq 'skipped') { $mark = '[--]' }
        Write-Line ("  " + $mark + " " + $s.name + " : " + (Get-RepairStatusLabel -Status $s.status)) (Get-RepairStatusColor -Status $s.status)
        if ($s.detail) { Write-Line ("        " + $s.detail) 'DarkGray' }
    }
    if (@($Repair.notes).Count -gt 0) {
        Write-Line ''
        foreach ($n in @($Repair.notes)) { Write-Info ("- " + $n) }
    }
}
# ---------------------------------------------------------------------------
#  Smart diagnosis and suggestions
# ---------------------------------------------------------------------------
function Get-Diagnosis {
    param($Context)
    $critical = New-Object 'System.Collections.Generic.List[string]'
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $info = New-Object 'System.Collections.Generic.List[string]'
    $suggestions = New-Object 'System.Collections.Generic.List[string]'

    $net = $Context['network']
    $pings = $Context['pingTests']
    $dns = $Context['dnsTests']
    $portal = $Context['portal']
    $eg = $Context['egress']
    $ipv6 = $Context['ipv6']
    $dnsLeak = $Context['dnsLeak']
    $svcs = $Context['services']
    $ag = $Context['antigravity']
    $sp = $Context['speed']
    $tunnelActive = $false
    if ($null -ne $net) { $tunnelActive = [bool]$net.tunnelActive }

    # --- Local network ---
    if ($null -ne $net) {
        $upWithIp = @($net.adapters | Where-Object { $_.status -eq 'Up' -and @($_.ipv4).Count -gt 0 })
        if ($upWithIp.Count -eq 0) {
            $critical.Add('No network adapter is Up with an IPv4 address; physical/Wi-Fi connection is down.')
            $suggestions.Add('Check the network cable or Wi-Fi; then run "Renew DHCP" from the repair menu.')
        } elseif (-not $net.activeAdapterName) {
            $warnings.Add('No active adapter with a default route (Gateway) was detected; the IP may be static or the default route incomplete.')
            $suggestions.Add('Check the adapter IP settings (or run Renew DHCP if it uses DHCP).')
        }
        if ($net.proxy.systemProxyEnabled -and $net.proxy.proxyServer) {
            $proxyAlive = $true
            if ($net.proxy.proxyServer -match '(?i)(127\.0\.0\.1|localhost|\[::1\]):(\d+)') {
                $pp = [int]$Matches[2]
                $found = @($net.proxy.listeningPorts | Where-Object { [int]$_.port -eq $pp })
                if ($found.Count -eq 0) {
                    $proxyAlive = $false
                    $warnings.Add('System proxy is enabled and points to ' + $net.proxy.proxyServer + ', but no program is listening on port ' + $pp + '; the proxy/VPN client may not be running and the internet may appear down.')
                    $suggestions.Add('Start your VPN/proxy software or turn off the system proxy (Settings > Network & Internet > Proxy).')
                }
            }
            if ($proxyAlive) { $info.Add('System proxy is enabled: ' + $net.proxy.proxyServer + ' (browser and apps that follow the system proxy use it).') }
        }
        if (-not $net.proxy.systemProxyEnabled -and $net.proxy.proxyServer) {
            $info.Add('A stale ProxyServer value remains in the registry ("' + $net.proxy.proxyServer + '") but ProxyEnable=0; the system proxy is not active.')
        }
        if ($net.proxy.pacUrl) { $info.Add('Proxy auto-config (PAC) script is active: ' + $net.proxy.pacUrl) }
        if ($net.proxy.winhttpProxy) { $info.Add('WinHTTP proxy is active: ' + $net.proxy.winhttpProxy + ' (some Windows services use it).') }
        if (@($net.proxy.listeningPorts).Count -gt 0) {
            $names = @($net.proxy.listeningPorts | ForEach-Object { ([string]$_.process) + ':' + $_.port } | Select-Object -Unique)
            $info.Add('Local proxy/VPN programs listening: ' + ($names -join ' , '))
        }
        if ($net.vpnDetected -and -not $net.defaultRouteIsVpn) {
            $warnings.Add('A VPN adapter is Up but the default route (0.0.0.0/0) does not go through it; your traffic may be bypassing the VPN (Split Tunneling or Kill Switch off).')
            $suggestions.Add('In the VPN client, enable "Full Tunnel / Redirect Default Route" or equivalent and test again.')
        }
    }

    # --- Ping ---
    if ($null -ne $pings) {
        $gw = @($pings | Where-Object { $_.role -eq 'gateway' }) | Select-Object -First 1
        $inet = @($pings | Where-Object { $_.role -eq 'internet' })
        $inetOk = @($inet | Where-Object { $_.received -gt 0 }).Count
        if ($null -ne $gw -and $gw.received -eq 0) {
            $warnings.Add('Gateway (' + $gw.target + ') did not answer Ping; ICMP may be blocked or there may be a local problem.')
        }
        if ($inet.Count -gt 0 -and $inetOk -eq 0) {
            if ($null -ne $eg -and $eg.ok) {
                $info.Add('None of the internet servers answered Ping, but HTTP/HTTPS traffic works (probably ICMP is blocked).')
            } else {
                $warnings.Add('None of the internet servers (1.1.1.1 / 8.8.8.8 / 9.9.9.9) answered Ping; the internet may be down or ICMP is blocked.')
            }
        } elseif ($null -ne $gw -and $gw.received -gt 0 -and $inetOk -gt 0) {
            $info.Add('Basic connectivity is up: Gateway and ' + $inetOk + ' of ' + $inet.Count + ' internet servers answered Ping.')
        }
    }

    # --- DNS ---
    if ($null -ne $dns) {
        $dnsFailed = @($dns | Where-Object { -not $_.ok })
        if ($dnsFailed.Count -gt 0) {
            $warnings.Add('DNS resolution failed for ' + $dnsFailed.Count + ' domain(s): ' + ((@($dnsFailed | ForEach-Object { $_.domain })) -join ' , '))
            $suggestions.Add('Flush the DNS cache (Mode=repair) and if it repeats, check or change the adapter DNS.')
        } else {
            $info.Add('All ' + @($dns).Count + ' test domains resolved successfully.')
        }
    }

    # --- Captive Portal ---
    if ($null -ne $portal -and $portal.portalSuspect) {
        $warnings.Add('Captive Portal suspected (the official Microsoft test response was modified): ' + $portal.effectiveUrl)
        $suggestions.Add('Open a browser and complete the network login page (hotel/university/company).')
    }

    # --- Egress IP ---
    if ($null -ne $eg) {
        if (-not $eg.ok) {
            $critical.Add('Egress IP was not retrieved from any IP detection service; outbound internet traffic is not reaching the outside or the VPN/proxy is broken.')
            $suggestions.Add('If a VPN/proxy is active, disconnect/reconnect it; if not, check the internet connection and the active adapter.')
        } else {
            if ($eg.ipMismatch) { $warnings.Add('The egress IP reported by different sources is not identical; this is normal with rotating proxies/tunnels, but without a proxy it may indicate traffic exiting via multiple paths.') }
            if ($eg.isVpn -or $eg.isProxy -or $eg.isTor) { $info.Add('Egress IP is flagged as VPN/Proxy/Tor (type: ' + $eg.ipType + ').') }
            elseif ($eg.isDatacenter) { $warnings.Add('Egress IP belongs to a datacenter/hosting provider (type: ' + $eg.ipType + '), not a residential ISP. Some services block these IPs.') }
        }
    }

    # --- IPv6 leak ---
    if ($null -ne $ipv6 -and $ipv6.leakSuspected) {
        $warnings.Add('IPv6 leak detected: egress IPv6 exits from another country (' + $ipv6.countryCode + ') while a VPN is active.')
        $suggestions.Add('Enable IPv6 blocking/Leak Protection in the VPN settings, or disable IPv6 on the physical adapter.')
    }

    # --- DNS leak ---
    if ($null -ne $dnsLeak -and $dnsLeak.ok -and $dnsLeak.leakSuspected) {
        if ($tunnelActive) {
            $warnings.Add('DNS leak test showed signs of a leak' + $(if ($dnsLeak.conclusion) { ' ("' + $dnsLeak.conclusion + '")' } else { '' }) + '.')
            $suggestions.Add('Route DNS through the VPN tunnel (DNS Leak Protection) or configure suitable DNS in the VPN/adapter settings.')
        } else {
            $info.Add('The DNS test ran without a VPN and DNS servers were seen in multiple countries; this is normal without a VPN.')
        }
    }

    # --- Services ---
    if ($null -ne $svcs) {
        $bad = @($svcs | Where-Object { @('available', 'available-challenge') -notcontains [string]$_.verdict })
        foreach ($s in $bad) { $warnings.Add('Service ' + $s.name + ': ' + $s.verdictLabel) }
        if (@($bad | Where-Object { @('blocked', 'region-blocked', 'vpn-blocked') -contains [string]$_.verdict }).Count -gt 0) {
            $suggestions.Add('For blocked/region-restricted services, try another VPN exit server (supported country and preferably a residential IP); changing DNS usually does not bypass this kind of block.')
        }
        if (@($bad | Where-Object { $_.verdict -eq 'unreachable' }).Count -gt 0) {
            $suggestions.Add('"Unreachable" services gave no response from this path; the VPN path may be unstable or the domains filtered. Test the connection again.')
        }
        $okCount = @($svcs | Where-Object { @('available', 'available-challenge') -contains [string]$_.verdict }).Count
        if ($okCount -gt 0 -and $bad.Count -eq 0) { $info.Add('All ' + @($svcs).Count + ' tested services are reachable from this path.') }
    }

    # --- Antigravity ---
    if ($null -ne $ag) {
        switch ([string]$ag.code) {
            'works' {
                $info.Add('Antigravity: ' + $ag.verdictLabel + ' - ' + $ag.summary)
            }
            'works-with-caveats' {
                $warnings.Add('Antigravity: ' + $ag.verdictLabel + ' - ' + $ag.summary)
                $suggestions.Add('For Antigravity, a residential IP in a supported country has a better chance; datacenter/VPN IPs may be rejected at sign-in.')
            }
            'partial' {
                $warnings.Add('Antigravity: ' + $ag.verdictLabel + ' - ' + $ag.summary)
                $suggestions.Add('Try another VPN connection for Antigravity; some endpoints are unreachable from this path.')
            }
            'supported-but-blocked' {
                $warnings.Add('Antigravity: ' + $ag.verdictLabel + ' - ' + $ag.summary)
                $suggestions.Add('The egress IP country is supported but the path to Antigravity servers is not open; change the VPN/network connection or reconnect.')
            }
            'unsupported-country' {
                $warnings.Add('Antigravity: ' + $ag.verdictLabel + ' - ' + $ag.summary)
                $suggestions.Add('For Antigravity, the egress IP must belong to a supported country (preferably a residential ISP in that country, not a datacenter/VPN).')
            }
            default {
                $info.Add('Antigravity: ' + $ag.verdictLabel)
            }
        }
    }

    # --- Speed ---
    if ($null -ne $sp -and -not $sp.ok -and @($sp.errors).Count -gt 0) {
        $warnings.Add('Speed test failed: ' + (@($sp.errors) -join ' | '))
    }

    if ($critical.Count -eq 0 -and $warnings.Count -eq 0) {
        $info.Add('No critical issues were found in the checks performed.')
    }

    return [ordered]@{
        critical    = @($critical)
        warnings    = @($warnings)
        info        = @($info)
        suggestions = @($suggestions | Select-Object -Unique)
    }
}

function Show-Diagnosis {
    param($Diagnosis)
    Write-Section 'Summary and recommendations'
    if (@($Diagnosis.critical).Count -gt 0) {
        Write-Line ''
        Write-Line '  Critical issues:' 'Red'
        foreach ($t in @($Diagnosis.critical)) { Write-Line ("   [!] " + $t) 'Red' }
    }
    if (@($Diagnosis.warnings).Count -gt 0) {
        Write-Line ''
        Write-Line '  Warnings:' 'Yellow'
        foreach ($t in @($Diagnosis.warnings)) { Write-Line ("   - " + $t) 'Yellow' }
    }
    if (@($Diagnosis.info).Count -gt 0) {
        Write-Line ''
        Write-Line '  Information:' 'Cyan'
        foreach ($t in @($Diagnosis.info)) { Write-Line ("   - " + $t) 'Gray' }
    }
    if (@($Diagnosis.suggestions).Count -gt 0) {
        Write-Line ''
        Write-Line '  Recommendations:' 'Green'
        foreach ($t in @($Diagnosis.suggestions)) { Write-Line ("   => " + $t) 'White' }
    }
}

# ---------------------------------------------------------------------------
#  Save report (text + JSON)
# ---------------------------------------------------------------------------
function Save-Report {
    param([string]$ModeName, $Report)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $base = "netcheck-$stamp-$ModeName"
    $txtPath = Join-Path $script:LogsDir ($base + '.txt')
    $jsonPath = Join-Path $script:LogsDir ($base + '.json')
    $i = 2
    while ((Test-Path -LiteralPath $txtPath) -or (Test-Path -LiteralPath $jsonPath)) {
        $base = "netcheck-$stamp-$ModeName-$i"
        $txtPath = Join-Path $script:LogsDir ($base + '.txt')
        $jsonPath = Join-Path $script:LogsDir ($base + '.json')
        $i++
    }
    if ($script:NoReportFlag) {
        $Report['logFile'] = ''
        $Report['jsonFile'] = ''
        return [pscustomobject]@{ text = ''; json = ''; report = $Report }
    }
    try { if (-not (Test-Path -LiteralPath $script:LogsDir)) { [void](New-Item -ItemType Directory -Path $script:LogsDir -Force) } } catch { }
    $Report['logFile'] = $txtPath
    $Report['jsonFile'] = $jsonPath

    $json = ''
    try {
        $json = $Report | ConvertTo-Json -Depth 14
    } catch {
        $msg = [string]$_.Exception.Message
        $json = '{"error":"json serialization failed","detail":"' + ($msg -replace '\\', '\\' -replace '"', '\"') + '"}'
    }
    $text = (@($script:LogLines) -join "`r`n") + "`r`n`r`n" + ("Text report: " + $txtPath) + "`r`n" + ("JSON report: " + $jsonPath) + "`r`n"
    try {
        [System.IO.File]::WriteAllText($txtPath, $text, (New-Object System.Text.UTF8Encoding -ArgumentList $true))
        [System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding -ArgumentList $false))
        $script:SavedFiles.Add($txtPath)
        $script:SavedFiles.Add($jsonPath)
    } catch {
        $Report['saveError'] = [string]$_.Exception.Message
    }
    return [pscustomobject]@{ text = $txtPath; json = $jsonPath; report = $Report }
}
function Get-LocalIpv6List {
    param($Snapshot)
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($a in @($Snapshot.adapters)) {
        if ($a.status -eq 'Up' -and -not $a.isVpn) {
            foreach ($ip in @($a.ipv6)) { if ($ip) { $list.Add([string]$ip) } }
        }
    }
    return @($list)
}

# ---------------------------------------------------------------------------
#  Execution modes (build reports and print UI)
# ---------------------------------------------------------------------------
function New-Report {
    param([string]$ModeName)
    return [ordered]@{
        tool        = $script:AppName
        version     = $script:AppVersion
        mode        = $ModeName
        generatedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        admin       = $script:IsAdmin
        logFile     = ''
        jsonFile    = ''
    }
}

function Reset-Log {
    $script:LogLines.Clear()
}

function Invoke-ModeInfo {
    Reset-Log
    $report = New-Report -ModeName 'info'
    $snap = Get-NetworkSnapshot
    $report['network'] = $snap
    Write-Section 'Local network information'
    Show-NetworkSnapshot -Snapshot $snap -Detailed
    $diag = Get-Diagnosis -Context $report
    $report['diagnosis'] = $diag
    Show-Diagnosis -Diagnosis $diag
    return $report
}

function Invoke-ModeVpn {
    Reset-Log
    $report = New-Report -ModeName 'vpn'
    $snap = Get-NetworkSnapshot
    $report['network'] = $snap
    Write-Section 'Connection status, egress IP and leaks'
    Show-NetworkSnapshot -Snapshot $snap

    $eg = Get-EgressGeo
    $report['egress'] = $eg
    Show-EgressGeo -Egress $eg

    $v6 = Test-IPv6Leak -Egress $eg -TunnelActive ([bool]$snap.tunnelActive) -LocalIpv6 (Get-LocalIpv6List -Snapshot $snap)
    $report['ipv6'] = $v6
    Show-IPv6Leak -Ipv6 $v6

    if ($script:NoDnsLeakFlag) {
        Write-SubSection 'DNS leak test (bash.ws)'
        Write-Info 'Skipped by the -NoDnsLeak switch.'
    } else {
        $dl = Test-DnsLeak
        $report['dnsLeak'] = $dl
        Show-DnsLeak -DnsLeak $dl -TunnelActive ([bool]$snap.tunnelActive) -ExitCountryCode ([string]$eg.countryCode)
    }

    $diag = Get-Diagnosis -Context $report
    $report['diagnosis'] = $diag
    Show-Diagnosis -Diagnosis $diag
    return $report
}

function Invoke-ModeServices {
    Reset-Log
    $report = New-Report -ModeName 'services'
    $snap = Get-NetworkSnapshot
    $report['network'] = $snap
    Write-Section 'AI / Coding services and Antigravity test'
    Write-Info ('Egress path : ' + (Get-TunnelSummary -Snapshot $snap))

    $eg = Get-EgressGeo
    $report['egress'] = $eg
    Show-EgressGeo -Egress $eg

    $services = Get-ServicesConfig
    $svcResults = Invoke-ServiceProbes -Services $services
    $report['services'] = $svcResults
    Show-ServiceResults -ServiceResults $svcResults

    $ag = Get-AntigravityVerdict -Egress $eg -ServiceResults $svcResults -TunnelActive ([bool]$snap.tunnelActive)
    $report['antigravity'] = $ag
    Show-AntigravityVerdict -Ag $ag

    $diag = Get-Diagnosis -Context $report
    $report['diagnosis'] = $diag
    Show-Diagnosis -Diagnosis $diag
    return $report
}

function Invoke-ModeSpeed {
    Reset-Log
    $report = New-Report -ModeName 'speed'
    $snap = Get-NetworkSnapshot
    $report['network'] = $snap
    Write-Section 'Internet / VPN speed test'
    Write-Info ('Test time : ' + $report.generatedAt + '  |  ' + (Get-TunnelSummary -Snapshot $snap))
    if (-not $script:IsAdmin) { Write-Info 'Note: the speed test does not require Administrator access.' }
    $speed = Test-Speed
    $report['speed'] = $speed
    Show-Speed -Speed $speed
    return $report
}

function Invoke-ModeBackup {
    Reset-Log
    $report = New-Report -ModeName 'backup'
    Write-Section 'Backup network settings'
    Write-Info 'ipconfig output, netsh dumps, route print, arp -a, proxy registry and a snapshot are saved under logs\backups.'
    try {
        $bk = New-NetworkBackup
        $report['backup'] = $bk
        Write-Ok ('Backup saved successfully : ' + $bk.dir)
        foreach ($f in @($bk.files)) { Write-Info ('- ' + [System.IO.Path]::GetFileName([string]$f)) }
        Write-Info 'A manual restore guide is in RESTORE-README.txt in the same folder.'
    } catch {
        $msg = [string]$_.Exception.Message
        $report['backup'] = [ordered]@{ error = $msg; dir = ''; files = @() }
        Write-Fail ('Backup failed : ' + $msg)
        Write-Info 'Make sure the tool folder is writable (or move the tool to a path such as Desktop/Documents).'
    }
    return $report
}

function Invoke-ModeRepair {
    Reset-Log
    $report = New-Report -ModeName 'repair'
    $snap = Get-NetworkSnapshot
    $report['network'] = $snap
    Write-Section 'Safe network repair'
    Show-NetworkSnapshot -Snapshot $snap

    Write-SubSection 'Repair plan (safe and reversible changes only)'
    Write-Info '0) Full backup of network settings (mandatory; if it fails, no changes are applied)'
    Write-Info '1) Flush DNS cache : ipconfig /flushdns'
    if ($script:IsAdmin) { Write-Info '2) Flush ARP cache : netsh interface ip delete arpcache' }
    else { Write-Info '2) Flush ARP cache : requires Administrator (skipped in the current session)' }
    Write-Info '3) Renew DHCP only on the active physical adapter (if no VPN/proxy is active and the adapter uses DHCP)'
    if ($RestartAdapter) { Write-Info '4) Restart the active network adapter (optional; asks for confirmation)' }
    if ($Winsock) { Write-Info '5) Winsock reset (advanced; only with explicit WINSOCK confirmation or -Yes)' }
    Write-Info 'netsh int ip reset, netsh int ipv6 reset and firewall reset are never executed.'

    $proceed = $false
    if ($script:YesFlag) { $proceed = $true }
    elseif (-not $script:JsonOutput) {
        try {
            $ans = Read-Host 'Continue? [y/N] '
            if ([string]$ans -match '^(?i)(y|yes)$') { $proceed = $true }
        } catch { }
    }
    if (-not $proceed) {
        Write-Warn 'Repair cancelled (no changes were applied). Use -Yes for non-interactive runs.'
        $report['repair'] = [ordered]@{ cancelled = $true; steps = @(); notes = @('Repair was not confirmed by the user.'); backupDir = ''; backupOk = $false }
        return $report
    }

    $rep = Invoke-SafeRepair -Snapshot $snap -RestartAdapterFlag:$RestartAdapter -WinsockFlag:$Winsock
    $report['repair'] = $rep
    Show-RepairResult -Repair $rep
    return $report
}

function Invoke-ModeFull {
    Reset-Log
    $report = New-Report -ModeName 'full'
    $snap = Get-NetworkSnapshot
    $report['network'] = $snap

    Write-Section 'NetCheck full report'
    Write-Info ('Test time : ' + $report.generatedAt)
    Write-Info ('Egress path : ' + (Get-TunnelSummary -Snapshot $snap))
    Show-NetworkSnapshot -Snapshot $snap

    Write-Section 'Basic connectivity: Ping / DNS / Captive Portal'
    $pings = Get-PingTests -Gateway $snap.gateway
    $report['pingTests'] = $pings
    Show-PingTests -PingTests $pings
    $dnsTests = Test-DnsResolution
    $report['dnsTests'] = $dnsTests
    Show-DnsResolution -DnsTests $dnsTests
    $portal = Test-CaptivePortal
    $report['portal'] = $portal
    Show-CaptivePortal -Portal $portal

    Write-Section 'Egress IP, location and leaks'
    $eg = Get-EgressGeo
    $report['egress'] = $eg
    Show-EgressGeo -Egress $eg

    $v6 = Test-IPv6Leak -Egress $eg -TunnelActive ([bool]$snap.tunnelActive) -LocalIpv6 (Get-LocalIpv6List -Snapshot $snap)
    $report['ipv6'] = $v6
    Show-IPv6Leak -Ipv6 $v6

    $dl = $null
    if ($script:NoDnsLeakFlag) {
        Write-SubSection 'DNS leak test (bash.ws)'
        Write-Info 'Skipped by the -NoDnsLeak switch.'
    } else {
        $dl = Test-DnsLeak
        $report['dnsLeak'] = $dl
        Show-DnsLeak -DnsLeak $dl -TunnelActive ([bool]$snap.tunnelActive) -ExitCountryCode ([string]$eg.countryCode)
    }

    $services = Get-ServicesConfig
    $svcResults = Invoke-ServiceProbes -Services $services
    $report['services'] = $svcResults
    Show-ServiceResults -ServiceResults $svcResults

    $ag = Get-AntigravityVerdict -Egress $eg -ServiceResults $svcResults -TunnelActive ([bool]$snap.tunnelActive) -Ipv6 $v6 -DnsLeak $dl
    $report['antigravity'] = $ag
    Show-AntigravityVerdict -Ag $ag

    if ($script:NoSpeedFlag) {
        Write-SubSection 'Speed test (Cloudflare)'
        Write-Info 'Skipped by the -NoSpeed switch.'
    } else {
        $speed = Test-Speed
        $report['speed'] = $speed
        Show-Speed -Speed $speed
    }

    $diag = Get-Diagnosis -Context $report
    $report['diagnosis'] = $diag
    Show-Diagnosis -Diagnosis $diag
    return $report
}

# ---------------------------------------------------------------------------
#  Interactive menu
# ---------------------------------------------------------------------------
function Write-MenuText {
    param([string]$Text = '', [string]$Color = 'Gray')
    if ($script:ColorEnabled -and $Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}

function Show-MenuScreen {
    $lines = @(
        '',
        '  ================================================================',
        ('   NetCheck v' + $script:AppVersion + '  |  Network, VPN and AI service checker'),
        '  ================================================================',
        '',
        '   1) Full test (network + VPN + leaks + AI services + speed)',
        '   2) VPN and leak test (egress IP, IPv6, DNS)',
        '   3) AI services and Antigravity test',
        '   4) Speed test',
        '   5) Local network information',
        '   6) Safe network repair (with backup)',
        '   7) Backup network settings only',
        '   8) Show saved reports',
        '   0) Exit',
        ''
    )
    foreach ($l in $lines) { Write-MenuText -Text $l -Color 'Cyan' }
    Write-MenuText -Text ('  Tool folder : ' + $script:ScriptDir) -Color 'DarkGray'
    Write-MenuText -Text ('  Reports     : ' + $script:LogsDir) -Color 'DarkGray'
    if (-not $script:IsAdmin) { Write-MenuText -Text '  Current access : standard user (some repair steps require Administrator)' -Color 'DarkGray' }
    Write-MenuText -Text ''
}

function Show-SavedLogs {
    Write-MenuText -Text ''
    Write-MenuText -Text ('  Saved reports in : ' + $script:LogsDir) -Color 'Cyan'
    if (-not (Test-Path -LiteralPath $script:LogsDir)) {
        Write-MenuText -Text '  No reports have been saved yet.' -Color 'Gray'
        return
    }
    $files = @(Get-ChildItem -LiteralPath $script:LogsDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 15)
    if ($files.Count -eq 0) {
        Write-MenuText -Text '  No reports have been saved yet.' -Color 'Gray'
        return
    }
    foreach ($f in $files) {
        $line = "   {0}  {1,8} KB  {2}" -f $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), (Format-Num ($f.Length / 1KB) '0.0'), $f.Name
        Write-MenuText -Text $line -Color 'Gray'
    }
    if (Test-Path -LiteralPath (Join-Path $script:LogsDir 'backups')) {
        $bkCount = @(Get-ChildItem -LiteralPath (Join-Path $script:LogsDir 'backups') -Directory -ErrorAction SilentlyContinue).Count
        Write-MenuText -Text ("   Backups folder : logs\backups  (" + $bkCount + " items)") -Color 'DarkGray'
    }
}

function Wait-MenuEnter {
    try {
        $r = Read-Host '  Press Enter to return to the menu...'
        if ($null -eq $r) { return $false }
        return $true
    } catch { return $false }
}

function Complete-MenuAction {
    param($Report, [string]$ModeName)
    if ($null -eq $Report) { return $true }
    if (-not $script:NoReportFlag) {
        $saved = Save-Report -ModeName $ModeName -Report $Report
        Write-Line ''
        if ($saved.text) {
            Write-Ok ('Report saved : ' + $saved.text)
            Write-Info ('JSON file : ' + $saved.json)
        }
    } else {
        Write-Line ''
        Write-Info 'Report saving is disabled (-NoReport).'
    }
    return (Wait-MenuEnter)
}

function Start-Menu {
    while ($true) {
        try { Show-MenuScreen } catch { }
        $choice = $null
        try { $choice = Read-Host '  Your choice' } catch { break }
        if ($null -eq $choice) { break }
        $sel = ([string]$choice).Trim()
        if ($sel -eq '') { continue }
        if ($sel -eq '0' -or $sel -eq 'q' -or $sel -eq 'exit') { break }
        $keepGoing = $true
        try {
            switch ($sel) {
                '1' { $rep = Invoke-ModeFull;     $keepGoing = Complete-MenuAction -Report $rep -ModeName 'full' }
                '2' { $rep = Invoke-ModeVpn;      $keepGoing = Complete-MenuAction -Report $rep -ModeName 'vpn' }
                '3' { $rep = Invoke-ModeServices; $keepGoing = Complete-MenuAction -Report $rep -ModeName 'services' }
                '4' { $rep = Invoke-ModeSpeed;    $keepGoing = Complete-MenuAction -Report $rep -ModeName 'speed' }
                '5' { $rep = Invoke-ModeInfo;     $keepGoing = Complete-MenuAction -Report $rep -ModeName 'info' }
                '6' { $rep = Invoke-ModeRepair;   $keepGoing = Complete-MenuAction -Report $rep -ModeName 'repair' }
                '7' { $rep = Invoke-ModeBackup;   $keepGoing = Complete-MenuAction -Report $rep -ModeName 'backup' }
                '8' { Show-SavedLogs; $keepGoing = Wait-MenuEnter }
                default {
                    Write-MenuText -Text '  Invalid option. Enter a number from 0 to 8.' -Color 'Yellow'
                    Start-Sleep -Milliseconds 800
                }
            }
        } catch {
            Write-MenuText -Text ('  Error running action : ' + $_.Exception.Message) -Color 'Red'
            try { $null = Read-Host '  Press Enter to return to the menu...' } catch { break }
        }
        if (-not $keepGoing) { break }
    }
}

# ===========================================================================
#  MAIN
# ===========================================================================
Initialize-Console
$script:IsAdmin = Test-IsAdmin
$script:NetCmdlets = $false
$script:ResolveDnsCmdlet = $false
try {
    $script:NetCmdlets = ([bool](Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) -and [bool](Get-Command Get-NetRoute -ErrorAction SilentlyContinue) -and [bool](Get-Command Get-NetIPInterface -ErrorAction SilentlyContinue))
} catch { $script:NetCmdlets = $false }
try { $script:ResolveDnsCmdlet = [bool](Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) } catch { $script:ResolveDnsCmdlet = $false }

try {
    $cc = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($cc) { $script:CurlExe = [string]$cc.Source }
} catch { }
if (-not $script:CurlExe) {
    try {
        $candidate = Join-Path $env:SystemRoot 'System32\curl.exe'
        if (Test-Path -LiteralPath $candidate) { $script:CurlExe = $candidate }
    } catch { }
}

$script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("NetCheck-{0}-{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
try { [void](New-Item -ItemType Directory -Path $script:TempDir -Force) } catch { }

if ($script:CurlExe) {
    try {
        $vr = Invoke-ProcessCapture -FilePath $script:CurlExe -ArgumentList @('-V') -TimeoutMs 5000
        if ([string]$vr.StdOut -match '(?i)Schannel') { $script:CurlNoRevoke = $true }
    } catch { }
}

$exitCode = 0
try {
    # In Windows PowerShell 5.1 stdout is not UTF-8 by default; JSON output must be explicitly UTF-8
    if ($script:JsonOutput) {
        try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding -ArgumentList $false } catch { }
    }
    if (-not $script:CurlExe) {
        $msg = 'curl.exe was not found; HTTP/HTTPS tests may fail. (Windows 10 1803+ usually includes curl.exe)'
        if ($script:JsonOutput) { [Console]::Error.WriteLine($msg) } else { Write-Warn $msg }
    }

    if ($Mode -eq 'menu') {
        if ($script:JsonOutput) {
            [Console]::Error.WriteLine('The -Json mode is not compatible with the interactive menu; specify a Mode: full, vpn, services, speed, info, repair, backup')
            $exitCode = 2
        } else {
            Start-Menu
        }
    } else {
        $report = $null
        switch ($Mode) {
            'full'     { $report = Invoke-ModeFull }
            'vpn'      { $report = Invoke-ModeVpn }
            'services' { $report = Invoke-ModeServices }
            'speed'    { $report = Invoke-ModeSpeed }
            'repair'   { $report = Invoke-ModeRepair }
            'info'     { $report = Invoke-ModeInfo }
            'backup'   { $report = Invoke-ModeBackup }
        }
        if ($null -ne $report) {
            $saved = Save-Report -ModeName $Mode -Report $report
            if ($script:JsonOutput) {
                [Console]::Out.WriteLine(($report | ConvertTo-Json -Depth 14))
            } else {
                Write-Line ''
                if ($saved.text) {
                    Write-Ok ('Report saved : ' + $saved.text)
                    Write-Info ('JSON file : ' + $saved.json)
                } elseif ($script:NoReportFlag) {
                    Write-Info 'Report saving is disabled (-NoReport).'
                }
            }
        }
    }
} catch {
    $errMsg = [string]$_.Exception.Message
    if ($script:JsonOutput) {
        $errObj = [ordered]@{ tool = $script:AppName; version = $script:AppVersion; mode = $Mode; error = $errMsg; logFile = ''; jsonFile = '' }
        [Console]::Out.WriteLine(($errObj | ConvertTo-Json -Depth 4))
    } else {
        Write-Line ''
        Write-Fail ('Unexpected error : ' + $errMsg)
        try { Write-Info ([string]$_.ScriptStackTrace) } catch { }
    }
    $exitCode = 1
} finally {
    Remove-TempDir
}
exit $exitCode
