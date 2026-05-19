<#
.SYNOPSIS
    NetSuperTool - combined LAN scanner + device identity spoofer.

.DESCRIPTION
    One menu:
      1. Scan LAN              - list every device with IP, MAC, name, vendor
      2. Change identity       - spoof MAC + DHCP hostname with vendor profiles
      3. Restore identity      - undo any previous spoof
      4. Exit

    Self-elevates on launch. Saves a state file so restore always works.
#>

# ----------------------------------------------------------------
# Self-elevate
# ----------------------------------------------------------------
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Re-launching as Administrator..." -ForegroundColor Yellow
    $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
    $invokeArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$scriptPath`"")
    Start-Process -FilePath powershell.exe -ArgumentList $invokeArgs -Verb RunAs
    exit
}

# ----------------------------------------------------------------
# Paths
# ----------------------------------------------------------------
function Get-ScriptDir {
    if ($PSScriptRoot) { return $PSScriptRoot }
    if ($MyInvocation.MyCommand.Path) {
        $p = Split-Path -Parent $MyInvocation.MyCommand.Path
        if ($p) { return $p }
    }
    # PS2EXE compiled binary path
    try {
        $entry = [System.Reflection.Assembly]::GetEntryAssembly()
        if ($entry -and $entry.Location) { return Split-Path -Parent $entry.Location }
    } catch {}
    try {
        $base = [System.AppDomain]::CurrentDomain.BaseDirectory
        if ($base) { return $base.TrimEnd('\','/') }
    } catch {}
    return (Get-Location).Path
}
$ScriptDir = Get-ScriptDir
$StateFile = Join-Path $ScriptDir 'supertool_state.json'
$CsvFile   = Join-Path $ScriptDir 'supertool_lastscan.csv'
$TxtFile   = Join-Path $ScriptDir 'supertool_lastscan.txt'

# ----------------------------------------------------------------
# Registry paths
# ----------------------------------------------------------------
$TcpipParams  = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
$NicClassRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'

# ----------------------------------------------------------------
# OUI table - used for both vendor lookup AND for generating
# vendor-realistic MACs in the spoofer.
# ----------------------------------------------------------------
$VendorOuis = [ordered]@{}
function Register-Vendor {
    param([string]$Vendor, [string[]]$Ouis)
    $VendorOuis[$Vendor] = @($Ouis | ForEach-Object { $_.ToUpper() })
}

Register-Vendor 'Apple'         @('000A27','000D93','0016CB','001B63','001EC2','001F5B','00214F','00254B','00264A','28CFDA','28E14C','3C0754','60C547','64200C','7831C1','98E0D9','A45E60','D8BB2C','F0DBE2','F4F15A')
Register-Vendor 'Samsung'       @('0007AB','000DE5','001632','001A8A','002399','085A11','181EB0','184617','24DB67','380197','5C0A5B','781FDB','8425DB','9C027A','AC3613','BC1485','C8198F','E8508B','F40E22')
Register-Vendor 'Intel'         @('001302','001CBF','001F3B','0024D7','1C659D','3413E8','64D4DA','7C7A91','90E2BA','A0A8CD','B46D83','F83441','D850E6','F875A4','8C5577','5CE0C5')
Register-Vendor 'Microsoft'     @('00125A','001DD8','002248','0050F2','28186F','485D60','60453E','7C1E52','9C7BD2','C83F26','D89EF3','F01DBC')
Register-Vendor 'Google'        @('001A11','002241','08D4B4','3C5AB4','6CAD3F','94EB2C','A4778A','D4F547','F4F5D8','F8FFC2')
Register-Vendor 'Amazon'        @('001124','0CDC7E','341387','38F73D','40A36B','44650D','5052D1','68DBF5','747548','847A88','A0D0DC','F8E61A')
Register-Vendor 'Roku'          @('AC3A7A','B0A737','B83E59','BCD7D4','CC6DA0','D8313C','DC3A5E')
Register-Vendor 'Sony'          @('0013A9','001A80','30F9ED','54FA3E','5C5D40','7CB21B','845B12','A4C361','D8D43C')
Register-Vendor 'Nintendo'      @('001656','0017AB','001AE9','0019FD','0022AA','00248D','002709','0CFE45','606BFF','7C1DE2','98B6E9','A4C0E1','B88AEC')
Register-Vendor 'Huawei'        @('001882','00259E','00465B','0CD6BD','143F66','2C5BB8','4C5499','5C7D5E','78F557','A0F479','D03704','F89A91')
Register-Vendor 'Xiaomi'        @('0C1DAF','188796','28E31F','3CBD3E','50EC50','648919','7C49EB','98FAE3','9C99A0','AC5A14','C46AB7','F8A45F')
Register-Vendor 'OnePlus'       @('64A2F9','94652D','C0EEFB','F0B61E')
Register-Vendor 'LG'            @('001E75','0026E2','0CBC9F','38B4D3','58A2B5','645AED','94358B','98D6F7','C49A02','CC2D8C')
Register-Vendor 'Lenovo'        @('00215C','244BFE','5C260A','705AB6','9C2A70','C8D9D2','D89EF3','E89D87')
Register-Vendor 'Dell'          @('001422','001D09','002564','00BD3A','246E96','3417EB','5CF9DD','98E743','A41F72','D481D7','F8B156')
Register-Vendor 'HP'            @('001083','0016B9','0021F7','0023AE','00306E','308D99','3863BB','5C8A38','6CC217','94572C','9C8E99','B05ADA','D89D67','EC9A74')
Register-Vendor 'Asus'          @('001321','001E8C','002618','049226','305A3A','382C4A','50465D','60A44C','881314','9C5C8E','AC9E17','BCEE7B','D45D64','F46D04')
Register-Vendor 'Acer'          @('00027E','001A92','00B0D0','002417','3431C4','5C514F','B05CE5','C0382C','C81F66','D826B9','E4BAD9')
Register-Vendor 'MSI'           @('00163E','3052CB','40167E','50EBF6','744AA4','D43D7E','D8CB8A','F0761C')
Register-Vendor 'Realtek'       @('001CC0','0014D1','525400','7C2A31','B05CDA')
Register-Vendor 'Cisco'         @('000142','0007EB','001839','0024C4','0026CB','048D38','0CD996','405539','78DA6E','F866F2','0023ED')
Register-Vendor 'Meraki'        @('0018BA','882E5A','F8F005','58A0C7','E0CB4E','C46E1F')
Register-Vendor 'Netgear'       @('000FB5','001B2F','001E2A','002510','0026F2','20E52A','28C68E','30469A','384CB8','4884C7','4C60DE','6CB0CE','9C3DCF','A040A0','C00378','C40415','DCEF09','E0469A','E84F25','FCFB7E')
Register-Vendor 'TP-Link'       @('0027CE','005F67','1031DA','1C61B4','1CFA68','3460F9','3C8488','40169F','502B73','5CCFA9','60E327','78A351','7CE2CA','98DAC4','A42BB0','AC15A2','B0BE76','B0BFE5','C006C3','C0C9E3','C46E7B','CC32E5','D8076B','EC086B','F0F249','F4F26D')
Register-Vendor 'D-Link'        @('001E58','002191','14D64D','1CAFF7','2C5D93','340804','3C1E04','5CD998','78321B','7898E8','84C9B2','90948A','A0AB1B','AC5D10','B8A386','C8BE19','CCB255','EC2280','FC7516')
Register-Vendor 'Ubiquiti'      @('002722','0418D6','24A43C','44D9E7','687251','782BCB','802AA8','B4FBE4','DC9FDB','E063DA','E4380E','F09FC2','FCECDA')
Register-Vendor 'Aruba'         @('000B86','24DEC6','40E3D6','6C0B84','9C1C12','94B40F','B86A65','D8C7C8','E04E68','F0CE5B')
Register-Vendor 'Linksys'       @('001839','002129','0014BF','0018F8','001A70','002354','00256B','60381F','94103E','E83A12')
Register-Vendor 'Ring'          @('B47C9C','F0455E','FCA13E')
Register-Vendor 'Sonos'         @('000E58','5CAAFD','94994A','B8E937','F08D27')
Register-Vendor 'Philips Hue'   @('001788','9CAA1B','EC1BBD')
Register-Vendor 'Hikvision'     @('001246','283928','40B395','44196F','4C112B','58507B','6C0A0E','98D863','C0511D','C414A8','DCDB48','F84DFC')
Register-Vendor 'Nest'          @('18B430','64166D','F0D1A9')
Register-Vendor 'Tesla'         @('4CFCAA','845C93','98ED5C','DC4404','E8AC07')
Register-Vendor 'Raspberry Pi'  @('B827EB','DCA632','E45F01','28CDC1','D83ADD')
Register-Vendor 'Espressif'     @('246F28','2C3AE8','3C71BF','4827E2','4C11AE','5453ED','7CDFA1','840D8E','84F3EB','9C9C1F','A020A6','AC0BFB','B4E62D','CCDBA7','E09806','F45EAB','F4CFA2')

# Reverse lookup: OUI -> vendor
$OuiLookup = @{}
foreach ($k in $VendorOuis.Keys) {
    foreach ($o in $VendorOuis[$k]) { $OuiLookup[$o] = $k }
}

# ----------------------------------------------------------------
# Spoof profiles - pair MAC pool with realistic hostname templates
# ----------------------------------------------------------------
$FirstNames = @('Alex','Jordan','Sam','Taylor','Casey','Morgan','Drew','Avery','Riley','Quinn')

$SpoofProfiles = [ordered]@{
    Apple    = @{ Names = @('iPhone','iPad','iPad-Pro','MacBook-Pro','MacBook-Air','Mac-mini','{name}s-iPhone','{name}s-MacBook-Pro','{name}s-iPad','Apple-TV-{rand4}'); Desc = 'Apple device (iPhone / Mac / iPad)' }
    Samsung  = @{ Names = @('Galaxy-S24','Galaxy-S23','Galaxy-Note20','Galaxy-Tab-S9','SM-G991B','SM-A546B','Galaxy-Watch6','SAMSUNG-TV','SmartThings-Hub'); Desc = 'Samsung device (Galaxy phone/tab/TV)' }
    Intel    = @{ Names = @('DESKTOP-{rand6}','LAPTOP-{rand6}','WIN-{rand6}','PC-{rand6}'); Desc = 'Generic Windows PC' }
    Cisco    = @{ Names = @('RV340','SG350','AP-{rand4}','MX-{rand4}','Cisco-{rand4}','Meraki-{rand4}'); Desc = 'Cisco / Meraki networking gear' }
    Roku     = @{ Names = @('Roku-Ultra','Roku-Stick','Roku-{rand4}','Living-Room-TV','Bedroom-Roku'); Desc = 'Roku streaming device' }
    Nest     = @{ Names = @('Nest-Thermostat','Nest-Cam-{rand4}','Nest-Mini','Nest-Hub'); Desc = 'Google Nest IoT device' }
    Generic  = @{ Names = @('device-{rand6}','client-{rand6}','host-{rand6}'); Desc = 'Locally-administered random MAC (max compatibility)' }
}

# ----------------------------------------------------------------
# Shared helpers
# ----------------------------------------------------------------
function New-RandomHex {
    param([int]$Bytes)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Bytes; $i++) {
        [void]$sb.Append(('{0:X2}' -f (Get-Random -Minimum 0 -Maximum 256)))
    }
    return $sb.ToString()
}

function Format-Mac { param([string]$Mac); return ($Mac -replace '(..)', '$1:').TrimEnd(':') }

function Get-VendorFromMac {
    param([string]$Mac)
    if (-not $Mac) { return '' }
    $clean = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($clean.Length -lt 6) { return '' }
    $oui = $clean.Substring(0, 6)
    if ($OuiLookup.ContainsKey($oui)) { return $OuiLookup[$oui] }
    # Detect locally-administered (randomized) MACs
    $firstByte = [Convert]::ToInt32($clean.Substring(0, 2), 16)
    if (($firstByte -band 0x02) -ne 0) { return '(randomized)' }
    return ''
}

# Download IEEE OUI database for full vendor lookup (~3 MB, cached 30 days)
function Initialize-OuiDatabase {
    $cachePath = Join-Path $ScriptDir 'oui.csv'
    $needs = -not (Test-Path $cachePath)
    if (-not $needs) {
        $age = ((Get-Date) - (Get-Item $cachePath).LastWriteTime).TotalDays
        if ($age -gt 30) { $needs = $true }
    }
    if ($needs) {
        Write-Host "Downloading IEEE OUI database (one-time, ~3 MB)..." -ForegroundColor Yellow
        try {
            $orig = [Net.ServicePointManager]::SecurityProtocol
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri 'https://standards-oui.ieee.org/oui/oui.csv' -OutFile $cachePath -UseBasicParsing -TimeoutSec 60
            [Net.ServicePointManager]::SecurityProtocol = $orig
            Write-Host "OUI database cached at $cachePath" -ForegroundColor Green
        } catch {
            Write-Host "Could not download OUI database: $_" -ForegroundColor Red
            Write-Host "Falling back to embedded vendor list (limited coverage)." -ForegroundColor DarkYellow
            return
        }
    }
    try {
        $rows = Import-Csv -Path $cachePath
        $loaded = 0
        foreach ($r in $rows) {
            $assign = $r.Assignment
            $name   = $r.'Organization Name'
            if ($assign -and $name) {
                $OuiLookup[$assign.ToUpper()] = $name
                $loaded++
            }
        }
        Write-Host ("Loaded {0} OUI entries." -f $loaded) -ForegroundColor DarkGray
    } catch {
        Write-Host "Failed to parse OUI database: $_" -ForegroundColor Red
    }
}

# Fetch HTTP titles / Server headers in parallel as another name source.
# Catches routers, printers, NAS, TVs, anything with a web UI.
function Get-HttpTitlesParallel {
    param([string[]]$Ips, [int]$DeadlineSec = 5)
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    try {
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.ServerCertificateCustomValidationCallback = { $true }
        $handler.AllowAutoRedirect = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(2)
        $client.DefaultRequestHeaders.UserAgent.ParseAdd('NetSuperTool/1.0')
    } catch { return @{} }

    $tasks = @()
    foreach ($ip in $Ips) {
        try {
            $task = $client.GetAsync("http://$ip/", [Net.Http.HttpCompletionOption]::ResponseHeadersRead)
            $tasks += [PSCustomObject]@{ Ip = $ip; Task = $task }
        } catch {}
    }

    $deadline = (Get-Date).AddSeconds($DeadlineSec)
    foreach ($t in $tasks) {
        $remainingMs = [int](($deadline - (Get-Date)).TotalMilliseconds)
        if ($remainingMs -lt 50) { $remainingMs = 50 }
        try { [void]$t.Task.Wait($remainingMs) } catch {}
    }

    $titles = @{}
    foreach ($t in $tasks) {
        try {
            if (-not $t.Task.IsCompleted -or $t.Task.IsFaulted -or $t.Task.IsCanceled) { continue }
            $resp = $t.Task.Result
            $name = $null

            # Try server header first
            if ($resp.Headers.Server) {
                $name = ($resp.Headers.Server | Select-Object -First 1).Product.Name
            }

            # WWW-Authenticate realm (common on routers/printers)
            if (-not $name -and $resp.Headers.WwwAuthenticate) {
                foreach ($auth in $resp.Headers.WwwAuthenticate) {
                    if ($auth.Parameter -match 'realm="([^"]+)"') { $name = $matches[1]; break }
                }
            }

            # Title tag from body (cap body read for speed)
            if (-not $name -and $resp.Content) {
                $readTask = $resp.Content.ReadAsStringAsync()
                if ($readTask.Wait(1000)) {
                    $body = $readTask.Result
                    if ($body -and $body.Length -gt 0) {
                        $head = $body.Substring(0, [Math]::Min(8192, $body.Length))
                        if ($head -match '(?is)<title[^>]*>([^<]+)</title>') {
                            $name = $matches[1].Trim() -replace '\s+', ' '
                        }
                    }
                }
            }

            if ($name -and $name.Length -gt 0) {
                if ($name.Length -gt 40) { $name = $name.Substring(0, 37) + '...' }
                $titles[$t.Ip] = $name
            }
        } catch {}
    }
    try { $client.Dispose() } catch {}
    return $titles
}

function New-MacForProfile {
    param([string]$ProfileName)
    if ($ProfileName -eq 'Generic') {
        $first = (Get-Random -Minimum 0 -Maximum 256) -band 0xFE -bor 0x02
        return ('{0:X2}' -f $first) + (New-RandomHex 5)
    }
    $pool = $VendorOuis[$ProfileName]
    $oui  = $pool | Get-Random
    return $oui + (New-RandomHex 3)
}

function Expand-NameTemplate {
    param([string]$Template)
    $n = $Template
    $n = $n -replace '\{rand4\}', (New-RandomHex 2)
    $n = $n -replace '\{rand6\}', (New-RandomHex 3)
    $n = $n -replace '\{name\}',  ($FirstNames | Get-Random)
    return $n
}

function New-HostnameForProfile {
    param([string]$ProfileName)
    Expand-NameTemplate ($SpoofProfiles[$ProfileName].Names | Get-Random)
}

function Find-AdapterRegistryKey {
    param([string]$InterfaceGuid)
    Get-ChildItem $NicClassRoot -ErrorAction SilentlyContinue | ForEach-Object {
        $netCfg = (Get-ItemProperty -Path $_.PSPath -Name NetCfgInstanceId -ErrorAction SilentlyContinue).NetCfgInstanceId
        if ($netCfg -eq $InterfaceGuid) { return $_ }
    } | Select-Object -First 1
}

function Get-CurrentHostname {
    $h = Get-ItemProperty -Path $TcpipParams -Name Hostname -ErrorAction SilentlyContinue
    if ($h) { return $h.Hostname }
    return $env:COMPUTERNAME
}

function Restart-AdapterAndRenew {
    param($Adapter)
    Write-Host ""
    Write-Host "Restarting adapter (brief disconnect)..." -ForegroundColor Yellow
    Disable-NetAdapter -Name $Adapter.Name -Confirm:$false
    Start-Sleep -Seconds 2
    Enable-NetAdapter -Name $Adapter.Name -Confirm:$false
    Start-Sleep -Seconds 3
    Write-Host "Releasing and renewing DHCP lease..."
    ipconfig /release $Adapter.Name 2>&1 | Out-Null
    Start-Sleep -Seconds 1
    ipconfig /renew   $Adapter.Name 2>&1 | Out-Null
    Start-Sleep -Seconds 2
}

function Select-Adapter {
    $adapters = Get-NetAdapter | Where-Object { $_.Status -ne 'Not Present' } |
        Sort-Object @{Expression = { if ($_.PhysicalMediaType -like '*802.11*') { 0 } else { 1 } }}, Name
    if ($adapters.Count -eq 0) { return $null }

    Write-Host ""
    Write-Host "=== Network Adapters ===" -ForegroundColor Cyan
    for ($i = 0; $i -lt $adapters.Count; $i++) {
        $a = $adapters[$i]
        $tag = if ($a.PhysicalMediaType -like '*802.11*') { '[Wi-Fi] ' }
               elseif ($a.PhysicalMediaType -like '*Ethernet*') { '[Eth]   ' }
               else { '[?]     ' }
        Write-Host ("  {0,2}. {1}{2,-30}  MAC: {3}  ({4})" -f $i, $tag, $a.Name, $a.MacAddress, $a.Status)
    }
    Write-Host ""
    $pick = Read-Host "Pick adapter number"
    if ($pick -notmatch '^\d+$' -or [int]$pick -ge $adapters.Count) { return $null }
    return $adapters[[int]$pick]
}

# ================================================================
# MODE 1 - LAN SCAN
# ================================================================
function Resolve-NetBIOSName {
    param([string]$Ip)
    try {
        $out = nbtstat -A $Ip 2>$null
        foreach ($line in $out) {
            if ($line -match '^\s*(\S+)\s+<00>\s+UNIQUE') { return $matches[1] }
        }
    } catch {}
    return $null
}

function Resolve-DnsReverse {
    param([string]$Ip)
    try {
        $r = Resolve-DnsName -Name $Ip -ErrorAction SilentlyContinue -QuickTimeout -DnsOnly
        if ($r) { return ($r.NameHost -replace '\.$','') }
    } catch {}
    return ''
}

# Spawn nbtstat processes for all IPs in parallel, collect with a global deadline.
# Sequential nbtstat hangs for tens of seconds when one device firewalls NetBIOS.
function Get-NetBIOSNamesParallel {
    param([string[]]$Ips, [int]$DeadlineSec = 3)
    $procs = @()
    foreach ($ip in $Ips) {
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName               = 'nbtstat.exe'
            $psi.Arguments              = "-A $ip"
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError  = $true
            $psi.UseShellExecute        = $false
            $psi.CreateNoWindow         = $true
            $p = [System.Diagnostics.Process]::Start($psi)
            $procs += [PSCustomObject]@{ Ip = $ip; Proc = $p }
        } catch {}
    }
    $deadline = (Get-Date).AddSeconds($DeadlineSec)
    foreach ($t in $procs) {
        $remainingMs = [int](($deadline - (Get-Date)).TotalMilliseconds)
        if ($remainingMs -lt 50) { $remainingMs = 50 }
        try { [void]$t.Proc.WaitForExit($remainingMs) } catch {}
    }
    $names = @{}
    foreach ($t in $procs) {
        if (-not $t.Proc.HasExited) {
            try { $t.Proc.Kill() } catch {}
            continue
        }
        try {
            $out = $t.Proc.StandardOutput.ReadToEnd()
            foreach ($line in ($out -split "`r?`n")) {
                if ($line -match '^\s*(\S+)\s+<00>\s+UNIQUE') {
                    $names[$t.Ip] = $matches[1]
                    break
                }
            }
        } catch {}
    }
    return $names
}

function Invoke-LanScan {
    $defaultRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                    Sort-Object RouteMetric | Select-Object -First 1
    if (-not $defaultRoute) {
        Write-Host "No default route - not connected to a network." -ForegroundColor Red
        return
    }
    $gateway = $defaultRoute.NextHop
    $ifIndex = $defaultRoute.ifIndex
    $adapter = Get-NetAdapter -InterfaceIndex $ifIndex
    $cfg     = Get-NetIPConfiguration -InterfaceIndex $ifIndex
    $ipv4    = $cfg.IPv4Address | Select-Object -First 1
    $myIp    = $ipv4.IPAddress
    $prefix  = $ipv4.PrefixLength
    $myMac   = $adapter.MacAddress
    $parts   = $myIp -split '\.'
    $subnetBase = "$($parts[0]).$($parts[1]).$($parts[2])"

    Write-Host ""
    Write-Host "=== LAN Scan ===" -ForegroundColor Cyan
    Write-Host ("Adapter:  {0} ({1})" -f $adapter.Name, $adapter.PhysicalMediaType)
    Write-Host ("My IP:    {0}/{1}" -f $myIp, $prefix)
    Write-Host ("My MAC:   {0}" -f $myMac)
    Write-Host ("Gateway:  {0}" -f $gateway)
    Write-Host ""

    # Multi-method discovery in multiple rounds. ICMP alone misses phones/IoT/TVs
    # because they silently drop ping. We combine:
    #   1. ICMP ping        - catches PCs and routers
    #   2. TCP SYN probes   - forces ARP exchange even when port is closed
    #   3. SSDP M-SEARCH    - wakes UPnP devices (TVs, NAS, printers, routers)
    #   4. mDNS queries     - wakes Bonjour devices (Apple, Chromecast, IoT)
    # All run in parallel and we make 3 full rounds with long waits so even
    # slow / power-saving devices get caught.

    $tcpPorts = @(80, 443, 22, 8080, 5357, 53, 139, 445, 3389, 5000, 7000, 8009, 62078, 32400, 9100)

    function Send-SsdpProbe {
        try {
            $msg = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: ssdp:all`r`n`r`n"
            $b = [Text.Encoding]::ASCII.GetBytes($msg)
            $u = New-Object System.Net.Sockets.UdpClient
            $u.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
            $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Parse('239.255.255.250'), 1900)
            for ($i = 0; $i -lt 4; $i++) { [void]$u.Send($b, $b.Length, $ep); Start-Sleep -Milliseconds 100 }
            $u.Close()
        } catch {}
    }

    function Send-MdnsProbe {
        try {
            $b = [byte[]](
                0,0, 0,0, 0,1, 0,0, 0,0, 0,0,
                9,95,115,101,114,118,105,99,101,115,
                7,95,100,110,115,45,115,100,
                4,95,117,100,112,
                5,108,111,99,97,108, 0,
                0,12, 0,1
            )
            $u = New-Object System.Net.Sockets.UdpClient
            $u.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
            $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Parse('224.0.0.251'), 5353)
            for ($i = 0; $i -lt 3; $i++) { [void]$u.Send($b, $b.Length, $ep); Start-Sleep -Milliseconds 100 }
            $u.Close()
        } catch {}
    }

    function Send-IcmpSweep {
        param([string]$Base)
        $pings = @()
        for ($i = 1; $i -le 254; $i++) {
            $ip = "$Base.$i"
            $p = New-Object System.Net.NetworkInformation.Ping
            $pings += [PSCustomObject]@{ Ip = $ip; Task = $p.SendPingAsync($ip, 800) }
        }
        foreach ($t in $pings) { try { [void]$t.Task.Wait(1200) } catch {} }
    }

    function Send-TcpProbeSweep {
        param([string]$Base, [int[]]$Ports)
        $clients = New-Object System.Collections.Generic.List[object]
        for ($i = 1; $i -le 254; $i++) {
            $ip = "$Base.$i"
            foreach ($port in $Ports) {
                try {
                    $tcp = New-Object System.Net.Sockets.TcpClient
                    $tcp.NoDelay = $true
                    [void]$tcp.BeginConnect($ip, $port, $null, $null)
                    $clients.Add($tcp)
                } catch {}
            }
        }
        return $clients
    }

    Write-Host ""
    Write-Host "=== Deep Scan Mode (5 minutes) ===" -ForegroundColor Cyan
    Write-Host "Running continuous probes for 300 seconds to catch every device,"
    Write-Host "including phones in deep sleep, smart bulbs that only check in periodically,"
    Write-Host "and devices that join/leave the network during the window."
    Write-Host ""

    $accumulated = @{}
    $scanStart   = Get-Date
    $deadline    = $scanStart.AddSeconds(300)
    $round       = 0

    while ((Get-Date) -lt $deadline) {
        $round++
        $roundStart = Get-Date

        # Fire all probes in parallel
        Send-SsdpProbe
        Send-MdnsProbe
        $tcpClients = Send-TcpProbeSweep -Base $subnetBase -Ports $tcpPorts
        Send-IcmpSweep -Base $subnetBase

        # Wait for late responders. ~6-8s per round = ~40 rounds in 5 min
        $waitTill = $roundStart.AddSeconds(7)
        if ($waitTill -gt $deadline) { $waitTill = $deadline }
        while ((Get-Date) -lt $waitTill) { Start-Sleep -Milliseconds 250 }

        foreach ($c in $tcpClients) { try { $c.Close() } catch {} }

        # Snapshot ARP from both kernel neighbor table and `arp -a`
        $beforeCount = $accumulated.Count
        Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue |
            Where-Object { $_.State -in 'Reachable','Stale','Permanent' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' } |
            ForEach-Object {
                if ($_.IPAddress -like "$subnetBase.*") {
                    $accumulated[$_.IPAddress] = ($_.LinkLayerAddress -replace '-', ':').ToUpper()
                }
            }
        try {
            foreach ($line in (arp -a 2>$null)) {
                if ($line -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})\s+(dynamic|static)') {
                    $ip2  = $matches[1]
                    $mac2 = ($matches[2] -replace '-', ':').ToUpper()
                    if ($ip2 -like "$subnetBase.*" -and $mac2 -ne 'FF:FF:FF:FF:FF:FF' -and $mac2 -ne '00:00:00:00:00:00') {
                        $accumulated[$ip2] = $mac2
                    }
                }
            }
        } catch {}
        $newThisRound = $accumulated.Count - $beforeCount

        $elapsed   = [int](((Get-Date) - $scanStart).TotalSeconds)
        $remaining = [int](($deadline - (Get-Date)).TotalSeconds)
        if ($remaining -lt 0) { $remaining = 0 }
        $newTag = if ($newThisRound -gt 0) { (" (+{0} new)" -f $newThisRound) } else { "" }
        Write-Host ("  Round {0,2} | {1,3} devices{2} | elapsed {3,3}s | {4,3}s remaining" -f $round, $accumulated.Count, $newTag, $elapsed, $remaining) -ForegroundColor DarkGray
    }

    Write-Host ""
    Write-Host ("Discovery complete: {0} unique devices in {1} rounds over {2}s." -f $accumulated.Count, $round, [int](((Get-Date) - $scanStart).TotalSeconds)) -ForegroundColor Green

    # Convert accumulated ARP entries into the device map, filtering out
    # network/broadcast/multicast addresses.
    $devices = @{}
    foreach ($k in $accumulated.Keys) {
        if ($k -notlike "$subnetBase.*") { continue }
        $lastOctet = [int](($k -split '\.')[3])
        if ($lastOctet -eq 0 -or $lastOctet -eq 255) { continue }
        $firstOctet = [int](($k -split '\.')[0])
        if ($firstOctet -ge 224) { continue }
        $devices[$k] = @{ Ip = $k; Mac = $accumulated[$k] }
    }
    $devices[$myIp] = @{ Ip = $myIp; Mac = ($myMac -replace '-', ':').ToUpper() }

    $ips = @($devices.Keys)

    Write-Host ("Resolving NetBIOS names for {0} devices..." -f $devices.Count) -NoNewline
    $nbtNames = Get-NetBIOSNamesParallel -Ips $ips -DeadlineSec 5
    Write-Host " done."

    Write-Host "Fetching HTTP banners (web UIs)..." -NoNewline
    $httpTitles = Get-HttpTitlesParallel -Ips $ips -DeadlineSec 5
    Write-Host " done."

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($d in $devices.Values) {
        $name = $nbtNames[$d.Ip]
        if (-not $name) { $name = Resolve-DnsReverse $d.Ip }
        if (-not $name) { $name = $httpTitles[$d.Ip] }
        $vendor = Get-VendorFromMac $d.Mac
        $note = ''
        if ($d.Ip -eq $gateway) { $note = '<gateway>' }
        elseif ($d.Ip -eq $myIp) { $note = '<this PC>' }
        $rows.Add([PSCustomObject]@{
            Ip     = $d.Ip
            Mac    = $d.Mac
            Name   = if ($name)   { $name }   else { '-' }
            Vendor = if ($vendor) { $vendor } else { '-' }
            Note   = $note
        })
    }

    $sorted = $rows | Sort-Object { [int]( ($_.Ip -split '\.')[3] ) }

    # Build output as a string so console + file get the same thing
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("=== NetSuperTool LAN Scan ===")
    [void]$sb.AppendLine(("Scanned at: {0}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')))
    [void]$sb.AppendLine(("Adapter:    {0} ({1})" -f $adapter.Name, $adapter.PhysicalMediaType))
    [void]$sb.AppendLine(("My IP:      {0}/{1}" -f $myIp, $prefix))
    [void]$sb.AppendLine(("My MAC:     {0}" -f $myMac))
    [void]$sb.AppendLine(("Gateway:    {0}" -f $gateway))
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine(("=== Devices on {0}.0/24 ({1} found) ===" -f $subnetBase, $sorted.Count))
    [void]$sb.AppendLine("")
    $fmt = "{0,-16} {1,-19} {2,-28} {3,-16} {4}"
    [void]$sb.AppendLine(($fmt -f 'IP','MAC','Name','Vendor','Note'))
    [void]$sb.AppendLine(($fmt -f ('-'*16),('-'*19),('-'*28),('-'*16),('-'*10)))
    foreach ($r in $sorted) {
        $nameTrim = if ($r.Name.Length -gt 28) { $r.Name.Substring(0,25)+'...' } else { $r.Name }
        [void]$sb.AppendLine(($fmt -f $r.Ip, $r.Mac, $nameTrim, $r.Vendor, $r.Note))
    }

    # Console (colored)
    Write-Host ""
    Write-Host "=== Devices on $subnetBase.0/24 ($($sorted.Count) found) ===" -ForegroundColor Cyan
    Write-Host ""
    Write-Host ($fmt -f 'IP','MAC','Name','Vendor','Note') -ForegroundColor White
    Write-Host ($fmt -f ('-'*16),('-'*19),('-'*28),('-'*16),('-'*10))
    foreach ($r in $sorted) {
        $color = if ($r.Note -eq '<gateway>') { 'Yellow' } elseif ($r.Note -eq '<this PC>') { 'Cyan' } else { 'Gray' }
        $nameTrim = if ($r.Name.Length -gt 28) { $r.Name.Substring(0,25)+'...' } else { $r.Name }
        Write-Host ($fmt -f $r.Ip, $r.Mac, $nameTrim, $r.Vendor, $r.Note) -ForegroundColor $color
    }

    # Persist
    try { $sb.ToString() | Set-Content -Path $TxtFile -Encoding UTF8 } catch {}
    try { $sorted | Export-Csv -Path $CsvFile -NoTypeInformation -Encoding UTF8 } catch {}

    Write-Host ""
    Write-Host "TXT log:  $TxtFile" -ForegroundColor Green
    Write-Host "CSV:      $CsvFile" -ForegroundColor DarkGray
}

# ================================================================
# MODE 2 - IDENTITY SPOOF
# ================================================================
function Save-OriginalState {
    param($Adapter, $RegKeyPath)
    if (Test-Path $StateFile) {
        $existing = Get-Content $StateFile -Raw | ConvertFrom-Json
        if ($existing.InterfaceGuid -eq $Adapter.InterfaceGuid) { return $existing }
    }
    $state = [PSCustomObject]@{
        SavedAt       = (Get-Date).ToString('s')
        AdapterName   = $Adapter.Name
        InterfaceGuid = $Adapter.InterfaceGuid
        OriginalMac   = $Adapter.MacAddress
        OriginalHost  = Get-CurrentHostname
        RegKeyPath    = $RegKeyPath
    }
    $state | ConvertTo-Json | Out-File -FilePath $StateFile -Encoding UTF8
    return $state
}

function Invoke-IdentitySpoof {
    $adapter = Select-Adapter
    if (-not $adapter) { Write-Host "Cancelled." -ForegroundColor Red; return }
    $regKey = Find-AdapterRegistryKey -InterfaceGuid $adapter.InterfaceGuid
    if (-not $regKey) {
        Write-Host "Could not locate registry key for $($adapter.Name)." -ForegroundColor Red
        return
    }

    Write-Host ""
    Write-Host "=== Device Profile ===" -ForegroundColor Cyan
    $profileKeys = @($SpoofProfiles.Keys)
    for ($i = 0; $i -lt $profileKeys.Count; $i++) {
        Write-Host ("  {0}. {1,-8} - {2}" -f ($i+1), $profileKeys[$i], $SpoofProfiles[$profileKeys[$i]].Desc)
    }
    $customNum = $profileKeys.Count + 1
    Write-Host ("  {0}. Custom   - Type both MAC and hostname yourself" -f $customNum)
    Write-Host ""
    $mode = Read-Host "Pick option"
    if ($mode -notmatch '^\d+$') { Write-Host "Cancelled." -ForegroundColor Red; return }
    $idx = [int]$mode

    $newMac = $null; $newHostname = $null
    if ($idx -ge 1 -and $idx -le $profileKeys.Count) {
        $profileName = $profileKeys[$idx-1]
        $newMac      = New-MacForProfile $profileName
        $newHostname = New-HostnameForProfile $profileName
        while ($true) {
            Write-Host ""
            Write-Host "Generated identity:" -ForegroundColor Cyan
            Write-Host ("  MAC:      {0}" -f (Format-Mac $newMac)) -ForegroundColor Green
            Write-Host ("  Hostname: {0}" -f $newHostname) -ForegroundColor Green
            Write-Host ""
            Write-Host "  [Enter] accept   [r] re-roll   [n] edit hostname   [m] edit MAC"
            $choice = Read-Host "Choice"
            if ($choice -eq 'r') {
                $newMac      = New-MacForProfile $profileName
                $newHostname = New-HostnameForProfile $profileName
            } elseif ($choice -eq 'n') {
                $newHostname = Read-Host "New hostname"
            } elseif ($choice -eq 'm') {
                $c = (Read-Host "MAC (any separator)") -replace '[^0-9A-Fa-f]', ''
                if ($c.Length -eq 12) { $newMac = $c.ToUpper() } else { Write-Host "Must be 12 hex chars." -ForegroundColor Red }
            } else { break }
        }
    } elseif ($idx -eq $customNum) {
        $c = (Read-Host "Custom MAC (any separator)") -replace '[^0-9A-Fa-f]', ''
        if ($c.Length -ne 12) { Write-Host "Bad MAC." -ForegroundColor Red; return }
        $newMac      = $c.ToUpper()
        $newHostname = Read-Host "Custom hostname"
        if ([string]::IsNullOrWhiteSpace($newHostname)) { Write-Host "Bad hostname." -ForegroundColor Red; return }
    } else {
        Write-Host "Cancelled." -ForegroundColor Red; return
    }

    $original = Save-OriginalState -Adapter $adapter -RegKeyPath $regKey.PSPath

    Write-Host ""
    Write-Host "=== Applying ===" -ForegroundColor Cyan
    Write-Host ("Adapter:        {0}" -f $adapter.Name)
    Write-Host ("MAC      {0}  ->  {1}" -f $original.OriginalMac, (Format-Mac $newMac))
    Write-Host ("Hostname {0}  ->  {1}" -f $original.OriginalHost, $newHostname)

    Set-ItemProperty -Path $regKey.PSPath -Name NetworkAddress -Value $newMac -Type String
    Set-ItemProperty -Path $TcpipParams   -Name Hostname       -Value $newHostname
    Set-ItemProperty -Path $TcpipParams   -Name 'NV Hostname'  -Value $newHostname

    Restart-AdapterAndRenew -Adapter $adapter

    $after     = Get-NetAdapter -Name $adapter.Name
    $afterHost = Get-CurrentHostname
    $expected  = Format-Mac $newMac
    Write-Host ""
    Write-Host "=== Result ===" -ForegroundColor Cyan
    Write-Host ("MAC:        {0}" -f $after.MacAddress) -ForegroundColor Green
    Write-Host ("Hostname:   {0}" -f $afterHost)        -ForegroundColor Green
    if ($after.MacAddress -eq $expected -and $afterHost -eq $newHostname) {
        Write-Host ""
        Write-Host "Success. Router will see '$newHostname' / $expected." -ForegroundColor Green
    } else {
        if ($after.MacAddress -ne $expected) {
            Write-Host "WARNING: MAC did not change. Try the Generic profile." -ForegroundColor Yellow
        }
        if ($afterHost -ne $newHostname) {
            Write-Host "WARNING: Hostname not yet visible. May need another DHCP cycle." -ForegroundColor Yellow
        }
    }
}

# ================================================================
# MODE 3 - RESTORE
# ================================================================
function Invoke-Restore {
    if (-not (Test-Path $StateFile)) {
        Write-Host "No saved state to restore." -ForegroundColor Red
        return
    }
    $state = Get-Content $StateFile -Raw | ConvertFrom-Json
    Write-Host ""
    Write-Host "Restoring:" -ForegroundColor Yellow
    Write-Host ("  Adapter:   {0}" -f $state.AdapterName)
    Write-Host ("  MAC ->     {0}" -f $state.OriginalMac)
    Write-Host ("  Hostname ->{0}" -f $state.OriginalHost)

    Remove-ItemProperty -Path $state.RegKeyPath -Name NetworkAddress -ErrorAction SilentlyContinue
    Set-ItemProperty   -Path $TcpipParams      -Name Hostname     -Value $state.OriginalHost
    Set-ItemProperty   -Path $TcpipParams      -Name 'NV Hostname' -Value $state.OriginalHost

    $a = Get-NetAdapter -Name $state.AdapterName -ErrorAction SilentlyContinue
    if ($a) { Restart-AdapterAndRenew -Adapter $a }

    Remove-Item $StateFile -ErrorAction SilentlyContinue
    Write-Host ""
    Write-Host "Restore complete." -ForegroundColor Green
}

# ================================================================
# MAIN MENU
# ================================================================
function Show-MainMenu {
    Clear-Host
    Write-Host ""
    Write-Host " +---------------------------------------+" -ForegroundColor Cyan
    Write-Host " |          N E T S U P E R T O O L      |" -ForegroundColor Cyan
    Write-Host " |      LAN scan + identity spoofer      |" -ForegroundColor Cyan
    Write-Host " +---------------------------------------+" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  1. Scan LAN"           -ForegroundColor White
    Write-Host "  2. Change identity"    -ForegroundColor White
    Write-Host "  3. Restore identity"   -ForegroundColor White
    Write-Host "  4. Exit"               -ForegroundColor DarkGray
    Write-Host ""
    if (Test-Path $StateFile) {
        $s = Get-Content $StateFile -Raw | ConvertFrom-Json
        Write-Host (" [state]  adapter={0}  orig MAC={1}  orig host={2}" -f $s.AdapterName, $s.OriginalMac, $s.OriginalHost) -ForegroundColor DarkGray
        Write-Host ""
    }
}

Initialize-OuiDatabase

while ($true) {
    Show-MainMenu
    $choice = Read-Host "Pick"
    switch ($choice) {
        '1' { Invoke-LanScan       ; Write-Host ''; Read-Host 'Press Enter to return to menu' }
        '2' { Invoke-IdentitySpoof ; Write-Host ''; Read-Host 'Press Enter to return to menu' }
        '3' { Invoke-Restore       ; Write-Host ''; Read-Host 'Press Enter to return to menu' }
        '4' { break }
        default {
            Write-Host "Invalid choice." -ForegroundColor Red
            Start-Sleep -Seconds 1
        }
    }
    if ($choice -eq '4') { break }
}
