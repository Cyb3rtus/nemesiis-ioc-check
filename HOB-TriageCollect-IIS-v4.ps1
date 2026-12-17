<#
.SYNOPSIS
    HOB ICT Security - triage-collectie voor IIS-servers (NemesIIS / CVE-2026-142748). Versie 4.

.DESCRIPTION
    Variant van HOB-TriageCollect.ps1 voor IIS-webservers. Verzamelt:
      - Event logs (.evtx), registry-hives, autoruns, Amcache, SRUM, Prefetch, Scheduled Tasks,
        PowerShell-history en vluchtige data (processen, netwerk, services, accounts)
      - IIS: configuratie (applicationHost.config, config-history), IIS-logs, HTTPERR-logs,
        Failed Request Tracing, sites/apps/apppools/modules, bestandslijsten met hashes van de
        sitemappen en van Temporary ASP.NET Files, .NET-versie
      - NemesIIS-controles uit het HOB-adviesdocument: WinSxS-paden aspnet_webadmin,
        markerbestanden o_xxxxxx.txt, gp.exe/nw.exe, nieuwe webbestanden, zoekpatronen in de
        IIS-logs, trage 200-responses, kindprocessen van w3wp.exe en relevante events
    Alles komt in <OutRoot>\<COMPUTERNAME>-<UTC-tijd>.zip, met manifest, samenvatting en SHA256.

    BELANGRIJK
      - Zet -OutRoot op de aparte VHDX ("virtuele USB-stick"), niet op de systeemschijf.
        Zo schrijft het script zo weinig mogelijk op de schijf die onderzocht wordt.
      - Maak bij servers die uit staan EERST een kopie van de VHDX van de server (met hash),
        en start de server pas daarna op om dit script te draaien.
      - web.config wordt NIET gekopieerd (kan connectionstrings en de machineKey bevatten).
        Het script legt alleen vast of er een <machineKey> in staat en of die vast is ingesteld.
      - SentinelOne kan acties van dit script melden (reg save, esentutl /vss). Stem dat vooraf
        af met de beheerder; zet SentinelOne niet uit.

    Draaien als lokale administrator in Windows PowerShell 5.1 (Als administrator uitvoeren):
      powershell.exe -ExecutionPolicy Bypass -File C:\HOB-Triage\HOB-TriageCollect-IIS-v4.ps1 -OutRoot C:\HOB-Triage

.PARAMETER OutRoot
    Map voor de uitvoer. Verplicht. Gebruik de aparte VHDX, bijvoorbeeld E:\Triage.

.PARAMETER Since
    Begin van het onderzoeksvenster voor de NemesIIS-controles (nieuwe bestanden, events,
    logpatronen). Standaard 8 december 2026 00:00 UTC (publicatie van de patch).

.PARAMETER LogsSince
    IIS-, HTTPERR- en FREB-logs met een wijzigingsdatum vanaf deze datum worden gekopieerd.
    Standaard 1 oktober 2026.

.PARAMETER IncludeSamSecurity
    Neem ook de SAM- en SECURITY-hive mee (bevat credential-materiaal).

.PARAMETER AllEvtx
    Neem ook lege event logs mee.

.PARAMETER SkipProcessHashes
    Bereken geen SHA256 van proces-executables (sneller).

.PARAMETER KeepStaging
    Laat de ongezipte werkmap staan.

.PARAMETER SkipHives
    Sla het opslaan van de registry-hives (reg save) over. Gebruik dit als de EDR het script
    op dat punt blokkeert.

.PARAMETER SkipVss
    Sla het kopieren van Amcache en SRUM via een schaduwkopie (esentutl /vss) over.

.PARAMETER OnlyIIS
    Alleen vluchtige data, IIS en NemesIIS-controles. Slaat event logs, autoruns, artefacten en
    registry-hives over (bijvoorbeeld als die bij een eerdere run al zijn verzameld).

.NOTES
    Versie 4 (09-12-2026): 'appcmd list config' (globalModules/handlers) verwijderd; SentinelOne
    stopte versie 1 op die stap. Die gegevens staan ook in de gekopieerde applicationHost.config.
    Schakelaar -OnlyIIS toegevoegd.
    Versie 3 (09-12-2026): IIS- en NemesIIS-stappen direct na de vluchtige data, registry-hives
    als laatste, START-regel per stap in _collection.log, schakelaars -SkipHives en -SkipVss.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutRoot,
    [datetime]$Since     = '2026-12-08T00:00:00Z',
    [datetime]$LogsSince = '2026-10-01T00:00:00Z',
    [switch]$IncludeSamSecurity,
    [switch]$AllEvtx,
    [switch]$SkipProcessHashes,
    [switch]$KeepStaging,
    [switch]$SkipHives,
    [switch]$SkipVss,
    [switch]$OnlyIIS
)

$ScriptVersion = '4 (09-12-2026)'
$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# --- Voorbereiding -----------------------------------------------------------

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$name  = "$env:COMPUTERNAME-$stamp"
$stage = Join-Path $OutRoot $name
$zip   = Join-Path $OutRoot "$name.zip"
$log   = Join-Path $stage '_collection.log'

New-Item -ItemType Directory -Path $stage -Force | Out-Null

$script:FailCount = 0
$Summary  = New-Object System.Collections.Generic.List[object]
$Findings = New-Object System.Collections.Generic.List[string]

function Log {
    param([string]$Message)
    if ($Message -like 'FAIL*') { $script:FailCount++ }
    $line = '{0}Z {1}' -f (Get-Date).ToUniversalTime().ToString('s'), $Message
    Add-Content -Path $log -Value $line -Encoding UTF8
    Write-Host $line   # Write-Host i.p.v. Write-Output: anders vervuilt de logregel de returnwaarde van functies
}

function Finding {
    # Regel voor _nemesiis_checks.txt (de samenvatting van de controles)
    param([string]$Message)
    $Findings.Add($Message)
    Log "CHECK $Message"
}

function New-Dir {
    param([string]$Path)
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    return $Path
}

function Invoke-Step {
    param([string]$Name, [scriptblock]$Action)
    Log "START $Name"
    $start  = Get-Date
    $before = $script:FailCount
    try { & $Action } catch { Log "FAIL $Name : $($_.Exception.Message)" }
    $fails  = $script:FailCount - $before
    $status = 'OK'
    if ($fails -gt 0) { $status = "$fails FOUT(EN)" }
    $Summary.Add([pscustomobject]@{
        Stap     = $Name
        Status   = $status
        Seconden = [int]((Get-Date) - $start).TotalSeconds
    })
}

function Invoke-Native {
    param([string]$Name, [string]$Exe, [string[]]$ArgList, [string]$OutFile, [switch]$Soft)
    try {
        if ($OutFile) { & $Exe @ArgList 2>&1 | Out-File -FilePath $OutFile -Encoding utf8 }
        else          { & $Exe @ArgList 2>&1 | Out-Null }
        if ($LASTEXITCODE -eq 0) { Log "OK   $Name" }
        elseif ($Soft)           { Log "WARN $Name (exitcode $LASTEXITCODE)" }
        else                     { Log "FAIL $Name (exitcode $LASTEXITCODE)" }
    } catch {
        Log "FAIL $Name : $($_.Exception.Message)"
    }
}

function Save-Csv {
    # Schrijft het resultaat van een scriptblock als CSV naar de opgegeven map (standaard live\).
    param([string]$Name, [scriptblock]$Script, [string]$Dir = $liveDir)
    try {
        $rows = @(& $Script)
        $rows | Export-Csv -Path (Join-Path $Dir "$Name.csv") -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Log "OK   $(Split-Path $Dir -Leaf)\$Name ($($rows.Count) regels)"
        return $rows.Count
    } catch {
        Log "FAIL $(Split-Path $Dir -Leaf)\$Name : $($_.Exception.Message)"
        return -1
    }
}

function Copy-Safe {
    param([string]$Source, [string]$Destination)
    try {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
        return $true
    } catch {
        Log "FAIL copy $Source : $($_.Exception.Message)"
        return $false
    }
}

function Copy-Tree {
    # Kopieert bestanden uit een map (recursief) met behoud van submappen, optioneel vanaf een datum.
    param([string]$Source, [string]$Destination, [datetime]$ModifiedSince = [datetime]::MinValue, [string]$Filter = '*')
    $n = 0
    if (-not (Test-Path -LiteralPath $Source)) { return 0 }
    Get-ChildItem -LiteralPath $Source -Recurse -File -Force -Filter $Filter -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $ModifiedSince } |
        ForEach-Object {
            $rel = $_.FullName.Substring($Source.TrimEnd('\').Length).TrimStart('\')
            $dst = Join-Path $Destination $rel
            New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force | Out-Null
            if (Copy-Safe $_.FullName $dst) { $n++ }
        }
    return $n
}

$InterestingExt = @('.aspx','.ashx','.asmx','.asax','.ascx','.axd','.cshtml','.vbhtml','.config','.dll','.exe',
                    '.ps1','.bat','.cmd','.vbs','.js','.jse','.hta','.php','.jsp','.txt','.compiled','.xml')

function Get-FileListing {
    # Bestandslijst met tijdstempels (UTC); SHA256 voor relevante extensies tot 50 MB.
    param([string[]]$Paths, [string]$Root = '')
    foreach ($p in $Paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $hash = ''
            if (($InterestingExt -contains $_.Extension.ToLower()) -and $_.Length -lt 50MB) {
                $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            }
            [pscustomobject]@{
                Root           = $p
                FullName       = $_.FullName
                Extension      = $_.Extension
                Length         = $_.Length
                CreationUtc    = $_.CreationTimeUtc.ToString('s')
                LastWriteUtc   = $_.LastWriteTimeUtc.ToString('s')
                LastAccessUtc  = $_.LastAccessTimeUtc.ToString('s')
                NieuwSindsSince = ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since)
                SHA256         = $hash
            }
        }
    }
}

Log "Start IIS-triage versie $ScriptVersion op $env:COMPUTERNAME als $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
Log ("Onderzoeksvenster vanaf {0:s} (lokaal), logs vanaf {1:s} (lokaal)" -f $Since, $LogsSince)

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Log 'WARN Niet als administrator gestart: hives, security-log en IIS-config zullen ontbreken.'
}

$sys32 = Join-Path $env:SystemRoot 'System32'
if (Test-Path (Join-Path $env:SystemRoot 'Sysnative')) { $sys32 = Join-Path $env:SystemRoot 'Sysnative' }
$evtxSrc  = Join-Path $sys32 'winevt\Logs'
$inetsrv  = Join-Path $sys32 'inetsrv'
$appcmd   = Join-Path $inetsrv 'appcmd.exe'

# Waarschuwing als de uitvoer op de systeemschijf staat
if ([System.IO.Path]::GetPathRoot((Resolve-Path $OutRoot).ProviderPath) -eq [System.IO.Path]::GetPathRoot($env:SystemRoot)) {
    Log 'WARN OutRoot staat op de systeemschijf. Gebruik bij voorkeur de aparte VHDX.'
}

# Vrije ruimte controleren (ruwe schatting: 2x evtx + 2x IIS-logs + 2 GB)
try {
    $evtxSize = (Get-ChildItem -LiteralPath $evtxSrc -Filter *.evtx -File -ErrorAction Stop | Measure-Object Length -Sum).Sum
    $iisSize  = (Get-ChildItem -LiteralPath "$env:SystemDrive\inetpub\logs" -Recurse -File -ErrorAction SilentlyContinue |
                 Where-Object { $_.LastWriteTime -ge $LogsSince } | Measure-Object Length -Sum).Sum
    $drive    = New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot((Resolve-Path $OutRoot).ProviderPath))
    $needed   = (2 * $evtxSize) + (2 * $iisSize) + 2GB
    Log ('Evtx: {0:N0} MB, IIS-logs (standaardmap): {1:N0} MB, vrij op {2}: {3:N0} MB' -f ($evtxSize / 1MB), ($iisSize / 1MB), $drive.Name, ($drive.AvailableFreeSpace / 1MB))
    if ($drive.AvailableFreeSpace -lt $needed) {
        Log ('ABORT Onvoldoende vrije ruimte (nodig ca. {0:N0} MB).' -f ($needed / 1MB))
        return
    }
} catch {
    Log "WARN Ruimtecontrole mislukt: $($_.Exception.Message)"
}

$evtxDst  = New-Dir (Join-Path $stage 'evtx')
$regDst   = New-Dir (Join-Path $stage 'registry')
$artDst   = New-Dir (Join-Path $stage 'artifacts')
$liveDir  = New-Dir (Join-Path $stage 'live')
$iisDst   = New-Dir (Join-Path $stage 'iis')
$chkDir   = New-Dir (Join-Path $stage 'nemesiis')
$profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.LocalPath })

# --- 1. Vluchtige data eerst (verandert het snelst) ---------------------------

Invoke-Step 'Processes' {
    $script:ProcRows = @()
    $n = Save-Csv 'processes' {
        $hashCache = @{}
        Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
            $owner = ''
            try {
                $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop
                if ($o.User) { $owner = "$($o.Domain)\$($o.User)" }
            } catch { }
            $hash = ''
            $path = $_.ExecutablePath
            if ($path -and -not $SkipProcessHashes) {
                if (-not $hashCache.ContainsKey($path)) {
                    $hashCache[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                }
                $hash = $hashCache[$path]
            }
            [pscustomobject]@{
                ProcessId       = $_.ProcessId
                ParentProcessId = $_.ParentProcessId
                Name            = $_.Name
                ExecutablePath  = $path
                CommandLine     = $_.CommandLine
                CreationDate    = $_.CreationDate
                SessionId       = $_.SessionId
                Owner           = $owner
                SHA256          = $hash
            }
        }
    }
}

Invoke-Step 'W3wpChildren' {
    # Kindprocessen van w3wp.exe die nu draaien. csc.exe/cvtres.exe kunnen normaal zijn (compilatie).
    $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    $w3wp  = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' })
    $ids   = @($w3wp | ForEach-Object { $_.ProcessId })
    $n = Save-Csv 'w3wp_children' {
        $procs | Where-Object { $ids -contains $_.ParentProcessId } |
            Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
    } -Dir $chkDir
    Finding ("w3wp.exe-processen nu actief: {0}; kindprocessen van w3wp.exe nu actief: {1} (zie nemesiis\w3wp_children.csv)" -f $w3wp.Count, $n)
}

Invoke-Step 'Network' {
    Save-Csv 'tcp' {
        $procMap = @{}
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $procMap[[int]$_.ProcessId] = $_ }
        Get-NetTCPConnection -ErrorAction Stop |
            Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, CreationTime,
                @{ n = 'ProcessName'; e = { $procMap[[int]$_.OwningProcess].Name } },
                @{ n = 'ProcessPath'; e = { $procMap[[int]$_.OwningProcess].ExecutablePath } }
    } | Out-Null
    Save-Csv 'udp'            { Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess, CreationTime } | Out-Null
    Save-Csv 'dnscache'       { Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, RecordName, RecordType, Status, Data, TimeToLive } | Out-Null
    Save-Csv 'smbshares'      { Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description } | Out-Null
    Save-Csv 'smbsessions'    { Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsExists } | Out-Null
    Save-Csv 'smbconnections' { Get-SmbConnection -ErrorAction Stop | Select-Object ServerName, ShareName, UserName, Dialect, NumOpens } | Out-Null
    Invoke-Native -Name 'live\ipconfig' -Exe 'ipconfig.exe' -ArgList @('/all')  -OutFile (Join-Path $liveDir 'ipconfig.txt')
    Invoke-Native -Name 'live\arp'      -Exe 'arp.exe'      -ArgList @('-a')    -OutFile (Join-Path $liveDir 'arp.txt')
    Invoke-Native -Name 'live\route'    -Exe 'route.exe'    -ArgList @('print') -OutFile (Join-Path $liveDir 'route.txt')
    Invoke-Native -Name 'live\netstat'  -Exe 'netstat.exe'  -ArgList @('-ano')  -OutFile (Join-Path $liveDir 'netstat.txt')
}

Invoke-Step 'System' {
    Save-Csv 'os'       { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Select-Object CSName, Caption, Version, BuildNumber, InstallDate, LastBootUpTime, LocalDateTime } | Out-Null
    Save-Csv 'services' { Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId } | Out-Null
    Save-Csv 'startup'  { Get-CimInstance Win32_StartupCommand -ErrorAction Stop | Select-Object Name, Command, Location, User } | Out-Null
    Save-Csv 'hotfixes' { Get-HotFix -ErrorAction Stop | Select-Object HotFixID, Description, InstalledOn, InstalledBy } | Out-Null
    Save-Csv 'software' {
        $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } |
            Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation
    } | Out-Null
    Invoke-Native -Name 'live\schtasks' -Exe 'schtasks.exe' -ArgList @('/query', '/fo', 'csv', '/v') -OutFile (Join-Path $liveDir 'schtasks.csv')
}

Invoke-Step 'UsersAndGroups' {
    Save-Csv 'localusers' { Get-LocalUser -ErrorAction Stop | Select-Object Name, SID, Enabled, LastLogon, PasswordLastSet, Description } | Out-Null
    Invoke-Native -Name 'live\localadmins (net.exe)' -Exe 'net.exe' -ArgList @('localgroup', 'administrators') -OutFile (Join-Path $liveDir 'localadmins.txt')
    Save-Csv 'localgroupmembers' {
        Get-LocalGroup -ErrorAction Stop | ForEach-Object {
            $g = $_.Name
            Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue |
                Select-Object @{ n = 'Group'; e = { $g } }, Name, SID, ObjectClass, PrincipalSource
        }
    } | Out-Null
    Invoke-Native -Name 'live\quser' -Exe 'quser.exe' -ArgList @() -OutFile (Join-Path $liveDir 'quser.txt') -Soft
}

# --- 2. IIS: configuratie, sites en logs -------------------------------------

$script:SitePaths = @()
$script:LogDirs   = @()

Invoke-Step 'IISConfig' {
    if (-not (Test-Path -LiteralPath $appcmd)) { Log 'WARN IIS (appcmd.exe) niet gevonden op dit systeem'; return }

    # Configuratiebestanden en de automatische config-history van IIS
    $cfgDst = New-Dir (Join-Path $iisDst 'config')
    foreach ($f in 'applicationHost.config', 'redirection.config', 'administration.config') {
        $src = Join-Path $inetsrv "config\$f"
        if (Test-Path -LiteralPath $src) { if (Copy-Safe $src $cfgDst) { Log "OK   iis\config\$f" } }
    }
    $hist = "$env:SystemDrive\inetpub\history"
    $n = Copy-Tree -Source $hist -Destination (New-Dir (Join-Path $iisDst 'config-history'))
    Log "OK   iis\config-history ($n bestanden)"

    # Overzichten via appcmd (zonder wachtwoorden: geen /config of /text:*)
    foreach ($obj in 'site', 'app', 'vdir', 'apppool', 'module', 'wp') {
        Invoke-Native -Name "iis\appcmd list $obj" -Exe $appcmd -ArgList @('list', $obj) -OutFile (Join-Path $iisDst "appcmd_$obj.txt") -Soft
    }

    # Sitepaden en logmappen uit applicationHost.config
    try {
        [xml]$x = Get-Content -LiteralPath (Join-Path $inetsrv 'config\applicationHost.config') -Raw -ErrorAction Stop
        $script:SitePaths = @($x.SelectNodes('//sites/site/application/virtualDirectory') |
            ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) } | Sort-Object -Unique)
        $defLog = $x.SelectSingleNode('//sites/siteDefaults/logFile')
        $dirs = @()
        if ($defLog -and $defLog.directory) { $dirs += $defLog.directory }
        $x.SelectNodes('//sites/site/logFile') | ForEach-Object { if ($_.directory) { $dirs += $_.directory } }
        $dirs += '%SystemDrive%\inetpub\logs\LogFiles'
        $script:LogDirs = @($dirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique)
        Log ("OK   iis sitepaden: {0}; logmappen: {1}" -f ($script:SitePaths -join ' | '), ($script:LogDirs -join ' | '))
    } catch {
        Log "FAIL iis\applicationHost.config lezen : $($_.Exception.Message)"
        $script:LogDirs = @("$env:SystemDrive\inetpub\logs\LogFiles")
    }

    # .NET Framework-versie
    Save-Csv 'dotnet_release' {
        Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop |
            Select-Object Version, Release, InstallPath
    } -Dir $iisDst | Out-Null
}

Invoke-Step 'IISLogs' {
    $logOut = New-Dir (Join-Path $iisDst 'logs')
    $total  = 0
    foreach ($d in $script:LogDirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        $dst = New-Dir (Join-Path $logOut (($d -replace '[:\\]', '_').Trim('_')))
        $total += Copy-Tree -Source $d -Destination $dst -ModifiedSince $LogsSince -Filter '*.log'
    }
    Log "OK   iis\logs ($total bestanden vanaf $($LogsSince.ToString('yyyy-MM-dd')))"

    # HTTPERR (map uit het register, anders standaard)
    $herr = "$env:SystemRoot\System32\LogFiles\HTTPERR"
    try {
        $reg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction Stop
        if ($reg.ErrorLoggingDir) { $herr = Join-Path ([Environment]::ExpandEnvironmentVariables($reg.ErrorLoggingDir)) 'HTTPERR' }
    } catch { }
    $n = Copy-Tree -Source $herr -Destination (New-Dir (Join-Path $iisDst 'httperr')) -ModifiedSince $LogsSince
    Log "OK   iis\httperr ($n bestanden)"

    # Failed Request Tracing
    $n = Copy-Tree -Source "$env:SystemDrive\inetpub\logs\FailedReqLogFiles" -Destination (New-Dir (Join-Path $iisDst 'freb')) -ModifiedSince $LogsSince
    Log "OK   iis\freb ($n bestanden)"
}

Invoke-Step 'WebFiles' {
    # Bestandslijsten (met hash) van sitemappen en Temporary ASP.NET Files
    $script:TempAsp = @(Get-ChildItem "$env:SystemRoot\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty FullName)
    $script:SiteRows = @()
    $n1 = Save-Csv 'sitefiles' { $script:SiteRows = @(Get-FileListing -Paths $script:SitePaths); $script:SiteRows } -Dir $iisDst
    $n2 = Save-Csv 'tempaspnetfiles' { Get-FileListing -Paths $script:TempAsp } -Dir $iisDst

    # Gecompileerde bestanden uit het onderzoeksvenster kopieren (kunnen de payload bevatten)
    $copyDst = New-Dir (Join-Path $chkDir 'tempaspnet_since')
    $c = 0
    foreach ($t in $script:TempAsp) {
        $c += Copy-Tree -Source $t -Destination (New-Dir (Join-Path $copyDst (($t -replace '[:\\]', '_').Trim('_')))) -ModifiedSince $Since
    }
    Finding ("Temporary ASP.NET Files: {0} bestanden in totaal, {1} gewijzigd/aangemaakt sinds {2:yyyy-MM-dd HH:mm} (gekopieerd naar nemesiis\tempaspnet_since)" -f $n2, $c, $Since)

    # web.config: alleen vastleggen OF er een machineKey in staat, nooit de waarde
    Save-Csv 'webconfig_machinekey' {
        $cfgs  = @()
        foreach ($sp in $script:SitePaths) {
            if (Test-Path -LiteralPath $sp) { $cfgs += Get-ChildItem -LiteralPath $sp -Recurse -File -Filter 'web.config' -ErrorAction SilentlyContinue }
        }
        $cfgs += Get-ChildItem "$env:SystemRoot\Microsoft.NET\Framework*\v4.0.30319\Config" -File -ErrorAction SilentlyContinue |
                 Where-Object { $_.Name -in 'web.config', 'machine.config' }
        foreach ($c in $cfgs) {
            $txt = Get-Content -LiteralPath $c.FullName -Raw -ErrorAction SilentlyContinue
            $mk  = [regex]::Match([string]$txt, '<machineKey[^>]*>', 'IgnoreCase').Value
            [pscustomobject]@{
                FullName         = $c.FullName
                LastWriteUtc     = $c.LastWriteTimeUtc.ToString('s')
                SHA256           = (Get-FileHash -LiteralPath $c.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                HeeftMachineKey  = [bool]$mk
                ValidationKeyVast = ($mk -match 'validationKey\s*=\s*"(?!AutoGenerate)')
                DecryptionKeyVast = ($mk -match 'decryptionKey\s*=\s*"(?!AutoGenerate)')
            }
        }
    } -Dir $iisDst | Out-Null
}

# --- 3. NemesIIS-controles ---------------------------------------------------

Invoke-Step 'NemesIIS-WinSxS' {
    # Bestaan de WinSxS-paden van aspnet_webadmin (build 4.0.15806.0) die in de aanval werden aangeroepen?
    $rows = @(Get-ChildItem "$env:SystemRoot\WinSxS" -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue | ForEach-Object {
        $def = Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Filter 'default.aspx' -ErrorAction SilentlyContinue | Select-Object -First 1
        [pscustomobject]@{
            Map              = $_.FullName
            Build_4_0_15806  = ($_.Name -like '*4.0.15806.0*')
            DefaultAspx      = if ($def) { $def.FullName } else { '' }
            LastWriteUtc     = $_.LastWriteTimeUtc.ToString('s')
        }
    })
    $rows | Export-Csv (Join-Path $chkDir 'winsxs_aspnet_webadmin.csv') -NoTypeInformation -Encoding UTF8
    $hit = @($rows | Where-Object { $_.Build_4_0_15806 -and $_.DefaultAspx })
    Finding ("WinSxS aspnet_webadmin-mappen: {0}; daarvan build 4.0.15806.0 met default.aspx: {1} (0 = deze aanvalsroute is op deze server uitgesloten)" -f $rows.Count, $hit.Count)
}

Invoke-Step 'NemesIIS-Files' {
    # Markerbestanden o_xxxxxx.txt in Windows\Temp
    $markers = @(Get-ChildItem "$env:SystemRoot\Temp" -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^o_[a-z0-9]{6}\.txt$' })
    $mDst = New-Dir (Join-Path $chkDir 'markers')
    foreach ($m in $markers) { Copy-Safe $m.FullName $mDst | Out-Null }
    $markers | Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc |
        Export-Csv (Join-Path $chkDir 'markers.csv') -NoTypeInformation -Encoding UTF8
    Finding ("Markerbestanden o_xxxxxx.txt in Windows\Temp: {0} (gekopieerd naar nemesiis\markers)" -f $markers.Count)

    # gp.exe / nw.exe op de gebruikelijke plekken
    $roots = @("$env:SystemRoot\Temp", $env:ProgramData, "$env:SystemDrive\Users", "$env:SystemDrive\inetpub", "$env:PUBLIC") +
             $script:SitePaths + $script:TempAsp
    $tools = @(foreach ($r in ($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)) {
        Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -in 'gp.exe', 'nw.exe' } |
            ForEach-Object {
                [pscustomobject]@{
                    FullName     = $_.FullName
                    Length       = $_.Length
                    CreationUtc  = $_.CreationTimeUtc.ToString('s')
                    LastWriteUtc = $_.LastWriteTimeUtc.ToString('s')
                    SHA256       = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                }
            }
    })
    $tools | Export-Csv (Join-Path $chkDir 'gp_nw_exe.csv') -NoTypeInformation -Encoding UTF8
    Finding ("gp.exe / nw.exe gevonden: {0}" -f $tools.Count)

    # Nieuwe of gewijzigde webbestanden in de sitemappen
    $new = @($script:SiteRows | Where-Object { $_.NieuwSindsSince -and ($_.Extension -in '.aspx','.ashx','.asmx','.asax','.ascx','.cshtml','.config','.dll','.exe') })
    $new | Export-Csv (Join-Path $chkDir 'nieuwe_webbestanden.csv') -NoTypeInformation -Encoding UTF8
    Finding ("Nieuwe/gewijzigde .aspx/.ashx/.asmx/.asax/.ascx/.cshtml/.config/.dll/.exe in sitemappen sinds {0:yyyy-MM-dd HH:mm}: {1}" -f $Since, $new.Count)
}

Invoke-Step 'NemesIIS-Logs' {
    # Zoekpatronen in de gekopieerde IIS- en HTTPERR-logs
    $logFiles = @(Get-ChildItem -LiteralPath (Join-Path $iisDst 'logs'), (Join-Path $iisDst 'httperr') -Recurse -File -ErrorAction SilentlyContinue)
    $patterns = @('WinSxS', 'aspnet_webadmin', '/.../', '(X(', 'WScript', 'NEMESIIS', 'hackedhacked', 'machineKey',
                  'HttpContext.Current', 'Shared+Sub+New', '%u2028', '%u2029', '%uff02', 'brevo_config')
    $hits = @($logFiles | Select-String -SimpleMatch -Pattern $patterns -ErrorAction SilentlyContinue)
    $hits += @($logFiles | Select-String -Pattern 'o_[a-z0-9]{6}\.txt' -ErrorAction SilentlyContinue)
    $hits | Select-Object @{n='Bestand';e={$_.Path}}, LineNumber, @{n='Regel';e={$_.Line}} |
        Export-Csv (Join-Path $chkDir 'iislog_patronen.csv') -NoTypeInformation -Encoding UTF8
    Finding ("IIS/HTTPERR-logregels met NemesIIS-zoekpatronen: {0} (zie nemesiis\iislog_patronen.csv)" -f $hits.Count)

    # 200-responses die langer dan 1 seconde duurden, vanaf het onderzoeksvenster (W3C-logs)
    $slow = New-Object System.Collections.Generic.List[object]
    $sinceDay = $Since.Date
    foreach ($f in ($logFiles | Where-Object { $_.FullName -like '*\logs\*' -and $_.LastWriteTime -ge $sinceDay })) {
        $idx = @{}
        foreach ($line in [System.IO.File]::ReadLines($f.FullName)) {
            if ($line.StartsWith('#Fields:')) {
                $idx = @{}; $cols = $line.Substring(8).Trim().Split(' ')
                for ($i = 0; $i -lt $cols.Count; $i++) { $idx[$cols[$i]] = $i }
                continue
            }
            if ($line.StartsWith('#') -or -not $idx.ContainsKey('sc-status') -or -not $idx.ContainsKey('time-taken')) { continue }
            $v = $line.Split(' ')
            if ($v.Count -le $idx['time-taken']) { continue }
            $tt = 0
            if ($v[$idx['sc-status']] -eq '200' -and [int]::TryParse($v[$idx['time-taken']], [ref]$tt) -and $tt -gt 1000) {
                $slow.Add([pscustomobject]@{ Bestand = $f.FullName; Regel = $line; TimeTakenMs = $tt })
            }
        }
    }
    $slow | Export-Csv (Join-Path $chkDir 'iislog_200_langer_dan_1s.csv') -NoTypeInformation -Encoding UTF8
    Finding ("200-responses > 1 seconde in IIS-logs vanaf {0:yyyy-MM-dd}: {1} (kan normaal zijn bij trage pagina's; zie nemesiis\iislog_200_langer_dan_1s.csv)" -f $sinceDay, $slow.Count)
}

Invoke-Step 'NemesIIS-Events' {
    # Relevante events vanaf het onderzoeksvenster, als leesbare CSV (de volledige .evtx zit in evtx\)
    $queries = @(
        @{ Naam = 'Accounts, groepen, services, taken (Security)'; Filter = @{ LogName = 'Security';    Id = 4720, 4722, 4724, 4728, 4732, 4738, 4697, 4698, 4702 } },
        @{ Naam = 'Aanmeldingen (Security 4624/4625)';             Filter = @{ LogName = 'Security';    Id = 4624, 4625 } },
        @{ Naam = 'Nieuwe services (System 7045)';                 Filter = @{ LogName = 'System';      Id = 7045 } },
        @{ Naam = 'Onverwachte afsluiting/herstart (System)';      Filter = @{ LogName = 'System';      Id = 41, 1074, 6005, 6006, 6008 } },
        @{ Naam = 'IIS/WAS worker process-fouten (System)';        Filter = @{ LogName = 'System';      ProviderName = 'Microsoft-Windows-WAS' } },
        @{ Naam = 'ASP.NET-waarschuwingen o.a. viewstate (1309)';  Filter = @{ LogName = 'Application'; Id = 1309, 1310, 1315, 1316 } },
        @{ Naam = 'Applicatiecrashes (1000/1002/1026)';            Filter = @{ LogName = 'Application'; Id = 1000, 1002, 1026 } },
        @{ Naam = 'IIS-configuratiewijzigingen';                   Filter = @{ LogName = 'Microsoft-IIS-Configuration/Operational' } },
        @{ Naam = 'PowerShell scriptblocks (4104)';                Filter = @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } }
    )
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($q in $queries) {
        $f = $q.Filter.Clone(); $f['StartTime'] = $Since
        $ev = @()
        try { $ev = @(Get-WinEvent -FilterHashtable $f -MaxEvents 5000 -ErrorAction Stop) }
        catch { if ($_.Exception.Message -notmatch 'No events were found|Er zijn geen gebeurtenissen') { Log "WARN events '$($q.Naam)': $($_.Exception.Message)" } }
        foreach ($e in $ev) {
            $all.Add([pscustomobject]@{
                Categorie = $q.Naam
                TimeUtc   = $e.TimeCreated.ToUniversalTime().ToString('s')
                Log       = $e.LogName
                Provider  = $e.ProviderName
                Id        = $e.Id
                Bericht   = ($e.Message -replace '\s+', ' ')
            })
        }
        Finding ("Events vanaf {0:yyyy-MM-dd HH:mm} - {1}: {2}" -f $Since, $q.Naam, $ev.Count)
    }
    $all | Sort-Object TimeUtc | Export-Csv (Join-Path $chkDir 'events_sinds.csv') -NoTypeInformation -Encoding UTF8
}

# --- 4. Event logs -----------------------------------------------------------

Invoke-Step 'EventLogs' {
    if ($OnlyIIS) { Log 'SKIP EventLogs (-OnlyIIS)'; return }
    $evtxFiles = Get-ChildItem -LiteralPath $evtxSrc -Filter *.evtx -File -ErrorAction SilentlyContinue
    if (-not $AllEvtx) { $evtxFiles = $evtxFiles | Where-Object { $_.Length -gt 69632 } }
    $ok = 0
    foreach ($f in $evtxFiles) { if (Copy-Safe $f.FullName $evtxDst) { $ok++ } }
    Log "OK   evtx: $ok van $(@($evtxFiles).Count) logs gekopieerd"
}

# --- 5. Autoruns -------------------------------------------------------------

Invoke-Step 'Autoruns' {
    if ($OnlyIIS) { Log 'SKIP Autoruns (-OnlyIIS)'; return }
    $arDst = New-Dir (Join-Path $artDst 'Autoruns')
    $keys = @(
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    )
    $sids = Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } |
        Select-Object -ExpandProperty PSChildName
    foreach ($sid in $sids) {
        $keys += "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
        $keys += "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $keys) {
        $psPath = 'Registry::' + ($k -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKU\\', 'HKEY_USERS\')
        if (-not (Test-Path -LiteralPath $psPath)) { continue }
        $file = Join-Path $arDst (($k -replace '[\\: ]', '_') + '.reg')
        Invoke-Native -Name "autoruns\$k" -Exe 'reg.exe' -ArgList @('export', $k, $file, '/y')
    }
    try {
        $startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
        $startup += $profiles | ForEach-Object { Join-Path $_.LocalPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
        $startup = @($startup | Where-Object { Test-Path -LiteralPath $_ })
        if ($startup.Count -gt 0) {
            Get-ChildItem -LiteralPath $startup -Force -ErrorAction SilentlyContinue |
                Select-Object FullName, Length, CreationTime, LastWriteTime |
                Export-Csv (Join-Path $arDst 'StartupFolders.csv') -NoTypeInformation -Encoding UTF8
        }
        Log 'OK   autoruns\StartupFolders'
    } catch { Log "FAIL autoruns\StartupFolders : $($_.Exception.Message)" }
}

# --- 6. Overige Windows-artefacten -------------------------------------------

Invoke-Step 'Artifacts' {
    if ($OnlyIIS) { Log 'SKIP Artifacts (-OnlyIIS)'; return }
    $locked = [ordered]@{
        'Amcache.hve' = (Join-Path $env:SystemRoot 'AppCompat\Programs\Amcache.hve')
        'SRUDB.dat'   = (Join-Path $sys32 'sru\SRUDB.dat')
    }
    if ($SkipVss) { Log 'SKIP Amcache/SRUM via VSS (-SkipVss)'; $locked = @{} }
    foreach ($l in $locked.GetEnumerator()) {
        if (Test-Path -LiteralPath $l.Value) {
            Invoke-Native -Name "artifacts\$($l.Key)" -Exe 'esentutl.exe' -ArgList @('/y', '/vss', $l.Value, '/d', (Join-Path $artDst $l.Key))
        }
    }
    $pfSrc = Join-Path $env:SystemRoot 'Prefetch'
    if (Test-Path $pfSrc) {
        $pfDst = New-Dir (Join-Path $artDst 'Prefetch')
        try {
            Copy-Item -Path (Join-Path $pfSrc '*.pf') -Destination $pfDst -Force -ErrorAction Stop
            Log 'OK   artifacts\Prefetch'
        } catch { Log "FAIL artifacts\Prefetch : $($_.Exception.Message)" }
    }
    try {
        Copy-Item -LiteralPath (Join-Path $sys32 'Tasks') -Destination (Join-Path $artDst 'Tasks') -Recurse -Force -ErrorAction Stop
        Log 'OK   artifacts\Tasks'
    } catch { Log "FAIL artifacts\Tasks : $($_.Exception.Message)" }
    Copy-Safe (Join-Path $sys32 'drivers\etc\hosts') $artDst | Out-Null
    foreach ($p in $profiles) {
        $user = Split-Path $p.LocalPath -Leaf
        $hist = Join-Path $p.LocalPath 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $hist) {
            $hDst = New-Dir (Join-Path $stage "pshistory\$user")
            if (Copy-Safe $hist $hDst) { Log "OK   pshistory\$user" }
        }
    }
    # Bestandslijst Temp-mappen (alleen lijst)
    $temp = @("$env:SystemRoot\Temp") + @($profiles | ForEach-Object { Join-Path $_.LocalPath 'AppData\Local\Temp' })
    Save-Csv 'TempFiles' {
        $paths = @($temp | Where-Object { Test-Path -LiteralPath $_ })
        if ($paths.Count -gt 0) {
            Get-ChildItem -LiteralPath $paths -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -notlike "$OutRoot*" } |
                Select-Object FullName, Length, CreationTime, LastWriteTime
        }
    } -Dir $artDst | Out-Null
}

# --- 7. Registry-hives (als laatste: reg save wordt het vaakst door EDR geblokkeerd) -------------------------------------------------------

Invoke-Step 'Registry' {
    if ($OnlyIIS) { Log 'SKIP Registry (-OnlyIIS)'; return }
    if ($SkipHives) { Log 'SKIP registry-hives (-SkipHives)'; return }
    $hives = [ordered]@{ 'SYSTEM' = 'HKLM\SYSTEM'; 'SOFTWARE' = 'HKLM\SOFTWARE' }
    if ($IncludeSamSecurity) {
        $hives['SAM']      = 'HKLM\SAM'
        $hives['SECURITY'] = 'HKLM\SECURITY'
    }
    foreach ($h in $hives.GetEnumerator()) {
        Invoke-Native -Name "registry\$($h.Key)" -Exe 'reg.exe' -ArgList @('save', $h.Value, (Join-Path $regDst $h.Key), '/y')
    }
    foreach ($p in $profiles) {
        $sid  = $p.SID
        $user = Split-Path $p.LocalPath -Leaf
        $dst  = New-Dir (Join-Path $regDst ("users\{0}_{1}" -f $user, $sid))
        if (Test-Path "Registry::HKEY_USERS\$sid") {
            Invoke-Native -Name "registry\users\$user NTUSER (geladen)" -Exe 'reg.exe' -ArgList @('save', "HKU\$sid", (Join-Path $dst 'NTUSER.DAT'), '/y')
            if (Test-Path "Registry::HKEY_USERS\${sid}_Classes") {
                Invoke-Native -Name "registry\users\$user UsrClass (geladen)" -Exe 'reg.exe' -ArgList @('save', "HKU\${sid}_Classes", (Join-Path $dst 'UsrClass.dat'), '/y')
            }
        } else {
            $nt = Join-Path $p.LocalPath 'NTUSER.DAT'
            $uc = Join-Path $p.LocalPath 'AppData\Local\Microsoft\Windows\UsrClass.dat'
            if (Test-Path -LiteralPath $nt) { if (Copy-Safe $nt $dst) { Log "OK   registry\users\$user NTUSER (bestand)" } }
            if (Test-Path -LiteralPath $uc) { if (Copy-Safe $uc $dst) { Log "OK   registry\users\$user UsrClass (bestand)" } }
        }
    }
}

# --- 8. Manifest, samenvatting, zip, hash ------------------------------------

$chkTxt = @(
    "HOB ICT Security - NemesIIS-controles op $env:COMPUTERNAME (scriptversie $ScriptVersion)",
    "Uitgevoerd: $((Get-Date).ToUniversalTime().ToString('s'))Z door $([Security.Principal.WindowsIdentity]::GetCurrent().Name)",
    "Onderzoeksvenster vanaf: $($Since.ToString('s')) (lokale tijd van deze server)",
    '',
    'Een telling groter dan 0 is niet automatisch verdacht: HOB beoordeelt de details in de map nemesiis\.',
    ''
) + $Findings
$chkTxt | Out-File -FilePath (Join-Path $stage '_nemesiis_checks.txt') -Encoding utf8

Invoke-Step 'Manifest' {
    Get-ChildItem -LiteralPath $stage -Recurse -File -Force |
        Where-Object { $_.FullName -ne $log } |
        ForEach-Object {
            [pscustomobject]@{
                Path   = $_.FullName.Substring($stage.Length + 1)
                Bytes  = $_.Length
                SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            }
        } | Export-Csv -Path (Join-Path $stage '_manifest.csv') -NoTypeInformation -Encoding UTF8
    Log 'OK   manifest'
}

$Summary | Export-Csv -Path (Join-Path $stage '_summary.csv') -NoTypeInformation -Encoding UTF8

Log 'Zippen...'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
} catch {
    Write-Output "FAIL zip : $($_.Exception.Message)"
    Write-Output "Werkmap blijft staan: $stage"
    return
}

$zipInfo = Get-Item -LiteralPath $zip
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
"$zipHash  $(Split-Path $zip -Leaf)" | Out-File -FilePath "$zip.sha256" -Encoding ascii

if (-not $KeepStaging) {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output ''
Write-Output '=== NEMESIIS-CONTROLES ==='
$Findings | ForEach-Object { Write-Output " - $_" }
Write-Output ''
Write-Output '=== SAMENVATTING ==='
$Summary | Format-Table Stap, Status, Seconden -AutoSize | Out-String -Width 200 | Write-Output
Write-Output '=== KLAAR ==='
Write-Output ("Zip    : {0}" -f $zip)
Write-Output ("Grootte: {0:N0} MB" -f ($zipInfo.Length / 1MB))
Write-Output ("SHA256 : {0}  (ook in {1}.sha256)" -f $zipHash, (Split-Path $zip -Leaf))
Write-Output 'Laat de zip op de VHDX staan en geef de SHA256 door aan HOB via het Teams-kanaal.'
