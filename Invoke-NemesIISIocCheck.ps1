<#
.SYNOPSIS
    Read-only check of an IIS server for indicators of NemesIIS (CVE-2026-142748) attacks and attempts.

.DESCRIPTION
    Looks for signs of NemesIIS exploitation attempts and follow-up activity. Nothing is collected or
    copied: the script only writes a summary, a CSV of findings, a CSV of file hashes and a log to -OutDir.

    Checks:
      1. Context: .NET release, WinSxS builds of aspnet_webadmin, W3SVC, recent updates, pending reboot
      2. IIS and HTTPERR logs: exploit patterns, markers, web shell names, IOC IPs, and status 200 or
         slow responses following an exploit pattern
      3. Files: Temp folders (including app pool profiles), ProgramData, Users\Public, EdgeUpdate under
         AppData, web roots (new or modified web files), Temporary ASP.NET Files, ransomware traces,
         SHA256 against known IOC hashes
      4. Persistence: local accounts, scheduled tasks, services, Run keys, Startup folders,
         Defender exclusions, IIS modules and handlers
      5. Event logs since -Since: 4688 (w3wp.exe child processes), 4720, 4732, 4698, 7045,
         ASP.NET 1316/1309, Sysmon, Defender, PowerShell 4104
      6. Current state: processes, w3wp.exe child processes, TCP connections, DNS cache
      7. machineKey and Exchange: where machine keys are configured (never the values), access to
         machine keys in command lines, Exchange front-end web.config changes

    Deliberately NOT done: appcmd, zipping, reg save, esentutl. EDR products tend to block or flag
    those. web.config is only searched for a .q7x handler and for the presence of a <machineKey>
    element (explicit or AutoGenerate); it is never copied and key values are never written out.

    Notes:
      - The script contains the search patterns itself (NEMESIIS, WScript.Shell, ...). An EDR may flag
        the script for that reason. Do not disable your EDR; coordinate with whoever manages it.
      - The script's own PowerShell script blocks are excluded from the 4104 check through a marker.
        Its own command line (and that of HOB-TriageCollect-IIS) is ignored by the marker checks on
        process command lines, so running the script no longer produces a Critical finding on itself.
      - A finding is an indication, not proof. A 404 does not prove anything either.
      - No warranty. Review the code before running it and validate findings yourself.

    IOC list as of 2026-12-17, compiled from public reporting by Field Effect, Kaseya, Blackpoint Cyber,
    ThreatDefence, Acronis, SANS ISC, Previdian, Spectrum, nemesiis.org, Searchlight Cyber, Cisco Talos,
    Elastic Security Labs, watchTowr, Huntress and Lupovis.
    See README.md for links. Hosting IPs get reassigned: an IP match is a lead, not proof.

    Run as local administrator in Windows PowerShell 5.1:
      powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NemesIISIocCheck.ps1 -OutDir E:\IOC

.PARAMETER OutDir
    Output folder. Default <system drive>\NemesIIS-IocCheck. Output is small (text/CSV).

.PARAMETER Since
    Start of the window for new files, events and persistence.
    Default 8 December 2026 00:00 UTC (patch release).

.PARAMETER LogsSince
    IIS and HTTPERR logs modified on or after this date are searched. Default 1 October 2026.

.PARAMETER ExtraLogPath
    Additional folders with IIS or proxy logs (W3C format), for example a copy of the logs.

.PARAMETER ExtraWebRoot
    Additional web folders that are not in applicationHost.config.

.PARAMETER MaxEvents
    Maximum number of events per event log query. Default 50000.

.PARAMETER MaxHitsPerFile
    Maximum number of log findings per log file. Default 2000.

.PARAMETER SkipWebLogs / SkipEvents / SkipHashes
    Skip that part.

.NOTES
    Exit code: 0 = no findings, 1 = Info/Medium only, 2 = High, 3 = Critical.
    Marker used to exclude this script from the 4104 check: NemesIIS-IocCheck-Self
    License: MIT (see LICENSE).
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path $env:SystemDrive 'NemesIIS-IocCheck'),
    [datetime]$Since = [datetime]::SpecifyKind([datetime]'2026-12-08T00:00:00', [DateTimeKind]::Utc),
    [datetime]$LogsSince = [datetime]::SpecifyKind([datetime]'2026-10-01T00:00:00', [DateTimeKind]::Utc),
    [string[]]$ExtraLogPath = @(),
    [string[]]$ExtraWebRoot = @(),
    [int]$MaxEvents = 50000,
    [int]$MaxHitsPerFile = 2000,
    [switch]$SkipWebLogs,
    [switch]$SkipEvents,
    [switch]$SkipHashes
)

$ErrorActionPreference = 'Continue'
$ScriptMarker = 'NemesIIS-IocCheck-Self'
$IocVersion   = '2026-12-17'
$RunStart     = [datetime]::UtcNow
$Computer     = $env:COMPUTERNAME
if ($Since.Kind -ne [DateTimeKind]::Utc)     { $Since     = $Since.ToUniversalTime() }
if ($LogsSince.Kind -ne [DateTimeKind]::Utc) { $LogsSince = $LogsSince.ToUniversalTime() }

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$Base        = Join-Path $OutDir ('{0}-IOC-{1}' -f $Computer, $RunStart.ToString('yyyyMMddTHHmmssZ'))
$LogFile     = "$Base-log.txt"
$HitsCsv     = "$Base-findings.csv"
$HashCsv     = "$Base-hashes.csv"
$SummaryFile = "$Base-summary.txt"
$OutDirFull  = (Resolve-Path $OutDir).Path

function Write-Log([string]$Msg) {
    $line = '{0} {1}' -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Msg
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    Write-Host $line
}

# ---------------------------------------------------------------------------------------------
# IOC data (update when new reporting appears; source and date in the comment lines)
# ---------------------------------------------------------------------------------------------
$IocIPs = @(
    # Field Effect (through 2026-12-11)
    '149.104.111.71','179.43.175.22','45.248.9.172','45.86.68.64','180.71.194.241','23.166.88.6',
    '38.114.120.119','129.226.91.205','38.102.85.181','45.39.198.18','132.243.175.158',
    # Kaseya (updated 2026-12-11)
    '149.104.111.81','59.96.60.100','182.255.88.100','162.35.108.23','144.208.127.163','2.57.122.129',
    '130.12.182.25','130.94.109.54','91.92.43.233',
    # ThreatDefence (exploit sources, Cobalt Strike)
    '38.107.226.234','38.143.66.60','38.75.137.171','38.91.106.108','38.91.106.5','38.91.107.112',
    '38.99.82.151','23.166.88.28','23.166.88.129','23.166.88.228','23.154.136.177','67.220.7.79',
    '67.220.72.79','67.220.73.34','67.220.85.202','68.168.29.21','68.168.29.23','68.164.5.119',
    '169.197.142.15','203.55.81.2','38.33.137.165',
    # Blackpoint Cyber (update 3, 2026-12-10)
    '23.95.230.28','23.157.88.31','38.114.123.5','64.227.158.5','134.209.196.5','134.209.214.41',
    '137.184.195.44','138.197.154.169','159.65.90.60','162.243.114.228','178.62.196.82',
    '178.128.46.165','180.102.245.171','211.167.32.172','211.167.38.218','211.167.38.226',
    '211.167.49.15','211.167.49.80','216.36.117.81',
    # Spectrum / Previdian sensors (partial list)
    '192.236.152.52','188.253.112.109','47.103.211.180','69.48.229.121','69.8.136.156',
    '92.118.204.235','146.0.236.50',
    # Cisco Talos (updated 2026-12-10)
    '106.54.13.23','114.66.36.40','120.199.9.131','149.104.83.63','154.66.106.155','189.105.65.64',
    '198.200.58.21','39.109.109.18','47.97.197.89','58.87.96.44','70.34.206.199','113.44.130.39',
    '115.231.176.128','200.125.32.10','200.125.32.102','203.91.76.102',
    # Elastic Security Labs (2026-12-10)
    '177.231.251.14','186.240.199.73','69.48.229.90','172.105.169.125',
    # watchTowr (updated 2026-12-15)
    '187.15.134.252','194.60.201.40',
    # Lupovis (2026-12-10, stage two sources)
    '176.65.149.159','176.65.148.91',
    # Huntress (updated 2026-12-15)
    '198.211.104.54'
) | Sort-Object -Unique
$IocIpSet = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($ip in $IocIPs) { [void]$IocIpSet.Add($ip) }
# 3024601841 is the decimal form of 180.71.194.241
$IocIpRegexText = '(?<![\d.])(' + (($IocIPs | ForEach-Object { [regex]::Escape($_) }) -join '|') + '|3024601841)(?![\d.])'

$IocDomains = @(
    '179.43.175.22.nip.io','888317.xyz','f1push-eino.workers.dev','moneroocean.stream',
    '45-39-198-18.sslip.io','kaquanhao.oss-cn-hongkong.aliyuncs.com','filebin.net/nemesiis2026',
    'downlsrv.com','nemesis-relay.infraestrutura-dab.workers.dev','nemesis-relay.coral-86-2.workers.dev',
    'td-gate.local','td-tun.local',
    # Elastic Security Labs, Talos, Huntress (2026-12-10 to 2026-12-15)
    'localaiphotoshop.com','near-copper-alligator.myfilebase.com','xmr-eu1.nanopool.org','un.info.np',
    'docushare.b-cdn.net','ai4education.me','files.catbox.moe/0zkly4.ps1','tmpfiles.org/dl/1796874002'
)
$IocDomainRegexText = '(' + (($IocDomains | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'

$IocHashes = @{
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe (TDGate)'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'loader variant D'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'WINMM.dll (side-loading)'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp'
    '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0' = 'default_jsbg.ashx (web shell)'
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'coin miner'
    '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7' = 'Mallox ransomware'
    'f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579' = 'avkiller_2d.zip'
    '958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e' = 'FleetAgent V8'
    '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377' = 'PowerShell loader (Cobalt Strike)'
    # Elastic Security Labs (2026-12-10)
    'b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410' = 'winhost.exe (WinHost implant)'
    '42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7' = 'zoom.exe (dropped payload)'
    '874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235' = 'agent.exe / logon32.exe'
    'b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f' = 'nxc.exe (NetExec, dual-use)'
    'd5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec' = 'D1.exe'
    '359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64' = 'D2.exe'
    '69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1' = 'D3.exe'
    '2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495' = 'D4.exe'
    'd68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8' = 'C.exe'
    '9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363' = 'S2.exe'
    # Lupovis (2026-12-10)
    '473d5386e2b6e22a2d718460dbcb33ae2b58e59864a7d2bec672be3d1f2fd2cf' = 'nc.ps1 (credential stealer, stage two)'
    # Cisco Talos IOC list (2026-12-10, file names not published)
    '252e15d1ecbe64f51a634a0ce8903021c7c46ac0cae695f6dd86f298da064541' = 'Talos NemesIIS payload'
    '2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef' = 'Talos NemesIIS payload'
    '74e4899e69fefb32e1655dc637601fbd5b9902cc8e302d437e872017d8ddff09' = 'Talos NemesIIS payload'
    '8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4' = 'Talos NemesIIS payload'
    'b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a' = 'Talos NemesIIS payload'
    'dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764' = 'Talos NemesIIS payload'
}

# Markers and commands from payloads (command lines, PowerShell, file content)
$MarkerRegexText = 'NEMESIIS|NMSXMARK|ENDNMSS|ARTEX-|@@TDHOST@@|@@TDBOOT@@|__TD_DRIVES__|__NO_WEBCONFIG__|nemesis_part_\d+|DeviceHealth_marker_|echo HG[0-9a-f]{8}|set /a \d{8}-1|whoami&echo RCE:'
# References to this script and to HOB-TriageCollect-IIS (name, default output folder, 4104 marker).
# They are removed from a command line before the marker checks, because 'NEMESIIS' also matches
# 'Invoke-NemesIISIocCheck.ps1'. Without this the script reports its own process as Critical.
$SelfRefRegexText = 'Invoke-NemesIISIocCheck(\.ps1)?|NemesIIS-IocCheck(-Self)?|HOB-TriageCollect-IIS[\w.-]*'
# The -OutDir of this run is removed too, so a folder such as E:\NemesIIS does not trigger the marker check
$SelfRefRegexText += '|' + [regex]::Escape($OutDirFull) + '|' + [regex]::Escape($OutDir)
# Reading or exporting ASP.NET machine keys (any process, not only w3wp.exe children)
$KeyAccessRegexText = 'machineKey|validationKey|decryptionKey|AutoGenKey|s_autogenKeys|ValidationKeyInternal|DecryptionKeyInternal|MachineKeySection|\\Crypto\\RSA\\MachineKeys|aspnet_regiis(\.exe)?\s+-pdf?\s'
# Suspicious paths and commands in tasks, services, Run keys and command lines
$SuspectPathRegexText = '\\Windows\\Temp\\|\\ProgramData\\[^\\]+\.(exe|ps1|bat|cmd|vbs|hta|dll)|\\ProgramData\\(netsvc|WinHost)\\|\\Users\\Public\\|\\AppData\\(Roaming|Local)\\Microsoft\\EdgeUpdate\\[a-z0-9]{8}\\|EdgeComponentStaging|-enc(odedcommand)?\s|FromBase64String|DownloadString|Net\.WebClient|iex\s*\(|irm\s|iwr\s+-useb|certutil.*-(decode|urlcache)|\\AppData\\Local\\Temp\\'

$Hits     = New-Object System.Collections.Generic.List[object]
$Checks   = New-Object System.Collections.Generic.List[object]
$Coverage = New-Object System.Collections.Generic.List[string]
$HashCandidates = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$SevRank  = @{ 'Info' = 0; 'Medium' = 1; 'High' = 2; 'Critical' = 3 }
$script:CheckNote = ''

function Add-Hit {
    param([string]$Severity, [string]$Check, [string]$Indicator, [string]$Location, [string]$Detail = '', [string]$Time = '')
    if ($null -eq $Detail) { $Detail = '' }
    $Detail = $Detail -replace '[\r\n]+', ' '
    if ($Detail.Length -gt 600) { $Detail = $Detail.Substring(0, 600) + '...' }
    $Hits.Add([pscustomobject]@{
        Severity = $Severity; Check = $Check; Indicator = $Indicator; Location = $Location; TimeUtc = $Time; Detail = $Detail
    })
}
function Add-Note([string]$Text) { if ($script:CheckNote) { $script:CheckNote += '; ' }; $script:CheckNote += $Text }
function Add-Coverage([string]$Text) { $Coverage.Add($Text); Write-Log "COVERAGE: $Text" }

function Invoke-Check {
    param([string]$Name, [scriptblock]$Block)
    Write-Log "START $Name"
    $before = $Hits.Count
    $script:CheckNote = ''
    $status = 'Done'
    try { & $Block | Out-Null }
    catch { $status = 'Error'; Add-Note ('Error: ' + $_.Exception.Message); Write-Log ("ERROR in {0}: {1}" -f $Name, $_.Exception.Message) }
    $count = $Hits.Count - $before
    $max = 'None'
    for ($i = $before; $i -lt $Hits.Count; $i++) {
        $s = $Hits[$i].Severity
        if ($max -eq 'None' -or $SevRank[$s] -gt $SevRank[$max]) { $max = $s }
    }
    $Checks.Add([pscustomobject]@{ Check = $Name; Status = $status; Findings = $count; HighestSeverity = $max; Note = $script:CheckNote })
    Write-Log ("END {0}: {1} finding(s), highest severity {2}" -f $Name, $count, $max)
}

function Get-EventsSafe {
    param([hashtable]$Filter)
    try {
        $ev = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop)
        if ($ev.Count -ge $MaxEvents) { Add-Coverage ("{0} ID {1}: limit of {2} events reached, results may be incomplete" -f $Filter.LogName, ($Filter.Id -join ','), $MaxEvents) }
        return $ev
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        if ($_.FullyQualifiedErrorId -like '*LogNotFound*' -or $_.Exception.Message -match 'no event log|There is not an event log') {
            Add-Note ("log {0} not present" -f $Filter.LogName); return @()
        }
        Add-Note ("{0}: {1}" -f $Filter.LogName, $_.Exception.Message)
        return @()
    }
}
function Get-EventData($e) {
    $h = @{}
    try { $x = [xml]$e.ToXml(); foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = [string]$d.'#text' } } } catch { }
    return $h
}
function Format-Utc($dt) { if ($dt) { return ([datetime]$dt).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { return '' } }
function Test-New($item) { return ($item.CreationTimeUtc -ge $Since -or $item.LastWriteTimeUtc -ge $Since) }

Write-Log "NemesIIS IOC check on $Computer, IOC list $IocVersion, window since $($Since.ToString('yyyy-MM-dd HH:mm')) UTC"
if ($OutDirFull.StartsWith($env:SystemDrive, [StringComparison]::OrdinalIgnoreCase)) {
    Write-Log 'NOTE: output is on the system drive. It is only a few small text files.'
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Log 'NOTE: not running as administrator. The Security log, other profiles and tasks will not be fully readable.'; Add-Coverage 'Not run as administrator' }

# ---------------------------------------------------------------------------------------------
# Read the IIS configuration (read the file, no appcmd)
# ---------------------------------------------------------------------------------------------
$AppHostPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$AppHost = $null
if (Test-Path -LiteralPath $AppHostPath) {
    try { $AppHost = [xml](Get-Content -LiteralPath $AppHostPath -Raw -ErrorAction Stop) } catch { Write-Log "applicationHost.config not readable: $($_.Exception.Message)" }
}
$WebRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$LogDirs  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($d in @("$env:SystemDrive\inetpub\wwwroot", "$env:ProgramFiles\Windows Server\Bin\WebApps\Site") + $ExtraWebRoot) { if ($d -and (Test-Path -LiteralPath $d)) { [void]$WebRoots.Add($d) } }
foreach ($d in @("$env:SystemDrive\inetpub\logs\LogFiles") + $ExtraLogPath) { if ($d -and (Test-Path -LiteralPath $d)) { [void]$LogDirs.Add($d) } }
if ($AppHost) {
    $sites = $AppHost.configuration.'system.applicationHost'.sites
    foreach ($site in @($sites.site)) {
        foreach ($app in @($site.application)) {
            foreach ($vd in @($app.virtualDirectory)) {
                if ($vd -and $vd.physicalPath) {
                    $p = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
                    if (Test-Path -LiteralPath $p) { [void]$WebRoots.Add($p) }
                }
            }
        }
        if ($site.logFile -and $site.logFile.directory) {
            $p = [Environment]::ExpandEnvironmentVariables($site.logFile.directory)
            if (Test-Path -LiteralPath $p) { [void]$LogDirs.Add($p) }
        }
    }
    if ($sites.siteDefaults.logFile.directory) {
        $p = [Environment]::ExpandEnvironmentVariables($sites.siteDefaults.logFile.directory)
        if (Test-Path -LiteralPath $p) { [void]$LogDirs.Add($p) }
    }
}
$HttpErrDir = Join-Path $env:windir 'System32\LogFiles\HTTPERR'

# ---------------------------------------------------------------------------------------------
# 1. Context
# ---------------------------------------------------------------------------------------------
Invoke-Check '1 Context: .NET, WinSxS builds, IIS, updates' {
    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    Add-Note ".NET 4.x release $rel"
    $dirs = @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'WinSxS') -Directory -Filter '*netfx4-aspnet_webadmin*' -ErrorAction SilentlyContinue)
    $builds = @($dirs | ForEach-Object { if ($_.Name -match '_(4\.0\.\d+\.\d+)_') { $Matches[1] } } | Sort-Object -Unique)
    Add-Note ('aspnet_webadmin builds: ' + ($builds -join ', '))
    if ($builds -contains '4.0.15806.0') {
        Add-Hit 'Info' '1 Context' 'WinSxS build 4.0.15806.0 present' (Join-Path $env:windir 'WinSxS') 'The target path of the best-known exploit variant exists: a successful attempt with that variant is possible.'
    }
    $w3 = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    if ($w3) { Add-Note ("W3SVC {0}, start type {1}" -f $w3.Status, $w3.StartType) } else { Add-Note 'W3SVC not present' }
    $asp = $false
    if ($AppHost) { $asp = [bool](@($AppHost.configuration.'system.webServer'.globalModules.add) | Where-Object { $_.name -eq 'ManagedEngine64' -or $_.name -eq 'ManagedEngineV4.0_64bit' -or $_.image -match 'webengine4\.dll' }) }
    Add-Note ("ASP.NET loaded in IIS: {0}" -f $asp)
    $hf = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Since.ToLocalTime().Date })
    Add-Note ('updates since window start: ' + (($hf | ForEach-Object { $_.HotFixID }) -join ', '))
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    Add-Note ("reboot pending: {0}" -f $pending)
    Add-Note ('web roots: ' + (@($WebRoots) -join ' | '))
    Add-Note ('log folders: ' + (@($LogDirs) -join ' | '))
}

# ---------------------------------------------------------------------------------------------
# 2. IIS and HTTPERR logs
# ---------------------------------------------------------------------------------------------
$WebPatterns = @(
    @{ S = 'High';   N = 'NEMESIIS/payload marker';                   R = 'NEMESIIS|NMSXMARK|ENDNMSS|ARTEX-' },
    @{ S = 'High';   N = 'marker check X-Marker/hackedhacked';        R = 'X-Marker|hackedhacked' },
    @{ S = 'High';   N = 'VB.NET code: HttpContext.Current';          R = 'HttpContext\.Current' },
    @{ S = 'High';   N = 'VB.NET code: Shared Sub New / Sub R';       R = 'Shared[+ ]Sub[+ ]New|Sub[+ ]R\(__ctrl\)' },
    @{ S = 'High';   N = 'VB.NET directive #If/#Const';               R = '(#|%23)(If|Const)[+ ]P' },
    @{ S = 'High';   N = 'WScript.Shell/StdOut.ReadAll';              R = 'WScript\.Shell|StdOut\.ReadAll' },
    @{ S = 'High';   N = 'aspnet_webadmin path';                      R = 'aspnet_webadmin' },
    @{ S = 'High';   N = 'cookieless prefix /(X(A))/';                R = '/\(X\(A\)\)/' },
    @{ S = 'High';   N = 'X-Cmd header in payload';                   R = 'X-Cmd' },
    @{ S = 'High';   N = 'command header in payload (X-C, X-NemesIIS, X-Nemesis-Token)'; R = 'Headers(\(|%28)(%22|")X-C(%22|")|X-NemesIIS|X-Nemesis-Token' },
    @{ S = 'High';   N = 'machine key name in request';               R = 'validationkey|decryptionkey|autogenkeyv4|s_autogenkeys|MachineKeySection' },
    @{ S = 'High';   N = 'read-back of output file o_xxxxxx.txt';     R = '(/|\\|%5C)o_[A-Za-z0-9]{6}\.txt' },
    @{ S = 'High';   N = 'known web shell name';                      R = 'default_jsbg\.ashx|inject_memshell|/svc_[A-Za-z0-9]{6}\.aspx|/w[0-9a-fA-F]{8}\.aspx|/_vti_[0-9a-fA-F]{6}\.aspx|/settings_prod_[^/ ]*\.aspx|zz_probe\.txt|poc_nemesiis_rce\.txt|\.q7x' },
    @{ S = 'High';   N = 'quote + line separator (CERT-FR pattern)';  R = '(%E2%80%9[CD]|%EF%BC%82|[\u201C\u201D\uFF02]).*(%E2%80%A[89]|[\u2028\u2029])' },
    @{ S = 'High';   N = 'run of /.../ segments';                     R = '(/\.\.\./){4,}' },
    @{ S = 'Medium'; N = 'WinSxS in path';                            R = 'WinSxS' },
    @{ S = 'Medium'; N = 'Unicode quote or line separator';           R = '%E2%80%9[CD]|%EF%BC%82|%E2%80%A[89]|[\u201C\u201D\uFF02\u2028\u2029]' },
    @{ S = 'Medium'; N = 'health.aspx (known web shell name, can be legitimate)'; R = '/health\.aspx' },
    @{ S = 'Medium'; N = 'payload/stager name in request';            R = '/nw2?\.exe|/x\.ps1|/1\.ps1|/install-1\.bat|/install\.ps1|/diag\.ps1|/winhost\.exe|/svhost\.exe|/nc\.ps1|/p-\d\d\.ps1|/u-05\.ps1|/FinalNimAgent\.exe|/m(25|63)\.exe|/1hu1\.exe|/v8agent\.exe|/inst\d+\.hta|/runtime\.png' },
    @{ S = 'Medium'; N = 'cookieless session token /(S(..))/ (legitimate in old apps; seen in exploit variants)'; R = '/\([SAF]\([^)/ ]{1,64}\)\)/' },
    @{ S = 'Medium'; N = '8.3 short name request (short-name scan or IIS2Bleed probe; check for 206 responses from the same client)'; R = '/[^/ ?]{1,6}~[0-9]\.[A-Za-z0-9]{0,3}( |$|/|\?)' },
    @{ S = 'High';   N = 'IOC domain in request';                     R = $IocDomainRegexText }
)
$RegexOpt = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled, CultureInvariant'
foreach ($p in $WebPatterns) { $p.Rx = New-Object System.Text.RegularExpressions.Regex($p.R, $RegexOpt) }
$IocIpRx   = New-Object System.Text.RegularExpressions.Regex($IocIpRegexText, $RegexOpt)
$PrefilterRx = New-Object System.Text.RegularExpressions.Regex(((@($WebPatterns | ForEach-Object { '(?:' + $_.R + ')' }) + @($IocIpRegexText)) -join '|'), $RegexOpt)

function Get-Field($parts, $map, [string]$name) {
    if ($map.ContainsKey($name)) { $i = $map[$name]; if ($i -lt $parts.Count) { return $parts[$i] } }
    return ''
}

function Search-WebLog {
    param([string]$Path, [string]$Kind)
    $map = @{}
    $lineNo = 0; $fileHits = 0; $capped = $false
    $reader = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        $reader = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        while ($null -ne ($line = $reader.ReadLine())) {
            $lineNo++
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                # W3C header: remember the field order
                if ($line.StartsWith('#Fields:')) {
                    $map = @{}; $names = $line.Substring(8).Trim().Split(' ')
                    for ($i = 0; $i -lt $names.Count; $i++) { $map[$names[$i]] = $i }
                }
                continue
            }
            # Cheap prefilter on the raw line, then on the URL-decoded line
            $decoded = $null
            $hit = $PrefilterRx.IsMatch($line)
            if (-not $hit -and $line.IndexOf('%') -ge 0) {
                try { $decoded = [uri]::UnescapeDataString($line) } catch { $decoded = $null }
                if ($decoded -and $decoded -ne $line) { $hit = $PrefilterRx.IsMatch($decoded) }
            }
            $parts = $null; $stem = ''
            if (-not $hit -and $line.Length -gt 250) {
                $parts = $line.Split(' ')
                $stem = Get-Field $parts $map 'cs-uri-stem'; if (-not $stem) { $stem = Get-Field $parts $map 'cs-uri' }
                if ($stem.Length -ge 200) { $hit = $true }
            }
            if (-not $hit) { continue }

            if (-not $parts) { $parts = $line.Split(' ') }
            if (-not $decoded -and $line.IndexOf('%') -ge 0) { try { $decoded = [uri]::UnescapeDataString($line) } catch { $decoded = $line } }
            if (-not $decoded) { $decoded = $line }
            $date = Get-Field $parts $map 'date'; $time = Get-Field $parts $map 'time'
            $cip = Get-Field $parts $map 'c-ip'
            $status = Get-Field $parts $map 'sc-status'
            $taken = Get-Field $parts $map 'time-taken'
            $ua = Get-Field $parts $map 'cs(User-Agent)'
            $stem = Get-Field $parts $map 'cs-uri-stem'; if (-not $stem) { $stem = Get-Field $parts $map 'cs-uri' }

            $names = New-Object System.Collections.Generic.List[string]
            $sev = 'Info'
            foreach ($p in $WebPatterns) {
                if ($p.Rx.IsMatch($line) -or $p.Rx.IsMatch($decoded)) {
                    $names.Add($p.N)
                    if ($SevRank[$p.S] -gt $SevRank[$sev]) { $sev = $p.S }
                }
            }
            if ($IocIpRx.IsMatch($line)) { $names.Add('IOC IP in log line'); if ($SevRank['High'] -gt $SevRank[$sev]) { $sev = 'High' } }
            if ($stem.Length -ge 200) {
                $n = 'long request path (' + $stem.Length + ' chars)'
                if ($ua -eq '-' -or $ua -eq '') { $n += ' without User-Agent' }
                $names.Add($n)
                if ($SevRank['Medium'] -gt $SevRank[$sev]) { $sev = 'Medium' }
            }
            if ($names.Count -eq 0) { continue }

            # Escalate when the response suggests the payload ran
            $tt = 0; [void][int]::TryParse($taken, [ref]$tt)
            if ($Kind -eq 'IIS' -and $SevRank[$sev] -ge 1) {
                if ($status -eq '200') {
                    if ($SevRank[$sev] -ge 2 -or $tt -ge 1500) { $names.Add('status 200: payload may have run'); $sev = 'Critical' }
                } elseif ($status -eq '500' -and $SevRank[$sev] -ge 2) {
                    $names.Add('status 500: does not prove failure')
                }
                if ($tt -ge 1500 -and $status -ne '200') { $names.Add("slow response ($tt ms)") }
            }
            if ($Kind -eq 'HTTPERR') { $names.Add('HTTPERR: rejected by HTTP.sys, did not reach ASP.NET') }

            $detail = 'status={0} time-taken={1} c-ip={2} ua={3} | {4}' -f $status, $taken, $cip, $ua, $line
            Add-Hit $sev "2 Web logs ($Kind)" ($names -join '; ') ("{0}:{1}" -f $Path, $lineNo) $detail ("$date $time").Trim()
            $fileHits++
            if ($fileHits -ge $MaxHitsPerFile) { $capped = $true; break }
        }
    } finally { if ($reader) { $reader.Dispose() } }
    if ($capped) { Add-Coverage ("{0}: limit of {1} findings reached, rest not searched" -f $Path, $MaxHitsPerFile) }
    return $lineNo
}

if (-not $SkipWebLogs) {
    Invoke-Check '2 IIS and HTTPERR logs' {
        $files = New-Object System.Collections.Generic.List[object]
        foreach ($d in $LogDirs) {
            Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in '.log', '.txt' -and $_.LastWriteTimeUtc -ge $LogsSince } |
                ForEach-Object { $files.Add([pscustomobject]@{ F = $_; K = 'IIS' }) }
        }
        if (Test-Path -LiteralPath $HttpErrDir) {
            Get-ChildItem -LiteralPath $HttpErrDir -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTimeUtc -ge $LogsSince } |
                ForEach-Object { $files.Add([pscustomobject]@{ F = $_; K = 'HTTPERR' }) }
        }
        $total = 0; $iisCount = 0; $errCount = 0
        $oldest = $null; $newest = $null
        foreach ($f in $files) {
            $total += (Search-WebLog -Path $f.F.FullName -Kind $f.K)
            if ($f.K -eq 'IIS') { $iisCount++ } else { $errCount++ }
            if (-not $oldest -or $f.F.LastWriteTimeUtc -lt $oldest) { $oldest = $f.F.LastWriteTimeUtc }
            if (-not $newest -or $f.F.LastWriteTimeUtc -gt $newest) { $newest = $f.F.LastWriteTimeUtc }
        }
        Add-Note ("{0} IIS log files, {1} HTTPERR files, {2} lines" -f $iisCount, $errCount, $total)
        if ($iisCount -eq 0) { Add-Coverage 'No IIS log files found in the window' }
        if ($files.Count -gt 0) { Add-Coverage ("Web logs modified between {0} and {1} UTC" -f (Format-Utc $oldest), (Format-Utc $newest)) }
        Add-Coverage 'Behind NAT or a reverse proxy, IIS logs the proxy address as c-ip. IOC IP matching then only works if X-Forwarded-For is logged.'
    }
}

# ---------------------------------------------------------------------------------------------
# 3. Files
# ---------------------------------------------------------------------------------------------
$HighNameRx = New-Object System.Text.RegularExpressions.Regex('^(o_[A-Za-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|gp\.exe|nw2?\.exe|svc\.exe|p\.ps1|nm-helper\.exe|svchost\.exe(_\d\.b64)?|s\.b64|ws\.b64|pot\.ps1|hdbnljaf.*|winsvc\.exe|b\.bat|AGHelper_x64\.exe|iis2\.exe|cve\.exe|winhost\.exe|svhost\.exe|v8agent\.exe|avkiller_2d\.zip|config_oegzvp\.tmp|FinalNimAgent\.exe|6666\.msi|sspicli\.dll|winmm\.dll|zz_probe\.txt|default_jsbg\.ashx|inject_memshell\.aspx|p-1[58]\.ps1|u-05\.ps1|nc\.ps1|notepad\+\+\.exe|ths75esvc\.exe|w\.exe|inst.*\.hta|\.dsync_rs\.cache|poc_nemesiis_rce\.txt|nemesis_part_\d+\.txt|DeviceHealth_marker_.*\.txt|1hu1\.exe|wx\.exe|m25\.exe|m63\.exe|zz\.exe|rns\.exe|ms-render\.exe|whsvc\.bat|whdl_curl\.log|b\.dat|GodPotato.*\.exe|PrintSpoofer.*\.exe|EfsPotato.*\.exe|PrintNotifyPotato.*\.exe|FileEncryptor20\.dll|m15\.dll|nxc\.exe)$', $RegexOpt)
$MidNameRx  = New-Object System.Text.RegularExpressions.Regex('^(1\.ps1|x\.ps1|KB\d+\.tmp|install-1\.bat|install\.ps1|diag\.ps1|main\.exe|agent\.exe|runtime\.(png|dll)|mswsock\.dll|health\.aspx|shell\.aspx)$', $RegexOpt)
$ExecExtRx  = New-Object System.Text.RegularExpressions.Regex('\.(exe|dll|ps1|psm1|bat|cmd|vbs|js|hta|msi|b64|aspx|ashx|asmx|scr|tmp|zip)$', $RegexOpt)
$HashExtRx  = New-Object System.Text.RegularExpressions.Regex('\.(exe|dll|tmp|zip|ashx|aspx|asmx|ps1|msi|hta|bat)$', $RegexOpt)

function Test-SuspectFile {
    param($Item, [string]$Area, [switch]$TempDir)
    $name = $Item.Name
    if ($Item.FullName.StartsWith($OutDirFull, [StringComparison]::OrdinalIgnoreCase)) { return }
    if ($Item.PSIsContainer) {
        if (($Item.Attributes -band [IO.FileAttributes]::Hidden) -and (Test-New $Item)) {
            Add-Hit 'Medium' '3 Files' 'new hidden folder' $Item.FullName ("created {0}" -f (Format-Utc $Item.CreationTimeUtc)) (Format-Utc $Item.CreationTimeUtc)
        }
        return
    }
    $detail = 'size {0} bytes, created {1}, modified {2}' -f $Item.Length, (Format-Utc $Item.CreationTimeUtc), (Format-Utc $Item.LastWriteTimeUtc)
    if ($HighNameRx.IsMatch($name) -or ($TempDir -and ($name -eq 'o' -or $name -eq 'e'))) {
        Add-Hit 'High' '3 Files' "known IOC file name ($Area)" $Item.FullName $detail (Format-Utc $Item.LastWriteTimeUtc)
    } elseif ($MidNameRx.IsMatch($name) -and (Test-New $Item)) {
        Add-Hit 'Medium' '3 Files' "possible IOC file name ($Area)" $Item.FullName $detail (Format-Utc $Item.LastWriteTimeUtc)
    } elseif ($ExecExtRx.IsMatch($name) -and (Test-New $Item)) {
        Add-Hit 'Medium' '3 Files' "new executable/script since window start ($Area)" $Item.FullName $detail (Format-Utc $Item.LastWriteTimeUtc)
    }
    if ($HashExtRx.IsMatch($name) -and $Item.Length -lt 67108864) { [void]$HashCandidates.Add($Item.FullName) }
}

Invoke-Check '3a Files: Temp, ProgramData, Users\Public, AppData' {
    $profiles = @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)
    $tempDirs = @("$env:windir\Temp",
                  "$env:windir\ServiceProfiles\NetworkService\AppData\Local\Temp",
                  "$env:windir\ServiceProfiles\LocalService\AppData\Local\Temp",
                  "$env:windir\System32\config\systemprofile\AppData\Local\Temp") +
                @($profiles | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
    $n = 0
    foreach ($d in $tempDirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        Get-ChildItem -LiteralPath $d -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue | ForEach-Object { $n++; Test-SuspectFile -Item $_ -Area 'Temp' -TempDir }
    }
    if (Test-Path -LiteralPath $env:ProgramData) {
        Get-ChildItem -LiteralPath $env:ProgramData -Force -ErrorAction SilentlyContinue | ForEach-Object { $n++; Test-SuspectFile -Item $_ -Area 'ProgramData' }
        foreach ($sub in 'netsvc', 'WinHost', 'b') {
            $p = Join-Path $env:ProgramData $sub
            if (Test-Path -LiteralPath $p) { Add-Hit 'High' '3 Files' 'known IOC folder' $p 'Miner/implant/staging folder (Kaseya, Elastic, watchTowr)' }
        }
        Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter 'DeviceHealth_*' -ErrorAction SilentlyContinue |
            ForEach-Object { Add-Hit 'High' '3 Files' 'DeviceHealth_<id> staging folder (Sorry ransomware, Huntress)' $_.FullName '' (Format-Utc $_.CreationTimeUtc) }
    }
    if (Test-Path -LiteralPath "$env:windir\Temp\WinHost") { Add-Hit 'High' '3 Files' 'known IOC folder' "$env:windir\Temp\WinHost" 'X-Cmd variant (SANS ISC)' }
    $pub = "$env:SystemDrive\Users\Public"
    if (Test-Path -LiteralPath $pub) {
        Get-ChildItem -LiteralPath $pub -Force -Recurse -Depth 3 -ErrorAction SilentlyContinue | ForEach-Object { $n++; Test-SuspectFile -Item $_ -Area 'Users\Public' }
    }
    foreach ($pr in $profiles) {
        foreach ($rel in 'AppData\Roaming\Microsoft\EdgeUpdate', 'AppData\Local\Microsoft\EdgeUpdate') {
            $p = Join-Path $pr.FullName $rel
            if (-not (Test-Path -LiteralPath $p)) { continue }
            Get-ChildItem -LiteralPath $p -Force -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                $n++
                if ($_.Extension -eq '.exe' -and $_.Name -notlike 'MicrosoftEdge*') {
                    Add-Hit 'High' '3 Files' 'executable in EdgeUpdate folder in a profile (FleetAgent pattern)' $_.FullName ('modified ' + (Format-Utc $_.LastWriteTimeUtc)) (Format-Utc $_.LastWriteTimeUtc)
                    [void]$HashCandidates.Add($_.FullName)
                }
            }
        }
        foreach ($rel in 'AppData\Roaming', 'AppData\Local') {
            $p = Join-Path $pr.FullName $rel
            if (Test-Path -LiteralPath $p) {
                Get-ChildItem -LiteralPath $p -Force -Recurse -Depth 3 -Directory -Filter 'EdgeComponentStaging' -ErrorAction SilentlyContinue |
                    ForEach-Object { Add-Hit 'High' '3 Files' 'EdgeComponentStaging folder (Blackpoint update 3)' $_.FullName '' (Format-Utc $_.CreationTimeUtc) }
            }
        }
    }
    Get-ChildItem -LiteralPath "$env:windir\System32" -Filter 'svchost.*.exe' -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { Add-Hit 'Critical' '3 Files' 'svchost.<x>.exe in System32 (Mallox pattern)' $_.FullName '' (Format-Utc $_.CreationTimeUtc); [void]$HashCandidates.Add($_.FullName) }
    Add-Note "$n items checked"
}

Invoke-Check '3b Files: web roots and web.config' {
    $webExt = New-Object System.Text.RegularExpressions.Regex('\.(aspx|ashx|asmx|asax|ascx|asp|cshtml|vbhtml|config|q7x|dll|exe|ps1|bat|txt|php)$', $RegexOpt)
    $n = 0
    foreach ($root in $WebRoots) {
        Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $n++
            $f = $_
            $detail = 'size {0} bytes, created {1}, modified {2}' -f $f.Length, (Format-Utc $f.CreationTimeUtc), (Format-Utc $f.LastWriteTimeUtc)
            if ($HighNameRx.IsMatch($f.Name) -or $f.Name -match '^(svc_[A-Za-z0-9]{6}|w[0-9a-fA-F]{8}|_vti_[0-9a-fA-F]{6}|settings_prod_.*)\.aspx$' -or $f.Extension -eq '.q7x') {
                Add-Hit 'High' '3 Files' 'known web shell name in web root' $f.FullName $detail (Format-Utc $f.LastWriteTimeUtc)
                [void]$HashCandidates.Add($f.FullName)
            } elseif ($webExt.IsMatch($f.Name) -and (Test-New $f)) {
                $ind = 'new or modified web file since window start'
                if ($f.Extension -in '.aspx', '.ashx', '.asmx' -and $f.Length -lt 10240) { $ind += ' (small script: web shell profile)' }
                if ($f.Name -eq 'health.aspx') { $ind += ' (health.aspx is a known web shell name)' }
                Add-Hit 'Medium' '3 Files' $ind $f.FullName $detail (Format-Utc $f.LastWriteTimeUtc)
                if ($HashExtRx.IsMatch($f.Name)) { [void]$HashCandidates.Add($f.FullName) }
            }
            if ($f.Extension -eq '.rox') { Add-Hit 'Critical' '3 Files' 'file with .rox extension (Mallox)' $f.FullName $detail (Format-Utc $f.LastWriteTimeUtc) }
            if ($f.Name -eq 'web.config') {
                if (Select-String -LiteralPath $f.FullName -Pattern 'q7x' -SimpleMatch -Quiet -ErrorAction SilentlyContinue) {
                    Add-Hit 'High' '3 Files' '.q7x registered as ASP.NET page in web.config' $f.FullName 'Content not copied; review manually.'
                }
            }
        }
    }
    Add-Note "$n files in $($WebRoots.Count) web root(s)"
}

Invoke-Check '3c Temporary ASP.NET Files and ransomware traces' {
    foreach ($fw in 'Framework', 'Framework64') {
        $t = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Temporary ASP.NET Files"
        if (-not (Test-Path -LiteralPath $t)) { continue }
        $new = @(Get-ChildItem -LiteralPath $t -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.CreationTimeUtc -ge $Since })
        if ($new.Count -gt 0) {
            $first = ($new | Sort-Object CreationTimeUtc | Select-Object -First 1).CreationTimeUtc
            Add-Hit 'Info' '3 Files' 'new compiled files in Temporary ASP.NET Files' $t ("{0} files since window start, first at {1} UTC. Normal after a restart or deployment; compare with the times of exploit attempts." -f $new.Count, (Format-Utc $first)) (Format-Utc $first)
        }
    }
    $ransomDirs = @("$env:SystemDrive\", "$env:SystemDrive\inetpub", "$env:SystemDrive\Users\Public") + @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'Desktop' })
    foreach ($d in $ransomDirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        $depth = 2; if ($d.Length -le 3) { $depth = 0 }
        Get-ChildItem -LiteralPath $d -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'RECOVERY INFORMATION.txt' -or $_.Extension -in '.rox', '.sorry' } |
            ForEach-Object { Add-Hit 'Critical' '3 Files' 'ransomware trace (Mallox .rox, Sorry .sorry)' $_.FullName '' (Format-Utc $_.CreationTimeUtc) }
    }
}

if (-not $SkipHashes) {
    Invoke-Check '3d SHA256 against IOC hashes' {
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($p in $HashCandidates) {
            try {
                $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                $match = ''
                if ($IocHashes.ContainsKey($h)) {
                    $match = $IocHashes[$h]
                    Add-Hit 'Critical' '3 Files' "SHA256 matches IOC: $match" $p $h
                }
                $rows.Add([pscustomobject]@{ Path = $p; SHA256 = $h; IOC = $match })
            } catch { $rows.Add([pscustomobject]@{ Path = $p; SHA256 = 'ERROR: ' + $_.Exception.Message; IOC = '' }) }
        }
        $rows | Export-Csv -LiteralPath $HashCsv -NoTypeInformation -Encoding UTF8
        Add-Note ("{0} files hashed, see {1}" -f $rows.Count, (Split-Path $HashCsv -Leaf))
    }
}

# ---------------------------------------------------------------------------------------------
# 4. Persistence
# ---------------------------------------------------------------------------------------------
$SuspectPathRx = New-Object System.Text.RegularExpressions.Regex($SuspectPathRegexText, $RegexOpt)

Invoke-Check '4a Local accounts' {
    $users = @()
    try { $users = @(Get-LocalUser -ErrorAction Stop) } catch { Add-Note ('Get-LocalUser not available: ' + $_.Exception.Message) }
    foreach ($u in $users) {
        if ($u.Name -like 'svc_iis*') { Add-Hit 'Critical' '4 Persistence' 'local account svc_iis* (GodPotato pattern)' $u.Name ("Enabled={0}, PasswordLastSet={1}" -f $u.Enabled, (Format-Utc $u.PasswordLastSet)) }
        elseif ($u.PasswordLastSet -and $u.PasswordLastSet.ToUniversalTime() -ge $Since) {
            Add-Hit 'Medium' '4 Persistence' 'local account with password set since window start' $u.Name ("Enabled={0}" -f $u.Enabled) (Format-Utc $u.PasswordLastSet)
        }
    }
    try {
        $adm = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name })
        Add-Note ('Administrators: ' + ($adm -join ', '))
    } catch { Add-Note 'Administrators members could not be listed' }
}

Invoke-Check '4b Scheduled tasks' {
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    foreach ($t in $tasks) {
        $acts = @($t.Actions | ForEach-Object { ('{0} {1}' -f $_.Execute, $_.Arguments).Trim() }) -join ' | '
        $loc = $t.TaskPath + $t.TaskName
        $regDate = $null; try { if ($t.Date) { $regDate = [datetime]$t.Date } } catch { }
        if ($t.TaskName -match '^(WinComponent|WinUpdate|WinWatchdog|npp_\d+|WinHostUpdate$|WinHostBoot$|WindowsTask$|UpdateIntegrity$|MicrosoftEdgeUpdateTask[0-9a-fA-F]{4}$)' -or $t.TaskPath -like '\Microsoft\Windows\DeviceHealth\*') {
            Add-Hit 'High' '4 Persistence' 'task name or folder from IOC list' $loc $acts (Format-Utc $regDate)
        } elseif ($SuspectPathRx.IsMatch($acts)) {
            Add-Hit 'High' '4 Persistence' 'task runs from a suspicious path or with a suspicious command' $loc $acts (Format-Utc $regDate)
        } elseif ($t.TaskName -match 'Edge' -and $acts -and $acts -notmatch 'Program Files') {
            Add-Hit 'High' '4 Persistence' 'Edge task that does not point to Program Files' $loc $acts (Format-Utc $regDate)
        } elseif ($regDate -and $regDate.ToUniversalTime() -ge $Since) {
            Add-Hit 'Medium' '4 Persistence' 'task registered since window start' $loc $acts (Format-Utc $regDate)
        }
    }
    Add-Note "$($tasks.Count) tasks"
}

Invoke-Check '4c Services' {
    $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)
    foreach ($s in $svcs) {
        if ($s.PathName -and $SuspectPathRx.IsMatch($s.PathName)) {
            Add-Hit 'High' '4 Persistence' 'service runs from a suspicious path or with a suspicious command' $s.Name ("{0} | {1} | {2}" -f $s.DisplayName, $s.State, $s.PathName)
        }
    }
    Add-Note "$($svcs.Count) services"
}

Invoke-Check '4d Run keys and Startup' {
    $keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
              'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object {
        $keys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $keys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $keys) {
        if (-not (Test-Path -LiteralPath $k)) { continue }
        $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($pp in $props.PSObject.Properties) {
            if ($pp.Name -like 'PS*') { continue }
            $val = [string]$pp.Value
            if ($pp.Name -match '^(WinComponent|WinUpdate|WinHost$)') { Add-Hit 'High' '4 Persistence' 'Run value from IOC list' "$k\$($pp.Name)" $val }
            elseif ($SuspectPathRx.IsMatch($val)) { Add-Hit 'High' '4 Persistence' 'Run value points to a suspicious path' "$k\$($pp.Name)" $val }
        }
    }
    $startups = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
                @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
    foreach ($s in $startups) {
        if (-not (Test-Path -LiteralPath $s)) { continue }
        Get-ChildItem -LiteralPath $s -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -like 'WinComponent*' -or $_.Name -eq 'MicrosoftEdgeUpdate.cmd') { Add-Hit 'High' '4 Persistence' 'Startup item from IOC list' $_.FullName '' (Format-Utc $_.CreationTimeUtc) }
            elseif (Test-New $_) { Add-Hit 'Medium' '4 Persistence' 'new Startup item since window start' $_.FullName '' (Format-Utc $_.CreationTimeUtc) }
        }
    }
}

Invoke-Check '4e Defender exclusions' {
    $mp = $null
    try { $mp = Get-MpPreference -ErrorAction Stop } catch { Add-Note 'Defender not available (expected when another EDR is in use)'; return }
    foreach ($e in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
        if (-not $e -or $e -match 'N/A') { continue }
        if ($e -match '\\ProgramData|\\Temp|\\Users\\Public|\\inetpub|\\AppData|comsvcs\.dll') { Add-Hit 'High' '4 Persistence' 'Defender exclusion on a folder attackers use' $e '' }
        else { Add-Hit 'Info' '4 Persistence' 'Defender exclusion (check that it is known)' $e '' }
    }
}

Invoke-Check '4f IIS modules and handlers' {
    if (-not $AppHost) { Add-Note 'applicationHost.config not read'; return }
    foreach ($m in @($AppHost.configuration.'system.webServer'.globalModules.add)) {
        if (-not $m) { continue }
        $img = [Environment]::ExpandEnvironmentVariables([string]$m.image)
        if ($img -notmatch '\\System32\\inetsrv\\|\\SysWOW64\\inetsrv\\|\\Microsoft\.NET\\Framework|\\IIS\\|\\IIS Express\\|\\Microsoft Web Deploy|\\Program Files') {
            Add-Hit 'High' '4 Persistence' 'global IIS module outside the standard folders' $m.name $img
        } elseif ($img -and (Test-Path -LiteralPath $img)) {
            $fi = Get-Item -LiteralPath $img -ErrorAction SilentlyContinue
            if ($fi -and (Test-New $fi)) { Add-Hit 'Medium' '4 Persistence' 'global IIS module modified since window start' $m.name $img (Format-Utc $fi.LastWriteTimeUtc) }
        }
    }
    $raw = Get-Content -LiteralPath $AppHostPath -Raw -ErrorAction SilentlyContinue
    if ($raw -match 'q7x') { Add-Hit 'High' '4 Persistence' '.q7x appears in applicationHost.config' $AppHostPath '' }
    $ah = Get-Item -LiteralPath $AppHostPath -ErrorAction SilentlyContinue
    if ($ah -and $ah.LastWriteTimeUtc -ge $Since) { Add-Hit 'Info' '4 Persistence' 'applicationHost.config modified since window start' $AppHostPath 'Compare with config history and your own changes.' (Format-Utc $ah.LastWriteTimeUtc) }
}

# ---------------------------------------------------------------------------------------------
# 5. Event logs
# ---------------------------------------------------------------------------------------------
$ChildHighRx = New-Object System.Text.RegularExpressions.Regex('\\(cmd|powershell|pwsh|whoami|hostname|ipconfig|certutil|findstr|curl|reg|net|net1|schtasks|systeminfo|tasklist|netstat|nltest|mshta|rundll32|regsvr32|wscript|cscript|bitsadmin|python|pythonw|route|quser|query)\.exe$', $RegexOpt)
$ChildMidRx  = New-Object System.Text.RegularExpressions.Regex('\\(csc|vbc|cvtres)\.exe$', $RegexOpt)
$CmdMarkerRx = New-Object System.Text.RegularExpressions.Regex($MarkerRegexText + '|AutoGenKeys|machineKey|' + $IocIpRegexText + '|' + $IocDomainRegexText, $RegexOpt)
$SelfRefRx   = New-Object System.Text.RegularExpressions.Regex($SelfRefRegexText, $RegexOpt)
$KeyAccessRx = New-Object System.Text.RegularExpressions.Regex($KeyAccessRegexText, $RegexOpt)
$StartLocal  = $Since.ToLocalTime()

# Command line with references to this script (and HOB-TriageCollect-IIS) removed, for marker matching
function Get-CmdForMatch([string]$CmdLine) {
    if (-not $CmdLine) { return '' }
    return $SelfRefRx.Replace($CmdLine, '')
}
# Marker and machine key checks on a command line from any process (4688, Sysmon 1, live)
function Test-CmdLine {
    param([string]$Image, [string]$CmdLine, [string]$Source, [string]$Time)
    $c = Get-CmdForMatch $CmdLine
    if (-not $c) { return }
    if ($c -match $MarkerRegexText) { Add-Hit 'Critical' "$Source" 'NemesIIS marker in command line' $Image $CmdLine $Time }
    elseif ($KeyAccessRx.IsMatch($c)) { Add-Hit 'High' "$Source" 'command line reads or exports ASP.NET machine keys (findstr, reg query, aspnet_regiis, reflection); check who ran it' $Image $CmdLine $Time }
}

function Test-W3wpChild {
    param([string]$Parent, [string]$Child, [string]$CmdLine, [string]$Source, $Time)
    if ($Parent -notmatch '\\w3wp\.exe$') { return }
    $t = Format-Utc $Time
    # php-cgi is a normal FastCGI child; conhost and WerFault are noise
    if ($Child -match '\\php-cgi\.exe$|\\conhost\.exe$|\\WerFault\.exe$') { return }
    if ($CmdLine -and $CmdMarkerRx.IsMatch((Get-CmdForMatch $CmdLine))) { Add-Hit 'Critical' "5 Events ($Source)" 'w3wp.exe started a process with a NemesIIS marker, machineKey or IOC' $Child $CmdLine $t }
    elseif ($ChildHighRx.IsMatch($Child)) { Add-Hit 'Critical' "5 Events ($Source)" 'w3wp.exe started a shell or reconnaissance tool' $Child $CmdLine $t }
    elseif ($ChildMidRx.IsMatch($Child)) { Add-Hit 'Medium' "5 Events ($Source)" 'w3wp.exe started a compiler (vbc/csc): normal after deployment or restart, otherwise an exploit trace' $Child $CmdLine $t }
    else { Add-Hit 'High' "5 Events ($Source)" 'w3wp.exe started an unexpected process' $Child $CmdLine $t }
}

if (-not $SkipEvents) {
    Invoke-Check '5a Security: 4688, 4720, 4732, 4698' {
        $ev4688 = @(Get-EventsSafe @{ LogName = 'Security'; Id = 4688; StartTime = $StartLocal })
        Add-Note "4688: $($ev4688.Count)"
        if ($ev4688.Count -eq 0) { Add-Coverage 'No 4688 events since window start: process auditing is off or the log rolled over. w3wp.exe child processes are only visible through EDR or Sysmon.' }
        foreach ($e in $ev4688) {
            $d = Get-EventData $e
            Test-W3wpChild -Parent $d['ParentProcessName'] -Child $d['NewProcessName'] -CmdLine $d['CommandLine'] -Source '4688' -Time $e.TimeCreated
            if ($d['ParentProcessName'] -notmatch '\\w3wp\.exe$') { Test-CmdLine -Image $d['NewProcessName'] -CmdLine $d['CommandLine'] -Source '5 Events (4688)' -Time (Format-Utc $e.TimeCreated) }
        }
        if ($ev4688.Count -gt 0 -and -not ($ev4688 | Select-Object -First 50 | Where-Object { (Get-EventData $_)['CommandLine'] })) {
            Add-Coverage '4688 contains no command lines (policy "Include command line in process creation events" is off).'
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = 'Security'; Id = 4720; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            $sev = 'Medium'; if ($d['TargetUserName'] -like 'svc_iis*') { $sev = 'Critical' }
            Add-Hit $sev '5 Events (4720)' 'account created' $d['TargetUserName'] ("by {0}\{1}" -f $d['SubjectDomainName'], $d['SubjectUserName']) (Format-Utc $e.TimeCreated)
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = 'Security'; Id = 4732; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            if ($d['TargetSid'] -eq 'S-1-5-32-544') { Add-Hit 'High' '5 Events (4732)' 'member added to Administrators' $d['MemberSid'] ("by {0}\{1}" -f $d['SubjectDomainName'], $d['SubjectUserName']) (Format-Utc $e.TimeCreated) }
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = 'Security'; Id = 4698; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            $sev = 'Medium'; if ($d['TaskContent'] -and $SuspectPathRx.IsMatch($d['TaskContent'])) { $sev = 'High' }
            if ($d['TaskName'] -match 'WinComponent|WinUpdate|WinWatchdog|npp_\d+') { $sev = 'High' }
            Add-Hit $sev '5 Events (4698)' 'scheduled task created' $d['TaskName'] ("by {0}\{1}" -f $d['SubjectDomainName'], $d['SubjectUserName']) (Format-Utc $e.TimeCreated)
        }
    }

    Invoke-Check '5b System 7045 and Application 1316/1309' {
        foreach ($e in @(Get-EventsSafe @{ LogName = 'System'; Id = 7045; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            $sev = 'Medium'; if ($d['ImagePath'] -and $SuspectPathRx.IsMatch($d['ImagePath'])) { $sev = 'High' }
            Add-Hit $sev '5 Events (7045)' 'service installed' $d['ServiceName'] ("{0} | account {1}" -f $d['ImagePath'], $d['AccountName']) (Format-Utc $e.TimeCreated)
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = 'Application'; Id = 1316; StartTime = $StartLocal })) {
            Add-Hit 'Medium' '5 Events (1316)' 'ASP.NET viewstate verification failed (possibly testing a stolen machineKey)' $e.ProviderName ($e.Message) (Format-Utc $e.TimeCreated)
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = 'Application'; Id = 1309; StartTime = $StartLocal })) {
            if ($e.Message -match 'ViewState|machineKey|compil') { Add-Hit 'Medium' '5 Events (1309)' 'ASP.NET error related to viewstate or compilation' $e.ProviderName ($e.Message) (Format-Utc $e.TimeCreated) }
        }
    }

    Invoke-Check '5c Sysmon' {
        $log = 'Microsoft-Windows-Sysmon/Operational'
        if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) { Add-Note 'Sysmon not present'; Add-Coverage 'No Sysmon.'; return }
        foreach ($e in @(Get-EventsSafe @{ LogName = $log; Id = 1; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            Test-W3wpChild -Parent $d['ParentImage'] -Child $d['Image'] -CmdLine $d['CommandLine'] -Source 'Sysmon 1' -Time $e.TimeCreated
            if ($d['ParentImage'] -notmatch '\\w3wp\.exe$') { Test-CmdLine -Image $d['Image'] -CmdLine $d['CommandLine'] -Source '5 Events (Sysmon 1)' -Time (Format-Utc $e.TimeCreated) }
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = $log; Id = 11; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            if ($d['Image'] -match '\\w3wp\.exe$' -and $d['TargetFilename'] -match '\.(aspx|ashx|asmx|exe|dll|ps1|bat|b64|txt)$' -and $d['TargetFilename'] -notmatch 'Temporary ASP\.NET Files') {
                Add-Hit 'High' '5 Events (Sysmon 11)' 'w3wp.exe wrote a script or executable' $d['TargetFilename'] '' (Format-Utc $e.TimeCreated)
            }
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = $log; Id = 3; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            if ($IocIpSet.Contains([string]$d['DestinationIp'])) { Add-Hit 'Critical' '5 Events (Sysmon 3)' 'connection to IOC IP' $d['Image'] ("{0}:{1}" -f $d['DestinationIp'], $d['DestinationPort']) (Format-Utc $e.TimeCreated) }
            elseif ($d['Image'] -match '\\w3wp\.exe$' -and $d['Initiated'] -eq 'true') { Add-Hit 'Medium' '5 Events (Sysmon 3)' 'outbound connection by w3wp.exe' $d['Image'] ("{0}:{1}" -f $d['DestinationIp'], $d['DestinationPort']) (Format-Utc $e.TimeCreated) }
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = $log; Id = 22; StartTime = $StartLocal })) {
            $d = Get-EventData $e
            if ($d['QueryName'] -match $IocDomainRegexText) { Add-Hit 'Critical' '5 Events (Sysmon 22)' 'DNS query for IOC domain' $d['Image'] $d['QueryName'] (Format-Utc $e.TimeCreated) }
        }
    }

    Invoke-Check '5d Defender events' {
        $log = 'Microsoft-Windows-Windows Defender/Operational'
        if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) { Add-Note 'Defender log not present'; return }
        foreach ($e in @(Get-EventsSafe @{ LogName = $log; Id = 1116, 1117; StartTime = $StartLocal })) {
            Add-Hit 'Medium' '5 Events (Defender)' ("Defender detection {0}" -f $e.Id) $e.ProviderName ($e.Message) (Format-Utc $e.TimeCreated)
        }
        foreach ($e in @(Get-EventsSafe @{ LogName = $log; Id = 5007; StartTime = $StartLocal })) {
            if ($e.Message -match 'Exclusions') { Add-Hit 'High' '5 Events (Defender 5007)' 'Defender exclusion changed' $e.ProviderName ($e.Message) (Format-Utc $e.TimeCreated) }
        }
    }

    Invoke-Check '5e PowerShell 4104' {
        $ev = @(Get-EventsSafe @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $StartLocal })
        if ($ev.Count -eq 0) { Add-Coverage 'No PowerShell script blocks (4104) since window start.'; return }
        $oldest = ($ev | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
        if ($oldest.ToUniversalTime() -gt $Since.AddHours(24)) { Add-Coverage ("PowerShell log only starts at {0} UTC; earlier script blocks were overwritten." -f (Format-Utc $oldest)) }
        # Large script blocks are split over several events; regroup them by ScriptBlockId
        $blocks = @{}
        foreach ($e in $ev) {
            $d = Get-EventData $e
            $id = $d['ScriptBlockId']; if (-not $id) { $id = [guid]::NewGuid().ToString() }
            if (-not $blocks.ContainsKey($id)) { $blocks[$id] = New-Object System.Collections.Generic.List[object] }
            $blocks[$id].Add([pscustomobject]@{ Text = [string]$d['ScriptBlockText']; Path = [string]$d['Path']; Time = $e.TimeCreated; User = [string]$e.UserId })
        }
        $highRx = New-Object System.Text.RegularExpressions.Regex($MarkerRegexText + '|AutoGenKeys|' + $IocIpRegexText + '|' + $IocDomainRegexText + '|iex\(irm\(.http:\{0\}|\(pwd\)\.Path', $RegexOpt)
        $midRx  = New-Object System.Text.RegularExpressions.Regex('machineKey|FromBase64String.*(inetpub|\.aspx|\.ashx)|DownloadString|Net\.WebClient|certutil.*-(decode|urlcache)|iwr\s+-useb|-UserAgent .curl/8\.5\.0|169\.254\.169\.254|metadata\.google\.internal|findstr\s+/si', $RegexOpt)
        $skipped = 0
        foreach ($id in $blocks.Keys) {
            $parts = $blocks[$id]
            $all = ($parts | ForEach-Object { $_.Text }) -join "`n"
            $path = ($parts | Where-Object { $_.Path } | Select-Object -First 1).Path
            # Skip this script's own script blocks
            if ($all.Contains($ScriptMarker) -or ($path -match 'Invoke-NemesIISIocCheck|HOB-TriageCollect-IIS')) { $skipped++; continue }
            $t = Format-Utc ($parts[0].Time)
            $m = $highRx.Match($all)
            if ($m.Success) {
                $start = [Math]::Max(0, $m.Index - 150)
                Add-Hit 'High' '5 Events (4104)' ("script block with NemesIIS marker, AutoGenKeys or IOC ('{0}')" -f $m.Value) ("ScriptBlockId $id " + $path) $all.Substring($start, [Math]::Min(450, $all.Length - $start)) $t
                continue
            }
            $m = $midRx.Match($all)
            if ($m.Success) {
                $start = [Math]::Max(0, $m.Index - 150)
                Add-Hit 'Medium' '5 Events (4104)' ("script block with download, decode or key pattern ('{0}'); may be an admin script" -f $m.Value) ("ScriptBlockId $id " + $path) $all.Substring($start, [Math]::Min(450, $all.Length - $start)) $t
            }
        }
        Add-Note ("{0} events, {1} script blocks, {2} own script blocks skipped" -f $ev.Count, $blocks.Count, $skipped)
        if ($skipped -eq 0) { Add-Note 'other IOC-scanning scripts run on this server may show up as findings; check the script path' }
    }
}

# ---------------------------------------------------------------------------------------------
# 6. Current state
# ---------------------------------------------------------------------------------------------
Invoke-Check '6 Processes, connections, DNS cache' {
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $w3wpIds = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    Add-Note ("w3wp.exe running: {0}" -f $w3wpIds.Count)
    foreach ($p in $procs) {
        # Skip this script's own process
        if ($p.ProcessId -eq $PID) { continue }
        $exe = [string]$p.ExecutablePath
        if ($w3wpIds -contains $p.ParentProcessId) {
            Test-W3wpChild -Parent '\w3wp.exe' -Child $exe -CmdLine ([string]$p.CommandLine) -Source 'live' -Time ([datetime]::Now)
        }
        if ($p.Name -eq 'svchost.exe' -and $exe -and $exe -notmatch '\\Windows\\(System32|SysWOW64)\\svchost\.exe$') {
            Add-Hit 'Critical' '6 Live' 'svchost.exe running outside System32' $exe ([string]$p.CommandLine)
        } elseif ($exe -and $SuspectPathRx.IsMatch($exe)) {
            Add-Hit 'High' '6 Live' 'process running from a suspicious path' $exe ([string]$p.CommandLine)
        }
        if ($p.CommandLine -and (Get-CmdForMatch ([string]$p.CommandLine)) -match $MarkerRegexText) { Add-Hit 'Critical' '6 Live' 'NemesIIS marker in command line of running process' $exe ([string]$p.CommandLine) }
    }
    try {
        $conns = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.RemoteAddress -and $IocIpSet.Contains($_.RemoteAddress) })
        foreach ($c in $conns) {
            $pn = ($procs | Where-Object { $_.ProcessId -eq $c.OwningProcess } | Select-Object -First 1).ExecutablePath
            Add-Hit 'Critical' '6 Live' 'TCP connection with IOC IP' ("{0}:{1}" -f $c.RemoteAddress, $c.RemotePort) ("{0} PID {1} {2}" -f $c.State, $c.OwningProcess, $pn)
        }
    } catch { Add-Note 'Get-NetTCPConnection not available' }
    try {
        $dns = @(Get-DnsClientCache -ErrorAction Stop)
        foreach ($r in $dns) {
            if ($r.Entry -match $IocDomainRegexText -or ($r.Data -and $IocIpSet.Contains([string]$r.Data))) {
                Add-Hit 'High' '6 Live' 'IOC domain or IP in DNS cache' $r.Entry ([string]$r.Data)
            }
        }
        Add-Coverage 'DNS cache and connections only show the state since the last restart.'
    } catch { Add-Note 'Get-DnsClientCache not available' }
}

# ---------------------------------------------------------------------------------------------
# 7. machineKey and Exchange
# ---------------------------------------------------------------------------------------------
Invoke-Check '7a machineKey configuration (no values)' {
    # Records where a <machineKey> is configured and whether the keys are explicit or auto-generated.
    # Key values are never read into the output. Stolen keys stay valid after patching; only rotation helps.
    $cfgs = New-Object System.Collections.Generic.List[object]
    foreach ($fw in 'Framework', 'Framework64') {
        foreach ($n in 'machine.config', 'web.config') {
            $p = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Config\$n"
            if (Test-Path -LiteralPath $p) { $cfgs.Add((Get-Item -LiteralPath $p -Force)) }
        }
    }
    foreach ($root in $WebRoots) {
        Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter 'web.config' -ErrorAction SilentlyContinue | ForEach-Object { $cfgs.Add($_) }
    }
    $explicit = 0; $auto = 0
    foreach ($c in $cfgs) {
        $txt = Get-Content -LiteralPath $c.FullName -Raw -ErrorAction SilentlyContinue
        $mk = [regex]::Match([string]$txt, '<machineKey\b[^>]*>', 'IgnoreCase').Value
        if (-not $mk) { continue }
        $valFixed = $mk -match 'validationKey\s*=\s*"(?!AutoGenerate)[^"]+"'
        $decFixed = $mk -match 'decryptionKey\s*=\s*"(?!AutoGenerate)[^"]+"'
        $how = 'AutoGenerate'
        if ($valFixed -or $decFixed) { $how = 'explicit keys'; $explicit++ } else { $auto++ }
        $detail = "validationKey explicit={0}, decryptionKey explicit={1}, modified {2} UTC (values not recorded)" -f $valFixed, $decFixed, (Format-Utc $c.LastWriteTimeUtc)
        Add-Hit 'Info' '7 machineKey' ("<machineKey> element found: {0}" -f $how) $c.FullName $detail (Format-Utc $c.LastWriteTimeUtc)
    }
    # Auto-generated keys of app pool identities are stored per SID under this key (values are not read)
    $agk = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
    $sids = @(Get-ChildItem -LiteralPath $agk -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    Add-Note ("{0} config file(s) checked, {1} with explicit keys, {2} with AutoGenerate; AutoGenKeys entries in HKLM: {3}" -f $cfgs.Count, $explicit, $auto, $sids.Count)
    if ($explicit -eq 0) {
        Add-Hit 'Info' '7 machineKey' 'no explicit machine keys: applications use auto-generated keys' $agk ("AutoGenKeys SIDs: {0}. Setting <machineKey> back to AutoGenerate does not create a new key. To rotate, set new explicit keys or remove the stored auto-generated keys for the app pool identities, then restart." -f ($sids -join ', '))
    }
}

Invoke-Check '7b Exchange' {
    $setup = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue
    if (-not $setup -or -not $setup.MsiInstallPath) { Add-Note 'Exchange not installed'; return }
    $exPath = [string]$setup.MsiInstallPath
    $ver = '{0}.{1}.{2}.{3}' -f $setup.MsiProductMajor, $setup.MsiProductMinor, $setup.MsiBuildMajor, $setup.MsiBuildMinor
    Add-Hit 'Info' '7 Exchange' 'Exchange server: OWA, ECP, EWS and ActiveSync run on ASP.NET and are reachable targets' $exPath ("version $ver. Their web.config files are a known target of credential stealers (machine keys). Rotate machine keys after patching.")
    $dirs = @('FrontEnd\HttpProxy\owa', 'FrontEnd\HttpProxy\ecp', 'FrontEnd\HttpProxy\ews', 'FrontEnd\HttpProxy\sync', 'FrontEnd\HttpProxy\mapi',
              'FrontEnd\HttpProxy\autodiscover', 'FrontEnd\HttpProxy\rpc', 'FrontEnd\HttpProxy\PowerShell',
              'ClientAccess\Owa', 'ClientAccess\ecp', 'ClientAccess\exchweb\ews', 'ClientAccess\Sync', 'ClientAccess\mapi', 'ClientAccess\Autodiscover', 'ClientAccess\PowerShell-Proxy')
    $n = 0
    foreach ($d in $dirs) {
        $wc = Join-Path (Join-Path $exPath $d) 'web.config'
        $f = Get-Item -LiteralPath $wc -Force -ErrorAction SilentlyContinue
        if (-not $f) { continue }
        $n++
        if (Test-New $f) { Add-Hit 'Medium' '7 Exchange' 'Exchange web.config modified since window start (compare with CU/SU installs and own changes)' $f.FullName '' (Format-Utc $f.LastWriteTimeUtc) }
    }
    Add-Note ("Exchange $ver, {0} front-end/back-end web.config files checked" -f $n)
    Add-Coverage 'Exchange: IIS logs can be very large (narrow with -LogsSince). HttpProxy logs under <Exchange>\Logging\HttpProxy are not searched.'
}

# ---------------------------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------------------------
$sorted = @($Hits | Sort-Object @{ Expression = { $SevRank[$_.Severity] }; Descending = $true }, Check, TimeUtc)
$sorted | Export-Csv -LiteralPath $HitsCsv -NoTypeInformation -Encoding UTF8

$maxSev = 'None'
foreach ($h in $Hits) { if ($maxSev -eq 'None' -or $SevRank[$h.Severity] -gt $SevRank[$maxSev]) { $maxSev = $h.Severity } }
$verdict = switch ($maxSev) {
    'Critical' { 'CRITICAL - indications of a successful attack or compromise. Isolate the server (do not restart it), preserve evidence and handle this as a security incident.' }
    'High'     { 'HIGH - exploitation attempts or suspicious artefacts found. Have the findings reviewed before cleaning anything up.' }
    'Medium'   { 'MEDIUM - anomalies found that need review. Often legitimate (deployments, admin scripts).' }
    'Info'     { 'INFO - context information only, no indicators found.' }
    default    { 'NO FINDINGS - no indicators found within the coverage of these checks.' }
}

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('NemesIIS (CVE-2026-142748) IOC check')
[void]$sb.AppendLine('Contains server details: handle the output as confidential.')
[void]$sb.AppendLine(('Server: {0}   Run: {1} UTC   User: {2}' -f $Computer, $RunStart.ToString('yyyy-MM-dd HH:mm:ss'), [Security.Principal.WindowsIdentity]::GetCurrent().Name))
[void]$sb.AppendLine(('IOC list: {0}   Window from: {1} UTC   Web logs from: {2} UTC' -f $IocVersion, $Since.ToString('yyyy-MM-dd HH:mm'), $LogsSince.ToString('yyyy-MM-dd')))
[void]$sb.AppendLine('')
[void]$sb.AppendLine('VERDICT')
[void]$sb.AppendLine($verdict)
[void]$sb.AppendLine('')
[void]$sb.AppendLine('FINDINGS BY SEVERITY')
foreach ($s in 'Critical', 'High', 'Medium', 'Info') { [void]$sb.AppendLine(('  {0,-8} {1}' -f $s, @($Hits | Where-Object { $_.Severity -eq $s }).Count)) }
[void]$sb.AppendLine('')
[void]$sb.AppendLine('CHECKS')
foreach ($c in $Checks) {
    [void]$sb.AppendLine(('  [{0}] {1} - {2} finding(s), highest {3}' -f $c.Status, $c.Check, $c.Findings, $c.HighestSeverity))
    if ($c.Note) { [void]$sb.AppendLine('      ' + $c.Note) }
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('MOST COMMON INDICATORS (Medium and above)')
$Hits | Where-Object { $SevRank[$_.Severity] -ge 1 } | Group-Object Severity, Indicator | Sort-Object Count -Descending | Select-Object -First 25 |
    ForEach-Object { [void]$sb.AppendLine(('  {0,5}x  {1}' -f $_.Count, $_.Name)) }
[void]$sb.AppendLine('')
[void]$sb.AppendLine('FIRST 40 FINDINGS (Critical and High)')
$sorted | Where-Object { $SevRank[$_.Severity] -ge 2 } | Select-Object -First 40 | ForEach-Object {
    [void]$sb.AppendLine(('  [{0}] {1} | {2} | {3}' -f $_.Severity, $_.TimeUtc, $_.Indicator, $_.Location))
    if ($_.Detail) { $dt = $_.Detail; if ($dt.Length -gt 300) { $dt = $dt.Substring(0, 300) + '...' }; [void]$sb.AppendLine('        ' + $dt) }
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('COVERAGE AND LIMITATIONS')
foreach ($c in $Coverage) { [void]$sb.AppendLine('  - ' + $c) }
[void]$sb.AppendLine('  - A finding is an indication, not proof. A 404 does not prove anything either: in real attacks, marker checks showed up as 404 in the logs.')
[void]$sb.AppendLine('  - A second wave sometimes skips the marker check. No markers does not mean nothing happened.')
[void]$sb.AppendLine('  - Hosting IPs get reassigned. An IP match is a lead.')
[void]$sb.AppendLine('')
[void]$sb.AppendLine(('Files: {0}, {1}, {2}, {3}' -f (Split-Path $SummaryFile -Leaf), (Split-Path $HitsCsv -Leaf), (Split-Path $HashCsv -Leaf), (Split-Path $LogFile -Leaf)))
Set-Content -LiteralPath $SummaryFile -Value $sb.ToString() -Encoding UTF8

Write-Log "VERDICT: $verdict"
$hashOut = "$Base-output-sha256.txt"
Get-ChildItem -LiteralPath $OutDirFull -File | Where-Object { $_.FullName.StartsWith($Base) -and $_.FullName -ne $hashOut } |
    ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.Name } |
    Set-Content -LiteralPath $hashOut -Encoding UTF8
Write-Host ''
Write-Host "Summary:  $SummaryFile"
Write-Host "Findings: $HitsCsv"

$exit = 0
switch ($maxSev) { 'Critical' { $exit = 3 } 'High' { $exit = 2 } 'Medium' { $exit = 1 } 'Info' { $exit = 1 } }
exit $exit
