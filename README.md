# nemesiis-ioc-check

PowerShell scripts for checking Windows IIS servers for NemesIIS (CVE-2026-142748) exploitation and for collecting evidence when a check needs follow-up.

| Script | What it does | Writes to the server |
| --- | --- | --- |
| [`Invoke-NemesIISIocCheck.ps1`](Invoke-NemesIISIocCheck.ps1) | Read-only IOC check. Searches logs, files, persistence, events and the current state for NemesIIS indicators. | Only a small summary, CSVs and a log in `-OutDir` |
| [`HOB-TriageCollect-IIS-v4.ps1`](HOB-TriageCollect-IIS-v4.ps1) (Dutch) | Triage collection: copies logs, configuration and Windows artefacts into one zip for analysis. | A zip (can be several GB) in `-OutRoot` |
| [`HOB-TriageCollect-IIS-v4-EN.ps1`](HOB-TriageCollect-IIS-v4-EN.ps1) (English) | Same script with English messages, column names and output file names. | Same |

> **Status:** early versions. Review the code before you run it and validate every finding yourself. No warranty (see [LICENSE](LICENSE)).

## Workflow

1. **Check.** Run `Invoke-NemesIISIocCheck.ps1` on every IIS server that was reachable before the December 2026 updates. It is fast, read-only and leaves almost nothing behind.
2. **Assess.** Read the summary and the findings CSV (see [Reading the results](#reading-the-results)).
3. **Collect.** If the check shows Critical or High findings, or you need more certainty (for example because 4688 command-line logging or Sysmon is missing), run the triage collection script. It gathers the logs and artefacts needed for a forensic analysis in one zip with a manifest and SHA256.
4. **Respond.** With confirmed indications: isolate the server (do not restart it), preserve the zip and handle it as a security incident. Patching alone does not remove an attacker or invalidate a stolen machine key.

## 1. IOC check: Invoke-NemesIISIocCheck.ps1

It does not collect or copy evidence. It only writes a short summary, a CSV of findings, a CSV of file hashes and a log.

### What it checks

| Area | Examples |
| --- | --- |
| IIS and HTTPERR logs | VB.NET payload fragments (`HttpContext.Current`, `Shared Sub New`), `aspnet_webadmin`/WinSxS traversal, `/(X(A))/` prefix, `X-Cmd`/`X-C` command headers, markers (`NEMESIIS`, `hackedhacked`, `NMSXMARK`), `o_xxxxxx.txt` read-backs, web shell names, machine key names in requests, 8.3 short-name probes, IOC IPs. A status 200 or a slow response after an exploit pattern is rated Critical. |
| Files | `C:\Windows\Temp`, app pool Temp folders, ProgramData (including `WinHost`, `DeviceHealth_*`), `Users\Public`, `AppData\...\EdgeUpdate`, new or modified files in web roots, Temporary ASP.NET Files, Mallox and Sorry ransomware traces, SHA256 against known IOC hashes |
| Persistence | `svc_iis*` accounts, scheduled tasks (`WinComponent`, `WinUpdate`, `WinWatchdog`, `npp_`, `WinHostUpdate`, `WinHostBoot`, `UpdateIntegrity`, `DeviceHealth`), services, Run keys (`WinHost`), Startup, Defender exclusions, IIS modules, `.q7x` handlers |
| Event logs | 4688 and Sysmon (child processes of `w3wp.exe`, markers and machine key access in any command line), 4720, 4732, 4698, 7045, ASP.NET 1316/1309, Defender, PowerShell 4104 |
| Current state | `w3wp.exe` child processes, processes in suspicious paths, connections to IOC IPs, DNS cache |
| machineKey and Exchange | Where a `<machineKey>` is configured and whether keys are explicit or AutoGenerate (values are never read out), `AutoGenKeys` entries, Exchange version and changed OWA/ECP/EWS/ActiveSync `web.config` files |

It deliberately avoids `appcmd`, zipping, `reg save` and `esentutl`, because EDR products often block or flag those.

### Usage

Run as local administrator in Windows PowerShell 5.1:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NemesIISIocCheck.ps1 -OutDir E:\IOC
```

Useful parameters:

| Parameter | Default | Purpose |
| --- | --- | --- |
| `-OutDir` | `<system drive>\NemesIIS-IocCheck` | Output folder |
| `-Since` | 2026-12-08 00:00 UTC | Window for new files, events and persistence |
| `-LogsSince` | 2026-10-01 | Oldest web log to search. On Exchange servers the logs are large: set this close to the date the server was first exposed. |
| `-ExtraLogPath` | | Extra folders with W3C logs (for example from a reverse proxy) |
| `-ExtraWebRoot` | | Extra web folders |
| `-SkipWebLogs`, `-SkipEvents`, `-SkipHashes` | | Skip a part |

Exit codes: `0` no findings, `1` Info/Medium, `2` High, `3` Critical.

The output contains server details (paths, account names, log lines). Treat it as confidential.

### Reading the results

- A finding is an indication, not proof.
- A 404 does not mean the attempt failed: in real attacks, marker checks were logged as 404.
- A second wave sometimes skips the marker check, so no markers does not mean nothing happened. Exploitation can also run inside `w3wp.exe` without starting a child process.
- Behind NAT or a reverse proxy, IIS logs the proxy address as `c-ip`. IP matching then only works if you log `X-Forwarded-For`.
- Hosting IPs get reassigned. An IP match is a lead.
- The script contains the search patterns itself, so an EDR may flag it. Its own process and command line are excluded from the marker checks (earlier versions reported themselves as Critical). Other scripts that contain the same patterns, such as other IOC scanners, can still show up as findings: check the path.
- A command line that reads machine keys (`findstr machineKey`, `reg query ...\AutoGenKeys`, `aspnet_regiis -pd`) is rated High even when it is not a child of `w3wp.exe`. Check who ran it; it can be an administrator.
- If every application uses AutoGenerate keys, setting `<machineKey>` back to AutoGenerate does not create a new key. To rotate, set new explicit keys, or remove the stored auto-generated keys for the app pool identities, and restart.

If you find Critical or High indications, continue with the triage collection below.

## 2. Triage collection: HOB-TriageCollect-IIS-v4

The follow-up step after the IOC check. It collects the data needed to confirm or rule out a compromise and packs it into `<OutRoot>\<COMPUTERNAME>-<UTC time>.zip`, with a manifest (`_manifest.csv` with SHA256 per file), a step summary, a collection log and a `.sha256` file for the zip.

Two versions with identical behaviour:

- `HOB-TriageCollect-IIS-v4.ps1`: Dutch messages and output (original).
- `HOB-TriageCollect-IIS-v4-EN.ps1`: English messages, column names and output file names.

### What it collects

| Area | Contents |
| --- | --- |
| Volatile data | Processes (with SHA256), `w3wp.exe` child processes, TCP/UDP, DNS cache, SMB, ipconfig, arp, route, netstat, services, hotfixes, software, scheduled tasks, local users and groups |
| IIS | `applicationHost.config` and config history, `appcmd list` of sites/apps/vdirs/app pools/modules, IIS logs, HTTPERR, Failed Request Tracing, file listings with SHA256 of site folders and Temporary ASP.NET Files, .NET version, machineKey presence per `web.config` (not the value) |
| NemesIIS checks | WinSxS `aspnet_webadmin` folders, `o_xxxxxx.txt` markers (copied), `gp.exe`/`nw.exe`, new web files, search patterns in the IIS logs, 200 responses slower than 1 second, relevant events since `-Since` as CSV |
| Windows artefacts | Event logs (`.evtx`), Run keys and Winlogon, Startup folders, Amcache and SRUM (through `esentutl /vss`), Prefetch, Tasks, hosts file, PowerShell history, Temp folder listings |
| Registry | SYSTEM and SOFTWARE hives, NTUSER.DAT and UsrClass.dat per profile; SAM and SECURITY only with `-IncludeSamSecurity` |

### Before you run it

- This script is **not read-only**. It writes the collection to `-OutRoot` and uses `reg save`, `esentutl /vss`, `appcmd list` and zipping. EDR products (SentinelOne, for example) may report or block those steps. Agree on this with the EDR administrator first; do not disable the EDR. Use `-SkipHives` or `-SkipVss` if a step is blocked.
- Point `-OutRoot` at a separate disk, such as an attached VHDX, not at the system drive, so that the script writes as little as possible to the disk under investigation. Free space needed is roughly 2x the event logs + 2x the IIS logs + 2 GB; the script stops if there is not enough.
- For servers that are powered off: first copy the server's disk (with hash), then start the server to run the script.
- `web.config` is not copied, because it can contain connection strings and the machine key.
- The zip contains registry hives, logs and account details. Treat it as confidential and transfer it through a secure channel. Do not leave copies on shared locations.
- The closing message refers to sending the SHA256 to HOB. Adjust it if you use the script outside an HOB engagement.

### Usage

Run as local administrator in Windows PowerShell 5.1:

```powershell
# English output
powershell.exe -ExecutionPolicy Bypass -File .\HOB-TriageCollect-IIS-v4-EN.ps1 -OutRoot E:\Triage

# Dutch output
powershell.exe -ExecutionPolicy Bypass -File .\HOB-TriageCollect-IIS-v4.ps1 -OutRoot E:\Triage
```

| Parameter | Default | Purpose |
| --- | --- | --- |
| `-OutRoot` | (required) | Output folder, preferably on a separate disk |
| `-Since` | 2026-12-08 00:00 UTC | Window for the NemesIIS checks (new files, events, log patterns) |
| `-LogsSince` | 2026-10-01 | IIS, HTTPERR and FREB logs modified from this date are copied |
| `-IncludeSamSecurity` | | Also save the SAM and SECURITY hives (credential material) |
| `-AllEvtx` | | Also copy empty event logs |
| `-SkipProcessHashes` | | No SHA256 of process executables (faster) |
| `-KeepStaging` | | Keep the unzipped working folder |
| `-SkipHives` | | Skip `reg save` (if the EDR blocks it) |
| `-SkipVss` | | Skip Amcache/SRUM through `esentutl /vss` |
| `-OnlyIIS` | | Only volatile data, IIS and NemesIIS checks (for a second run) |

### Output

Folders in the zip: `live\`, `iis\`, `nemesiis\`, `evtx\`, `registry\`, `artifacts\`, `pshistory\`, plus `_nemesiis_checks.txt`, `_summary.csv`, `_manifest.csv` and `_collection.log`.

The English version uses English names for these files in `nemesiis\`:

| Dutch version | English version |
| --- | --- |
| `nieuwe_webbestanden.csv` | `new_web_files.csv` |
| `iislog_patronen.csv` | `iislog_patterns.csv` |
| `iislog_200_langer_dan_1s.csv` | `iislog_200_longer_than_1s.csv` |
| `events_sinds.csv` | `events_since.csv` |

CSV column names are translated as well (for example `Stap`/`Seconden` becomes `Step`/`Seconds`, `Bestand`/`Regel` becomes `File`/`Line`). Keep this in mind if you parse the output automatically.

## Changes

- **2026-12-17**
  - IOC check: no longer reports its own process or command line as Critical. The script name contains "NemesIIS", which matched the marker check. The `-OutDir` of the run is excluded too.
  - IOC check: IOC list updated with Cisco Talos, Elastic Security Labs, watchTowr, Huntress and Lupovis (IPs, domains, SHA256 hashes, file and task names, `X-C` header, `DeviceHealth_*`, `WinHost`, `.sorry`).
  - IOC check: new section 7 (machineKey configuration, `AutoGenKeys`, Exchange), machine key access in command lines of any process, cookieless `/(S(..))/` and 8.3 short-name patterns.
  - Triage collection script added (Dutch original and English translation).
- **2026-12-13**: first version of the IOC check.

## Sources

IOC list as of 2026-12-17, compiled from public reporting:

- Searchlight Cyber, NemesIIS write-up: https://www.slcyber.io/research/nemesiis-writeup
- Field Effect: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Kaseya: https://www.kaseya.com/blog/nemes-iis-cve-2026-142748-active-exploitation-of-iis-servers-running-asp-net/
- Blackpoint Cyber: https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/
- ThreatDefence: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- Acronis: https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/
- SANS ISC (honeypots, X-Cmd variant): https://isc.sans.edu/diary/NemesIIS%20Update%3A%20What%20are%20our%20honeypots%20seeing%20so%20far%20%28CVE-2026-142748%29/33600
- Previdian: https://blog.previdian.com/nemesiis-cve-2026-142748-what-we-know-so-far/
- Spectrum: https://www.spectrum.security/threats/nemesiis-iis-pre-auth-rce-exploitation
- nemesiis.org: https://nemesiis.org/
- Cisco Talos (NemesIIS and IIS2Bleed): https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
- Elastic Security Labs (post-exploitation, machine key theft): https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis
- watchTowr: https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Lupovis (credential stealer, Exchange web.config targets): https://www.lupovis.io/blog/nemesiis-cve-2026-142748-credential-stealer-cloudflare-workers
- TrendAI (NemesIIS on Exchange, OWA zero-day): https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/nemesiis-iis2bleed-exchange-owa-zero-day

Also install the out-of-band IIS update for CVE-2026-105519 (10 December 2026) and the Windows update for IIS2Bleed (CVE-2026-145705), and rotate ASP.NET machine keys after patching.

Corrections and new indicators are welcome as issues or pull requests.
