# nemesiis-ioc-check

Read-only PowerShell script that checks a Windows IIS server for indicators of NemesIIS (CVE-2026-142748) exploitation attempts and follow-up activity.

It does not collect or copy evidence. It only writes a short summary, a CSV of findings, a CSV of file hashes and a log.

> **Status:** early version, not yet tested on a production server. Review the code before you run it and validate every finding yourself. No warranty (see [LICENSE](LICENSE)).

## What it checks

| Area | Examples |
| --- | --- |
| IIS and HTTPERR logs | VB.NET payload fragments (`HttpContext.Current`, `Shared Sub New`), `aspnet_webadmin`/WinSxS traversal, `/(X(A))/` prefix, `X-Cmd`, markers (`NEMESIIS`, `hackedhacked`, `NMSXMARK`), `o_xxxxxx.txt` read-backs, web shell names, IOC IPs. A status 200 or a slow response after an exploit pattern is rated Critical. |
| Files | `C:\Windows\Temp`, app pool Temp folders, ProgramData, `Users\Public`, `AppData\...\EdgeUpdate`, new or modified files in web roots, Temporary ASP.NET Files, Mallox traces, SHA256 against known IOC hashes |
| Persistence | `svc_iis*` accounts, scheduled tasks (`WinComponent`, `WinUpdate`, `WinWatchdog`, `npp_`), services, Run keys, Startup, Defender exclusions, IIS modules, `.q7x` handlers |
| Event logs | 4688 and Sysmon (child processes of `w3wp.exe`), 4720, 4732, 4698, 7045, ASP.NET 1316/1309, Defender, PowerShell 4104 |
| Current state | `w3wp.exe` child processes, processes in suspicious paths, connections to IOC IPs, DNS cache |

It deliberately avoids `appcmd`, zipping, `reg save` and `esentutl`, because EDR products often block or flag those.

## Usage

Run as local administrator in Windows PowerShell 5.1:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NemesIISIocCheck.ps1 -OutDir E:\IOC
```

Useful parameters:

| Parameter | Default | Purpose |
| --- | --- | --- |
| `-OutDir` | `<system drive>\NemesIIS-IocCheck` | Output folder |
| `-Since` | 2026-12-08 00:00 UTC | Window for new files, events and persistence |
| `-LogsSince` | 2026-10-01 | Oldest web log to search |
| `-ExtraLogPath` | | Extra folders with W3C logs (for example from a reverse proxy) |
| `-ExtraWebRoot` | | Extra web folders |
| `-SkipWebLogs`, `-SkipEvents`, `-SkipHashes` | | Skip a part |

Exit codes: `0` no findings, `1` Info/Medium, `2` High, `3` Critical.

The output contains server details (paths, account names, log lines). Treat it as confidential.

## Reading the results

- A finding is an indication, not proof.
- A 404 does not mean the attempt failed: in real attacks, marker checks were logged as 404.
- A second wave sometimes skips the marker check, so no markers does not mean nothing happened.
- Behind NAT or a reverse proxy, IIS logs the proxy address as `c-ip`. IP matching then only works if you log `X-Forwarded-For`.
- Hosting IPs get reassigned. An IP match is a lead.
- The script contains the search patterns itself, so an EDR may flag it.

If you find Critical or High indications: isolate the server (do not restart it), preserve logs and files, and handle it as a security incident. Patching alone does not remove an attacker or invalidate a stolen machine key.

## Sources

IOC list as of 2026-12-13, compiled from public reporting:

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

Also install the out-of-band IIS update for CVE-2026-105519 (10 December 2026), and rotate ASP.NET machine keys after patching.

Corrections and new indicators are welcome as issues or pull requests.
