# NetCheck

A Windows tool for checking your network and VPN, detecting leaks (IP / IPv6 / DNS), probing AI and coding services directly (especially **Google Antigravity**), measuring speed, and performing **safe network repairs**.

- No installation required; it only needs PowerShell (Windows PowerShell 5.1 or PowerShell 7+) and `curl.exe` (included by default in Windows 10 1803+ and Windows 11).
- No network setting is changed without a backup and your confirmation.

---

## Quick start

1. Double-click `NetCheck.bat` to open the interactive menu.
2. While your VPN is connected, choose option **1** for the full test.
3. To enable the advanced repair steps (flush ARP, restart adapter, reset Winsock), right-click `NetCheck.bat` and choose **Run as administrator**. Without administrator rights the tool still works; those steps are simply marked "Administrator required".

> If a VPN or system proxy is active, the tool's HTTP/HTTPS tests go through that same system proxy so results match the path your browser actually uses.

### Interactive menu

| Option | Action |
|---|---|
| 1 | Full test: network + Ping/DNS/Captive Portal + egress IP + IPv6/DNS leaks + AI services + Antigravity + speed |
| 2 | VPN and leak test: egress IP, location, IPv6, DNS |
| 3 | AI services and Antigravity test |
| 4 | Speed test (Cloudflare) |
| 5 | Local network information (adapters, routes, DNS, DHCP, proxy) |
| 6 | Safe network repair (with mandatory backup) |
| 7 | Backup network settings only |
| 8 | Show saved reports |
| 0 | Exit |

---

## Command line

```bat
NetCheck.bat full
NetCheck.bat vpn -NoDnsLeak
NetCheck.bat services -Json
NetCheck.bat speed
NetCheck.bat info
NetCheck.bat backup
NetCheck.bat repair -Yes
```

| Mode | Description |
|---|---|
| `menu` (default) | Interactive menu |
| `full` | Full test |
| `vpn` | Connection status, egress IP/location, IPv6 and DNS leaks |
| `services` | Direct AI/coding service probes and Antigravity verdict |
| `speed` | Download/upload/latency test via Cloudflare |
| `info` | Local network information |
| `backup` | Backup network settings |
| `repair` | Safe network repair |

### Switches

| Switch | Description |
|---|---|
| `-Json` | Print only raw JSON on stdout (no extra text). Useful for scripts/bots. Not compatible with `menu`. |
| `-NoColor` | Disable colors (automatic when output is redirected) |
| `-NoReport` | Do not save text/JSON reports under `logs` (repair backups are always written) |
| `-NoSpeed` | Skip the speed test in `full` mode |
| `-NoDnsLeak` | Skip the DNS leak test |
| `-Yes` | Auto-confirm repair (for scripts/non-interactive runs) |
| `-RestartAdapter` | In `repair` mode: restart the active physical adapter (requires Administrator; asks for confirmation interactively) |
| `-Winsock` | In `repair` mode: reset Winsock (advanced; requires Administrator; interactively you must type `WINSOCK`) |
| `-TimeoutSec <4..30>` | Per-request HTTP timeout for service probes and IP/geolocation lookups (default 10 seconds) |

JSON output examples for scripts:

```powershell
# Windows PowerShell 5.1
$r = .\NetCheck.ps1 -Mode services -Json -NoReport | ConvertFrom-Json
$r.antigravity.code        # works | works-with-caveats | supported-but-blocked | unsupported-country | ...
$r.services | Select-Object id, verdict
```

> In PowerShell 5.1, if you save the output to a file, read it back as UTF-8: `Get-Content report.json -Encoding UTF8 -Raw | ConvertFrom-Json`.

---

## What is checked?

### 1) Local network information
- Active and inactive adapters, IPv4/IPv6, gateway, DNS, DHCP, VPN/virtual adapters
- Default routes, proxy settings (registry, environment variables, WinHTTP, PAC), local listening ports (xray, v2ray, Clash, ...)

### 2) Basic connectivity (in `full` mode)
- Ping to the gateway and public addresses
- DNS resolution of test domains
- Captive Portal check (hotel/university Wi-Fi login pages, etc.)

### 3) Egress IP, location and path type
- Fetches IP and geolocation from several independent sources (ipwho.is, api.ipapi.is, ipregistry.co, api.ip.sb, ifconfig.co) plus Cloudflare Trace
- VPN / Proxy / Tor / Datacenter / Abuser flags and residential-ISP vs. datacenter detection
- If sources report different IPs (e.g. rotating proxy or multi-path egress), a warning is shown.

### 4) IPv6 leak
- Direct IPv6 check (bypassing any HTTP proxy) using Cloudflare Trace; if a VPN tunnel is active and direct IPv6 exits from another country, it is flagged as an IPv6 leak.

### 5) DNS leak (bash.ws)
- Creates test subdomains and observes which DNS resolvers actually answer; when a tunnel is active, a different country is flagged as a DNS leak.

### 6) Direct AI / Coding service probes
Each probe sends an HTTPS request directly to the service's real server (through the current network/proxy path) and interprets the response according to the probe kind:

- **Google Antigravity** (web app and 4 API endpoints)
- **Google Gemini / AI Studio**
- **ChatGPT / Codex (OpenAI)**
- **Claude / Claude Code**
- **Cursor**
- **GitHub Copilot**
- **Grok (xAI)**
- **Perplexity** (VPN-sensitive)
- **Mistral Le Chat**
- **DeepSeek**

Per-service verdicts: `OK` (reachable), `OK*` (reachable with a browser/Cloudflare challenge), `PARTIAL`, `BLOCKED`, `VPN-BLOCKED`, `UNREACHABLE`, etc.

"Reachable" vs. "actually working": responses such as `401/403 JSON` or `404` from the server mean the network path is open, but real use requires an API key or sign-in. This tool never signs into your accounts and does not call any models.

### 7) Google Antigravity final verdict
The verdict combines:
- Direct responses from 5 Antigravity endpoints (web app + APIs)
- Egress IP country and the official supported country/region list (224 codes)
- Egress IP type (residential/ISP vs. datacenter/VPN/proxy)
- IPv6 and DNS leak warnings

Verdicts: `works`, `works-with-caveats`, `supported-but-blocked`, `unsupported-country`, `partial`, `unknown`, etc.

**Important Antigravity caveats:**
- Besides IP location, Antigravity also checks the **Google account country and age**; even with an IP in a supported country, sign-in may be rejected because of the account country.
- Some users on datacenter/VPN IPs get `UNSUPPORTED_LOCATION (1008)` even in supported countries; a residential IP in a supported country has a better chance.
- This test does not verify real Google sign-in or model calls; it only measures the network path and server responses.
- The supported-country list comes from the official FAQ and may change over time.

### 8) Speed test
- Download and upload via `speed.cloudflare.com`; if a proxy/tunnel cuts a large download, the test retries with a smaller size. While a VPN is active, the tunnel speed is measured.

### 9) Summary and recommendations
- Critical issues, warnings, information and practical suggestions based on all results above.

---

## Safe network repair

`repair` mode (or menu option 6) performs only these steps:

| Step | Command | Condition |
|---|---|---|
| 0 | Full backup under `logs\backups\backup-<timestamp>` | Always; if it fails, no changes are applied |
| 1 | `ipconfig /flushdns` | Always |
| 2 | `netsh interface ip delete arpcache` | Requires Administrator |
| 3 | `ipconfig /renew "<adapter>"` | Only on the active physical adapter, on DHCP, and only when no VPN or proxy is active |
| 4 | `Disable-NetAdapter` / `Enable-NetAdapter` | Only with `-RestartAdapter`, Administrator rights, no active VPN/proxy, and a second confirmation |
| 5 | `netsh winsock reset` | Only with `-Winsock`, Administrator rights, and explicit confirmation (`WINSOCK` or `-Yes`); requires reboot |

**Never executed:** `netsh int ip reset`, `netsh int ipv6 reset`, firewall reset, changing system DNS/proxy, removing profiles, or changing router settings.

Repair is not a substitute for checking the cable/Wi-Fi, router or VPN connection; it only resets caches and the active adapter's DHCP state. If a VPN/proxy is active (or PAC/environment proxy is configured), it conservatively skips DHCP renew and adapter restart so your tunnel is not disrupted.

### Backup and manual restore

Each backup folder contains:
- `ipconfig-all.txt`, `route-print.txt`, `arp-a.txt`
- `netsh-int-ip-dump.txt`, `netsh-int-tcp-dump.txt`, `netsh-int-ipv6-dump.txt`
- `proxy-registry.txt` (user proxy registry key)
- `netcheck-snapshot.json` (adapter, DNS, route and proxy state)
- `RESTORE-README.txt` (guide inside the same folder)

Manual restore (if needed) in an Administrator Command Prompt:

```bat
netsh -f "logs\backups\backup-YYYYMMDD-HHMMSS\netsh-int-ip-dump.txt"
```

If you only changed an adapter's DNS, re-enter the values from `ipconfig-all.txt` manually (Settings → Network → Adapter → DNS). Restore proxy settings from `proxy-registry.txt` or Settings → Network & Internet → Proxy. To recover the Winsock catalog if something breaks: `netsh winsock reset`, then reboot.

---

## Reports

- Default location: `logs\`
  - `netcheck-<date>-<time>-<mode>.txt`: human-readable text report (exactly what was shown on screen)
  - `netcheck-<date>-<time>-<mode>.json`: structured report with sections `network`, `pingTests`, `dnsTests`, `portal`, `egress`, `ipv6`, `dnsLeak`, `services`, `antigravity`, `speed`, `diagnosis` (depending on mode)
  - `backups\backup-<date>-<time>\`: repair backups
- In `-Json` mode the JSON is printed to stdout and (unless `-NoReport`) the same report is saved under `logs`. File paths appear in the report fields `logFile` and `jsonFile`.

To share/inspect results, the services JSON or the Antigravity verdict is usually enough:

```powershell
$j = Get-Content .\logs\netcheck-...-services.json -Raw -Encoding UTF8 | ConvertFrom-Json
$j.egress | Select-Object ip, countryCode, city, isp, ipType, isVpn, isDatacenter
$j.antigravity
$j.services | Select-Object id, verdict, @{n='probes';e={ ($_.probes | ForEach-Object { $_.status.ToString() + '/' + $_.state }) -join ', ' }}
```

---

## Adding or editing services (`services.json`)

Each service in the `services` array has this shape:

```json
{
  "id": "my-service",
  "name": "My Service",
  "category": "chat",
  "probes": [
    {
      "id": "my-web",
      "label": "Website",
      "url": "https://example.com/",
      "kind": "landing"
    }
  ]
}
```

`kind` controls how the response is interpreted:

| kind | Purpose and interpretation |
|---|---|
| `landing` / `api` | Generic: `401/404/405` = reachable (auth required/path open); `403` is further classified by VPN/challenge/geo/JSON markers |
| `region-landing` | Landing page that answers with a "not available in your region" message or redirects to one when region-restricted |
| `gated-landing` | Sign-in/landing page at the network edge; `403 HTML` usually means a regional block, `403 JSON` means auth required |
| `gated-api` | Google APIs; `404` or `401/405` means the path is open, `403 HTML` means a network-edge block |
| `google-api` | Google API (e.g. Gemini API): `404` = path open, `400/401/403 JSON` = API key required |
| `vpn-sensitive` | Services that explicitly block VPNs (e.g. Perplexity) |
| `anthropic-api` | Anthropic API; `403 JSON` is usually a regional restriction, `400/401/404/405` means the path is open |

`special: "antigravity"` on the Antigravity service enables its dedicated verdict. To add a new service, just add an object to `services.json`; no code changes are needed.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| "curl.exe was not found" | Use Windows 10 1803+ or Windows 11, or check `C:\Windows\System32\curl.exe` |
| All services are `UNREACHABLE` | Check your VPN/proxy; if the system proxy is enabled but its client is not running, the network section warns that nothing is listening on the port |
| System proxy is active but tests use another path | The tool only passes a system proxy whose port is actually listening, or environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`) to `curl`; PAC is not supported and a warning is shown |
| Tests are slow/incomplete with a VPN | Some VPNs cut many concurrent connections; the tool automatically retries sequentially. Try `-TimeoutSec`, `-NoSpeed`, or `-NoDnsLeak` |
| Repair steps say "Administrator required" | Run `NetCheck.bat` as administrator (right-click → Run as administrator) |
| Garbled text in reports | `.txt` and `.ps1` files are saved as UTF-8; open them with a UTF-8 capable editor. `NetCheck.bat` sets `chcp 65001` itself |
| Execution policy error | `NetCheck.bat` already runs with `-ExecutionPolicy Bypass`; if you run the `.ps1` directly, use `powershell -ExecutionPolicy Bypass -File .\NetCheck.ps1` |

---

## Folder structure

```
NetCheck\
├─ NetCheck.bat      Launcher (uses pwsh when available, otherwise Windows PowerShell 5.1)
├─ NetCheck.ps1      Core script (compatible with PowerShell 5.1 and 7+)
├─ services.json     Service probe definitions (editable)
├─ README.md         This guide
└─ logs\             Reports and backups (created on first run)
```

## Notes

- The tool sends no data to any server of its own; all requests go directly from your machine to public servers (AI services, Cloudflare, IP detection services and bash.ws).
- Your egress IP and location are stored in reports; share them carefully.
- Tests depend on rate limits and Cloudflare challenges; a `403` with challenge markers means "reachable but needs a browser", not necessarily "blocked".
- Temporary files are created under `%TEMP%\NetCheck-*` and removed when the run finishes.
