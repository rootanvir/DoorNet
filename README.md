# DoorNet

A Windows network activity monitor: live throughput, per-application usage and totals,
the machine's real connection list, light/dark themes, and one-click internet blocking
per application.

**Status: milestone 3 + firewall.** The app builds, runs unprivileged, and shows real OS
data. On launch it asks for elevation once (UAC) because per-application byte usage and
firewall control need administrator rights; cancelling keeps the limited view with an
**Enable per-app meters** button in the applications card.

![DoorNet running](docs/screenshot.png)

The header carries **Monitor** (live dashboard), **Scanner** (network discovery), **Traffic** (socket and flow inspector), **Alerts** (event alerts), **Rules** (website blocker) and **Settings**.

<details>
<summary>Light theme</summary>

![DoorNet light theme](docs/screenshot-light.png)

</details>

---

## Run it

Requires the **.NET 10 SDK** (this machine has it; .NET 8 works too if you retarget),
Windows 10 version 2004 (build 19041) or newer for the Bluetooth LE and location APIs,
the Microsoft Edge WebView2 Runtime for the nearby OpenStreetMap (included with current
Windows 10/11 builds), and **Npcap** for the packet inspector (Wireshark installs it; the
inspector also needs administrator rights).

```powershell
cd C:\Users\t4nv1r\Desktop\DoorNet
dotnet run --project src/DoorNet.App
```

Or use the launcher (builds first, then starts):

```powershell
.\run.cmd
```

The app relaunches itself through UAC on startup so per-app meters and firewall control work
immediately; dismissing the prompt keeps the unprivileged view. Disable that with
`"AutoElevate": false` in `%LocalAppData%\DoorNet\settings.json`.

Manual equivalent:

```powershell
dotnet build DoorNet.slnx
.\src\DoorNet.App\bin\Debug\net10.0-windows10.0.19041.0\DoorNet.App.exe
```

Close the app before rebuilding — it holds `bin\` DLLs while running.

## Test it

```powershell
dotnet test
```

193 unit tests cover the sampling maths, counter-reset handling, ring buffer, axis scaling,
byte formatting, per-app aggregation, traffic-only rows, loopback filtering, session
totals, firewall rule naming, LAN device classification, MAC vendors, port-spec parsing,
the TCP port scanner, Wi-Fi output parsing, Bluetooth address/vendor/device-type
classification and UPnP/SSDP response parsing.

---

## What v1 actually does

| Panel | Source | Elevation |
|---|---|---|
| Download / upload rate | `NetworkInterface.GetIPStatistics()` on the default-route adapter | none |
| Session data total | Integral of the above, reset on demand | none |
| 90 s throughput chart | In-memory ring buffer, custom-drawn WPF control | none |
| Top applications | `GetExtendedTcpTable` / `GetExtendedUdpTable` grouped by owning PID | none |
| Per-app byte rates | Kernel ETW, `Microsoft-Windows-Kernel-Network` (`NetworkTCPIP`) | **admin** |
| Per-app data totals | Accumulated per `(pid, image)` for the session, shown beside each rate | **admin** |
| Remote server map | `ip-api.com` geolocation of public remote IPs, cached 30 days; hovering the local marker shows the public IP and LAN address | internet |
| Live connections | Same tables (IPv4 + IPv6, TCP + UDP) | none |
| Readable packet inspector | Npcap + SharpPcap/PacketDotNet | **admin** | DNS, TLS SNI, plain HTTP headers/bodies; HTTPS payloads stay encrypted |
| Local network scan | ICMP sweep, ARP cache + SendARP, reverse DNS / NetBIOS, 17-port probe | none |
| Targeted port scan | TCP connect to one host over presets, lists or ranges | none |
| Website blocker | StevenBlack/hosts category lists (ads/malware, adult, gambling, fake news, social) in the Windows hosts file | **admin** |
| Wi-Fi scan | `netsh wlan show networks mode=bssid` | none |
| Bluetooth scan | Windows Runtime `BluetoothLEAdvertisementWatcher`, GATT appearance + company IDs | none |
| UPnP discovery | SSDP `M-SEARCH`, then each device's description XML | none |
| Location | Windows Runtime `Geolocator`, then city-level IP geolocation | location permission |
| Weather / air / elevation | Open-Meteo current weather, 3-day forecast, air quality and elevation APIs | internet |
| Sun and moon | Local NOAA sunrise/sunset calculation + local moon phase | none |
| Aircraft scan | adsb.lol point API, OpenSky Network fallback | internet |
| Nearby places | Photon reverse search (OSM tags), with Overpass fallback | internet |
| Address lookup | OpenStreetMap Nominatim reverse geocoding | internet |
| Nearby map | OpenStreetMap tiles in WebView2 | internet |
| Saved places / geofence | Local JSON in `%LocalAppData%\DoorNet\location.json` | none |

The **Scanner** tab is split into sections - **Devices**, **Port scan**, **Wi-Fi**,
**Bluetooth**, **GPS**, **Aircraft**, **Saved** and **UPnP**. A status row above the section
pills shows whether Wi-Fi, Bluetooth and GPS are on, off or denied. Devices sweeps
the subnet of the active adapter and lists every host it can prove
exists: type, name, IP, MAC, system guess, vendor, open ports, latency and whether it is
answering right now. Names come from reverse DNS, NetBIOS and multicast DNS, MACs from the ARP
cache plus a targeted `SendARP` retry, and the type/system is inferred from the vendor prefix
and the ports that answered. Prefixes missing from the offline OUI table are looked up on
api.macvendors.com (only the six hex digits are sent, answers cached for 90 days); randomised
MACs are skipped because they have no registered vendor. Above the table, a local card
summarises this machine: Wi-Fi SSID and signal, router and DNS, public IP with ISP and city,
host name, OS build and MAC.

**Port scan** targets one host. Enter a name or IP (it starts on the router), or use the
magnifier beside any device in the Devices table to send that address across. Pick the
`common`, `web` or `remote` preset, or type a list/range (`22,80,443`, `1-1024`,
`8000-8100`). DoorNet opens a TCP connection to each port, 128 at a time with an 800 ms
timeout, and lists the open ones with their service name and connect latency; closed and
filtered ports are counted rather than listed. A large range runs in the background and can
be stopped mid-scan.

**Wi-Fi** lists every visible BSSID (so mesh and multi-band networks appear once per radio)
with signal, channel and band, security, radio type and whether it is the connected one.
It reads the adapter's scan results through `netsh`; Windows may hide SSID names until
location permission is granted.

**Bluetooth** opens a Windows Runtime Bluetooth LE watcher for eight seconds and lists the
advertisers it hears: name, vendor, device type, address (public or randomised), RSSI,
advertisement type, connectability and advertised services. Vendor comes from the OUI table,
the Bluetooth SIG company identifier in the advertisement, or api.macvendors.com for public
addresses; device type comes from GATT appearance, advertised service UUIDs and the local name.
It is a live BLE scan, so classic-only devices are not included.

**GPS** asks the Windows location service for a fix first, then falls back to city-level
public-IP geolocation. It shows every free field the fix carries: latitude/longitude,
accuracy, altitude, speed, heading, source, timestamp, reverse-geocoded address, city and
network, plus a compass dial with the current speed. A **world preview** map places the fix on
the globe, while the larger **Near me** OpenStreetMap shows the position and nearby places
within 2 km — food, shops, health, transport (including airports), services, hotels, parks and
more — with distance, bearing and a one-click route. Nearby data comes from Photon's free
reverse search (Nominatim/OpenStreetMap data), with Overpass as a fallback; only the
coordinates are sent when you press **Find location**.

The same fix loads free environmental context from Open-Meteo: current weather, feels-like,
humidity, wind, rain, a 3-day high/low forecast, US air quality with PM2.5/PM10/ozone,
elevation and timezone/UTC offset. Sunrise, sunset, day length and moon phase are calculated
locally with a NOAA solar algorithm, so they still work without internet. Action buttons copy
the coordinates, open Google Maps or OpenStreetMap, save the place, or set a geofence. The local
map needs the Microsoft Edge WebView2 Runtime, which ships with current Windows 10/11 builds.

**Aircraft** scans free ADS-B data around the last GPS fix — adsb.lol first, OpenSky Network as
a fallback — and lists nearby planes, helicopters and other broadcasting vehicles with
callsign, type, category, altitude, ground speed, heading, distance and squawk. A map shows
their positions around you; the search radius is 150 nautical miles.

**Saved** keeps favourite places and a geofence in `%LocalAppData%\DoorNet\location.json`.
Save the current fix with an optional name, open a saved place in Google Maps, or remove it.
Set a radius around the current fix and DoorNet checks every real GPS fix; leaving the radius
plays a short alert sound and adds a timestamped event to the geofence alert list. The geofence
and saved places persist across restarts.

**UPnP** sends an SSDP `M-SEARCH` to `239.255.255.250:1900`, collects the replies and fetches
each device's description XML for its friendly name, manufacturer, model and type. It finds
routers, TVs, consoles, printers and media servers; networks that block multicast will return
nothing.

## Traffic inspector

The **Traffic** tab has two sections: **Sockets** is the existing live socket/URL view, and
**Inspector** is a readable Wireshark-style flow view built on the installed Npcap driver.

The inspector assembles packets into one row per flow and shows the process, protocol, host or
TLS SNI, HTTP method/path, **REQUEST** and **RECEIVED** previews, status, bytes, duration and
packet count. Selecting a flow opens a detail pane with request/response headers and bodies.
For form and JSON posts, **SENT FIELDS (DECODED)** lists the actual field names and values —
username/password first, ASP.NET `__VIEWSTATE`/`__EVENTVALIDATION` collapsed as hidden — so
credentials are visible even when they sit at the end of a long encoded body. Plain HTTP is
decoded, including JSON, form data and gzip/deflate response bodies. DNS shows the query name and
A/AAAA/CNAME answers; TLS shows the server name and marks the payload as encrypted. Filters cover
HTTP, HTTPS, DNS, TLS, QUIC, TCP and UDP, plus free-text process/host/path search.

While the HTTPS proxy is running, the inspector hides the proxy's own loopback and outbound
packet copies, so each request appears once with the decoded request/response body instead of
three near-duplicate rows.

It captures the active adapter **and** Npcap Loopback plus VMware/Hyper-V virtual adapters, so
localhost login forms (DVWA, vulnerable apps, Docker/WSL port mappings) are visible instead of
being missed on Wi-Fi only. Local loopback direction is inferred from listening ports so POST
requests and responses stay correctly ordered.

**Start HTTPS capture** starts an optional local interception proxy. It installs a DoorNet root
certificate in the current user's trust store, sets the Windows system proxy, and enables
`security.enterprise_roots.enabled` in every detected Firefox-family profile — Firefox,
LibreWolf, Waterfox, Zen, Floorp and Mullvad Browser — so they trust the same certificate
instead of showing a security warning. Chrome, Edge, Brave, Opera and Vivaldi use the Windows
certificate store automatically. That lets the inspector show decrypted HTTPS headers and
bodies for browsers/apps that honor the system proxy and do not pin certificates. If a browser
was already open when capture started, restart it once so it imports the certificate.

**Settings → HTTPS interception & browser trust** manages the same certificate without starting
capture: install it, remove it, configure browser profiles, or open the Windows certificate
manager. **Keep certificate after stop** leaves the root trusted between sessions, which avoids
a browser restart when capture is turned back on; when off (the default), stopping capture
removes the certificate. The Settings tab also shows administrator, Npcap, system-proxy and
certificate readiness. Apps with their own proxy, certificate pinning, QUIC or DNS-over-HTTPS
can still bypass interception; Tor Browser is not supported. HTTPS payloads are shown as-is; treat them as sensitive
because they can contain credentials or tokens. Captured data stays in memory and is not
written to disk.

![DoorNet scanner](docs/screenshot-scanner.png)

Three deliberate correctness decisions:

1. **One adapter, not forty.** Windows exposes counters per adapter and virtual adapters
   (Hyper-V `vEthernet`, WSL, VMware host-only) mirror traffic that also crosses the
   physical NIC. Summing everything double-counts, so DoorNet follows the single adapter
   that owns a default gateway and has moved the most bytes.
2. **No fake per-app numbers.** Windows has no unprivileged per-process byte counters.
   Unelevated, the app shows a reason instead of inventing a value; **Enable per-app
   meters** relaunches it for the kernel ETW session.
3. **Never hijack the kernel logger.** `NT Kernel Logger` is one system-wide session.
   If Process Monitor, GlassWire or WPR already owns it, DoorNet reports that rather than
   stopping their session (it creates with `NoRestartOnCreate`).
4. **Loopback is not network usage.** ETW reports `127.0.0.1` transfers as kernel network
   events, but they never touch a NIC and adapter counters exclude them. Both views exclude
   them, so a localhost-heavy app (Updaters, torrent clients, RPC) cannot inflate the
   per-app column above the real adapter throughput.

Verified end-to-end with a throttled 100 MB download: `curl.exe` appears in Top applications
with its live rate, and the per-app number tracks adapter throughput once the 1 s EMA settles.

## Blocking an application

Every application row has **two status pills** — `IN CONNECTIONS` and `OUT CONNECTIONS` —
showing **Allowed** (green with a check) or **Blocked** (red). **In is the download
direction, Out is the upload direction.** Click a pill to toggle that direction for that
executable. Rules are grouped `DoorNet` in Windows Defender Firewall and the per-direction
state persists in `%LocalAppData%\DoorNet\firewall.json`.

Windows Firewall is stateful, so blocking **Out** also stops new downloads (the request can
never leave), while blocking **In** stops unsolicited incoming traffic — downloads the app
initiated still return. Allow both directions to restore an app completely.

The **disc switch** beside the theme button (header, top right) carries the **master switch** -
green when armed, red when suspended:

- **ON** arms every DoorNet rule; individual blocks take effect immediately.
- **OFF** leaves the rules defined but *disabled* (`Enabled: No`), so all apps can connect
  again without losing your block list. Per-app changes are refused while it is off.

The master switch does **not** block anything by itself — it only arms the per-app rules.
An upload you still see while `Firewall ON` usually means traffic from a *different*
process (browser helper exes, `svchost`-hosted services) or an already-established flow.

Why rules instead of a driver: GlassWire ships its own WFP driver (`gwdrv.sys`) to enforce
its firewall. DoorNet deliberately does not — an OS rule needs no kernel component, survives
reboots, is visible in Windows Firewall, and can be removed even if DoorNet is uninstalled.
The trade-offs are honest:

- **Requires elevation** — creating rules needs administrator rights. Right-clicking while
  unelevated offers to restart elevated.
- **Per executable** — blocking `app.exe` does not block another binary; apps with a
  separate network helper exe need that one blocked too.
- **Only efficient while Windows Firewall is enforcing.** If another tool disables Windows
  Firewall, the rule is inert. (GlassWire's own firewall mode does that.)
- **Protected processes** (`lsass`, PPL/EDR) have no readable path, so DoorNet disables the
  menu action instead of guessing.

Verified on this machine: blocking `curl.exe` made connections fail (`curl` exit 7) with
the rule present; allowing it removed the rule and restored connectivity.

## Alerts

The **Alerts** tab shows one newest-first event list and no live traffic list; first-access and blocked-site events share the same card.

**New apps that went online** raises one alert the first time an executable ever reaches a
public address (loopback, LAN and Windows plumbing such as svchost are skipped). When a
VirusTotal key is configured, DoorNet hashes the executable, looks up the file, and shows the
verdict on the alert - clean, unknown, checking, or "N/M engines flagged". Malicious verdicts
sort to the top. **Allow** stops future alerts; **Dismiss** hides it. Seen apps are remembered
in %LocalAppData%\DoorNet\settings.json, so the alert really happens once.

**Blocked site attempts** appears when a browser tries a domain currently in the website
blocker hosts list. It records the host, URL, process and time once per host. It does not
depend on packet capture; it reads the browser's address bar.

## Security monitors

**Settings -> Security monitors** runs one background monitor service and feeds events into the
same Alerts list. It watches system driver files and the hosts file, new LAN devices, proxy and
DNS server changes, ARP gateway/duplicate MACs, RDP listeners/connections, DoorNet firewall
rules, Wi-Fi SSIDs advertised with mixed open/secured security, suspicious browser hosts, and a
"while you were away" digest. App executables also get version and publisher information on
their first-access alert. A remote/cloud relay is not configured because it needs a server
endpoint.
## Blocking websites

The **Rules** tab is a single system-wide switch with one checkbox per category:
ads/trackers/malware, adult content, gambling, fake news and social media. Turning it on
downloads the selected free [StevenBlack/hosts](https://github.com/StevenBlack/hosts) lists,
unions their domains, writes one clearly marked section into the Windows hosts file, and
flushes the DNS cache. Turning it off removes that section and leaves the rest of the hosts
file untouched. Changing a category while the blocker is on re-applies it; unchecking every
category turns the blocker off.

Each list is cached under `%LocalAppData%\DoorNet\blocklist-<category>.hosts`. Turning the
blocker on and switching categories reuse that cache, so they finish in well under a second;
only **Update list** downloads again, and a failed download falls back to the cached copy
instead of leaving you unprotected. The section header records the domain count and the active
categories, which is how the app restores the checkboxes after a restart.

When a normal site breaks with the blocker on, add its domain under **Allowed sites**. That
domain and all of its subdomains are then left out of the hosts file — on this apply and on
every future update. Nothing is exempted implicitly; only what you list.

It needs **administrator rights** because Windows Firewall cannot filter by domain and the
hosts file lives under `C:\Windows\System32\drivers\etc`. The app shows the domain count, last
update time and a source link. The honest limitations are the same as any hosts blocker:
browsers using DNS-over-HTTPS, a VPN, or their own resolver can bypass it, and some sites use
many domains or direct IPs. Bigger selections mean a bigger hosts file, and Windows re-parses
it whenever it changes, so start with the categories you actually need.

## Architecture

```
src/
  DoorNet.Core/      models, interfaces, sampler, aggregation, formatting  (net10.0, no Windows APIs)
  DoorNet.Capture/   iphlpapi P/Invoke, adapter counters, WinRT BLE/location  (net10.0-windows10.0.19041.0)
  DoorNet.App/       WPF shell, view-models, custom chart, WebView2 map       (net10.0-windows10.0.19041.0)
tests/
  DoorNet.Core.Tests/
```

The UI only talks to interfaces in `DoorNet.Core`, so the future ETW collector can be
swapped in behind `IPerAppUsageSource` without touching the views. Full design notes,
milestones, elevation model, packaging and risk list: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Roadmap

| # | Milestone | State |
|---|---|---|
| 1 | Live throughput + connection inventory | **done** |
| 2 | SQLite history, 24 h charts | next |
| 3 | Elevated ETW per-app byte usage (`Microsoft-Windows-Kernel-Network`) | **in-process done**, service pending |
| 3b | Per-app internet blocking (Windows Firewall rules) | **done**, requires elevation |
| 4 | Tray icon, start with Windows, new-connection alerts | planned |
| 5 | Signed installer + auto-update | planned |

## Notes

- **Map:** the equirectangular world outline is Natural Earth 110m land data (public domain),
  bundled as `Assets/world-land.geojson` and drawn as vector geometry. Remote endpoints are
  geolocated with `ip-api.com` (free, no key), one lookup every 1.4 s, cached for 30 days in
  `%LocalAppData%\DoorNet\geo-cache.json`. Private, loopback, link-local and reserved
  addresses are filtered client-side and never leave the machine; only public remote IPs are
  sent to the service.
- **Themes:** the header's sun/moon button switches light/dark instantly (it stays visible on every tab) and the choice is
  saved to `%LocalAppData%\DoorNet\settings.json`. All UI colours are semantic brushes in
  `Styles/Palette.*.xaml`; the window repaints in place without a restart.
- **Windows 10 title bar:** `DWMWA_CAPTION_COLOR` is Windows 11-only, and Windows 10 ignores
  the immersive flag when the system is in dark mode, so the *native* title bar keeps
  following the system theme. The app content itself themes fully.
- `reverse.eng/` contains a GlassWire installer and a Ghidra export of its **NSIS installer
  stub**. It is reference material only: DoorNet shares no code, assets or branding with
  GlassWire, and its UI is an original design.
- This is a monitoring and blocking tool. It reads the connection table and adapter
  counters and adds/removes firewall rules; it does not inspect packet contents.
