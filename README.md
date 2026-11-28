# Latch 1.5.0

Windows desktop VPN and proxy client. Download the portable executable or installer from [GitHub Releases](https://github.com/spinning-ages/LatchClient/releases).

This repository contains source code only. The third-party runtime engines are not tracked in git; see [BUILD.md](BUILD.md) for the expected layout and build steps.

## Connection modes

- **System proxy** configures the Windows user proxy after an HTTPS request through the selected server succeeds. Only proxy-aware applications use this mode.
- **Full TUN** uses sing-box and Wintun for IPv4, IPv6 and DNS. Requires administrator rights. UDP support depends on the remote protocol; an HTTP proxy cannot carry arbitrary UDP.
- **Local proxy only** exposes HTTP and SOCKS on 127.0.0.1 without changing the Windows proxy or routes.
- WireGuard/OpenVPN configurations use their native VPN engines and the routes defined in their configurations.

Latch checks for conflicting VPN routes or an existing system proxy before connecting. Disconnect NekoBox or another active VPN before switching system traffic to Latch. It never stops another client's tunnel automatically.

Proxy-profile startup first opens a loopback-only proxy and verifies an HTTPS request. Full TUN then checks HTTPS over the actual Windows routing path. An error rolls back the connection rather than reporting success based only on a running process.

## Startup and reconnection

Settings independently control Windows sign-in startup, starting in the tray, automatic connection to a chosen profile, close-to-tray behavior, retry delay and retry limit. Retry delays increase up to 60 seconds; manual Disconnect cancels pending retries.

Keep the portable EXE in a permanent location before enabling Windows startup. GUI autoconnection to Full TUN still needs administrator rights; the optional Windows service provides a separate boot-time connection without an interactive elevation prompt.

## Optional Windows service

1. Restart Latch as administrator using the banner.
2. Install the service in Settings. Installation alone does not establish a connection.
3. Select Full TUN and enable Run TUN as a Windows service.
4. Connect a proxy profile successfully. This creates the protected service configuration.
5. Optionally enable Start service with Windows and Keep service running after Quit.

The service is a real Windows service (`LatchTunnel`), managed by WinSW. Its executable and configuration live in `%ProgramData%/Latch/Service`, restricted to SYSTEM and Administrators. It is installed with manual startup. Automatic startup is only enabled explicitly after a configuration exists. Service restart uses Windows recovery settings; GUI retries apply to ordinary process connections. Domain-name servers are resolved using a direct bootstrap DoH resolver at service startup. General application DNS uses DoH through the proxy.

Disconnect stops the service connection. Remove stops and unregisters the service and deletes the saved credentials/configuration. Binaries may remain for a later installation. Managing the service requires elevation. Closing the GUI keeps a service connection only when the corresponding setting is enabled.

## Certificate pin compatibility

Imported `pcs` / `pinnedPeerCertSha256` values are validated as SHA-256 certificate fingerprints. Before connecting, Latch retrieves the certificate and verifies the exact fingerprint. It derives an SPKI pin from this authenticated certificate for sing-box 1.14, which supports public-key pinning. TLS is then authenticated against that key, including for legacy self-signed certificates without SANs. It does not enable unrestricted insecure TLS for pinned profiles. A saved service configuration retains the verified public-key pin; reconnect through the GUI to re-check the original full-certificate fingerprint or update credentials.

## Performance and recovery

No per-request access logs are generated. Error logs are bounded, written asynchronously in batches, and rotated at 2 MB. The UI batches at most 300 displayed log records. Ordinary engines have a pipe-based crash watchdog: if the UI dies, only its matching engine process is stopped and its owned proxy settings are restored. Intentional service connections are independent of the UI.

Network include/exclude rules work with every proxy protocol in Full TUN, System proxy and Local proxy modes. Proxy modes affect only traffic received by Latch. Domain destinations are resolved before matching IPv4 rules using the [sing-box resolve action](https://sing-box.sagernet.org/configuration/route/rule_action/#resolve). Native WireGuard supports include/exclude rules; native OpenVPN supports exclusions. Advanced mode adds ordered domain, IPv4/IPv6 network, process name/path, port/range, TCP/UDP and private-network rules with proxy/direct/block actions and a default action. Process rules require Full TUN; native VPN profiles support basic modes only. A separate kill switch is not implemented. Traffic can return to the normal connection when an engine stops.

Dashboard measures HTTPS HEAD request latency through current routing every 30 seconds and on manual refresh. The displayed request RTT starts after TLS setup; the tooltip also reports total time including setup. It is not ICMP RTT. Rules apply to the check destination. Checks coalesce and stop on disconnect; failed checks do not disconnect the VPN. Help covers modes, routing, startup, services and troubleshooting.

## Development

```sh
npm install
npm start
npm test
npm run build
```

Official builds bundle all required runtime binaries. They are not tracked in this repository; see [BUILD.md](BUILD.md). OpenVPN profiles should use embedded certificates/keys; interactive credentials and external relative file references are not managed by the import form.

## Verification performed

- Unit and real-engine tests for mode configuration, pin validation, failed-server rollback, cancellation, logging pressure, retry behavior, self-proxy loops and crash cleanup.
- Generated configurations checked by the bundled sing-box executable for eight proxy protocols in three modes.
- Electron UI/IPC tests with an isolated profile store, including saved preferences and rejection of TUN without elevation.
- Both light and dark interface previews rendered in Electron.
- A saved Trojan profile passed a real HTTPS request in local-only mode after its certificate pin was fixed. This test did not change the system proxy or routes.

Live system-wide TUN routing and Windows service installation require an isolated elevated test environment and are not covered by the automated test suite. These are explicit verification limits, not a claim that every connection scenario was tested.

## 1.3.2 connection checks

Full TUN captures the upstream interface before adding routes and uses it as the explicit default interface. DNS port 53 is handled before payload inspection. Payload inspection is only enabled when advanced domain rules need it, with a 100 ms limit. This avoids inspecting unrelated game traffic. Installed service binaries can be refreshed with Update service while disconnected.

The isolated proxy stability check completed 30 successful requests over three connection cycles with zero engine exits. It does not validate live Windows TUN routing or game latency. HTTPS RTT separates response time from total setup time.

## Windows TUN compatibility

The default uses gVisor, MTU 1400 and IPv4 DNS. IPv6 is captured and rejected promptly unless Carry IPv6 is enabled, so it cannot bypass the VPN. Network stack, MTU and IPv6 support are configurable while disconnected. DNS cache is refreshed when the tunnel starts and stops.

While the GUI manages an ordinary TUN connection with basic routing, HTTPS health checks follow the Windows routing path every 10 seconds. After two failed rounds against both the configured URL and a fallback endpoint, the GUI stops the tunnel and reports an error. Advanced routing and reattached services are excluded from automatic rollback because their rules may intentionally block test endpoints. This is a connectivity recovery measure, not a kill switch.

## Subscriptions

Profiles → Add subscription imports V2Ray/v2rayN link lists (plain text or Base64). Supported links use the same protocol/transport validation as manual imports. Clash YAML and sing-box outbound JSON feeds are not supported. Subscriptions can refresh manually or every 4/12/24 hours while the app runs. The UI groups servers and shows provider quota/expiry headers when supplied. Failed updates retain previous servers. An active server removed by its provider is retained until a later refresh while it is disconnected. Subscription URLs and raw credentials stay local; displayed subscription metadata omits the URL token.

## Traffic display

Download and Upload show rates derived from engine byte totals once per second; hover for session totals. All sing-box proxy protocols use an authenticated loopback-only API. Totals include direct traffic handled by the engine and connection checks. Reopening a Windows service restores statistics when its protected session metadata is readable (administrator). Old service sessions need reconnecting once. Native OpenVPN still does not report byte counters.

## Installer and uninstall

`Latch-Setup-1.5.0.exe` is an assisted NSIS installer with directory selection and Windows uninstall registration. `Latch-1.5.0-Windows-Portable.exe` is portable. Uninstall removes the installed application and its matching autostart entry, while preserving profiles, subscriptions and preferences in `%APPDATA%/latch/latch/`. If the optional Windows service is installed, explicit uninstall requests administrator access to stop/remove it and remove its service files. Upgrades preserve the service.

## Profile editing and sharing

Profiles → Edit changes a profile name and raw configuration. Valid input is parsed before replacing the existing file; active manual profiles must be disconnected first. Subscription edits create manual copies. The action menu exports to `.conf`, `.ovpn` or share-link `.txt`, copies to clipboard, duplicates or deletes. Open config folder opens `%APPDATA%/latch/latch/profiles/`. Configuration files contain credentials and are not part of either distributable.
