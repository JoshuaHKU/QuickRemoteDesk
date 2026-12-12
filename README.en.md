[中文](README.md)

# QuickRemoteDesk

Self-hosted remote desktop for Windows / macOS. The client is **QRDesk**; the server side consists of **QRDeskServer** (signaling) and **QRDeskRelay** (relay), plus the command-line tool **QRDesk-utils**.

QuickRemoteDesk is a modified version of the open-source [RustDesk](https://github.com/rustdesk/rustdesk) and its server [rustdesk-server](https://github.com/rustdesk/rustdesk-server), released under **AGPL-3.0**. It does not include any built-in public server: you must deploy your own server before using it.

## Main differences from upstream

| Area | QuickRemoteDesk |
|---|---|
| Server | No built-in public server; on first launch a wizard asks for the domain and Key and tests connectivity item by item |
| Accounts | The server has its own account and device API (HTTPS); devices of the same account connect to each other without a password (on a one-time proof bound to the device plus a device signature), an account's devices appear automatically in "My devices", and their names are shown under Recent / Favorites / LAN too; an optional local "app password" is asked for when the app opens |
| UI | Left-hand navigation (Home / My devices / Recent / Favorites / LAN); device cards and list; the settings page is organized by purpose into General, This device, Remote control, Network, Account & security, Updates, About |
| Sessions | Four toolbar menus (Display / Quality / Input / Session); quality badge and stats bar (latency, frame rate, bitrate, codec, transmitted resolution, path, encode/decode time); shows the reason for downgrading when bandwidth is insufficient (reported by the controlled side); a session starts on the fastest path to connect, then looks for a better one in the background (for example a direct path on the same LAN or VPN) and moves to it mid-session without interruption, moving back if it gets worse; after the local network changes (Wi-Fi switch, VPN down) sessions resume or reconnect by themselves; with several devices of your account open at once, the clipboard can be shared between them |
| Controlled-side prompt window | Cannot be closed (also shown for same-account connections), can be collapsed into a small edge-docked strip or minimized, and gets out of the way after authorization (minimized to the Dock on macOS); shows the remote account, device name, authentication method and the input types "in use"; the privacy screen can be turned on right away from the controlled side; list of multiple connections |
| Network | Hole punching, direct IPv6 (when both sides have public IPv6, even if IPv4 needs a relay), private-network (VPN) candidates, relay over TCP and UDP (KCP, optional FEC); remembers the route chosen for each peer; no third-party STUN servers |
| macOS | Virtual display (as a secondary screen), ScreenCaptureKit capture, VideoToolbox zero-copy encoding, FileVault authenticated restart, remote log-out |
| Operations | Access records and alert notifications, Wake-on-LAN (sent by this computer when it is on the same subnet, otherwise by an online device on that subnet chosen by the server), signed release distribution with staged channels (channel and signing time are part of the signed manifest; promotion means signing again), encrypted backups, web admin console (viewing, plus common account, device, release and alert actions), one-shot install script |

## Supported platforms

| Platform | Status |
|---|---|
| Windows 10/11 x64 | Supported, tested |
| macOS 12.3+ (Apple Silicon) | Supported, tested; Intel Macs not tested |
| Linux, Android, iOS | **Not supported**. The upstream code is still in the repository, but whether it compiles or works has not been verified; the features added by this project (My devices, the prompt window, virtual display, release distribution, etc.) have not been implemented for these platforms. You are welcome to try on your own, but please do not file issues based on that |
| Server | Linux x86_64 + systemd (tested on Ubuntu 22.04/24.04) |

## Layout

| Path | Contents |
|---|---|
| `client/` | Client (Rust + Flutter) |
| `server/` | Server (Rust): QRDeskServer, QRDeskRelay, QRDesk-utils, plus systemd units and the install script `install.sh` |
| `release-tools/` | Release signing tool `qrd-sign.py` (for automatic updates) |
| `docs/` | Documentation, see the table below |

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.en.md](docs/architecture.en.md) | Detailed design: components, ports, protocol extensions, account and device API, release distribution, admin console, security model |
| [docs/install-server.en.md](docs/install-server.en.md) | Server installation: building, directories and accounts, TLS certificates, systemd, firewall |
| [docs/install-client.en.md](docs/install-client.en.md) | Client installation: Windows, macOS, first-run wizard, installers with a preset server |
| [docs/operations.en.md](docs/operations.en.md) | Operations: accounts, devices, access records, alerts, release distribution, backup and restore, upgrades, version compatibility, logs and troubleshooting |
| [docs/build.en.md](docs/build.en.md) | Building the client and server from source |
| [server/docs/environment-variables.md](server/docs/environment-variables.md) | All server configuration options and environment variables |

## License

This project is released under the [GNU AGPL-3.0](client/LICENCE). RustDesk's copyright belongs to its authors; the modifications in this repository are likewise provided under AGPL-3.0. If you modify it and offer it as a service to others, you must provide the corresponding source code to your users as required by the AGPL.

"RustDesk" is the name of its owner. QuickRemoteDesk is not affiliated with the official RustDesk project.
