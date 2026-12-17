[中文](architecture.md)

# QuickRemoteDesk detailed design

This document describes the actual implementation of QuickRemoteDesk 1.0: components and processes, ports, connection setup, protocol extensions, the account and device API, release distribution, the web admin console, the security model and version compatibility. For the complete list of configuration options see [server/docs/environment-variables.md](../server/docs/environment-variables.md).

## 1. Components

| Component | Language | Role |
|---|---|---|
| QRDesk (client) | Rust core + Flutter UI | The same program is both the controlling and the controlled side |
| QRDeskServer | Rust | Signaling (ID registration, hole punching, relay scheduling) + account and device API (HTTP/HTTPS) + web admin console + relay list and relay choice + DDNS |
| QRDeskRelay | Rust | Relay: TCP, WebSocket, UDP (KCP); can report to its main server (section 3.2) |
| QRDesk-utils | Rust | Local administration commands on the server: accounts, tokens, access records, releases, backups, relay list, DDNS, console whitelist, self-check |

The only main languages are Rust and Dart. Platform glue (Objective-C, C++, Swift, Kotlin) only gets bug fixes, no new features. Scripts are written in Python. The web admin console is static pages plus vanilla JS compiled into the server binary, with no front-end build step.

### 1.1 Client processes

| Process | Arguments | Role |
|---|---|---|
| Main window | none | UI: navigation, devices, settings; session windows are also spawned from it |
| Service | `--service` (Windows service / macOS root LaunchDaemon / Linux systemd service `qrdesk`) | Supervises the controlled process; performs operations that need elevated privileges, such as installing updates, log-out and authenticated restart |
| Controlled process | `--server` | Captures the screen and injects input in the user session; on Windows it is launched by the service as SYSTEM, on macOS by a LaunchAgent, on Linux by the service as the user of the current session (it follows session changes); restarted automatically after a crash |
| Prompt window | `--cm` | The controlled side's connection manager window: shows who is connected, permission toggles, disconnect; cannot be closed while connected, can be collapsed or minimized |
| Tray | `--tray` | Tray icon and menu |

Processes communicate via local IPC (Unix sockets / Windows named pipes). The controlled process merges each connection's input activity into at most one message per connection per second and sends it to the prompt window (`Data::QrdInputActivity`), locally only.

### 1.2 Local configuration

- macOS: `~/Library/Preferences/com.quickremotedesk.QRDesk/`; Windows: `%APPDATA%\QRDesk\config\`. On Windows the service and the controlled process run as SYSTEM; their configuration and logs are under `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\`. Linux: `~/.config/qrdesk/`, the service's in `/root/.config/qrdesk/`.
- Configuration keys added by this project all start with `qrd-`; upstream key names are unchanged.
- Server-related keys: `custom-rendezvous-server` (signaling address), `key` (server public key), `relay-server`, `api-server` (derived from the signaling address when empty).
- Options for path selection and sessions: `enable-ipv6-punch` (Enable IPv6 P2P connection), `enable-udp-punch` (Enable UDP hole punching), `qrd-path-prefer` (Connection path: empty = automatic, `private`, `relay`), `qrd-path-migrate` (find a better path and switch during a session; on by default, `N` turns it off; section 3.3), `qrd-clipboard-relay` (share the clipboard only between remote devices of this account), `qrd-update-channel` (the update channel this device follows, recorded automatically at the first update check; section 6). `qrd-server-p2p` is maintained by the client: it records `udp` and `ipv6` from the server's caps and decides the default of "Enable IPv6 P2P connection" while it is unset (section 3.1).
- Two separate files live in the same configuration directory: `qrd_pathmem.json` (path memory, section 3.3) and `QRDesk_applock.json` (app password, section 4.1).

## 2. Ports

The server derives the other ports from a base port `PORT` (default 21116):

| Port | Protocol | Process | Purpose |
|---|---|---|---|
| PORT-2 (21114) | TCP | QRDeskServer | Plaintext HTTP port of the account and device API, off by default (`QRD_PLAIN_API=off`; set `updates` or `full` if needed) |
| PORT-1 (21115) | TCP | QRDeskServer | NAT type detection |
| PORT (21116) | TCP + UDP | QRDeskServer | ID registration, signaling, hole punching |
| Relay port (21117) | TCP + UDP | QRDeskRelay | Relay; KCP over UDP |
| PORT+2 (21118) | TCP | QRDeskServer | WebSocket signaling |
| Relay port+2 (21119) | TCP | QRDeskRelay | WebSocket relay |
| PORT+4 (21120) | TCP | QRDeskServer | Account and device API, HTTPS; the web admin console `/admin/` is also here |

## 3. Connection setup

1. Both sides register with QRDeskServer (UDP, carrying the device public key). After the controlling side enters the remote ID it sends a `PunchHoleRequest` carrying the server Key (rejected if it does not match) and a one-time account proof (used for same-account password-free access).
2. The server determines both sides' NAT types and whether they are on the same LAN, and notifies the controlled side. Both sides try simultaneously: hole-punched direct connection (UDP/KCP or TCP), private-network candidates (direct connection to private addresses when both sides' network interfaces are on the same VPN subnet), and relay.
3. The path that completes the encrypted handshake first wins, with no extra measuring before login: a private-network candidate that connects first is used at once; when the relay is ready first, it waits up to 0.5 s for a private-network candidate and up to 1.2 s for IPv6, and uses the direct path if it arrives in time -- unless the path memory says the relay won last time for this peer on the current network, in which case the relay is used straight away. When the server says both sides are on the same LAN, the controlling side tries the peer's internal address both bound to its local source address and without a source address (letting the OS routing pick the interface), so a multi-homed machine no longer falls back to the relay because the wrong interface was chosen. Whether the choice was right is left to the in-session path search (section 3.3). Settings › Network › Advanced › Connection path offers "Automatic", "Prefer direct (private network)" and "Always relay".
4. Session content is end-to-end encrypted (session key negotiated from both sides' public keys); the relay and signaling servers only forward ciphertext. When both sides support version 2 of the encryption (`qrd_enc`), each direction has its own key derived from the session key, and the content of TCP tunnels and RDP is encrypted too. With an older peer the session is still encrypted, but both directions share one key and tunnel content is not encrypted; the tunnel window says so.
5. When the local network changes during a session (Wi-Fi switch, VPN up or down, cable pulled): if the session has a spare path it simply resumes on it (section 3.3); otherwise, once nothing has arrived from the peer for 2.5 s (6 s for a session with path migration), the controlling side reconnects at once and selects a path again, instead of waiting for the 8 s dead-peer timeout and a retry dialog. A session that is still exchanging data is left alone.

### 3.1 Direct IPv6

When both devices have public IPv6, they can connect directly over IPv6 (KCP over UDP) even if IPv4 needs a relay.

- **Finding the address**: the client does a UDP `connect` route lookup towards the server (or towards any global address if the server has no IPv6) to learn its IPv6 source address. No packet is sent and no third-party STUN server is contacted. Home and office IPv6 is almost never translated, so the source address is the public address.
- **Forwarding by the server**: the controlling side puts its address in `PunchHoleRequest.socket_addr_v6`; QRDeskServer passes it to the controlled side and passes the controlled side's address in `PunchHoleSent` / `LocalAddr` / `RelayResponse` back. Only global-unicast addresses are forwarded (2000::/3, excluding the documentation range 2001:db8::/32), so nobody can point a peer at link-local, loopback or private addresses. The server itself needs no IPv6. `QRD_IPV6_PUNCH=N` turns the forwarding off. Forced-relay and WebSocket connections carry no IPv6 address.
- **Client option**: Settings › Network › Advanced › "Enable IPv6 P2P connection". While it is not set by hand, it follows whether the server's signed caps contain `ipv6` (QRDeskServer does by default, so it is on by default); with the connection path set to "Always relay" no IPv6 socket is created. "Enable UDP hole punching" (IPv4) keeps the upstream behavior: off by default for a self-hosted server, can be turned on by hand; on the server it is controlled by `UDP_PUNCH` (on by default, `udp` in caps).
- **Path selection**: IPv6 races the relay and the private-network candidates; a relay that is ready first waits up to 1.2 s more for IPv6. Sessions over IPv6 show the path "direct (IPv6)" in Recent and in the connection panel.
- **Logs**: both sides write the outcome of the IPv6 attempt to the release log, with lines starting with `IPv6`. Controlling side: `IPv6: offering …`, `IPv6: not offered (option off | always relay | no global IPv6 address)`, `IPv6: peer answered with …`, `… used to establish IPv6 connection`; controlled side: `IPv6: controller offered …`, `IPv6: KCP connection from …`. See [operations.en.md](operations.en.md) section 10 for how to search.

### 3.2 Relay

- The TCP relay is the same as upstream.
- UDP relay: KCP on the same port number; each leg (controlling side ↔ relay, relay ↔ controlled side) does its own loss recovery and retransmission, with optional XOR FEC (decided by the client; the relay follows). When answering path probes, the relay includes the round-trip time of the other leg, from which the controlling side estimates end-to-end latency.
- The relay accepts only pairing requests carrying the correct server Key, and rate-limits new sessions per IP.
- The WebSocket relay believes `X-Real-IP` / `X-Forwarded-For` only when the TCP peer is listed in `TRUSTED_PROXIES`.
- The UDP relay listens dual-stack by default, so a relay host with IPv6 addresses only can relay over UDP too; clients use an IPv6 socket for a relay that has only IPv6 addresses.

**Relay list**: QRDeskServer merges the relays given with `-r` in the service file and those added in the console (or with `QRDesk-utils relay`; table `qrd_relay`) into one effective list. The server checks each relay's TCP every 10 s and does a KCP handshake every 60 s (is UDP usable); relays failing the check are not handed out for now (if all fail, all are), and the results are written to `qrd_relay_state` every minute. Enabled relays not known to be down are listed in the signed caps as `relays` (`id`, `name`, `addr`, `udp`); `-r` relays have negative ids. `RequestRelay` is accepted only for relays on the effective list; with an empty list nothing is restricted.

**Relay registration**: a relay whose address changes (for example dynamic IPv6 only) is listed as `auto`. The administrator creates a relay token for it in the console (64 hex digits, shown once, stored on the server as SHA-256 only) and puts it into the relay's `QRD_RELAY_REGISTER` / `QRD_RELAY_TOKEN`; every 30 s (or the interval the server answers, 10–300 s) the relay reports over HTTPS with `POST /api/qrd/relay/hb`: version, port, whether UDP is on, sessions, current Mbit/s, and the host's stable global IPv6 and public IPv4 addresses. An `auto` relay is handed out at the first routable address of its report (or else the source address), and leaves the effective list after 90 s without a report. To verify the main server's certificate the relay can trust `QRD_RELAY_CA` (a private CA) in addition to the system roots; with `QRD_RELAY_SERVER_KEY` (the server's public key) it also accepts the main server's key-bound certificate (section 5), so the registration address may be an IP address (Linux only). Unknown tokens count against the Bearer failure limit and raise alarm 2013; a disabled relay gets 403.

**Client measurement and relay choice**:
- The controlled process and the main window process each measure the relays in caps: 30 s after start, then every 10 minutes, and after this host's outbound addresses change (looked at every minute, without sending packets). Per relay: three TCP handshakes, median taken, then one KCP handshake to see whether UDP gets through; a relay with only IPv6 addresses counts as unreachable without trying when this host has no global IPv6. Results are kept in memory only.
- The controlled side reports its 4 fastest relays with the device heartbeat (`relay_rtt`), which the server keeps in memory for 30 minutes; the controlling side puts its own results into `PunchHoleRequest.qrd_relay_rtt`.
- Among relays that both ends measured, are enabled and in rotation, the server picks the one with the lowest `controlling ms + controlled ms + load penalty` (30 ms when the traffic the relay reports exceeds 80% of its recent peak; the peak is kept in memory only) and puts it into the punch answer's relay address; up to 2 more, ordered by score, go to the controlling side as `qrd_relay_alts` in `PunchHoleResponse`. The service log has a line `relay pick for <ID>: …`.
- When either end has no measurements, relays are handed out round robin; a controlled device with its own `relay-server` option set keeps using it.
- When the controlling side fails to reach the chosen relay itself (not a refusal by the server), it requests the next relay in `qrd_relay_alts`.

### 3.3 Finding a better path during a session

A session starts on whatever path connected first; the controlling side then looks for a better path in the background and, when it finds one, moves the session to it without interruption. This is enabled only when both clients support it (they exchange `qrd_path_v` at login); setting `qrd-path-migrate` to `N` on either side keeps the old behavior. The server and relay are not involved and need no upgrade. It covers remote desktop, camera and file transfer sessions; port forwarding and terminal sessions do not switch.

- **When**: 3 s after the session starts; then every 10 minutes (not periodically once on a same-subnet direct path); after a local network change; when the session's round trip gets clearly worse.
- **Candidates**: inside the encrypted session the controlling side asks the peer for its private addresses; the peer opens a short-lived listener and adds a random secret. A new connection must present the secret first, and everything on it is still encrypted with the session key, so the secret alone can neither read nor forge the session. Candidates are the peer's private IPv4 addresses; when the session is on the relay, or the local network has changed, both sides also exchange UDP endpoints and punch again (IPv4 and IPv6).
- **Measuring**: the current path is judged from the session itself (round trip, data received); a candidate first gets a burst of small packets for loss and round trip and, if it passes, a few back-to-back trains to estimate the bottleneck bandwidth. Measurement traffic is capped at 20 MB per session.
- **Choosing**: paths rank same-subnet direct, routed private network, public direct, relay. A candidate must be no worse in loss and round trip and clearly better in round trip or bandwidth; when a direct path ties with the relay, direct wins (one hop fewer, and it saves relay bandwidth). Two voluntary switches are at least 2 minutes apart; "Always relay" and "Prefer direct (private network)" are still honored.
- **Switching**: the session's encryption state does not depend on the transport, so the same key and counters carry on with no new handshake. The sender writes a switch marker as its last frame on the old path and continues on the new one; the receiver reads the new path only after the old path's marker, so message order is kept.
- **Wrong choice**: after a switch the session is watched for 15 s; if it got clearly worse it switches back and avoids that address for 24 hours.
- **Broken path**: the controlling side keeps one spare path warm, and senders keep the last few seconds of sent data. When the session path has carried nothing for 3 s, both sides exchange how far they got over the spare path, resend what is missing and carry on, without dropping the picture. Without a spare path it falls back to the automatic reconnect of step 5.
- **Path memory**: the final path of each session is remembered per "peer ID + local network fingerprint" (a hash of the local private subnets, no addresses) in `qrd_pathmem.json` for 7 days, and decides next time whether a relay that connects first is used straight away. It stays on this computer and is never uploaded.
- **Logs**: controlling-side lines start with `path:`, e.g. `path: migration on`, `path: looking for a better path`, `path: now on …`, `… switching back`, `path: resumed on …`. The connection panel shows the current path.

## 4. Protocol extensions

All extensions are optional new fields: older versions simply ignore them, existing fields keep their meaning, and the numbers of upstream fields stay consistent with upstream RustDesk. The client and the server each have a copy of the `.proto`; the signaling part (`rendezvous.proto`) is identical in both, and for the session part (`message.proto`) the client's copy is authoritative.

| Field | Direction | Purpose |
|---|---|---|
| `LoginRequest.qrd_client_display = 1001` | Controlling → controlled | Size and scale of the controlling side's main display; a macOS controlled side creates a matching virtual display from it (including "as a second screen" and its placement) |
| `LoginRequest.qrd_device_name = 1002` | Controlling → controlled | The controlling side's device name, shown in the controlled side's prompt window |
| `LoginRequest.qrd_path_v = 1003`, `PeerInfo.qrd_path_v = 1001` | Both | Version of in-session path switching (section 3.3); enabled only when both are ≥ 1 |
| `LoginRequest.qrd_same_sig = 1004` | Controlling → controlled | For same-account access: the controlling device's signature, with its device private key, over this login's challenge (section 5.3) |
| `OptionMessage.qrd_keep_resolution = 1001` | Controlling → controlled | "Keep resolution": on a slow link the controlled side lowers the frame rate instead of the capture resolution |
| `OptionMessage.qrd_view_size = 1002` | Controlling → controlled | Physical pixels the controlling window gives the display; the controlled side encodes no larger |
| `OptionMessage.qrd_agent = 1003` | Controlling → controlled | The session is being operated by an AI assistant on the controlling side (section 4.2); the controlled side shows a mark in its prompt window |
| `IdPk.qrd_enc = 1001`, `PublicKey.qrd_enc = 1001` | Both | Version of the session encryption (section 3). The controlled side's value is covered by its signature: changing or removing it makes the handshake fail |
| `MouseEvent.qrd_seq = 1000`, `Misc.qrd_input_echo = 1006` | Both | While "Session diagnostics" is open in the connection panel: measures the round trip from sending an input to its taking effect on the controlled side |
| `Misc.qrd_auth_restart = 1001`, `qrd_auth_restart_result = 1002` | Both | macOS FileVault authenticated restart (`fdesetup authrestart`); the credentials travel only inside the encrypted session and are not stored by the controlled side |
| `Misc.qrd_quality_event = 1003` | Controlled → controlling | Why the controlled side changed the stream: `kind` is `bandwidth` (link starved, `cap_kbps` is the new bitrate cap), `fps` (frame-rate step changed) or `scale` (capture resolution changed); `reason` is `down` / `up`. The controlling side shows the exact reason in its downgrade hint; without it (older controlled side) it guesses from what it sees |
| `Misc.qrd_encode_ms = 1004` | Controlled → controlling | Once per second, the time spent on the picture: waiting for capture, conversion, encoding and send queue (average and maximum), plus the capture method and whether the encoder is hardware; shown under "Session diagnostics" in the connection panel |
| `Misc.qrd_logout = 1005` | Controlling → controlled | Remote log-out (Windows `WTSLogoffSession`; on macOS the root service runs `launchctl bootout` on the current console user; on Linux the root service ends the session through `loginctl`) |
| `PeerBrief.build = 8`, `macs = 9` | Server → client | Build number and NIC MAC addresses in the device roster |
| `PeerBrief.subnets = 10`, `wakeable = 11` | Server → client | IPv4 subnets of the NICs (`a.b.c.d/prefix`), and whether the server can wake the device right now through a proxy device (section 5.5) |
| `qrd_candidates = 1001`, `qrd_candidate_secret = 1002` in `PunchHoleSent` / `PunchHoleResponse` / `RelayResponse` | Controlled → server → controlling | Private-network candidate addresses (at most 4) and their pairing secret |
| `qrd_requester_id = 21`, `qrd_requester_pk = 22` in `PunchHole` / `FetchLocalAddr`; the same fields `= 22 / 23` in `RequestRelay` | Server → controlled | For a same-account connection, the requesting device's ID and its registered public key, against which the controlled side checks `qrd_same_sig` (section 5.3); in `RequestRelay` they are always filled in by the server |
| `ListPeersResponse.account_scoped = 3` | Server → client | Whether the roster was filtered by the signed-in account (true with a valid credential); clipboard sharing uses it to know which devices are the account's |
| `PunchHoleRequest.qrd_relay_rtt = 1004` (`QrdRelayRtt{int64 id; uint32 ms}`) | Controlling side → server | The controlling side's latency to each relay, for the server's relay choice (section 3.2) |
| `PunchHoleResponse.qrd_relay_alts = 1005` | Server → controlling side | Alternate relay addresses (up to 2, ordered by score); `PunchHole` has a field of the same name, not used yet |

**Compatibility version**: upstream toggles features in many places based on the peer's version number (keyboard mapping, privacy mode, screenshots, etc.). QRDesk's own version is 1.0.0, lower than all those thresholds, so the protocol's `version` field sends a separate compatibility version `PROTOCOL_VERSION` (1.9.0), while the UI and updates use QRDesk's own version. A test scans all version thresholds in the Rust and Dart code and fails if any of them is higher than the compatibility version.

### 4.1 Features without protocol changes

- **Clipboard sharing between remote devices**: when one controlling device has sessions open to several controlled devices, a clipboard update received from one of them (text, images and other ordinary formats) is written to the local clipboard and also forwarded to the other local sessions, skipping the session it came from. Each target session's "Disable clipboard" and "View only" settings and the controlled side's clipboard permission still apply, and nothing loops back. **Forwarding happens only between devices of this account**: the controlling side must be signed in, and both the source and the target must be in the account-filtered roster from the server (`account_scoped`, tied to the current sign-in); with an older server that does not send this flag nothing is forwarded. Items over 8 MB are not forwarded. The reason for not forwarding is written to the controlling side's log (once per session and reason). Implemented on the controlling side only, so it works with controlled devices of any version. Controlled by the local option `qrd-clipboard-relay` (Settings › Remote control › Session windows › "Share the clipboard between remote devices of your account only"), on by default; turned off, the clipboard is only synchronized between the controlling side and each controlled device. Copying and pasting files is not included.
- **"Privacy screen now" in the prompt window**: the person at the controlled device can turn the privacy screen on from the prompt window (the other side then cannot see this screen), independently of the "allow the other side to turn on the privacy screen" permission; shown only where this device supports a privacy screen. It uses the local IPC from the prompt window to the controlled process; no new network message.
- **Prompt window behavior**: while a connection is open it cannot be closed (the close button is hidden, the macOS red button greyed out; a close event collapses it instead). It can be collapsed into a small bar docked at the screen edge (connection count and "in use" indicators; click to expand; its position is remembered locally) or minimized to the Dock / taskbar. Three seconds after a connection is authorized, or after clicking "Accept" / "Elevate", it gets out of the way by itself: while the tray icon can be seen it hides completely and the icon changes to its "connected" style; otherwise it is minimized to the Dock on macOS and collapsed into the bar on Windows and Linux (on Linux the window goes through Xwayland, since a native Wayland window can neither choose its position nor stay on top). A new connection, an incoming call or a new message restores it.
- **Connections in the tray menu**: while there are connections, the tray menu lists each one (name, time connected, permissions, send message, disconnect, show the connection window) and can disconnect all of them. A permission cannot be turned on from the menu while the other side has just used the mouse or keyboard. The tray process talks to the prompt window over local IPC.
- **"Stop sharing" on Ubuntu**: stopping the screen share from the GNOME top bar disconnects everyone, and the other side does not reconnect by itself. A capture interrupted by the lock screen or a monitor change does not count.
- **AI assistants (MCP)**: see section 4.2.
- **App password**: Settings › Account & security › "App password". Once set, QRDesk asks for this local password at every start before showing the main window or opening session windows; `qrdesk://` links and command-line connection requests that arrive while locked are held and run after unlocking. It protects only the local UI: the background service, other people connecting to this computer and the prompt window are unaffected. The password is stored as an argon2id hash in `QRDesk_applock.json` in the configuration directory and never sent to the server; 5 wrong attempts in a row lock it for 10 minutes (survives a restart); changing or turning it off needs the current password. It is **not encryption**: other settings are stored as before, and anyone who can modify this user's configuration directory can remove it by deleting the file. If you forget it, quit QRDesk and delete that file. Not available on mobile.
- **Device card names**: device cards under Recent, Favorites and LAN, and the connection box suggestions, show the name the device reports in this account's roster when no alias is set, and the ID only when neither is known; search matches that name too.

### 4.2 AI assistants (MCP)

A program on this computer that supports MCP can see and operate remote sessions **that the user has already opened**. Off by default (Settings › Remote control › AI assistant (MCP)).

- **Parts**: the AI program starts `QRDesk --mcp`, which speaks MCP over standard input and output and connects to the main window's process over local IPC; both sides check the system user, the login session and the program path. No network port is opened.
- **Approval**: asked once when a program first connects, and again before it operates each session. The approval is bound to the controlled device's key and survives a lost connection only if the same device is back within 60 seconds.
- **What it can do**: list sessions, take screenshots, wait for the screen to change, use the mouse and keyboard, and read and set clipboard text. It cannot open connections, transfer files or change settings. It yields for 2 seconds whenever the user touches the mouse or keyboard, and sends at most 20 inputs per second.
- **Stopping**: "Stop" on the orange bar above the session, holding Esc for one second in the session window, or "Stop all AI control" in the tray menu or the settings.
- **Controlled side**: the prompt window shows "Controlled by an AI assistant", and the start and end are recorded as alarm 1007. "Allow the other side to use AI assistants on this computer" can be turned off under Settings › Incoming access; marked input is then dropped. The mark is reported by the controlling side: it informs, it does not protect. While the controlled computer is at its login screen the AI can neither see nor operate it.

## 5. Account and device API

The API is HTTPS (PORT+4). The server can hold two certificates and picks one by the host name the client sends in the TLS handshake (SNI): a domain covered by the CA certificate in `tls/` gets the CA certificate (browsers, clients connecting by domain); a client connecting by IP (no SNI) or naming another host gets the **key-bound certificate**. That is a self-signed ECDSA P-256 certificate the server creates in its data directory at start (`qrd-tls-pinned.crt`, 365 days, renewed automatically when fewer than 30 are left, `QRD_TLS_PINNED=N` turns it off), carrying a private extension (OID `2.25.22889926539105073`) with an Ed25519 signature by the server key `id_ed25519` over the certificate's public key and expiry. The client first verifies the certificate normally (system roots, or the private CA built into internal builds); if that fails it checks this signature with the Key in its configuration and, if valid, accepts the certificate without looking at host names. The TLS handshake still proves the peer holds the certificate's private key. So a server address given as an IP gets all account features, but the Key is required.

### 5.1 Two identities

| Identity | Usage | Proof |
|---|---|---|
| User | Bearer token after login (issued by `/api/login`), used for the address book, My devices, access records, alert settings, pushing upgrades, etc. | The server stores only the SHA-256 of tokens; the login request body can be encrypted with a sealed box (replay protection 240 s) |
| Device | Requests signed by the device: `X-Qrd-Id`, `X-Qrd-Ts`, `X-Qrd-Nonce`, `X-Qrd-Sig2` headers; the signature covers `QRD2Q\n<method>\n<path>\n<timestamp>\n<nonce>\nsha256(<body>)`. For older servers the old-format `X-Qrd-Sig` is sent as well (`QRD1Q\n<method>\n<path>\n<timestamp>\nsha256(<body>)`, no nonce) | The Ed25519 public key the device registered at ID registration; timestamp skew at most 300 s; with `X-Qrd-Sig2` a nonce can be used only once within 600 s; with `QRD_SIG_NONCE=Y` the server accepts only the new format; rate-limited per device per minute |

The server's responses are signed with the server private key (`QRD1R\n<path>\n<timestamp>\nsha256(<body>)`; when the request carries `X-Qrd-Nonce`, the device ID and nonce are bound as well), and the client verifies them with the Key in its configuration, so even a man in the middle holding a valid certificate cannot forge responses.

### 5.2 Endpoints

| Endpoint | Identity | Purpose |
|---|---|---|
| `GET /api/qrd/caps` | none | Server capability list (signed); the client hides unsupported features accordingly. With the key-bound certificate in service it lists feature `tls_pinned` and the certificate fingerprint `tls_fp`; `relays` is the relay list (section 3.2) |
| `POST /api/sysinfo`, `/api/sysinfo_ver` | Device | Report platform, version, NICs, device name |
| `POST /api/heartbeat` | Device | Heartbeat; also delivers queued commands (pushed upgrades, disconnects, wake results) and account binding changes; the request may carry `relay_rtt` (this device's relay latencies) |
| `POST /api/qrd/relay/hb` | Relay token | Relay registration (section 3.2); HTTPS only |
| `POST /api/audit/conn`, `/file`, `/alarm` | Device | Access records: connections, file transfers, security alarms |
| `POST /api/qrd/bind` | User | Bind this device to the logged-in account |
| `POST /api/qrd/wake`, `GET /api/qrd/wake/:task` | User | Server half of Wake-on-LAN: the server picks an online device of the same account on the target's subnet (or behind the same public IP) to send the magic packet as a proxy (section 5.5) |
| `GET /api/qrd/audit` | User | Access records of this account's devices |
| `POST /api/qrd/disconnect` | User | Disconnect a connection on one of this account's devices |
| `GET/POST /api/qrd/notify`, `/notify/test` | User | Alert notification channels (WeCom, Bark, generic Webhook; destinations are checked against private networks and loopback). Generic webhooks are signed in the Standard Webhooks format, with one `whsec_` secret per channel |
| `GET/POST /api/qrd/blacklist` | User | This account's ID / IP blacklist |
| `POST /api/qrd/update/check`, `GET /api/qrd/update/file/...`, `POST /api/qrd/update/report` | Device | Release distribution (section 6) |
| `GET /api/qrd/update/device`, `POST /api/qrd/update/push` | User | Query whether a device can be upgraded, push an upgrade |
| `/api/login`, `/api/logout`, `/api/currentUser`, `/api/password`, `/api/ab` | Upstream-compatible | Login, address book (whole read/write) |

### 5.3 Same-account password-free access

After logging in, a device is bound to the account. When the controlling side connects to a device of the same account, it includes a one-time proof in the hole-punch request (bound to the target device, valid for 120 s, single use); after the server verifies that both devices belong to the same enabled account, it tells the controlled side "same account", and the controlled side accepts without a password. The prompt window still pops up, marked "same account".

- **Proof bound to the requesting device**: when the server's caps contain `p2`, the client sends `p2:<kid>:<ts>:<nonce>:<from>:<mac>`, whose MAC also covers the requesting device's ID. After checking it the server requires `from` to be a device of the same account with a registered public key, and hands its ID and public key to the controlled side with the hole-punch or relay message.
- **Device-signed login**: the controlling side adds its device private key's signature over this login's challenge to the login request (`LoginRequest.qrd_same_sig`). When the controlled side has the requester's public key and the signature is missing or wrong, it drops the password-free grant and asks for the password. A captured one-time proof is therefore useless without the device private key.
- **Compatibility switch**: the old proof (`p1`) does not name the requesting device. By default the server does not grant same-account access for it (`QRD_RDV_P1=N`): only the new proof grants password-free access. `QRD_RDV_P1=Y` accepts the old proof too; it exists only for older clients that do not send the new proof, weakens security and is not recommended.
- **Device key replaced**: when the same device (same uuid, same IP) registers a different public key, the server removes its account binding and raises alarm 2005; the genuine device binds again at its next heartbeat carrying its login token. A registration that changes the key together with the uuid or the IP is refused.

### 5.4 Alarm types

| Type | Meaning | Notification |
|---|---|---|
| 0–10 | Security alarms on the controlled side (rejected by IP whitelist, too many wrong passwords, etc., as in upstream) | Sent to the account that owns the device |
| 1001–1004 | Secure restart, remote disconnect, rejected by blacklist, secure-restart authentication failed | Sent to the account that owns the device |
| 1005 | Permissions changed in the controlled side's prompt window | Recorded only, not notified |
| 1006 | The controlled device was logged out remotely | Sent to the account that owns the device |
| 1007 | An AI assistant on the controlling side started or stopped operating this device (section 4.2) | Recorded only, not notified |
| 2001 | A certificate is about to expire: sent once each at 30, 14, 7, 3, 1 and 0 days left (account API), 20, 7 and 1 (key-bound), 365, 180, 90 and 30 (CA) | Sent to all administrators |
| 2002 / 2003 | Web admin console login succeeded / failed | Sent to all administrators |
| 2004 | A change made in the web admin console (who, action, target, IP) | Sent to all administrators (marking an alarm handled is recorded but not sent) |
| 2005 | Device public key replaced, account binding removed (section 5.3) | Sent to the account it was bound to; since the device no longer belongs to the account it does not appear in the account's access records, but the admin console shows it |
| 2010 | DDNS failed three times in a row (section 7.1) | Sent to all administrators |
| 2011 | DDNS wrote a record, or recovered after failures | Sent to all administrators |
| 2012 / 2015 / 2016 | Cluster peer unreachable or back / one device ID, two installations / relay failed repeatedly within 30 s | Sent to all administrators |
| 2013 | A relay reported with an unknown token (at most one per IP per 10 minutes) | Recorded only, not notified |
| 2014 | Cluster request refused | Recorded only, not notified |
| 2017 / 2018 / 2019 | Server certificate replaced / certificate publish failed and rolled back / ACME renewal failed 3 times in a row | Sent to all administrators |
| 2020 / 2021 | GitHub release signature failed / new version available on GitHub | Sent to all administrators |
| 2022 | Service failed to start repeatedly; settings changed before the last restart were put back | Sent to all administrators |

### 5.5 Wake-on-LAN

Devices report their NIC MAC addresses (virtual adapters, VPN taps and randomized Wi-Fi addresses excluded) and subnets through `/api/sysinfo`, and the server puts them in the device roster. When a controlling device wakes an offline device:

1. **Sent locally**: if this computer has interfaces on the target's subnet, it sends the magic packet only out of those interfaces, to that subnet's directed broadcast address (3 rounds per MAC); addresses found by LAN discovery are used as well. It never sends out of unrelated interfaces: across a router only a proxy can wake the device.
2. **Sent by a proxy**: when this computer is not on the target's subnet, or the roster says the server can wake it (`wakeable`), the client calls `POST /api/qrd/wake`; the server picks an online device of the same account on that subnet and hands it the wake command through its heartbeat. The dialog shows "Queued", "Wake packet sent by …" and "Device is online"; if the device is not online after 3 minutes it suggests checking the cable, the wake-on-LAN setting and the power.
3. When neither works (the server has no NIC details for the device, no online device of the account shares its subnet, and this computer is not on it either), the device card shows "Not wakeable" instead of a wake button.

## 6. Release distribution

- **Chain of trust**: each release comes with a manifest (product, platform, version, build, sha256, size, release notes), signed with an offline release private key (prefix `QRD1U`). The client has the release public key built in at compile time (`QRD_RELEASE_PUBKEY`) and installs only releases with a valid signature, product QRDesk and a higher build. The server is only storage: if compromised it can only withhold updates, not install anything. `QRDesk-utils release add` checks the signature with the same public key before storing.
- **Channels**: each release belongs to `stable` or `test`, and the channel is part of the signed manifest; devices follow stable by default and can be moved to test with `release target`. Test devices also receive newer stable releases; downloads are filtered by the device's channel too. `release withdraw` withdraws a release.
- **The client remembers its channel**: at the first verified update check the client stores the channel the server reports in the local option `qrd-update-channel` (stable when missing or invalid). From then on a stable device accepts only stable manifests, even if the server offers a test one; a test device accepts both. So to move a device that has already checked for updates from stable to test, set `qrd-update-channel` to `test` on that device as well as running `release target`; the other direction needs only the server change.
- **Manifest age**: manifests carry their signing time `issued_at`; clients refuse a manifest older than 180 days or more than one day ahead of the local clock (manifests for build 35 and later must have it). This limits how long a withheld manifest can be replayed later; the price is that when the latest release is about 5 months old with nothing newer, it has to be signed again from the same installer and renewed with `release reissue`.
- **Promoting a test release**: since the channel is signed, promotion means signing the same installer again with `--channel stable` and running `release reissue <manifest.json> <manifest.sig>`. `reissue` verifies the signature, requires the new manifest to describe the same installer (file name, size, sha256 and version unchanged), then replaces the manifest and signature; the channel follows the new manifest. For a test manifest that carries `issued_at`, `release promote` and the console's "Promote" refuse (the console answers `needs_resign`); older manifests without `issued_at` can still be promoted.
- **Client behavior**: the server indicates the latest build in its response to the device heartbeat, and the client then fetches the signed manifest and verifies it; when a new version is found, "New version bN" appears in the navigation bar, and while being controlled it is also drawn above the overlay. The update dialog and Settings › Updates show the device's channel and the release date (`published_at`, sent next to the signed manifest). Devices with automatic updates enabled install automatically between 2 and 5 am local time when there is no session; at other times installation is triggered by the user clicking, or pushed by a controlling device of the same account from the device card / session menu.
- **Installation and rollback**: the service process downloads and verifies the sha256 and signature (on macOS it also checks that the code-signing identity matches the current installation); after installation the new version must be confirmed healthy by the service process within 5 minutes, otherwise it rolls back to the old version, and the result is reported to the server (viewable with `release status`). On Linux the root service re-checks the signature, the sha256 and the package's name and version, then installs the `.deb` with `apt-get`; there is no automatic rollback.
- Builds without a built-in release public key (e.g. built directly from the public source) do not check for updates; the updates page only shows version information.

### 6.1 Manifest and signature format

`manifest.json` (UTF-8 JSON; the signature covers the file's raw bytes):

| Field | Description |
|---|---|
| `product` | Always `QRDesk` |
| `platform` | `macos-arm64`, `windows-x64`, `linux-x64`, etc. |
| `version`, `build` | Version number and build number (build strictly increasing) |
| `channel` | `stable` or `test` |
| `min_from_build` | Devices below this build do not upgrade to this release automatically (a manual reinstall is needed) |
| `file`, `size`, `sha256` | Installer file name, size in bytes, SHA-256 (hex) |
| `notes_zh`, `notes_en` | Release notes |
| `created_at` | Creation time |
| `issued_at` | Signing time (Unix seconds). Clients refuse a manifest older than 180 days or more than a day ahead; required for build 35 and later |
| `macos_requirement` | The macOS package's code-signing designated requirement; when non-empty, the new version's signing identity must match it |

`manifest.sig`: an Ed25519 detached signature over `"QRD1U\n" + hex(sha256(bytes of manifest.json))`, base64-encoded. The release key pair is an ordinary Ed25519 (libsodium `crypto_sign`) key; the public key is compiled into the client in base64 (`QRD_RELEASE_PUBKEY`) and given to `release add`.

## 7. Web admin console

- Mounted under `/admin/` on the HTTPS listener; not served on the plaintext port. Enabled only with `QRD_ADMIN_WEB=Y`. The source (the address after `TRUSTED_PROXIES` is applied) must be loopback, in `QRD_ADMIN_WEB_ALLOW`, or in the database whitelist `qrd_admin_allow`; anything else gets a 404. The whitelist is kept under System › Console access and takes LAN ranges only (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`), at most 64 entries; public addresses can only go into `QRD_ADMIN_WEB_ALLOW`.
- Pages: Home, Devices, Activity (Access log, Alarms), Accounts (Accounts, Sign-ins), Releases (Releases, Update status), Network (Relays, ID servers, DDNS), System (Health, Certificates, Backup, Service config, Console access, Operation log). The access log can be filtered, paged and exported to CSV. Chinese or English follows the browser language.
- Login accepts only enabled administrators and reuses the rate limiting of `/api/login`. Sessions are `web`-type tokens (only SHA-256 stored); the cookie is `HttpOnly; Secure; SameSite=Strict; Path=/admin`, expiring after 8 hours absolute or 30 minutes idle; changing the password, disabling the account or revoking admin rights invalidates it immediately.
- Changes go through a single endpoint, `POST /admin/api/action` (`action` is one of `user_create`, `user_passwd`, `user_enable`, `user_disable`, `device_bind`, `device_unbind`, `device_channel`, `device_macs` (register NIC MACs for wake), `device_update_push` (push an upgrade), `release_promote`, `release_withdraw`, `alarm_handle`; relays: `relay_add`, `relay_edit`, `relay_enable`, `relay_disable`, `relay_remove`, `relay_test`, `relay_token` (the answer carries the new token, this once only, and `server_key` when the server has a key), `relay_token_clear`; DDNS: `ddns_save`, `ddns_rename`, `ddns_remove`, `ddns_secret`, `ddns_test`, `ddns_update_now`, `ddns_enable`, `ddns_disable`; whitelist: `allow_add`, `allow_remove`), plus `POST /admin/api/release/upload` for uploading a signed release (the installer as the body, manifest, signature and admin password in headers; the same checks as `release add`, with the public key from `QRD_RELEASE_PUBKEY` or `release.pub` in the data directory; without either the upload control is disabled). `release_promote` answers 409 `needs_resign` for a release that has to be signed again (section 6). Each request needs the `X-QRD-CSRF` header (derived from the session token, returned by login and `/admin/api/me`, compared in constant time; missing or wrong gives 403) and the administrator's password in the body, unless it was given a short while ago for a routine change (checked like a login, sharing its rate limit and lockout). After a change the caches are refreshed at once, as with SIGUSR1 (the relay list, the DDNS task and the whitelist included), and the change is recorded as server alarm 2004 (who, action, target, IP) and pushed to administrators; `alarm_handle`, `ddns_test` and `relay_test` are recorded but not pushed.
- Alarms can be marked handled (`audit_alarm.handled_at` / `handled_by`, schema v2); the Home page shows the number of unhandled alarms (excluding sign-in records 2002 and console actions 2004).
- All other data endpoints are GET only; responses carry CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store`, and `Strict-Transport-Security: max-age=0` (HSTS is not enforced because it would apply to every port of the host name); page data is written only via `textContent`; CSV cells are protected against formula injection. Tokens are shown only by their 8-character ID; password hashes, private keys and backup contents are never returned.

### 7.1 DDNS

A background task in QRDeskServer keeps DNS records pointing at the server's own current public IPv6 / IPv4 address; fields and domain notation follow ddns-go. Configurations are stored in `qrd_ddns` (at most 20) and their state in `qrd_ddns_state`; without a configuration, or with an empty domain list for a family, nothing is updated.

- **Providers**: Alibaba Cloud (`alidns.aliyuncs.com`, RPC signature), DNSPod (Tencent Cloud API 3.0, TC3-HMAC-SHA256), Cloudflare (API token), Huawei Cloud (SDK-HMAC-SHA256), each implemented here behind the same three operations: list zones, read records, write a record. The last three are marked "experimental": a test must pass within the last 30 minutes before one can be enabled. A test is read-only and writes no record.
- **Getting the address**: the "interface" source reads addresses and flags with netlink on Linux. For IPv6 only global unicast addresses count, excluding the documentation range and temporary, deprecated, tentative and DAD-failed addresses; stable SLAAC addresses come first, then DHCPv6, and within a kind the longer preferred lifetime; "address selection" can be `@N` or a regular expression. The chosen IPv6 address is then used as the source address to fetch the echo URLs (outbound check): if the other end sees a different address (prefix translation upstream), the seen address is published; if it cannot get out, the next candidate is tried. The "echo URLs" source takes the first valid address the URLs return (https only, no redirects, at most 64 KB read). An IPv4 result must be a public address.
- **Updating**: every check interval (60 s by default) the address is read; when it changed, every N checks (30 by default) or on "Update now", each domain's existing record is read and left alone if equal, modified if different, created if missing. Failures back off 1, 2, 4 ... up to 30 minutes; three failures in a row raise alarm 2010, a written record or a recovery raises alarm 2011. The last 50 log entries are kept in memory for the console.
- **Secrets**: provider secrets are stored in `qrd_secret`, sealed with XChaCha20-Poly1305 under `secret.key` in the data directory (32 random bytes, mode 0600, created on first use); the console and `QRDesk-utils` can only write them and show their last 4 characters. This protects the AccessKey when the database is copied on its own, not against someone who can read the whole data directory (which also holds `id_ed25519`).
- **Deliberately left out**: ddns-go's "command" source, webhooks and the "callback" provider (they would let the web page run commands, or make the server connect to arbitrary addresses). Results go through the existing alarm notifications.

## 8. Server data

- SQLite database `db_v2.sqlite3` (in the working directory); the schema version is recorded in `schema_version`, starting from v1 (v2: the handled mark on alarms; v3: access records are de-duplicated by device + nonce; v4: four tables for DDNS configuration and state, the console whitelist and write-only secrets; v5: the relay list and relay state; v6: the primary/backup mirror and the backup ID server list; v7: the console's device marks, operation log, service settings, certificate events and GitHub update source) and migrated forward on start; a new database is created directly at the current schema. If the database is missing from a data directory that has already been used, the service refuses to start (to avoid silently starting from an empty database); the database is only created on first start or with `--init`.
- A new database creates an `admin` account with a random 20-character initial password written to `initial-admin-password` in the data directory (0600), which is deleted automatically after the password is changed.
- The server identity key `id_ed25519` / `id_ed25519.pub` is in the data directory; the public key is the Key clients must enter.
- The data directory also holds `secret.key` (encrypts the DDNS secrets, section 7.1; included in the encrypted backup) and the key-bound certificate `qrd-tls-pinned.crt` / `qrd-tls-pinned.key` (section 5; not backed up, recreated at start if lost, with a new fingerprint).
- Release files are in `releases/<platform>/<build>/`.
- Access records are kept for 180 days by default (`AUDIT_RETENTION_DAYS`). A nonce submitted by a device must be 1–64 bytes with no `:` or control characters; devices not bound to an account cannot write access records; text fields are cut at 4 KB; each device may write at most 20,000 records per day (UTC).

## 9. Security model

| Threat | Measures |
|---|---|
| Server impersonation | The client verifies signaling with the server Key (connection refused if the Key does not match) and the signature of every API response; the HTTPS certificate is verified separately: a CA certificate by host name, the key-bound certificate by the Key (it cannot be made without the server private key; without a Key it is always refused) |
| Session eavesdropping | Sessions are end-to-end encrypted; the server and relay see only ciphertext. Between current versions each direction has its own key and tunnel content is encrypted too (section 3) |
| An AI assistant overstepping | Off by default; no network port; the user approves the program and each session separately and can stop it at any time; the controlled side can refuse AI operation (section 4.2) |
| Device impersonation | Device requests are signed with the device private key, and the server verifies them against the registered public key; the signature covers a nonce and replays are refused (only this format with `QRD_SIG_NONCE=Y`); a device whose key is replaced loses its account binding and raises an alarm |
| Token theft / captured proofs | Only token hashes are stored; signaling uses only one-time proofs, never raw tokens; proofs are bound to the requesting device, and the controlled side also checks the requester's device-key signature before skipping the password (only this kind with `QRD_RDV_P1=N`); rate-limited per token per minute; the client sends token-carrying API requests over HTTPS only |
| Brute force | Login is rate-limited at three levels: per (user name, IP), per IP (IPv6 per /64) and per user name; progressive per-account lockout (addresses that signed in successfully before are exempt); a wrong old password when changing the password counts too; hashing concurrency is capped |
| Malicious updates | The release private key is offline; the client accepts only manifests signed with the built-in public key; the build must be higher; manifests older than 180 days are refused; stable devices refuse test manifests; automatic rollback if the post-install health check fails |
| Alert notifications abused for SSRF | Notification destinations must not resolve to a private network, loopback or this server (can be allowed with `NOTIFY_ALLOW_HOSTS`) |
| Admin console | Off by default, restricted source subnets (the console's own whitelist takes LAN ranges only; loopback is always allowed), TLS only, strict cookie and CSP; changes need the CSRF token and the password (not again for a short while for routine ones, every time for those hard to undo), and each one is recorded as an alarm |
| Fake relay registration | Registration is HTTPS only; tokens are stored as hashes and shown once; unknown tokens are rate-limited and raise an alarm; the relay verifies the main server by its CA or key-bound certificate; the relay list clients get is inside the signed caps, and `RequestRelay` accepts only relays on the list |
| DDNS credentials leaking | Secrets are write-only and stored encrypted (`secret.key`); no feature runs commands or calls arbitrary callback addresses; echo URLs must be https and the result must be a public address |
| Legacy credentials and plaintext login | Strictest by default: login must be encrypted (`QRD_LOGIN_PLAIN=N`), signaling accepts only the rdv credential issued at login (`QRD_RDV_ONLY=Y`) and only one-time proofs (`QRD_RDV_RAW=N`), the device roster needs a valid credential (`QRD_LISTPEERS_TOKEN=Y`) |
| Abuse of IPv6 address forwarding | The server forwards only global-unicast addresses, so nobody can make a controlled device connect to link-local, loopback or private addresses |
| Controlled side being taken over silently | The prompt window cannot be closed, also shown for the same account; shows the remote identity and the input types in use; permission changes are written to the access records |
| A new in-session path being hijacked | The candidate secret is exchanged only inside the encrypted session, listeners are short-lived and rate-limited; data on the new path is still encrypted with the session key |
| Clipboard forwarded to someone else's device | Forwarded between sessions only among the account's devices, 8 MB per item; nothing is forwarded when the server gives no account-roster flag |
| Someone opening QRDesk on this computer | Optional app password (argon2id, 10-minute lock after 5 failures); guards the UI only, does not encrypt settings |

## 10. Version compatibility

- **Client and server**: the QRDesk client is designed for QRDeskServer. Accounts, My devices, access records, wake and release distribution all depend on the QRDeskServer API; the client reads the server's signed caps and hides features the server does not list, so an older QRDeskServer only makes those features disappear rather than fail. Build the server and the clients from the same version of the source where possible.
- **Features that need a newer server**: direct IPv6 needs the server to forward IPv6 addresses (`ipv6` in caps); local wake and the "Not wakeable" decision on device cards need the `subnets` / `wakeable` roster fields; with an older server that lacks them, wake goes through the server's proxy only; proofs bound to the requesting device need `p2` in caps, otherwise the client falls back to the old proof; clipboard sharing between remote devices needs the roster's `account_scoped`, and forwards nothing on an older server. In-session path switching needs no server support. The relay list and relay choice need the server to send `relays` in caps; with an older server clients do not measure and the server hands out its `-r` relays as before.
- **New proofs and nonce signatures**: `QRD_RDV_P1` defaults to `N` (same-account access accepts only the new proof) and `QRD_SIG_NONCE` to `Y` (device-signed requests must carry a nonce). Every QRDesk client meets both. For an older client that sends neither, device-signed requests (update checks, heartbeats, ...) are refused and same-account connections ask for a password; it can only be upgraded by installing by hand. Setting `QRD_RDV_P1=Y` / `QRD_SIG_NONCE=N` for such clients weakens security and is not recommended.
- **Between clients**: protocol extensions are optional fields that older versions ignore. With an older controlled side the controlling side receives no `Misc.qrd_quality_event` and its downgrade hint falls back to guessing; clipboard sharing is implemented on the controlling side only and works with any controlled-side version; in-session path switching needs both sides to support it (`qrd_path_v`), otherwise the session stays on the path it started on; an older controlled side that does not know `qrd_same_sig` grants password-free access by the old rules; when either end is older and has no relay measurements, the server hands out relays round robin, and an older controlling side does not switch to alternate relays. Both sides exchange the compatibility version `PROTOCOL_VERSION` in the protocol (section 4), not QRDesk's own version number.
- **Upstream RustDesk clients**: not supported. With its default settings QRDeskServer requires encrypted login and accepts only one-time proofs, so upstream clients cannot log in, fetch the device roster or connect password-free. `QRD_LOGIN_PLAIN`, `QRD_RDV_ONLY`, `QRD_RDV_RAW` and `QRD_LISTPEERS_TOKEN` can relax this, at the cost of security; not recommended.
