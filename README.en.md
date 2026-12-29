[中文](README.md)

# QuickRemoteDesk

**QRDesk** is a fast remote desktop tool for Windows, macOS and Linux (Ubuntu). It is a deep rework of the open-source [RustDesk](https://github.com/rustdesk/rustdesk) and its server [rustdesk-server](https://github.com/rustdesk/rustdesk-server), released under **AGPL-3.0**.

It is built for low-bandwidth environments and heavily optimized for controlling a Mac from Windows. Key features:

1. **Windows ⇄ macOS ⇄ Linux:** the three systems connect to and control each other in every direction.
2. **About 80% less CPU on a macOS host:** one fifth of what upstream uses.
3. **Built for low bandwidth:** deep optimization for cross-border and very long-distance connections. Even very low bandwidth is enough to connect, and the picture stays smooth and usable on poor links.
4. **Self-hosted server, passwordless access between devices on the same account:** you run your own server and relays. This suits companies and teams where one person manages many devices at once, especially a mix of Windows PCs and Macs.
5. **macOS virtual display and privacy screen:** a Mac mini or other small Mac with no monitor attached can be controlled remotely in high definition.
6. **Linux (Ubuntu, GNOME on Wayland):** control the Wayland desktop of Ubuntu 24.04 / 26.04 without a screen-sharing prompt, including the login screen and machines with no monitor.
7. **Optimized for IPv6 direct connections:** even with only a public IPv6 address you can self-host the server and manage your devices. IPv6 direct connections use UDP (KCP); direct connections over a LAN or VPN support both TCP and UDP.
8. **Control from a browser (optional, off by default):** on a computer without QRDesk, sign in on your own server's web page and control your devices from the browser.

QRDesk has **no built-in public server**: deploy your own before using it. The server side has three programs:

- **QRDeskServer**: signaling;
- **QRDeskRelay**: relay;
- **QRDesk-utils**: command-line tool.

---

## Compared with RustDesk

| Area | RustDesk 1.4 (open source) | QRDesk 1.0 |
|---|---|---|
| macOS host capture and encoding | Captures BGRA frames and converts colour on the CPU before encoding | ScreenCaptureKit captures NV12 directly; the IOSurface goes zero-copy into VideoToolbox hardware encoding, and the CPU never touches the pixels |
| macOS host CPU (5K screen, moving content) | 45.6% | **9.0%** |
| Detecting whether the screen changed | Compares the whole screen byte by byte every frame | ScreenCaptureKit reports it; unchanged frames are dropped in the capture callback |
| Video frame delivery acknowledgement | Native clients don't send one. The host treats "handed to the local network stack" as "delivered", so on poor links frames queue for seconds | Every frame is acknowledged; bitrate follows real goodput and queueing delay |
| Bitrate control | Average bitrate only; VideoToolbox was measured overshooting by about 2.5× | Hard bitrate ceiling, plus send pacing |
| When bandwidth runs short | Picture quality is lowered | Frame rate drops first (30→20→15→10→5 by default); resolution drops only at the last rung; optional "keep resolution" |
| Encoded size | The host screen's native size | No larger than the pixels the viewer's window actually shows |
| Relay | TCP | TCP and UDP (KCP), optional XOR FEC |
| Connection path | Hole punching, falling back to the relay; one path for the whole session | Adds direct IPv6 and direct private (VPN / LAN) paths; searches for a better path in the background and switches mid-session without interruption |
| macOS virtual display | None | Up to 4, matched to the controlling side's screen size and scale (HiDPI, up to 6144×3840 pixels), can act as a second screen |
| Server | Built-in public server | None built in; a first-run wizard sets up your own server and tests connectivity item by item |
| Accounts and devices | The open-source server has no accounts | The server has its own accounts; devices on the same account connect without a password and appear in "My devices" automatically |
| Dynamic DNS for the server | None | Built-in DDNS (IPv4 / IPv6) for Alibaba Cloud, Tencent Cloud DNSPod, Huawei Cloud and Cloudflare |

> How the CPU figures were measured:
> - one Mac with a 5120×2880 screen and continuously moving content;
> - one binary, switching A/B between the old and new capture/encode paths;
> - numbers are the host process's CPU as shown by `top`.
>
> A static screen costs close to 0 in both, so an idle session shows no difference.

---

## 1. Windows ⇄ macOS ⇄ Linux

- **Every direction:** Windows, Mac and Linux control each other, and same-platform control works too. Packages are a Windows installer, a macOS zip and a `.deb` for Ubuntu.
- **Mac hosts:**
  - a FileVault-encrypted Mac can be restarted remotely with an authenticated restart, which reboots with the unlock credentials so nobody has to type the password on site;
  - a Mac left at the FileVault startup screen by an unplanned restart (power cut, crash) is recognised by a controller on the same local network when it connects: type the password once to unlock it remotely and the session connects by itself (Remote Login must be on for that Mac; the SSH host key is checked before the password is sent, and the password is never stored);
  - when you are connected at the login window and someone logs in, the controller moves on to the user's desktop by itself, without asking for the password again;
  - remote log-out;
  - from macOS 13 on, the other side hears what the Mac is playing, with no virtual sound card to install;
  - the first launch walks you through granting Screen Recording and Accessibility permissions.
- **Windows hosts:**
  - run as a system service, so the lock screen, the sign-in screen and UAC prompts can all be controlled;
  - the encoded size follows the viewer's window, and with hardware encoding it is also limited by the measured speed of the graphics card to keep about 30 frames per second (the viewer says it is limited by the remote computer's graphics card); a screen larger than the card's encoder accepts (such as 5K on some AMD cards) is scaled down on the card and still encoded in hardware;
  - the other side hears what the computer is playing: it follows the default playback device (headphones in or out, another speaker), recovers by itself when recording breaks off, and mixes multi-channel speakers down to stereo without losing volume.
- **Linux host** (Ubuntu 24.04 / 26.04, GNOME on Wayland):
  - picture and input go straight through GNOME's Mutter interfaces, with no "choose what to share" prompt;
  - with no monitor attached, a virtual monitor is created that follows the controlling side's size and scale; with a monitor, its resolution can be changed during the session and is restored afterwards;
  - you can sign in remotely at the login screen; a locked session is unlocked when you connect and locked again when you disconnect;
  - the remote pointer shape is shown; remote log-out and restart work.
- **Controlled-side connection window:**
  - there is always something visible during a connection, the tray icon (with a small dot in its corner while someone is connected) or the window, for same-account connections too; on Windows the window hides completely after authorization whenever the tray program runs, also when the icon is behind the "^" on the taskbar;
  - after authorization the window steps aside; the tray menu shows who is connected, reopens the window and disconnects everyone; permissions and chat are in the window;
  - shows the remote account, the device name, the authentication method and the input types in use (keyboard, mouse, clipboard, files).
- **Stop sharing:** the stop button of the system's own sharing indicator, in the macOS menu bar or the Ubuntu top bar, ends every connection, and the other side does not reconnect by itself.
- **Files:**
  - drag files or folders from your computer straight into the remote picture and they land in the other side's Downloads folder: nothing is overwritten (a taken name becomes "name (1)"), a lost connection resumes by itself, and the progress is shown in a corner of the picture;
  - copying and pasting files works only between Windows computers (both ways); when either side is a Mac or Linux computer, use the file transfer window or drop the files into the remote picture.

## 2. macOS host: CPU cut to one fifth of upstream

When RustDesk is controlled on a Mac, most of the CPU goes into moving pixels around, not into encoding. A 5K frame is about 59 MB. QRDesk removes these costs one by one:

| Change | Effect |
|---|---|
| ScreenCaptureKit outputs NV12 (YUV) instead of BGRA | Hardware encoders want YUV anyway, so the full-screen colour conversion on the CPU is gone for every frame. This is the biggest single gain |
| Zero-copy IOSurface into VideoToolbox | The captured GPU surface goes straight to the hardware encoder; the CPU no longer reads or writes pixels. This step alone takes CPU from 15.6% to 9.0% |
| No more full-screen byte comparison | To see whether the screen changed, upstream compared 59 MB and copied another 59 MB every frame. ScreenCaptureKit now reports unchanged frames, and the callback drops them |
| Capture buffers are no longer pre-zeroed | Removes one needless full-frame write |
| Capture follows the session's frame rate | Captures as many frames as the session asks for, 30 fps by default, instead of 60 fps for nothing; higher settings are followed too |

- **Result:** A/B on the same binary, CPU goes from 45.6% to 9.0%, about one fifth. The controlled Mac's fans stay quiet, and laptops use less power.
- **Codecs:** hardware encoding in H.265 and H.264. An H.264 picture is at most 4096 pixels on its longest side; larger ones are scaled down first.
- **Sharper when still:** once the picture stops moving and the bandwidth allows it, the controlled Mac sends a sharper version of it, which helps with text. Windows and Linux hosts do the same when they encode on an NVIDIA card (H.265 up to 4K, H.264 up to 1920×1200) or when VP9 is chosen by hand (up to 1920×1200).
- **Fallback switches:** if you hit a compatibility problem, an environment variable reverts the change without reinstalling:
  - `RUSTDESK_VT_ZEROCOPY=0` returns to the ordinary hardware-encoding path;
  - `RUSTDESK_SCK_BGRA=1` returns to BGRA capture.

## 3. Low bandwidth, cross-border and long-distance connections

Upstream works well on good networks. On cross-border links, phone hotspots or lossy VPNs, though, the picture tends to turn into a slideshow, or latency keeps building up to several seconds. There are three root causes:

- the host never knows whether a frame arrived;
- the actual bitrate exceeds what the link can carry;
- TCP is the only transport.

QRDesk addresses this in five ways.

### 1. Measure what the link actually delivers

- **Delivery acknowledgements:** the controlling side acknowledges every frame. From that, the host measures queueing delay and real goodput. As soon as a queue appears, the bitrate ceiling drops to 0.85× of goodput so the queue drains.
- **Detect starved links:** under heavy loss, latency does not always rise. Instead, the sender spends most of its time waiting for acks while delivering far less than it sends. This case lowers the bitrate too.
- **No false cuts:** stalls caused by loss and retransmission are told apart from real capacity shortages; stalls don't lower the bitrate.
- **Remember the result:** each peer's settled ceiling is kept for 30 minutes, and the next session starts from it.

### 2. Keep the bitrate under its target

- **Hard ceiling:** with only an average bitrate set, VideoToolbox was measured turning a 3.3 Mbps target into 8.2 Mbps. QRDesk adds a hard ceiling of 1.5× the target over 1 second.
- **Send pacing:** when more than 1.5× the target went out in the last second, the next capture waits instead of pushing more into a congested link.

### 3. Frame rate first, sharpness last

- **Frame-rate ladder:** when bandwidth runs short, the frame rate steps down: 30 → 20 → 15 → 10 → 5 (from a higher setting, 60 and 45 come first). Fewer frames means more bits per frame, so text stays sharp.
- **Resolution last:** only if the lowest rung is still too much does the capture shrink to 2/3, then 1/2. Stepping back up needs measured bandwidth as evidence, so it does not flap.
- **Keep resolution (optional):** lower only the frame rate and never the capture resolution. Good for reading documents and code.
- **Encode at the viewer's window size:** when the viewer's window shows the remote screen scaled down, Mac and Windows hosts encode at the window's actual pixel size instead of sending resolution nobody sees.
- **Say why:** every time it steps down, the host tells the controlling side why (bandwidth, frame rate or resolution). The hint in the session gives the actual reason, not a vague "poor network".

### 4. Better transport paths

- **UDP relay:**
  - the relay speaks KCP over UDP, and the controller-to-relay and relay-to-host legs each handle their own retransmission, with optional XOR FEC on top;
  - in a local simulation with 15% loss, FEC cut median latency from 181 ms to 93 ms.
- **Direct private paths:** when both sides are on the same LAN or VPN, the session uses the private address directly (TCP or KCP/UDP) instead of detouring through a public relay.
- **Switch paths mid-session:**
  - the session starts on whichever path connects first, keeps looking for a better one in the background, switches to it without interruption, and switches back if it gets worse;
  - when the local network changes (Wi-Fi switch, VPN drop), the session resumes or reconnects by itself.
- **Avoid VPN MTU black holes:** some VPNs silently drop large packets without sending ICMP. QRDesk limits TCP segments to 1240 bytes on direct private paths to stay clear of this.

### 5. Visible

Click the connection status button in the toolbar to open the connection panel:

- latency, frame rate, bitrate and codec;
- the resolution actually transmitted;
- the current path (direct / VPN / IPv6 / TCP relay / UDP relay);
- the time spent on capture, encoding, transport and decoding, and the input round trip;
- a record of the path changes in this session.

## 4. Self-hosted server and passwordless access on one account

You deploy the whole server side (QRDeskServer + QRDeskRelay) yourself; no data passes through any third party.

- **Accounts and "My devices":**
  - the server has its own account and device API (HTTPS);
  - devices signed in to the same account appear in "My devices" automatically, so nobody has to note down IDs;
  - their names also show under Recent / Favorites / LAN.
- **Passwordless on one account:**
  - devices on the same account connect to each other without a password;
  - access rests on a one-time proof bound to the device plus a device signature, not on a shared password.
- **One person, many devices:**
  - open sessions to several devices at once and share the clipboard between those devices of your account;
  - Wake-on-LAN: sent directly when you are on the same subnet, otherwise the server picks an online device on that subnet to send it.
- **Team operations:**
  - access records and alert notifications, with signed generic webhooks (Standard Webhooks);
  - signed release distribution with staged channels: clients update themselves, test channel first, then stable;
  - encrypted backups;
  - web admin console: view, plus common account, device, release and alert actions;
  - one-shot install script.
- **Multiple relays:** register several relays, and clients pick the best by measurement.
- **Local protection:** an optional "app password" must be entered before QRDesk opens.
- **Session encryption:** end-to-end, with a separate key for each direction; the content of TCP tunnels and RDP is encrypted too (when both sides run a current version).

## 5. macOS virtual display and privacy screen

### Virtual display

RustDesk has no virtual display on macOS. QRDesk implements one with the system's own CGVirtualDisplay, so **no driver and no HDMI dummy plug are needed**.

- **Macs with no monitor:** a Mac mini or Mac Studio without a monitor can be controlled remotely in high definition, and its resolution can be set normally.
- **Matches the controlling screen:**
  - on connect, the controlling side tells the host its main screen's size and scale, and the host creates a virtual display with the same proportions;
  - HiDPI (Retina) is supported, up to 6144×3840 pixels;
  - whether you connect from a 4K monitor or a laptop, the picture fills the window exactly, with no black bars.
- **Second screen:**
  - during a session you can add a temporary second screen to the Mac, shown in its own window on the controlling side, and choose which side of the main screen it sits on;
  - it is removed automatically when the session ends;
  - if the app crashes, a leftover virtual display is cleaned up on the next start.
- **Persistent or temporary:**
  - up to 4 displays, each persistent (present from boot) or only for the duration of a session;
  - manage them from the tray, the settings page or the command line (`QRDesk --vdisplay`).
- **Stable identity:** each virtual display has a stable identity, so macOS remembers its arrangement and resolution.

### Privacy screen

- When on, the host's physical screens go black and local keyboard and mouse input is blocked, so nobody nearby can see what is being done remotely.
- The controlling side can turn it on during a session, and the person at the host can turn it on with one click in the prompt window.

## 6. IPv6 direct connections and self-hosting on IPv6

Many home broadband lines have public IPv6, while IPv4 often sits behind the carrier's NAT. QRDesk is optimized for exactly this.

- **Direct IPv6:**
  - when both sides have public IPv6, they connect directly over IPv6 (KCP over UDP), even if IPv4 can only use the relay;
  - only global unicast addresses are forwarded, and no third-party STUN server is used.
- **Server on IPv6:**
  - the signaling server and the relay can listen on IPv6;
  - on hosts with several IPv6 addresses, the relay replies from the address each packet was sent to, so clients don't miss replies sent from the wrong source address.
- **Built-in DDNS:**
  - the server updates its own DNS records, both A (IPv4) and AAAA (IPv6);
  - providers: Alibaba Cloud, Tencent Cloud DNSPod, Huawei Cloud and Cloudflare;
  - configure it in the web admin console; records are updated when the address changes, and failures raise alerts;
  - when the IPv6 prefix of a home line changes, the domain name follows.
- **Troubleshooting:** both ends log lines starting with `IPv6`, so you can see at a glance which path a session used.

## 7. User interface

- Paid-feature entry points that don't work in upstream's open-source build are removed.
- Left-hand navigation: Home / My devices / Recent / Favorites / LAN; devices shown as cards or a list.
- Settings grouped by purpose: General, Incoming access, Remote control, Network, Account & security, Updates, About.
- First-run wizard.
- The session toolbar is reduced to four menus: Display, Quality, Input, Session; a connection status button opens the connection panel.

## 8. AI assistants (MCP)

An AI program that supports MCP can see and operate remote sessions you have already opened: screenshots, mouse, keyboard and clipboard text.

- Off by default; it communicates only on this computer and opens no network port.
- You approve the program and each session separately, and can stop it at any time.
- The AI yields while you use the mouse or keyboard yourself.
- The controlled side shows a mark, and can refuse AI operation.

## 9. Control from a browser

Control the devices of your account from a browser, on a computer without QRDesk. The entrance on the server and the switch on each device are both **off by default**.

- The administrator opens the entrance on the server; it has a host name, a port and a certificate of its own. On the device to be controlled, turn on Settings › Incoming access › "Allow control of this device from a browser".
- Signing in takes the account, the password and a 6-digit code from an authenticator app; the first time, the authenticator is set up with a setup code from the administrator.
- Picture, keyboard, mouse and clipboard text are end-to-end encrypted and go through your own relay; the server does not see them. The page itself does come from the server, so turn this on only if you trust that server.
- No file transfer, sound, terminal or tunnels. A device can ask for its own password as well.
- Needs a current version of Chrome, Edge or Safari.
- Server settings: "Browser controller" in [server/docs/environment-variables.md](server/docs/environment-variables.md).

## Supported platforms

| Platform | Status |
|---|---|
| Windows 10/11 x64 | Supported, tested |
| macOS 12.3+ (Apple Silicon) | Supported, tested; Intel Macs untested |
| Ubuntu 24.04 / 26.04 x86_64, GNOME on Wayland | Supported and tested. No privacy screen or managed virtual displays yet; other distributions, desktops and X11 sessions are untested |
| Android 5.1+ (arm64) | Supported (APK from v1.1.0): controls other computers and can be controlled (needs the screen-recording and accessibility permissions). Tested on few devices; some desktop features (privacy screen, virtual displays, dropping files, …) are not on the phone |
| iOS | **Not supported.** The upstream code is still in the repository, but whether it builds or works has not been checked. Please don't file issues about it |
| Server | Linux x86_64 + systemd (tested on Ubuntu 22.04 / 24.04) |

## Quick start

1. **Deploy the server:** follow [docs/install-server.en.md](docs/install-server.en.md) to install QRDeskServer and QRDeskRelay on a Linux server. The account API uses HTTPS: with a domain you can use a certificate from a public CA; without one, the server generates a certificate authenticated by its Key, and clients just enter the IP address and the Key.
2. **Install the client:** download the Windows installer, the macOS zip or the Ubuntu `.deb` from [Releases](https://github.com/JoshuaHKU/QuickRemoteDesk/releases), then follow [docs/install-client.en.md](docs/install-client.en.md). On a Mac, grant Screen Recording and Accessibility permissions.
3. **First launch:** enter the server's domain name or IP address and the Key in the wizard and test connectivity item by item. Then sign in, and the devices on your account appear in "My devices".

## Layout

| Path | Contents |
|---|---|
| `client/` | Client (Rust + Flutter) |
| `server/` | Server (Rust): QRDeskServer, QRDeskRelay, QRDesk-utils, plus the systemd units, the install script `install.sh` and the upgrade script `upgrade.sh` |
| `web/` | The browser page (Rust compiled to WebAssembly, plus JavaScript); the generated files are in `server/src/web/page/` |
| `release-tools/` | Release signing tool `qrd-sign.py` (for automatic updates) |
| `docs/` | Documentation, see below |

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.en.md](docs/architecture.en.md) | Detailed design: components, ports, protocol extensions, account and device API, release distribution, admin console, security model |
| [docs/install-server.en.md](docs/install-server.en.md) | Server installation: building, directories and accounts, TLS certificates, systemd, firewall |
| [docs/install-client.en.md](docs/install-client.en.md) | Client installation: Windows, macOS, Linux, first-run wizard, installers with a preset server |
| [docs/operations.en.md](docs/operations.en.md) | Operations: accounts, devices, access records, alerts, release distribution, backup and restore, upgrades, version compatibility, logs and troubleshooting |
| [docs/build.en.md](docs/build.en.md) | Building the client and server from source |
| [docs/manual/en/user-manual.html](docs/manual/en/user-manual.html) | User manual (illustrated): installation, connecting, remote control, control from a browser, file transfer, settings, AI assistant (MCP), troubleshooting |
| [docs/manual/en/install-guide.html](docs/manual/en/install-guide.html) | Installation and maintenance guide (illustrated): server deployment, ports and certificates, client distribution, admin console, publishing releases, backup and troubleshooting |
| [server/docs/environment-variables.md](server/docs/environment-variables.md) | Every server option and environment variable |

"doc NN" in code comments refers to internal design documents that are not published; the comments state their reasons and can be read without them.

The two illustrated manuals are HTML files, which GitHub shows only as source: download the whole `docs/manual/` folder and open them in a browser, or get the PDF versions (Chinese and English) from the assets of a [release](https://github.com/JoshuaHKU/QuickRemoteDesk/releases).

## License

This project is released under the [GNU AGPL-3.0](client/LICENCE). RustDesk's copyright belongs to its authors, and the modifications in this repository are likewise offered under AGPL-3.0. If you modify it and offer it as a service to others, the AGPL requires you to provide the corresponding source code to those users.

"RustDesk" is the name of its owner. QuickRemoteDesk is not affiliated with the official RustDesk project.
