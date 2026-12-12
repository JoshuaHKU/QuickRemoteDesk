[中文](install-client.md)

# Client installation

QRDesk supports Windows 10/11 (x64) and macOS 12.3 and later (tested on Apple Silicon; Intel Macs not tested). The same program can both control other machines and be controlled; to use it long-term as a controlled device, install the service.

The client has no built-in server. On first launch a wizard pops up asking for your own server (for deployment see [install-server.en.md](install-server.en.md)).

## 1. Windows

1. Run `QRDesk-<version>-install.exe` and follow the prompts (default `C:\Program Files\QRDesk`). The installer registers the Windows service, Start menu entries and the uninstall entry.
2. You can also skip installation and run `QRDesk.exe` from the portable package (`-portable.zip`) directly. The portable version can only be controlled while the current user is logged in, and cannot update automatically.

### 1.1 Installers with a preset server

Rename the installer to a file name carrying the server information; the configuration is written automatically during installation and the first step of the wizard is skipped:

```
QRDesk-host=rd.example.com,key=<server-public-key>,.exe
```

- When the port is not the default, use `+` instead of `:` (Windows file names cannot contain colons): `host=rd.example.com+21116`.
- You can also add `relay=` and `api=`. The final comma is a terminator, which prevents the `(1)` that Windows appends to duplicate file names from getting mixed into the Key.
- Such an installer contains your server address and Key; distribute it internally only and do not publish it.

### 1.2 Silent installation

```bat
QRDesk-host=rd.example.com,key=<public-key>,.exe --silent-install
QRDesk.exe --silent-install path=D:\Apps\QRDesk
```

### 1.3 Command line (requires administrator, and must be installed)

```bat
"C:\Program Files\QRDesk\QRDesk.exe" --get-id
"C:\Program Files\QRDesk\QRDesk.exe" --password <permanent-password>
"C:\Program Files\QRDesk\QRDesk.exe" --option custom-rendezvous-server rd.example.com
```

## 2. macOS

1. Unzip `QRDesk-<version>-macos.zip` and drag `QRDesk.app` to Applications.
2. On first launch, install the service when prompted (requires an administrator password). The service lets QRDesk be controlled at the login window and when nobody is logged in, and handles automatic updates, log-out and authenticated restarts.
3. In System Settings › Privacy & Security, grant QRDesk three permissions: **Screen Recording**, **Accessibility** and **Input Monitoring**. A banner on the home page lists any that are missing; clicking it opens the corresponding settings page, and the status refreshes every 2 seconds.
4. An app you built yourself from the public source and that is not notarized will be blocked by Gatekeeper on first launch: right-click › Open in Finder, or run `xattr -dr com.apple.quarantine /Applications/QRDesk.app`.

### 2.1 Command line

```bash
sudo -H /Applications/QRDesk.app/Contents/MacOS/QRDesk --option custom-rendezvous-server rd.example.com
/Applications/QRDesk.app/Contents/MacOS/QRDesk --vdisplay status   # virtual display; do not use sudo
```

`--option` must be used with `sudo -H`, otherwise it writes to root's configuration directory.

### 2.2 FileVault

A Mac with FileVault enabled stops at the pre-boot unlock screen after a restart, when no program can access the network yet. To restart such a Mac remotely, choose "Restart..." in the session menu: QRDesk performs an authenticated restart (`fdesetup authrestart`, requires the service to be installed), and after the restart the Mac goes straight to the login window and comes online.

## 3. First-run wizard

1. **Server**: enter the domain or IP address (e.g. `rs.example.com` or `192.168.1.10`) and the Key (the contents of the server's `id_ed25519.pub`). With an IP address **the Key is required**: the account API's certificate is verified with it. You can also paste a configuration string. Under "Advanced" you can specify the port, relay and API address separately.
2. **Test connection**: checks in turn the signaling port and Key, relay TCP, relay UDP (failure is only a warning; it falls back to the TCP relay), and the HTTPS API's certificate and server signature. Each failed item gives a reason, for example "The certificate does not cover this domain" or "The server's certificate is bound to a different Key" (the Key is wrong, or this is not your server). When the certificate was not issued by a public CA (or the private CA built into internal builds) but authenticated by the server key, the result says "certificate verified with the Key". Once the HTTPS API item passes, and the server keeps a relay list, the result also lists those relays one by one: this device's latency, whether UDP works, and "fastest" on the fastest one; a relay with only IPv6 addresses shows "unreachable (no IPv6 on this device)" when this device has no IPv6.
3. **Log in** (can be skipped): after logging in, this device is bound to the account; devices of the same account connect to each other without a password and appear automatically in "My devices".

Afterwards you can change the server and re-run the tests in Settings › Network.

## 4. Everyday use

| Feature | Location |
|---|---|
| Local ID, one-time password, device name | The local device card on the home page (the name can be edited in place) |
| My devices / Other devices | "My devices" in the navigation bar. Devices of your account are listed by the server; "Other devices" are address book entries not belonging to your account. Cards under Recent, Favorites and LAN show the device name from your account's roster when no alias is set, and the ID only when the name is unknown |
| Connect, view, transfer files, wake, restart, upgrade | Buttons and the "⋯" menu on the device card. An offline device that can be woken shows "Remote wake" (this computer sends the magic packet when it is on the same subnet, otherwise the server picks an online device of the account on that subnet to send it); when neither is possible it shows "Not wakeable" |
| In-session quality, display, input and session actions | Toolbar at the top of the remote window; Ctrl+Shift+M (⌘⇧M on macOS) collapses the toolbar |
| Controlled-side permissions and disconnecting | The controlled-side prompt window; it cannot be closed while there is a connection, but can be collapsed into a small edge-docked strip or minimized. A few seconds after a connection is authorized it gets out of the way by itself: minimized to the Dock on macOS, collapsed into the strip on Windows; a new connection, an incoming call or the last disconnect restores it. On devices that support a privacy screen, "Privacy screen now" hides this screen from the other side at once |
| Permanent password, permission defaults, privacy screen, virtual display | Settings › This device |
| Connection path (Automatic / Prefer direct (private network) / Always relay), Enable IPv6 P2P connection, Enable UDP hole punching, Disable UDP | Settings › Network › Advanced (see 4.1 below) |
| Share the clipboard between remote devices of your account only | Settings › Remote control › Session windows. On by default: with several devices of your account open at once, text or an image copied on one can be pasted into another (this computer must be signed in; at most 8 MB per item); turned off, the clipboard is only synchronized between this computer and each device |
| Updates | When a new version is available, "New version bN" appears in the navigation bar; automatic updates can be enabled in Settings › Updates (installed only between 2 and 5 am when there is no session), which also shows this device's update channel and the release date. At its first update check the device remembers the channel the server assigns (stable / test); from then on a stable device accepts only stable releases |
| App password | Settings › Account & security (see 4.2 below) |
| Diagnostics | Settings › About › Copy diagnostic information (contains no keys or passwords) |

### 4.1 Network options

- **Enable IPv6 P2P connection**: when both sides have public IPv6, connect directly over IPv6 even if IPv4 needs a relay. While not set by hand it follows the server: on if the server forwards IPv6 addresses (QRDeskServer does by default). Not used when the connection path is "Always relay". Sessions over IPv6 show the path "direct (IPv6)" in Recent and in the session stats bar.
- **Relay choice**: when the server has several relays, the client measures this device's latency to each in the background (30 seconds after start, then every 10 minutes, and after a network change); when connecting, the server picks the relay by the sum of both ends' latencies, and an alternate is tried if it cannot be reached. Nothing needs to be set. With a relay server entered under "Advanced", this device always uses that one when it is the controlled side.
- **Enable UDP hole punching**: IPv4 UDP hole punching, off by default for a self-hosted server; worth trying on networks where IPv4 sessions often end up on the relay.
- **Disable UDP**: this device registers with the server and stays online over TCP instead, for networks that block or limit UDP.
- **Moving to a better path during a session**: a session starts on whichever path connects first (usually a picture in under a second), then measures the peer's other addresses in the background (for example private addresses on the same LAN or VPN) and, if one is clearly better, moves the session to it mid-way without dropping or signing in again; if it turns out worse it switches back within 15 s. The next connection to the same device takes the last result on the current network into account. Both sides need a version that supports it; it can be turned off from the command line with `--option qrd-path-migrate N` (`sudo -H` on macOS).
- When the local network changes during a session (Wi-Fi switch, VPN up or down), a session with a spare path simply resumes on it; otherwise, if the picture stalls for more than 2.5 s (6 s for a session with path switching), the session reconnects and selects a path again by itself.

### 4.2 App password

Settings › Account & security › tick "App password" and set a password (at least 4 characters). From then on QRDesk asks for it every time it starts, before the main window is shown or a connection can be made; a `qrdesk://` connection link opened while locked is opened automatically after unlocking.

- It protects only QRDesk's own windows on this computer: other people can still connect to this computer under the usual rules, and the controlled-side prompt window still appears.
- Once unlocked it stays unlocked until QRDesk is fully quit (closing the main window or sending it to the tray does not count). Lock the screen or quit QRDesk when you leave the computer.
- Five wrong attempts in a row lock it for 10 minutes, and restarting the app does not lift the lock. Changing or turning off the app password needs the current one.
- The password is stored only as a hash in `QRDesk_applock.json` in this computer's configuration directory, is never sent to the server and cannot be recovered. **Forgotten password**: quit QRDesk, delete that file (other settings are kept) and open QRDesk again.
- It is not encryption: the device list, sign-in state and other settings are stored as before, and anyone who can modify this user's configuration directory can remove it. Not available on mobile.

## 5. File locations

| Item | macOS | Windows |
|---|---|---|
| Program | `/Applications/QRDesk.app` | `C:\Program Files\QRDesk` |
| User configuration | `~/Library/Preferences/com.quickremotedesk.QRDesk/` | `%APPDATA%\QRDesk\config\` |
| App password, path memory | `QRDesk_applock.json`, `qrd_pathmem.json` in the user configuration directory | Same |
| Logs: main window and outgoing sessions (controlling side) | `~/Library/Logs/QRDesk/` | `%APPDATA%\QRDesk\log\` |
| Logs: controlled process (controlled side) | `~/Library/Logs/QRDesk/server/` | `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\` (runs as SYSTEM; read it from an elevated Command Prompt) |
| Logs: service | `/var/root/Library/Logs/QRDesk/service/` | `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\service\` |
| Service | LaunchDaemon `com.quickremotedesk.QRDesk_service`, LaunchAgent `com.quickremotedesk.QRDesk_server` | Windows service `QRDesk` |

Logs are split into subdirectories by process (`server`, `service`, `cm`, `tray`; the main window logs directly in the log directory), one file per day, 31 kept. For connection problems look at both sides: the main window's log on the controlling side, the `server` subdirectory on the controlled side. See section 10 of [operations.en.md](operations.en.md) for search examples.

## 6. Uninstalling

- Windows: uninstall QRDesk in Settings › Apps.
- macOS: uninstall the service in QRDesk's settings, then move `QRDesk.app` to the Trash; if needed, delete the configuration and log directories listed above.
