[中文](install-client.md)

# Client installation

QRDesk supports Windows 10/11 (x64), macOS 12.3 and later (tested on Apple Silicon; Intel Macs not tested) and Ubuntu 24.04 / 26.04 (x86_64, GNOME on Wayland). The same program can both control other machines and be controlled; to use it long-term as a controlled device, install the service.

The client has no built-in server. On first launch a wizard pops up asking for your own server (for deployment see [install-server.en.md](install-server.en.md)).

## 1. Windows

1. Run `QRDesk-<version>-install.exe` and follow the prompts (default `C:\Program Files\QRDesk`). The installer registers the Windows service, Start menu entries and the uninstall entry. If it says at the end that the installation is incomplete, some files were in use and could not be replaced: close QRDesk, including its icon in the notification area, and install again; if that does not help, restart the computer first. A silent installation shows no window but ends with a failure code.
2. You can also skip installation and run `QRDesk.exe` from the portable package (`-portable.zip`) directly. The portable version can only be controlled while the current user is logged in, and cannot update automatically.

The installation directory, the portable zip, `QRDesk.app/Contents/Resources/` on macOS and `/usr/share/qrdesk/` on Linux all carry `LICENSE.txt` (AGPL-3.0), `THIRD_PARTY_LICENSES.txt` and `SOURCE.txt` (how to get the source code).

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

Sound: from macOS 13 on, Settings › Incoming access › "Audio input device" is "System sound" by default, and the other side hears what this Mac is playing. No virtual sound card is needed; it uses the Screen Recording permission above (called "Screen & System Audio Recording" on newer systems). On macOS 12 only an input device can be chosen.

Stop sharing: "Stop Sharing" under the screen sharing indicator in the menu bar ends every connection, and the other side does not reconnect by itself.

### 2.1 Command line

```bash
sudo -H /Applications/QRDesk.app/Contents/MacOS/QRDesk --option custom-rendezvous-server rd.example.com
/Applications/QRDesk.app/Contents/MacOS/QRDesk --vdisplay status   # virtual display; do not use sudo
```

`--option` must be used with `sudo -H`, otherwise it writes to root's configuration directory.

### 2.2 FileVault

A Mac with FileVault enabled stops at the pre-boot unlock screen after a restart. Its data volume is still locked and QRDesk is not running, so nobody can connect to it.

- **Planned restarts**: choose "Restart remote device" in the session menu. QRDesk performs an authenticated restart (`fdesetup authrestart`, requires the service to be installed), and after the restart the Mac goes straight to the login window and comes online. Restarted from the Apple menu or any other way, it stops at the pre-boot screen; the controller says so once, the first time it connects to each FileVault Mac that supports the authenticated restart.
- **Remote unlock after an unplanned restart** (power cut, crash, a restart by the system): macOS lets one SSH login at the pre-boot screen unlock the Mac. The QRDesk controller uses this by itself:
  1. Requirements: Remote Login is on for that Mac (System Settings › General › Sharing); the controller making the connection has been connected to it within the last 90 days and is on the same local network (it can reach the Mac's LAN address).
  2. When the server answers that the device is offline, the controller connects to port 22 on the LAN addresses it remembered and runs the SSH key exchange only. It checks that the host key equals the one the Mac reported earlier over the encrypted session, and sends no password of any kind.
  3. On a match the "Unlock FileVault" dialog opens: type the login password of a FileVault-enabled user on that Mac and click "Unlock". The controller then waits for the Mac to come online (up to 2 minutes) and connects.
  4. The password goes to that one SSH connection only and is never stored or logged; 5 failures within 10 minutes for the same device block further attempts for 20 minutes. An attempt without an explicit success (a dropped connection or no answer, which is also what a successful unlock often looks like) counts as a failure until the Mac comes online, which clears the count. If the host key does not match, the password is not sent and the dialog says the identity does not match.
  5. To turn the detection off, untick "Unlock FileVault Macs waiting at their startup screen when connecting" under Settings › Remote control › Session windows on the controller (local option `qrd-fv-auto`, on by default).

  When a FileVault Mac the controller has recorded does not answer (Remote Login off, not on the same network), the "offline" message gets an extra note, and someone has to type the password at the Mac. For a Mac never connected to (or not within 90 days) the controller does not know it uses FileVault, and there is no extra note.

### 2.3 Sessions at login

When you are connected to a Mac at its login window and log in remotely, macOS ends every process of the login-window session. QRDesk handles this as follows: as soon as the login starts, the host tells the controller it is "switching to the user's desktop" and gives it a hand-over ticket signed with the device key, valid for 90 seconds and usable once. The controller keeps the window and the last frame, shows "Connecting..." and reconnects every 2 seconds; once QRDesk is up on the user's desktop, the ticket lets it in without the password ("Accept sessions via click" still asks for a click). It reconnects within a few seconds of the desktop starting.

There is also an **experimental** switch, `qrd-broker` (off by default). With it on, the connection is held by the root service that runs all the time, so a login, log-out or fast user switch no longer drops it: the picture freezes for a few seconds with "The remote computer is switching to the user's desktop. The connection stays; please wait…". A moved session **needs neither the password nor a click to accept**, even with "Accept sessions via click" and even when it moves to another user's desktop; make sure this suits you before turning it on. The controller must be a version that supports it; older controllers fall back to the ticket reconnect above. To turn it on (to turn it off, use `N` instead of `Y` and run the other two lines again):

```bash
sudo -H /Applications/QRDesk.app/Contents/MacOS/QRDesk --option qrd-broker Y
sudo launchctl kickstart -k system/com.quickremotedesk.QRDesk_service
launchctl kickstart -k gui/$(id -u)/com.quickremotedesk.QRDesk_server
```

Port forwarding (RDP included) does not move to the next desktop: on a log-out or user switch, connections in use break off with an error, and the program has to connect again. Before you upgrade a Mac with this switch on, stop any port forwarding in use; while the old broker has not been replaced yet, a break may look like a normal end.

## 3. Linux (Ubuntu 24.04 / 26.04)

```bash
sudo apt install ./QuickRemoteDesk-<version>-linux-x64.deb
```

Use `apt install` (mind the `./` in front of the file name), not `dpkg -i`: it installs the dependencies too. The system service `qrdesk` starts right away and at every boot; open QRDesk from the application list and complete the wizard (section 4).

As a controlled device:

- **No permission prompt.** Picture and input go through GNOME's own (Mutter) interfaces, without "choose what to share". Desktops other than GNOME fall back to the system's screen-sharing prompt; that is untested.
- **With no monitor attached**, a virtual monitor is created that follows the size and scale of the controlling side's display, and is removed after the session. **With a monitor**, its resolution can be changed from the session's Display menu and is restored when the last connection ends.
- **Login screen**: a machine waiting at the login screen can be connected to, and you can type the password remotely. QRDesk opens a separate login screen in the background for this, so a desktop you sign in to remotely does not appear on an attached monitor.
- **Screen lock**: an authenticated connection unlocks the session, and it is locked again after the last disconnect. If the screen is locked during a session the picture stops; reconnect to bring it back.
- The connection prompt window is shown through Xwayland, which lets it stay on top and remember its position.

Limits: there is no privacy screen and no managed permanent virtual displays; other distributions, desktops and X11 sessions are untested; on an Ubuntu 24.04 virtual machine with very little video memory (such as 16 MB) the local screen may stop refreshing at 1080p, so give it more memory or use a virtio graphics card.

### 3.1 Command line and service

```bash
qrdesk --get-id
sudo qrdesk --password <permanent password>
sudo qrdesk --option custom-rendezvous-server rd.example.com
systemctl status qrdesk          # service state
journalctl -u qrdesk -e          # the service's system log
```

Upgrading: update inside the app (installed by the service, see Settings › Updates), or download the new `.deb` and run `apt install` again. Reinstalling turns a service that was stopped in the app back on. There is no automatic rollback on Linux; to go back, run `sudo apt install --allow-downgrades ./<old>.deb`.

## 3a. Android (arm64, Android 5.1+)

From v1.1.0 the release has `QuickRemoteDesk-<version>-android-arm64.apk`.

- Download it on the phone and open it to install; Android asks to allow installing unknown apps — allow it for this source only.
- Open QRDesk and enter the server address and key as in section 4.
- To be controlled, tap "Start service" on the "Share screen" page, then:
  - allow recording the entire screen;
  - turn on QRDesk's accessibility service in the system settings for remote input;
  - allowing notifications and the overlay is recommended.
- The public APK is signed differently from packages built elsewhere: one cannot be installed over the other; uninstall the old one first.
- With "GitHub releases" enabled on the server, a new APK the administrator publishes shows on the phone's update page; for test builds, turn on "Receive test builds" under "Settings › Software update" and have the administrator put the device on the test channel.

## 4. First-run wizard

1. **Server**: enter the domain or IP address (e.g. `rd.example.com` or `192.168.1.10`) and the Key (the contents of the server's `id_ed25519.pub`). With an IP address **the Key is required**: the account API's certificate is verified with it. You can also paste a configuration string. Under "Advanced" you can specify the port, relay and API address separately.
2. **Test connection**: checks in turn the signaling port and Key, relay TCP, relay UDP (failure is only a warning; it falls back to the TCP relay), and the HTTPS API's certificate and server signature. Each failed item gives a reason, for example "The certificate does not cover this domain" or "The server's certificate is bound to a different Key" (the Key is wrong, or this is not your server). When the certificate was not issued by a public CA (or the private CA built into internal builds) but authenticated by the server key, the result says "certificate verified with the Key". Once the HTTPS API item passes, and the server keeps a relay list, the result also lists those relays one by one: this device's latency, whether UDP works, and "fastest" on the fastest one; a relay with only IPv6 addresses shows "unreachable (no IPv6 on this device)" when this device has no IPv6.
   Without a server, click "Use on the local network only (no server)" at the bottom of the wizard and confirm the explanation to enter LAN mode (section 5.3); the wizard no longer opens at start.
3. **Log in** (can be skipped): after logging in, this device is bound to the account; devices of the same account connect to each other without a password and appear automatically in "My devices".

Afterwards you can change the server and re-run the tests in Settings › Network. With backup ID servers configured, the configuration string ("Export server config") carries an extra `ids` list; on import those backups are saved as manual entries.

## 5. Everyday use

| Feature | Location |
|---|---|
| Local ID, one-time password, device name | The local device card on the home page (the name can be edited in place) |
| My devices / Other devices | "My devices" in the navigation bar. Devices of your account are listed by the server; "Other devices" are address book entries not belonging to your account. Cards under Recent, Favorites and LAN show the device name from your account's roster when no alias is set, and the ID only when the name is unknown |
| Connect, view, transfer files, wake, restart, upgrade | Buttons and the "⋯" menu on the device card. An offline device that can be woken shows "Remote wake" (this computer sends the magic packet when it is on the same subnet, otherwise the server picks an online device of the account on that subnet to send it); when neither is possible it shows "Not wakeable" |
| Drop files into the remote picture, copy and paste files | During a session, drag files into the remote picture: they go to the other side's Downloads folder, nothing is overwritten, a lost connection resumes, and the progress is at the bottom right. For file copy and paste tick "Input › Enable file copy and paste": it works only between Windows computers (both ways); when either side is a Mac or Linux computer, use the file transfer window or drag and drop |
| In-session quality, display, input and session actions | Toolbar at the top of the remote window; Ctrl+Shift+M (⌘⇧M on macOS) collapses the toolbar |
| Connection state and diagnostics | The connection button on the toolbar opens the connection panel: latency, frame rate, bitrate, path; "Session diagnostics" adds the time spent on each stage of the picture, the input round trip and the path changes of this session |
| AI assistant (MCP) | Settings › Remote control › AI assistant (MCP), off by default. Turn it on, click "Copy configuration" and paste it into the MCP configuration of the AI program. The pictures the AI sees are sent to the AI service you use |
| Controlled-side permissions and disconnecting | The controlled side's connection window: change permissions, send a message, disconnect. While the tray icon can be seen it can be closed without ending the connection; while someone waits to be accepted, or the icon cannot be seen, it can only be collapsed into a small edge-docked strip or minimized. A few seconds after a connection is authorized it gets out of the way by itself: while the tray icon can be seen it closes, and the icon's menu shows the window again or disconnects everyone; otherwise it is minimized to the Dock on macOS and collapsed into the strip on Windows and Linux. A new connection, an incoming call or a new message restores it. On Windows the icon counts as visible whenever the tray program runs, also when it is behind the "^" on the taskbar; only while the tray program is not running does the window collapse into the strip. On devices that support a privacy screen, "Privacy screen now" hides this screen from the other side at once |
| Permanent password, permission defaults, privacy screen, virtual display | Settings › Incoming access. Privacy mode offers "Black screen" and "Show a notice" on both macOS and Windows (the text is set in the privacy-screen notice field, which now applies to Windows too); a Windows controlled side with the virtual display driver installed and running also offers "Virtual display". Linux has no privacy screen or virtual display settings yet |
| Enable remote configuration modification | Settings › Incoming access › Permissions. **On by default**: while this computer is being controlled, an authorized controller can use its Settings page and change QRDesk settings (not with view-only access; locked security and network settings still need this computer's administrator password or PIN). Turn it off if nobody should change settings remotely; then the Settings page is dimmed during a session (except with full access) |
| Control from a browser | Settings › Incoming access › From a browser, **off by default** (see 5.4 below) |
| LAN mode, direct IP access, LAN devices with confirmed fingerprints | Settings › Network, Settings › Incoming access › Security, Settings › Remote control › LAN devices (see 5.3 below) |
| Connection path (Automatic / Prefer direct (private network) / Always relay), Enable IPv6 P2P connection, Enable UDP hole punching, Disable UDP | Settings › Network › Advanced (see 5.1 below) |
| Share the clipboard between remote devices of your account only | Settings › Remote control › Session windows. On by default: with several devices of your account open at once, text or an image copied on one can be pasted into another (this computer must be signed in; at most 8 MB per item); turned off, the clipboard is only synchronized between this computer and each device |
| Updates | When a new version is available, "New version bN" appears in the navigation bar; automatic updates can be enabled in Settings › Updates (installed only between 2 and 5 am, with no session, and at least 15 minutes after the computer started; an install you start yourself is not held back), which also shows this device's update channel and the release date. At its first update check the device remembers the channel the server assigns (stable / test); from then on a stable device accepts only stable releases |
| App password | Settings › Account & security (see 5.2 below) |
| Diagnostics | Settings › About › Copy diagnostic information (contains no keys or passwords) |

### 5.1 Network options

- **Enable IPv6 P2P connection**: when both sides have public IPv6, connect directly over IPv6 even if IPv4 needs a relay. While not set by hand it follows the server: on if the server forwards IPv6 addresses (QRDeskServer does by default). Not used when the connection path is "Always relay". Sessions over IPv6 show the path "direct (IPv6)" in Recent and in the connection panel.
- **Relay choice**: when the server has several relays, the client measures this device's latency to each in the background (30 seconds after start, then every 10 minutes, and after a network change); when connecting, the server picks the relay by the sum of both ends' latencies, and an alternate is tried if it cannot be reached. Nothing needs to be set. With a relay server entered under "Advanced", this device always uses that one when it is the controlled side.
- **Relay failover and the read-only list**: after connecting to a relay the controlling side waits at most 30 seconds for the other side to pair, then moves to the next alternate (and reports it to the server, which may alert the administrator). In the Settings › Network › ID/relay server dialog, a read-only list under the relay field shows the relays the server hands out with this device's latency, UDP and the fastest one; leave the field empty to use them.
- **Backup ID servers**: in the same dialog, below the Key, is the "Backup ID servers" list. Backups registered on the server appear by themselves (marked "from the server", cannot be removed); "+" adds one by hand (address, optional API), saved only if it answers with the same Key as the primary. Each row shows whether it is reachable and its latency, and which one the account API is using. When the primary cannot be reached, the device registers, connects and signs in through a backup and moves back once the primary answers, without signing in again (server setup: section 8.4 of [operations.en.md](operations.en.md)).
- **Enable UDP hole punching**: IPv4 UDP hole punching, off by default for a self-hosted server; worth trying on networks where IPv4 sessions often end up on the relay.
- **Disable UDP**: this device registers with the server and stays online over TCP instead, for networks that block or limit UDP.
- **Moving to a better path during a session**: a session starts on whichever path connects first (usually a picture in under a second), then measures the peer's other addresses in the background (for example private addresses on the same LAN or VPN) and, if one is clearly better, moves the session to it mid-way without dropping or signing in again; if it turns out worse it switches back within 15 s. The next connection to the same device takes the last result on the current network into account. Both sides need a version that supports it; it can be turned off from the command line with `--option qrd-path-migrate N` (`sudo -H` on macOS).
- When the local network changes during a session (Wi-Fi switch, VPN up or down), a session with a spare path simply resumes on it; otherwise, if the picture stalls for more than 2.5 s (6 s for a session with path switching), the session reconnects and selects a path again by itself.

### 5.2 App password

Settings › Account & security › tick "App password" and set a password (at least 4 characters). From then on QRDesk asks for it every time it starts, before the main window is shown or a connection can be made; a `qrdesk://` connection link opened while locked is opened automatically after unlocking.

- It protects only QRDesk's own windows on this computer: other people can still connect to this computer under the usual rules, and the controlled-side prompt window still appears.
- Once unlocked it stays unlocked until QRDesk is fully quit (closing the main window or sending it to the tray does not count). Lock the screen or quit QRDesk when you leave the computer.
- Five wrong attempts in a row lock it for 10 minutes, and restarting the app does not lift the lock. Changing or turning off the app password needs the current one.
- The password is stored only as a hash in `QRDesk_applock.json` in this computer's configuration directory, is never sent to the server and cannot be recovered. **Forgotten password**: quit QRDesk, delete that file (other settings are kept) and open QRDesk again.
- It is not encryption: the device list, sign-in state and other settings are stored as before, and anyone who can modify this user's configuration directory can remove it. Not available on mobile.

### 5.3 LAN mode and direct IP access

Without a server, or while it cannot be reached, devices on the same local network can connect by IP address. There are two ways; **prefer the encrypted LAN connection**:

| | Encrypted LAN connection | Direct IP access |
|---|---|---|
| Turned on at the controlled side | Settings › Incoming access › Security › "Allow encrypted LAN connections" (on by default in LAN mode); "LAN port" can be changed | Settings › Incoming access › Security › "Enable direct IP access" (**off by default**); change "Port" and click "Apply" if needed |
| Default port (on the client device, TCP) | 21121 (1024–65535 only, and not 21114–21120) | 21118 |
| Encryption | Encrypted; on the first connection you compare the other device's fingerprint, afterwards a changed key is refused | **Not encrypted**, and the other side does not prove its identity; a "not encrypted" prompt must be confirmed before connecting |
| Other side's password or click-to-accept still needed | Yes | Yes |

**LAN mode**: click "Use on the local network only (no server)" in the first-run wizard, or turn on "LAN mode (no server)" in Settings › Network, and the device stops using a server: devices on the same network segment appear on the LAN page (cards marked "Encrypted LAN", "Plaintext only" or "Fingerprint checked"), and devices on other segments are added by IP or `IP:port` with "+" at the top right of the LAN page. There are no accounts, My devices, automatic updates or access records on a server; install new versions by hand. With a server configured, turning LAN mode on asks first and clears this device's server settings (the sign-in is kept but not used); saving a server later in the wizard or the settings leaves LAN mode.

**Connecting**: type the other device's IP in the connection box, `IP:port` for a non-default port, `[address]:port` for IPv6. Without a port the encrypted port 21121 is tried first and, after 3 seconds without an answer, plaintext 21118 (with the "not encrypted" prompt). The first encrypted connection to a device shows its full fingerprint in the session window: continue only if it matches Settings › About on that device. If the device was reinstalled, the connection is refused with the reason: click "Forget" for it under Settings › Remote control › LAN devices, connect again and compare the new fingerprint. Confirmed devices are kept in `qrd_lan_pins.json` in the user configuration directory. In server mode, when connecting by ID fails and the device is on the local network and accepts encrypted connections, QRDesk offers to connect over the LAN instead; it never switches by itself.

**Points to note**:

- Both ports listen on **all addresses of the device, IPv6 included**. Many home routers let inbound IPv6 through, so the ports may be reachable from the internet: turn them off when not needed, or allow only the local network in the system firewall or router. **Do not** forward 21118 or 21121 on the router.
- On Windows the firewall asks the first time the port is opened: tick "Private networks" only. macOS may ask whether QRDesk may accept incoming connections (choose "Allow"), and newer macOS versions may ask for "Local Network" access. For devices behind a firewall, allow the TCP port in question.
- With direct IP access the picture, keystrokes and clipboard travel in plaintext, and anyone on the same network can eavesdrop or impersonate: use it only on a local network you trust, never on public networks, and turn it off afterwards; use the encrypted LAN connection whenever you can.
- The controlled side still applies its password settings: use a strong permanent password or the one-time password, and click-to-accept for more safety; repeated wrong passwords are refused for a while.
- Sessions over IP or the LAN are reported to the server by the controlled side too, but the server accepts records only from **devices signed in to an account**; devices that are not signed in, and devices in LAN mode, leave no access records.

### 5.4 Control from a browser

When the administrator has opened the browser entrance on the server, you can control the devices of your account from a browser on a computer without QRDesk. This computer has to allow it first:

1. Sign in on this computer and turn on Settings › Incoming access › From a browser › "Allow control of this device from a browser" (off by default; unlock the security settings first). Anyone who can sign in to your account on the server's web page can then control this device without its password, so turn it on only if you trust the server.
2. For one more safeguard, turn on "Also ask for this device's password".

- A browser can only show the screen, use the keyboard and mouse, and sync clipboard text; when both the server and this computer allow file transfer from a browser (off by default), it can also send files to this computer. No sound, terminal, tunnels or recording. Picture and input are end-to-end encrypted and always go through the relay.
- "Accept sessions via click" still needs a click on this computer, and two-factor authentication still asks for its code. With "Use ID whitelisting" on, a browser cannot connect, because it has no ID.
- Turning off "Allow control of this device from a browser" ends browser sessions at once.

How to sign in on the page: section 4.10 of the [user manual](manual/en/user-manual.html). Server settings: [environment-variables.md](../server/docs/environment-variables.md).

## 6. File locations

| Item | macOS | Windows | Linux |
|---|---|---|---|
| Program | `/Applications/QRDesk.app` | `C:\Program Files\QRDesk` | `/usr/share/qrdesk/`, command `/usr/bin/qrdesk` |
| User configuration | `~/Library/Preferences/com.quickremotedesk.QRDesk/` | `%APPDATA%\QRDesk\config\` | `~/.config/qrdesk/` (service: `/root/.config/qrdesk/`) |
| App password, path memory, LAN device fingerprints, FileVault Mac records | `QRDesk_applock.json`, `qrd_pathmem.json`, `qrd_lan_pins.json`, `qrd_fv_peers.json` (what a controller remembers about FileVault Macs: LAN addresses, SSH host public keys and the last user name; no password) in the user configuration directory | Same | Same |
| Logs: main window and outgoing sessions (controlling side) | `~/Library/Logs/QRDesk/` | `%APPDATA%\QRDesk\log\` | `~/.local/share/logs/QRDesk/` |
| Logs: controlled process (controlled side) | `~/Library/Logs/QRDesk/server/` | `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\` (runs as SYSTEM; read it from an elevated Command Prompt) | `~/.local/share/logs/QRDesk/server/` |
| Logs: service | `/var/root/Library/Logs/QRDesk/service/` | `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\service\` | `/root/.local/share/logs/QRDesk/service/` |
| Service | LaunchDaemon `com.quickremotedesk.QRDesk_service`, LaunchAgent `com.quickremotedesk.QRDesk_server` | Windows service `QRDesk` | systemd service `qrdesk` |

Logs are split into subdirectories by process (`server`, `service`, `cm-no-ui`, `cm`, `tray`; the main window logs directly in the log directory), one file per day, 31 kept. For connection problems look at both sides: the main window's log on the controlling side, the `server` subdirectory on the controlled side. See section 10 of [operations.en.md](operations.en.md) for search examples.

## 7. Uninstalling

- Windows: uninstall QRDesk in Settings › Apps.
- macOS: stop the service in QRDesk first, then move `QRDesk.app` to the Trash; dragging it there alone leaves the system service and the setting "Allow my other devices to restart or shut down this computer" behind. If needed, delete the configuration and log directories listed above.
- Linux: `sudo apt remove qrdesk`, or `sudo apt purge qrdesk` to delete the service's configuration too. Delete your own `~/.config/qrdesk` and the logs by hand.
