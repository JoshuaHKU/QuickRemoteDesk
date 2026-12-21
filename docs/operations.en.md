[中文](operations.md)

# Operations manual

All commands in this document are run on the server. `QRDesk-utils` must be run in the data directory as the service account. The data directory is mode 750 and owned by `qrdesk`, so an ordinary admin account cannot `cd` into it: the `cd` has to go inside `sudo -u qrdesk bash -c`. Below it is abbreviated as `U`:

```bash
U() { sudo -u qrdesk bash -c 'cd /home/QRDServer/data && exec /home/QRDServer/bin/QRDesk-utils "$@"' QRDesk-utils "$@"; }
```

`U` runs in the data directory, so give it **absolute paths** to files (manifests, installers), in a place the `qrdesk` account can read (for example `/tmp/qrd-b38/`, directory 755, files 644).

`U` without arguments prints all subcommands. After changing accounts, tokens, bindings, releases, relays, DDNS or the console whitelist, `U` sends SIGUSR1 to QRDeskServer and the service refreshes its in-memory caches immediately; no restart is needed.

## 1. Services

| Operation | Command |
|---|---|
| Status | `systemctl status QRDeskServer QRDeskRelay` |
| Logs | `/home/QRDServer/logs/QRDeskServer.log`, `QRDeskRelay.log` (rotated daily by logrotate, or sooner once a file passes 200 MB (checked hourly); 14 kept) |
| Reload certificate | `systemctl reload QRDeskServer` |
| Restart | `systemctl restart QRDeskServer` (ongoing sessions are not affected: sessions go peer-to-peer or through the relay; restarting the relay `QRDeskRelay` drops all relayed sessions) |
| Self-check | `U doctor --host rd.example.com` (`--host` takes a domain or an IP; the old `--domain` still works); to check ports from outside: `U doctor rd.example.com` |

Before restarting the relay, make sure there are no ongoing relayed sessions (look at recent pairing entries in `QRDeskRelay.log`, or at today's connections on the Home page in the web admin console).

## 2. Accounts

| Operation | Command |
|---|---|
| List | `U user list` |
| Create | `U user add alice` (enter the password interactively, at least 10 characters; do not put the password on the command line) |
| Reset password | `U user passwd alice` |
| Disable / enable | `U user disable alice` / `U user enable alice` (disabling immediately invalidates all of the account's logins) |
| Delete | `U user delete alice` |
| Administrator | `U user admin alice on` / `off` (keep at least one enabled administrator) |
| Devices of an account | `U user devices alice` |
| Manually bind / unbind a device | `U user bind alice <device-id>` / `U user unbind <device-id>` |

Devices are normally bound automatically when the user logs in on the client; `user bind` is for cases where logging in on that device is inconvenient.

## 3. Login tokens

```bash
U token list [alice]                 # 8-character ID, user, device, type, time
U token revoke <ID-prefix>            # revoke one login
U token revoke --user alice          # revoke all logins of this account
U token revoke --device <device-id>   # revoke the logins on one device
```

Web admin console sessions (type `web`) are listed and revoked here as well.

## 4. Access records and alerts

```bash
U audit list --limit 50
U audit list --device <device-id> --kind conn|file|alarm
U audit purge --days 90
```

- Records are kept for 180 days by default (`AUDIT_RETENTION_DAYS`) and purged once an hour.
- Users configure notification channels (WeCom, Bark, generic Webhook) in the client under Settings › Account & security › Alert settings; alerts are sent to the account that owns the device. The server's own alerts (certificate about to expire, admin console logins, changes made in the admin console) are sent to all administrators.
- Requests to generic webhooks are signed in the [Standard Webhooks](https://www.standardwebhooks.com/) format: the headers `webhook-id` (the same when a notification is retried, so it can be used to drop duplicates), `webhook-timestamp` and `webhook-signature`. The secret (starting with `whsec_`) is shown, copied or replaced in the client's alert settings; give it to the receiver for verification. Channels added earlier get their secret the next time they are saved; until then their notifications are not signed.
- Server alarms for the cluster and relays: 2012 the primary / backup mirror peer is unreachable or recovered (pushed), 2014 a cluster request was refused (recorded only), 2015 one device ID is a different installation on the two servers (pushed), 2016 controllers reported the same relay failing twice within 30 seconds (pushed, at most once per relay per 10 minutes); see sections 8.3 and 8.4.
- Notification destinations must not resolve to a private network, loopback or this server. If you really need to deliver to a receiver on the internal network, list its host name in `NOTIFY_ALLOW_HOSTS`.

## 5. Release distribution

### 5.1 Publishing a release

Releases are signed with an offline release private key; the server only stores and distributes them. Each release needs three files: the installer, `manifest.json` and `manifest.sig`.

```bash
U release add /tmp/qrd-b38/manifest.json /tmp/qrd-b38/manifest.sig /tmp/qrd-b38/QRDesk-1.0.0-b38-macos.zip --pubkey <release-public-key>
U release list
```

- The release public key can also be placed in `release.pub` in the data directory or in the environment variable `QRD_RELEASE_PUBKEY`.
- `release add` first verifies the signature and sha256, and refuses to store the release if either fails.
- Sign with `release-tools/qrd-sign.py` (requires `pip install cryptography`), run on your own computer; do not put the private key file on the server:

  ```bash
  python3 release-tools/qrd-sign.py keygen ~/qrdesk-release.key      # once; the printed public key is used to build the client (QRD_RELEASE_PUBKEY)
  python3 release-tools/qrd-sign.py sign ~/qrdesk-release.key QRDesk-1.0.0-b38-macos.zip \
          --platform macos-arm64 --version 1.0.0 --build 38 --channel test \
          --notes-zh "修正……" --notes-en "Fixes ..."      # writes manifest.json and manifest.sig
  python3 release-tools/qrd-sign.py pubkey ~/qrdesk-release.key      # show the public key again
  python3 release-tools/qrd-sign.py verify <release-public-key> manifest.json manifest.sig QRDesk-1.0.0-b38-macos.zip
  ```

  `--min-from N` keeps devices below build N from upgrading to this release automatically (use a number lower than this build, for example the first build compiled with `QRD_RELEASE_PUBKEY`; with this build's own number no existing device would get it); `--out` sets the output directory. A Windows package is the QRDesk installer (.exe) of that build; a Linux package is that build's `.deb` (`--platform linux-x64`). Keep the private key file offline and backed up: losing it means rebuilding and reinstalling every client by hand.

  **Signing time `issued_at`**: the tool writes the signing time in Unix seconds into the manifest. Manifests for build 35 and later must carry it, or both the server (`release add` / `reissue`) and the clients refuse them; clients also refuse a manifest older than 180 days or more than a day ahead of their clock. So when the latest release is about 5 months old with nothing newer, sign the same installer again and renew it with `U release reissue` (see 5.2); otherwise every device stops accepting it once the manifest is 180 days old. For the manifest fields and signature algorithm see section 6.1 of [architecture.en.md](architecture.en.md).

  **macOS self-update needs a stable code-signing identity**: a macOS package is a zip with a single `QRDesk.app` whose `CFBundleVersion` equals the build, and every build must be signed with the **same** code-signing identity (a Developer ID, or a code-signing certificate of your own). An unsigned app cannot be published as an update (the tool refuses it); an ad-hoc signature (`codesign -s -`) has a designated requirement that changes with every build, so clients refuse it and the Screen Recording and Accessibility grants are lost after the update. How to sign: section 2.2 of [build.en.md](build.en.md). The tool must run on a Mac to check the app and record its designated requirement (`macos_requirement`) in the manifest; signing a macOS package on another system fails unless you add `--no-macos-requirement` (clients then skip the identity check, which is weaker and not recommended).
- Build numbers must strictly increase; do not reuse numbers that were withdrawn either.

### 5.2 Channels and staged rollout

```bash
U release target <device-id> test      # this device receives test releases
U release target <device-id> stable    # back to the stable channel (default)
U release reissue /tmp/qrd-b38-stable/manifest.json /tmp/qrd-b38-stable/manifest.sig --pubkey <release-public-key>   # replace with a newly signed manifest (promote, renew)
U release withdraw macos-arm64 26   # withdraw; no longer distributed
U release status                    # each device's build and the result of its last upgrade
```

The server caches its answer to "is there a new version" for 60 seconds; devices learn about new versions through their heartbeat and usually show the notice within two or three minutes.

- **Promoting a test release**: the channel is part of the signed manifest and clients check it, so changing the server's record is not enough. Sign the **same installer** again with `--channel stable`, then run `U release reissue <new manifest.json> <new manifest.sig> --pubkey <release-public-key>`. `reissue` verifies the signature and requires the new manifest's file name, size, sha256 and version to be exactly the same as before (release notes and `--min-from` may change), then replaces the manifest and signature; the channel follows the new manifest. For a test release that carries `issued_at`, `U release promote` and the console's "Promote" refuse (`needs_resign`); older manifests without `issued_at` can still be promoted with `U release promote <platform> <build>`. Every `release` subcommand exits with status 1 on error and writes the error to stderr.
- **Renewing**: likewise sign the same installer again (same channel) and run `release reissue`; the manifest's `issued_at` becomes the new signing time.
- **Devices remember their channel**: at its first update check a device remembers the channel the server reports (local option `qrd-update-channel`), and from then on a stable device accepts only stable manifests. To move a device that has already checked for updates from stable to test, run `release target <device-id> test` and also set `--option qrd-update-channel test` on that device (`sudo -H` on macOS, an elevated command prompt on Windows); moving from test back to stable needs only the server change. For a new device, run `release target` before its first update check.

### 5.3 When devices upgrade

- Devices with automatic updates enabled: installed automatically between 2 and 5 am local time when there is no session.
- At other times: the user clicks "New version bN" in the navigation bar; or a controlling device of the same account pushes it via "Upgrade" in the device card menu or "Update this device" in the session menu.
- If the new version fails to confirm it is healthy within 5 minutes after installation, it rolls back automatically, and `release status` shows `rolled_back`.

## 6. Backup and restore

### 6.1 Enabling encrypted backups

Backups are encrypted with `age`. The server holds only the **public key**; the private key used for decryption is kept offline, so stolen backup files cannot be read.

```bash
sudo apt install age
# On your own computer, generate a key pair and keep the private key offline (e.g. in a password manager); do not put it on the server
age-keygen -o backup-identity.txt          # the "public key: age1..." in the output is the public key
# On the server:
echo 'age1...' | sudo -u qrdesk tee /home/QRDServer/data/backup-recipients.txt
sudo cp server/systemd/qrdesk-backup.service server/systemd/qrdesk-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now qrdesk-backup.timer
sudo systemctl start qrdesk-backup.service && ls -l /home/QRDServer/backup/
```

A backup runs daily at 03:30 and the 14 most recent are kept. A backup includes: the database (a consistent copy made with `VACUUM INTO`), the server key pair, `release.pub`, `.env`, `secret.key` (opens the DDNS secrets in the database, section 8.2), the TLS files, and each release's manifest and signature (not the installers themselves; archive those separately). The key-bound certificate `qrd-tls-pinned.crt` / `.key` is not in the backup and does not need to be: the service makes a new one at start (with a new fingerprint, see section 4 of [install-server.en.md](install-server.en.md)). The backup also includes the relay's `blacklist.txt` and `blocklist.txt` when present.

When `install.sh` installs or upgrades and `data/backup-recipients.txt` exists and `age` is installed, it enables `qrdesk-backup.timer` by itself; otherwise it ends with a clear "not enabled" and the reason (a timer already enabled is never turned off).

Backup files are 0640 (owner `qrdesk`) by default, a `.part` file being written is 0600, a newly created backup directory is 0750, and the backup unit sets `UMask=0027`. To change the file mode, set `Environment=QRD_BACKUP_FILE_MODE=0600|0640|0644` in a drop-in for `qrdesk-backup.service` (any other value means 0640).

### 6.2 Read-only backup pulling (optional)

`server/systemd/qrdesk-backup-serve` is an SSH forced command: in the `authorized_keys` of a read-only account `qrdesk-backup`, write

```
restrict,command="/usr/local/bin/qrdesk-backup-serve" ssh-ed25519 AAAA... backup-pull
```

That key can then only `list` backups and `get <file-name>`, and cannot run any other command.

The account must be able to read the backup files. Adding it to the `qrdesk` group would also let it read `data/`, which is not recommended. The backup directory is 0750 and the files 0640; grant just this account with ACLs: `setfacl -m u:qrdesk-backup:rx /home/QRDServer/backup`, plus a default ACL so later files are readable too: `setfacl -d -m u:qrdesk-backup:r /home/QRDServer/backup`. If it reads the files only through the "other" bits, set `QRD_BACKUP_FILE_MODE=0644` instead.

### 6.3 Restoring

1. Following [install-server.en.md](install-server.en.md), install a server of the same or a newer version, **but do not start it yet**.
2. On the computer that holds the private key, decrypt: `age -d -i backup-identity.txt qrdesk-backup-<time>.tar.gz.age | tar xzf - -C <temp-dir>`, check the `BACKUP-INFO.txt` inside, and copy the directory to a place on the server only root can enter, for example `/root/qrd-restore` (not under `/tmp` or another directory anyone can write to: someone could create a directory of that name first and swap the database and key being restored).
3. On the server (as root):

```bash
systemctl stop QRDeskServer
D=/home/QRDServer/data; R=/root/qrd-restore
install -o qrdesk -g qrdesk -m 0644 $R/db_v2.sqlite3 $D/db_v2.sqlite3
rm -f $D/db_v2.sqlite3-wal $D/db_v2.sqlite3-shm
install -o qrdesk -g qrdesk -m 0600 $R/id_ed25519 $D/
install -o qrdesk -g qrdesk -m 0644 $R/id_ed25519.pub $D/
[ -f $R/release.pub ] && install -o qrdesk -g qrdesk -m 0644 $R/release.pub $D/
[ -f $R/.env ] && install -o qrdesk -g qrdesk -m 0600 $R/.env $D/
[ -f $R/secret.key ] && install -o qrdesk -g qrdesk -m 0600 $R/secret.key $D/
[ -d $R/releases ] && cp -r $R/releases $D/ && chown -R qrdesk:qrdesk $D/releases
install -o root -g qrdesk -m 0640 $R/tls/key.pem /home/QRDServer/tls/
install -o root -g qrdesk -m 0644 $R/tls/fullchain.pem /home/QRDServer/tls/
systemctl start QRDeskServer
shred -u $R/id_ed25519 $R/tls/key.pem; rm -rf $R
```

4. The backup holds only manifests and signatures, not the installers. Put each installer from your archive into `/home/QRDServer/data/releases/<platform>/<build>/` (same file name as `file` in that directory's `manifest.json`) and `chown qrdesk:qrdesk` it. Do not use `release add`: the database already has these builds and refuses them. Withdraw releases whose installer you no longer have: `U release withdraw <platform> <build>`.

**`id_ed25519` must be restored to the original one**: it corresponds to the Key entered in every client; if it changes, every client's configuration has to be updated one by one. Restore `secret.key` together with the database; otherwise the DDNS secrets in the database cannot be opened and have to be entered again in the console.

We recommend a restore drill once a quarter: restore on a temporary machine following the steps above and confirm that you can log in and that the device roster and access records are complete.

## 7. Upgrading the server

1. Build the new version ([build.en.md](build.en.md)) and run `cargo test` on a test machine first.
2. Put the new binaries in `/home/QRDServer/bin/` (back up the old ones first, for example `cp -p QRDeskServer QRDeskServer.prev`): use `sudo install -o root -g root -m 0755 <new program> /home/QRDServer/bin/`, or `rm` the old file and then copy. A plain `cp` over a running program fails with `Text file busy`. When upgrading by hand from v1.0.3 or earlier, also change the log directory and install the new logrotate file: `chown root:qrdesk /home/QRDServer/logs && chmod 750 /home/QRDServer/logs`, then `cp server/systemd/qrdeskserver.logrotate /etc/logrotate.d/qrdeskserver`. When upgrading by hand from v1.0.4 or earlier, also run `chmod 600 /home/QRDServer/data/id_ed25519` (older versions wrote it 0644, following the umask) and install the drop-in that makes logrotate check hourly, as in section 5 of [install-server.en.md](install-server.en.md) (`install.sh` does both).
3. `systemctl restart QRDeskServer`; if the relay has changed, `systemctl restart QRDeskRelay` after confirming there are no relayed sessions.
4. Run `U doctor --host rd.example.com` and check the logs for `ERROR`.

If you installed with `install.sh`, running the same `install.sh` command again from `server/` does steps 2 and 3 (the old programs are kept as `.prev`; add `--restart-relay` when the relay has to be restarted).

When the database schema changes, the service migrates it automatically on start; `QRDesk-utils` refuses to operate on an old schema and asks you to start the service first.

With primary and backup ID servers (section 8.4), upgrade both to the same version: the signature format of cluster requests changes with versions, and two different versions refuse each other (alarm 2014).

### 7.1 Version compatibility

- Build the server and the clients from the same version of the source where possible. Clients hide features the server's signed caps do not list, so upgrading the server first and the clients afterwards is the safest order; the other way round, a new client on an old server merely lacks the new features (for example direct IPv6 or the local wake decision). See section 10 of [architecture.en.md](architecture.en.md).
- The compatibility switches default to the strictest setting: `QRD_LOGIN_PLAIN=N` (login must be encrypted), `QRD_RDV_ONLY=Y` (signaling accepts only the rdv credential issued at login), `QRD_RDV_RAW=N` (one-time proofs only), `QRD_LISTPEERS_TOKEN=Y` (the device roster requires login). Every QRDesk client meets them. If a drop-in or `.env` still carries older settings that relax these switches, remove them and restart the service.
- Two more switches are strict by default as well: `QRD_RDV_P1=N` (same-account access accepts only the new proof bound to the requesting device) and `QRD_SIG_NONCE=Y` (device-signed requests must carry a nonce). Every QRDesk client meets them. An older client without the new proof and nonce signatures cannot check for updates (install a new version by hand) and needs a password even for devices of the same account; setting `QRD_RDV_P1=Y` / `QRD_SIG_NONCE=N` for it weakens security and is not recommended.
- `QRD_RELAY_REQUIRE_KEY` defaults to `N`. With `Y`, a relay request without the Key is refused ("Key mismatch"), as a punch request without it already is; current clients send the Key in this request, but older test builds of the controlling side can no longer be relayed through the server once it is `Y` (hole punching and direct connections still work). Turn it on after every device is updated; it has no effect when the server runs without `-k`.
- Signalling and relays have connection limits (loopback exempt, IPv6 counted per /64 as one source): `QRD_SIGNAL_MAX_CONN` / `QRD_SIGNAL_CONN_PER_MIN` default to 8192 / 240 (total / new connections per source per minute), `QRD_RELAY_MAX_CONN` / `QRD_RELAY_CONN_PER_MIN` to 4096 / 120. One source holds at most 256 at a time (`QRD_SIGNAL_MAX_PER_SOURCE`, `QRD_RELAY_MAX_PER_SOURCE`). Raise them only for very many devices or many devices behind one address.
- The text runtime console on loopback is off by default (`QRD_RUNTIME_CONSOLE=N`); use the admin console and `U` instead.
- Upstream RustDesk clients are not supported; with the default settings they can neither log in nor fetch the device roster.

## 8. Web admin console

Add `QRD_ADMIN_WEB=Y` in a drop-in (by default only localhost may reach it; for LAN access add `QRD_ADMIN_WEB_ALLOW=192.168.1.0/24,...`), restart the service, then visit `https://rd.example.com:21120/admin/` and log in with an administrator account. Pages: Home, Devices, Activity (Access log, Alarms), Accounts (Accounts, Sign-ins), Releases (Releases, Update status), Network (Relays, ID servers, DDNS), System (Health, Certificates, Backup, Service config, Console access, Operation log). The access log can be exported to CSV; see section 8.3 for relays, 8.2 for DDNS and 8.1 for console access.

Opened by IP address (e.g. `https://192.168.1.10:21120/admin/`), the server presents its key-bound certificate and the browser warns that the connection is not secure. Compare the SHA-256 fingerprint in the browser's certificate details with the "Key-bound TLS certificate" section of `U doctor` or the server's start-up log (`key-bound TLS certificate SHA-256 …`), and proceed only if they match. To get rid of the warning, give the server a domain and a CA certificate and open the console by domain.

Changes you can make in the console (everything else is still done with `U`):

| Page | Actions |
|---|---|
| Accounts | Create an account, reset a password, enable / disable (the last enabled administrator cannot be disabled) |
| Devices | Bind to an account, unbind, move between the stable and test channels, register NIC MACs (for remote wake), push an upgrade |
| Releases | Upload a signed release (installer + manifest + signature, checked like `release add`; needs a release public key configured on the server), promote a test release to stable (a release that has to be signed again reports `needs_resign`; use `release reissue`), withdraw a release |
| Activity › Alarms | Mark handled; Home shows the number of unhandled alarms |
| Relays | Add, edit, enable / disable, remove relays, test (TCP and UDP from the server), create, renew or revoke a relay token |
| Network › ID servers | Add, edit, enable / disable, remove backup ID servers (section 8.4) |
| System › Certificates, Backup, Service config | Create a certificate request, upload and publish a certificate, roll back, ACME renewal; back up now; change some service settings and restart the service |
| DDNS | Create, rename, delete configurations, save the secret, test (read-only), update now, enable / disable |
| System › Console access | Console whitelist: add or remove LAN addresses or ranges |

Changes have three levels: after entering your password once, routine actions need no password for 10 minutes and ordinary changes for 5; actions that are hard to undo (deleting an account or device, granting or revoking admin rights, changing the whitelist, withdrawing a release, publishing or rolling back a certificate, restarting the service, ...) always ask for the password and for the target to be typed again. Wrong passwords count towards the login rate limit and lockout, and the request must carry the session's CSRF token. Changes take effect at once (like `kill -USR1`) and are recorded as alarm 2004 "web console action", pushed to administrators; marking alarms handled is recorded but not pushed. Resetting your own password ends your web session; sign in again.

On a backup server (`QRD_ROLE=backup`, section 8.4) the console header says "backup server", and changes that only the primary may make answer `backup_readonly`. The footer of the console and of its login page links to the source code (AGPL-3.0 section 13); the client installers and zips also carry `LICENSE.txt`, `THIRD_PARTY_LICENSES.txt` and `SOURCE.txt`.

### 8.1 Access control (console whitelist)

The console answers allowed sources only; everyone else gets 404. The allowed sources are the union of:

- the server itself (loopback), always allowed, so a mistake in the whitelist cannot lock you out;
- `QRD_ADMIN_WEB_ALLOW` in a drop-in (addresses or ranges separated by commas or spaces), which may hold any address, public ones included;
- the whitelist under System › Console access in the console: LAN addresses or ranges only (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`), at most 64 entries, each with an optional note. The page also shows the value of `QRD_ADMIN_WEB_ALLOW` (read-only) and your current address.

So the first time you can open the console from the server itself (for example through an SSH tunnel), add the office subnet to the whitelist, and from then on open it directly from the LAN. Changing the whitelist always asks for your password and is recorded as alarm 2004. On the command line:

```bash
U admin-allow list
U admin-allow add 192.168.1.0/24 office
U admin-allow rm 192.168.1.0/24
```

The source is the real client address after `TRUSTED_PROXIES` is applied; refused sources are logged as `admin console: <IP> is outside QRD_ADMIN_WEB_ALLOW and the whitelist`.

### 8.2 DDNS

When the server's public address changes (for example a home connection's IPv6 prefix), QRDeskServer can keep its DNS records pointing at the current address itself; fields and notation follow ddns-go. Configure it on the console's DDNS page. You can have several configurations (at most 20), each one a DNS provider account with an IPv4 part and an IPv6 part.

| Item | Description |
|---|---|
| DNS provider | Alibaba Cloud (Aliyun), DNSPod (Tencent Cloud), Cloudflare, Huawei Cloud. The last three are marked "experimental" (not verified against the real service): a test must pass first, and the configuration can be enabled within 30 minutes after it; a new one is saved disabled |
| AccessKey ID / secret | The secret is write-only: after saving only its last 4 characters are shown, and it is stored in the database encrypted with `secret.key` in the data directory. Cloudflare uses an API token, entered as the secret; the ID is not used. Use a provider sub-account limited to DNS |
| TTL | Auto (provider default), 1 minute, 2 minutes, 10 minutes, 1 hour |
| IPv4 / IPv6 | Enabled separately. Source: "Interface" (the address on a local network interface) or "Echo URLs" (the URLs are tried in order, https only, and the first valid address in the answer is taken). An IPv4 result must be a public address: private, CGNAT (`100.64.0.0/10`), loopback and the like are never published |
| Address selection (IPv6) | Empty means auto: only global unicast addresses are candidates, temporary and deprecated addresses never are, stable SLAAC addresses come first, then DHCPv6 addresses; `@N` takes the N-th candidate; anything else is a regular expression. The page shows live which address it will pick |
| Domains | One per line: `rd.example.com` (the zone is found automatically), `rd:example.com` (host before the colon, zone after it), `example.com` (the zone itself). Empty means this family is not updated; the same domain and record type may not appear in two configurations |
| Check interval, compare with DNS | By default the local address is read every 60 seconds (30–600 allowed); while it is unchanged, the provider's records are read and compared every 30 checks |

How it works:

- When the address has changed (or the compare count is reached, or "Update now" is clicked), the existing record of each domain is looked up: already the new address, nothing is done; different, it is modified; missing, it is created.
- With IPv6 from an interface, the server uses the chosen address as the source address to fetch the echo URLs, confirming that the outside sees that very address; if the upstream translates prefixes, the address the outside sees is published and a warning logged.
- After a failure it backs off 1, 2, 4 ... minutes, up to 30 minutes; three failures in a row raise alarm 2010, a written record raises alarm 2011, and both are pushed to administrators.
- The page's Status card shows each domain's current DNS value, the local address, the outbound check, the time and result of the last check and update, and the failures in a row; the Log area keeps the last 50 entries. In the service log the lines start with `ddns <configuration> v4:` / `v6:`.

Create and edit configurations on the page; the command line is for viewing, testing and emergencies:

```bash
U ddns list                 # configurations and their last result
U ddns show <name>          # one configuration and its state (no secret)
U ddns ifaces               # interfaces, IPv6 address labels, and what auto picks
U ddns secret <name>        # set the secret (prompted)
U ddns test <name>          # sign in to the provider and read the records, change nothing
U ddns update-now <name>    # compare with DNS now
U ddns enable|disable|rm <name>
```

### 8.3 The relay list and adding a relay

QRDeskServer keeps a relay list: the relays given with `-r` in the service file (read-only in the console, source "service file -r"), plus relays added on the console's Relays page or with `U relay add` (at most 32).

- The server checks every relay's TCP every 10 seconds and its UDP (a KCP handshake) every minute; relays failing the check are not handed out for now (if all fail, all are).
- Enabled relays that are up go to clients in the signed caps; clients cache caps for up to 1 hour, so a change of the list reaches every client within an hour.
- Clients measure their own latency to each relay (`relay probe:` in section 10). When punching, the server picks the relay with the lowest sum of both ends' latencies among those both ends measured, and adds up to 2 alternates; if the controlling side cannot reach the chosen relay, it tries the alternates in order. When either end has no measurements (an older client, just started), relays are handed out round robin. A controlled device with its own relay server set locally keeps using it.
- When the controlling side requests a relay, the server accepts only enabled relays from the list (an `auto` relay at the address it last reported); with an empty list nothing is restricted.
- Failover and alarm: once the controlling side has connected to the chosen relay and has an alternate left, it waits at most 30 seconds for the controlled side to pair; if that does not happen (or the relay cannot be reached) it moves to the next relay and reports the one it gave up in the new request. When the same relay is reported twice within 30 seconds, the server raises alarm 2016 "relay failed repeatedly within 30 seconds" and pushes it to administrators (at most once per relay per 10 minutes). Older clients do not report; they just never trigger the alarm.
- In the client's Settings › Network › ID/relay server dialog, a read-only list under the relay field shows the relays the server hands out: name, address, this device's measured latency, whether UDP works, and the fastest one. Leave the relay field empty to use them.

On the command line: `U relay list`, `U relay add <name> <host:port>`, `U relay addr <name> <host:port>`, `U relay enable|disable|rm <name>`, `U relay test <name|host:port>`. `relay list` shows only relays added through the console or `U` (relays from `-r` in the service file are listed by the console only); the `auto` address and relay tokens are available in the console only.

**Adding a relay**:

1. On the relay host, create the account and directories as in sections 3 and 5 of [install-server.en.md](install-server.en.md); only the `QRDeskRelay` program and `QRDeskRelay.service` are needed. In the unit file, change `-k _` to `-k <server-public-key>` (the contents of the main server's `id_ed25519.pub`): `-k _` would create a new key on this host, and clients' pairing requests would not match it. The relay does not need the server's private key.
2. Open TCP and UDP 21117 on this host's firewall (section 8 of [install-server.en.md](install-server.en.md)).
3. A relay with a fixed address: on the Relays page click "Add relay" and enter a name and `host:port` (IPv6 as `[2001:db8::20]:21117`), or run `U relay add relay2 rd2.example.com:21117`. Use "Test" on the page or `U relay test relay2` to check TCP and UDP from the server.
4. A relay whose address changes (for example dynamic IPv6 only): enter the address `auto` (possible in the console only), then click "Token" on its row. The dialog shows the token once, together with the lines to put into `/etc/systemd/system/QRDeskRelay.service.d/qrd.conf` on the relay host:

   ```ini
   [Service]
   Environment=QRD_RELAY_REGISTER=https://rd.example.com:21120
   Environment=QRD_RELAY_TOKEN=<token>
   Environment=QRD_RELAY_SERVER_KEY=<server-public-key>
   Environment=QRD_RELAY_CA=/home/QRDServer/tls/fullchain.pem
   ```

   Then run `systemctl daemon-reload && systemctl restart QRDeskRelay` on the relay host.

   - `QRD_RELAY_REGISTER` must be `https://host:port`, without a path.
   - `QRD_RELAY_CA` is a CA certificate (PEM, may be a whole chain) trusted in addition to the system roots. If the main server uses a public CA certificate, delete this line; with a private CA, point it at a file on the relay host that holds that CA certificate.
   - When the console was opened by IP address, the dialog gives the IP address (e.g. `https://192.168.1.10:21120`) and leaves out the `QRD_RELAY_CA` line: the relay accepts the main server's key-bound certificate by `QRD_RELAY_SERVER_KEY` (the server's public key, the clients' Key). `QRD_RELAY_SERVER_KEY` is supported on Linux only.
   - The relay reports every 30 seconds: version, port, whether UDP is on, sessions, current traffic, and the host's stable global IPv6 and public IPv4 addresses. An `auto` relay is handed out at the first routable address in its report (or else the source address of the report), and leaves the list after 90 seconds without a report.
   - With a backup ID server (section 8.4) an `auto` relay must report to both: write `QRD_RELAY_REGISTER` as a comma-separated list, e.g. `https://rd.example.com:21120,https://backup.example.com:21120`; there is one heartbeat loop per server, and the token, `QRD_RELAY_CA` and `QRD_RELAY_SERVER_KEY` serve both. If any entry is malformed, reporting is not enabled at all.
   - On success the relay log shows `relay registration: ok, handed out as …` and the page's Reporting column shows "reporting". "New token" invalidates the old token at once; after "Revoke token" the relay's reports are refused, so remove these lines from the relay host as well. A relay with a fixed address may have a token too, so that the page shows its version, sessions and traffic.
5. Clients need no settings.

### 8.4 Primary and backup ID servers

You can install a second QRDeskServer as a **backup ID server** (hot standby): both share the same server key, and the account data is mirrored between them continuously. When the primary cannot be reached, clients register, connect and call the account API through the backup by themselves; users change nothing.

**Who does what**:

| Function | Primary | Backup |
|---|---|---|
| Device registration, online state, hole punching, relay assignment, signed answers | ✓ | ✓ (devices register with both) |
| Login, logout, My devices, same-account access, binding / unbinding / renaming devices, address book, notification channels, blacklist, access records and handling alarms | ✓ | ✓ (written locally, mirrored back to the primary) |
| Creating / disabling / deleting accounts, changing passwords, granting admin; publishing and serving releases; the relay list; the ID server list | ✓ | Refused: a client changing its password is told to do it on the primary, the console answers `backup_readonly` ("This is the backup server; change this on the primary server"), `U` refuses |
| Automatic updates | ✓ | Not served; update checks answer "no new version" |
| DDNS, console whitelist, `secret.key` | Each server its own, not mirrored | Each server its own, not mirrored |

**What is mirrored**: accounts, login tokens (except web console sessions), the device table, and access records and alarms (from the moment the backup joins) both ways; the relay list and the ID server list from primary to backup only; release files are not mirrored. On a conflict the newer change wins, the primary on a tie; one device ID that is a different installation on each server keeps the one registered first and raises alarm 2015. The first time the backup connects, a full snapshot from the primary **replaces** its own account and device data.

**Steps** (both servers on the same server version, upgraded together; ports for the default base port 21116):

1. **Back up both**: run `sudo systemctl start qrdesk-backup.service` on the primary; on the backup copy the whole `/home/QRDServer/data/` to a directory only root can read (its own accounts and devices will be replaced).
2. **Share the server key**: stop `QRDeskServer` on the backup; copy the primary's `/home/QRDServer/data/id_ed25519` and `id_ed25519.pub` to the same path on the backup over a secure channel (`scp`), deleting any intermediate copy at once; then
   ```bash
   sudo chown qrdesk:qrdesk /home/QRDServer/data/id_ed25519*
   sudo chmod 600 /home/QRDServer/data/id_ed25519
   sudo chmod 644 /home/QRDServer/data/id_ed25519.pub
   sudo rm -f /home/QRDServer/data/qrd-tls-pinned.*     # bound to the old key; made again at start
   sha256sum /home/QRDServer/data/id_ed25519.pub          # must match on both (compare the public key only)
   ```
   A relay on the backup host needs this public key in `-k` and in `QRD_RELAY_SERVER_KEY`. **This is a second place holding the server private key**, and the backup will also hold every account's password hash: protect it like the primary.
3. **Certificates**: the cluster channel is HTTPS (21120) and by default accepts the private CA certificate and the key-bound certificate (both servers have the same key, so the peer may be named by IP). If the private CA certificate is not at the end of `fullchain.pem`, put it at `/home/QRDServer/tls/ca.pem` on both and point `QRD_CLUSTER_CA` at it; set `QRD_CLUSTER_PUBLIC_CA=Y` if the peer uses a public CA certificate.
4. **Drop-ins** (`/etc/systemd/system/QRDeskServer.service.d/qrd.conf`):
   ```ini
   # Primary
   [Service]
   Environment=QRD_CLUSTER_PEER=https://backup.example.com:21120
   Environment=QRD_CLUSTER_CA=/home/QRDServer/tls/ca.pem
   # If the backup's outgoing address changes (e.g. dynamic IPv6): the same /64 is allowed
   # automatically, add other ranges here
   # Environment=QRD_CLUSTER_ALLOW=2001:db8::/32

   # Backup
   [Service]
   Environment=QRD_ROLE=backup
   Environment=QRD_CLUSTER_PEER=https://rd.example.com:21120
   Environment=QRD_CLUSTER_CA=/home/QRDServer/tls/ca.pem
   ```
   An IPv6-only backup also needs `API_BIND=::`. Run `systemctl daemon-reload` on both, **start the backup first, then restart** `QRDeskServer` on the primary (established sessions are not affected).
5. **Firewall**: the backup must accept 21116 TCP/UDP, 21117 TCP/UDP (if it runs a relay) and 21120 TCP (clients call its account API while the primary is down). Cluster requests are accepted only from the addresses `QRD_CLUSTER_PEER` resolves to (for IPv6, the same /64 counts) plus `QRD_CLUSTER_ALLOW`, and must be signed with the server key, so 21120 needs no extra restriction. 21120 must be reachable between the two servers.
6. **Check the mirror**: run `U cluster status` on both: `role` primary / backup and `state` `ok`; the backup's log shows once `cluster: replaced the account data with the primary's snapshot (…)`. The console's Self-check page shows the same in its "Primary / backup mirror" section. Rename a device on the primary's console and it shows on the backup within seconds.
7. **Register the ID server list** (on the primary only):
   ```bash
   U idsrv add backup1 backup.example.com:21116                 # API defaults to port 21120 on the same host
   # or: an IPv6 signalling address with a separate API
   # U idsrv add backup1 [2001:db8::20]:21116 https://backup.example.com:21120
   U idsrv list
   U idsrv edit|enable|disable|rm …
   ```
   or add it on the console's Network › ID servers page. The list travels in the signed caps; clients have it within an hour and show it as a "from the server" row in Settings › Network › ID/relay server.
8. **Relays with the address `auto`**: relay presence and current addresses are not mirrored; only the server a relay reports to knows them. Let it report to both: `QRD_RELAY_REGISTER=https://rd.example.com:21120,https://backup.example.com:21120` (comma-separated, one heartbeat loop per server; the token, `QRD_RELAY_CA` and `QRD_RELAY_SERVER_KEY` serve both). Relays with a fixed address need no change; each server checks them itself.
9. **Acceptance**: with `QRDeskServer` stopped on the primary, a controlling client connects through the backup after about 3 seconds; My devices still shows, and a password change is sent to the primary. After the primary starts again, the clients' account API moves back within 60 seconds, and bindings and renames made on the backup meanwhile appear on the primary.

**Client behaviour**: the controlled side registers with every server and reconnects only the one that dropped; the controlling side gives the primary 3 seconds, then tries the backups in turn (3 seconds each), and if none answers gives the primary its full timeout. When the account API cannot reach the primary (or gets a 5xx) it moves to the first backup that answers, retries the primary every 60 seconds and moves back once it answers; login tokens work on both, so no new login is needed. Users can also add a backup by hand with "+" in Settings › Network › ID/relay server; it is saved only if it answers signed with the same Key. Older clients without backup support use the primary only and cannot connect while it is down.

**Alarms**: 2012 cluster peer unreachable (3 pulls in a row failed) or recovered, pushed to administrators; 2014 cluster request refused (bad signature or source; once per source per 10 minutes, recorded only); 2015 one device ID is a different installation on the two servers, pushed to administrators.

**Commands**: `U cluster status`; `U cluster resync` (on the backup: take a full snapshot at the next pull; on the primary: skip the backup's older changes and continue from its current position).

**Rolling back**: remove the lines above from both drop-ins, `daemon-reload`, restart, and `U idsrv rm backup1` on the primary. To make the backup a standalone server again, restore its own `id_ed25519*` and database from the copy made in step 1.

**If the key leaks**: if the server private key may have leaked, change it on both together: generate a new `id_ed25519`, copy it to the other server, and enter the new Key on every client. When the backup is retired, delete its `id_ed25519` and run `U idsrv rm` on the primary.

## 9. Troubleshooting

| Symptom | Check |
|---|---|
| The client wizard reports "Key is incorrect" | Is the Key exactly the contents of `id_ed25519.pub`; was the service started with `-k _` |
| The wizard reports a certificate problem | With a domain: does the certificate cover it, has it expired; clients built from public source trust only public CAs. With an IP address: is the Key filled in (required with an IP); has the server turned the key-bound certificate off (`QRD_TLS_PINNED=N`) — see the "Key-bound TLS certificate" section of `U doctor` |
| The wizard reports "The server's certificate is bound to a different Key" | The Key entered in the client differs from this server's `id_ed25519.pub`, or this is not your server |
| UDP relay unreachable (warning) | Does the firewall / router allow UDP on the relay port; when unreachable it falls back to the TCP relay automatically |
| The admin console does not open (404) | Is `QRD_ADMIN_WEB=Y` set; is it the HTTPS port (the plain port never serves the console); is the source address in `QRD_ADMIN_WEB_ALLOW` or the whitelist (section 8.1) — the service log has `admin console: <IP> is outside QRD_ADMIN_WEB_ALLOW and the whitelist`; behind a reverse proxy, the proxy's address must be in `TRUSTED_PROXIES` |
| DDNS does not update the record | The DDNS page's status and log, or `U ddns show <name>`; is the family's domain box filled in; was an "experimental" provider enabled after a passing test; can `U ddns test <name>` sign in to the provider and read the records; with the interface source, does `U ddns ifaces` list a candidate; is the IPv4 result a public address. Three failures in a row raise alarm 2010 |
| A relay fails to report | Look at the `relay registration:` lines in `QRDeskRelay.log` on the relay host: `HTTP 401` means the token is wrong, renewed or revoked (the main server records alarm 2013); `HTTP 403 relay disabled` means this relay is disabled in the list; `certificate is bound to a different server key` means `QRD_RELAY_SERVER_KEY` is not the main server's public key, or this is not your server; for other certificate errors, check `QRD_RELAY_CA` when reporting by domain, and set `QRD_RELAY_SERVER_KEY` when reporting by IP; `relay registration disabled: …` means a configuration error (e.g. `QRD_RELAY_REGISTER must be https://host:port`, or `QRD_RELAY_SERVER_KEY` on a host that is not Linux) |
| A newly added relay is never chosen | Is its row on the Relays page enabled and "Handed out"; is an `auto` relay "reporting". The choice needs both clients to have measured this relay (`relay probe:` in section 10): a device without public IPv6 cannot measure a relay that has only IPv6 addresses; both ends must run a version that measures, otherwise relays are handed out round robin. The service log line `relay pick for <ID>: …` gives the chosen relay, both ends' latencies and the alternates. A controlled device with its own relay server set locally uses only that one |
| A device shows as offline | Does the device log show it registering; is the server's 21116/udp reachable |
| The primary / backup mirror does not sync | The `state` in `U cluster status`: with `retrying` / `unreachable`, check that 21120 is reachable between the servers and that `QRD_CLUSTER_PEER` is `https://host:port`. If the peer logs `cluster: refused … from <IP>` (alarm 2014), check that the source is an address `QRD_CLUSTER_PEER` resolves to (otherwise add `QRD_CLUSTER_ALLOW`), that both have the same `id_ed25519.pub`, the same version, and clocks within 60 seconds. Two servers with no role set, or both with `QRD_ROLE=backup`, do not sync |
| Clients do not show the backup ID server | Was it added with `U idsrv add` on the **primary** and enabled; clients get it within an hour with the caps; does the client version support backups (older ones use the primary only) |
| Alarm 2016 (relay failing repeatedly) | Check the relay with `U relay test <name>` and the Relays page; look at the relay host's firewall and `QRDeskRelay.log`; disable it on the Relays page if needed |
| Same account still asks for a password | Are both devices logged in and bound to the same account (`U user devices`); is the account enabled; with `QRD_RDV_P1=N` on the server the connecting side must run a version that sends the new proof; a device whose key was replaced loses its binding (alarm 2005) — sign in again on that device |
| A device does not show a new version | Does `U release list` have a higher build for that platform; the device's channel (`release target`); is the device's build below the manifest's `min_from_build`; was the client built with a release public key (without one it never checks). When a device finds a new version its `server` log has a line `qrd_update: build N available`; when a manifest is refused the log gives the reason, e.g. `older than 180 days` (renew it), `issued in the future` (the device's clock is wrong) or `release is for the "test" channel; this device follows "stable"` (also check the device's `qrd-update-channel`). With `QRD_SIG_NONCE=Y` on the server, older clients' update checks are refused; install by hand |
| Returned to the old version after an upgrade | `U release status` shows `rolled_back`: the new version failed to confirm it was healthy within 5 minutes; check the device log |
| Both sides have IPv6 but the session uses the relay | Search both clients' logs for `IPv6` (section 10): `not offered (option off)` means the option is off; `always relay` means the connection path is set to always relay; `no global IPv6 address` means this device has no public IPv6; `peer answered without an IPv6 address` means the other side has none or has it off; with `QRD_IPV6_PUNCH=N` on the server, clients default to off. If both sides offered addresses and it still fails, a firewall or router on one side is most likely blocking inbound UDP |
| A device card shows "Not wakeable" | The server has no NIC MAC for the device (it reports one while online; virtual adapters and VPNs do not count), or no online device of the account shares its subnet and this computer is not on it either. An always-on device signed in to the same account on that subnet can act as the proxy. The target must also have wake-on-LAN enabled in its BIOS / NIC settings and be on a cable |
| The wake dialog says "Not online after 3 minutes" | The magic packet was sent: check the target's wake-on-LAN setting, cable and power; some machines do not wake after a complete power loss |
| A session hangs after switching Wi-Fi or VPN | A session with a spare path resumes on it (log `path: resumed on …`); otherwise a picture stalled for more than 2.5 s (6 s with path switching) reconnects by itself, and the log shows `local network changed during the session` and `network changed and nothing from the peer … reconnecting`. Reconnect by hand if it does not recover |
| Stays on the relay although both are on the same LAN | A few seconds into the session the peer's private addresses are measured in the background and the session moves if one is clearly better; check the controlling side's `path:` lines (section 10): no `path: migration on` means one side runs an older version or has `qrd-path-migrate` off; `no usable candidates offered` / `none of … answered` means the peer has no usable private address or it is unreachable (firewall); `… switching back` means it got worse after switching and that address is avoided for 24 hours |
| Connections are noticeably slow on Windows after installing a VPN or virtual adapter | An adapter whose gateway does not answer ARP makes every Windows interface listing take seconds. The client now serves a snapshot refreshed in the background, so only the first listing after the process starts waits; the log line `listing network interfaces took … (gateway ARP); served from a cache` shows that such an adapter is present. If it is still slow, make sure both sides run the latest version, or disable unused virtual adapters |
| Something copied on one remote device cannot be pasted on another | Is Settings › Remote control › Session windows › "Share the clipboard between remote devices of your account only" on; is this computer signed in and do both devices belong to the account (nothing is forwarded with an older server); is the item over 8 MB; does the target session have "Disable clipboard" or "View only" set; does the controlled side allow the clipboard. Copying files is not included. The reason for not forwarding is in the controlling side's log |
| A FileVault Mac stays offline after a restart | It is waiting at the pre-boot unlock screen and QRDesk is not running yet. For planned restarts use "Restart remote device" in the session menu (authenticated restart). After an unplanned restart, connecting from a controller on the same local network that has connected to it within 90 days opens "Unlock FileVault" (section 2.2 of [install-client.en.md](install-client.en.md)); if it does not, check that Remote Login is on for that Mac, that the controller can reach port 22 on its LAN address, and that the controller has not turned off "Unlock FileVault Macs waiting at their startup screen when connecting" (`qrd-fv-auto`). If it reports that the identity does not match, do not go on: the password was not sent |
| Forgot the app password | Quit QRDesk, delete `QRDesk_applock.json` in the user configuration directory (section 6 of [install-client.en.md](install-client.en.md)) and open it again. The server keeps no record, so an administrator cannot reset it |
| The controlled-side connection window disappeared | It gets out of the way after authorization: while the tray icon can be seen it closes (the connection goes on), and "Show the connection window" in the icon's menu brings it back; otherwise it is minimized to the Dock on macOS and collapsed into an edge-docked strip on Windows and Linux. A new connection, an incoming call or a new message restores it |

## 10. Client logs

For connection problems look at the logs of both sides. Directories are listed in section 6 of [install-client.en.md](install-client.en.md): on the controlling side the main window's log directory, on the controlled side the `server` subdirectory. The current file is named like `QRDesk_rCURRENT.log` and rotates daily.

macOS:

```bash
grep -h "IPv6" ~/Library/Logs/QRDesk/*.log            # controlling side
grep -h "IPv6" ~/Library/Logs/QRDesk/server/*.log     # controlled side
grep -h "path:" ~/Library/Logs/QRDesk/*.log          # finding and switching paths (controlling side)
grep -h "wake " ~/Library/Logs/QRDesk/*.log           # wake packets sent by this computer
grep -h "qrd_update:" ~/Library/Logs/QRDesk/server/*.log   # update checks and installs
```

Windows: the controlling side logs to `%APPDATA%\QRDesk\log\`; on the controlled side the controlled process runs as SYSTEM and logs to `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\`, which must be read from a Command Prompt started with "Run as administrator":

```bat
findstr /c:"IPv6" "%APPDATA%\QRDesk\log\*.log"
findstr /c:"IPv6" "C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\*.log"
findstr /c:"used to establish" /c:"network changed" /c:"path:" "%APPDATA%\QRDesk\log\*.log"
```

Useful log lines:

| Keyword | Meaning |
|---|---|
| `IPv6:` | Each step of direct IPv6 (whether an address was offered, the peer's answer, the KCP connection) |
| `used to establish … connection` | Which path was finally used (`IPv6`, `UDP`, `TCP`, `LAN`, relay, ...) and how long it took |
| `trying … private candidate(s)`, `relay offered with … private candidate(s)` | Private-network candidates |
| `local network changed`, `reconnecting` | Automatic reconnection after a network change |
| `path:` | Finding and switching paths during a session: `migration on`, `looking for a better path`, `now on …`, `switching back`, `resumed on …`, etc. (controlling side's main window log) |
| `wake <ID>: N packet(s) sent from this machine` | Wake packets sent by this computer (main window log) |
| `qrd_update:` | Update check, download, install (the controlled process's `server` log) |
| `qrd_fv_unlock:` | FileVault remote unlock: the probe result (`… is offline but its SSH at … answers`), the kind of answer after the password and how long it took (controller's main-window log; never the password) |
| `relay probe:` | This device's latency to each relay, e.g. `1=23ms+udp 2=no_ipv6` (the main window and the `server` log measure separately) |
| `relay … failed (…), trying the next one` | The chosen relay is unreachable; trying the alternates the server sent (controlling side) |
| `port map:`, `UDP NAT:` | Router port mapping; whether this NAT changes the port per destination |
| `path summary:` | One line per session about its path, without addresses or peer IDs (controlling side) |

When asking for help, attach the output of Settings › About › Copy diagnostic information (it contains no keys or passwords) and the log lines above.
