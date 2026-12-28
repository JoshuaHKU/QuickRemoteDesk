[中文](install-server.md)

# Server installation

Using Ubuntu 22.04 / 24.04 (x86_64, systemd) as an example. Replace `rd.example.com` below with your domain or the server's IP address (e.g. `192.168.1.10`); ports are computed from the default base port 21116. To change ports, use `install.sh --port` (section 2.1); for a manual install edit both systemd units: `-p` (base port P) and `-r` (relay address, port P+1) in `QRDeskServer.service`, and `-p` (P+1) in `QRDeskRelay.service`. The other ports are derived from the base port, see section 2 of [architecture.en.md](architecture.en.md). When the base port is not 21116, clients must enter the server address with the port (`rd.example.com:P`, `192.168.1.10:P`).

## 1. Preparation

| Item | Requirement |
|---|---|
| Server address | A domain or an IP address. With an IP address only, the account API (HTTPS) uses the "key-bound certificate" the server generates itself; clients verify it with the Key, so **the Key is required** (section 4) |
| TLS certificate | Optional. If you use a domain and want browsers to open the admin console without a warning, get a certificate covering that domain. Clients built from the public source trust only the system root certificates, so use a certificate issued by a public CA such as Let's Encrypt; with your own private CA, the client must be built with `QRD_API_CA` (see [build.en.md](build.en.md)). Without a CA certificate only the key-bound certificate is used |
| Ports | Open TCP 21115–21117 and 21120, UDP 21115–21117 (plus TCP 21114 only if the plain API is on, and TCP 41121 only if browser control is on); set up port forwarding when behind a home router. Do **not** expose the WebSocket ports 21118/21119 (see section 8) |
| Software | `age` (for encrypted backups, optional), `logrotate` |

## 2. Building

```bash
sudo apt install build-essential clang libclang-dev pkg-config
curl https://sh.rustup.rs -sSf | sh
cd server
cargo build --release
ls target/release/QRDeskServer target/release/QRDeskRelay target/release/QRDesk-utils
```

At compile time sqlx checks the SQL against `server/db_v2.sqlite3` in the repository (schema only), so no real database connection is needed. See [build.en.md](build.en.md) for details.

## 2.1 One-step installation (optional)

After building, you can use `server/install.sh` to perform all the steps of sections 3 and 5 (account, directories and permissions, programs, systemd units, logrotate and its hourly-check drop-in, backup units); it rewrites the unit files for your address and base port:

```bash
cd server
sudo ./install.sh --host rd.example.com --port 21116 \
     --cert /path/fullchain.pem --key /path/key.pem
# IP address only, no CA certificate:
sudo ./install.sh --host 192.168.1.10 --port 21116
```

- `--port` is the base port (default 21116); the other ports are derived as in section 2 of [architecture.en.md](architecture.en.md). `--bin` is the directory holding the programs (default `target/release`). `--host` takes a domain, an IPv4 or an IPv6 address (an IPv6 address is written bracketed in the relay address `-r`, e.g. `[2001:db8::10]:21117`); the old name `--domain` still works. `--cert` / `--key` are optional and go together; without them and with no certificate in `tls/`, the script notes that the account API will use the key-bound certificate; to switch to a CA certificate later, put it into `tls/` yourself (section 4).
- `--dry-run` only prints the commands that would be run; `--no-start` installs without starting.
- The backup units are always installed; when `data/backup-recipients.txt` exists and `age` is installed the script also enables the timer, otherwise it ends with "not enabled" and the reason. Put `backup-recipients.txt` in place first (section 6 of [operations.en.md](operations.en.md)), then run `install.sh` again (or `systemctl enable --now qrdesk-backup.timer` by hand).
- To upgrade, use `upgrade.sh` (section 7 of [operations.en.md](operations.en.md)): it checks first and goes back by itself if the new version does not work. Running `install.sh` again upgrades too, but without those checks: the data directory, certificates and drop-ins are not overwritten, and a `.prev` copy of the old programs is kept; an existing server private key `id_ed25519` is set back to 0600 (older versions wrote it 0644, following the umask); a running relay is not restarted by default (that would drop relayed sessions); add `--restart-relay` when needed.
- After installation, follow section 6 to get the Key, change the admin password and run the self-check.

The manual installation steps follow.

## 3. Account and directories

```bash
sudo useradd --system --home /home/QRDServer --shell /usr/sbin/nologin qrdesk
sudo mkdir -p /home/QRDServer/{bin,data,tls,logs,backup}
sudo cp target/release/{QRDeskServer,QRDeskRelay,QRDesk-utils} /home/QRDServer/bin/
sudo chown -R qrdesk:qrdesk /home/QRDServer/data /home/QRDServer/backup
sudo chown root:qrdesk /home/QRDServer/logs && sudo chmod 750 /home/QRDServer/logs
sudo chmod 750 /home/QRDServer/data /home/QRDServer/backup
sudo chown root:qrdesk /home/QRDServer/tls && sudo chmod 750 /home/QRDServer/tls
```

| Directory | Contents |
|---|---|
| `bin/` | The three programs (owned by root, read-only for the service account) |
| `data/` | Working directory: database, server key `id_ed25519`, key-bound certificate `qrd-tls-pinned.crt` / `qrd-tls-pinned.key` (generated automatically), the key that encrypts DDNS secrets and two-step secrets `secret.key` (created on first use), the browser entrance's certificate `tls-web/` (when the console obtains it), release files `releases/`, `.env` |
| `tls/` | CA certificate `fullchain.pem`, `key.pem` (optional; private key 0640, group qrdesk) |
| `logs/` | Service logs |
| `backup/` | Encrypted backups |

## 4. TLS certificate

The account API (base port + 4, default 21120) has two certificates; the server picks one by the host name the client sends in the TLS handshake (SNI):

- **Key-bound certificate** (on by default, `QRD_TLS_PINNED=N` turns it off): at start the server creates `qrd-tls-pinned.crt` / `qrd-tls-pinned.key` (key mode 600) in the data directory, a self-signed ECDSA P-256 certificate valid for 365 days, renewed automatically when fewer than 30 days are left or when it no longer matches the server key. It carries a signature made with the server key `id_ed25519`, so a QRDesk client with the right Key accepts it whether it connects by IP, LAN name or domain. Clients connecting by IP (no SNI), or naming a host the CA certificate does not cover, get this one.
- **CA certificate** (optional): kept in `tls/`, served to clients that name a domain it covers; browsers and domain-based clients behave as before.

Without a CA certificate the HTTPS API starts right away with the key-bound certificate. Browsers opening the admin console by IP warn about the certificate; see section 7.

The two key-bound certificate files need no backup (the encrypted backup does not contain them): if they are lost or deleted, the service creates a new certificate at its next start, with a new SHA-256 fingerprint. Clients (and relays with `QRD_RELAY_SERVER_KEY`) verify it with the Key and are not affected; only browsers need the new fingerprint checked again. If the data directory is not writable, the certificate is kept in memory only, a new one is made at every start, and the log warns about it.

To use a CA certificate, put the certificate chain (leaf certificate first) at `/home/QRDServer/tls/fullchain.pem` and the private key at `key.pem`. PKCS#8, RSA (PKCS#1) and SEC1 EC private keys are supported.

When renewing with acme.sh, set reloadcmd to `systemctl reload QRDeskServer`: on SIGHUP the service reloads the certificate without dropping existing connections. Leaving it unset also works: the service checks every 10 minutes whether the certificate files have changed. When the certificate is about to expire (30, 14, 7, 3, 1 and 0 days left), the server sends an alert to the administrators.

## 5. systemd

The repository's `server/systemd/` contains ready-made unit files written for the default base port 21116 and relay 21117 (`install.sh` rewrites the ports from `--port`; when installing by hand, edit them yourself). Change the domain in `-r rd.example.com:21117` in `QRDeskServer.service` to yours; if your base port is not 21116, also change the ports in both units (`-p P` and `-r your-domain:P+1` in `QRDeskServer.service`, `-p P+1` for the relay), then install:

```bash
sudo cp server/systemd/QRDeskServer.service server/systemd/QRDeskRelay.service /etc/systemd/system/
sudo cp server/systemd/qrdeskserver.logrotate /etc/logrotate.d/qrdeskserver
# Let logrotate check hourly, so a log past 200 MB is rotated within the hour (affects every logrotate rule on the host, but only size-based rules rotate more often)
sudo mkdir -p /etc/systemd/system/logrotate.timer.d
sudo cp server/systemd/logrotate-hourly.conf /etc/systemd/system/logrotate.timer.d/qrdesk-hourly.conf
sudo systemctl daemon-reload
sudo systemctl restart logrotate.timer
sudo systemctl enable --now QRDeskServer QRDeskRelay
```

- `-k _`: use `id_ed25519` in the working directory (generated automatically on first start), and require clients to hold the matching public key. QRDeskServer makes the key, and a relay started for the first time waits for it for up to 10 seconds; the account that runs the relay must be able to read the file, or the relay exits.
- With an IP address only, write `-r 192.168.1.10:21117`; an IPv6 address needs brackets, e.g. `[2001:db8::10]:21117`.
- Other settings go in a systemd drop-in (`Environment=` in `/etc/systemd/system/QRDeskServer.service.d/*.conf`) or `/home/QRDServer/data/.env`; some can also be changed on the console under System › Service config. For one and the same option the drop-in comes first, then the console, then `.env`. For all options see [environment-variables.md](../server/docs/environment-variables.md). Newer ones that operators commonly need:
  - `QRD_ROLE` (`primary` / `backup`, default primary), `QRD_CLUSTER_PEER` (the other server's `https://host:port`, i.e. its base port + 4; required for `backup`), `QRD_CLUSTER_CA` (CA of the peer's certificate, a PEM file; default: the CA at the end of this server's `QRD_TLS_CERT` chain), `QRD_CLUSTER_ALLOW` (extra allowed cluster source ranges; the same IPv6 /64 as the peer's address is allowed automatically), `QRD_CLUSTER_PUBLIC_CA` (default N; Y also accepts a peer certificate from a public CA): primary and backup ID servers, see section 8.4 of [operations.en.md](operations.en.md).
  - `QRD_RELAY_REQUIRE_KEY` (default N): Y refuses relay requests without the Key, see section 7.1 of [operations.en.md](operations.en.md).
  - `QRD_SIGNAL_MAX_CONN` / `QRD_SIGNAL_CONN_PER_MIN` (8192 / 240), `QRD_RELAY_MAX_CONN` / `QRD_RELAY_CONN_PER_MIN` (4096 / 120): total connections and new connections per source per minute for signalling and relays (IPv6 per /64, loopback exempt). `QRD_SIGNAL_MAX_PER_SOURCE`, `QRD_RELAY_MAX_PER_SOURCE` (256 each): connections one source may hold at a time; `QRD_RELAY_WS` (default `N`): the WebSocket relay (21119) is not listening by default, as QRDesk clients do not use it; `Y` turns it on, and then `QRD_RELAY_WS_MAX_CONN` / `QRD_RELAY_WS_MAX_PER_SOURCE` (8 / 2) cap WebSocket relay connections in total (including those through a reverse proxy on this host) and per source. `QRD_NEW_ID_PER_MIN` (600): device IDs never seen before that the server registers per minute in all; device IDs follow the client's custom-ID rule: 6–64 bytes (UTF-8), the first an ASCII letter or digit, then `\w` or `-` (letters of any script and `_`; no spaces, control or other format characters); IDs already in the database when the server starts that do not follow the rule (stored by an older server, which checked only the length) may still register and keep their ID, and the start-up log says how many there are. `QRD_MAX_PEERS` (100000): ceiling on the device table; when it is full, devices never seen before cannot register (alarm 2023), while registered ones are not affected; raise it for deployments with more than 100 000 devices. Every 10 minutes the server deletes never-used device rows created more than 24 hours ago, so a full table recovers about a day after a flood stops; with a cluster (backup server) configured nothing is deleted, and a full table needs manual cleanup or a larger value.
  - `QRD_RUNTIME_CONSOLE` (default N): the text runtime console on loopback.
  - `QRD_BACKUP_FILE_MODE` (default 0640; 0600 / 0640 / 0644): set in a drop-in for `qrdesk-backup.service`.
  - The relay's `QRD_RELAY_REGISTER` may list several main servers, comma-separated (with a backup ID server it reports to both).

## 6. After the first start

```bash
# Server public key: the Key to enter in clients
sudo cat /home/QRDServer/data/id_ed25519.pub; echo
# Initial admin password (this file is deleted automatically after the password is changed)
sudo cat /home/QRDServer/data/initial-admin-password; echo
# Change the admin password (interactive, at least 10 characters)
sudo -u qrdesk bash -c 'cd /home/QRDServer/data && /home/QRDServer/bin/QRDesk-utils user passwd admin'
# Self-check: file permissions, default password, certificate and address (--host takes a domain or an IP)
sudo -u qrdesk bash -c 'cd /home/QRDServer/data && /home/QRDServer/bin/QRDesk-utils doctor --host rd.example.com'
```

The "Key-bound TLS certificate" section of `doctor` shows whether the key-bound certificate matches this server's key, how many days are left, and its SHA-256 fingerprint. The server also logs the fingerprint at start (`key-bound TLS certificate SHA-256 …`).

`QRDesk-utils` must be run in the data directory as `qrdesk`. The data directory is mode 750 and owned by `qrdesk`, so an ordinary admin account cannot `cd` into it: put the `cd` inside `sudo -u qrdesk bash -c '…'`. Written as `cd /home/QRDServer/data && sudo -u qrdesk …`, the `cd` fails and the command after it never runs.

## 7. Recommended hardening

Set in a drop-in:

```ini
[Service]
# The plaintext API port is off by default (QRD_PLAIN_API=off); all clients use HTTPS. Set updates / full only if you really need it
```

Encrypted login, login required to fetch the device roster, and signaling that accepts only one-time proofs are already the defaults (`QRD_LOGIN_PLAIN=N`, `QRD_LISTPEERS_TOKEN=Y`, `QRD_RDV_ONLY=Y`, `QRD_RDV_RAW=N`); no need to set them. Relax them only if older clients really have to connect; see section 10 of [architecture.en.md](architecture.en.md).

Same-account access accepting only the new proof bound to the requesting device (`QRD_RDV_P1=N`) and device-signed requests requiring a nonce (`QRD_SIG_NONCE=Y`) are defaults as well; every QRDesk client meets them, so there is nothing to set. Do not flip them to `Y` / `N` for older clients.

Optional:

- Web admin console: `QRD_ADMIN_WEB=Y`; by default only the server itself may reach it; for LAN access set `QRD_ADMIN_WEB_ALLOW` to the source subnets (e.g. `192.168.1.0/24`), or first open the console from the server itself (for example through an SSH tunnel) and add LAN addresses or ranges under System › Console access (see section 8.1 of [operations.en.md](operations.en.md)); then visit `https://rd.example.com:21120/admin/`. With an IP address only, visit `https://192.168.1.10:21120/admin/`: browsers do not trust the key-bound certificate and warn that the connection is not secure; compare the SHA-256 fingerprint in the browser's certificate details with the one from `doctor` (section 6) or the server log, then proceed.
- Encrypted backups: see section 6 of [operations.en.md](operations.en.md).
- DDNS: when the server's public IPv6 / IPv4 address changes, the server updates the DNS records itself; configure it on the console's DDNS page, see section 8.2 of [operations.en.md](operations.en.md).
- More relays: the relay list is kept on the console's Relays page, and a relay on another host can report to this server; see section 8.3 of [operations.en.md](operations.en.md).
- Backup ID server: a second QRDeskServer that shares this server's key and mirrors the account data; clients switch to it by themselves when this one cannot be reached, see section 8.4 of [operations.en.md](operations.en.md).
- Once every device runs a current client, set `QRD_RELAY_REQUIRE_KEY=Y` so relay requests without the Key are refused (section 7.1 of [operations.en.md](operations.en.md)).
- Connection statistics: with `QRD_PATH_STATS=Y` the console's home page shows how many sessions a day were direct and how many relayed, see section 8.6 of [operations.en.md](operations.en.md).
- Browser control: lets users control their devices from a browser, without the client installed, see section 7.1.
- P2P helpers: `UDP_PUNCH` (UDP hole punching) and `QRD_IPV6_PUNCH` (forward both peers' public IPv6 addresses so they can connect directly over IPv6) are both on by default and rarely need changing; the server itself needs no IPv6. Set to `N`, clients use only IPv4 punching or the relay.

### 7.1 Browser control (optional)

Off by default. Know this before turning it on:

- **The host name becomes public for good.** Browsers accept only certificates of a public CA, and once such a certificate is issued, the name on it stays in the public certificate logs for ever and cannot be taken back. So use a separate host name (`control.example.com` below), not one that the account API, a relay or a backup ID server uses, with nothing in it that you do not want to be public.
- Sessions always use a relay and pass through QRDeskServer. Picture and input are encrypted end to end, but the page itself is served by the server, so its users have to trust this server (section 7.2 of [architecture.en.md](architecture.en.md)).

You need: the console turned on; at least one relay on the list (`-r` in the service file will do); no `QRD_TLS_PINNED=N`; and, for a certificate obtained by the console, the domain's DNS at Alibaba Cloud, DNSPod, Cloudflare or Huawei Cloud.

1. **DNS**: add an A record for `control.example.com` (and an AAAA record if there is public IPv6) pointing to the server's public address; if the address changes, add the name to the same configuration on the console's DDNS page.
2. **Open the entrance**: add these two lines to a drop-in of `QRDeskServer.service`, then run `sudo systemctl daemon-reload && sudo systemctl restart QRDeskServer`.

   ```ini
   [Service]
   Environment=QRD_WEB=Y
   Environment=QRD_WEB_HOST=control.example.com
   ```

3. **Port**: open TCP 41121 (`sudo ufw allow 41121/tcp`; `QRD_WEB_PORT` changes it); behind a router, forward external TCP 41121 to the same port of the server. If the external port is a different one, write `QRD_WEB_HOST` like `control.example.com:8443`. Access over IPv6 needs `API_BIND=::`.
4. **Certificate**: on the console, System › Certificates, under "Browser control certificate: automatic renewal (ACME, public CA)", click "ACME settings…", choose the DNS account saved on the DDNS page, tick "Renew automatically", then click "Renew now…". When it succeeds the entrance opens by itself, and the certificate is renewed automatically from then on. If you try the flow with the staging authority first, switch to production and order again afterwards. If another tool keeps the certificate, set `QRD_WEB_TLS_CERT` and `QRD_WEB_TLS_KEY` instead (readable by the `qrdesk` account).
5. **Check**: "Browser entrance" under System › Health is normal; opening `https://control.example.com:41121/web/` from outside shows the sign-in page without a certificate warning.
6. **Accounts and devices**: issue a bind code and set up an authenticator for each account that needs it, and turn on Settings › Incoming access › "Allow control of this device from a browser" on every device to be controlled, see section 8.7 of [operations.en.md](operations.en.md), which also tells how to turn it off; troubleshooting is in section 9 there.

## 8. Firewall example (ufw)

```bash
sudo ufw allow 21115:21117/tcp
sudo ufw allow 21120/tcp
sudo ufw allow 21115:21117/udp
# Only if the plain API is on (QRD_PLAIN_API=updates|full):
# sudo ufw allow 21114/tcp
# Only if browser control is on (QRD_WEB=Y):
# sudo ufw allow 41121/tcp
```

UDP 21115 is only used to detect the UDP NAT type; nothing else is affected when it is closed.

Do **not** open the WebSocket ports 21118/21119 to the internet (QRDesk clients do not use WebSocket; the WebSocket relay on 21119 is not even listening unless `QRD_RELAY_WS=Y`): they are for a reverse proxy (WSS) on this host or the LAN only, and the proxy's address must be in `TRUSTED_PROXIES` for `X-Real-IP` / `X-Forwarded-For` to count. This matches the port list `install.sh` prints when it finishes.

If the admin console is only used on the internal network, nothing extra needs to be opened: it shares the port with the HTTPS API, and sources are restricted by `QRD_ADMIN_WEB_ALLOW` and the console whitelist.

A second host that only runs a relay needs only the relay port open: TCP and UDP 21117 (`sudo ufw allow 21117/tcp`, `sudo ufw allow 21117/udp`); reporting to the main server is an outbound connection to the main server's 21120 and needs no inbound rule. A server with DDNS must be able to make outbound HTTPS connections (to the DNS provider's API and to the URLs that echo its public address).

A backup ID server (section 8.4 of [operations.en.md](operations.en.md)) opens the same ports as the primary (at least 21116 TCP/UDP and 21120 TCP, plus 21117 TCP/UDP if it runs a relay); 21120 must be reachable between the two servers.

Ports on client devices are a separate matter: a client with "Enable direct IP access" listens on 21118 (plaintext) and one accepting encrypted LAN connections on 21121, see section 5.3 of [install-client.en.md](install-client.en.md). The server's WebSocket port happens to be 21118 too; the two are unrelated.
