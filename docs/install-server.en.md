[中文](install-server.md)

# Server installation

Using Ubuntu 22.04 / 24.04 (x86_64, systemd) as an example. Replace `rd.example.com` below with your domain; ports are computed from the default base port 21116. To change ports, use `install.sh --port` (section 2.1); for a manual install edit both systemd units: `-p` (base port P) and `-r` (relay address, port P+1) in `QRDeskServer.service`, and `-p` (P+1) in `QRDeskRelay.service`. The other ports are derived from the base port, see section 2 of [architecture.en.md](architecture.en.md). When the base port is not 21116, clients must enter the server address with the port (`rd.example.com:P`).

## 1. Preparation

| Item | Requirement |
|---|---|
| Domain | A domain that resolves to the server's public address. The account API uses HTTPS and the client verifies the certificate against the domain, so **an IP alone is not enough** |
| TLS certificate | A certificate covering that domain. Clients built from the public source trust only the system root certificates, so use a certificate issued by a public CA such as Let's Encrypt; with your own private CA, the client must be built with `QRD_API_CA` (see [build.en.md](build.en.md)) |
| Ports | Open TCP 21115–21117 and 21120, UDP 21116–21117 (plus TCP 21114 only if the plain API is on); set up port forwarding when behind a home router. Do **not** expose the WebSocket ports 21118/21119 (see section 8) |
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

After building, you can use `server/install.sh` to perform all the steps of sections 3 and 5 (account, directories and permissions, programs, systemd units, logrotate, backup units); it rewrites the unit files for your domain and base port:

```bash
cd server
sudo ./install.sh --domain rd.example.com --port 21116 \
     --cert /path/fullchain.pem --key /path/key.pem
```

- `--port` is the base port (default 21116); the other ports are derived as in section 2 of [architecture.en.md](architecture.en.md). `--bin` is the directory holding the programs (default `target/release`). `--cert` / `--key` go together; without them, put the certificate into `tls/` yourself (section 4).
- `--dry-run` only prints the commands that would be run; `--no-start` installs without starting.
- The backup units are installed but the timer is left disabled: put `backup-recipients.txt` in place first (section 6 of [operations.en.md](operations.en.md)), then enable it.
- Running it again performs an upgrade: the data directory, certificates and drop-ins are not overwritten, and a `.prev` copy of the old programs is kept; a running relay is not restarted by default (that would drop relayed sessions); add `--restart-relay` when needed.
- After installation, follow section 6 to get the Key, change the admin password and run the self-check.

The manual installation steps follow.

## 3. Account and directories

```bash
sudo useradd --system --home /home/QRDServer --shell /usr/sbin/nologin qrdesk
sudo mkdir -p /home/QRDServer/{bin,data,tls,logs,backup}
sudo cp target/release/{QRDeskServer,QRDeskRelay,QRDesk-utils} /home/QRDServer/bin/
sudo chown -R qrdesk:qrdesk /home/QRDServer/data /home/QRDServer/logs /home/QRDServer/backup
sudo chmod 750 /home/QRDServer/data /home/QRDServer/backup
sudo chown root:qrdesk /home/QRDServer/tls && sudo chmod 750 /home/QRDServer/tls
```

| Directory | Contents |
|---|---|
| `bin/` | The three programs (owned by root, read-only for the service account) |
| `data/` | Working directory: database, server key `id_ed25519`, release files `releases/`, `.env` |
| `tls/` | `fullchain.pem`, `key.pem` (private key 0640, group qrdesk) |
| `logs/` | Service logs |
| `backup/` | Encrypted backups |

## 4. TLS certificate

Put the certificate chain (leaf certificate first) at `/home/QRDServer/tls/fullchain.pem` and the private key at `key.pem`. PKCS#8, RSA (PKCS#1) and SEC1 EC private keys are supported.

When renewing with acme.sh, set reloadcmd to `systemctl reload QRDeskServer`: on SIGHUP the service reloads the certificate without dropping existing connections. Leaving it unset also works: the service checks every 10 minutes whether the certificate files have changed. When the certificate expires within 20 days, the server sends an alert to the administrators.

## 5. systemd

The repository's `server/systemd/` contains ready-made unit files (base port 21116, relay 21117). First change the domain in `-r rd.example.com:21117` in `QRDeskServer.service` to yours, change the ports if needed as described at the top (in both units), then install:

```bash
sudo cp server/systemd/QRDeskServer.service server/systemd/QRDeskRelay.service /etc/systemd/system/
sudo cp server/systemd/qrdeskserver.logrotate /etc/logrotate.d/qrdeskserver
sudo systemctl daemon-reload
sudo systemctl enable --now QRDeskServer QRDeskRelay
```

- `-k _`: use `id_ed25519` in the working directory (generated automatically on first start), and require clients to hold the matching public key.
- Other settings go in `/home/QRDServer/data/.env` or a systemd drop-in (`Environment=` in `/etc/systemd/system/QRDeskServer.service.d/*.conf`); for all options see [environment-variables.md](../server/docs/environment-variables.md).

## 6. After the first start

```bash
# Server public key: the Key to enter in clients
sudo cat /home/QRDServer/data/id_ed25519.pub; echo
# Initial admin password (this file is deleted automatically after the password is changed)
sudo cat /home/QRDServer/data/initial-admin-password; echo
# Change the admin password (interactive, at least 10 characters)
sudo -u qrdesk bash -c 'cd /home/QRDServer/data && /home/QRDServer/bin/QRDesk-utils user passwd admin'
# Self-check: file permissions, default password, certificate and domain
sudo -u qrdesk bash -c 'cd /home/QRDServer/data && /home/QRDServer/bin/QRDesk-utils doctor --domain rd.example.com'
```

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

- Web admin console: `QRD_ADMIN_WEB=Y`; by default only the server itself may reach it; for LAN access set `QRD_ADMIN_WEB_ALLOW` to the source subnets (e.g. `192.168.1.0/24`); then visit `https://rd.example.com:21120/admin/`.
- Encrypted backups: see section 6 of [operations.en.md](operations.en.md).
- P2P helpers: `UDP_PUNCH` (UDP hole punching) and `QRD_IPV6_PUNCH` (forward both peers' public IPv6 addresses so they can connect directly over IPv6) are both on by default and rarely need changing; the server itself needs no IPv6. Set to `N`, clients use only IPv4 punching or the relay.

## 8. Firewall example (ufw)

```bash
sudo ufw allow 21115:21117/tcp
sudo ufw allow 21120/tcp
sudo ufw allow 21116:21117/udp
# Only if the plain API is on (QRD_PLAIN_API=updates|full):
# sudo ufw allow 21114/tcp
```

Do **not** open the WebSocket ports 21118/21119 to the internet: they are for a reverse proxy (WSS) on this host or the LAN only, and the proxy's address must be in `TRUSTED_PROXIES` for `X-Real-IP` / `X-Forwarded-For` to count. This matches the port list `install.sh` prints when it finishes.

If the admin console is only used on the internal network, nothing extra needs to be opened: it shares the port with the HTTPS API, and sources are restricted by `QRD_ADMIN_WEB_ALLOW`.
