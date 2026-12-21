# Configuration & Environment Variables

This document is the single reference for every option that the
QuickRemoteDesk server binaries understand: `QRDeskServer` (ID / rendezvous
server and account API, derived from rustdesk-server's `hbbs`) and
`QRDeskRelay` (relay, derived from `hbbr`): command‑line flags, environment
variables, and configuration files.

> **TL;DR** — The shipped systemd units already pass the flags you need
> (`-p`, `-r`, `-k _`), and the defaults are the strict ones. Set anything else
> as `Environment=` lines in a systemd drop-in
> (`/etc/systemd/system/QRDeskServer.service.d/*.conf`) or in the data
> directory's `.env`.

---

## How configuration is loaded

Both servers read their configuration from the following sources. For
**`QRDeskServer`** the order of precedence, from highest to lowest, is:

1. **Command‑line flag** (e.g. `-p 21116`, `-k mykey`)
2. **`--config <file>`** — an INI file passed with `-c`/`--config`
3. **`.env`** — an INI file named `.env` in the working directory
4. **Inherited process environment** — variables exported before launch

A value set by a higher source overrides the same value from a lower one. Under
the hood every source is turned into a process environment variable, and the
code then reads that variable — so "flag", "config file" and "env var" are just
three ways to set the same thing.

For **`QRDeskRelay`** the precedence is: **flag** (`-b`, `-p`, `-k`) → **`.env`** →
**inherited environment**.

`RUST_LOG` is an exception to these rules. Both binaries initialize logging
before loading `.env` (or `QRDeskServer`'s `--config` file), so `RUST_LOG` must be set
in the inherited process environment.

---

## `QRDeskServer` — ID / rendezvous server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | `-` | Public key clients must use, a base64 secret key, or `-` / `_` to load or generate a key pair (`id_ed25519`, `id_ed25519.pub`). `-` and `_` have the same behavior (the shipped unit passes `-k _`). An explicitly empty value disables key validation; see [Keys](#keys-and-encryption). |
| `BIND` | `-b`, `--bind` | all interfaces | Local IPv4 or IPv6 address on which all `QRDeskServer` TCP, UDP, and WebSocket listeners bind (the API listeners use `API_BIND`). This does not change the addresses advertised to clients. Supported by `--config`, `.env`, and the inherited environment. |
| `PORT` | `-p`, `--port` | `21116` | Base port P: main TCP/UDP listening port. `QRDeskServer` also binds `PORT-1` (NAT type test), `PORT+2` (WebSocket), `PORT+4` (HTTPS API, `QRD_TLS_PORT`) and, only when `QRD_PLAIN_API` is not `off`, `PORT-2` (plain API). |
| `RELAY-SERVERS` | `-r`, `--relay-servers` | *(empty)* | Optional relay server override handed to clients, as comma-separated `host` or `host:port` values. Clients derive the relay as the rendezvous host with port P+1 when it is empty, but set it anyway (the shipped unit and `install.sh` do): it is also the allow-list for relay requests -- see [Relay requests](#relay-requests-requestrelay). |
| `RMEM` | `-M`, `--rmem` | `0` (system default) | UDP receive‑buffer size in bytes. Raise the OS limit first: `sudo sysctl -w net.core.rmem_max=52428800`. |
| *(config file)* | `-c`, `--config` | *(none)* | Path to an extra INI config file (see precedence above). |
| `TEST_HBBS` 🅴 | *(none)* | *(auto)* | UDP self‑test target checked at start‑up. Set to `no` to skip the check (useful behind some NATs/proxies), or to an explicit `host:port`. |
| `ALWAYS_USE_RELAY` 🅴 | *(none)* | `N` | `Y` forces every session through a relay (disables direct/hole‑punched connections). At runtime, send `always-use-relay Y` or `always-use-relay N` to the `QRDeskServer` [loopback console](#runtime-console). |
| `DB_URL` 🅴 | *(none)* | `./db_v2.sqlite3` | Path/URL of the SQLite database file. See [Database](#database). |
| `MAX_DATABASE_CONNECTIONS` 🅴 | *(none)* | `4` | Size of the SQLite connection pool (every acquire times out after 5 s). |

🅴 = no flag; set through `.env`, `--config` or the inherited process environment.

---

## `QRDeskRelay` — relay server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | *(empty)* | Without `-k` relay key validation is off. The shipped unit passes `-k _`, so the relay loads the same `id_ed25519` from the data directory as `QRDeskServer` and only admits clients holding the matching key. An empty key lets clients without a matching key use the relay; do not run an exposed relay that way. |
| `BIND` | `-b`, `--bind` | all interfaces | Local IPv4 or IPv6 address on which the relay TCP, UDP and WebSocket listeners bind. Supported by `.env` and the inherited environment; `QRDeskRelay` does not support `--config`. |
| `PORT` | `-p`, `--port` | `21117` | Relay listening port (P+1; TCP, and UDP for KCP unless `QRD_RELAY_UDP=N`). `QRDeskRelay` also binds `PORT+2` for WebSocket relay, only when `QRD_RELAY_WS=Y` (off by default). **Note:** when set via the `PORT` env var (not `-p`), `QRDeskRelay` listens on `PORT + 1`, so a shared `PORT=21116` makes `QRDeskServer`=21116 and `QRDeskRelay`=21117. |
| `TRUSTED_PROXIES` | *(none)* | *(empty)* | As for `QRDeskServer`: proxies whose `X-Forwarded-For` / `X-Real-IP` the WebSocket relay believes. |

### Relay bandwidth / QoS

These have no CLI flag and can also be changed through the `QRDeskRelay`
[loopback console](#runtime-console) (`tb`, `sb`, `ls`, `dt`, `t`, …; send `h`
for help).

| Variable | Default | Unit | Description |
|---|---|---|---|
| `SINGLE_BANDWIDTH` | `128` | Mb/s | Normal maximum bandwidth for each relay connection. |
| `TOTAL_BANDWIDTH` | `1024` | Mb/s | Aggregate bandwidth cap shared by all relay connections. |
| `LIMIT_SPEED` | `32` | Mb/s | Per-connection cap applied after a connection is downgraded, and to IPs in `blacklist.txt`. |
| `DOWNGRADE_THRESHOLD` | `0.66` | ratio (0–1) | Fraction of `SINGLE_BANDWIDTH` that a connection's lifetime-average throughput must exceed to trigger downgrade. |
| `DOWNGRADE_START_CHECK` | `1800` | seconds | Delay before a connection becomes eligible for the lifetime-average downgrade check. |

Downgrade is decided independently for each connection; it does **not** check
aggregate relay congestion. After `DOWNGRADE_START_CHECK`, a connection is
capped to `LIMIT_SPEED` once its average throughput since it started exceeds
`SINGLE_BANDWIDTH * DOWNGRADE_THRESHOLD`. A lone transfer can therefore be
downgraded even when the relay is otherwise idle. `TOTAL_BANDWIDTH` is a
separate aggregate cap.

These may also be placed in `.env` using the uppercase spellings shown above
(e.g. `SINGLE_BANDWIDTH=256`).

### Blocklists / blacklists (files, not env vars)

`QRDeskRelay` reads two optional files from its working directory at start‑up:

* **`blacklist.txt`** — IPs that are **bandwidth‑limited** (one IP per line;
  anything after the first space on a line is ignored).
* **`blocklist.txt`** — IPs that are **refused** outright.

With `QRD_RUNTIME_CONSOLE=Y` both can also be edited live through the `QRDeskRelay` loopback console (`ba`/`br`,
`Ba`/`Br`). Both files, when present in the data directory, are included in
`QRDesk-utils backup`.

### Runtime console

The runtime consoles are off by default; set `QRD_RUNTIME_CONSOLE=Y` to use them.
They are TCP command transports built into the services; they
are not `QRDesk-utils` commands or interactive standard-input consoles. A
connection from a loopback address is treated as a single console command:

```bash
# QRDeskServer: toggle forced relay on PORT-1 (21115 by default)
printf 'always-use-relay Y' | nc 127.0.0.1 21115

# QRDeskRelay: list commands on its relay PORT (21117 by default)
printf 'h' | nc 127.0.0.1 21117
```

Use the corresponding configured ports if you changed `PORT`.

---

## Database

At runtime the database location comes from **`DB_URL`** (default
`./db_v2.sqlite3`). If unset, `QRDeskServer` uses the SQLite file in its working
directory.

> QRDeskServer creates a missing database only on a
> first start (the data directory shows no earlier use: no `id_ed25519` before
> the start, no `-wal`/`-shm`, no `releases/`), or when started with `--init`
> (or `QRD_DB_INIT=Y`). Otherwise a missing database stops the service with an
> error instead of silently starting on an empty one. `QRDesk-utils`
> never creates a database, and refuses to upgrade an older schema unless given
> `--migrate`: stop the service, install the new binaries, start the service (it
> migrates), then use the CLI. When copying the database with the service
> stopped, run `PRAGMA wal_checkpoint(TRUNCATE)` first or copy the `-wal` file
> along with it.
>
> Before an existing database is migrated to a newer schema, the server (or
> `QRDesk-utils --migrate`) first writes a consistent copy next to it,
> `db_v2.sqlite3.pre-v<N>-<UTC time>.bak` (mode 0600; the newest three are
> kept), and logs the path. If that copy cannot be written the migration, and so
> the start, stops with an error. To go back to the previous binary, stop the
> service and put that copy back as `db_v2.sqlite3` (removing `-wal`/`-shm`).

> **Do not confuse `DB_URL` with `DATABASE_URL`.** The `DATABASE_URL` entry in
> the repository's `.env` is used **only at compile time** by `sqlx` to check SQL
> queries; it is **not** read by the running server. Setting `DATABASE_URL` on a
> running server has no effect — use `DB_URL`.

---

## Logging

Both binaries use `flexi_logger`, which honours the standard **`RUST_LOG`**
environment variable (default level `info`). Set it in the process environment
before launching the binary. A value in `.env` or `QRDeskServer`'s `--config`
file is loaded too late and has no effect on logging. With systemd, use a
drop-in:

```ini
[Service]
Environment=RUST_LOG=debug
```

---

## Keys and encryption

The `KEY` / `-k` value can be:

* a **public key** string — clients must present the matching key;
* a **base64‑encoded 64‑byte secret key** — the server derives the public key
  from it;
* **`-` or `_`** — the server loads a key pair from the working directory or
  generates one on first start, writing `id_ed25519` (private) and
  `id_ed25519.pub` (public);
* **empty** — key validation is disabled. `QRDeskServer` still loads or generates
  key files for signing but leaves its active validation key empty;
  `QRDeskRelay` neither loads nor generates a key. Both services then accept
  clients without validating a key.

`QRDeskServer` defaults to `-`, so it loads or generates a key pair even
without `-k`. `QRDeskRelay` defaults to an empty key; the shipped unit passes
`-k _` so that both services use the key pair in the shared data directory.
The `_` value is not a stricter mode than `-`.

To supply your own key pair, place `id_ed25519` and `id_ed25519.pub` in the
process's **current working directory** before first start. That directory may
differ from the directory containing the executable; with the shipped units it
is `/home/QRDServer/data`.

---

## Examples

### Command line — non-standard ports

```bash
# Base port 41116: the relay is on P+1 and must be named with -r.
QRDeskServer -p 41116 -r rd.example.com:41117 -k _
QRDeskRelay -p 41117 -k _
```

`install.sh --port P` writes these values into both units.

### systemd drop-in

```ini
# /etc/systemd/system/QRDeskServer.service.d/qrd.conf
[Service]
Environment=QRD_ADMIN_WEB=Y
Environment=QRD_ADMIN_WEB_ALLOW=192.168.1.0/24
Environment=RUST_LOG=info
```

Then `systemctl daemon-reload && systemctl restart QRDeskServer`.

---

## Port reference

All ports derive from the base port P (default 21116):

| Port | Proto | Server | Purpose |
|---|---|---|---|
| P-2 (21114) | TCP | QRDeskServer | Account / device HTTP API, plain (scope set by `QRD_PLAIN_API`; off by default, not listening) |
| P-1 (21115) | TCP + UDP | QRDeskServer | NAT type test |
| P (21116) | TCP + UDP | QRDeskServer | ID registration / rendezvous / hole punching |
| P+1 (21117) | TCP + UDP | QRDeskRelay | Relay (`QRDeskRelay -p`); KCP over UDP |
| P+2 (21118) | TCP | QRDeskServer | WebSocket rendezvous |
| P+3 (21119) | TCP | QRDeskRelay | WebSocket relay (relay port + 2); only with `QRD_RELAY_WS=Y`, off by default |
| P+4 (21120) | TCP | QRDeskServer | Account / device API over TLS and web console (`QRD_TLS_PORT`) |

Do not expose the WebSocket ports P+2 / P+3 to the internet: they are for a
reverse proxy (WSS) on the same host or LAN, whose address must be listed in
`TRUSTED_PROXIES`. QRDesk clients do not use WebSocket; the WebSocket relay
(P+3) is not even listening unless `QRD_RELAY_WS=Y`. `QRDesk-utils doctor <server-address> --port P` checks the
TCP ports from another machine.

---

## QRDeskServer variables

Beyond the options above, QRDeskServer has an account and device API and the
switches below. All are read like the upstream variables (flag-less:
`.env`, `--config` file or inherited environment). `Y`/`N` switches also accept
`yes`/`no`, `true`/`false`, `1`/`0`, `on`/`off` (any case). Any other value
means the switch's default, and the server logs a warning naming the switch.
Exceptions: `UDP_PUNCH`, `QRD_IPV6_PUNCH`, `QRD_HEARTBEAT`, `QRD_UPDATE`,
`QRD_RELAY_UDP` and `QRD_RELAY_UDP_FEC` treat only `N` (any case) as off and
anything else as on; `ALWAYS_USE_RELAY` and `QRD_DB_INIT` treat only `Y` as on.
Write `Y` or `N` for these; a wrong value is not warned about.

### API listeners

| Variable | Default | Description |
|---|---|---|
| `API_BIND` | `0.0.0.0` (all IPv4 interfaces) | Local IP both API listeners bind to. Set `::` to accept IPv6 too: on Linux (default `net.ipv6.bindv6only=0`) `::` listens on IPv4 and IPv6 at once. |
| `QRD_TLS_PORT` | `PORT+4` | HTTPS API port (TLS terminated in-process with rustls). `0` disables TLS. If the CA certificate cannot be loaded, the TLS listener starts with the key-bound certificate alone (see `QRD_TLS_PINNED`) and keeps retrying the CA certificate; with `QRD_TLS_PINNED=N` (or no server key) it waits and retries as before. The plain listener is unaffected. |
| `QRD_TLS_CERT` | `/home/QRDServer/tls/fullchain.pem` | PEM certificate chain, leaf first. |
| `QRD_TLS_KEY` | `/home/QRDServer/tls/key.pem` | PEM private key: PKCS#8, RSA (PKCS#1) or SEC1 EC (`openssl ecparam` / acme.sh output) all work. |
| `QRD_TLS_PINNED` | `Y` | Also serve the **key-bound certificate**, so clients can reach the HTTPS API by IP address. `N` / `NO` / `0` / `OFF` / `FALSE` (any case): off, only the CA certificate is served. See below. |
| `QRD_PLAIN_API` | `off` | What the plain port (`PORT-2`) serves; default `off` (every QRDesk client uses HTTPS; an unrecognised value is also `off`). `full`: everything. `updates`: only `GET /api/qrd/caps`, `POST /api/heartbeat`, `POST /api/sysinfo`, `POST /api/sysinfo_ver`, `POST /api/qrd/update/check`, `GET /api/qrd/update/file/:platform/:build`, `POST /api/qrd/update/report`, `GET /api/health`; anything else answers HTTP 426 `{"error":"https_required"}`. `off`: no plain listener. |

The certificate is reloaded on `SIGHUP` (`systemctl reload QRDeskServer`) and
when its files change (checked every 10 minutes). A failed reload keeps the old
certificate and retries every 30 seconds. Once a day the server checks the
expiry date; at 30, 14, 7, 3, 1 and 0 days left it writes alarm `2001`
(`tls_expiring`, device `""`, info `{"days_left": n}`) and pushes it to every
enabled admin's notification channels. Both listeners close connections whose
request headers (or TLS handshake) take longer than 10 seconds.

**Key-bound certificate.** At start the server creates (or reuses)
`qrd-tls-pinned.crt` / `qrd-tls-pinned.key` in its working directory
(`/home/QRDServer/data` with the shipped unit; key mode 600): a self-signed
ECDSA P-256 certificate valid for 365 days, with a non-critical private
extension (OID `2.25.22889926539105073`) holding an ed25519 signature by the
server key `id_ed25519` over the certificate's public key and the binding's
expiry. A QRDesk client configured with the server's Key accepts it whatever
address it used (IP, LAN name); the TLS handshake still proves possession of
the certificate's private key. The server checks it once a day and replaces it
when fewer than 30 days are left or when it no longer matches the server key.
Which certificate a client gets depends on the TLS SNI: a client that names a
host covered by the CA certificate gets the CA certificate (browsers and
domain setups, unchanged); a client connecting by IP address (no SNI) or naming
another host gets the key-bound one. The SHA-256 fingerprint is logged at start
(`key-bound TLS certificate SHA-256 …`), shown by `QRDesk-utils doctor`, and
reported in the signed `GET /api/qrd/caps` answer as `tls_fp` (feature
`tls_pinned`). Browsers do not trust this certificate: when opening the web
console by IP, compare the fingerprint before accepting the warning. A server
without a key (`-k` empty) cannot bind a certificate and logs a warning.

### Web console

| Variable | Default | Description |
|---|---|---|
| `QRD_ADMIN_WEB` | `N` | `Y`: serve the web console at `https://<host>:<QRD_TLS_PORT>/admin/`. HTTPS listener only; the plain port never serves `/admin`. Off, every `/admin` path is 404. |
| `QRD_ADMIN_WEB_ALLOW` | loopback | Client addresses (comma or space separated CIDRs, after `TRUSTED_PROXIES`) the console answers; anyone else gets 404. Default `127.0.0.0/8,::1/128`. For LAN access set it explicitly, e.g. `QRD_ADMIN_WEB_ALLOW=192.168.0.0/16`. Private ranges are not allowed by default because SNAT, docker's userland proxy or a same-host reverse proxy without `TRUSTED_PROXIES` make remote clients look private. A value with nothing parseable admits nobody. |
| `QRD_HTTP_MAX_CONN` | `2048` | Concurrent connections per HTTP listener (plain and HTTPS each); one over is closed at once. Connections idle for 120 s (no bytes either way, keep-alive included) are closed. |
| `QRD_RELEASE_PUBKEY` | *(empty)* | Release public key (base64) for the console's release upload; else `release.pub` in the working (data) directory. Neither: the upload control is disabled. `QRDesk-utils release add` reads the same two places (plus `--pubkey`). |
| `QRD_BACKUP_DIR` | `/home/QRDServer/backup` | Where the console's health page looks for the newest `qrdesk-backup-*.tar.gz.age` (names, dates and sizes only). |
| `QRD_BACKUP_FILE_MODE` | `0640` | Mode of each finished backup file written by `QRDesk-utils backup` (`0600`, `0640` or `0644`; anything else means `0640`). Set it in `qrdesk-backup.service` (a drop-in), not the server's. `0644` only if the account that pulls backups reads them through the "other" bits. |

Sign-in is for enabled admin accounts only (`POST /admin/api/login`, same rate
limits as `/api/login`; a non-admin gets 403). The session is a `web` row in
`user_token` (stored as sha256), sent as an `HttpOnly; Secure; SameSite=Strict;
Path=/admin` cookie, valid 8 hours from sign-in and 30 minutes after the last
request; `token list` shows it, `token revoke` ends it, and a password change,
disabling the account or removing its admin flag ends it too. Successful and
failed sign-ins are alarms `2002` / `2003` (device `""`), pushed like other
alarms. Read views: `GET /admin/api/{me,overview,devices,audit,users,releases,health}`
(`audit` takes `kind=conn|file|alarm`, `device`, `since`, `limit`, `before`,
`format=csv`).

Changes go through `POST /admin/api/action` (`user_create`,
`user_passwd`, `user_enable`, `user_disable`, `device_bind`, `device_unbind`,
`device_channel`, `release_promote`, `release_withdraw`, `alarm_handle`). Each
call needs the `X-QRD-CSRF` header (derived from the session; login and `/me`
return it) and the admin's password in the body, checked with the login rate
limits and lockout; after that routine actions need no password for 10 minutes and
ordinary changes for 5, while actions that are hard to undo always need it. A change refreshes the caches at once (as `SIGUSR1` does)
and is recorded as alarm `2004`, pushed to admins; `alarm_handle` (schema v2:
`audit_alarm.handled_at` / `handled_by`) is recorded only. `POST
/admin/api/logout` needs the `X-QRD-CSRF` header too. No new variables.

### Logins, credentials and device trust

Every switch in this table defaults to its strict value, which is what current
QRDesk clients need. The relaxed values exist only for clients older than the
features they guard; see [Relaxing for older clients](#relaxing-for-older-clients).

| Variable | Default | Description |
|---|---|---|
| `QRD_LOGIN_PLAIN` | `N` | Whether `/api/login` and `/api/password` accept a plaintext body. `Y`: yes. `loopback`: only from `127.0.0.1`, `::1`, `::ffff:127.0.0.1`. `N`: never (`{"error":"Encrypted login required"}`). Sealed bodies are always accepted; a replayed sealed body within 240 s (twice the accepted clock skew) is refused (`Stale request`). `/api/logout` acts only on API tokens. |
| `QRD_RDV_ONLY` | `Y` | Signalling (same-account password-free access, ListPeers, legacy RegisterPk binding) accepts only the `rdv_token` issued at login. `N` also accepts the API token. Bearer endpoints accept only API tokens in every mode. |
| `QRD_LISTPEERS_TOKEN` | `Y` | `Y`: ListPeers without a valid credential answers `error: "login_required"` and no peers. `N`: such a request still gets the full roster. |
| `QRD_RDV_RAW` | `N` | `Y`: signalling (PunchHole / RequestRelay / ListPeers) also accepts a raw token. QRDesk clients send one-time proofs instead (bound to the target device, valid 120 s, single use). `N`: proofs only. |
| `QRD_RDV_P1` | `N` | Whether same-account (password-free) access may rest on a proof that does not name the requesting device (a `p1:` proof, or a raw token). `N`: only `p2:` proofs count; they name the requester, the server checks that it is a device of the same account with a registered key, and passes its id and key to the target, which can then demand a signature from it. `Y`: `p1:` proofs grant access too. QRDesk clients send `p2:`. |
| `QRD_SIG_NONCE` | `Y` | Whether device-signed API requests (heartbeat, update check, audit records, ...) must use the signature format that covers a one-time nonce (`X-Qrd-Sig2` with `X-Qrd-Nonce`). Such a request is accepted once; the legacy `X-Qrd-Sig` header is then not needed. `N`: requests signed only in the older format (no nonce, so replayable within the 5-minute timestamp window) are accepted too. QRDesk clients sign with a nonce. |
| `TRUSTED_PROXIES` | *(empty)* | IPs/CIDRs (comma or space separated) whose `X-Forwarded-For` is believed; the rightmost entry is then the client IP. Empty: the TCP peer is always the client IP. A reverse proxy on the same host makes every client look like loopback unless it is listed here. |
| `NOTIFY_ALLOW_HOSTS` | *(empty)* | Host names (comma or space separated) a notification channel may use even though they resolve to a private or reserved address, e.g. a webhook receiver on the LAN. Without it every address a channel's host resolves to must be public. |
| `QRD_SELF_HOSTS` | *(empty)* | Extra names of this server. Notification channels may not point at them, at the relay host given with `-r`, or at the addresses those names resolve to (hairpin NAT would reach the router or the plain API port). |

Fixed limits (not configurable): per (user name, IP) 5 failed logins in 300 s
lock that pair for 300 s; per IP 20 login requests per 300 s (then HTTP 429
`rate_limited`); per user name 30 failures in an hour add a 2 s delay to every
further attempt; at most 2 password hashes run at once and a request that waits
more than 3 s for one gets 429; Bearer calls 120/min per token; device-signed
calls 60/min per device (a request refused by this limit does not use up its
nonce); ListPeers 20/min per credential (or source IP).
Request bodies: 64 KB for JSON endpoints, 1 MB for `/api/ab`, 256 KB for
device-signed endpoints; a body without `Content-Length` gets 411, any request carrying `Transfer-Encoding` gets 400, a body longer than its `Content-Length` (or 1 MB) is cut off, and the whole body must arrive within 15 s. Bearer and ListPeers requests whose token does not resolve, and same-account proofs in PunchHole / RequestRelay that do not verify, are limited to 20/min per client IP (an IPv6 client counts by its /64; checked before the database lookup). Refused proofs are logged at most once a minute, with a count. New device IDs registered from one IP (an IPv6 /64) are limited to 300 a day.

A new database gets an `admin` account with a random 20-character password,
written to `initial-admin-password` (mode 0600) in the data directory; only the
path is logged. The file is deleted after that account's password is changed.
An older deployment whose admin still has the password `admin` keeps working
from loopback only, and the server logs an error at start-up. New passwords
must have at least 10 characters.

#### Relaxing for older clients

A new deployment whose devices all run current QRDesk builds needs none of
this. If devices on older builds must keep working for a while, relax only
what they need, in the data directory's `.env` (or a systemd drop-in), then
restart the service:

| Older clients | Symptom with the strict defaults | Relax with |
|---|---|---|
| Clients that do not sign with a nonce | Heartbeat, update check and audit uploads fail with HTTP 401 `nonce required` | `QRD_SIG_NONCE=N` |
| Clients that send only the old (`p1:`) proof | No password-free access between devices of the same account (a password is asked instead) | `QRD_RDV_P1=Y` |
| Clients that send raw tokens in signalling | Same as above, and ListPeers answers `login_required` | `QRD_RDV_RAW=Y` (and, for API tokens in signalling, `QRD_RDV_ONLY=N`) |
| Clients that log in without sealing the request | `Encrypted login required` | `QRD_LOGIN_PLAIN=loopback` or `Y` |

Set them back (remove the lines) once no such device is left; `QRDesk-utils
release status` shows which build each device reported.

### Database

| Variable | Default | Description |
|---|---|---|
| `MAX_DATABASE_CONNECTIONS` | `4` | Pool size; waits, connects and recycles time out after 5 s (HTTP 503 `server_busy`). |
| `QRD_DB_INIT` | `N` | `Y` (or the `--init` flag) lets the service create a missing database even though the data directory has been used before. |
| `QRD_DATA` | `/home/QRDServer/data` | Data directory `QRDesk-utils` switches to before touching the database. When run as another user with `sudo` available, the CLI re-runs itself as `qrdesk`. |

The schema is versioned in `schema_version`, starting at v1 for QRDeskServer
1.0.0 (a new database is created directly at the current layout; tokens are
stored as sha256 hashes). A data directory that holds accounts but no
`schema_version` table -- for example a database from another server -- is
refused rather than guessed at.

### Device API, notifications, releases

| Variable | Default | Description |
|---|---|---|
| `QRD_HEARTBEAT` | `Y` | `N` stops advertising and serving the heartbeat command channel. |
| `AUDIT_RETENTION_DAYS` | `180` | Access records older than this are purged hourly. |
| `QRD_UPDATE` | `Y` | `N` turns release distribution off. |
| `QRD_RELEASE_DIR` | `releases` | Release store, relative to the working directory. `QRDesk-utils backup` backs up the manifests from the same place, so if you set it, give `qrdesk-backup.service` the same value. |
| `QRD_RELEASE_PUBKEY` | *(none)* | Release public key for `QRDesk-utils release add` (else `--pubkey` or `./release.pub`). |

**Renewal reminder.** Clients refuse a manifest whose `issued_at` is more
than 180 days old, so the release devices are offered must be signed again
from the same installer
(`release-tools/qrd-sign.py sign ... --channel <same channel>`) and replaced with
`QRDesk-utils release reissue` before then. Once the newest active release of a
platform and channel was signed more than 150 days ago:

- `release list` ends its line with `RENEW (N d)` (`EXPIRED (N d)` past 180 days)
  and prints a `WARNING: ...` line per such release on stderr; `release status`
  prints the same warnings (exit status stays 0);
- the web console's Releases page shows the warning above the table and a
  "Renew" / "Expired" tag in the "Signed" column;
- the server logs `release renewal: ...` at warn level a minute after startup
  and then once a day (only when `QRD_UPDATE` is not `N`).

Older, superseded active releases and manifests without `issued_at`
(which clients never expire) are not reported.

### P2P helpers (rendezvous)

| Variable | Default | Description |
|---|---|---|
| `UDP_PUNCH` | `Y` | Answer the UDP NAT test and forward UDP punch requests (`udp` in `/api/qrd/caps`). `N`: TCP punch and relay only. |
| `QRD_IPV6_PUNCH` | `Y` | Forward the peers' public IPv6 addresses in punch requests and answers, so two devices that both have global IPv6 connect directly over IPv6 (UDP/KCP) even when IPv4 needs a relay (`ipv6` in `/api/qrd/caps`; clients then default "Enable IPv6 P2P connection" to on). Only global-unicast addresses are passed on. The server itself needs no IPv6. `N`: not forwarded. |

### Relay requests (RequestRelay)

When hole punching fails, the controller asks the ID server to have the target
connect to a relay (`RequestRelay`), and the target connects to whatever relay
that message names. The ID server forwards the request only if:

- the target is registered and online (registered within the last 30 s, as for
  punch-hole requests); otherwise it answers with the refusal "Remote desktop is
  offline";
- the relay named is in the effective relay list: `-r` / `RELAY-SERVERS` plus
  the relays added in the web console or with `QRDesk-utils relay` (or
  `local-ip` when `--mask` is set). Names are compared as clients resolve them: host case-insensitive,
  trailing dot ignored, IP literals in canonical form, a missing port meaning
  `21117`. So with `-r rd.example.com:41117`, `RD.Example.com:41117` matches but
  `rd.example.com` (port 21117) does not. Anything else is refused with "Relay
  server not allowed by the ID server". An empty relay is filled with the
  server's own (`-r`);
- a licence key, if the request carries one, equals `-k`. Clients before b48
  do not put the key in this message (the relay itself checks it), so an
  empty key is accepted unless `QRD_RELAY_REQUIRE_KEY=Y`.

| Variable | Default | Meaning |
|---|---|---|
| `QRD_RELAY_REQUIRE_KEY` | `N` | `Y`: a RequestRelay without a licence key is refused ("Key mismatch"), as a PunchHoleRequest without one already is. Clients send the key in this message from b48; b47 and older cannot be relayed through the server once this is `Y` (hole punching and direct connections still work). No effect when the server runs without `-k`. |

Refusals are answered at once (`RelayResponse.refuse_reason`, which the client
shows as the connection error) and logged at info level with the source
address masked (IPv4 `a.b.c.x`, IPv6 `/64`), at most one line per source per
minute. Clients fill the relay from the punch-hole answer, which carries the
server's `-r` value, so they only diverge from it if the target device has its
own "relay-server" option set; such a device can no longer be reached over a
relay through this server. **Without `-r` nothing is restricted** (the server
does not know the public relay name clients derive from the rendezvous host);
it logs a warning at startup -- set `-r`.

### Relay over UDP (relay)

| Variable | Default | Description |
|---|---|---|
| `QRD_RELAY_UDP` | `Y` | `QRDeskRelay` also accepts KCP over UDP on the same port number as its TCP relay port (e.g. 21117/udp). `N`: TCP only; clients fall back to TCP relay. |
| `QRD_RELAY_UDP_FEC` | `Y` | Accept UDP relay sessions that ask for XOR forward error correction (the client decides; the relay mirrors it). |

### Connection limits, backup ID server, other

| Variable | Default | Description |
|---|---|---|
| `QRD_SIGNAL_MAX_CONN` / `QRD_SIGNAL_CONN_PER_MIN` / `QRD_SIGNAL_MAX_PER_SOURCE` | `8192` / `240` / `256` | QRDeskServer signalling: connections in total, new ones per source per minute, held by one source at a time. IPv6 counts per /64; loopback is exempt. |
| `QRD_RELAY_MAX_CONN` / `QRD_RELAY_CONN_PER_MIN` / `QRD_RELAY_MAX_PER_SOURCE` | `4096` / `120` / `256` | The same for QRDeskRelay. |
| `QRD_RELAY_WS` | `N` | `Y`: QRDeskRelay listens for WebSocket relay legs on its port + 2 (P+3). Off by default: QRDesk clients do not use it, and an unpaired WebSocket leg can make the relay hold tens of MiB. |
| `QRD_RELAY_WS_MAX_CONN` / `QRD_RELAY_WS_MAX_PER_SOURCE` | `8` / `2` | With `QRD_RELAY_WS=Y`: WebSocket relay connections in total (including those through a reverse proxy on this host) and held by one source at a time (a `TRUSTED_PROXIES` address is not limited per source). New ones per source per minute follow `QRD_RELAY_CONN_PER_MIN`. Before this version the total defaulted to 32 and also served as the per-source limit. |
| `QRD_NEW_ID_PER_MIN` | `600` | QRDeskServer: device IDs it has never seen, registered per minute in all. Beyond it a new device is answered "too frequent" and registers on a later try. Registrations come over UDP, whose source can be forged, so this bounds how fast the device table can grow. Device IDs follow the client's custom-ID rule: 6-64 bytes (UTF-8), the first character an ASCII letter or digit, then `\w` or `-`, `\w` in the Unicode sense (letters, combining marks, digits, connector punctuation such as `_`, and the zero-width joiner / non-joiner); no spaces, control characters or other format characters (such as bidi overrides or the zero-width space). IDs already in the database when the server starts that do not follow the rule (stored by an older server, which checked only the length) may still register and keep their ID; the server logs how many there are at start-up. One source address (IPv6 per /64) may register at most 100 distinct device IDs a day; the per-source throttle keeps at most 50 000 sources and stores only hashes of the IDs. When it is full a new source is served without being tracked (one warning a minute), so the global cap above still applies. Devices silent for 24 hours leave the in-memory table (their last-seen time is written back to the database as they leave) and are loaded again from the database when needed. When the server stops normally (SIGTERM, e.g. `systemctl stop` / `restart`) the last registration of every device in memory is written back too, taking at most 5 s; after a crash up to a day of last-seen precision may be lost. So `qrd_update_status.seen_at` (the `seen` column of `QRDesk-utils release status`, and the console's last seen for devices not in memory) means the last update check or the last registration written back, whichever is later. |
| `QRD_MAX_PEERS` | `100000` | QRDeskServer: rows in the device table. When it is reached, devices whose ID the server has never seen are answered "too frequent" and cannot register; devices already registered are not affected. A warning is logged once a minute, and server alarm 2023 is recorded and sent to all administrators at most once an hour. Registrations come over UDP, whose source can be forged, so without this made-up IDs could fill memory and disk. Raise it for deployments with more than 100 000 devices. Every 10 minutes the server also deletes device rows that have no account binding, no note or state set in the console, no group or pin, no trace of an API call (no `qrd_update_status` row; the signed heartbeat of every QRDesk client writes one), were created more than 24 hours ago and are not online (the count is logged), so a full table recovers by itself about a day after a flood stops; a real device that matched never reached the API, so nothing is lost, and it registers again under the same ID the next time it is online. With a cluster (backup server) configured no rows are deleted, as the device table is mirrored, but the count is still redone; a full table there needs manual cleanup or a larger `QRD_MAX_PEERS`. |
| `QRD_ROLE` | `primary` | `primary` or `backup`. |
| `QRD_CLUSTER_PEER` | *(empty)* | The other server, `https://host:port` (its PORT+4, no path). Required for `backup`. |
| `QRD_CLUSTER_CA` | *(empty)* | PEM of the CA that signed the peer's certificate. Empty: the CA at the end of this server's own chain. |
| `QRD_CLUSTER_ALLOW` | *(empty)* | Extra source networks for cluster requests (comma or space separated). |
| `QRD_CLUSTER_PUBLIC_CA` | `N` | `Y`: also accept a peer certificate from a public CA. |
| `QRD_RUNTIME_CONSOLE` | `N` | `Y`: accept runtime console commands from loopback. |
| `QRD_TLS_DIR` | `<data>/tls` | Directory of the certificates managed by the web console. |
| `QRD_SECRET_KEY` | `secret.key` | Path of the key that encrypts stored DDNS secrets. |

### Relay registration (relay)

A `QRDeskRelay` on another host can report to its main server (token from the
web console's relay page).

| Variable | Default | Description |
|---|---|---|
| `QRD_RELAY_REGISTER` | *(empty)* | `https://<main server>:<PORT+4>` (no path). Several servers may be listed, separated by commas. Empty: the relay does not report. |
| `QRD_RELAY_TOKEN` | *(empty)* | Relay token from the console; required with `QRD_RELAY_REGISTER`. |
| `QRD_RELAY_CA` | *(empty)* | Path of a private CA certificate (PEM) trusted in addition to the system roots. |
| `QRD_RELAY_SERVER_KEY` | *(empty)* | The main server's public key (base64, the same value as the clients' Key). With it the relay also accepts the main server's key-bound certificate, so `QRD_RELAY_REGISTER` may name an IP address, e.g. `https://192.168.1.10:21120`. Linux only. The console's relay-token dialog prints this line; opened by IP, it omits `QRD_RELAY_CA`. |

`QRD_REEXEC` is internal: `QRDesk-utils` sets it when it re-runs itself as the service user through `sudo`. Do not set it by hand.

### Rollout check

`QRDesk-utils doctor --host <host> --ca <ca.pem>` (`--domain` is an alias)
checks that the TLS certificate (`QRD_TLS_CERT`, or `--cert`) loads with its key
(`QRD_TLS_KEY`, or `--key`, when readable), is not expired or within 20 days
of expiry, covers `<host>`, and chains to `<ca.pem>` -- run it before clients
are pointed at the server. `<host>` may be an IP address; then the name check
is skipped, since clients using an IP verify the key-bound certificate. Run
from the data directory, it also reports whether the key-bound certificate is
bound to this server's key, the days left, and its SHA-256 fingerprint. `QRDesk-utils doctor <server-address> [--port P]`
checks from another machine that the TCP ports P-2 ... P+4 answer (default
P = 21116; UDP is not checked).

### Signals and files

* `SIGHUP`: reload the TLS certificate. The shipped unit maps
  `systemctl reload QRDeskServer` to it.
* Both handlers are installed first thing at start-up; a signal that arrives
  while the database is still opening is acted on once the API is up.
* `SIGUSR1`: refresh device bindings, blacklists and release caches now.
  `QRDesk-utils` sends it after changing accounts, tokens, bindings or
  releases, using the PID in `QRDeskServer.pid` (written to the working
  directory at start-up and checked to be a QRDeskServer process).
* `systemd/qrdeskserver.logrotate`: install as `/etc/logrotate.d/qrdeskserver`
  (daily, 14 kept, `copytruncate`; also as soon as a file passes 200 MB,
  `maxsize 200M`). `install.sh` adds
  `/etc/systemd/system/logrotate.timer.d/qrdesk-hourly.conf` so logrotate
  checks hourly (`systemd/logrotate-hourly.conf`; affects the timer for the
  whole host, but only size-based rules act on the extra runs). It runs as root, so `logs/` must be
  `root:qrdesk 0750` (as `install.sh` leaves it), not the service account's.

