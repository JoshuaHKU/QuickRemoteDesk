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

For **`QRDeskServer`** the order of precedence, from highest to lowest, is:

1. **The service file**: a command‑line flag (e.g. `-p 21116`, `-k mykey`), then
   the INI file passed with `-c`/`--config`, then the process environment
   (`Environment=` in the systemd unit or a drop-in)
2. **The web console's settings** (System › Service config), stored in the
   database and applied at the next start. Only some variables can be set there.
   One that the service file sets is shown read-only on that page
3. **`.env`** — an INI file named `.env` in the working (data) directory
4. **The built-in default**

A value set by a higher source overrides the same value from a lower one, so a
line in `.env` has no effect on a variable that a drop-in or the console sets.
Older versions let `.env` override the environment of the service file. Under
the hood every source is turned into a process environment variable, and the
code then reads that variable — so "flag", "config file" and "env var" are just
three ways to set the same thing.

For **`QRDeskRelay`** the precedence is: **flag** (`-b`, `-p`, `-k`) →
**inherited environment** → **`.env`**. The console's settings do not apply to it.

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
| `TEST_HBBS` 🅴 | *(none)* | *(auto)* | UDP self‑test target checked at start‑up. Set to `no` to skip the check (useful behind some NATs/proxies), or to an explicit `host:port`. With `no` the signalling loop is not watched either: a loop that hangs is then neither noticed nor restarted, and the console's health page says "off", or that the main UDP port is not open. |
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
| `TRUSTED_PROXIES` | *(none)* | *(empty)* | As for `QRDeskServer`: proxies whose `X-Forwarded-For` / `X-Real-IP` the WebSocket relay believes. The proxy must overwrite or remove those the client sent, see there. |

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
  anything after the first space on a line is ignored). An IPv4 address may also be written
  `::ffff:a.b.c.d`; it is kept and shown as `a.b.c.d`.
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

Only one `QRDeskServer` runs in a working directory: it holds a lock on
`QRDeskServer.lock` there, and a second one says so and ends with status 1. Leave
the file where it is. If it cannot be locked (it is root's, or not a regular file), the
server runs without this protection and the log says so and why. Two servers in different
directories are not kept apart; give them different ports.

At runtime the database location comes from **`DB_URL`** (default
`./db_v2.sqlite3`). If unset, `QRDeskServer` uses the SQLite file in its working
directory.

> QRDeskServer creates a missing database only on a
> first start (the data directory shows no earlier use: no `id_ed25519` before
> the start, no `-wal`/`-shm`, no `releases/`), or when started with `--init`
> (or `QRD_DB_INIT=Y`). Otherwise a missing database stops the service with an
> error instead of silently starting on an empty one: first make sure that the database was not
> lost (mount, working directory, `DB_URL`, backup), and take `QRD_DB_INIT=Y` out again after
> that one start. `QRDesk-utils`
> never creates a database, and refuses to upgrade an older schema unless given
> `--migrate`: stop the service, install the new binaries, start the service (it
> migrates), then use the CLI; `upgrade.sh` does this in the right order. When copying the database with the service
> stopped, run `PRAGMA wal_checkpoint(TRUNCATE)` first or copy the `-wal` file
> along with it.
>
> Before an existing database is migrated to a newer schema, the server (or
> `QRDesk-utils --migrate`) first writes a consistent copy next to it,
> `db_v2.sqlite3.pre-v<N>-<UTC time>.bak` (mode 0600; the newest three are
> kept), and logs the path. If that copy cannot be written the migration, and so
> the start, stops with an error. To go back to the previous binary, stop the
> service and put that copy back as `db_v2.sqlite3` (removing `-wal`/`-shm`);
> what was written since the migration is lost. `upgrade.sh --rollback` does both.
> Always go back with the `upgrade.sh` of the **newest** package, whatever version you go
> back to. Those of b82 and earlier, also the copies in `upgrade/<time>/`, do not say that
> changes to two-step codes are undone (an old or lost phone gives valid codes again), and
> do not end with a line that sums up the result.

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

Key files that exist are never changed. A new pair is made only if neither file is there, by one
program; others that start at the same time use that pair. `QRDeskRelay` leaves that to
`QRDeskServer`: it first waits up to 10 s, without listening, and only then makes a pair itself, as
on a host that has only the relay. If only the private key is there, it is used and
`id_ed25519.pub` is added. If the private key is missing although `id_ed25519.pub` is there, or
cannot be read, or is malformed, the program says so and stops (exit status 1): restore the private
key, as a new one would have to be entered in every client. For a new key on purpose, move both
files away.

If the power fails while the pair is made, an `id_ed25519.new-*` or `id_ed25519.pub.new-*` may be
left beside it; the server removes it at a start ten minutes later or more. **Do not `shred` or
overwrite such a file: it may be the private key itself under a second name.** `rm` is safe.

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

All ports except the browser entrance's derive from the base port P (default 21116):

| Port | Proto | Server | Purpose |
|---|---|---|---|
| P-2 (21114) | TCP | QRDeskServer | Account / device HTTP API, plain (scope set by `QRD_PLAIN_API`; off by default, not listening) |
| P-1 (21115) | TCP + UDP | QRDeskServer | NAT type test |
| P (21116) | TCP + UDP | QRDeskServer | ID registration / rendezvous / hole punching |
| P+1 (21117) | TCP + UDP | QRDeskRelay | Relay (`QRDeskRelay -p`); KCP over UDP |
| P+2 (21118) | TCP | QRDeskServer | WebSocket rendezvous |
| P+3 (21119) | TCP | QRDeskRelay | WebSocket relay (relay port + 2); only with `QRD_RELAY_WS=Y`, off by default |
| P+4 (21120) | TCP | QRDeskServer | Account / device API over TLS and web console (`QRD_TLS_PORT`) |
| 41121 | TCP | QRDeskServer | Browser entrance, HTTPS and WebSocket (`QRD_WEB_PORT`, a fixed number); only with `QRD_WEB=Y`, off by default |

Devices register over UDP on P. From b81 one that cannot use UDP (UDP disabled in its
settings, or a SOCKS / HTTP proxy set) registers over a TCP connection to P instead and keeps
it open; the limits are `QRD_TCP_REG_MAX` and `QRD_TCP_REG_PER_SOURCE`. Sessions to such a
device go through the relay.

Do not expose the WebSocket ports P+2 / P+3 to the internet: they are for a
reverse proxy (WSS) on the same host or LAN. Clients use them only when "use WebSocket" is
turned on in their settings, which is off by default. Before turning it on:

- **The WebSocket relay must run** (`QRD_RELAY_WS=Y`, off by default, P+3). Otherwise the
  device registers and shows as online, but no session to it can be made: its side of the
  relay has nothing to connect to.
- **The proxy must be listed in `TRUSTED_PROXIES`**, of `QRDeskServer` and of `QRDeskRelay`,
  and pass on the client's address. Otherwise all devices behind it share the proxy's address
  and with it the limits of one source: 64 registered devices, about 30 registrations a minute
  and 100 new device IDs a day.

`QRDesk-utils doctor <server-address> --port P` checks the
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
| `QRD_HTTP_MAX_CONN` | `2048` | Concurrent connections per HTTP listener (plain and HTTPS each); one over is closed at once. One source (an IPv4 address, or an IPv6 /64) may hold a quarter of it, 512 by default, and open as many a minute as the whole limit; devices behind one router are one source. Loopback and `TRUSTED_PROXIES` have no limit per source, so a proxy should limit its clients itself; 32 more places are kept for loopback when all are taken. Request bodies being received take at most 128 MB over all listeners and 32 MB per source (the address the proxy passes on, when it is trusted); a request over that is answered 503. Connections idle for 120 s (no bytes either way, keep-alive included) are closed. |
| `QRD_RELEASE_PUBKEY` | *(empty)* | Release public key (base64) for the console's release upload; else `release.pub` in the working (data) directory. Neither: the upload control is disabled. `QRDesk-utils release add` reads the same two places (plus `--pubkey`). |
| `QRD_BACKUP_DIR` | `/home/QRDServer/backup` | Where the console's health page looks for the newest `qrdesk-backup-*.tar.gz.age` (names, dates and sizes only). It must be the directory the timer writes to (`--out`): while `backup-recipients.txt` in the data directory names a key, the server raises alarm `2027` once the newest file there is 50 hours old, or 50 hours after it first found none or could last read the directory, and again every 24 hours until there is a new one. The console goes by the same period. |
| `QRD_BACKUP_MAX_AGE_HOURS` | `50` | That period, in hours; for backups that are not made every day. A file dated in the future does not count. `0`: no alarm `2027`, and the console does not judge the age. |
| `QRD_PATH_STATS` | `N` | `Y`: controlling sides (b77 or later) report once at the end of a session whether it was direct or relayed (`POST /api/qrd/path-stat`, signed by the device; `path_stats` in the caps), and the console's home page charts the last 30 days. Kept is a count per day and kind of session for 400 days: no device, other end, address or time of day, in the database or the log. Not mirrored. Off: the endpoint is 404 and nothing is kept. |
| `QRD_BACKUP_FILE_MODE` | `0640` | Mode of each finished backup file written by `QRDesk-utils backup` (`0600`, `0640` or `0644`; anything else means `0640`). Set it in `qrdesk-backup.service` (a drop-in), not the server's. `0644` only if the account that pulls backups reads them through the "other" bits. |

Sign-in is for enabled admin accounts only (`POST /admin/api/login`, same rate
limits as `/api/login`; a non-admin gets 403). The session is a `web` row in
`user_token` (stored as sha256), sent as an `HttpOnly; Secure; SameSite=Strict;
Path=/admin` cookie, valid 8 hours from sign-in and 30 minutes after the last
request; `token list` shows it, `token revoke` ends it, and a password change,
disabling the account or removing its admin flag ends it too. Successful and
failed sign-ins are alarms `2002` / `2003` (device `""`), pushed like other
alarms. Everything a page shows comes from a `GET` under
`/admin/api/` (`audit` takes `kind=conn|file|alarm`, `device`, `since`, `limit`,
`before`, `format=csv`).

An admin with two-step verification gives a 6-digit code or a recovery code besides
the password; `QRDesk-utils user totp status <name>` tells who that is.

Two-step verification of every account, admins included, is managed on its page on the
console: turn it on by scanning a code or by sending a link, replace the phone, turn it off,
new recovery codes, unlock after ten wrong codes. "My security" at the top right does the
same for one's own account.

- Only an admin who has it can do any of this. The first admin gets it on the server:
  `QRDesk-utils user totp bind <name>`, then "Set up an authenticator" on the console's
  sign-in page. That ends the account's console and browser sessions.
- It takes the admin's own 6-digit code. After a change of an ordinary account no other code
  is needed for 5 minutes in that session. For an admin, for an account that was one within
  24 hours, for one's own account and for turning it off, the password and a code are needed
  every time (for one's own account also a recovery code).
- A new phone replaces the old one only when its first code is confirmed. "The old phone is
  lost" ends the old phone, the recovery codes and the sessions at once; until the account is
  bound again it signs in neither to the console nor at the browser entrance. An
  authenticator bound on the backup server is not affected and is reset there, with
  `QRDesk-utils user totp reset <name>`.
- A setup link (`/account/setup#...`, at the console's address and behind its allow list)
  is valid for 24 hours, works once, can be withdrawn, and takes the account's password too.
  It ends for good when the admin who made it is disabled or loses the admin flag or
  two-step verification, or their phone is reported lost. The code stands after the `#`, so it is in no server log.
- The Accounts page also sets who has to have it: nobody (the default), all admins, all accounts
  or chosen ones, at once or after 7 or 30 days. It lists the accounts concerned before it is
  saved, takes the admin's password and 6 digits, and is told to all admins. During that time
  the console reminds the admins concerned; afterwards an account without it can sign in
  neither to the console nor at the browser entrance (`totp_must_bind`), and its console
  sessions end. It does not hold while no other admin has two-step verification, so that
  nobody is locked out, and not on a backup server, which does not get the setting. The QRDesk
  client and devices signed in already are not affected.
- Neither this setting nor the rule for new admins (below) is in force while no enabled admin
  has two-step verification. The console says so before the last one turns it off, and on the
  Accounts page as long as it lasts; `QRDesk-utils` says so after `user totp reset`,
  `user disable`, `user admin <name> off` and `user delete`. So change a phone with "New phone"
  under "My security" rather than with a reset, and after a reset run
  `QRDesk-utils user totp bind <name>` right away. An admin without two-step verification cannot
  disable, demote or delete one who has it (`operator_no_totp`); the command line can.
- An ordinary account replaces its own phone and recovery codes at the browser entrance, signed
  in there: "Two-step verification" at the top. It takes the password and 6 digits of the
  present phone or a recovery code. A new phone ends the account's browser sign-ins; the QRDesk
  client's stay. Admins change theirs on the console.
- For somebody without the phone and without a recovery code, an admin issues a sign-in code
  there. It takes the place of the 6 digits for one sign-in within an hour, at the console or
  at the browser entrance, with the account's own password. It does nothing else: a change on
  the console still takes the 6 digits. It is shown once, only its hash is kept, issuing
  another one voids it, and so do new recovery codes and whatever ends a setup link. A sign-in
  that fails on the server's side does not use it up. Wrong ones count together
  with wrong codes; issuing one unlocks the account's codes.
- Every change is in the operation log and is told to the account and all admins (alarms
  `2009` turned on, `2024` link made, `2033` any other change).

An admin with two-step verification also gives a code to make an account an admin, and to
change the password of another admin, enable or delete one, or an account that was one within
24 hours. To change one's own password on the console, an admin gives the present one every
time (the five minutes without a password do not count here), and with two-step verification a
code or a recovery code too; `QRDesk-utils user passwd` asks for neither. If the server's clock
ran fast and was set back, codes are refused until the time has caught up with the last code
used, because no code may be used twice; use a recovery code until then. Without the phone: sign in with a
recovery code, or run `QRDesk-utils user totp reset <name>`, which always works, then bind
again. A backup server only shows the state. A sign-in refused after
the right password is alarm `2003`, as is one that gives no code within 15 minutes. When
alarms tell of one wrong code after another, change the password first: whoever is trying
codes knows it. 
An admin without an authenticator signs in with the password alone in two cases: the account
was an admin before the upgrade to v14 and has been one ever since, or no other admin has
two-step verification. Everybody else who became an admin is refused at the console and at the
browser entrance (`totp_must_bind`, alarms `2003` and `2007`) until another admin turns it on
for them, or `QRDesk-utils user totp bind <name>` on the server gives a bind code. Taking the
admin flag away and giving it back makes a new admin. The QRDesk client signs in as before.

The page Live connections (`GET /admin/api/live`) lists who controls which device, from
the devices' access records and heartbeats. An admin can end a connection there: the
device is told with every heartbeat for up to a minute, until it no longer lists that
connection. A connection its device has not reported lately is shown as unknown. Of each
device the connections it lists and the newest 200 other open records are looked at; the
page says when one may be missing. A temporary limit that ends a device's sessions also
ends, by their numbers, those the device lists but whose sign-in is not on record.
What pages ask for by themselves (this list, the load card, the sidebar's counts, the
DDNS log) puts off the sign-out after 30 minutes idle only if somebody typed or clicked
there since the last time.

Changes go through `POST /admin/api/action` (accounts, sessions, devices,
releases, relays, backup ID servers, temporary limits, DDNS, certificates,
server settings, the console's allow list), apart from the uploads of releases
and certificates, which have a path each. Each call needs the `X-QRD-CSRF` header (derived from the session; login and `/me`
return it) and the admin's password in the body, checked with the login rate
limits and lockout; after that routine actions need no password for 10 minutes and
ordinary changes for 5, while actions that are hard to undo always need it. A
change refreshes the caches at once (as `SIGUSR1` does), is kept in the operation
log for a year and is recorded as alarm `2004`, pushed to admins; routine actions
such as marking an alarm as handled are only recorded. `POST
/admin/api/logout` needs the `X-QRD-CSRF` header too.

### Browser controller

Lets a user control a device from a browser, without the client installed. The page
is part of the server program and is served at `https://<QRD_WEB_HOST>:<port>/web/`:
sign in with two-step verification, pick one of the account's devices, control its
screen. A device takes such sessions only after its own setting "Allow control of this
device from a browser" was turned on, which is off by default.

Off by default; without `QRD_WEB=Y` no port is opened, no certificate is made and the
native service is unaffected. These are service-file settings: they cannot be changed on
the console and take effect at a restart. A restart of `QRDeskServer` ends the browser
sessions, which pass through it; those of the native clients go on.

| Variable | Default | Description |
|---|---|---|
| `QRD_WEB` | `N` | `Y`: serve the browser entrance (`/web/*`). Off, every `/web` path is 404. |
| `QRD_WEB_HOST` | *(empty)* | The public host name of the entrance, without a scheme: a host of its own, not one the API, a relay or a backup ID server is reached by. A subdomain of the domain already in use will do; add `:port` if the public port differs from `QRD_WEB_PORT`. Every POST must carry an `Origin` equal to `https://<host>:<port>` (no `:443`). Unset or malformed: 404 for everything. |
| `QRD_WEB_PORT` | `41121` | The entrance's own port (HTTPS and WebSocket), on the addresses the API listens on. |
| `QRD_WEB_TLS_CERT` / `QRD_WEB_TLS_KEY` | *(empty)* | Certificate and key files kept by something else. Set both: they are used as they are, and not renewed from the console. |
| `QRD_WEB_TLS_DIR` | `<data>/tls-web` | Otherwise: the directory of the certificate the console obtains (ACME). |
| `QRD_CAPS_PRIVATE` | `N` | `Y`: `/api/qrd/caps` names the relays and backup ID servers (`relays`, `id_servers`) only to a device bound to an account (signed as `X-Qrd-Sig2`) or a signed-in user (Bearer token); everybody else gets the rest, with `"partial": true`: also a registered device nobody has signed in on, since anybody can register one. Optional: with `N` whoever finds the address can read this deployment's host names there. Clients up to b75 do not sign this request, so with `Y` they no longer learn of listed relays to measure. The self-check shows the setting while `QRD_WEB=Y`; neither value is a fault. |
| `QRD_WEB_MAX_CONN` | `256` | Connections to the entrance at a time; a quarter of it per address (IPv6 per /64). |
| `QRD_WEB_MAX_SESSIONS` | `16` | Remote sessions at a time. Each may use 1 MiB of memory in the server; more than 256 counts as 256. |
| `QRD_WEB_MAX_PER_ACCOUNT` / `QRD_WEB_MAX_PER_IP` | `4` / `4` | Of those, by one account and from one address (IPv6 per /64). |
| `QRD_WEB_CONNECT_PER_MIN` | `10` | Connection requests of one account per minute. File connections are counted apart, against the same number. |
| `QRD_WEB_FILES` | `N` | `Y`: browser sessions may transfer files, see [below](#file-transfer-from-a-browser). |
| `QRD_WEB_FILES_MAX_SESSIONS` | `4` | File connections at a time, one per account; they take no place from the remote sessions. Each may use 1 MiB of memory; more than 64 counts as 64. |
| `QRD_WEB_FILES_MB_PER_DAY` | `10240` | MiB the file connections of one account may move in a day (this server's local date), both ways together. Counted in memory: a restart begins anew. |

The entrance stays closed, and the start-up log and the self-check say why, when its
settings could harm the HTTPS API or lead to it: `QRD_WEB_PORT` is one of the server's
own ports (rendezvous port - 2 to + 3, `QRD_TLS_PORT`); `QRD_WEB_TLS_DIR` and
`QRD_TLS_DIR` are the same directory or one is inside the other, links followed; or the
API has no key-bound certificate (`QRD_TLS_PINNED=N`, no `id_ed25519`), because it would
then show its host name to everybody (not with `QRD_TLS_PORT=0`). Nor does it open while
`QRD_WEB_HOST` is the host of the API's certificate, a relay or a backup ID server, or is
not covered by the names its certificate is renewed for; those two, and a port in use by
something else, are looked at again every 30 seconds.

The entrance has a certificate of its own, good for `QRD_WEB_HOST`, and never uses one
of the API's; the API's certificate, its renewal and its reload are not affected
by it. The port opens once that certificate loads. It is replaced without a
restart (the files are looked at every 10 minutes, on `SIGHUP` at once). It is
for `QRD_WEB_HOST` alone unless other names are set on the console; a wildcard that covers
the host will do too. A wildcard stands for one level: `*.example.com` is good for
`control.example.com`, not for `example.com` or `a.b.example.com`. **Certificates of a
public CA are published: once it is issued, its name stays in the public certificate logs
for ever.** Any other host among the names is therefore refused, and so is a wildcard
directly below a host in use by the API, a relay (`-r` or the console's list) or a backup
ID server. Nothing is ordered while the API's certificate cannot be read. The key stays on
the server, mode 0600; a wildcard's could stand in for every host of that level. The
DDNS page keeps both hosts, in one configuration (a line each) or in two with the same
account. The certificate is shown only to clients
that name `QRD_WEB_HOST` in the TLS handshake (SNI); a reverse proxy in front of
the entrance has to send it too. On the console, Certificates has a section that
obtains and renews it over ACME with a DNS account from the DDNS page; it renews
with a third of its life left, and the console warns at 14, 7, 3, 1 and 0 days. Before
an order the port must be open or free. A certificate that was issued but could not be
put into service is kept in `<QRD_WEB_TLS_DIR>/pending` and tried again every 3 hours
without a new order, until it is given up on the console (the next order then waits as
after a failed one; switch the renewal off to have none); failed orders are repeated
after 12, 24, 48, then every 72 hours (saving the settings starts afresh). A run with the staging directory that goes through
is shown as such, counts as no failure and is not repeated.

A session goes only to a relay that is on the console's relay list or in `-r`,
looked up and checked again before the server connects to it; without such a
relay there are no browser sessions. The server's own loopback is not used while
`QRD_RUNTIME_CONSOLE=Y`. Devices that have not reported support for browser
sessions are refused as too old. Sessions are recorded as alarm type 2025 (never
pushed): `event` is `start`, `end`, `refused` or `left` (the page went away before there
was a session), `by` is who ended it (`page`, `device`, `server`). The device's own
connection records of such a session (`new`, `auth`, `close`) are marked `browser` once
its `auth` record has named the session; a connection that never signed in stays
unmarked. That record is the device's word: it can name a real session of its own for
another connection of the same hour, but not make one up. Alarm 2025 is the server's.

The files of the page are sent compressed, and a browser may keep them but asks each time
whether they are still good (`Cache-Control: no-cache` with an `ETag`): after an upgrade the new
page is there at once. Whatever depends on the account is `no-store` and not compressed.

#### File transfer from a browser

Off by default, and nothing of it is offered or accepted without `QRD_WEB_FILES=Y`. The device
has a switch of its own, "Allow file transfer from a browser", also off, which this server
cannot change. The device also decides where files go (two fixed folders of the signed-in
user), refuses while its screen is locked or the session may not control it, and has limits of
its own. The files are encrypted between the page and the device; this server sees neither
names nor content.

The page opens a second connection for them. The server allows it only while the same sign-in
has a remote session with the same device, and ends it with that session. A newer one of the
same sign-in replaces it. What tells a file connection from a remote session is the page's
word, so the limits here manage traffic; they are no protection against a changed page. The
device's are.

Alarm 2025 has `"kind": "files"` for these connections and at the end `bytes`, what went
through, encryption included. File names are only in the device's own file records, which carry
`"via": "browser"`. For notifications these count as files (`on_file`), sent when at least one
arrived; the connection itself is not reported as another remote session.

To take it back set `QRD_WEB_FILES=N` and restart; nothing is kept in the database.

An account needs two-step verification (RFC 6238, 6 digits, 30 s) to sign in
there. It is turned on on the account's page on the [web console](#web-console), or with
the password and a bind code from `QRDesk-utils user totp bind <name>` (24 hours, once).
The account is told whenever a code is issued. Making an
account an admin (console or `user admin <name> on`) ends its bind code and browser
sessions, and clears two-step verification that no admin with two-step verification turned
on: bound with a code of the command line, or before v13. Done on the console, the new
admin then has to bind again before signing in. Ten single-use recovery codes are shown when it is
turned on. Ten wrong codes within 24 hours leave only recovery codes (counted in
memory, so a restart clears it). `QRDesk-utils user totp reset <name>` turns it
off and ends the account's console and browser sessions; `user totp status <name>` shows
the state. It protects the browser entrance and, for admins, the
[web console](#web-console), which count wrong codes together. The native client still
signs in with the password alone.

The session is a `webctl` row in `user_token`: 8 hours at most, 30 minutes idle,
ended by logout, `token revoke`, a password change, disabling the account or a
reset. Sessions and two-step secrets are not mirrored to a backup server, which
answers 503 on `/web`. It is only told which accounts have two-step verification on the
primary. An admin among them cannot open the backup's console until an authenticator is
set up there too, with a bind code issued on the backup server.

Who has to have two-step verification is not mirrored either, which matters before and after
the backup server takes over:

- The setting on the Accounts page does not exist there. An admin the primary refuses because
  the time is over still opens the backup's console with the password alone, if they were an
  admin before the upgrade to v14. Set it again on the new primary.
- A backup server whose database was made with v14 or later knows no admins from before. As
  soon as another admin has two-step verification at the primary, every admin without it counts
  as a new one there and is refused. That other admin cannot sign in there either until they
  are bound there, so begin on that server's command line:
  `QRDesk-utils user totp bind <name>`.

To be ready for it, bind at least one admin on the backup server beforehand.

The secrets are sealed with `secret.key`; both are in the
backup: restoring one makes recovery codes used since then valid again, so reset
the accounts concerned afterwards. A change of `QRD_ROLE` ends these sessions.

Failed browser sign-ins are counted apart from native ones and do not lock the
native sign-in; a lock there does hold at the browser entrance. Alarms: `2006`
browser sign-in, `2009` two-step verification turned on and `2024` bind code
issued (records); `2007` refused after the right password (somebody may know it;
at most 20 an hour per account and reason, 200 in all), also when an admin enters
a wrong code for a change on the console that takes one; `2008` a device was added
to an account, however it was bound: recorded under the device, pushed to that
account and the admins. A device that signs out and in again to the same account
is recorded too, worded differently and pushed to the account only. Wrong
passwords and a missing code are only logged.

Changing or clearing an account's notification settings sends a message to the
channels it had before.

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
| `TRUSTED_PROXIES` | *(empty)* | IPs/CIDRs (comma or space separated) whose `X-Forwarded-For` is believed; the rightmost entry, with or without a port, is then the client IP; if it cannot be read, the proxy's own address is taken. The WebSocket ports take `X-Real-IP` first. **The proxy must overwrite or remove any `X-Real-IP` and `X-Forwarded-For` the client sent** (nginx: `proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr;`); one it passes on lets the client choose its address. Empty: the TCP peer is always the client IP. A reverse proxy on the same host makes every client look like loopback unless it is listed here. |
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
stored as sha256 hashes). The current version is v14. An older database is brought up to
date when the server starts, after a copy was made (see [Database](#database)).
A program that is older than the database still starts and only logs a warning: put the
copy back rather than run it that way. What each version added:

| Version | Added |
|---|---|
| v2 | Alarms can be marked as handled |
| v3 | Access records are told apart by device and nonce |
| v4 | DDNS, the console's allow list, sealed secrets |
| v5 | Relay list and relay state |
| v6 | Mirroring to a backup server, backup ID servers |
| v7 | Device marks, operation log, server settings, certificate events, update source |
| v8 | Two-step verification; the marker of access records that come from a browser session |
| v9 | Temporary limits (mirrored), daily counts of direct and relayed sessions (not mirrored) |
| v10 | Which accounts have two-step verification on the primary (mirrored). The upgrade ends the console sessions of admins who have it, and from then on they need a code: first make sure that the authenticator still gives codes or that an unused recovery code is at hand, and with neither run `QRDesk-utils user totp reset <name>`. With a backup server, check on the console that both are in step before upgrading either, and upgrade the backup first |
| v11 | Registrations over an encrypted connection (not mirrored), results of the server's own checks (not mirrored) |
| v12 | Devices whose changed key waits for a release, and the releases (mirrored) |
| v13 | Replacing an authenticator while the old one works, who turned two-step verification on, accounts whose phone was lost (not mirrored). Existing authenticators and recovery codes keep working; a binding begun but not confirmed starts again with the same bind code |
| v14 | Who has to have two-step verification before signing in with a browser, sign-in codes issued by an admin (not mirrored). The admins there are at the upgrade are remembered: they sign in as before. Those made later need it once another admin has it. Neither the setting nor that list is mirrored: see [two-step verification on a backup server](#browser-controller) before a switch. Going back to build 83 without the copy of the database (one server of a pair, or after `upgrade.sh --continue`) keeps the list but build 83 does not maintain it: an admin whose flag was taken away and given back in that time still counts as one from before after the next upgrade. Turn two-step verification on for them; one made in that time counts as new |

A data directory that holds accounts but no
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
| `QRD_TCP_REG_MAX` / `QRD_TCP_REG_PER_SOURCE` | `4096` / `64` | QRDeskServer: devices registered over a TCP or WebSocket connection (clients behind a proxy, with UDP disabled or using WebSocket; doc 76), in total and per source. Each holds its connection open. IPv6 counts per /64. Behind a proxy listed in `TRUSTED_PROXIES` the per-source limit counts the address the proxy passes on; only when it passes on none is the connection exempt. A device refused for a limit is answered "too frequent"; a route it already had stays. |
| `QRD_REG_PROOF` | `record` | QRDeskServer: whether a device registering proves that it holds its private key (doc 72 §1, §6). `record`: clients from b81 on sign a challenge, the result is counted and shown on the console's device page, and nothing is refused. `change`: the key of a device that has proved it is only replaced with the old key's signature; any other new key waits until an administrator releases it (console, device page) or, if the original device has not been online for 24 hours and there is no backup server, the account it was bound to (on the device, signed in with a code if it has two-step verification). Devices that never proved their key register as before. Better set it on the console (System > Service settings), which refuses `change` while no device has proved its key and, in a pair, while the other server is unreachable, too old, or (on the primary) not set to `change` itself; the variable is not checked. In a pair change the backup first. After restoring an older database run `QRDesk-utils peer proof-reset --migrate` before the start (`upgrade.sh --rollback` does it). An unrecognised value is `record`. |
| `QRD_RELAY_MAX_CONN` / `QRD_RELAY_CONN_PER_MIN` / `QRD_RELAY_MAX_PER_SOURCE` | `4096` / `120` / `256` | The same for QRDeskRelay. A relayed session is two connections and counts as two until it ends (up to b80 as one after its first 30 s), so the default total allows 2048 sessions. |
| `QRD_RELAY_WS` | `N` | `Y`: QRDeskRelay listens for WebSocket relay legs on its port + 2 (P+3). Off by default: QRDesk clients use it only with "use WebSocket" turned on (such a device cannot be reached while this is `N`, although it shows as online), and an unpaired WebSocket leg can make the relay hold tens of MiB. |
| `QRD_RELAY_WS_MAX_CONN` / `QRD_RELAY_WS_MAX_PER_SOURCE` | `8` / `2` | With `QRD_RELAY_WS=Y`: WebSocket relay connections in total (including those through a reverse proxy on this host) and held by one source at a time (a `TRUSTED_PROXIES` address is not limited per source). A session between two devices that both use WebSocket takes two until it ends: with the defaults, two devices behind one address can have one such session at a time, so no file transfer beside the picture. New ones per source per minute follow `QRD_RELAY_CONN_PER_MIN`. Before this version the total defaulted to 32 and also served as the per-source limit. |
| `QRD_NEW_ID_PER_MIN` | `600` | QRDeskServer: device IDs it has never seen, registered per minute in all. Beyond it a new device is answered "too frequent" and registers on a later try. Registrations come over UDP, whose source can be forged, so this bounds how fast the device table can grow. Device IDs follow the client's custom-ID rule: 6-64 bytes (UTF-8), the first character an ASCII letter or digit, then `\w` or `-`, `\w` in the Unicode sense (letters, combining marks, digits, connector punctuation such as `_`, and the zero-width joiner / non-joiner); no spaces, control characters or other format characters (such as bidi overrides or the zero-width space). IDs already in the database when the server starts that do not follow the rule (stored by an older server, which checked only the length) may still register and keep their ID; the server logs how many there are at start-up. One source address (IPv6 per /64) may register at most 100 distinct device IDs a day; the per-source throttle keeps at most 50 000 sources and stores only hashes of the IDs. When it is full a new source is served without being tracked (one warning a minute), so the global cap above still applies. Devices silent for 24 hours leave the in-memory table (their last-seen time is written back to the database as they leave) and are loaded again from the database when needed. When the server stops normally (SIGTERM, e.g. `systemctl stop` / `restart`) the last registration of every device in memory is written back too, taking at most 5 s; after a crash up to a day of last-seen precision may be lost. So `qrd_update_status.seen_at` (the `seen` column of `QRDesk-utils release status`, and the console's last seen for devices not in memory) means the last update check or the last registration written back, whichever is later. |
| `QRD_MAX_PEERS` | `100000` | QRDeskServer: rows in the device table. When it is reached, devices whose ID the server has never seen are answered "too frequent" and cannot register; devices already registered are not affected. A warning is logged once a minute, and server alarm 2023 is recorded and sent to all administrators at most once an hour. Registrations come over UDP, whose source can be forged, so without this made-up IDs could fill memory and disk. Raise it for deployments with more than 100 000 devices. Every 10 minutes the server also deletes device rows that have no account binding, no note or state set in the console, no group or pin, no trace of an API call (no `qrd_update_status` row; the signed heartbeat of every QRDesk client writes one), were created more than 24 hours ago and are not online (the count is logged), so a full table recovers by itself about a day after a flood stops; a real device that matched never reached the API, so nothing is lost, and it registers again under the same ID the next time it is online. With a cluster (backup server) configured no rows are deleted, as the device table is mirrored, but the count is still redone; a full table there needs manual cleanup or a larger `QRD_MAX_PEERS`. |
| `QRD_NO_ANSWER_MS` | `5500` | QRDeskServer: when a device does not answer a connection request within this many milliseconds, the server tells the controller so instead of leaving it to its own timeout. `3000` to `6500` (values outside are brought into it); `0` turns it off. Relay requests and browser sessions are not affected. Each case is logged as `no answer from <device>`, at most one line a minute per device. |
| `QRD_ROLE` | `primary` | `primary` or `backup`. |
| `QRD_CLUSTER_PEER` | *(empty)* | The other server, `https://host:port` (its PORT+4, no path). Required for `backup`. |
| `QRD_CLUSTER_CA` | *(empty)* | PEM of the CA that signed the peer's certificate. Empty: the CA at the end of this server's own chain. |
| `QRD_CLUSTER_ALLOW` | *(empty)* | Extra source networks for cluster requests (comma or space separated). |
| `QRD_CLUSTER_PUBLIC_CA` | `N` | `Y`: also accept a peer certificate from a public CA. |
| `QRD_RUNTIME_CONSOLE` | `N` | `Y`: accept runtime console commands from loopback. |
| `QRD_TLS_DIR` | `<data>/tls` | Directory of the certificates managed by the web console. |
| `QRD_SECRET_KEY` | `secret.key` | Path of the key that encrypts stored DDNS secrets and two-step verification secrets. It is made when it is first needed, which takes a file system with hard links (not FAT or exFAT). If the power fails just then, a `secret.key.new-*` may be left beside it; the server removes it at a start ten minutes later or more. **Do not `shred` or overwrite such a file: it may be the key itself under a second name.** `rm` is safe. |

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

