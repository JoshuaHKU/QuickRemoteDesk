#!/usr/bin/env bash
# QRDeskServer one-shot installer (Linux, systemd). Run as root from server/:
#
#   sudo ./install.sh --host rd.example.com|192.168.1.10 [--port 21116] [--bin target/release]
#                     [--cert fullchain.pem --key key.pem] [--no-start] [--dry-run]
#                     [--restart-relay]
#
# Creates the service account and /home/QRDServer/{bin,data,tls,logs,backup},
# copies the three binaries (keeping a .prev copy of any it replaces), installs
# the systemd units with your domain and ports, the logrotate rule and the
# backup units (the timer is enabled once data/backup-recipients.txt exists),
# then starts both services. To upgrade, use upgrade.sh: it checks the new version
# and goes back by itself. This one is safe to run again too: data/, tls/ and
# any drop-ins are never overwritten, and a running relay is only restarted
# with --restart-relay (that drops every relayed session: check first).
#
# --port is the base port P: P-2 HTTP API, P-1 NAT test, P signalling, P+1
# relay, P+2/P+3 WebSocket (P+3, the relay's, only with QRD_RELAY_WS=Y), P+4
# HTTPS API (docs/architecture.md section 2).
set -euo pipefail

DOMAIN="" PORT=21116 BIN="target/release" CERT="" KEY="" START=1 DRY=0 RELAY=0
ROOT=/home/QRDServer USER_NAME=qrdesk
HERE="$(cd "$(dirname "$0")" && pwd)"

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --host|--domain) DOMAIN="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --bin) BIN="$2"; shift 2 ;;
    --cert) CERT="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --no-start) START=0; shift ;;
    --restart-relay) RELAY=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

[ -n "$DOMAIN" ] || { echo "--host is required (domain name or IP address)" >&2; usage 1; }
case "$PORT" in ''|*[!0-9]*) echo "--port must be a number" >&2; exit 1 ;; esac
[ "$PORT" -ge 1026 ] && [ "$PORT" -le 65531 ] || { echo "--port out of range" >&2; exit 1; }
# b47 (doc 22): a domain, an IPv4 address or an IPv6 address (brackets optional).
DOMAIN="${DOMAIN#[}"; DOMAIN="${DOMAIN%]}"
if printf '%s' "$DOMAIN" | grep -Eq '^[0-9A-Fa-f:.]+$' && printf '%s' "$DOMAIN" | grep -q ':'; then
  RHOST="[$DOMAIN]"          # IPv6: bracketed in host:port
elif printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9.-]+$'; then
  RHOST="$DOMAIN"
else
  echo "--host: a domain name, IPv4 or IPv6 address" >&2; exit 1
fi
if { [ -n "$CERT" ] && [ -z "$KEY" ]; } || { [ -z "$CERT" ] && [ -n "$KEY" ]; }; then
  echo "--cert and --key go together" >&2; exit 1
fi

run() { if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi; }
[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || { echo "run as root (or with --dry-run)" >&2; exit 1; }

for b in QRDeskServer QRDeskRelay QRDesk-utils; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b (cargo build --release first)" >&2; exit 1; }
done

# The units in systemd/ carry the internal example ports 41114-41120 (or the
# upstream defaults 21114-21120 in a public export): map them onto --port.
render() {
  local src="$1" s
  s="$(cat "$src")"
  for i in 0 1 2 3 4 5 6; do
    s="${s//$((41114 + i))/@P$i@}"
    s="${s//$((21114 + i))/@P$i@}"
  done
  for i in 0 1 2 3 4 5 6; do s="${s//@P$i@/$((PORT - 2 + i))}"; done
  printf '%s\n' "${s//rd.example.com/$RHOST}"
}

echo "== account and directories"
if ! id "$USER_NAME" >/dev/null 2>&1; then
  run useradd --system --home "$ROOT" --shell /usr/sbin/nologin "$USER_NAME"
fi
run mkdir -p "$ROOT"/{bin,data,tls,logs,backup}
run chown root:root "$ROOT" "$ROOT/bin"
run chown -R "$USER_NAME:$USER_NAME" "$ROOT/data" "$ROOT/backup"
run chmod 750 "$ROOT/data" "$ROOT/backup"
# Doc 46 S-B02: a key written by an older build followed the umask (0644);
# new keys are created 0600.
if [ -f "$ROOT/data/id_ed25519" ] && [ ! -L "$ROOT/data/id_ed25519" ]; then
  run chmod 600 "$ROOT/data/id_ed25519"
fi
if [ -f "$ROOT/data/id_ed25519.pub" ] && [ ! -L "$ROOT/data/id_ed25519.pub" ]; then
  run chmod 644 "$ROOT/data/id_ed25519.pub"
fi
run chown root:"$USER_NAME" "$ROOT/tls"
run chmod 750 "$ROOT/tls"
# Doc 43 (SA-01): systemd opens the units' StandardOutput=append: files as root
# and follows links, so the service account must not be able to swap them: logs/
# is root's, not writable by it. The services write through the open files and
# logrotate runs as root (safe, as nobody else can place files there).
run chown root:"$USER_NAME" "$ROOT/logs"
run chmod 750 "$ROOT/logs"
# What an earlier layout let the account leave there (links, extra names of
# other files) is not touched, only reported.
if [ -d "$ROOT/logs" ]; then
  ODD="$(find "$ROOT/logs" -mindepth 1 \( ! -type f -o -links +1 \) -print | head -5)"
  if [ -n "$ODD" ]; then
    echo "refusing: $ROOT/logs holds something other than plain log files:" >&2
    echo "$ODD" >&2; exit 1
  fi
fi
for f in QRDeskServer.log QRDeskServer.error QRDeskRelay.log QRDeskRelay.error; do
  if [ -e "$ROOT/logs/$f" ] || [ -L "$ROOT/logs/$f" ]; then
    if [ -L "$ROOT/logs/$f" ] || [ ! -f "$ROOT/logs/$f" ]; then
      echo "refusing: $ROOT/logs/$f is not a regular file" >&2; exit 1
    fi
    run chown -h "$USER_NAME:$USER_NAME" "$ROOT/logs/$f"
  else
    run install -o "$USER_NAME" -g "$USER_NAME" -m 0640 /dev/null "$ROOT/logs/$f"
  fi
done

UPGRADE=0; [ -f "$ROOT/bin/QRDeskRelay" ] && UPGRADE=1
echo "== binaries"
for b in QRDeskServer QRDeskRelay QRDesk-utils; do
  # Doc 29 (P2-E): keep the rollback copy only when the binary changes --
  # installing the same package twice must not overwrite .prev with it.
  if [ -f "$ROOT/bin/$b" ] && ! cmp -s "$ROOT/bin/$b" "$BIN/$b"; then
    run cp -p "$ROOT/bin/$b" "$ROOT/bin/$b.prev"
  elif [ -f "$ROOT/bin/$b" ]; then
    echo "  $b unchanged; $b.prev kept"
  fi
  run install -o root -g root -m 0755 "$BIN/$b" "$ROOT/bin/$b"
done

if [ -n "$CERT" ]; then
  echo "== TLS certificate"
  run install -o root -g "$USER_NAME" -m 0644 "$CERT" "$ROOT/tls/fullchain.pem"
  run install -o root -g "$USER_NAME" -m 0640 "$KEY" "$ROOT/tls/key.pem"
elif [ ! -f "$ROOT/tls/fullchain.pem" ]; then
  echo "note: no CA certificate -- the account API serves the server's key-bound certificate (doc 22):"
  echo "      QRDesk clients connect by IP or name with the Key; browsers warn (compare the fingerprint from doctor)."
  echo "      For a domain with a public certificate, put fullchain.pem and key.pem in $ROOT/tls/ later."
fi

echo "== systemd units"
for u in QRDeskServer.service QRDeskRelay.service; do
  if [ "$DRY" = 1 ]; then
    echo "+ render systemd/$u -> /etc/systemd/system/$u"; render "$HERE/systemd/$u" | grep ExecStart
  else
    render "$HERE/systemd/$u" > "/etc/systemd/system/$u"
  fi
done
run install -m 0644 "$HERE/systemd/qrdeskserver.logrotate" /etc/logrotate.d/qrdeskserver
# Doc 46 S-11: logrotate checks hourly, so the rule's maxsize takes effect
# within the hour (why a drop-in: see the file). Hosts that run logrotate
# from cron instead of logrotate.timer are left as they are.
LOGROTATE_HOURLY=0
if systemctl cat logrotate.timer >/dev/null 2>&1; then
  LOGROTATE_HOURLY=1
  run mkdir -p /etc/systemd/system/logrotate.timer.d
  run install -m 0644 "$HERE/systemd/logrotate-hourly.conf" /etc/systemd/system/logrotate.timer.d/qrdesk-hourly.conf
else
  echo "note: no logrotate.timer here; logrotate keeps its own schedule (maxsize is checked when it runs)"
fi
run install -m 0644 "$HERE/systemd/qrdesk-backup.service" "$HERE/systemd/qrdesk-backup.timer" /etc/systemd/system/
run install -m 0755 "$HERE/systemd/qrdesk-backup-serve" /usr/local/bin/qrdesk-backup-serve
run systemctl daemon-reload
# A running timer keeps its old schedule until restarted.
if [ "$LOGROTATE_HOURLY" = 1 ]; then run systemctl restart logrotate.timer; fi

# Doc 29 (P2-E): backups are on as soon as there is somewhere to encrypt them
# to; without a recipients file the timer stays off, said loudly. A timer
# already enabled is never disabled here.
BACKUP_STATE="not enabled: no $ROOT/data/backup-recipients.txt (docs/operations.md section 6.1)"
if [ -f "$ROOT/data/backup-recipients.txt" ]; then
  if command -v age >/dev/null 2>&1; then
    if [ "$START" = 1 ]; then
      run systemctl enable --now qrdesk-backup.timer
    else
      run systemctl enable qrdesk-backup.timer
    fi
    BACKUP_STATE="enabled (daily 03:30)"
  else
    BACKUP_STATE="not enabled: backup-recipients.txt is there but age is not installed (apt install age)"
  fi
elif [ "$DRY" != 1 ] && systemctl is-enabled --quiet qrdesk-backup.timer 2>/dev/null; then
  BACKUP_STATE="enabled, but $ROOT/data/backup-recipients.txt is missing: every run will fail"
fi
echo "== backups: qrdesk-backup.timer $BACKUP_STATE"

if [ "$START" = 1 ]; then
  echo "== start"
  run systemctl enable QRDeskServer QRDeskRelay
  run systemctl restart QRDeskServer
  if [ "$UPGRADE" = 0 ] || [ "$RELAY" = 1 ]; then
    run systemctl restart QRDeskRelay
  else
    echo "note: QRDeskRelay not restarted (relayed sessions would drop); rerun with --restart-relay or: systemctl restart QRDeskRelay"
  fi
  [ "$DRY" = 1 ] || sleep 3
  run systemctl --no-pager --lines=0 status QRDeskServer QRDeskRelay || true
  if [ "$DRY" != 1 ]; then
    for u in QRDeskServer QRDeskRelay; do
      if ! systemctl is-active --quiet "$u"; then
        echo "WARNING: $u is not running -- see: journalctl -u $u -n 50; roll back with the .prev binaries" >&2
      fi
    done
    if [ "$UPGRADE" = 1 ] && [ "$RELAY" = 0 ] && ! cmp -s "$ROOT/bin/QRDeskRelay" "/proc/$(systemctl show -p MainPID --value QRDeskRelay)/exe" 2>/dev/null; then
      echo "note: the running QRDeskRelay is the previous binary until it is restarted"
    fi
  fi
fi

cat <<EOF

Done. Next:
  Key for clients:     sudo cat $ROOT/data/id_ed25519.pub
  First admin password: sudo cat $ROOT/data/initial-admin-password
  Change it:           sudo -u $USER_NAME bash -c 'cd $ROOT/data && $ROOT/bin/QRDesk-utils user passwd admin'
  Self-check:          sudo -u $USER_NAME bash -c 'cd $ROOT/data && $ROOT/bin/QRDesk-utils doctor --host $DOMAIN'
  Firewall:            TCP $((PORT - 1))-$((PORT + 1)) and $((PORT + 4)) (+$((PORT - 2)) if the plain API is on), UDP $((PORT - 1))-$((PORT + 1))
                       Do NOT open the WebSocket ports $((PORT + 2))/$((PORT + 3)) to the internet: they
                       are for a reverse proxy (WSS) on this host or LAN only, and its
                       address must be in TRUSTED_PROXIES for X-Real-IP/X-Forwarded-For to count.
                       QRDesk clients do not use them; the relay's ($((PORT + 3))) is off
                       unless QRD_RELAY_WS=Y
  Backups:             qrdesk-backup.timer $BACKUP_STATE
                       docs/operations.md (English: docs/operations.en.md) section 6
  Plain HTTP API:      off by default ($((PORT - 2)) not listening); QRD_PLAIN_API=updates|full to enable
  Web console:         QRD_ADMIN_WEB=Y in a drop-in; loopback only unless
                       QRD_ADMIN_WEB_ALLOW=<LAN CIDR> (e.g. 192.168.0.0/16) is set too
  Console uploads:     put the release public key in $ROOT/data/release.pub
EOF
