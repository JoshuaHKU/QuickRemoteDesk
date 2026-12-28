#!/usr/bin/env bash
# Tests upgrade.sh without systemd, root or a server: the script runs with its paths
# pointed at a temporary directory and with stand-ins for systemctl, ss and the like.
# The database work is done by the real QRDesk-utils. Run by tests/upgrade_script.rs:
#
#   bash tests/upgrade_test.sh DIR REAL_UTILS fakes|cases|steps [K/N]
#
# DIR has old.sqlite3 and new.sqlite3. K/N: only the K-th of N shares, so that N of these can
# run at a time; then `fakes`, which only makes the stand-ins they share, has to run first.
#
# 不用 systemd、root 和真服务，测试 upgrade.sh：路径指到临时目录，systemctl、ss 等用替身，
# 数据库部分用真的 QRDesk-utils。由 tests/upgrade_script.rs 运行；K/N 表示只跑 N 份中的第 K 份，
# 以便同时跑 N 个；这时要先跑一次 fakes，它只生成公用的替身。
set -uo pipefail
REAL="$2" PART="$3" SHARE="${4:-1/1}"
FIX="$1/$PART-${SHARE%/*}"
mkdir -p "$FIX" && cp "$1/old.sqlite3" "$1/new.sqlite3" "$FIX/" || exit 1
HERE="$(cd "$(dirname "$0")/.." && pwd)"
FAILS=0 PASSED=0 TURN=0
turn() { TURN=$((TURN + 1)); [ $((TURN % ${SHARE#*/})) = $((${SHARE%/*} % ${SHARE#*/})) ]; }

# ------------------------------------------------------------- the stand-ins
FAKE="$1/fake" OWN="$FIX/own"
mkdir -p "$OWN"
export REAL_PATH="$PATH" FAKE
if [ ! -d "$FAKE" ]; then
mkdir "$FAKE"
stand_in() { cat > "$FAKE/$1"; chmod +x "$FAKE/$1"; }
stand_in id <<< $'#!/bin/bash\necho 0'
stand_in journalctl <<< $'#!/bin/bash\nexit 0'
# `step` counts what the script does once the service has been stopped. At step $T/cut the
# power fails: everything of this run is gone at once; also at the first one like $T/cut-at.
# At step $T/fail that step fails.
# 从停服务起逐步计数：到第 $T/cut 步、或第一个符合 $T/cut-at 的步骤时模拟断电（这次运行的所有进程同时
# 消失），到第 $T/fail 步让该步失败。
cat > "$FAKE/step.inc" <<'S'
step() {
  local n
  [ -f "$T/armed" ] || return 0
  n=$(( $(cat "$T/steps" 2>/dev/null || echo 0) + 1 )); echo $n > "$T/steps"
  # shellcheck disable=SC2254 # a pattern
  case "$*" in $(cat "$T/cut-at" 2>/dev/null)) echo $n > "$T/cut" ;; esac
  # The script, and this program's own session.
  [ "$n" != "$(cat "$T/cut" 2>/dev/null)" ] || { kill -9 -- "-$(cat "$T/group")"; kill -9 0; }
  [ "$n" != "$(cat "$T/fail" 2>/dev/null)" ] || { echo "$*" > "$T/failed"; exit 1; }
}
# Root must not touch anything in data/ by name: the service account could make it a link.
only_service() {
  local a
  [ -z "${AS_SERVICE:-}" ] || return 0
  for a in "$@"; do case "$a" in "$T/root/data"*) echo "root: $*" >> "$T/by-root" ;; esac; done
}
S
sed -i.x 's|cat |/bin/cat |g' "$FAKE/step.inc"
for c in cp mv rm mkdir cat cmp head chmod sync; do
  stand_in $c <<S
#!/bin/bash
. "$FAKE/step.inc"
step $c "\$@"; only_service $c "\$@"
PATH="\$REAL_PATH" exec $c "\$@"
S
done
# As quick as it is without a disk behind it.
stand_in sync <<S
#!/bin/bash
. "$FAKE/step.inc"
step sync
S
stand_in chown <<S
#!/bin/bash
. "$FAKE/step.inc"
only_service chown "\$@"
S
# Like the real one it stays, and waits for the program. It must get nothing of root's.
stand_in runuser <<'S'
#!/bin/bash
. "${PATH%%:*}/vars"
[ -z "${ROOTS_OWN:-}" ] || echo "the environment: $*" >> "$T/leaks"
! { { : >&9; } 2>/dev/null || { : >&8; } 2>/dev/null; } || echo "the lock or the output: $*" >> "$T/leaks"
# (A shell does not tell what was ignored before it started.)
[ -z "$(perl -e 'print grep { ($SIG{$_} // "") eq "IGNORE" } qw(TERM HUP)')" ] || echo "ignored signals: $*" >> "$T/leaks"
[ ! -t 0 ] && ! { : < /dev/tty; } 2>/dev/null || echo "the terminal: $*" >> "$T/leaks"
shift 3
AS_SERVICE=1 "$@"
S
stand_in setsid <<'S'
#!/usr/bin/perl
use POSIX ();
POSIX::setsid(); exec { $ARGV[0] } @ARGV;
exec "/bin/bash", @ARGV; # a script without "#!", see `program`
exit 127;
S
stand_in flock <<'S'
#!/usr/bin/perl
open(my $f, "<&=", $ARGV[1]) or die; exit(flock($f, 6) ? 0 : 1);
S
stand_in install <<'S'
#!/bin/bash
# Drops -o and -g, which need root.
. "$(dirname "$0")/step.inc"
step install "$@"; only_service install "$@"
a=()
while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
S
stand_in df <<'S'
#!/bin/bash
echo "Filesystem 1024-blocks Used Available Capacity Mounted"
echo "x 9 9 $(cat "$T/free" 2>/dev/null || echo 99999999) 1% /"
S
stand_in ss <<'S'
#!/bin/bash
case "$1" in
  -Hltnp)
    for u in QRDeskServer QRDeskRelay; do
      [ -f "$T/$u.pid" ] || continue
      p=$(cat "$T/$u.pid") || exit 1; [ "${p:-0}" != 0 ] || continue
      if [ $u = QRDeskServer ]; then l="2115 2116 2120"; else l=2117; fi
      [ $u != QRDeskServer ] || [ ! -f "$T/no-ports" ] || continue
      for x in $l; do echo "LISTEN 0 128 0.0.0.0:$x 0.0.0.0:* users:((\"$u\",pid=$p,fd=9))"; done
    done ;;
  -Hlunp)
    [ -f "$T/QRDeskServer.pid" ] || exit 0
    p=$(cat "$T/QRDeskServer.pid") || exit 1; [ "${p:-0}" != 0 ] || exit 0
    [ ! -f "$T/no-ports" ] || exit 0
    # Fails so many times once the server is $of and nothing is under way.
    if read -r of left 2> /dev/null < "$T/ss-fails" && [ "$left" != 0 ] && [ ! -f "$T/root/upgrade/unfinished" ] &&
       [ "$(sed -n 2p "$T/root/bin/QRDeskServer")" = "# $of" ]; then
      echo "$of $((left - 1))" > "$T/ss-fails"; exit 1
    fi
    for x in 2115 2116; do echo "UNCONN 0 0 0.0.0.0:$x 0.0.0.0:* users:((\"QRDeskServer\",pid=$p,fd=9))"; done ;;
  *) cat "$T/connected" 2>/dev/null
     echo "0 0 127.0.0.1:2117 127.0.0.1:$RANDOM" ;;
esac
S
# A program is a script whose third line says how it behaves once it is started.
stand_in systemctl <<'S'
#!/bin/bash
PATH="$REAL_PATH"
. "$(dirname "$0")/step.inc"
get() { cat "$T/$unit.$1" 2>/dev/null || echo "$2"; }
state() { echo "$2" > "$T/$unit.$1"; }
how() { sed -n 3p "$T/root/bin/$unit"; }
db() { "$REAL" upgrade "$1" "$T/root/data/db_v2.sqlite3"; }
up() {
  local pid
  pid=$(( $(cat "$T/pids" 2>/dev/null || echo 100) + 1 )); echo $pid > "$T/pids"
  mkdir -p "$T/proc/$pid/fd"
  cp "$T/root/bin/$unit" "$T/proc/$pid/exe"
  case "$(how)" in
    *slow*) # systemd's own process first
      cp "$T/proc/$pid/exe" "$T/proc/$pid/real"; echo systemd > "$T/proc/$pid/exe"
      (sleep 1; mv "$T/proc/$pid/real" "$T/proc/$pid/exe") > /dev/null 2>&1 & ;;
    *other*) echo other > "$T/proc/$pid/exe" ;;
  esac
  ln -s "$T/root/data/db_v2.sqlite3" "$T/proc/$pid/fd/7"
  printf 'A=b\0%s\0' "$(cat "$T/environ" 2>/dev/null)" > "$T/proc/$pid/environ"
  state pid $pid; state active active; state restarts 0; state looks 0
}
if [ "$1" = show ]; then
  unit="$2" what="$4"
  case "$what" in
    MainPID) get pid 0 ;;
    NRestarts) get restarts 0 ;;
    ActiveState)
      # Time passes with every look at a running service.
      if [ "$(get active inactive)" = active ]; then
        n=$(( $(get looks 0) + 1 )); state looks $n
        case "$(how)" in
          *crashes*) [ $n -lt 2 ] || { state active activating; state pid 0; } ;;
          *loops*) [ $n -lt 2 ] || { up; state restarts $n; } ;;
        esac
      fi
      get active inactive ;;
  esac
  exit 0
fi
unit="$2"
[ "$1 $unit" != "stop QRDeskServer" ] || [ ! -f "$T/arm" ] || touch "$T/armed"
step systemctl "$@"
echo "$1 $unit: $(how)" >> "$T/calls"
case "$1" in
  stop) case "$(how)" in *hangs*) exit 1 ;; esac
        [ ! -f "$T/breaks" ] || sed -i.x 's/fine/nostart/' "$T/root/bin/$unit"
        [ ! -f "$T/interrupt-stop" ] || kill -TERM "$PPID"
        state active inactive; state pid 0 ;;
  start|restart)
    [ "$1" = restart ] || [ "$(get active inactive)" != active ] || exit 0
    case "$(how)" in *nostart*) state active failed; state pid 0; exit 1 ;; esac
    if [ "$unit" = QRDeskServer ]; then
      case "$(how)" in
        *new*) db rehearse > /dev/null || exit 1 ;;
        *picky*) grep -q "^schema $OLD\$" <<< "$(db look)" || { state active failed; state pid 0; exit 1; } ;;
      esac
    fi
    up
    # The server does not outlive the restart of the relay: it ends, or is started again, or
    # does not listen any more.
    if [ "$unit" = QRDeskRelay ] && [ -f "$T/with-relay" ]; then
      unit=QRDeskServer
      case "$(cat "$T/with-relay")" in
        ends) state active inactive; state pid 0 ;;
        again) up; state restarts 1 ;;
        shuts) touch "$T/no-ports" ;;
      esac
      unit=QRDeskRelay
    fi
    # The new server ruins the database.
    if [ -f "$T/ruin" ] && [[ "$(how)" = *new* ]]; then echo ruined > "$T/root/data/db_v2.sqlite3"; fi
    if [ -f "$T/ruin-page" ] && [[ "$(how)" = *new* ]]; then "$(dirname "$0")/sql" ruin; fi
    # Somebody at the keyboard gives up while the check runs.
    if [ -f "$T/interrupt" ] && [ "$unit" = QRDeskServer ]; then
      kill -INT "$PPID"; kill -HUP "$PPID"; kill -TERM "$PPID"
    fi ;;
esac
exit 0
S

# The database as somebody else writes to it: `write` (one more device), `count`, `ruin` (a page
# that nothing reads but a full check). $2: another file.
stand_in sql <<'S'
#!/bin/bash
PATH="$REAL_PATH" python3 - "$1" "${2:-$T/root/data/db_v2.sqlite3}" <<'P'
import sqlite3, sys
what, path = sys.argv[1:]
c = sqlite3.connect(path)
if what == "write":
    c.execute("insert into peer(guid, id, uuid, pk, info) values(randomblob(16), abs(random()), x'01', x'01', '{}')")
elif what == "count":
    print(c.execute("select count(*) from peer").fetchone()[0])
elif what == "proofs":
    print(c.execute("select count(*) from qrd_device_proof").fetchone()[0])
else:
    q = "select rootpage from sqlite_master where name = 'idx_audit_conn_peer'"
    page, size = c.execute(q).fetchone()[0], c.execute("pragma page_size").fetchone()[0]
    c.execute("pragma wal_checkpoint(truncate)")
c.commit()
c.close()
if what == "ruin":
    with open(path, "r+b") as f:
        f.seek((page - 1) * size)
        f.write(b"\x55" * 200)
P
S
fi
if [ "$PART" = fakes ]; then
  # The program has to be of the version that the script and the databases are of.
  ASKED=$(sed -n 's/.*= "\(api [0-9]*\)".*/\1/p' "$HERE/upgrade.sh") HAS=$("$REAL" upgrade api 2>&1)
  cp "$FIX/old.sqlite3" "$FIX/try.sqlite3"; "$REAL" upgrade rehearse "$FIX/try.sqlite3" > /dev/null
  WANT=$("$REAL" upgrade look "$FIX/new.sqlite3" --quick | grep '^schema ')
  MADE=$("$REAL" upgrade look "$FIX/try.sqlite3" --quick | grep '^schema ')
  [ "$HAS" = "$ASKED" ] && [ -n "$MADE" ] && [ "$MADE" = "$WANT" ] || {
    echo "$REAL is of another version: '$HAS' instead of '$ASKED', '$MADE' instead of '$WANT'" >&2; exit 1
  }
  exit 0
fi

# Without "#!": macOS takes a good part of a second to look over a new file that has one before
# it runs it, one file at a time, and there are hundreds of them here. A shell runs it as well.
# 不写 “#!”：macOS 首次运行带 “#!” 的新文件前要检查零点几秒，还只能逐个来，而这里有几百个。
program() { # path, build, behaviour
  printf '# a stand-in\n# %s\n# %s\necho "x 1.0.0 (built %s)"\n' "$2" "$3" "$2" > "$1"; chmod +x "$1"
}
tools() { # path, build
  cat > "$1" <<S
# a stand-in
# $2
PATH="\$REAL_PATH"
if [ "\$1" = --version ]; then echo "x 1.0.0 (built $2)"; exit 0; fi
[ "\$1" != doctor ] || { echo "  WRONG  certificate expires soon"; exit 0; }
# The old one, like every version before this script, does not know the command.
[ $2 != old ] || { echo "ERROR: unknown command"; exit 1; }
. "$FAKE/step.inc"; step "\$@"
[ ! -f "\$T/hang" ] || [ "\$1 \$2" != "upgrade copy" ] || exec sh -c 'echo \$\$ > "\$T/hang"; exec sleep 60'
if [ "\$1 \$2" = "upgrade probe" ]; then
  # The tool itself fails: \$2 of the file times from the moment that the server is of build \$1 and
  # nothing is under way any more (or, with "always", at any time).
  if read -r of left < "\$T/probe-fails"; then
    if [ "\$of" = always ] || { [ ! -f "\$T/root/upgrade/unfinished" ] && [ "\$(sed -n 2p "\$T/root/bin/QRDeskServer")" = "# \$of" ]; }; then
      [ "\$left" = 0 ] || { echo "\$of \$((left - 1))" > "\$T/probe-fails"; echo "ERROR: no"; exit 1; }
    fi
  fi 2> /dev/null
  shift 3
  for a in "\$@"; do
    unit=QRDeskServer; [ "\${a##*:}" != 2117 ] || unit=QRDeskRelay
    how=\$(sed -n 3p "\$T/root/bin/\$unit") kind=open
    if [ \$unit = QRDeskServer ] && [ -f "\$T/no-ports" ]; then
      case "\$a" in udp:*) echo "\$a silent" ;; *) echo "\$a closed" ;; esac; continue
    fi
    case "\$a" in *:2116|*:2115) kind=signal ;; *:2120) kind=caps ;; esac
    case "\$a" in udp:*)
      kind=signal
      case "\$how \$a" in *noudp*:2116|*noudp*:2115|*nonat*:2115|*nopunch*:2115) kind=silent ;; *nopunch*:2116) kind=registers ;; esac
      echo "\$a \$kind"; continue ;;
    esac
    # One answer gets lost now and then.
    case "\$how" in *flaky*) echo >> "\$T/asked"; [ \$(wc -l < "\$T/asked") != 6 ] || kind=closed ;; esac
    [ ! -f "\$T/api-off" ] || [ \$kind != caps ] || kind=closed
    case "\$how" in *noapi*) [ \$kind != caps ] || kind=open ;; *deaf*) kind=closed ;; esac
    echo "\$a \$kind"
  done
  exit 0
fi
if [ "\$1 \$2" = "upgrade admins" ] && [ -f "\$T/no-admins" ]; then echo "ERROR: Usage"; exit 1; fi
if [ "\$1 \$2" = "upgrade rehearse" ] && [ -f "\$T/nomigrate" ]; then echo "ERROR: no"; exit 1; fi
exec "$REAL" "\$@"
S
  chmod +x "$1"
}

# A fresh installation with the old programs running, and a package beside it.
# $1 old.sqlite3 or new.sqlite3, $2 behaviour of the new server.
setup() {
  export T="$FIX/t" REAL OLD
  rm -rf "$T"; mkdir -p "$T/root/bin" "$T/root/data" "$T/pkg/bin" "$T/proc"
  cp "$FIX/$1" "$T/root/data/db_v2.sqlite3"
  echo "key" > "$T/root/data/id_ed25519.pub"
  program "$T/root/bin/QRDeskServer" old "fine"
  program "$T/root/bin/QRDeskRelay" old "fine"
  tools "$T/root/bin/QRDesk-utils" old
  program "$T/pkg/bin/QRDeskServer" new "new $2"
  program "$T/pkg/bin/QRDeskRelay" new "new"
  tools "$T/pkg/bin/QRDesk-utils" new
  sed -e "s|^ROOT=.*|ROOT='$T/root'|" -e "s|^PROC=.*|PROC='$T/proc'|" \
      -e 's|^STABLE=.*|STABLE=1|' -e "s|^POLL=.*|POLL=0.1|" \
      -e 's|SLOW=$((120 |SLOW=$((20 |' "$HERE/upgrade.sh" > "$T/pkg/upgrade.sh"
  printf 'export %s=%q\n' T "$T" REAL "$REAL" REAL_PATH "$REAL_PATH" OLD "$OLD" > "$OWN/vars"
  PATH="$OWN:$FAKE:$PATH" systemctl start QRDeskServer
  PATH="$OWN:$FAKE:$PATH" systemctl start QRDeskRelay
  : > "$T/calls"
}
SCRIPT="" # another copy of it than the package's
setup_failing() { program "$T/pkg/bin/QRDeskServer" new "new noapi"; }
# In a process group of its own, for `step`. What was ignored when these tests were started
# (`nohup`) is not for the script: a shell cannot undo that.
run() {
  { ROOTS_OWN=1 PATH="$OWN:$FAKE:$PATH" perl -e '$SIG{$_} = "DEFAULT" for qw(HUP INT TERM PIPE); setpgrp(0, 0); open(F, ">", shift); print F $$; close F; exec @ARGV' \
    "$T/group" bash "${SCRIPT:-$T/pkg/upgrade.sh}" --wait 6 "$@" > "$T/out" 2>&1
  } 2> /dev/null
  CODE=$?
  # Whatever the case is about: the word for success is there after a success and only then.
  # (Killed: perhaps while it tidied up after a success.)
  [ "$CODE" -lt 128 ] || return 0
  # Nor when something is not in order for all that: `incomplete`, which only some cases expect.
  local n; n=$(grep -c '^SUCCESS: ' "$T/out")
  if [ -n "${INCOMPLETE:-}" ]; then
    is "$n" 0 "claims of success"; last '^DONE, BUT CHECK THIS: .*已完成，但需要检查：.*。$'
  elif [ "$CODE" != 0 ] || grep -q '^(dry run' "$T/out" || [ "${1:-}" = --list ]; then is "$n" 0 "claims of success"
  else is "$n" 1 "claims of success"; last '^SUCCESS: .*成功：.*。$'; fi
}
service() { PATH="$OWN:$FAKE:$PATH" systemctl "$1" "${2:-QRDeskServer}"; }
sql() { "$FAKE/sql" "$@"; }
# The power fails at the first step like $1; then the machine starts again.
cut_at() {
  touch "$T/arm"; echo "$1" > "$T/cut-at"; run
  rm "$T"/arm "$T"/armed "$T"/cut*
  for u in QRDeskServer QRDeskRelay; do service stop $u; service start $u; done
  SAVED=$(ls "$T/root/upgrade" | grep '^20')
}

ok() { PASSED=$((PASSED + 1)); }
bad() { FAILS=$((FAILS + 1)); echo "FAILED [$NAME]: $*"; sed 's/^/    | /' "$T/out"; }
is() { if [ "$1" = "$2" ]; then ok; else bad "$3: '$1' instead of '$2'"; fi; }
says() { if grep -q -- "$1" "$T/out"; then ok; else bad "does not say '$1'"; fi; }
last() { # what the last line says; only a success ends with SUCCESS
  if tail -1 "$T/out" | grep -q -- "$1"; then ok; else bad "the last line does not say '$1'"; fi
}
build() { sed -n 2p "$T/root/bin/$1" | tr -d '# '; }
schema() { "$REAL" upgrade look "$T/root/data/db_v2.sqlite3" --quick | sed -n 's/^schema //p'; }
saved() { ls "$T/root/upgrade" 2>/dev/null | wc -l | tr -d ' '; }
running() { cat "$T/QRDeskServer.active"; }
report() { echo "upgrade.sh, $PART: $PASSED checks passed, $FAILS failed"; [ "$FAILS" = 0 ]; exit; }
clean() { # nothing left behind
  is "$(find "$T/root" -name '.*' ! -name .lock ! -path "$T/root" | tr '\n' ' ')" "" "leftovers"
  is "$(ls "$T/root/upgrade" 2>/dev/null | grep -c unfinished)" 0 "unfinished"
  is "$(cat "$T/by-root" 2>/dev/null)" "" "data/ touched by root"
  is "$(cat "$T/leaks" 2>/dev/null)" "" "what the service account gets of root's"
}
untouched() { # exit status, if not 1
  is "$CODE" "${1:-1}" "exit"; is "$(build QRDeskServer)" old "program"; is "$(running)" active "service"
  is "$(saved)" 0 "saved"; clean
}
OLD=$("$REAL" upgrade look "$FIX/old.sqlite3" --quick | sed -n 's/^schema //p')
CUR=$("$REAL" upgrade look "$FIX/new.sqlite3" --quick | sed -n 's/^schema //p')

# ---------------------------------------------- the power fails, or a step does
if [ "$PART" = steps ]; then
sound() { # whatever happened, there is a whole database
  local l; l=$("$REAL" upgrade look "$T/root/data/db_v2.sqlite3" 2>&1)
  if ! grep -q '^integrity ok' <<< "$l" || ! grep -Eq "^schema ($OLD|$CUR)$" <<< "$l"; then bad "database: $l"; else ok; fi
}
# Every ninth of the steps, or all of them with EVERY=1. In several runs at a time: EVERY=3 with
# FROM=1, 2 and 3.
EVERY=${EVERY:-9} FROM=${FROM:-1}
NAME="the upgrade that is cut off below"
setup old.sqlite3 fine; sed -i.x 's/^STABLE=.*/STABLE=0/' "$T/pkg/upgrade.sh"
rm -rf "$FIX/before"; cp -Rp "$T" "$FIX/before"; run; is $CODE 0 "exit"
SAVED=$(ls "$T/root/upgrade"); rm -rf "$FIX/after"; cp -Rp "$T" "$FIX/after"
# Whether the run got to step $1. It is over when it did not; but one without any step never got
# as far as stopping the service, and that is no end.
# 是否走到了第 $1 步；没走到说明已经全部试完。一步都没有则是脚本还没停服务就退出了，那是错误，不是试完。
reached() {
  local n; n=$(cat "$T/steps" 2>/dev/null)
  case "$n" in ''|*[!0-9]*) bad "no steps were counted ('$n')"; return 1 ;; esac
  [ "$n" -ge "$1" ]
}
again() { rm -rf "$T"; cp -Rp "$FIX/$1" "$T"; touch "$T/arm"; echo "$3" > "$T/$2"; }
for what in cut fail; do
  turn && {
  for ((n = FROM; ; n += EVERY)); do
    NAME="going back: $what at step $n"; again after $what $n
    run --rollback "$SAVED" <<< yes
    reached $n || break
    sound
    if [ $what = cut ]; then service stop; rm "$T/$what" "$T/armed"; service start; sound
    else [ $CODE != 2 ] || is "$(running)" active "service"; rm "$T/$what"; fi
    run --rollback "$SAVED" <<< yes
    is $CODE 0 "again"; is "$(build QRDeskServer)" old "server"; is "$(schema)" "$OLD" "schema"
    is "$(running)" active "service"; clean
  done
  is "$([ $n -gt 20 ] && echo yes)" yes "steps seen ($n)"
  }
  turn && {
  for ((n = FROM; ; n += EVERY)); do
    NAME="upgrading: $what at step $n"; again before $what $n
    run
    reached $n || break
    sound
    if [ $what = cut ]; then
      rm "$T/$what" "$T/armed"; service stop; service start; sound
      run
      [ $CODE = 0 ] || { is $CODE 1 "exit"; says "was not finished"; run --continue; }
      is $CODE 0 "in the end"; is "$(build QRDeskServer)$(build QRDesk-utils)" newnew "programs"; is "$(schema)" "$CUR" "schema"
      clean
    else
      is "$(running)" active "service after '$(cat "$T/failed")'"
      case $CODE in
        0) is "$(build QRDeskServer)" new "server" ;;
        1|2) is "$(build QRDeskServer)" old "server after '$(cat "$T/failed")'" ;;
        *) bad "exit $CODE after '$(cat "$T/failed")'" ;;
      esac
    fi
  done
  is "$([ $n -gt 20 ] && echo yes)" yes "steps seen ($n)"
  }
  # Going on with one that was cut off, after a day of work on the old version.
  turn || continue
  rm -rf "$T"; cp -Rp "$FIX/before" "$T"; cut_at 'install *'; sql write; rm "$T/steps"
  rm -rf "$FIX/between"; cp -Rp "$T" "$FIX/between"; WRITTEN=$(sql count)
  for ((n = FROM; ; n += EVERY)); do
    NAME="continuing: $what at step $n"; again between $what $n
    run --continue
    reached $n || break
    sound; is "$(sql count)" "$WRITTEN" "written since"
    if [ $what = cut ]; then rm "$T/$what" "$T/armed"; service stop; service start; else rm "$T/$what"; fi
    is "$(running)" active "service after '$(cat "$T/failed" 2>/dev/null)'"
    # Nothing to go on with if it had come to its end; what it left lying about goes all the same.
    LEFT=$([ -f "$T/root/upgrade/unfinished" ] && ! grep -q '^result=' "$T"/root/upgrade/2*/info && echo 0 || echo 1)
    run --continue; is $CODE "$LEFT" "in the end"
    is "$(sql count)" "$WRITTEN" "written since, in the end"
    is "$(schema)" "$([ "$(build QRDeskServer)" = new ] && echo "$CUR" || echo "$OLD")" "schema"
    clean
  done
  is "$([ $n -gt 20 ] && echo yes)" yes "steps seen ($n)"
done

report
fi

# ------------------------------------------------------------------ the cases

if turn; then
NAME="an upgrade with a new database version"
setup old.sqlite3 fine; run
is $CODE 0 "exit"; is "$(build QRDeskServer)" new "server"; is "$(build QRDeskRelay)" new "relay"
is "$(schema)" "$CUR" "schema"; says "UPGRADED"; says "certificate expires soon"
last "upgraded to .*still with its earlier program.*服务端已升级并正常应答；中继仍在用之前的程序运行"
is "$(grep -c 'QRDeskRelay' "$T/calls")" 0 "calls about the relay"; clean
SAVED=$(ls "$T/root/upgrade")
is "$(LC_ALL=C ls "$T/root/upgrade/$SAVED" | grep -v -e '-wal$' -e '-shm$' | tr '\n' ' ')" \
   "QRDesk-utils QRDeskRelay QRDeskServer answers db_v2.sqlite3 info new server.pub upgrade.log upgrade.sh " "saved files"
is "$(ls -ld "$T/root/upgrade/$SAVED" | cut -c1-10)" "drwx------" "mode"

NAME="back by hand, with the database"
run --rollback "$SAVED" <<< no
is $CODE 1 "exit without yes"; is "$(build QRDeskServer)" new "server"
run --rollback "$SAVED" <<< yes
is $CODE 0 "exit"; says "IS LOST"; is "$(build QRDeskServer)" old "server"; is "$(schema)" "$OLD" "schema"
last "is back to .*服务端已退回并正常应答"
says "registration proofs cleared (0)"
is "$(running)" active "service"
is "$(ls "$T/root/upgrade/$SAVED"/replaced-*/db_v2.sqlite3 | wc -l | tr -d ' ')" 1 "replaced database"
clean
run --rollback 20200101-000000 <<< yes; is $CODE 1 "exit for an unknown time"
run --rollback ../../etc <<< yes; is $CODE 1 "exit for a path"
run --list; says "$SAVED"
fi

if turn; then
NAME="the process is not the program yet"
setup new.sqlite3 slow; run
is $CODE 0 "exit"
fi

if turn; then
NAME="one lost answer"
setup new.sqlite3 flaky; run
is $CODE 0 "exit"
fi

if turn; then
NAME="no answer on the port for NAT tests"
setup new.sqlite3 nonat; run
is $CODE 0 "exit"; says "NAT tests) does not answer"
fi

if turn; then
NAME="the database version stays"
setup new.sqlite3 fine; run
is $CODE 0 "exit"; says "version $CUR stays"
is "$(grep -c 'need a code' "$T/out")" 0 "words about admins, with none"
run --rollback "$(ls "$T/root/upgrade")" <<< yes
is $CODE 0 "rollback"; says "nothing written since is lost"; is "$(build QRDeskServer)" old "server"
fi

for how in nostart crashes loops noapi deaf other noudp; do
  turn || continue
  NAME="the new version $how"
  setup old.sqlite3 "$how"
  # These fail at the second look. Whole seconds are counted, so one may be over after the first.
  case "$how" in crashes|loops) sed -i.x 's/^STABLE=.*/STABLE=2/' "$T/pkg/upgrade.sh" ;; esac
  run
  is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"; is "$(build QRDesk-utils)" old "tools"
  is "$(schema)" "$OLD" "schema"; is "$(running)" active "service"; says "ROLLED BACK"; clean
done

if turn; then
NAME="failed, database version the same: the data stays"
setup new.sqlite3 noapi
INODE=$(ls -i "$T/root/data/db_v2.sqlite3"); run
is $CODE 2 "exit"; is "$(ls -i "$T/root/data/db_v2.sqlite3")" "$INODE" "the same file"
is "$(ls -d "$T"/root/upgrade/*/replaced-* 2>/dev/null | wc -l | tr -d ' ')" 0 "replaced databases"
fi

if turn; then
NAME="failed on one of a pair: the database is not put back"
setup old.sqlite3 noapi; echo "QRD_CLUSTER_PEER=https://b.example.test" > "$T/environ"
service restart; run
is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"; is "$(schema)" "$CUR" "schema"
says "one of a pair"
run --rollback "$(ls "$T/root/upgrade")" --with-database <<< yes
is $CODE 0 "with the database"; is "$(schema)" "$OLD" "schema"; says "cluster resync"
# On a broken database nothing runs, pair or not.
setup old.sqlite3 noapi; echo "QRD_CLUSTER_PEER=https://b.example.test" > "$T/environ"
service restart; touch "$T/ruin"; run
is $CODE 2 "exit"; is "$(schema)" "$OLD" "schema"; says "cluster resync"
fi

if turn; then
NAME="the old version does not come back either"
setup old.sqlite3 noapi; program "$T/root/bin/QRDeskServer" old "once"
service restart
cp "$T/root/bin/QRDeskServer" "$T/keep"
# Saved as it is, and broken by the time it is needed.
cat > "$OWN/cp" <<'S'
#!/bin/bash
PATH="$REAL_PATH"
/bin/cp "$@" || exit 1
case "${!#}" in */upgrade/[0-9]*/QRDeskServer) sed 's/once/nostart/' "${!#}" > "${!#}.x"; chmod +x "${!#}.x"
  [[ "${!#}" = */new/* ]] || mv "${!#}.x" "${!#}"; rm -f "${!#}.x" ;; esac
S
chmod +x "$OWN/cp"; run; rm "$OWN/cp"
is $CODE 3 "exit"; says "saved programs and database"
# Put right and tried again, as it says, without the package.
SAVED=$(ls "$T/root/upgrade" | grep '^20'); cp "$T/keep" "$T/root/upgrade/$SAVED/QRDeskServer"
says "sudo bash $T/root/upgrade/$SAVED/upgrade.sh --rollback $SAVED"
rm -r "$T/pkg"; mkdir "$T/pkg"
SCRIPT="$T/root/upgrade/$SAVED/upgrade.sh"; run; is $CODE 1 "a new upgrade first"; says "was not finished"
run --rollback "$SAVED" <<< yes; SCRIPT=""
is $CODE 0 "again"; is "$(running)" active "service"; is "$(schema)" "$OLD" "schema"; clean
fi

if turn; then
NAME="by itself, and then by hand"
setup old.sqlite3 noapi; run; is $CODE 2 "exit"
SAVED=$(ls "$T/root/upgrade"); run --rollback "$SAVED" <<< yes
is $CODE 0 "exit"; is "$(build QRDesk-utils)" old "tools"; clean
fi

for what in missing damaged empty; do
  turn || continue
  NAME="back from a database that is $what"
  setup new.sqlite3 fine; run; SAVED=$(ls "$T/root/upgrade")
  service stop; D="$T/root/data/db_v2.sqlite3"
  case $what in missing) rm "$D" ;; damaged) echo nonsense > "$D" ;; empty) : > "$D" ;; esac
  run --rollback "$SAVED" <<< no; is $CODE 1 "not confirmed"
  run --rollback "$SAVED" <<< yes
  is $CODE 0 "exit"; says "IS LOST"; is "$(schema)" "$CUR" "schema"; is "$(running)" active "service"; clean
  [ $what = missing ] || is "$(ls "$T/root/upgrade/$SAVED"/replaced-*/db_v2.sqlite3 | wc -l | tr -d ' ')" 1 "kept"
done

if turn; then
NAME="links in data/"
secret() { is "$(grep -rl "not for you" "$T/root" | wc -l | tr -d ' ')" 0 "copies of the secret"; }
for f in id_ed25519.pub db_v2.sqlite3 db_v2.sqlite3-wal .env; do
  setup old.sqlite3 fine; echo "not for you" > "$T/secret"
  ln -sf "$T/secret" "$T/root/data/$f"; run; rm "$T/root/data/$f"
  is $CODE 1 "$f"; says "is not a plain file"; secret
done
setup old.sqlite3 fine; run; SAVED=$(ls "$T/root/upgrade"); echo "not for you" > "$T/secret"
rm "$T/root/data/db_v2.sqlite3"; ln -s "$T/secret" "$T/root/data/db_v2.sqlite3"
run --rollback "$SAVED" <<< yes; rm "$T/root/data/db_v2.sqlite3"
is $CODE 1 "exit"; is "$(cat "$T/secret")" "not for you" "the secret"; secret
fi

if turn; then
NAME="processes that cannot be looked into"
setup old.sqlite3 fine; rm "$T"/proc/*/exe; run
is $CODE 1 "exit"; says "SYS_PTRACE"
fi

if turn; then
NAME="a step without end"
setup old.sqlite3 fine; touch "$T/hang"; sed -i.x 's/(20 /(2 /' "$T/pkg/upgrade.sh"; BEGIN=$SECONDS; run
untouched; says "no end after 2 s"
# One that lives on would hold the pipe, and with it the script, until its 60 s are over.
is "$([ $((SECONDS - BEGIN)) -lt 40 ] && echo yes)" yes "in time"
is "$(kill -0 "$(cat "$T/hang")" 2>/dev/null && echo yes)" "" "still there"
fi

if turn; then
NAME="interrupted while it checks"
setup old.sqlite3 noapi; touch "$T/interrupt"; run
is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"; is "$(running)" active "service"; clean
fi

if turn; then
NAME="interrupted before anything is replaced"
setup old.sqlite3 fine; touch "$T/interrupt-stop"; run
untouched 2; says "It runs as before"
setup old.sqlite3 fine; touch "$T/interrupt-stop" "$T/breaks"; run
is $CODE 3 "exit when it does not start again"; says "DOES NOT RUN PROPERLY"
fi

if turn; then
NAME="the service does not stop"
setup old.sqlite3 fine; program "$T/root/bin/QRDeskServer" old "hangs"
service restart; run
untouched 2
fi

if turn; then
NAME="the database cannot be upgraded"
setup old.sqlite3 fine; touch "$T/nomigrate"; run
untouched; says "cannot upgrade this database"
fi

if turn; then
NAME="not enough space"
setup old.sqlite3 fine; echo 1000 > "$T/free"; run
untouched; says "not enough space"
fi

if turn; then
NAME="not running before"
setup old.sqlite3 fine; PATH="$OWN:$FAKE:$PATH" systemctl stop QRDeskServer; run
is $CODE 1 "exit"; says "is not running"; is "$(build QRDeskServer)" old "server"; clean
fi

if turn; then
NAME="no account API before"
setup old.sqlite3 fine; program "$T/root/bin/QRDeskServer" old "noapi"
service restart; run
untouched; says "--no-api-check"
run --no-api-check; is $CODE 0 "exit"
fi

if turn; then
NAME="programs of two builds"
setup old.sqlite3 fine; program "$T/pkg/bin/QRDeskRelay" other "new"; run
untouched; says "do not belong together"
fi

if turn; then
NAME="a dry run"
setup old.sqlite3 fine; run --dry-run
is $CODE 0 "exit"; is "$(build QRDeskServer)" old "server"; is "$(schema)" "$OLD" "schema"
is "$(cat "$T/calls")" "" "calls"; is "$(saved)" 0 "saved"; clean
says "dana (0 recovery codes left)"; says "user totp reset <name>"
fi

if turn; then
NAME="admins with a second step cannot be listed"
setup old.sqlite3 fine; touch "$T/no-admins"; run
is $CODE 0 "exit"; is "$(build QRDeskServer)" new "server"; clean
is "$(grep -c 'need a code\|Usage\|ERROR' "$T/out")" 0 "words about them"
fi

if turn; then
NAME="twice at the same time"
setup old.sqlite3 fine; mkdir -p "$T/root/upgrade"
perl -e 'open(F, ">>", $ARGV[0]); flock(F, 2); $| = 1; print "x\n"; sleep 100' "$T/root/upgrade/.lock" > "$T/held" & HOLDER=$!
until [ -s "$T/held" ]; do sleep 0.1; done
run; is $CODE 1 "exit"; says "another upgrade is running"; says "in a few minutes"; is "$(build QRDeskServer)" old "server"
# However it ends, the lock ends with it.
kill -9 $HOLDER; wait $HOLDER 2>/dev/null; run
is $CODE 0 "exit"; clean
fi

if turn; then
NAME="the relay too"
setup old.sqlite3 fine; echo "0 0 192.0.2.1:2117 192.0.2.9:5000" > "$T/connected"; run --restart-relay
untouched; says "relay is in use"
rm "$T/connected"; run --restart-relay
is $CODE 0 "exit"; is "$(grep -c 'restart QRDeskRelay' "$T/calls")" 1 "restarts"
says "^The relay is upgraded, runs and answers"; says "^中继已升级并正常应答"
last "upgraded to .*the relay runs the program installed now, and answers.*中继运行的是现在安装的程序，应答正常"
run --rollback "$(ls "$T/root/upgrade")" --restart-relay <<< yes
is $CODE 0 "back"; is "$(build QRDeskRelay)" old "relay, back"; says "^中继已换回原来的程序并正常应答"
last "is back to .*the relay runs the program installed now, and answers"
setup old.sqlite3 fine; program "$T/pkg/bin/QRDeskRelay" new "deaf"; run --restart-relay
is $CODE 2 "exit"; is "$(build QRDeskRelay)" old "relay"; is "$(build QRDeskServer)" new "server"
says "The old relay runs again"; is "$(schema)" "$CUR" "schema"; last "服务端已升级并正常应答；但中继没有换好或不正常"; clean
fi

if turn; then
NAME="three are kept"
setup new.sqlite3 fine
for t in 20200101-000000 20200102-000000 20200103-000000 20200104-000000; do
  mkdir -p "$T/root/upgrade/$t"; echo "version=x" > "$T/root/upgrade/$t/info"
done
mkdir "$T/root/upgrade/mine"; run
is $CODE 0 "exit"; is "$(ls "$T/root/upgrade" | grep -c '^20')" 3 "kept"
service restart; for n in 1 2; do setup_failing; run; is $CODE 2 "exit"; sleep 1; done
is "$(ls "$T/root/upgrade" | grep -c '^20')" 4 "kept, with one that failed"
is "$([ -d "$T/root/upgrade/mine" ] && [ -d "$T/root/upgrade/20200104-000000" ] && echo yes)" yes "the right ones"
fi

if turn; then
NAME="continued with the old database: saved once more"
setup old.sqlite3 noapi; cut_at 'install *'; sql write; WRITTEN=$(sql count)
run; is $CODE 1 "a new upgrade first"; says "was not finished"
run --continue --dry-run; is $CODE 0 "dry run"; is "$(ls "$T/root/upgrade" | grep '^20')" "$SAVED" "saved"
sleep 1; run --continue
is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"; is "$(schema)" "$OLD" "schema"
is "$(sql count)" "$WRITTEN" "what was written since"; says "saved again"; says "ROLLED BACK"; clean
is "$(ls "$T/root/upgrade" | grep -c "$SAVED")" 0 "the first copy"
setup old.sqlite3 fine; cut_at 'install *'; sql write; sleep 1; run --continue
is $CODE 0 "exit"; is "$(schema)" "$CUR" "schema"; is "$(sql count)" "$WRITTEN" "written"
says "started with, not the one"; clean
SAVED=$(ls "$T/root/upgrade"); is "$(sql count "$T/root/upgrade/$SAVED/db_v2.sqlite3")" "$WRITTEN" "in the copy"
run --rollback "$SAVED" <<< yes; is $CODE 0 "back"; is "$(sql count)" "$WRITTEN" "written, after going back"
fi

if turn; then
NAME="continued with the new database: it stays"
setup old.sqlite3 noapi; cut_at 'systemctl start QRDeskServer'; is "$(schema)" "$CUR" "schema"
sql write; WRITTEN=$(sql count); run --continue < /dev/null
is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"; is "$(schema)" "$CUR" "schema"
is "$(sql count)" "$WRITTEN" "what was written since"; clean
says "NOT put back"; says "loses everything written"; says "--rollback $SAVED --with-database"
says "started with, not the one installed"
run --rollback "$SAVED" --with-database <<< no; is $CODE 1 "not confirmed"; says "IS LOST"
run --rollback "$SAVED" --with-database <<< yes; is $CODE 0 "back"; is "$(schema)" "$OLD" "schema"
is "$(sql count)" $((WRITTEN - 1)) "devices"
is "$(sql count "$T/root/upgrade/$SAVED"/replaced-*/db_v2.sqlite3)" "$WRITTEN" "in the replaced one"
fi

if turn; then
NAME="continued, and the old version cannot use the new database"
setup old.sqlite3 noapi; program "$T/root/bin/QRDeskServer" old "picky"; service restart
cut_at 'systemctl start QRDeskServer'; sql write; WRITTEN=$(sql count); run --continue
is $CODE 3 "exit"; is "$(schema)" "$CUR" "schema"; is "$(sql count)" "$WRITTEN" "what was written since"
says "--rollback $SAVED --with-database"; says "loses everything written"
run --rollback "$SAVED" --with-database <<< yes
is $CODE 0 "back"; is "$(running)" active "service"; is "$(schema)" "$OLD" "schema"; clean
fi

if turn; then
NAME="continued with a damaged database"
setup old.sqlite3 fine; cut_at 'systemctl start QRDeskServer'; service stop; sql ruin; service start
run --continue
is $CODE 1 "exit"; says "is damaged"; says "--rollback $SAVED"; is "$(running)" active "service"
is "$(build QRDeskServer)" new "server"
run --rollback "$SAVED" <<< yes; is $CODE 0 "back"; is "$(schema)" "$OLD" "schema"; clean
fi

if turn; then
NAME="the relay after a restart of the machine"
setup old.sqlite3 fine; cut_at 'systemctl start QRDeskServer'; run --continue
is $CODE 0 "exit"; says "already runs the program installed now, and answers"
is "$(grep -c 'restart QRDeskRelay' "$T/calls")" 0 "restarts"
setup old.sqlite3 fine; program "$T/pkg/bin/QRDeskRelay" new deaf; cut_at 'systemctl start QRDeskServer'
run --continue; is $CODE 3 "exit"; says "THE RELAY DOES NOT ANSWER"
setup old.sqlite3 fine; cut_at 'systemctl start QRDeskServer'; service stop QRDeskRelay
run --continue; is $CODE 3 "exit"; says "NOT RUNNING ANY MORE"
setup old.sqlite3 fine; service stop QRDeskRelay; run; is $CODE 0 "exit"; says "was not before"; last "the relay is not running, as before"
fi

if turn; then
NAME="a damaged page"
setup old.sqlite3 fine; sql ruin
is "$("$REAL" upgrade look "$T/root/data/db_v2.sqlite3" --quick | grep -c '^schema')" 1 "a quick look sees nothing"
run; untouched; says "is damaged"; says "Put that right first"
# The new version does it, the database version being the same.
setup new.sqlite3 fine; touch "$T/ruin-page"; run
is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"; says "database restored"
is "$("$REAL" upgrade look "$T/root/data/db_v2.sqlite3" | grep -c '^integrity ok')" 1 "whole"; clean
fi

if turn; then
NAME="the API was switched off since"
setup new.sqlite3 fine; run; is $CODE 0 "exit"; SAVED=$(ls "$T/root/upgrade")
touch "$T/api-off"; INCOMPLETE=1 run --rollback "$SAVED" <<< yes
is $CODE 0 "back"; says "but not now: .*:2120 caps"; is "$(build QRDeskServer)" old "server"; clean
last "no proper answer at: .*:2120 caps\..*没有正常应答：.*:2120 caps"
fi

# The database version from which codes matter, put where the case needs it, whatever $CUR is now.
codes_from() { sed -i.x "s/^CODES=[0-9]*/CODES=$1/" "$T/pkg/upgrade.sh"; }
codes_said() { grep -c '^TWO-STEP CODES: \|^动态验证码：' "$T/out"; }

if turn; then
NAME="two-step codes, back by hand"
setup old.sqlite3 fine; codes_from "$CUR"; run; is $CODE 0 "exit"; is "$(codes_said)" 0 "said when upgrading"
SAVED=$(ls "$T/root/upgrade")
run --rollback "$SAVED" --dry-run; is $CODE 0 "dry run"; is "$(codes_said)" 2 "said in a dry run"
run --rollback "$SAVED" <<< no; is $CODE 1 "not confirmed"; is "$(codes_said)" 2 "said before the question"
# The present one is older than codes are; then the saved one has them too, which changes nothing.
codes_from $((CUR + 1)); run --rollback "$SAVED" --dry-run; is "$(codes_said)" 0 "said between older ones"
codes_from "$OLD"; run --rollback "$SAVED" --dry-run; is "$(codes_said)" 2 "said between newer ones"
codes_from "$CUR"; run --rollback "$SAVED" <<< yes; is $CODE 0 "back"; is "$(codes_said)" 2 "said"
# A present database that cannot be read.
setup old.sqlite3 fine; codes_from "$CUR"; run; SAVED=$(ls "$T/root/upgrade"); service stop
echo ruined > "$T/root/data/db_v2.sqlite3"; run --rollback "$SAVED" --dry-run; is "$(codes_said)" 2 "said without a version"
# A later upgrade had noted a higher one than this did.
sed -i.x "s/^new_schema=.*/new_schema=$OLD/" "$T/root/upgrade/$SAVED/info"
run --rollback "$SAVED" --dry-run; is "$(codes_said)" 0 "said for older ones without a version"
mkdir "$T/root/upgrade/20990101-000000"; echo "new_schema=$CUR" > "$T/root/upgrade/20990101-000000/info"
run --rollback "$SAVED" --dry-run; is "$(codes_said)" 2 "said for what a later upgrade noted"
# The database stays.
setup new.sqlite3 fine; codes_from "$CUR"; run; run --rollback "$(ls "$T/root/upgrade")" <<< yes
is $CODE 0 "programs only"; is "$(codes_said)" 0 "said though the database stays"
# The same version, and the database goes back all the same.
setup new.sqlite3 fine; codes_from "$CUR"; run; SAVED=$(ls "$T/root/upgrade")
run --rollback "$SAVED" --with-database --dry-run; is $CODE 0 "with the database"; is "$(codes_said)" 2 "said"
fi

if turn; then
NAME="two-step codes, back by itself"
setup old.sqlite3 noapi; codes_from "$CUR"; run; is $CODE 2 "exit"; is "$(schema)" "$OLD" "schema"
is "$(codes_said)" 2 "said"; last "退回后请立即检查这些账号"
setup old.sqlite3 noapi; codes_from $((CUR + 1)); run; is $CODE 2 "exit"; is "$(codes_said)" 0 "said between older ones"
setup old.sqlite3 noapi; codes_from "$OLD"; run; is $CODE 2 "exit"; is "$(codes_said)" 2 "said between newer ones"
setup new.sqlite3 noapi; codes_from "$CUR"; run; is $CODE 2 "exit"; is "$(codes_said)" 0 "said though the database stays"
fi

if turn; then
NAME="no registrations over UDP after going back"
setup new.sqlite3 fine; run; is $CODE 0 "exit"; SAVED=$(ls "$T/root/upgrade")
program "$T/root/upgrade/$SAVED/QRDeskServer" old noudp; INCOMPLETE=1 run --rollback "$SAVED" <<< yes
is $CODE 0 "back"; says "but not now: udp:.*:2116 signal"; last "no proper answer at: udp:.*:2116 signal\."; clean
# Silent already when it was saved: then nothing is missing, and it is said all the same.
setup new.sqlite3 noudp; program "$T/root/bin/QRDeskServer" old noudp; service stop; service start
INCOMPLETE=1 run; is $CODE 0 "exit"; SAVED=$(ls "$T/root/upgrade")
INCOMPLETE=1 run --rollback "$SAVED" <<< yes
is $CODE 0 "back"; says "^Port 2116 does not answer over UDP"; last "no proper answer at: udp port 2116\."; clean
fi

# See `finish`. Older versions of bash, as macOS has, do not show it when run.
if turn; then
NAME="returns say what they return"
setup new.sqlite3 fine; : > "$T/out"
bare() { grep -vE '^ *#' "$1" | grep -E '(^|[^[:alnum:]_-])(return|exit)( *($|[]#;&|})])|['"\"'])"; }
is "$(bare "$HERE/upgrade.sh")" "" "returns without a status"
# That this finds them.
printf '%s\n' 'return' 'x || return # why' 'x && return && y' '{ return; }' '(x; exit)' 'exit # why' \
  "trap 'exit' HUP" 'a) return ;;' > "$T/bad"; is "$(bare "$T/bad" | wc -l | tr -d ' ')" 8 "found"
printf '%s\n' 'return 0' 'exit "$CODE"' 'return $n # why' '# return' 'trap finish EXIT' > "$T/good"
is "$(bare "$T/good")" "" "found though it is right"
fi

if turn; then
NAME="the server ends while the relay is restarted"
for how in ends again shuts; do
  setup old.sqlite3 fine; echo $how > "$T/with-relay"; run --restart-relay
  is $CODE 3 "exit ($how)"; says "IT DOES NOT RUN PROPERLY ANY MORE"; says "启动后曾正常应答，但现在已经停止或不正常"; says "就不用再处理"
  is "$(grep -c 'could not be made\|could not be checked' "$T/out")" 0 "said of the tool ($how)"
  last "要退回旧版本：.*--rollback"
done
# Going back likewise.
setup old.sqlite3 fine; run; SAVED=$(ls "$T/root/upgrade")
echo ends > "$T/with-relay"; run --rollback "$SAVED" --restart-relay <<< yes
is $CODE 3 "back"; says "IT DOES NOT RUN PROPERLY ANY MORE"; last "服务端已退回，启动后曾正常应答，但现在"
fi

if turn; then
NAME="no registrations over UDP, and the relay is not in order"
setup new.sqlite3 noudp; program "$T/root/bin/QRDeskServer" old noudp; service stop; service start
program "$T/pkg/bin/QRDeskRelay" new "deaf"; run --restart-relay; is $CODE 2 "exit"
says "2116 does not answer over UDP.*THE RELAY IS NOT IN ORDER"
last "2116 的 UDP 没有应答.*中继没有换好或不正常"; is "$(grep -c '正常应答' "$T/out")" 0 "said of the server"
SAVED=$(ls "$T/root/upgrade"); program "$T/root/upgrade/$SAVED/QRDeskRelay" old "deaf"
run --rollback "$SAVED" --restart-relay <<< yes; is $CODE 3 "back"
says "no proper answer at: udp port 2116.*THE RELAY IS NOT IN ORDER"; last "没有正常应答：udp port 2116.*中继没有换好或不正常"
fi

if turn; then
NAME="the check itself fails"
# Once: asked again. Always: said, and not that the ports do not answer.
setup new.sqlite3 fine; echo "new 1" > "$T/probe-fails"; run; is $CODE 0 "exit"
is "$(cat "$T/probe-fails")" "new 0" "failures"; is "$(grep -c 'could not be made' "$T/out")" 0 "said"
SAVED=$(ls "$T/root/upgrade")
echo "old 1" > "$T/probe-fails"; run --rollback "$SAVED" <<< yes; is $CODE 0 "back"
is "$(cat "$T/probe-fails")" "old 0" "failures"
setup new.sqlite3 fine; echo "new 99" > "$T/probe-fails"; INCOMPLETE=1 run; is $CODE 0 "exit"
last "still runs, but could not be checked once more.*最后一次检查没有做成"; says "last check of the UDP ports could not be made"; SAVED=$(ls "$T/root/upgrade")
echo "old 4" > "$T/probe-fails"; INCOMPLETE=1 run --rollback "$SAVED" <<< yes; is $CODE 0 "back"
last "could not all be checked.*没能逐个检查端口"; is "$(grep -c 'no proper answer\|not now' "$T/out")" 0 "said of ports"
# Nor could the relay be checked.
echo "old 99" > "$T/probe-fails"; run --rollback "$SAVED" <<< yes; is $CODE 3 "back, the relay unchecked"
says "Not all ports could be checked"; says "And THE RELAY COULD NOT BE CHECKED"; last "没能逐个检查端口.*没能检查它有没有应答"
is "$(grep -c 'DOES NOT ANSWER' "$T/out")" 0 "said of the relay"
# The list of open ports: once, then always.
rm "$T/probe-fails"; echo "old 1" > "$T/ss-fails"; run --rollback "$SAVED" <<< yes; is $CODE 0 "back"
is "$(cat "$T/ss-fails")" "old 0" "failures of ss"
echo "old 2" > "$T/ss-fails"; INCOMPLETE=1 run --rollback "$SAVED" <<< yes; is $CODE 0 "back"
last "could not all be checked"
# The relay runs what is installed now, and could not be asked.
setup new.sqlite3 fine; cp "$T/pkg/bin/QRDeskRelay" "$T/root/bin/"; service restart QRDeskRelay
echo "new 99" > "$T/probe-fails"
run; is $CODE 3 "exit, the relay unchecked"; says "THE RELAY COULD NOT BE CHECKED: whether"
last "最后一次检查没有做成.*；中继在运行.*没能检查"; is "$(grep -c '中继没有升级成功' "$T/out")" 0 "said of the relay"
# The port did not answer before.
setup new.sqlite3 noudp; program "$T/root/bin/QRDeskServer" old noudp; service stop; service start
echo "new 99" > "$T/probe-fails"; INCOMPLETE=1 run; is $CODE 0 "exit"
last "2116 answers over UDP could not be checked"
# Before anything is touched.
setup new.sqlite3 fine; echo "always 99" > "$T/probe-fails"; run; is $CODE 1 "exit"
says "whether its ports answer could not be checked"; is "$(build QRDeskServer)" old "server"; clean
fi

if turn; then
NAME="no registrations over UDP before the upgrade"
silent() { setup new.sqlite3 "$1"; program "$T/root/bin/QRDeskServer" old "$2"; service stop; service start; }
silent noudp noudp; INCOMPLETE=1 run
is $CODE 0 "exit"; is "$(build QRDeskServer)" new "server"; says "2116 DOES NOT ANSWER OVER UDP ALREADY NOW"
last "upgraded to .*port 2116 does not answer over UDP.*端口 2116 的 UDP 没有应答"; clean
# The new version does answer.
silent fine noudp; run; is $CODE 0 "exit"; says "2116 DOES NOT ANSWER OVER UDP ALREADY NOW"
# Hole punching is off: registrations are answered, and that is looked after.
silent nopunch nopunch; run; is $CODE 0 "exit"
is "$(grep -c 'over UDP\|OVER UDP\|NAT tests' "$T/out")" 0 "words about UDP"
silent noudp nopunch; run; is $CODE 2 "exit"; is "$(build QRDeskServer)" old "server"
says "no proper answer: udp:.*:2116 registers"; clean
fi

if turn; then
NAME="what was saved is gone"
setup old.sqlite3 fine; cut_at 'systemctl start QRDeskServer'; rm -r "$T/root/upgrade/$SAVED"
run --continue; is $CODE 1 "exit"; says "cannot be told how far"; says "QRDeskServer 1.0.0 (built new)"
is "$(grep -c "before anything" "$T/out")" 0 "wrong claim"; clean
setup old.sqlite3 fine; mkdir -p "$T/root/upgrade/20200101-000000"
echo "20200101-000000 upgrade" > "$T/root/upgrade/unfinished"
run; is $CODE 0 "exit"; says "cut off before anything was replaced"; clean
fi

if turn; then
NAME="going back with the database, in several tries"
setup new.sqlite3 fine; run; is $CODE 0 "upgrade"; SAVED=$(ls "$T/root/upgrade"); D="$T/root/upgrade/$SAVED"
BEFORE=$(sql count "$D/db_v2.sqlite3"); sql write
mv "$D/db_v2.sqlite3" "$T/keep"; echo nonsense > "$D/db_v2.sqlite3"
run --rollback "$SAVED" --with-database <<< yes
is $CODE 2 "not complete"; says "run it again: .*--rollback $SAVED --with-database\$"
mv "$T/keep" "$D/db_v2.sqlite3"; cp "$D/QRDeskServer" "$T/keep"
run; is $CODE 1 "a new upgrade first"; says "--rollback $SAVED --with-database\$"
# As it says, and without the option: that one is remembered.
program "$D/QRDeskServer" old "nostart"; run --rollback "$SAVED" <<< yes
is $CODE 3 "does not run"; says "IS LOST"; says "run it again: .*--rollback $SAVED --with-database\$"
is "$(sql count)" "$BEFORE" "devices"; sql write
cp "$T/keep" "$D/QRDeskServer"; run --rollback "$SAVED" <<< yes
is $CODE 0 "in the end"; says "IS LOST"; says "registration proofs cleared (1)"
is "$(sql proofs)" 0 "proofs in use"; is "$(sql proofs "$D/db_v2.sqlite3")" 1 "proofs in the saved database"; is "$(sql count)" "$BEFORE" "devices, in the end"
is "$(running)" active "service"; clean
# Not for the next time.
run --rollback "$SAVED" <<< yes; is $CODE 0 "without it"; says "nothing written since is lost"
if grep -q "registration proofs" "$T/out"; then bad "proofs cleared though the database stays"; else ok; fi
fi

report
