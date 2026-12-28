#!/usr/bin/env bash
# Upgrade an installed QRDeskServer, check it, and go back by itself if it does
# not work (Linux, systemd). Run as root from the unpacked package:
#
#   sudo ./upgrade.sh [--bin DIR] [--restart-relay] [--wait SECONDS] [--dry-run]
#   sudo ./upgrade.sh --continue
#   sudo ./upgrade.sh --rollback TIME [--with-database]
#   sudo ./upgrade.sh --list
#
# It replaces the three programs in /home/QRDServer/bin and nothing else: units,
# drop-ins, certificates and keys stay as they are. First installation: install.sh.
#
#   --bin DIR         where the new programs are (default: bin/ or target/release/
#                     beside this script)
#   --restart-relay   restart the relay too; refused while anybody is connected to
#                     it. Without it the new relay program is only put in place
#   --wait SECONDS    how long the new server may take until it answers (default
#                     90; the time the database upgrade took on a copy is added)
#   --dry-run         only the checks before the upgrade; the running service and
#                     its data are not touched
#   --no-api-check    for a server whose account API is switched off
#   --continue        finish an upgrade that was cut off (power, kill): check the
#                     new version, and put the old programs back if it does not
#                     work; what was written since is not lost
#   --rollback TIME   go back to what was saved at TIME (see --list)
#   --with-database   with --rollback: put the database back in any case
#
# Exit status: 0 upgraded (or rolled back, with --rollback); 1 not started, the
# service and its data were not touched; 2 the server runs, but not everything went
# as asked: it was stopped and started again with nothing replaced, the new version
# failed and the old one runs again, only the relay went back, or going back is not
# complete; 3 the server or the relay does not run properly, or the relay could not be
# checked. With 2 and 3, see what
# is printed, and the log.
#
# 升级已安装的 QRDeskServer，升级后自动检查，不正常就自动退回。只替换
# /home/QRDServer/bin 里的三个程序，不改服务文件、drop-in、证书和密钥。
# 首次安装用 install.sh。升级中途断电或被强行终止的，用 --continue 接着检查（不正常就换回
# 旧程序，这期间写入的数据不会丢），或用 --rollback 退回。退出码：0 成功；1 没有开始，没有动
# 正在运行的服务和数据；2 服务端在运行，但没有全部如愿：停过服务但什么都没换又启动了、新版本
# 不正常已退回、只有中继退回，或者退回没做完；3 服务端或中继不正常，或者没能检查中继。2 和 3 按屏幕提示和日志处理。
#
# Rules for changes. `data/` belongs to the service account, which could swap any name
# in it for a link while root looks: root never opens, creates or changes anything there
# by name; `svc` does, as that account. What root needs is in `upgrade/`, which is root's.
# And whenever the power fails, the database in place must be a whole one.
#
# 修改时注意：data/ 归服务账号，它随时能把里面的名字换成链接，所以 root 不按名字打开、新建或
# 改动里面的任何东西，一律用 `svc` 以该账号的身份去做；root 自己的东西放在归 root 的
# upgrade/ 里。任何时刻断电，正式位置上的数据库都必须是完整的。
#
# No `set -e`: once the programs are replaced, a step that fails must lead to the
# rollback, not to the end of the script.
# 不用 `set -e`：换程序以后，任何一步失败都要走到退回，而不是中断脚本。
set -uo pipefail
umask 077

ROOT=/home/QRDServer
PROC=/proc
USER_NAME=qrdesk
STABLE=45        # seconds without a fault before the new version is accepted
POLL=3
STAMP="[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]" # names in upgrade/
KEEP=3           # saved versions kept, and one more that went back
CODES=13         # the first database version with two-step codes; going back from it undoes changes to them
PROGRAMS="QRDeskServer QRDeskRelay QRDesk-utils"

HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="" RELAY=0 WAIT=90 DRY=0 BACK="" API=1 MODE=upgrade FORCE_DB=0
UP="$ROOT/upgrade" DATA="$ROOT/data"
DB="$DATA/db_v2.sqlite3"
MARK="$UP/unfinished"   # "TIME upgrade" or "TIME rollback [--with-database]" while that is not finished
SAVE="" LOG=/dev/null WORK="" CHILD="" SLOW=120
IN="" FROM=""   # for `limited`: the directory to run in, and the file to read
HALF=""         # what is being saved, until all of it is there
AGAIN_DB=""     # " --with-database" if going back was asked for with it
BEFORE=any      # what has to answer when the present version is started again
# What an unexpected end has to put right: "", "stopped" while the service is down and
# nothing has been replaced yet, or "late": from there on nothing interrupts it.
STAGE=""

usage() { sed -n '2,41p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
need() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "$1 needs a value" >&2; exit 1; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) need "$@"; BIN="$2"; shift 2 ;;
    --restart-relay) RELAY=1; shift ;;
    --wait) need "$@"; WAIT="$2"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --no-api-check) API=0; shift ;;
    --rollback) need "$@"; BACK="$2"; MODE=rollback; shift 2 ;;
    --with-database) FORCE_DB=1; shift ;;
    --continue) MODE=continue; shift ;;
    --list) MODE=list; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done
case "$WAIT" in ''|*[!0-9]*) echo "--wait must be a number of seconds" >&2; exit 1 ;; esac
[ "${#WAIT}" -le 5 ] && [ "$WAIT" -gt 0 ] || { echo "--wait must be 1 to 99999 seconds" >&2; exit 1; }

# The terminal may be gone (SSH cut off): a failed write must not matter.
# Not to standard output: that may be the log just now, when a signal ends a step.
exec 8>&1
say() {
  echo "$*" 2>/dev/null >&8 || true
  echo "$(date '+%F %T') $*" >> "$LOG" 2>/dev/null || true
}
refuse() { say "NOT DONE: $*"; say "The service and its data were not touched."; exit 1; }

# Runs whenever the script ends, however it ends. If the service was stopped and nothing
# replaced yet, it is started again here: a lost connection or Ctrl-C must not leave the
# server down. Once programs were replaced, --continue or --rollback has to decide.
#
# 脚本不论怎样结束都会执行。服务已停、但还什么都没换时，在这里重新启动它：断线或 Ctrl-C 不能让
# 服务器一直停着。换过程序以后，由 --continue 或 --rollback 决定怎么办。
#
# Everything called from here says `return 0`, never just `return`: in a trap that gives the
# status from before the trap (seen with bash 5.2, not with 3.2), so what went well would count
# as failed.
# 这里调用到的函数都要写 `return 0`，不能只写 `return`：在 trap 里，后者返回进入 trap 之前的状态（bash
# 5.2 如此，3.2 不会），成功会被当成失败。
finish() {
  local code=$?
  trap '' HUP INT TERM PIPE
  [ -z "$CHILD" ] || kill_all TERM "$CHILD"
  if [ "$STAGE" = stopped ]; then
    STAGE=late
    say "stopped before anything was replaced; starting the service again"
    code=3
    start_service QRDeskServer
    if STABLE=0 healthy QRDeskServer "$BEFORE" 0; then
      code=2
      say "It runs as before."
      LOG=/dev/null
      if [ "$MODE" = upgrade ]; then
        rm -rf "$SAVE"; unmark
      elif [ -n "$HALF" ] && ! grep -q "^$NOW " "$MARK"; then
        rm -rf "$HALF"
      fi
    else
      say "IT DOES NOT RUN PROPERLY: $WHY"
      say "  journalctl -u QRDeskServer -n 50"
    fi
  fi
  [ -z "$WORK" ] || rm -rf "$WORK"
  exit "$code"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM PIPE

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

# ------------------------------------------------------------------- helpers

# To a program started by `limited` and everything that it started.
kill_all() { kill "-$1" -- "-$2" 2>/dev/null || kill "-$1" "$2" 2>/dev/null; }

# limited SECONDS PROGRAM...: like the program alone, but 124 when it takes longer.
# Without the program `timeout`, so that it holds everywhere. The program gets a session of
# its own: no terminal, and all it starts can be ended with it (`runuser` waits for a child).
# It does not get the lock, nor the signals this script ignores.
#
# 限时运行一个程序，超时返回 124。程序在自己的会话里运行：碰不到终端，它启动的进程也能一起结束
# （`runuser` 会另起子进程）；它不继承锁，也不继承本脚本“忽略信号”的设置。
limited() {
  local max="$1" p end=0; shift
  (
    trap - HUP INT TERM PIPE
    exec 8>&- 9>&-
    [ -z "$IN" ] || cd "$IN" || exit 126
    exec setsid "$@"
  ) < "${FROM:-/dev/null}" & p=$!
  if [ "$BASH_SUBSHELL" = 0 ]; then
    CHILD=$p
  elif [ "$STAGE" != late ]; then
    # shellcheck disable=SC2064 # this very process
    trap "kill_all TERM $p; exit 1" HUP INT TERM PIPE
  fi
  end=$((SECONDS + max))
  while kill -0 "$p" 2>/dev/null; do
    if [ "$SECONDS" -ge "$end" ]; then
      echo "no end after $max s: $*" >&2
      kill_all TERM "$p"; sleep 2; kill_all KILL "$p"
      CHILD=""; return 124 # not waited for: it may hang in the kernel
    fi
    sleep 0.05
  done
  CHILD=""
  wait "$p" 2>/dev/null
}

# svc SECONDS PROGRAM...: as the service account, in the data directory, with nothing of
# root's environment. It reads nothing, or with `svc_from FILE ...` that file.
svc() {
  local s="$1" IN="$DATA"; shift
  limited "$s" env -i PATH="$PATH" LC_ALL=C runuser -u "$USER_NAME" -- "$@"
}
svc_from() { local FROM="$1"; shift; svc "$@"; }

prop() { limited 20 systemctl show "$1" -p "$2" --value 2>/dev/null; }
# has PATTERN TEXT: whether a line of it matches. Not `... | grep -q`: grep leaves at the first
# match, what writes to it may then fail, and with `pipefail` the answer would be "no".
#
# 文本里有没有匹配的行。不能写成 `... | grep -q`：grep 找到第一处就退出，前面的命令可能因此写失败，
# 在 pipefail 下就成了“没有”。
has() { grep -q -- "$1" < <(printf '%s\n' "$2" 2>/dev/null); }
# has_line TEXT LINE...: whether one of these is a whole line of it, letter by letter.
# 文本里有没有与其中之一完全相同的一整行。
has_line() {
  local text=$1 l
  shift
  for l in "$@"; do grep -Fxq -- "$l" < <(printf '%s\n' "$text" 2>/dev/null) && return 0; done
  return 1
}

fact() { printf '%s\n' "$1" | sed -n "s/^$2 //p" | head -1; }
size_kb() { local n=0 f s; for f in "$@"; do [ -f "$f" ] && s=$(ls -ln "$f" | awk '{print $5}') && n=$((n + s / 1024 + 1)); done; echo "$n"; }
free_kb() { df -Pk "$1" 2>/dev/null | awk 'NR==2 {print $4}'; }
version_of() { limited 20 "$1" --version 2>/dev/null | head -1 | sed 's/^[^ ]* *//'; }
built_of() { version_of "$1" | sed -n 's/.*(built \([^,)]*\).*/\1/p'; }

# address:port of everything process $1 listens on, one a line; UDP as udp:address:port.
# Fails when `ss` does, also at a second try: a port that is not in a list which could not be
# made is not a port that is shut.
# `ss` 没有跑成（重试一次仍不成）时返回失败：列表没拿到，不等于端口没打开。
listening() {
  local tcp udp n
  for n in 1 2; do
    tcp=$(ss -Hltnp 2>> "$LOG") && udp=$(ss -Hlunp 2>> "$LOG") && break
    [ "$n" = 1 ] || return 1
    sleep "$POLL"
  done
  { printf '%s\n' "$tcp"; printf '%s\n' "$udp" | sed 's/^/udp /'; } |
    awk -v p="pid=$1," 'index($0, p) {if ($1 == "udp") print "udp:" $5; else print $4}' | sort -u
}
# What is connected to these listening addresses' ports now: peer addresses.
connected() {
  local ports
  ports=" $(printf '%s\n' "$1" | grep -v '^udp:' | sed 's/.*://' | tr '\n' ' ') "
  ss -Htn state established 2>/dev/null | awk -v ports="$ports" '
    { n = split($3, a, ":"); if (index(ports, " " a[n] " ")) print $3, $4 }' | sort -u
}
# What these answer. Fails, and prints nothing, when the tool that asks did not do its work, also
# not at a second try: that says nothing about the ports, and must not be told as "no answer".
#
# 查这些端口的应答。查询工具自己没有跑成（重试一次仍不成）时返回失败、不输出内容：这说明不了端口的情况，
# 不能说成“没有应答”。
probe() { # addresses -> "address kind" lines
  local out n
  [ -n "$1" ] || return 0
  for n in 1 2; do
    # shellcheck disable=SC2086 # one argument an address
    out=$(svc 60 "$TOOL" upgrade probe "$WORK/server.pub" $1 2>> "$LOG")
    case $? in
      0) printf '%s\n' "$out" | sort; return 0 ;;
      124) return 1 ;; # it took long enough already
    esac
    [ "$n" = 2 ] || sleep "$POLL"
  done
  return 1
}
NOT_ASKED="whether its ports answer could not be checked (ss or QRDesk-utils upgrade probe failed)"
# The same for all that QRDeskServer listens on now. If that is nothing, nothing answers, which
# is not a check that failed.
# 查 QRDeskServer 现在监听的全部端口。一个都没有就是没有应答，不算“没能检查”。
probe_server() {
  local pid addrs
  pid=$(prop QRDeskServer MainPID)
  [ -n "$pid" ] && addrs=$(listening "$pid") && probe "$addrs"
}
# The lines of $1 that are not in $2, separated by commas. A port that only took
# connections before ("open") may give a better answer now.
missing() {
  printf '%s\n' "$1" | while IFS= read -r l; do
    [ -n "$l" ] || continue
    has_line "$2" "$l" && continue
    case "$l" in *" open")
      has_line "$2" "${l% open} caps" "${l% open} signal" && continue ;;
    esac
    echo "$l"
  done | paste -s -d , -
}

# Puts a program in place in one step: a running one cannot be written to, and a
# half-written one must never be started.
put() { # from, to, name
  install -o root -g root -m 0755 "$1/$3" "$2/.$3.new" >> "$LOG" 2>&1 &&
    mv -f "$2/.$3.new" "$2/$3" >> "$LOG" 2>&1
}

# The note that an upgrade is under way, and how far it got: --continue and --rollback go by
# it after a power failure, so it is replaced in one step and on the disk before going on.
#
# 记下升级正在进行、做到了哪一步。断电以后 --continue 和 --rollback 靠它判断，所以要一次性替换，
# 并确认写到磁盘上再继续。
mark() { printf '%s %s\n' "$1" "$2" > "$MARK.new" && mv -f "$MARK.new" "$MARK" && sync; }
unmark() { rm -f "$MARK"; sync; }

# systemd goes on by itself when these give up waiting.
stop_service() {
  local s
  limited 150 systemctl stop "$1" >> "$LOG" 2>&1
  s=$(prop "$1" ActiveState)
  [ "$s" = inactive ] || [ "$s" = failed ]
}
start_service() { limited 120 systemctl start "$1" >> "$LOG" 2>&1; }

CANNOT_SEE="cannot be read, not even by root. In a container it needs the capability SYS_PTRACE"

# What is wrong with a running service, or nothing.
fault() { # service, process, what has to answer ("any": it speaks the protocol somewhere)
  local addrs left got
  # Just started, the process may still be systemd's own on its way to the program.
  # 刚启动时，这个进程可能还是 systemd 自己，尚未换成目标程序，所以不能立刻判失败。
  cmp -s "$ROOT/bin/$1" "$PROC/$2/exe"
  case $? in
    0) ;;
    1) echo "the running program is not the installed one"; return 0 ;;
    *) echo "which program process $2 runs $CANNOT_SEE"; return 0 ;;
  esac
  if [ "$3" = any ]; then
    addrs=$(listening "$2") && got=$(probe "$(printf '%s\n' "$addrs" | grep -v '^udp:')") || { echo "$NOT_ASKED"; return 0; }
    case "$got" in
      *" signal"*) ;;
      *) echo "no proper answer on any port" ;;
    esac
    return 0
  fi
  addrs=$(printf '%s\n' "$3" | awk 'NF {print $1}')
  [ -n "$addrs" ] || return 0
  got=$(probe "$addrs") || { echo "$NOT_ASKED"; return 0; }
  left=$(missing "$3" "$got")
  [ -z "$left" ] || echo "no proper answer: $left"
}

# Follows a service just started until it has been without a fault for $STABLE
# seconds; it has to answer within $WAIT. $1 service, $2 what has to answer (as `probe`
# printed it before), $3 1: look at the database too, which must have version $EXPECT
# (any, if that is empty). The reason of a failure is in $WHY.
# 跟踪刚启动的服务，直到连续 $STABLE 秒没有问题；它必须在 $WAIT 秒内开始正常应答。失败原因放在
# $WHY。
WHY=""
SERVER_RUN="" # which run of QRDeskServer passed: its process, and how often it was restarted
healthy() {
  local unit="$1" want="$2" pid start=$SECONDS good="" restarts facts left again
  WHY="the service does not start"
  pid=$(prop "$unit" MainPID); restarts=$(prop "$unit" NRestarts)
  [ "${pid:-0}" != 0 ] || return 1
  while :; do
    # One lost answer is no fault: asked again at once.
    for again in 1 0; do
      # A crash is final: systemd would go on restarting it for ever.
      if [ "$(prop "$unit" ActiveState)" != active ] ||
         [ "$(prop "$unit" MainPID)" != "$pid" ] || [ "$(prop "$unit" NRestarts)" != "$restarts" ]; then
        WHY="the service ended or was restarted"; return 1
      fi
      left=$(fault "$unit" "$pid" "$want")
      [ -n "$left" ] && [ -n "$good" ] && [ "$again" = 1 ] || break
    done
    if [ -n "$left" ]; then
      WHY="$left"; good=""
      [ $((SECONDS - start)) -lt "$WAIT" ] || return 1
    else
      [ -n "$good" ] || { good=$SECONDS; [ "$STABLE" = 0 ] || say "  it answers; watching it for $STABLE s"; }
      [ $((SECONDS - good)) -lt "$STABLE" ] || break
    fi
    sleep "$POLL"
  done
  [ "$unit" != QRDeskServer ] || SERVER_RUN="$pid $restarts"
  [ "$3" = 1 ] || return 0
  if ! facts=$(svc "$SLOW" "$TOOL" upgrade look "$DB" 2>> "$LOG"); then
    WHY="the database cannot be read"; return 1
  fi
  if [ "$(fact "$facts" integrity)" != ok ]; then
    WHY="the database is damaged: $(fact "$facts" integrity)"; return 1
  fi
  if [ -n "$EXPECT" ] && [ "$(fact "$facts" schema)" != "$EXPECT" ]; then
    WHY="database version $(fact "$facts" schema) instead of $EXPECT"; return 1
  fi
  return 0
}

# Looks at QRDeskServer once more before the last word: it passed a while ago, and may have ended
# while the relay was restarted. Returns 0 if it is still that run and answers, 1 if not ($WHY),
# 2 if that could not be found out.
#
# 写结论之前再看一次 QRDeskServer：它通过检查已有一段时间，重启中继期间可能已经停了。返回 0：还是那次
# 运行，应答正常；1：不正常（原因在 $WHY）；2：没能查成。
still_well() { # what has to answer, as for `healthy`
  local n state run left=""
  for n in 1 2 3; do
    state=$(prop QRDeskServer ActiveState)
    run="$(prop QRDeskServer MainPID) $(prop QRDeskServer NRestarts)"
    if [ -z "$state" ]; then
      left=$NOT_ASKED
    elif [ "$state" != active ] || [ "$run" != "$SERVER_RUN" ]; then
      WHY="the service ended or was restarted"; return 1
    else
      left=$(fault QRDeskServer "${run% *}" "$1")
      [ -n "$left" ] || return 0
    fi
    [ "$n" = 3 ] || sleep "$POLL"
  done
  WHY="$left"
  [ "$left" != "$NOT_ASKED" ] || return 2
  return 1
}

restart_relay() { # what has to answer
  WHY="the relay does not start"
  limited 200 systemctl restart QRDeskRelay >> "$LOG" 2>&1 && healthy QRDeskRelay "$1" 0
}

# After programs were replaced and the relay was not restarted: which one runs, and does it
# work? Perhaps the machine was restarted meanwhile. Returns 1 if it does not work; otherwise
# $RELAY_IS is what `success` says of it.
#
# 换过程序、又没有重启中继之后：说明中继现在运行的是哪一个（期间机器可能重启过），是否正常。
# 不正常时返回 1；正常时 $RELAY_IS 是 `success` 要说的中继状态。
RELAY_IS=new
relay_note() {
  local pid addrs n got asked=0
  pid=$(prop QRDeskRelay MainPID)
  if [ "$(prop QRDeskRelay ActiveState)" != active ] || [ "${pid:-0}" = 0 ]; then
    [ "$RELAY_WAS" = active ] || {
      say "The relay is not running, and was not before."; RELAY_IS=off; return 0
    }
    say "THE RELAY IS NOT RUNNING ANY MORE: journalctl -u QRDeskRelay -n 50"
    return 1
  fi
  if ! cmp -s "$ROOT/bin/QRDeskRelay" "$PROC/$pid/exe"; then
    say "The relay still runs the program it was started with, not the one installed now. When"
    say "nobody is connected: sudo systemctl restart QRDeskRelay"
    RELAY_IS=old
    return 0
  fi
  for n in 1 2 3; do
    got="" asked=0
    addrs=$(listening "$pid") && got=$(probe "$(printf '%s\n' "$addrs" | grep -v '^udp:')") || asked=1
    case "$got" in
      ''|*" closed"*) sleep "$POLL" ;;
      *) say "The relay already runs the program installed now, and answers."; return 0 ;;
    esac
  done
  if [ "$asked" = 0 ]; then
    say "THE RELAY DOES NOT ANSWER: journalctl -u QRDeskRelay -n 50"
  else
    say "THE RELAY COULD NOT BE CHECKED: $NOT_ASKED"
    RELAY_IS=unchecked
  fi
  return 1
}

# The registration port as "address kind" lines show it: the highest TCP port that speaks this
# protocol, bar the one for WebSocket, which does not.
main_port() { printf '%s\n' "$1" | sed -n '/^udp:/!s/.*:\([0-9]*\) signal$/\1/p' | sort -n | tail -1; }
# Whether port $1 answers over UDP. Without hole punching (UDP_PUNCH=N) it only answers
# registrations; when even these get none, it is not that anything is switched off.
#
# 端口 $1 在 UDP 上有没有应答。关了打洞（UDP_PUNCH=N）时只应答注册；连注册都不应答，就不是关了什么。
answers_udp() { # port, "address kind" lines
  has "^udp:.*:$1 signal\$" "$2" || has "^udp:.*:$1 registers\$" "$2"
}

# The last line in place of `success` when all was done as asked, and yet something is not in
# order. The exit status stays 0: it is not a failure of the upgrade.
# 该做的都做了、但仍有不正常之处时，用它代替 `success` 作最后一行。这不算升级失败，退出码仍是 0。
incomplete() { # English, Chinese
  say "DONE, BUT CHECK THIS: $1. 已完成，但需要检查：$2。"
}

# The last line of a run in which everything went as asked, and only of such a run: what is
# said before it (notes, certificate dates) must not look like the outcome.
# 只有全部如愿时才有的最后一行。前面还有提示和证书日期之类的内容，不能让人误以为那就是结果。
success() { # English, Chinese
  case "$RELAY_IS" in
    new) set -- "$1; the relay runs the program installed now, and answers" "$2；中继运行的是现在安装的程序，应答正常" ;;
    old) set -- "$1; the relay runs, still with its earlier program" "$2；中继仍在用之前的程序运行" ;;
    off) set -- "$1; the relay is not running, as before" "$2；中继没有运行，与之前一样" ;;
  esac
  say "SUCCESS: $1. 成功：$2。"
}

# The last lines of a run in which QRDeskServer runs: what is to be said of it, and of the relay.
# Both, whatever is wrong with the other one.
# 服务端在运行时的最后几行：服务端和中继各是什么情况都要说，不能因为一个有问题就漏掉另一个。
conclude() { # 0 or what is wrong with the relay, 0 if the server is in order, English, Chinese
  if [ "$1" = 0 ]; then
    if [ "$2" = 0 ]; then success "$3" "$4"; else incomplete "$3" "$4"; fi
  elif [ "$RELAY_IS" = unchecked ]; then
    say "$3. And THE RELAY COULD NOT BE CHECKED: it runs, but the checking tool failed ($SAVE/upgrade.log)."
    say "$4；中继在运行，但检查工具没有跑成，没能检查它有没有应答（见 $SAVE/upgrade.log）。"
  else
    say "$3. But THE RELAY IS NOT IN ORDER: see above what is wrong with it."
    say "$4；但中继没有换好或不正常，见上面的说明。"
  fi
}
# The same when QRDeskServer passed its check and does not run properly any more.
ended() { # what was done, in English and in Chinese; 0 or what is wrong with the relay
  limited 30 journalctl -u QRDeskServer -n 80 --no-pager >> "$LOG" 2>&1
  [ "$3" = 0 ] || {
    say "THE RELAY IS NOT IN ORDER either, or could not be checked: see above."
    say "中继也不正常，或没能检查，见上面的说明。"
  }
  say "$1 and answered after its start, BUT IT DOES NOT RUN PROPERLY ANY MORE: $WHY"
  say "If a setting was just changed in the console and the service runs now, nothing more is to be done."
  say "  journalctl -u QRDeskServer -n 50"
  say "$2，启动后曾正常应答，但现在已经停止或不正常，或重新启动过，请先看上面的日志命令；如果是刚在管理台改了设置引起、服务现在正常，就不用再处理。"
}

read_info() { sed -n "s/^$2=//p" "$1/info" 2>/dev/null | tail -1; }
names_of_saved() {
  local d
  for d in "$UP"/$STAMP; do
    [ -f "$d/info" ] && basename "$d"
  done | sort
}
# Those that went back hold what still runs, so one of them is enough.
prune() {
  local t good=0 failed=0
  for t in $(names_of_saved | sort -r); do
    if [ "$(read_info "$UP/$t" result)" = failed ]; then
      failed=$((failed + 1)); [ "$failed" -le 1 ] || rm -rf "${UP:?}/$t"
    else
      good=$((good + 1)); [ "$good" -le "$KEEP" ] || rm -rf "${UP:?}/$t"
    fi
  done
}

# The service account can put a link anywhere in data/; no proper installation has one.
no_links() {
  local f
  for f in "$DB" "$DB-wal" "$DB-shm" "$DB-journal" "$DATA/id_ed25519.pub" "$DATA/.env"; do
    if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then
      WHY="$f is not a plain file; look who put it there"; return 1
    fi
  done
}

# Looks at the database. Sets DB_STATE (ok, missing, damaged, slow), WHY, FACTS, SCHEMA,
# MIRROR, SESSIONS. $1: --quick, or nothing for a check of all of it.
look() {
  local n code=1
  DB_STATE=ok SCHEMA="" MIRROR=no SESSIONS=0 FACTS=""
  if [ ! -f "$DB" ]; then
    DB_STATE=missing WHY="$DB is missing"
  else
    for n in 1 2; do
      # shellcheck disable=SC2086 # an option or none
      FACTS=$(svc "$SLOW" "$TOOL" upgrade look "$DB" $1 2>&1); code=$?
      [ "$code" != 0 ] || break
      sleep "$n"
    done
    case "$code" in
      0) SCHEMA=$(fact "$FACTS" schema) MIRROR=$(fact "$FACTS" mirror) SESSIONS=$(fact "$FACTS" web_sessions)
         if [ -z "$1" ] && [ "$(fact "$FACTS" integrity)" != ok ]; then
           DB_STATE=damaged WHY="the database is damaged: $(fact "$FACTS" integrity)"
         fi ;;
      124) DB_STATE=slow WHY="the database gives no answer: $FACTS" ;;
      *) DB_STATE=damaged WHY="the database cannot be read: $FACTS" ;;
    esac
  fi
  if { [ -r "$PROC/${PID:-0}/environ" ] && grep -q '^QRD_CLUSTER_PEER=.' < <(tr '\0' '\n' < "$PROC/$PID/environ" 2>/dev/null); } ||
     { [ -f "$DATA/.env" ] && svc 10 grep -Eq '^[[:space:]]*QRD_CLUSTER_PEER[[:space:]]*=[[:space:]]*[^[:space:]]' "$DATA/.env" 2>/dev/null; }; then
    MIRROR=yes
  fi
}

# Copies a file of the service account's to one of root's, and makes sure of it.
fetch() { # from, to
  svc "$SLOW" cat "$1" > "$2" 2>> "$LOG" && svc "$SLOW" cat "$1" 2>> "$LOG" | cmp -s - "$2"
}

# Saves the database of the stopped service in $1. The way back is only as good as this copy.
save_db() {
  local f
  for f in "" -wal -journal; do
    [ ! -e "$DB$f" ] || fetch "$DB$f" "$1/db_v2.sqlite3$f" || return 1
  done
}
# The last thing to be saved: with it, $1 is complete.
write_info() {
  {
    echo "version=$OLD_VERSION"
    echo "new_version=$NEW_VERSION"
    echo "schema=$SCHEMA"
    echo "new_schema=$EXPECT"
    echo "mirror=$MIRROR"
    echo "wait=$WAIT"
    echo "relay=$RELAY_WAS"
  } > "$1/info.new" && sync && mv "$1/info.new" "$1/info" && sync
}

# Puts the database saved in $1 in place of the present one, which is kept in $1.
# $2 yes: the present one is sound. Until the single rename at the end the present one is
# in its place, whole; after it the other one is. No step leaves a log (-wal) beside a
# database it does not belong to. Can be repeated.
#
# 用 $1 里保存的数据库换下现有的，换下的留在 $1 里；$2 为 yes 表示现有的完好。最后一次改名之前，
# 正式位置上一直是完整的旧库，之后是完整的新库；任何一步都不会让日志（-wal）落在不属于它的库旁边。
# 可以重复执行。
restore_db() {
  local from="$1" sound="$2" new="$DATA/.db_restore" away f facts proofs=""
  no_links || return 1
  svc 30 rm -f "$new" "$new-wal" "$new-shm" "$new-journal" >> "$LOG" 2>&1
  for f in "" -wal; do
    [ -e "$from/db_v2.sqlite3$f" ] || continue
    # shellcheck disable=SC2016 # for the shell it starts
    svc_from "$from/db_v2.sqlite3$f" "$SLOW" sh -c 'cat > "$1"' sh "$new$f" 2>> "$LOG" ||
      { WHY="the saved database cannot be copied to $DATA"; return 1; }
  done
  # Which devices have proved their key is as old as this copy: a key replaced since then would be
  # refused (QRD_REG_PROOF=change). Cleared in the copy, before it is put in place, so there is
  # never a restored database with them; the one saved in $1 stays as it is. Without it the way
  # back is still open: only said. `settle` then looks at the copy as a whole.
  # “哪些设备证明过密钥”和这份副本一样旧：之后换过的密钥会被拒绝（QRD_REG_PROOF=change）。所以在换上
  # 之前就在副本里清掉，$1 里保存的那份不动。清不掉也照样退回，只提示。之后 settle 再检查整个副本。
  if ! proofs=$(svc "$SLOW" "$TOOL" upgrade proof-reset "$new" 2>> "$LOG"); then proofs=""; fi
  if ! facts=$(svc "$SLOW" "$TOOL" upgrade settle "$new" 2>> "$LOG") ||
     [ "$(fact "$facts" integrity)" != ok ] || [ "$(fact "$facts" schema)" != "$(read_info "$from" schema)" ]; then
    WHY="the copy of the saved database is not good"; return 1
  fi

  away="$from/replaced-$(date +%Y%m%d-%H%M%S)"
  mkdir -m 0700 "$away" || { WHY="cannot create $away"; return 1; }
  for f in "" -wal -journal; do
    [ -e "$DB$f" ] || continue
    fetch "$DB$f" "$away/db_v2.sqlite3$f" && continue
    if [ "$sound" = yes ]; then WHY="$DB$f cannot be copied to $away"; return 1; fi
    # A broken disk, perhaps: kept where it is, under another name.
    svc 30 mv -f "$DB$f" "$DB.broken-$(date +%Y%m%d-%H%M%S)$f" >> "$LOG" 2>&1
  done
  if [ "$sound" = yes ]; then
    # Its log goes into it, so that nothing is left beside it.
    svc "$SLOW" "$TOOL" upgrade settle "$DB" >> "$LOG" 2>&1 ||
      { WHY="the present database cannot be closed"; return 1; }
  fi
  sync
  [ "$sound" = yes ] || svc 30 rm -f "$DB-wal" "$DB-shm" "$DB-journal" >> "$LOG" 2>&1
  for f in -wal -shm -journal; do
    [ ! -e "$DB$f" ] || { WHY="$DB$f is still there"; return 1; }
  done
  svc 30 mv -f "$new" "$DB" >> "$LOG" 2>&1 || { WHY="$DB cannot be replaced"; return 1; }
  sync
  say "  database restored; the other one is in $away"
  if [ -n "$proofs" ]; then
    say "  registration proofs cleared ($(fact "$proofs" proofs)): each device may register again once"
  else
    say "  THE REGISTRATION PROOFS WERE NOT CLEARED. With QRD_REG_PROOF=change run, as the service"
    say "  account, QRDesk-utils peer proof-reset, then restart QRDeskServer."
  fi
}

# Puts the programs saved in $1 back and starts them; $2 yes: the database too; $3 what has
# to answer. 0: done, and it works. 1: it works, but not everything is back. 2: it does not
# work. $WHY says why. Whatever fails, it tries to leave something running.
# 换回 $1 里的程序并启动；$2 为 yes 时连数据库一起恢复。返回 0：完成且正常；1：在正常运行，但没有
# 全部退回；2：不正常。无论哪一步失败，都尽量让服务运行着。
go_back() {
  local from="$1" with_db="$2" left="" b
  if stop_service QRDeskServer; then
    for b in $PROGRAMS; do put "$from" "$ROOT/bin" "$b" || left="$b cannot be put back"; done
    sync
    if [ -z "$left" ] && [ "$with_db" = yes ]; then
      restore_db "$from" "$([ "$DB_STATE" = ok ] && echo yes)" || left="$WHY"
    fi
  else
    left="the service cannot be stopped"
  fi
  [ -z "$left" ] || { say "  $left"; EXPECT=""; }
  start_service QRDeskServer
  if healthy QRDeskServer "$3" 1; then
    [ -n "$left" ] || return 0
    WHY="$left"; return 1
  fi
  [ -z "$left" ] || WHY="$left; and then: $WHY"
  return 2
}

# Is the relay free to be restarted? Sets RELAY_ANSWERS.
look_at_relay() {
  local pid addrs one two busy
  pid=$(prop QRDeskRelay MainPID)
  [ "$(prop QRDeskRelay ActiveState)" = active ] && [ "${pid:-0}" != 0 ] ||
    refuse "QRDeskRelay is not running; go on without --restart-relay"
  addrs=$(listening "$pid") || refuse "the relay: $NOT_ASKED"
  addrs=$(printf '%s\n' "$addrs" | grep -v '^udp:')
  # The server looks at its relays every few seconds: only what stays counts.
  one=$(connected "$addrs"); sleep "$POLL"; two=$(connected "$addrs")
  busy=$(printf '%s\n' "$one" | while IFS= read -r l; do
    [ -z "$l" ] || ! has_line "$two" "$l" || echo "$l"
  done | wc -l | tr -d ' ')
  [ "$busy" = 0 ] || refuse "the relay is in use ($busy connections); try again later, or without --restart-relay"
  RELAY_ANSWERS=$(probe "$addrs") || refuse "the relay: $NOT_ASKED"
  say "Relay: nobody is connected over TCP. Sessions over UDP cannot be seen from here; the"
  say "       console's relay page shows them."
}

# Refuses, before anything is touched, unless both disks have this much space free: a full
# disk halfway would break the copy of the database as well as the running service.
#
# 动手之前先查：两个目录所在的磁盘都要有这么多空闲，否则拒绝。中途磁盘写满，数据库副本和正在运行
# 的服务都会出问题。
room() { # KB
  local d free
  for d in "$DATA" "$UP"; do
    free=$(free_kb "$d")
    case "$free" in ''|*[!0-9]*) refuse "cannot tell the free space of $d" ;; esac
    [ "$free" -ge "$1" ] ||
      refuse "not enough space on the disk of $d: $((free / 1024)) MB free, $(($1 / 1024)) MB needed"
  done
}

again() { echo "sudo bash $SAVE/upgrade.sh --rollback $(basename "$SAVE")$AGAIN_DB"; }
files_are() {
  say "  saved programs and database: $SAVE"
  say "  this run's log:              $LOG"
  say "  the service's own messages:  journalctl -u QRDeskServer -n 50; $ROOT/logs/"
}

resync_note() {
  say "This server is one of a pair, and the database it now has is an older one. Once both run:"
  say "  QRDesk-utils cluster resync   on the backup server; if THIS is the backup server, then"
  say "                                on the primary too."
}
# When the database goes back: what was done about two-step codes since it was saved goes with it,
# and that is a matter of who can sign in. It does so whatever the version of the saved one is, so
# only the present version counts. If the present one cannot be read, the highest version noted by
# any upgrade does.
#
# 数据库退回时，保存之后对动态验证码做的更改也随之撤销，这关系到谁能登录。无论退到哪个版本都是这样，所以
# 只看现有数据库的版本；读不出来时，用历次升级记下的最高版本。
codes_note() {
  local from="$SCHEMA" d v
  [ "$WITH_DB" = yes ] || return 0
  [ -n "$from" ] || from=$(for d in $(names_of_saved); do
    for v in schema new_schema; do read_info "$UP/$d" "$v"; done
  done | grep -x '[0-9][0-9]*' | sort -n | tail -1)
  [ "${from:-0}" -ge "$CODES" ] 2>/dev/null || return 0
  say "TWO-STEP CODES: whatever was changed since the copy (a new authenticator, codes turned off,"
  say "\"old phone lost\") is undone with the database, and AN OLD OR LOST PHONE GIVES VALID CODES AGAIN."
  say "Check these accounts right after going back."
  say "动态验证码：数据库保存之后更换验证器、关闭验证码、报告“旧手机丢了”等更改都会随数据库撤销，旧手机（包括丢失的）"
  say "重新有效。退回后请立即检查这些账号。"
}
mirror_note() {
  say "This server is one of a pair, so its database was NOT put back: it would no longer"
  say "match the other one. The old version runs on the newer database (it ignores what it"
  say "does not know). To put the database back all the same, stop QRDeskServer on the other"
  say "server, run here"
  say "  $(again) --with-database"
  say "and start the other one again."
}

# -------------------------------------------------------------------- --list

if [ "$MODE" = list ]; then
  for t in $(names_of_saved); do
    r=""; [ "$(read_info "$UP/$t" result)" != failed ] || r="  (the upgrade failed and went back)"
    echo "$t  $(read_info "$UP/$t" version)  (database version $(read_info "$UP/$t" schema))$r"
  done
  [ ! -f "$MARK" ] || echo "Not finished: $(cat "$MARK")"
  exit 0
fi

# --------------------------------------------------- checks before anything else

for c in systemctl ss runuser setsid install cmp df awk flock; do
  command -v "$c" >/dev/null || refuse "this needs the program $c"
done
[ -d "$ROOT/bin" ] && [ -d "$DATA" ] || refuse "$ROOT is not an installation (use install.sh)"
mkdir -p "$UP" && chown root:root "$UP" && chmod 0755 "$UP" || refuse "cannot create $UP"

# One at a time. The kernel lets go of the lock when the script ends, however it does; after a
# `kill -9` that takes until the step it was at ends or runs out of time, as the subshell that
# waits for the step has the lock too.
# 同一时间只能有一个在运行。脚本无论怎样结束，内核都会释放这把锁；但被 `kill -9` 时，要等当时那一步
# 结束或超时才释放，因为等待那一步的子 shell 也持有这把锁。
exec 9> "$UP/.lock" || refuse "cannot write to $UP"
flock -n 9 || refuse "another upgrade is running. If it was killed, its last step may still be: try again in a few minutes"

NOW=$(date +%Y%m%d-%H%M%S)
PID=$(prop QRDeskServer MainPID)
RELAY_WAS=$(prop QRDeskRelay ActiveState)

# What a run that was cut off left behind.
UNFINISHED="" DOING="" WITH=""
if [ -f "$MARK" ]; then
  read -r UNFINISHED DOING WITH < "$MARK"
  case "$UNFINISHED" in ''|*[!0-9-]*) refuse "$MARK cannot be understood; look at $UP, then remove it" ;; esac
fi
# It came to its end, only the mark could not be removed.
if [ "$DOING" = upgrade ] && [ -n "$(read_info "$UP/$UNFINISHED" result)" ]; then
  unmark; UNFINISHED=""
fi
rm -rf "$UP"/.work-*
rm -f "$ROOT/bin"/.*.new "$MARK.new"
for d in "$UP"/$STAMP; do
  [ ! -d "$d" ] || [ -f "$d/info" ] || [ "$d" = "$UP/$UNFINISHED" ] || rm -rf "$d"
done

if [ -n "$UNFINISHED" ] && [ ! -f "$UP/$UNFINISHED/info" ]; then
  if [ -d "$UP/$UNFINISHED" ]; then
    say "The upgrade of $UNFINISHED was cut off before anything was replaced."
  else
    say "The $DOING of $UNFINISHED was not finished, and what was saved for it ($UP/$UNFINISHED)"
    say "is gone. So it cannot be told how far it got, nor can it be continued or undone."
    say "Installed now: $(for b in $PROGRAMS; do echo "$b $(version_of "$ROOT/bin/$b")"; done | paste -s -d , -)"
  fi
  if [ "$DRY" = 0 ]; then
    if [ "$(prop QRDeskServer ActiveState)" != active ]; then
      if ! start_service QRDeskServer || [ "$(prop QRDeskServer ActiveState)" != active ]; then
        say "QRDESKSERVER DOES NOT START: journalctl -u QRDeskServer -n 50"; exit 3
      fi
    fi
    rm -rf "${UP:?}/$UNFINISHED"
    unmark
    PID=$(prop QRDeskServer MainPID)
  fi
  UNFINISHED=""
fi
if [ -n "$UNFINISHED" ]; then
  SAVE="$UP/$UNFINISHED"
  # Asked for once, the database goes back in the next try too, or it would be left out silently.
  # 上次要求连数据库一起退回的，再试时也一样，否则会不声不响地只退程序。
  if [ "$WITH" = --with-database ]; then
    AGAIN_DB=" $WITH"
    [ "$MODE" != rollback ] || [ "$BACK" != "$UNFINISHED" ] || FORCE_DB=1
  fi
  if [ "$MODE" = upgrade ] || { [ "$MODE" = continue ] && [ "$DOING" != upgrade ]; }; then
    say "The $DOING of $UNFINISHED was not finished. First either"
    [ "$DOING" != upgrade ] || {
      say "  sudo bash $SAVE/upgrade.sh --continue"
      say "      to check the new version, and put the old one back if it does not work"
      say "      (what was written since then is not lost); or"
    }
    say "  $(again)"
    say "      to go back to $(read_info "$SAVE" version)."
    say "(If you have put it right by hand: remove $MARK.)"
    refuse "an unfinished $DOING"
  fi
elif [ "$MODE" = continue ]; then
  refuse "there is no unfinished upgrade to go on with"
fi

case "$MODE" in
  rollback)
    case "$BACK" in *[!0-9-]*) refuse "--rollback needs one of: $(names_of_saved | tr '\n' ' ')" ;; esac
    SAVE="$UP/$BACK" AGAIN_DB=""
    [ "$FORCE_DB" = 0 ] || AGAIN_DB=" --with-database"
    [ -f "$SAVE/info" ] || refuse "nothing was saved at $BACK; there is: $(names_of_saved | tr '\n' ' ')"
    for b in $PROGRAMS; do [ -f "$SAVE/$b" ] || refuse "$SAVE/$b is missing"; done ;;
  continue)
    for b in $PROGRAMS; do [ -f "$SAVE/new/$b" ] || refuse "$SAVE/new/$b is missing; go back: $(again)"; done ;;
  upgrade)
    for b in $PROGRAMS; do
      [ -f "$ROOT/bin/$b" ] || refuse "$ROOT/bin/$b is missing (use install.sh)"
    done
    if [ -z "$BIN" ]; then
      for d in "$HERE/bin" "$HERE/target/release"; do
        [ -x "$d/QRDeskServer" ] && { BIN="$d"; break; }
      done
    fi
    [ -n "$BIN" ] || refuse "no new programs beside this script; use --bin DIR"
    for b in $PROGRAMS; do [ -x "$BIN/$b" ] || refuse "$BIN/$b is missing"; done ;;
esac

# Root's own, but open to the service account: the package may be in a home directory it
# cannot enter. Only db/ is that account's.
WORK="$UP/.work-$NOW" STAGED="$UP/.work-$NOW/bin"
mkdir -m 0755 "$WORK" "$STAGED" && mkdir -m 0700 "$WORK/db" && chown "$USER_NAME:$USER_NAME" "$WORK/db" ||
  refuse "cannot write to $UP"
TOOL="$STAGED/QRDesk-utils"
if [ "$MODE" = upgrade ]; then
  for b in $PROGRAMS; do put "$BIN" "$STAGED" "$b" || refuse "cannot copy $b"; done
else
  # Not the installed one: that is the old one after an upgrade that failed, and knows
  # nothing of this.
  # 不用已安装的那个：升级失败退回之后它是旧版，没有这里要用的命令。
  FOUND=0
  for d in "$SAVE/new" "${BIN:-$HERE/bin}" "$HERE/target/release" "$ROOT/bin"; do
    [ -f "$d/QRDesk-utils" ] && put "$d" "$STAGED" QRDesk-utils &&
      [ "$(limited 20 "$TOOL" upgrade api 2>/dev/null)" = "api 4" ] && { FOUND=1; break; }
  done
  [ "$FOUND" = 1 ] || refuse "no QRDesk-utils of a version with this script; use --bin DIR"
fi

no_links || refuse "$WHY"
if [ -f "$SAVE/server.pub" ]; then
  cat "$SAVE/server.pub" > "$WORK/server.pub"
else
  svc 20 head -c 200 "$DATA/id_ed25519.pub" > "$WORK/server.pub" 2>/dev/null
fi
[ -s "$WORK/server.pub" ] && chmod 0644 "$WORK/server.pub" || refuse "$DATA/id_ed25519.pub cannot be read"

DB_KB=$(size_kb "$DB" "$DB-wal")
SLOW=$((120 + DB_KB / 2048)) # for one pass over the database: 2 MB a second
EXPECT="" ANSWERS="" RELAY_ANSWERS=""

# ----------------------------------------------------------------- --rollback

if [ "$MODE" = rollback ]; then
  # All of it is looked at: damage is a reason to be here.
  look ""
  [ "$DB_STATE" != slow ] || refuse "$WHY"
  [ "$(read_info "$SAVE" mirror)" != yes ] || MIRROR=yes
  THEN=$(read_info "$SAVE" schema)
  say "Back to $(read_info "$SAVE" version), saved $BACK."
  WITH_DB=no
  EXPECT="$SCHEMA"
  if [ "$DB_STATE" != ok ]; then
    WITH_DB=yes
    say "$WHY"
    say "So the database saved then is put in place; what is left of the present one is kept."
  elif [ "$THEN" = "$SCHEMA" ] && [ "$FORCE_DB" = 0 ]; then
    say "The database stays as it is; nothing written since is lost."
  elif [ "$MIRROR" = yes ] && [ "$FORCE_DB" = 0 ]; then
    mirror_note
  else
    WITH_DB=yes
    [ "$THEN" = "$SCHEMA" ] ||
      say "The database was changed from version $THEN to $SCHEMA, so it has to go back too."
  fi
  if [ "$WITH_DB" = yes ]; then
    EXPECT="$THEN"
    [ -s "$SAVE/db_v2.sqlite3" ] || refuse "there is no saved database in $SAVE"
    say "EVERYTHING WRITTEN BETWEEN $BACK AND NOW IS LOST (accounts, devices, records, settings)."
    say "数据库要一起退回：从 $BACK 到现在写入的数据（账号、设备、记录、设置）都会丢失。"
    codes_note
    room $((DB_KB + $(size_kb "$SAVE/db_v2.sqlite3" "$SAVE/db_v2.sqlite3-wal") * 2 + 100 * 1024))
  fi
  [ "$RELAY" = 0 ] || look_at_relay
  if [ "$DRY" = 1 ]; then say "(dry run: the service and its data were not touched)"; exit 0; fi
  printf 'Type yes to go back: ' 2>/dev/null
  read -r ANSWER || ANSWER=""
  [ "$ANSWER" = yes ] || refuse "not confirmed"
  LOG="$SAVE/upgrade.log"
  say "== rollback of $NOW"
  mark "$BACK" "rollback$AGAIN_DB" || refuse "cannot write to $UP"
  STAGE=late
  trap '' HUP INT TERM PIPE
  # Ports may have been changed or switched off since, so what answered then only gets a
  # note; it has to run and to answer as this server.
  # 那以后可能改过端口、关过接口，所以与当年应答不同的只提示；要求是在运行，并以本服务器的身份应答。
  go_back "$SAVE" "$WITH_DB" any
  case $? in
    0) unmark
       say "ROLLED BACK to $(read_info "$SAVE" version); it runs and answers."
       [ "$WITH_DB" = no ] || [ "$MIRROR" != yes ] || resync_note
       THEN=$(cat "$SAVE/answers" 2>/dev/null)
       GONE="" UNSURE=0
       if ANSWERS=$(probe "$(printf '%s\n' "$THEN" | awk 'NF {print $1}')"); then
         GONE=$(missing "$THEN" "$ANSWERS")
       else
         UNSURE=1
       fi
       [ -z "$GONE" ] || {
         say "Answered when it was saved, but not now: $GONE"
         say "That is right if the ports or the API were changed since; if not, see the log."
       }
       # That one is not in the answers saved then if it was silent already.
       NOW_ON=$(probe_server) || UNSURE=1
       [ "$UNSURE" = 0 ] || {
         say "Not all ports could be checked (ss or QRDesk-utils upgrade probe failed)."
         say "没能检查全部端口（检查工具没有跑成）。"
       }
       MAIN_PORT=$(main_port "$NOW_ON")
       if [ -n "$MAIN_PORT" ] && ! answers_udp "$MAIN_PORT" "$NOW_ON" && ! has "udp:.*:$MAIN_PORT " "$GONE"; then
         say "Port $MAIN_PORT does not answer over UDP: devices cannot register there."
         GONE="${GONE:+$GONE,}udp port $MAIN_PORT"
       fi
       CODE=0
       if [ "$RELAY" = 0 ]; then
         relay_note || CODE=3
       elif ! restart_relay "$RELAY_ANSWERS"; then
         say "THE RELAY DOES NOT RUN PROPERLY: $WHY"
         say "  journalctl -u QRDeskRelay -n 50"
         CODE=3
       else
         say "The relay runs the program that was put back, and answers."
         say "中继已换回原来的程序并正常应答。"
       fi
       IS="QRDeskServer is back to $(read_info "$SAVE" version)" FAIR=1
       still_well any
       case $? in
         0) ;;
         1) ended "$IS" "服务端已退回" "$CODE"; exit 3 ;;
         *) UNSURE=1 ;;
       esac
       if [ -n "$GONE" ]; then
         IS="$IS and runs, but gives no proper answer at: $GONE"
         IST="服务端已退回并在运行，但这些端口没有正常应答：$GONE"
       elif [ "$UNSURE" = 1 ]; then
         IS="$IS and answered after its start, but its ports could not all be checked, because the check itself failed ($SAVE/upgrade.log)"
         IST="服务端已退回，启动后有应答；但检查工具没有跑成，没能逐个检查端口（见 $SAVE/upgrade.log）"
       else
         IS="$IS and answers" IST="服务端已退回并正常应答" FAIR=0
       fi
       conclude "$CODE" "$FAIR" "$IS" "$IST"
       exit "$CODE" ;;
    1) say "THE SERVICE RUNS, BUT GOING BACK IS NOT COMPLETE: $WHY"
       say "Put that right (disk space?), then run it again: $(again)"
       files_are
       exit 2 ;;
  esac
  say "THE SERVICE DOES NOT RUN PROPERLY: $WHY"
  say "Put that right (disk space?), then run it again: $(again)"
  files_are
  exit 3
fi

if [ "$MODE" = continue ]; then
  # ------------------------------------------------------------------ --continue
  # The service may have run for days since then, so what was saved then is no way back for
  # its data. Either the database is still the old one: then all is saved once more, now. Or
  # the new version has changed it already: then it stays, whatever happens, and only
  # `--rollback` puts the saved one back, after a question.
  #
  # 断电以后服务可能又运行了好几天，当时保存的数据库不能再拿来自动恢复。数据库还是旧结构的，现在
  # 重新保存一份再继续；新版本已经改过结构的，不管结果如何都不动它，要恢复只能用 `--rollback`，
  # 由人确认。
  OLD_VERSION=$(read_info "$SAVE" version) NEW_VERSION=$(read_info "$SAVE" new_version)
  WAS=$(read_info "$SAVE" schema) WANT=$(read_info "$SAVE" new_schema)
  ANSWERS=$(cat "$SAVE/answers" 2>/dev/null) RELAY_WAS=$(read_info "$SAVE" relay)
  [ "$API" = 1 ] || ANSWERS=$(printf '%s\n' "$ANSWERS" | grep -v ' caps$')
  W=$(read_info "$SAVE" wait); [ "${W:-0}" -le "$WAIT" ] || WAIT=$W
  say "Going on with the upgrade of $UNFINISHED: $OLD_VERSION -> $NEW_VERSION"
  look ""
  if [ "$DB_STATE" != ok ]; then
    say "$WHY"
    say "The new version cannot be checked with that. To put the database of $UNFINISHED back"
    say "(it says first what is lost): $(again)"
    refuse "the database is not in order"
  fi
  room $((DB_KB * 4 + 200 * 1024))
  [ "$RELAY" = 0 ] || look_at_relay
  if [ "$DRY" = 1 ]; then say "(dry run: the service and its data were not touched)"; exit 0; fi
  LOG="$SAVE/upgrade.log"
  say "== continued $NOW"
  STAGE=stopped
  stop_service QRDeskServer || { say "QRDeskServer does not stop"; exit 1; }
  no_links || { say "$WHY"; exit 1; }
  # Now that nothing changes it any more.
  look --quick
  [ "$DB_STATE" = ok ] || { say "$WHY"; exit 1; }
  [ "$(read_info "$SAVE" mirror)" != yes ] || MIRROR=yes
  EXPECT=$WANT
  FRESH=0
  if [ "$SCHEMA" = "$WAS" ]; then
    HALF="$UP/$NOW" SAVED=1
    mkdir -m 0700 "$HALF" "$HALF/new" || { say "cannot create $HALF"; exit 1; }
    for b in $PROGRAMS; do
      cp -p "$SAVE/$b" "$HALF/$b" >> "$LOG" 2>&1 && cp -p "$SAVE/new/$b" "$HALF/new/$b" >> "$LOG" 2>&1 || SAVED=0
    done
    for f in answers server.pub upgrade.log; do cat "$SAVE/$f" > "$HALF/$f" || SAVED=0; done
    cat "$0" > "$HALF/upgrade.sh" || SAVED=0
    [ "$SAVED" = 1 ] && save_db "$HALF" && write_info "$HALF" && mark "$NOW" upgrade ||
      { say "the database could not be saved again"; exit 1; }
    # It holds nothing that the new one does not.
    SAVE="$HALF" LOG="$HALF/upgrade.log" HALF="" FRESH=1
    rm -rf "${UP:?}/$UNFINISHED"
    say "The database still has version $SCHEMA. It was saved again, with what was written since:"
    say "  $SAVE"
  else
    say "The database has version $SCHEMA already. It stays as it is, whatever happens now."
  fi
  STAGED="$SAVE/new"
  trap '' HUP INT TERM PIPE
  STAGE=late
  FAILED=""
else
  # -------------------------------------------- 1. before: the service still runs
  OLD_VERSION=$(version_of "$ROOT/bin/QRDeskServer")
  # All of it: damage inside a page is copied by the trial below without a word.
  look ""
  if [ "$DB_STATE" = damaged ]; then
    say "$WHY"
    say "Put that right first: restore a backup (docs/operations.md, section 6.3), or the copy of"
    say "an earlier upgrade ($UP; see --list and --rollback)."
    refuse "the database is not in order"
  fi
  [ "$DB_STATE" = ok ] || refuse "$WHY"
  NEW_VERSION=$(version_of "$STAGED/QRDeskServer")
  [ -n "$NEW_VERSION" ] || refuse "the new QRDeskServer does not run on this machine"
  BUILT=$(built_of "$STAGED/QRDeskServer")
  for b in QRDeskRelay QRDesk-utils; do
    [ -n "$(version_of "$STAGED/$b")" ] || refuse "the new $b does not run on this machine"
    [ "$(built_of "$STAGED/$b")" = "$BUILT" ] ||
      refuse "the new programs do not belong together: QRDeskServer built $BUILT, $b built $(built_of "$STAGED/$b")"
  done
  say "Installed: $OLD_VERSION"
  say "New:       $NEW_VERSION"

  [ "$(prop QRDeskServer ActiveState)" = active ] && [ "${PID:-0}" != 0 ] ||
    refuse "QRDeskServer is not running. Put that right first: journalctl -u QRDeskServer -n 50"
  BAD=$(fault QRDeskServer "$PID" "")
  case "$BAD" in
    "") ;;
    *"not the installed"*) refuse "$BAD; restart it first (systemctl restart QRDeskServer)" ;;
    *) refuse "$BAD" ;;
  esac
  # shellcheck disable=SC2012 # only looks for a name
  FDS=$(ls -l "$PROC/$PID/fd" 2>/dev/null) && [ -n "$FDS" ] ||
    refuse "which files process $PID uses $CANNOT_SEE"
  has '/db_v2\.sqlite3$' "$FDS" ||
    refuse "the running service does not use $DB (DB_URL is set?); this script cannot upgrade it"

  ADDRS=$(listening "$PID") || refuse "the running service: $NOT_ASKED"
  [ -n "$ADDRS" ] || refuse "QRDeskServer listens on nothing"
  # A UDP port that does not answer now is not asked for later either.
  ANSWERS=$(probe "$ADDRS") || refuse "the running service: $NOT_ASKED"
  ANSWERS=$(printf '%s\n' "$ANSWERS" | grep -v ' silent$')
  has ' signal$' "$(printf '%s\n' "$ANSWERS" | grep -v '^udp:')" ||
    refuse "the running service does not answer on its signalling port"
  if [ "$API" = 1 ]; then
    has ' caps$' "$ANSWERS" ||
      refuse "the account API (HTTPS) does not answer with this server's signature. If it is switched off on purpose: --no-api-check"
  fi
  if BAD=$(printf '%s\n' "$ANSWERS" | grep ' closed$'); then
    refuse "the running service does not answer at: $BAD"
  fi
  # The registration port is the higher one that speaks this protocol, the one for NAT tests
  # is just below it; that one is only mentioned in the end.
  MAIN_PORT=$(main_port "$ANSWERS")
  ANSWERS=$(printf '%s\n' "$ANSWERS" | grep -v "^udp:.*:$((MAIN_PORT - 1)) ")
  answers_udp "$MAIN_PORT" "$ANSWERS" || {
    say "PORT $MAIN_PORT DOES NOT ANSWER OVER UDP ALREADY NOW, before the upgrade: devices cannot register"
    say "there. Another program may have the port: ss -lnup. As the present version does not answer"
    say "either, the new one is not taken back for it; it is looked at again in the end."
    say "升级之前，端口 $MAIN_PORT 的 UDP 就没有应答，设备不能经 UDP 注册；可能被别的程序占用（ss -lnup 可查）。"
    say "现有版本本来就不应答，所以新版本不会因此退回；最后会再检查一次。"
  }

  BEFORE=$ANSWERS

  # The trial, or the copies the server and this script make, one of them to go back.
  room $((DB_KB * 5 + 300 * 1024))
  [ "$RELAY" = 0 ] || look_at_relay

  say "Trying the database upgrade on a copy ..."
  TOOK=$SECONDS TRY="$WORK/db/trial.sqlite3"
  OUT=$(svc "$SLOW" "$TOOL" upgrade copy "$DB" "$TRY" 2>&1) || refuse "the database cannot be copied: $OUT"
  TRIAL=$(svc $((SLOW * 5)) "$TOOL" upgrade rehearse "$TRY" 2>&1) || refuse "the new version cannot upgrade this database: $TRIAL"
  TOOK=$((SECONDS - TOOK))
  [ "$(fact "$TRIAL" integrity)" = ok ] || refuse "the upgraded copy of the database is damaged: $(fact "$TRIAL" integrity)"
  EXPECT=$(fact "$TRIAL" expected)
  [ -n "$EXPECT" ] && [ "$(fact "$TRIAL" schema)" = "$EXPECT" ] || refuse "the copy was not upgraded: $TRIAL"
  rm -rf "$WORK/db"
  if [ "$SCHEMA" = "$EXPECT" ]; then
    say "  database version $SCHEMA stays"
  else
    say "  database version $SCHEMA -> $EXPECT; it took $TOOK s"
    WAIT=$((WAIT + TOOK * 3))
  fi
  # Only a hint: whatever goes wrong here, the upgrade goes on.
  # 只是提示：这里无论出什么问题，都不影响升级。
  ALL_ADMINS=$(svc 20 "$TOOL" upgrade admins "$DB" 2>/dev/null) || ALL_ADMINS=""
  ADMINS=$(printf '%s\n' "$ALL_ADMINS" | sed -n 's/^admin_totp \([0-9][0-9]*\) \(.*\)$/  \2 (\1 recovery codes left)/p')
  if [ -n "$ADMINS" ]; then
    say "These admins need a code to sign in to the web console (since build 79):"
    say "$ADMINS"
    say "For each, make sure that the authenticator still gives codes or that an unused recovery"
    say "code is at hand; with neither: QRDesk-utils user totp reset <name>"
    say "以上管理员登录管理台需要验证码。请确认验证器还能出码，或手里有没用过的恢复码；都没有就先执行"
    say "QRDesk-utils user totp reset <账号>。"
  fi
  ADMINS=$(printf '%s\n' "$ALL_ADMINS" | sed -n 's/^admin_bind \(.*\)$/  \1/p')
  if [ -n "$ADMINS" ]; then
    say "These admins use codes on the primary server but have no authenticator on this one. They"
    say "cannot sign in to this web console before they set one up here:"
    say "$ADMINS"
    say "Run QRDesk-utils user totp bind <name> on this server, then \"Set up an authenticator\" on"
    say "the sign-in page."
    say "以上管理员在主服务器上开启了验证码，但没有在本机绑定，绑定之前不能登录本机的管理台。请在本机执行"
    say "QRDesk-utils user totp bind <账号>，再在登录页点“首次绑定验证器”。"
  fi
  [ "${SESSIONS:-0}" = 0 ] || say "$SESSIONS browser session(s) will be cut off."

  if [ "$DRY" = 1 ]; then
    say "(dry run: the service and its data were not touched)"
    exit 0
  fi

  # ---------------------------------------------------------- 2. stop, and save
  SAVE="$UP/$NOW"
  mkdir -m 0700 "$SAVE" "$SAVE/new" || refuse "cannot create $SAVE"
  LOG="$SAVE/upgrade.log"
  say "== upgrade of $NOW: $OLD_VERSION -> $NEW_VERSION"
  SAVED=1
  printf '%s\n' "$ANSWERS" > "$SAVE/answers" && cat "$WORK/server.pub" > "$SAVE/server.pub" &&
    cat "$0" > "$SAVE/upgrade.sh" || SAVED=0
  # The new ones too, for --continue; and their QRDesk-utils is what goes back.
  for b in $PROGRAMS; do
    cp -p "$ROOT/bin/$b" "$SAVE/$b" >> "$LOG" 2>&1 && cp -p "$STAGED/$b" "$SAVE/new/$b" >> "$LOG" 2>&1 || SAVED=0
  done
  if [ "$SAVED" = 0 ] || ! mark "$NOW" upgrade; then
    LOG=/dev/null; rm -rf "$SAVE"; unmark
    refuse "the programs could not be saved in $UP"
  fi

  STAGE=stopped
  stop_service QRDeskServer || { say "QRDeskServer does not stop"; exit 1; }
  no_links || { say "$WHY"; exit 1; }
  save_db "$SAVE" || { say "the database could not be saved"; exit 1; }
  write_info "$SAVE" || { say "the upgrade could not be noted in $SAVE"; exit 1; }

  # From here on it runs to its end, whether or not anybody is still watching.
  # 从这里开始一定执行到底，不管还有没有人看着。
  trap '' HUP INT TERM PIPE
  STAGE=late
  FAILED="" FRESH=1
fi

# ------------------------------------------------- 3. replace, start, 4. check

if [ -z "$FAILED" ]; then
  for b in $PROGRAMS; do
    put "$STAGED" "$ROOT/bin" "$b" || { FAILED="$b cannot be replaced"; break; }
  done
  sync
fi
if [ -z "$FAILED" ]; then
  say "Starting the new version; it has $WAIT s to answer, and is then watched for $STABLE s ..."
  if ! start_service QRDeskServer; then
    FAILED="the service does not start"
  elif ! healthy QRDeskServer "$ANSWERS" 1; then
    FAILED="$WHY"
  fi
fi

# ------------------------------------------------------------------ 5. passed

if [ -z "$FAILED" ]; then
  echo "result=ok" >> "$SAVE/info"
  unmark
  say "UPGRADED to $NEW_VERSION; it runs and answers."
  say "The old programs and database: $SAVE"
  say "To go back later: $(again)"
  CODE=0
  if [ "$RELAY" = 0 ]; then
    relay_note || CODE=3
  else
    say "Restarting the relay ..."
    if ! restart_relay "$RELAY_ANSWERS"; then
      # The server is fine, and its data goes on: only the relay goes back.
      say "THE NEW RELAY DOES NOT WORK: $WHY"
      limited 30 journalctl -u QRDeskRelay -n 80 --no-pager >> "$LOG" 2>&1
      CODE=2
      if put "$SAVE" "$ROOT/bin" QRDeskRelay && restart_relay "$RELAY_ANSWERS"; then
        say "The old relay runs again and answers; QRDeskServer is upgraded."
      else
        say "THE OLD RELAY DOES NOT RUN PROPERLY EITHER: $WHY"
        say "  journalctl -u QRDeskRelay -n 50"
        CODE=3
      fi
    else
      say "The relay is upgraded, runs and answers."
      say "中继已升级并正常应答。"
    fi
  fi
  MAIN_PORT=$(main_port "$ANSWERS") SILENT=0 UNSURE=0
  if ! UDP=$(probe_server); then
    say "The last check of the UDP ports could not be made (ss or QRDesk-utils upgrade probe failed)."
    say "最后一次检查 UDP 端口没有做成（检查工具没有跑成）。"
    # If it answered before, `still_well` below asks for it once more.
    # 升级前就有应答的，后面的 `still_well` 还会再查一次。
    answers_udp "$MAIN_PORT" "$ANSWERS" || UNSURE=1
  elif UDP=$(printf '%s\n' "$UDP" | grep '^udp:'); [ -n "$MAIN_PORT" ] && ! answers_udp "$MAIN_PORT" "$UDP"; then
    SILENT=1
  elif [ -n "$MAIN_PORT" ] && has ":$MAIN_PORT signal\$" "$UDP" && ! has ":$((MAIN_PORT - 1)) signal\$" "$UDP"; then
    say "UDP port $((MAIN_PORT - 1)) (NAT tests) does not answer: clients cannot tell their kind of NAT."
  fi
  # Not the upgrade's doing, so only shown: certificate dates and the like.
  NOTES=$(svc 60 "$ROOT/bin/QRDesk-utils" doctor 2>&1)
  printf '%s\n' "$NOTES" >> "$LOG"
  NOTES=$(printf '%s\n' "$NOTES" | grep -E '^ *WRONG' | head -10)
  [ -z "$NOTES" ] || { say "Worth a look (not because of the upgrade):"; say "$NOTES"; }
  rm -f "$SAVE/new/QRDeskServer" "$SAVE/new/QRDeskRelay"
  prune
  IS="QRDeskServer is upgraded to $NEW_VERSION" FAIR=1
  still_well "$ANSWERS"
  case $? in
    0) # That asked the same port, and later.
       ! answers_udp "$MAIN_PORT" "$ANSWERS" || SILENT=0 ;;
    1) ended "$IS" "服务端已升级" "$CODE"
       say "To go back: $(again)"
       say "要退回旧版本：$(again)"
       exit 3 ;;
    *) UNSURE=1 ;;
  esac
  if [ "$SILENT" = 1 ]; then
    IS="$IS, but port $MAIN_PORT does not answer over UDP, so devices cannot register there (ss -lnup shows who has it)"
    IST="服务端已升级，但端口 $MAIN_PORT 的 UDP 没有应答，设备不能经 UDP 注册（用 ss -lnup 查是谁占用）"
  elif [ "$UNSURE" = 1 ] && ! answers_udp "$MAIN_PORT" "$ANSWERS"; then
    IS="$IS and answered over TCP after its start, but whether port $MAIN_PORT answers over UDP could not be checked; it did not before the upgrade"
    IST="服务端已升级，启动后 TCP 应答正常；但没能检查端口 $MAIN_PORT 的 UDP 有没有应答，升级之前它没有应答"
  elif [ "$UNSURE" = 1 ]; then
    IS="$IS, answered after its start and still runs, but could not be checked once more, because the check itself failed ($SAVE/upgrade.log)"
    IST="服务端已升级，启动后应答正常，现在仍在运行；但检查工具没有跑成，最后一次检查没有做成（见 $SAVE/upgrade.log）"
  else
    IS="$IS and answers" IST="服务端已升级并正常应答" FAIR=0
  fi
  conclude "$CODE" "$FAIR" "$IS" "$IST"
  exit "$CODE"
fi

# ------------------------------------------------------------------ 6. failed

say "THE NEW VERSION DOES NOT WORK: $FAILED"
say "Going back to $OLD_VERSION ..."
limited 30 journalctl -u QRDeskServer -n 80 --no-pager >> "$LOG" 2>&1
mark "$(basename "$SAVE")" rollback
PAIR=$MIRROR WAS=$(read_info "$SAVE" schema) WITH_DB=no KEPT=no
look ""
EXPECT=$SCHEMA
if [ "$DB_STATE" = ok ] && [ "$SCHEMA" = "$WAS" ]; then
  : # the old version's own
elif [ "$DB_STATE" = missing ]; then
  WITH_DB=yes # nothing there to lose
elif [ "$FRESH" = 0 ]; then
  KEPT=yes
  say "The database is NOT put back: it holds what was written since $(basename "$SAVE")."
elif [ "$DB_STATE" != ok ]; then
  # Nothing would run on it, pair or not, and the saved copy is minutes old.
  WITH_DB=yes
elif [ "$PAIR" = yes ]; then
  mirror_note
else
  WITH_DB=yes
fi
[ "$WITH_DB" = no ] || EXPECT=$WAS
go_back "$SAVE" "$WITH_DB" "$BEFORE"
CODE=$?
kept_note() {
  say "To put the database of $(basename "$SAVE") back as well, which loses everything written"
  say "between then and now (it asks first; what it replaces is kept):"
  say "  $(again) --with-database"
}
case $CODE in
  0) echo "result=failed" >> "$SAVE/info"
     unmark
     say "ROLLED BACK: $OLD_VERSION runs again and answers."
     if [ "$WITH_DB" = yes ]; then
       say "What was written while the new version ran is only in the replaced database."
       [ "$PAIR" != yes ] || resync_note
     elif [ "$KEPT" = yes ]; then
       say "It runs on the newer database (version $SCHEMA) and ignores what it does not know."
       kept_note
     fi
     files_are
     rm -f "$SAVE/new/QRDeskServer" "$SAVE/new/QRDeskRelay"
     CODE=2
     relay_note || CODE=3
     codes_note
     prune
     exit "$CODE" ;;
  1) say "THE SERVICE RUNS, BUT GOING BACK IS NOT COMPLETE: $WHY"
     say "Put that right (disk space?), then run: $(again)"
     files_are
     codes_note
     exit 2 ;;
esac
say "THE OLD VERSION DOES NOT RUN PROPERLY EITHER: $WHY"
[ "$KEPT" = no ] || kept_note
say "Put that right (disk space?), then run: $(again)"
files_are
codes_note
exit 3
