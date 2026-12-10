#!/bin/sh
# ============================================================================
#  socat-reforged forwarding engine  (V6)
# ============================================================================
#  Reconciles /etc/config/socat against the running socat workers.
#
#  What changed against V2
#  -----------------------
#  * IPv6 is discovered from the default route device (any WAN type).  The
#    engine no longer refuses to work when there is no IPv6: IPv6 listeners
#    are simply omitted and everything else runs normally.
#  * Config is parsed with ONE `uci show` + ONE awk pass (see
#    /usr/libexec/socat-reforged-gen.awk) into $RUNDIR/desired.  V2 forked
#    ~200 times per 15s cycle just to find out that nothing had changed.
#  * Workers we start carry SOCAT_REFORGED=1 in their environment and are
#    matched by reading /proc/<pid>/environ (zero forks), so we only ever
#    kill our own listeners, never somebody else's socat.
#  * Per-listener stderr is captured in $RUNDIR/err/<sid>-<kind>-<port>.log
#    (named after the rule, not just the port: two rules that share a port
#    must not share one stderr file) and published in $RUNDIR/state, so the
#    UI can say WHY a rule is down.
#
#  The engine log goes to syslog *and* to a size-capped file
#  (/var/log/socat-reforged.log): syslog's ring buffer is small and is wiped
#  on every reboot, so "what happened before it died" would otherwise be gone.
#  The LuCI view reads that file directly (ubus luci.socat-reforged log).
#  A steady state is silent on purpose, so a rate-limited "alive:" line every
#  ~15 min is the log's proof of life.
#  * Firewall sync rate-limits retries, aggregates consecutive ports into
#    ranges, and self-heals if its rules were removed behind our back.
#  * A listener is identified by the fact that it still owns the listening
#    socket (/proc/net state 0A/07), not only by its parent pid: socat `,fork`
#    leaves a per-connection child whose argv is identical, and once the
#    listener dies that child is reparented to init and would otherwise be
#    mistaken for a healthy listener (so the rule was never restarted).
#  * The main loop records why it stopped (signal trap + a last-exit file) and
#    logs an unclean previous run on start, so a silent crash is visible.
#
#  Runtime state (/var/run/socat-reforged, never /tmp):
#     engine.lock/       singleton guard for this loop
#     reconcile.lock/    serialises loop + on-demand reconcile
#     desired            desired listeners: sid TAB kind TAB port TAB key TAB cmd
#     desired.cache      last applied desired set
#     state              per-listener state for the LuCI backend / CLI
#     fw                 firewall ports: proto TAB port TAB src4 TAB src6
#     fw.sig             firewall sync signature (or a retry marker)
#     scheduled          per-rule schedule state: sid TAB on|off
#     pids/<kind>-<port> pid of the running listener
#     err/<kind>-<port>.log  stderr of that listener
#     gen.warn           validation warnings of the last generation
#     pause/<sid>        temporary stop: epoch deadline for that rule
#     paused             snapshot of the active pauses the generator reads
#     ratelog/           rate-limit bookkeeping for log messages
# ============================================================================
LOG_TAG="socat-boot"

# Never depend on the caller's PATH: procd, the ucitrack trigger, a cron job
# and an interactive shell all hand us different ones.  Everything the engine
# needs is resolved once, here, with a plain-name fallback so a missing tool
# degrades instead of exploding.
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
export PATH

find_bin() { command -v "$1" 2>/dev/null || echo "$1"; }

# /proc/<pid>/stat field 22 (starttime) is a stable identity for a process:
# a recycled PID must not be mistaken for the engine loop that used to own it.
# Field 2 (comm) can contain spaces, so drop everything through the last ')'.
proc_starttime() {
	local line rest
	[ -r "/proc/$1/stat" ] || return 1
	read -r line < "/proc/$1/stat" 2>/dev/null || return 1
	rest=${line##*) }
	set -- $rest
	[ -n "${20:-}" ] || return 1
	printf '%s\n' "${20}"
}

write_alive_mark() {
	local st
	st=$(proc_starttime "$$") || return 1
	printf '%s %s\n' "$$" "$st" > "$ALIVE_MARK" 2>/dev/null
}

AWK_BIN=$(find_bin awk)
IP_BIN=$(find_bin ip)
UCI_BIN=$(find_bin uci)
PGREP_BIN=$(find_bin pgrep)
LOGGER_BIN=$(find_bin logger)
DATE_BIN=$(find_bin date)
TAIL_BIN=$(find_bin tail)
NFT_BIN=$(find_bin nft)
FW4_BIN=$(find_bin fw4)
CMP_BIN=$(find_bin cmp)
CP_BIN=$(find_bin cp)
WC_BIN=$(find_bin wc)
SORT_BIN=$(find_bin sort)
TR_BIN=$(find_bin tr)
CUT_BIN=$(find_bin cut)
HEAD_BIN=$(find_bin head)
SED_BIN=$(find_bin sed)
GREP_BIN=$(find_bin grep)
FIND_BIN=$(find_bin find)
MKTEMP_BIN=$(find_bin mktemp)
MD5_BIN=$(find_bin md5sum)

RUNDIR=/var/run/socat-reforged
DESF=$RUNDIR/desired
CACHEF=$RUNDIR/desired.cache
STATEF=$RUNDIR/state
STATEC=$RUNDIR/state.cache
FWF=$RUNDIR/fw
FWSIG=$RUNDIR/fw.sig
SCHEDF=$RUNDIR/scheduled
WARNF=$RUNDIR/gen.warn
PIDDIR=$RUNDIR/pids
ERRDIR=$RUNDIR/err
PAUSEDIR=$RUNDIR/pause
PAUSEF=$RUNDIR/paused
AUTOSTOPDIR=$RUNDIR/autostop      # sid -> "signature<TAB>attempts" (gave up)
AUTOSTOPF=$RUNDIR/autostopped     # snapshot the generator reads
STARTSDIR=$RUNDIR/starts          # per listener: "<starts> <epoch> <fails>"
RATELOG=$RUNDIR/ratelog
TRAFDIR=$RUNDIR/traffic          # r<N>.dat: "epoch bytes" samples per rule
TRAFMAP=$RUNDIR/traffic.map      # r<N> -> section id
TRAFSPEC=$RUNDIR/traffic.spec    # rule set the live table was built from
TRAFOK=$RUNDIR/traffic.ok        # present while the counter table is installed
HB=/var/run/socat-reforged.hb
ALIVE_MARK=$RUNDIR/engine.alive    # present only while our loop is running
STOPPED_MARK=$RUNDIR/stopped       # present after Stop/cleanup: one-shot reconciles must not revive us
REC_LOCKDIR=$RUNDIR/reconcile.lock # serialises every reconcile (loop, one-shots, cleanup)
GPROG=/usr/libexec/socat-reforged-gen.awk
ZONES_AWK=/usr/libexec/socat-reforged-zones.awk
VERF=/usr/libexec/socat-reforged-version
CFG=/etc/config/socat

TAB=$(printf '\t')
MARKER="SOCAT_REFORGED=1"
KA="keepalive,keepidle=60,keepintvl=10,keepcnt=5"

INTERVAL=15          # loop period, seconds
FULL_EVERY=8         # cycles between unconditional full passes (~2 min)
MEM_EVERY=4          # cycles between memory checks (~1 min)
FW_EVERY=8           # cycles between firewall rule-existence checks
V6_EVERY=8           # cycles between IPv6 address refresh (~2 min)
ALIVE_EVERY=60       # cycles between "still alive" log lines (~15 min)
FW_MAX_ZONES=4       # multi-WAN: how many zones get their own accept rule
MEM_WARN=20          # warn below this % of MemTotal
MEM_CRIT=10          # restart socat below this % of MemTotal
MEM_FLOOR_KB=4096    # ... or below this absolute amount, whichever comes first
FW_RETRY=300         # seconds to wait before retrying a failed fw4 reload
NFT_TABLE=socat_reforged  # our own table: fw4 reloads never touch it
TRAFRING=240         # traffic samples kept per rule (1 h at 15 s)
AUTOSTOP_AFTER=${SOCAT_REFORGED_AUTOSTOP:-6}  # failed starts before a rule is parked
case "$AUTOSTOP_AFTER" in ''|*[!0-9]*) AUTOSTOP_AFTER=6 ;; esac

CYCLE=0
MEM_FAILS=0
MEM_LAST_ACTION=-99
IPV6=""
V6DEV=""
WAN_DEV=""
WAN_ZONES=""
SCAN=""               # "pid<TAB>argv-key<TAB>marked" per line, children included
LISTENERS=""         # listeners only
RUN=""               # "pid key pid key ..." (keys never contain spaces)
RUN_KEYS=""
DES_KEYS=""
WORKER_COUNT=0
LIST_COUNT=0
LOOP_PID=""           # this loop's pid (empty while a one-shot runs us)
LISTEN_TCP=""         # " p port ... " sets of ports with a socket in
LISTEN_TCP6=""        #   LISTEN/bound state, per protocol family
LISTEN_UDP=""
LISTEN_UDP6=""
LISTEN_OK=0           # 1 = the socket tables were readable this pass

[ -n "$SOCAT_BIN" ] || SOCAT_BIN=$(find_bin socat)

# ---------------------------------------------------------------- logging ---

# zero-fork "seconds since boot"
uptime_s() {
	local up rest
	up=""
	rest=""
	read -r up rest < /proc/uptime 2>/dev/null
	[ -n "$up" ] || { echo 0; return; }
	echo "${up%%.*}"
}

is_uint() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; return 0; }

# log_rate <key> <min_interval_s> <message...>
log_rate() {
	local key="$1" iv="$2"; shift 2
	local f="$RATELOG/$key" last now
	[ -n "$iv" ] || iv=300
	now=$(uptime_s)
	last=""
	[ -f "$f" ] && read -r last < "$f" 2>/dev/null
	# No rate file yet must log immediately: treating it as "last logged at
	# uptime 0" suppressed every rate-limited line for the first interval
	# after boot (CI caught this: on a freshly booted runner the generator
	# clash warning never reached the log).  Same for unparsable content.
	if is_uint "$last" && [ $((now - last)) -lt "$iv" ]; then
		return 1
	fi
	echo "$now" > "$f" 2>/dev/null
	log "$*"
}

# --------------------------------------------------------------- run state ---

mkrun() {
	mkdir -p "$RUNDIR" "$PIDDIR" "$ERRDIR" "$RATELOG" "$PAUSEDIR" \
		"$AUTOSTOPDIR" "$STARTSDIR" 2>/dev/null
}

# engine's own settings live in the (internal) socat.reforged section
opt() { # opt <name> [default]
	local v
	v=$($UCI_BIN -q get "socat.reforged.$1" 2>/dev/null)
	if [ -n "$v" ]; then echo "$v"; else echo "${2:-}"; fi
}

debug_on() { [ "$(opt debug 0)" = "1" ]; }

# ------------------------------------------------------------ engine log ----
# logger(1) only reaches syslog: a small ring buffer that is wiped on every
# reboot, so the history before a crash is often already gone.  Every line is
# therefore also appended to a file that survives reboots, capped at
# $LOG_MAX_KB (only the newest half is kept), and that is what the LuCI view
# shows.  /var/log is tmpfs on OpenWrt, so this costs RAM, never flash.
LOGF=/var/log/socat-reforged.log
LOG_MAX_KB=64
# /var/log is tmpfs on OpenWrt and logd normally creates it; on a minimal or
# logd-less system it may be missing, and then every log write would print
# "can't create ...: nonexistent directory" to stderr instead of logging.
mkdir -p "${LOGF%/*}" 2>/dev/null || true

log() {
	if [ -n "$LOGF" ]; then
		printf '%s %s\n' "$($DATE_BIN '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$1" \
			>> "$LOGF" 2>/dev/null || true
	fi
	"$LOGGER_BIN" -t "$LOG_TAG" "$1" 2>/dev/null || true
}

# Keep the file at or below the cap.  Called once per engine cycle: a burst
# inside one cycle is orders of magnitude below 64 KiB, so checking more often
# would only cost forks.
log_rotate() {
	[ -n "$LOGF" ] || return 0
	[ -f "$LOGF" ] || return 0
	local size keep
	size=$($WC_BIN -c < "$LOGF" 2>/dev/null)
	is_uint "$size" || return 0
	[ "$size" -gt $((LOG_MAX_KB * 1024)) ] || return 0
	keep=$((LOG_MAX_KB * 1024 / 2))
	if $TAIL_BIN -c "$keep" "$LOGF" > "$LOGF.tmp" 2>/dev/null; then
		mv -f "$LOGF.tmp" "$LOGF" 2>/dev/null
	fi
	rm -f "$LOGF.tmp" 2>/dev/null
	return 0
}

# Version of the *installed* build, stamped by install.sh / the package
# postinst into /usr/libexec/socat-reforged-version.  Read fork-free; a missing
# file (hand-copied engine) must not stop anything.
read_version() {
	local k v
	PKG_VERSION="devel"
	BUILD="devel"
	BUILT=""
	if [ -f "$VERF" ]; then
		while IFS='=' read -r k v; do
			case "$k" in
				PKG_VERSION) PKG_VERSION="$v" ;;
				BUILD)        BUILD="$v" ;;
				BUILT)        BUILT="$v" ;;
			esac
		done < "$VERF"
	fi
}

# Publish it where the LuCI backend and `socat-boot.sh status` can see it.
write_version_file() {
	echo "PKG_VERSION=$PKG_VERSION" > "$RUNDIR/version"
	echo "BUILD=$BUILD"          >> "$RUNDIR/version"
	echo "BUILT=$BUILT"          >> "$RUNDIR/version"
}

version_line() {
	printf 'v%s (%s)' "$PKG_VERSION" "$BUILD"
}

# ------------------------------------------------- file helpers --------------

same_file() { # same_file <a> <b> - true when both exist with identical content
	[ -f "$1" ] && [ -f "$2" ] && cmp -s "$1" "$2"
}

copy_file() { cp -f "$1" "$2" 2>/dev/null; }

# Copy via a same-directory temp file + rename, so a reader (the LuCI
# backend) never sees a half-written state file.
atomic_copy() { # <src> <dst>
	local tmp
	[ -f "$1" ] || return 1
	tmp=$($MKTEMP_BIN "${2}.tmp.XXXXXX" 2>/dev/null) || return 1
	if cp -f "$1" "$tmp" 2>/dev/null && mv -f "$tmp" "$2" 2>/dev/null; then
		return 0
	fi
	rm -f "$tmp" 2>/dev/null
	return 1
}

# Sweep leftovers of a previous, killed-mid-write generation: private gen
# dirs and state temps older than two minutes (a live generation never
# reaches that age), plus pid-registry files pointing at dead processes.
sweep_orphans() {
	local f pid
	[ -d "$RUNDIR" ] || return 0
	$FIND_BIN "$RUNDIR" -maxdepth 1 -type d -name 'gen.tmp.*' -mmin +2 \
		-exec rm -rf {} + 2>/dev/null
	$FIND_BIN "$RUNDIR" -maxdepth 1 -type f -name 'state.*' -mmin +2 \
		-exec rm -f {} + 2>/dev/null
	for f in "$PIDDIR"/*; do
		[ -f "$f" ] || continue
		pid=""
		read -r pid < "$f" 2>/dev/null
		[ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null && rm -f "$f" 2>/dev/null
	done
	return 0
}

# Trim oversized per-listener stderr files (a rejected-peer flood is one
# warning per attempt).  Runs on every health check, including the memory
# critical path below, where the pressure is caused by exactly this growth.
trim_err_files() {
	local f
	[ -d "$ERRDIR" ] || return 0
	for f in $($FIND_BIN "$ERRDIR" -type f -size +64k 2>/dev/null); do
		[ -f "$f" ] || continue
		$TAIL_BIN -c 8192 "$f" > "$f.tmp" 2>/dev/null && mv "$f.tmp" "$f" 2>/dev/null
	done
	return 0
}
line_count() { local n=0; [ -f "$1" ] && n=$(wc -l < "$1"); echo "$n"; }

# ------------------------------------------------- desired state generation ---
# A temporary stop ("pause 30 min") is recorded as $PAUSEDIR/<sid> holding an
# epoch deadline.  The generator is told which rules are paused and leaves
# them out completely, so the listener is stopped *and* its WAN port closes.
prune_pauses() {
	local f until now any=0
	[ -d "$PAUSEDIR" ] || return 0
	for f in "$PAUSEDIR"/*; do
		[ -f "$f" ] && { any=1; break; }
	done
	[ "$any" = 1 ] || return 0
	now=$($DATE_BIN +%s 2>/dev/null)
	[ -n "$now" ] || return 0
	for f in "$PAUSEDIR"/*; do
		[ -f "$f" ] || continue
		until=""
		read -r until < "$f" 2>/dev/null
		case "$until" in
			''|*[!0-9]*) rm -f "$f"; continue ;;
		esac
		if [ "$until" -le "$now" ]; then
			rm -f "$f"; log "pause expired: ${f##*/}"
		fi
	done
}

pause_snapshot() {
	: > "$PAUSEF"
	[ -d "$PAUSEDIR" ] || return 0
	local f sid until
	for f in "$PAUSEDIR"/*; do
		[ -f "$f" ] || continue
		sid=${f##*/}
		until=""
		read -r until < "$f" 2>/dev/null
		[ -n "$until" ] && printf '%s\t%s\n' "$sid" "$until" >> "$PAUSEF"
	done
}

# A rule that cannot start is retried every cycle, which fills the log with the
# same error forever and keeps a broken WAN port in the firewall.  After
# AUTOSTOP_AFTER failed starts the rule is parked in $AUTOSTOPDIR with a
# signature of the config that failed; any edit (or Resume) clears it.
autostop_sig() { # autostop_sig <sid>
	local v
	v=$($UCI_BIN -q show "socat.$1" 2>/dev/null | $MD5_BIN 2>/dev/null)
	echo "${v%% *}"
}

reset_starts() { # reset_starts <sid> - forget uptime + failure counters
	local f
	for f in "$STARTSDIR/$1"-*; do
		[ -e "$f" ] && rm -f "$f" 2>/dev/null
	done
}

prune_autostops() {
	local f sid en want have
	[ -d "$AUTOSTOPDIR" ] || return 0
	for f in "$AUTOSTOPDIR"/*; do
		[ -f "$f" ] || continue
		sid=${f##*/}
		en=$($UCI_BIN -q get "socat.$sid.enable" 2>/dev/null)
		# missing enable means enabled: the generator defaults the same way,
		# so treating it as "off" here would unpark a broken rule every pass
		[ -z "$en" ] && en=1
		if [ "$en" != "1" ]; then
			rm -f "$f" 2>/dev/null
			continue
		fi
		have=""
		read -r have _ < "$f" 2>/dev/null
		want=$(autostop_sig "$sid")
		if [ -n "$want" ] && [ "$have" = "$want" ]; then
			continue
		fi
		# the user changed the rule (or it disappeared): try again
		rm -f "$f" 2>/dev/null
		reset_starts "$sid"
		log "auto-stop cleared: $sid changed"
	done
}

autostop_snapshot() {
	local f sid have attempts _
	: > "$AUTOSTOPF"
	[ -d "$AUTOSTOPDIR" ] || return 0
	for f in "$AUTOSTOPDIR"/*; do
		[ -f "$f" ] || continue
		sid=${f##*/}
		read -r have attempts < "$f" 2>/dev/null
		[ -n "$attempts" ] || attempts=0
		printf '%s\t%s\n' "$sid" "$attempts" >> "$AUTOSTOPF"
	done
}

# 2 forks (`uci show` + awk) and no more.  $RUNDIR/fw gets the WAN ports.
gen_desired() {
	if [ ! -f "$GPROG" ]; then
		log_rate "nogen" 3600 "ERROR: generator $GPROG is missing"
		return 1
	fi
	# Never let a missing tool look like "the user disabled everything":
	# an empty desired set would make reconcile stop every worker we own.
	if [ ! -x "$AWK_BIN" ] || [ ! -x "$UCI_BIN" ]; then
		log_rate "notools" 3600 "ERROR: awk ($AWK_BIN) or uci ($UCI_BIN) missing; not reconciling"
		return 1
	fi
	# Generate into a private directory and publish only when both `uci show`
	# and awk succeeded.  Truncating the live files first means a corrupt
	# config (or an awk crash) looks like "the user disabled everything" and
	# reconcile stops every worker.
	local tmpd rc
	# Unique directory: `restart-rule` and `status` call us outside the
	# reconcile lock, so a fixed name lets them delete each other's work.
	tmpd=$($MKTEMP_BIN -d "$RUNDIR/gen.tmp.XXXXXX" 2>/dev/null) || return 1
	: > "$tmpd/warn"
	: > "$tmpd/desired"
	: > "$tmpd/fw"
	: > "$tmpd/scheduled"
	prune_pauses
	pause_snapshot
	prune_autostops
	autostop_snapshot
	# One `date` for the whole pass: the per-rule schedules are evaluated in
	# local time here, so the generator needs no clock of its own.  Missing
	# output leaves both empty; a scheduled rule is then skipped (fail-closed)
	# instead of running outside its window.
	SCHED_DOW=""
	SCHED_HM=""
	set -- $($DATE_BIN '+%u %H:%M' 2>/dev/null)
	SCHED_DOW="${1:-}"
	SCHED_HM="${2:-}"
	if ! $UCI_BIN show socat > "$tmpd/uci" 2>/dev/null; then
		rm -rf "$tmpd"
		log_rate "ucifail" 3600 "ERROR: uci show socat failed; keeping the previous desired set"
		return 1
	fi
	"$AWK_BIN" -v ipv6="$IPV6" -v socat="$SOCAT_BIN" \
		-v desf="$tmpd/desired" -v warnf="$tmpd/warn" -v fwf="$tmpd/fw" -v pausef="$PAUSEF" \
		-v schedf="$tmpd/scheduled" -v dow="$SCHED_DOW" -v hm="$SCHED_HM" \
		-v stopf="$AUTOSTOPF" -f "$GPROG" < "$tmpd/uci"
	rc=$?
	if [ "$rc" -ne 0 ]; then
		rm -rf "$tmpd"
		log_rate "genfail" 3600 "ERROR: generator failed (exit $rc); keeping the previous desired set"
		return 1
	fi
	mv -f "$tmpd/desired" "$DESF" 2>/dev/null || { rm -rf "$tmpd"; return 1; }
	mv -f "$tmpd/fw" "$FWF" 2>/dev/null
	mv -f "$tmpd/scheduled" "$SCHEDF" 2>/dev/null
	mv -f "$tmpd/warn" "$WARNF" 2>/dev/null
	rm -rf "$tmpd"
	return 0
}

# Rate-limited per section, so one broken rule cannot spam the log.
flush_warnings() {
	local sec msg key
	[ -s "$WARNF" ] || return 0
	while IFS="$TAB" read -r sec msg; do
		[ -n "$sec" ] || continue
		key="gen-$(printf '%s' "$sec" | tr -c 'A-Za-z0-9_.-' '_')"
		log_rate "$key" 900 "WARN [$sec] $msg"
	done < "$WARNF"
	: > "$WARNF"
}

# ----------------------------------------------------------------- sockets ---
# Ports that currently have a listening (0A) TCP or bound (07) UDP socket,
# straight out of /proc/net, kept per protocol family.  This is what tells a
# real listener apart from an orphaned per-connection child.  Matching by
# family matters: a tcp6 listener on the same port must not make an orphaned
# *v4* child look alive.
_listen_ports() { # _listen_ports <state> <file...>
	local st="$1"; shift
	"$AWK_BIN" -v st="$st" '
		function h2d(s,  i,c,n,hex){ hex="0123456789ABCDEF"; n=0; s=toupper(s)
			for (i=1;i<=length(s);i++){ c=substr(s,i,1); n=n*16+index(hex,c)-1 } return n }
		FNR>1 && $4==st { split($2,a,":"); printf " %d", h2d(a[2]) }
	' "$@" 2>/dev/null
}

collect_listen_ports() {
	[ -r /proc/net/tcp ] || return 1
	LISTEN_TCP=" $(_listen_ports 0A /proc/net/tcp) "
	LISTEN_TCP6=" $(_listen_ports 0A /proc/net/tcp6) "
	LISTEN_UDP=" $(_listen_ports 07 /proc/net/udp) "
	LISTEN_UDP6=" $(_listen_ports 07 /proc/net/udp6) "
	return 0
}

port_in_listen() { # port_in_listen <fam> <port>
	case "$1" in
		tcp)  case "$LISTEN_TCP"  in *" $2 "*) return 0 ;; esac ;;
		tcp6) case "$LISTEN_TCP6" in *" $2 "*) return 0 ;; esac ;;
		udp)  case "$LISTEN_UDP"  in *" $2 "*) return 0 ;; esac ;;
		udp6) case "$LISTEN_UDP6" in *" $2 "*) return 0 ;; esac ;;
	esac
	return 1
}

# Which kind of listener is this argv key?  Sets $FAM to tcp/tcp6/udp/udp6.
key_kind() {
	case "$1" in
		*OPENSSL-LISTEN*) FAM=tcp ;;    # an OpenSSL listener is still a TCP socket
		*TCP6-LISTEN*) FAM=tcp6 ;;
		*TCP-LISTEN*)  FAM=tcp ;;
		*UDP6-LISTEN*) FAM=udp6 ;;
		*UDP-LISTEN*)  FAM=udp ;;
		*UDP4-RECVFROM*) FAM=udp ;;
		*UDP-RECVFROM*)  FAM=udp ;;
		*)             FAM=""; return 1 ;;
	esac
	return 0
}

# The listen port encoded in a worker's argv key ("socat TCP-LISTEN:44550,..."
# with the spaces removed -> the digits after "LISTEN:" / "RECVFROM:").
# Sets $KEY_PORT.
key_port() {
	local x
	KEY_PORT=""
	x=${1#*LISTEN:}
	[ "$x" != "$1" ] || x=${1#*RECVFROM:}
	[ "$x" != "$1" ] || return 1
	KEY_PORT=${x%%,*}
	is_uint "$KEY_PORT" || { KEY_PORT=""; return 1; }
	return 0
}

# The socket path of a unix listener key ("...UNIX-LISTEN:/var/run/x.sock,fork").
# Sets $KEY_PATH.  Checked before key_port(): "UNIX-LISTEN:" also contains
# "LISTEN:", so the port parser would otherwise read the path as a port.
key_unix_path() {
	local x
	KEY_PATH=""
	x=${1#*UNIX-LISTEN:}
	[ "$x" != "$1" ] || return 1
	KEY_PATH=${x%%,*}
	[ -n "$KEY_PATH" ] || return 1
	return 0
}

# Is <path> a listening (state 01) unix socket right now?  /proc/net/unix lists
# every unix socket with its state and path, so this costs no fork and — unlike
# a plain "does the file exist" test — it survives a stale socket file left
# behind by a crashed listener.
unix_in_listen() {
	local path="$1" line
	[ -r /proc/net/unix ] || return 1
	while IFS= read -r line; do
		set -- $line
		[ "$6" = "01" ] || continue
		[ "$8" = "$path" ] && return 0
	done < /proc/net/unix
	return 1
}

# ---------------------------------------------------------- worker discovery ---
# Fill $SCAN ("pid<TAB>argv-key<TAB>marked" per line) for every socat worker.  /proc/<pid>/environ is NUL separated and busybox ash `read`
# concatenates those fields, so the marker test costs no fork.
scan_workers() {
	local p env cmd m
	SCAN=""
	WORKER_COUNT=0
	for p in $($PGREP_BIN socat 2>/dev/null); do
		[ -r "/proc/$p/environ" ] || continue
		# /proc files have no trailing newline, so `read` exits non-zero while
		# still filling the variable: test the value, never the exit status.
		env=""
		cmd=""
		read -r env < "/proc/$p/environ" 2>/dev/null
		[ -n "$env" ] || continue
		m=0
		case "$env" in *"$MARKER"*) m=1 ;; esac
		read -r cmd < "/proc/$p/cmdline" 2>/dev/null
		[ -n "$cmd" ] || continue
		case "$cmd" in
			*TCP-LISTEN*|*UDP-LISTEN*|*TCP6-LISTEN*|*UDP6-LISTEN*|*UDP-RECVFROM*|*UDP4-RECVFROM*|*UNIX-LISTEN*|*OPENSSL-LISTEN*) ;;
			*) continue ;;
		esac
		SCAN="$SCAN$p$TAB$cmd$TAB$m
"
		WORKER_COUNT=$((WORKER_COUNT + 1))
	done
}

# A forked per-connection child shares the listener's argv; a listener is a
# worker whose parent is not itself one of our workers.
# Sets $LISTENERS ("pid<TAB>key<TAB>marked" lines), $RUN ("pid key m ..."),
# $RUN_KEYS (" key key ...") and $LIST_COUNT.
# Unmarked workers are only observed, never adopted: the reconcile replaces them
# with a marked one (so Stop/Restart can always clean up after ourselves) but
# never touches socat processes that are not doing one of our jobs.
listener_pids() {
	local pid key m st rest ppid q keep
	RUN=""
	RUN_KEYS=""
	LISTENERS=""
	LIST_COUNT=0
	ALLPIDS=""
	LISTEN_OK=0
	collect_listen_ports && LISTEN_OK=1
	while IFS="$TAB" read -r pid key m; do
		[ -n "$pid" ] || continue
		ALLPIDS="$ALLPIDS $pid"
	done <<EOF
$SCAN
EOF
	while IFS="$TAB" read -r pid key m; do
		[ -n "$pid" ] || continue
		keep=1
		st=""
		read -r st < "/proc/$pid/stat" 2>/dev/null
		[ -n "$st" ] || continue
		rest=${st##*) }
		set -- $rest
		ppid=$2
		for q in $ALLPIDS; do
			[ "$q" = "$ppid" ] && { keep=0; break; }
		done
		[ "$keep" = "1" ] || continue
		# An orphaned per-connection child is reparented to init (ppid 1) and
		# keeps the listener's argv, so the ppid test cannot see it.  A real
		# listener still owns the listening socket; require its port to be in
		# LISTEN state.  If the tables were unreadable we keep the old guess.
		if [ "$LISTEN_OK" = "1" ]; then
			case "$key" in
			*UNIX-LISTEN:*)
				# no port table for unix sockets: require the socket to be
				# in LISTEN state (a stale file is not enough)
				key_unix_path "$key" || continue
				unix_in_listen "$KEY_PATH" || continue
				;;
			*)
				key_kind "$key" || continue
				key_port "$key" || continue
				port_in_listen "$FAM" "$KEY_PORT" || continue
				;;
			esac
		fi
		LISTENERS="$LISTENERS$pid$TAB$key$TAB$m
"
		RUN="$RUN$pid $key $m "
		RUN_KEYS="$RUN_KEYS $key"
		LIST_COUNT=$((LIST_COUNT + 1))
	done <<EOF
$SCAN
EOF
}

# Is this argv key currently running as one of our marked listeners?
# Sets $RUN_PID (empty when not running); no fork, no fragile re-tokenising.
proc_marked() { # proc_marked <pid> - true only for a worker we started
	$GREP_BIN -aq "$MARKER" "/proc/$1/environ" 2>/dev/null
}

find_pid() { # find_pid <key>
	local want="$1" p k m
	RUN_PID=""
	while IFS="$TAB" read -r p k m; do
		[ "$m" = "1" ] || continue
		[ "$k" = "$want" ] || continue
		RUN_PID="$p"
		return 0
	done <<EOF
$LISTENERS
EOF
	return 1
}

# The pid we treat as the live listener for one desired entry.  Prefer the
# scan (a process that still owns its own listening socket) and fall back to
# the pid recorded when we started it: that closes the tiny race right after a
# spawn, when the fresh worker is not in the LISTEN table yet.
# The registry/err files are keyed by (sid, kind, port): two rules may share
# a listen port, and they must not overwrite each other's bookkeeping.
# Sets $LL_PID.
live_listener_pid() { # live_listener_pid <sid> <kind> <port> <key>
	local reg rc f="$PIDDIR/$1-$2-$3" want="$4"
	LL_PID=""
	find_pid "$want" && { LL_PID="$RUN_PID"; return 0; }
	reg=""
	[ -f "$f" ] && read -r reg < "$f" 2>/dev/null
	[ -n "$reg" ] || return 1
	kill -0 "$reg" 2>/dev/null || return 1
	proc_marked "$reg" || return 1
	rc=""
	read -r rc < "/proc/$reg/cmdline" 2>/dev/null
	case "$rc" in *"$want"*) LL_PID="$reg"; return 0 ;; esac
	return 1
}

desired_keys() { # $DESF -> $DES_KEYS (" key key ... " -- note the trailing space)
	local sid kind port key cmd
	DES_KEYS=""
	while IFS="$TAB" read -r sid kind port key cmd; do
		[ -n "$key" ] || continue
		DES_KEYS="$DES_KEYS$key "
	done < "$DESF"
	DES_KEYS=" $DES_KEYS"
}

kill_workers() { # stop every worker of ours (TERM, then KILL)
	local p
	scan_workers
	for p in $(printf '%s\n' "$SCAN" | cut -f1,3 | awk -F'\t' '$2==1{print $1}'); do
		kill "$p" 2>/dev/null
	done
	sleep 1
	scan_workers
	for p in $(printf '%s\n' "$SCAN" | cut -f1,3 | awk -F'\t' '$2==1{print $1}'); do
		kill -9 "$p" 2>/dev/null
	done
}

# TERM a worker and, first, every child it forked.  socat `,fork` children
# share the listener's argv and keep forwarding an established connection
# after the listener dies (reparented to init), so killing only the listener
# pid leaves a deleted/edited rule forwarding to the old target indefinitely.
kill_subtree() { # <pid>
	local p
	for p in $($PGREP_BIN -P "$1" 2>/dev/null); do
		kill_subtree "$p"
	done
	kill "$1" 2>/dev/null
}

# TERM every *marked* worker carrying argv key $1 (listener, its fork
# children and orphans already reparented to init, which still appear in
# $SCAN with the same key).  Sets $KILLED_N.  Workers are only ever killed
# when marked (started by us); an unmarked socat is never touched.
kill_key_workers() { # <key>
	local p k m
	KILLED_N=0
	scan_workers
	while IFS="$TAB" read -r p k m; do
		[ "$m" = "1" ] || continue
		[ "$k" = "$1" ] || continue
		kill_subtree "$p"
		KILLED_N=$((KILLED_N + 1))
	done <<EOF
$SCAN
EOF
	return 0
}

# ------------------------------------------------------------- reconcile ----
# The lock directory holds "pid starttime" in its pid file and is identified
# by (pid, starttime, inode).  Clearing a stale lock re-verifies that exact
# identity right before removal, so two waiters that both noticed the old
# holder die cannot delete a fresh lock and end up reconciling in parallel.
# A recycled pid whose starttime differs from the record is stale, never a
# reason to wait forever.

REC_LOCK_HELD=0
REC_LOCK_DEPTH=0

lock_identity() { # <dir> -> "<pid> <starttime> <inode>" (pid may be empty)
	local d="$1" pid st ino
	pid=""; st=""; ino=""
	[ -d "$d" ] || return 1
	[ -f "$d/pid" ] && read -r pid st < "$d/pid" 2>/dev/null
	set -- $(ls -id "$d" 2>/dev/null)
	ino="${1:-}"
	printf '%s %s %s\n' "$pid" "$st" "$ino"
}

lock_stale() { # <dir> -> 0 when the recorded holder is provably gone/recycled
	local d="$1" pid st cur cmd
	[ -d "$d" ] || return 0
	pid=""; st=""
	[ -f "$d/pid" ] && read -r pid st < "$d/pid" 2>/dev/null
	[ -n "$pid" ] || return 1
	kill -0 "$pid" 2>/dev/null || return 0
	if [ -n "$st" ]; then
		cur=$(proc_starttime "$pid" 2>/dev/null) || return 0
		[ "$cur" = "$st" ] || return 0
	else
		# legacy pid-only record: fall back to the cmdline identity
		cmd=""
		read -r cmd < "/proc/$pid/cmdline" 2>/dev/null
		case "$cmd" in *socat-boot.sh*) ;; *) return 0 ;; esac
	fi
	return 1
}

lock_clear_if_same() { # <dir> <identity from lock_identity>
	local now
	now=$(lock_identity "$1") || return 1
	[ "$now" = "$2" ] || return 1
	rm -rf "$1" 2>/dev/null
}

acquire_reconcile_lock() {
	local i=0 ident ident2
	if [ "$REC_LOCK_HELD" = "1" ]; then
		REC_LOCK_DEPTH=$((REC_LOCK_DEPTH + 1))
		return 0
	fi
	mkrun
	while ! mkdir "$REC_LOCKDIR" 2>/dev/null; do
		i=$((i + 1))
		if lock_stale "$REC_LOCKDIR"; then
			ident=$(lock_identity "$REC_LOCKDIR")
			if lock_clear_if_same "$REC_LOCKDIR" "$ident"; then
				log "reconcile: clearing stale lock"
				continue
			fi
		elif [ "$i" -ge 3 ]; then
			# No pid yet: the holder sits between mkdir and writing its pid.
			# Only clear when the directory is unchanged across a second
			# look, so a just-created lock is never deleted from under its
			# owner.
			ident=$(lock_identity "$REC_LOCKDIR")
			case "$ident" in
			" "*)
				sleep 2
				ident2=$(lock_identity "$REC_LOCKDIR" 2>/dev/null)
				if [ "$ident2" = "$ident" ] && lock_clear_if_same "$REC_LOCKDIR" "$ident"; then
					continue
				fi
				;;
			esac
		fi
		[ "$i" -ge 20 ] && { log "reconcile busy, skip"; return 1; }
		sleep 1
	done
	printf '%s %s\n' "$$" "$(proc_starttime "$$" 2>/dev/null)" > "$REC_LOCKDIR/pid" 2>/dev/null
	REC_LOCK_HELD=1
	REC_LOCK_DEPTH=1
	return 0
}

release_reconcile_lock() {
	local pid
	[ "$REC_LOCK_HELD" = "1" ] || return 0
	REC_LOCK_DEPTH=$((REC_LOCK_DEPTH - 1))
	[ "$REC_LOCK_DEPTH" -gt 0 ] && return 0
	REC_LOCK_HELD=0
	pid=""
	[ -f "$REC_LOCKDIR/pid" ] && read -r pid _ < "$REC_LOCKDIR/pid" 2>/dev/null
	[ "$pid" = "$$" ] && rm -rf "$REC_LOCKDIR" 2>/dev/null
	return 0
}

reconcile() {
	acquire_reconcile_lock || return 0
	if [ -f "$STOPPED_MARK" ]; then
		# Stop/cleanup won the lock first: a pass that was queued behind
		# cleanup must not resurrect workers or firewall rules.
		log_rate "stopped" 600 "engine stopped; not reconciling (start the service to resume)"
		release_reconcile_lock
		return 0
	fi
	reconcile_pass
	release_reconcile_lock
	return 0
}

# Cheap liveness test: every registered listener must still be alive *and*
# still be our worker (a reused pid must not pass for a listener).
all_listeners_alive() {
	local sid kind port key cmd p c
	while IFS="$TAB" read -r sid kind port key cmd; do
		[ -n "$sid" ] || continue
		p=""
		[ -f "$PIDDIR/$sid-$kind-$port" ] && read -r p < "$PIDDIR/$sid-$kind-$port" 2>/dev/null
		if [ -z "$p" ] || ! kill -0 "$p" 2>/dev/null; then
			return 1
		fi
		proc_marked "$p" || return 1
		c=""
		read -r c < "/proc/$p/cmdline" 2>/dev/null
		case "$c" in *"$key"*) ;; *) return 1 ;; esac
	done < "$DESF"
	return 0
}

reconcile_pass() {
	local line sid kind port key cmd pid errf e reg rc seen dups sf sc se sfail _x
	local spawned=0 killed=0 remarked=0 kill_it NOW dupdone sight rest

	[ -f "$CFG" ] || { log_rate "nocfg" 3600 "WARN: $CFG missing, nothing to reconcile"; return 0; }
	[ -x "$SOCAT_BIN" ] || { log_rate "nosocat" 3600 "WARN: $SOCAT_BIN missing, cannot start forwards"; return 0; }

	gen_desired || return 0
	flush_warnings
	desired_keys

	# ---- fast path: nothing changed and everything is still running -------
	if same_file "$DESF" "$CACHEF" && [ $((CYCLE % FULL_EVERY)) -ne 0 ] && all_listeners_alive; then
		atomic_copy "$STATEC" "$STATEF"
		sync_firewall
		return 0
	fi

	# ---- full pass --------------------------------------------------------
	scan_workers
	listener_pids

	# Stop listeners that are no longer wanted (only ever our own), plus the
	# unmarked leftovers of an older engine version, which we then replace
	# with a properly marked worker.
	while IFS="$TAB" read -r pid key m; do
		[ -n "$pid" ] || continue
		case "$DES_KEYS" in
			*" $key "*)
				# An identical argv is NOT proof of ownership.  A user's own
				# socat may match byte for byte; never kill it.  Let our own
				# worker fail to bind and report the real error instead.
				[ "$m" != "1" ] && log_rate "unmarked" 3600 \
					"WARN: an unmarked socat holds one of our listen keys; leaving it alone"
				;;
		esac
	done <<EOF
$LISTENERS
EOF
	# Stop unwanted keys over the full worker scan (not just listeners):
	# fork children and orphans of a removed rule carry its key and must
	# die with it, or they keep forwarding to the old target.
	dupdone=""
	while IFS="$TAB" read -r pid key m; do
		[ "$m" = "1" ] || continue
		case "$DES_KEYS" in *" $key "*) continue ;; esac
		case "$dupdone" in *"|$key|"*) continue ;; esac
		dupdone="$dupdone|$key|"
		kill_key_workers "$key"
		killed=$((killed + KILLED_N))
	done <<EOF
$SCAN
EOF
	[ "$killed" -gt 0 ] && sleep 1

	# Duplicates: several of our listeners can carry the same argv key.  TCP
	# would refuse the second bind, but UDP honours SO_REUSEADDR and happily
	# binds twice, so duplicates can pile up silently over time.  If a desired
	# key has more than one listener, drop *all* of them and let the spawn loop
	# below start exactly one fresh one.
	seen=""
	dups=""
	while IFS="$TAB" read -r pid key m; do
		[ -n "$pid" ] || continue
		[ "$m" = "1" ] || continue
		case "$DES_KEYS" in *" $key "*) ;; *) continue ;; esac
		case "$seen" in
			*"|$key|"*) dups="$dups|$key|" ;;
			*)          seen="$seen|$key|" ;;
		esac
	done <<EOF
$LISTENERS
EOF
	if [ -n "$dups" ]; then
		dupdone=""
		while IFS="$TAB" read -r pid key m; do
			[ -n "$pid" ] || continue
			[ "$m" = "1" ] || continue
			case "$dups" in *"|$key|"*) ;; *) continue ;; esac
			case "$dupdone" in *"|$key|"*) continue ;; esac
			dupdone="$dupdone|$key|"
			kill_key_workers "$key"
			killed=$((killed + KILLED_N))
		done <<EOF
$LISTENERS
EOF
		log "reconcile: duplicate listeners for$dups removed; respawning one each"
		sleep 1
		# the scan above is stale now; the spawn loop below needs fresh data
		scan_workers
		listener_pids
	fi

	# start what is missing (and refresh stale pid bookkeeping)
	NOW=$($DATE_BIN +%s 2>/dev/null)
	case "$NOW" in ''|*[!0-9]*) NOW=0 ;; esac
	while IFS="$TAB" read -r sid kind port key cmd; do
		[ -n "$sid" ] || continue
		sf="$STARTSDIR/$sid-$kind-$port"
		live_listener_pid "$sid" "$kind" "$port" "$key"
		pid="$LL_PID"
		if [ -n "$pid" ]; then
			# keep the registry honest: a reused port must not keep a dead pid
			echo "$pid" > "$PIDDIR/$sid-$kind-$port"
			# A healthy listener gets its consecutive-failure counter reset
			# only after it was seen alive at two consecutive passes: a
			# listener that flaps (alive once, dead by the next pass) must
			# keep counting towards auto-stop instead of resetting forever.
			sc=0; se=0; sfail=0; sight=0; rest=""
			[ -f "$sf" ] && read -r sc se sfail rest < "$sf" 2>/dev/null
			set -- $rest
			sight="${2:-0}"
			case "$sc" in ''|*[!0-9]*) sc=1 ;; esac
			case "$se" in ''|*[!0-9]*) se=$NOW ;; esac
			case "$sfail" in ''|*[!0-9]*) sfail=0 ;; esac
			case "$sight" in ''|*[!0-9]*) sight=0 ;; esac
			sight=$((sight + 1))
			if [ "$sfail" != "0" ] && [ "$sight" -ge 2 ]; then sfail=0; fi
			echo "$sc $se $sfail $sid $sight" > "$sf"
			continue
		fi
		errf="$ERRDIR/$sid-$kind-$port.log"
		: > "$errf" 2>/dev/null
		# A listen socket is removed and created by root.  Only ever touch a
		# socket here: with an arbitrary path a rule could make root delete
		# /etc/shadow (the generator also restricts the path, this is the
		# second line of defence).
		case "$cmd" in
		*"UNIX-LISTEN:"*)
			sp=${cmd#*UNIX-LISTEN:}
			sp=${sp%%,*}
			if [ -e "$sp" ] && [ ! -S "$sp" ]; then
				log "WARN: $sid: refusing to replace non-socket $sp"
				printf 'refusing to replace non-socket path\n' > "$errf"
				continue
			fi
			# A socket with a live listener that is not ours (it would
			# have been found as a live listener above) must not be
			# unlinked and replaced underneath its owner.
			if [ -S "$sp" ] && unix_in_listen "$sp"; then
				log "WARN: $sid: $sp is already a listening socket of another process; refusing to replace it"
				printf 'path already in use by a listening socket\n' > "$errf"
				continue
			fi
			[ -S "$sp" ] && rm -f "$sp"
			;;
		esac
		# the assignment must be literal: $MARKER would expand to a command
		SOCAT_REFORGED=1 $cmd >/dev/null 2>"$errf" &
		echo $! > "$PIDDIR/$sid-$kind-$port"
		spawned=$((spawned + 1))
		# uptime + consecutive failures, per listener.  `read a b c` puts the
		# rest of the line into c, so the section id needs its own field.
		sc=0; se=0; sfail=0
		[ -f "$sf" ] && read -r sc se sfail _x < "$sf" 2>/dev/null
		case "$sc" in ''|*[!0-9]*) sc=0 ;; esac
		case "$sfail" in ''|*[!0-9]*) sfail=0 ;; esac
		sc=$((sc + 1))
		sfail=$((sfail + 1))
		echo "$sc $NOW $sfail $sid 0" > "$sf" 2>/dev/null
		if [ "$sfail" -ge "$AUTOSTOP_AFTER" ]; then
			printf '%s\t%s\n' "$(autostop_sig "$sid")" "$sfail" > "$AUTOSTOPDIR/$sid" 2>/dev/null
			reset_starts "$sid"
			log "auto-stop: $sid failed to start $sfail time(s); parked until edited or resumed"
		fi
	done < "$DESF"

	atomic_copy "$DESF" "$CACHEF"
	publish_state
	sync_firewall

	if [ "$killed" -gt 0 ] || [ "$spawned" -gt 0 ]; then
		log "reconcile: started=$spawned stopped=$killed listeners=$(line_count "$DESF") (ipv6=${IPV6:-none})"
	fi
	return 0
}

# Per-listener state for the backend / CLI.
#   line 1 : engine <loop_pid> <uptime> <listeners>
#   rest   : <sid> <kind> <port> <pid|-> <error|->
publish_state() {
	local sid kind port key cmd pid e up rest lp sc se sfail _x sight stmp
	stmp=$($MKTEMP_BIN "$RUNDIR/state.XXXXXX" 2>/dev/null) || return 1
	scan_workers
	listener_pids
	up=""
	rest=""
	read -r up rest < /proc/uptime 2>/dev/null
	up=${up%%.*}
	# report the real engine loop, not the one-shot process that may be running us
	lp=$($PGREP_BIN -f '^(/bin/)?sh /etc/socat-boot.sh$' 2>/dev/null | head -1)
	[ -n "$lp" ] || lp=$$
	{
		echo "engine $lp $up $LIST_COUNT $PKG_VERSION $BUILD $BUILT"
		while IFS="$TAB" read -r sid kind port key cmd; do
			[ -n "$sid" ] || continue
			live_listener_pid "$sid" "$kind" "$port" "$key"
			pid="$LL_PID"
			# A listener that runs is no longer failing.  The fast path skips
			# the spawn loop, so this is where a recovered counter is cleared.
			if [ -n "$pid" ] && [ -f "$STARTSDIR/$sid-$kind-$port" ]; then
				sc=0; se=0; sfail=0; sight=0; _x=""
				read -r sc se sfail _x < "$STARTSDIR/$sid-$kind-$port" 2>/dev/null
				set -- $_x
				sight="${2:-0}"
				case "$sight" in ''|*[!0-9]*) sight=0 ;; esac
				# same two-consecutive-sightings rule as the spawn loop
				if [ "$sfail" != "0" ] && [ "$sight" -ge 2 ]; then
					echo "$sc $se 0 $sid $sight" > "$STARTSDIR/$sid-$kind-$port"
				fi
			fi
			e="-"
			# only report a reason when the listener really is not running:
			# the err file is per rule+kind+port and could hold a previous
			# attempt's message for a healthy listener
			if [ -z "$pid" ]; then
				pid="-"
				[ -s "$ERRDIR/$sid-$kind-$port.log" ] && read -r e < "$ERRDIR/$sid-$kind-$port.log" 2>/dev/null
				[ -n "$e" ] || e="-"
			fi
			echo "$sid $kind $port $pid $e"
		done < "$DESF"
	} > "$stmp"
	# atomic replace: the LuCI backend reads this file while the loop writes it
	if mv -f "$stmp" "$STATEF" 2>/dev/null; then
		atomic_copy "$STATEF" "$STATEC"
	else
		rm -f "$stmp"
	fi
}

# ----------------------------------------------------------------- traffic ---

# Per-rule byte counters.  They live in a table of our own (fw4 only manages
# "inet fw4", so a firewall reload does not reset them) and the chain carries
# nothing but `counter` statements -- no verdict -- so even a stale table
# cannot drop or redirect traffic.
traffic_spec() {  # $DESF -> "proto TAB sid TAB port,port,..."
	[ -f "$DESF" ] || return 0
	$AWK_BIN -F "$TAB" '
		$2 == "tcp" || $2 == "tcp6" || $2 == "ssltcp" { p = "tcp" }
		$2 == "udp" || $2 == "udp6"                  { p = "udp" }
		$2 == "unix" || $3 == "-" || p == ""         { next }
		{
			k = p "|" $1
			if (!(k in seen)) { seen[k] = 1; order[++n] = k }
			if (index(" " ports[k] " ", " " $3 " ") == 0)
				ports[k] = ports[k] " " $3
		}
		END {
			for (i = 1; i <= n; i++) {
				split(order[i], a, "|")
				print a[1] "\t" a[2] "\t" substr(ports[order[i]], 2)
			}
		}' "$DESF" 2>/dev/null
}

sync_traffic() {
	[ -x "$NFT_BIN" ] || return 0
	local want="$RUNDIR/traffic.want" script="$RUNDIR/traffic.nft" proto sid ports i=0
	traffic_spec > "$want" 2>/dev/null || return 0
	# unchanged rule set: leave the table alone so the counters keep running
	if [ -f "$TRAFOK" ] && same_file "$want" "$TRAFSPEC"; then
		rm -f "$want"
		return 0
	fi
	{
		echo "table inet $NFT_TABLE"
		echo "delete table inet $NFT_TABLE"
		echo "table inet $NFT_TABLE {"
		echo "	chain pre {"
		echo "		type filter hook prerouting priority -150; policy accept;"
		: > "$TRAFMAP"
		while IFS="$TAB" read -r proto sid ports; do
			[ -n "$proto" ] || continue
			i=$((i + 1))
			printf '\t\t%s dport { %s } counter comment "r%d"\n' \
				"$proto" "$(printf '%s' "$ports" | $TR_BIN ' ' ',')" "$i"
			printf 'r%d\t%s\n' "$i" "$sid" >> "$TRAFMAP"
		done < "$want"
		echo "	}"
		echo "}"
	} > "$script"
	if $NFT_BIN -f "$script" 2>/dev/null; then
		mv -f "$want" "$TRAFSPEC" 2>/dev/null
		: > "$TRAFOK"
		rm -rf "$TRAFDIR" 2>/dev/null
		mkdir -p "$TRAFDIR" 2>/dev/null
		log "traffic: counters rebuilt ($i rules)"
	else
		rm -f "$TRAFOK" 2>/dev/null
		log_rate "traffic" 3600 "WARN: could not install the traffic counters (nft failed); the Traffic column stays empty"
	fi
	rm -f "$script" 2>/dev/null
}

sample_traffic() {
	[ -f "$TRAFOK" ] || return 0
	local now f key bytes
	now=$($DATE_BIN +%s 2>/dev/null)
	is_uint "$now" || return 0
	mkdir -p "$TRAFDIR" 2>/dev/null
	$NFT_BIN list table inet "$NFT_TABLE" 2>/dev/null | $AWK_BIN '
		/counter packets/ && /comment "r[0-9]+"/ {
			if (!match($0, /comment "r[0-9]+"/)) next
			c = substr($0, RSTART + 9, RLENGTH - 10)
			if (!match($0, /bytes [0-9]+/)) next
			print c "\t" substr($0, RSTART + 6, RLENGTH - 6)
		}' > "$RUNDIR/traffic.now" 2>/dev/null || return 0
	while IFS="$TAB" read -r key bytes; do
		[ -n "$key" ] || continue
		is_uint "$bytes" || continue
		f="$TRAFDIR/$key.dat"
		printf '%s %s\n' "$now" "$bytes" >> "$f"
		# ring: one line per cycle, so trim instead of growing without bound
		if [ "$($WC_BIN -l < "$f" 2>/dev/null)" -gt "$TRAFRING" ] 2>/dev/null; then
			$TAIL_BIN -n "$TRAFRING" "$f" > "$f.tmp" 2>/dev/null && mv -f "$f.tmp" "$f"
		fi
	done < "$RUNDIR/traffic.now"
	rm -f "$RUNDIR/traffic.now" 2>/dev/null
}

# --------------------------------------------------------------- firewall ---

# One ACCEPT rule per (proto, source allowlist): ports that share both are
# merged into one rule, so a 256-port range does not become 256 rules.  A
# dual-family listener writes the same fw line twice; the signature skips the
# copy.  src4/src6 are the rule's src_allow CIDRs (or "-"): the allowlist must
# be enforced by fw4, not only by socat (a socat-rejected peer still completes
# the handshake and costs a fork).
fw_ports() {
	local proto port s4 s6 line
	FW_SIG=""
	FW_N=0
	[ -f "$FWF" ] || return 0
	while IFS="$TAB" read -r proto port s4 s6; do
		[ -n "$port" ] || continue
		# a dual-family listener writes the same line twice
		line="$proto|$port|$s4|$s6;"
		case "$FW_SIG" in *"$line"*) continue ;; esac
		FW_N=$((FW_N + 1))
		FW_SIG="$FW_SIG$line"
	done < "$FWF"
}

# $FWF -> "proto TAB src4 TAB src6 TAB ports".  Ports that share a proto and
# an allowlist live in one rule: a 256-port range must not become 256 rules.
fw_groups() {
	$SORT_BIN -u "$FWF" 2>/dev/null | $AWK_BIN -F "$TAB" '
		$2 == "" { next }
		{
			key = $1 "|" $3 "|" $4
			ports[key] = ports[key] " " $2
			if (!(key in seen)) { seen[key] = 1; order[++n] = key }
		}
		END {
			for (i = 1; i <= n; i++) {
				split(order[i], k, "|")
				print k[1] "\t" k[2] "\t" k[3] "\t" ports[order[i]]
			}
		}'
}

# Delete every firewall section this app ever created.  Scanning instead of
# enumerating indexes also removes sections from older versions and from a
# half-applied sync.
fw_clear_rules() {
	local s
	$UCI_BIN show firewall 2>/dev/null \
		| $SED_BIN -n 's/^firewall\.\(socat_reforged_[A-Za-z0-9_]*\)=.*/\1/p' \
		| while read -r s; do
			[ -n "$s" ] && $UCI_BIN -q delete "firewall.$s"
		done
	$UCI_BIN commit firewall >/dev/null 2>&1
}

fw_reload() {
	# Apply the committed firewall config to the kernel and report the real
	# outcome; a failed reload is never silently turned into success.  When
	# `fw4 check` fails we still attempt the reload: just before this call a
	# fw_clear_rules may have removed exactly the lines that broke the
	# check (making the config valid again), and after a clear an empty
	# reload is what withdraws our rules from the kernel at all.  Truly
	# deleting them from the kernel is impossible when an unrelated broken
	# section keeps fw4 from loading anything; that is logged loudly.
	if "$FW4_BIN" check >/dev/null 2>&1; then
		/etc/init.d/firewall reload >/dev/null 2>&1 && return 0
		log_rate "fwreload" 3600 "WARN: firewall reload failed after a successful fw4 check"
		return 1
	fi
	/etc/init.d/firewall reload >/dev/null 2>&1 && return 0
	log_rate "fwreload" 3600 "WARN: fw4 check failed and the firewall reload failed too; the kernel may still hold stale rules"
	return 1
}

sync_firewall() {
	[ -x "$FW4_BIN" ] || return 0
	local sig zones zi n cnt proto s4 s6 ports zone name c stored st ssig now
	local groups exp_ports actual_ports fw_write_failed
	fw_ports
	load_wan_zones
	zones=$(printf '%s' "$WAN_ZONES" | $TR_BIN ' ' ',')
	sig="z:$zones|f:$FW_SIG"
	st=""; cnt=""; ssig=""
	[ -f "$FWSIG" ] && read -r st cnt ssig < "$FWSIG" 2>/dev/null
	now=$(uptime_s)

	# without a known WAN zone we must not guess: a rule in the wrong zone
	# either does nothing or fails `fw4 check` (which we would then undo
	# every FW_RETRY seconds).
	if [ -z "$WAN_ZONES" ]; then
		log_rate "nozone" 3600 "WARN: no firewall zone found for WAN device '${WAN_DEV:-?}'; not managing the firewall (check your zone/network config)"
		# A zone that existed before must not leave our accept rules
		# behind when it disappears.  Withdraw them once; an "ok" marker
		# carrying this signature means that already happened.
		if [ "$st" = "ok" ] && [ "$ssig" = "$sig" ]; then
			return 0
		fi
		n=$($UCI_BIN show firewall 2>/dev/null | $GREP_BIN -c '^firewall\.socat_reforged_')
		if [ -n "$n" ] && [ "$n" != "0" ]; then
			fw_clear_rules
			fw_reload || log_rate "nozonefw" 3600 "WARN: could not reload the firewall after removing our rules; stale rules may persist in the kernel"
			log "firewall: no WAN zone any more, removed our accept rules"
		fi
		echo "ok 0 $sig" > "$FWSIG"
		return 0
	fi

	# Happy path: same desired set and every rule still exists.  One `uci
	# show` counts them instead of one fork per rule.
	if [ "$st" = "ok" ] && [ "$ssig" = "$sig" ]; then
		if [ $((CYCLE % FW_EVERY)) -ne 0 ]; then
			return 0
		fi
		n=$($UCI_BIN show firewall 2>/dev/null | $GREP_BIN -c '^firewall\.socat_reforged_')
		if [ "$n" = "$cnt" ]; then
			return 0
		fi
		log "firewall: our accept rules are gone, re-creating them"
	fi

	# backoff after a failed reload (do not fight a broken firewall forever)
	if [ "$st" = "fail" ] && is_uint "$cnt" && [ $((now - cnt)) -lt "$FW_RETRY" ]; then
		return 0
	fi

	fw_clear_rules

	# Every uci write is checked: a section that ends up with proto/src but
	# no dest_port is a syntactically valid rule that accepts the port on
	# *every* destination port, so a half-written rule must fail the whole
	# sync instead of being committed.  After the commit we also verify
	# the number of dest_port lines that actually landed.
	fw_write_failed=0
	exp_ports=0
	groups=$(fw_groups)
	if [ "$FW_N" -gt 0 ]; then
		zi=0
		for zone in $WAN_ZONES; do
			zi=$((zi + 1))
			[ "$zi" -le "$FW_MAX_ZONES" ] || break
			n=0
			while IFS="$TAB" read -r proto s4 s6 ports; do
				[ -n "$proto" ] || continue
				n=$((n + 1))
				name="socat_reforged_${proto}_${zi}_${n}"
				$UCI_BIN set "firewall.$name=rule" >/dev/null 2>&1 || fw_write_failed=1
				$UCI_BIN set "firewall.$name.name=socat-reforged ($proto)" >/dev/null 2>&1 || fw_write_failed=1
				$UCI_BIN set "firewall.$name.src=$zone" >/dev/null 2>&1 || fw_write_failed=1
				$UCI_BIN set "firewall.$name.proto=$proto" >/dev/null 2>&1 || fw_write_failed=1
				$UCI_BIN set "firewall.$name.target=ACCEPT" >/dev/null 2>&1 || fw_write_failed=1
				for c in $ports; do
					[ "$c" = "-" ] && continue
					$UCI_BIN add_list "firewall.$name.dest_port=$c" >/dev/null 2>&1 || fw_write_failed=1
					exp_ports=$((exp_ports + 1))
				done
				if [ "$s4" != "-" ]; then
					for c in $(printf '%s' "$s4" | $TR_BIN ',' ' '); do
						$UCI_BIN add_list "firewall.$name.src_ip=$c" >/dev/null 2>&1 || fw_write_failed=1
					done
				fi
				if [ "$s6" != "-" ]; then
					for c in $(printf '%s' "$s6" | $TR_BIN ',' ' '); do
						$UCI_BIN add_list "firewall.$name.src_ip=$c" >/dev/null 2>&1 || fw_write_failed=1
					done
				fi
			done <<EOF
$groups
EOF
			[ "$fw_write_failed" = "1" ] && break
		done
	fi
	if [ "$fw_write_failed" = "0" ]; then
		$UCI_BIN commit firewall >/dev/null 2>&1 || fw_write_failed=1
	fi
	if [ "$fw_write_failed" = "0" ]; then
		actual_ports=$($UCI_BIN show firewall 2>/dev/null | $GREP_BIN -c '^firewall\.socat_reforged_[^=]*\.dest_port=')
		[ "$actual_ports" = "$exp_ports" ] || fw_write_failed=1
	fi

	if [ "$fw_write_failed" = "0" ] && fw_reload; then
		cnt=$($UCI_BIN show firewall 2>/dev/null | $GREP_BIN -c '^firewall\.socat_reforged_')
		echo "ok $cnt $sig" > "$FWSIG"
		log "firewall synced: zones[$WAN_ZONES] rules=$cnt"
	else
		# Undo in UCI *and* reload, so the removal also leaves the kernel;
		# without the reload the old accept rules keep passing traffic
		# while the log claims they are gone.
		fw_clear_rules
		if fw_reload; then
			log "WARN: firewall sync failed, removed socat-reforged rules (retry in $((FW_RETRY / 60)) min)"
		else
			log "WARN: firewall sync failed and the reload after clearing failed too; stale rules may persist in the kernel until the next successful reload"
		fi
		echo "fail $now $sig" > "$FWSIG"
	fi
}

# ------------------------------------------------------------------ IPv6 ----

get_v6dev() {
	local line
	V6DEV=""
	line=$($IP_BIN -6 route show default 2>/dev/null | head -1)
	[ -n "$line" ] || return 0
	set -- $line
	while [ $# -ge 2 ]; do
		if [ "$1" = "dev" ]; then V6DEV="$2"; return 0; fi
		shift
	done
}

# Device that carries the default IPv4 route (falling back to IPv6) - this is
# what "WAN" means on the box, whatever it is called.
get_wandev() {
	local out line
	WAN_DEV=""
	out=$($IP_BIN route show default 2>/dev/null)
	[ -n "$out" ] || out=$($IP_BIN -6 route show default 2>/dev/null)
	[ -n "$out" ] || return 0
	# With multipath defaults the device is on the `nexthop ... dev X`
	# lines, not on the `default` line itself; scanning only line 1
	# leaves WAN_DEV empty (and the firewall unmanaged) forever.
	while read -r line; do
		set -- $line
		while [ $# -ge 2 ]; do
			if [ "$1" = "dev" ]; then WAN_DEV="$2"; return 0; fi
			shift
		done
	done <<EOF
$out
EOF
}

# Firewall zones covering the WAN device.  Refreshed every FW_EVERY cycles and
# cached in $RUNDIR/fw.zones; the result is part of the firewall signature, so
# a zone rename triggers a rebuild.
refresh_wan_zones() {
	local out rc tmpf
	[ -f "$ZONES_AWK" ] || return 1
	[ -n "$WAN_DEV" ] || return 1
	out=$( { $UCI_BIN show network 2>/dev/null; echo "%FIREWALL%"; $UCI_BIN show firewall 2>/dev/null; } \
		| "$AWK_BIN" -v dev="$WAN_DEV" -f "$ZONES_AWK" 2>/dev/null )
	rc=$?
	if [ "$rc" -ne 0 ]; then
		# Keep the last known-good zone list: a transient detection
		# failure must not withdraw every accept rule or erase the cache.
		log_rate "zonesfail" 3600 "WARN: WAN zone detection failed (awk exit $rc); keeping the previous zone list"
		return 1
	fi
	if [ -z "$out" ]; then
		# Detection ran but found nothing (e.g. the route device changed
		# under us).  Keep the cache too: sync_firewall withdraws our
		# rules when the cached list is empty, and a momentary empty
		# result here would flap the firewall on every cycle.
		log_rate "zonesempty" 3600 "WARN: no firewall zone found for WAN device '$WAN_DEV'; keeping the previous zone list"
		return 1
	fi
	tmpf="$RUNDIR/fw.zones.tmp.$$"
	printf '%s\n' "$out" | awk 'NF && !seen[$0]++' > "$tmpf" 2>/dev/null \
		&& mv -f "$tmpf" "$RUNDIR/fw.zones" 2>/dev/null
	rm -f "$tmpf" 2>/dev/null
	return 0
}

# Read the cached zone list into $WAN_ZONES ("wan" / "wan vpn" / ... ).
load_wan_zones() {
	local z
	WAN_ZONES=""
	[ -f "$RUNDIR/fw.zones" ] || return 0
	while read -r z; do
		[ -n "$z" ] || continue
		WAN_ZONES="$WAN_ZONES $z"
	done < "$RUNDIR/fw.zones"
	WAN_ZONES=${WAN_ZONES# }
}

# Preferred: the global address of the device holding the default v6 route.
# Fallback: the first global, non-link-local, non-ULA address anywhere.
get_ipv6() {
	local out line addr
	# Always re-derive the device: a default-route switch (multi-WAN
	# failover) must not leave us polling the old device forever.
	get_v6dev
	IPV6=""
	if [ -n "$V6DEV" ]; then
		out=$($IP_BIN -o -6 addr show dev "$V6DEV" 2>/dev/null)
		while read -r line; do
			case "$line" in *" scope global "*) ;; *) continue ;; esac
			set -- $line
			addr=${4%%/*}
			case "$addr" in fd*|fc*|fe80*|"") continue ;; esac
			IPV6="$addr"
			return 0
		done <<EOF
$out
EOF
	fi
	out=$($IP_BIN -o -6 addr show 2>/dev/null)
	while read -r line; do
		case "$line" in *" scope global "*) ;; *) continue ;; esac
		set -- $line
		addr=${4%%/*}
		case "$addr" in fd*|fc*|fe80*|"") continue ;; esac
		# Fallback may pick a LAN-side address when the WAN device has no
		# global v6 yet; say so, the alternative is binding silently to
		# whichever interface happens to answer first.
		log_rate "v6fallback" 3600 "WARN: no global IPv6 on WAN device '${V6DEV:-?}'; using $addr from device ${2:-?}"
		IPV6="$addr"
		return 0
	done <<EOF
$out
EOF
	return 0
}

# ------------------------------------------------------------ memory health ---

read_mem() { # -> $MEM_TOTAL_KB / $MEM_AVAIL_KB / $MEM_FREE_KB
	local k v
	MEM_TOTAL_KB=0
	MEM_AVAIL_KB=0
	MEM_FREE_KB=0
	while read -r k v _; do
		case "$k" in
			MemTotal:) MEM_TOTAL_KB=$v ;;
			MemAvailable:) MEM_AVAIL_KB=$v; break ;;
			MemFree:) MEM_FREE_KB=$v ;;
		esac
	done < /proc/meminfo
	is_uint "$MEM_TOTAL_KB" || MEM_TOTAL_KB=0
	is_uint "$MEM_AVAIL_KB" || MEM_AVAIL_KB=0
	is_uint "$MEM_FREE_KB" || MEM_FREE_KB=0
	[ "$MEM_AVAIL_KB" -gt 0 ] || MEM_AVAIL_KB=$MEM_FREE_KB
}

mem_pct() {
	read_mem
	[ "$MEM_TOTAL_KB" -gt 0 ] || { echo ""; return; }
	echo $((MEM_AVAIL_KB * 100 / MEM_TOTAL_KB))
}

check_health() {
	local pct
	# Trim first, unconditionally: the critical branch below returns
	# early, and a stderr flood is usually what created the pressure.
	trim_err_files
	pct=$(mem_pct)
	[ -n "$pct" ] || return 0

	if [ "$MEM_AVAIL_KB" -lt "$MEM_FLOOR_KB" ] || [ "$pct" -lt "$MEM_CRIT" ]; then
		MEM_FAILS=$((MEM_FAILS + 1))
		# two consecutive hits, and never more than once every 20 cycles
		if [ "$MEM_FAILS" -ge 2 ] && [ $((CYCLE - MEM_LAST_ACTION)) -ge 20 ]; then
			MEM_LAST_ACTION=$CYCLE
			MEM_FAILS=0
			log "CRIT: free memory ${pct}% (${MEM_AVAIL_KB}kB), restarting socat workers"
			kill_workers
			reconcile
		fi
		return 0
	fi
	MEM_FAILS=0

	if [ "$pct" -lt "$MEM_WARN" ]; then
		log_rate "memwarn" 3600 "WARN: free memory ${pct}% (${MEM_AVAIL_KB}kB)"
	fi
}

pet_watchdog() {
	# Intentionally empty: the hardware watchdog belongs to the system
	# (watchdogd), not to a port-forward manager.  Writing to /dev/watchdog
	# from here would fight the real watchdog daemon and could disarm it.
	return 0
}

# engine + worker heartbeat for the LuCI backend (zero forks).  The loop pid
# travels with it, so the backend never has to fork to find out whether the
# engine is alive.
heartbeat() {
	local up rest pid
	pid="$LOOP_PID"
	if [ -z "$pid" ]; then
		# a one-shot process: borrow the loop pid from the state header
		pid=""
		[ -f "$STATEF" ] && read -r _ pid _ < "$STATEF" 2>/dev/null
	fi
	up=""
	rest=""
	read -r up rest < /proc/uptime 2>/dev/null
	echo "${up%%.*} $WORKER_COUNT ${pid:-}" > "$HB" 2>/dev/null
}

# Why the loop stopped, for the next start to report.
note_exit() { # note_exit <reason>
	mkdir -p "$RUNDIR" 2>/dev/null   # cleanup may have removed it already
	printf '%s %s %s\n' "$(uptime_s)" "$$" "$1" > "$RUNDIR/last-exit" 2>/dev/null
}

# Stop everything we own: workers (whole subtrees), the WAN accept rules
# (UCI *and* kernel, via the reload) and the traffic counter table.  The
# stopped marker goes up first, so a one-shot reconcile queued behind us
# cannot resurrect any of it once we release the lock / exit.
teardown() {
	mkrun
	: > "$STOPPED_MARK" 2>/dev/null
	kill_workers
	if [ -x "$FW4_BIN" ]; then
		fw_clear_rules
		fw_reload || log "teardown: firewall reload failed; rules may persist in the kernel until the next successful reload"
	fi
	[ -x "$NFT_BIN" ] && $NFT_BIN delete table inet "$NFT_TABLE" >/dev/null 2>&1
	return 0
}

on_signal() { # on_signal <NAME>  (installed only in the main loop)
	trap '' TERM INT QUIT HUP
	note_exit "signal $1"
	log "engine: caught SIG$1, stopping"
	[ -n "${NAP_PID:-}" ] && kill "$NAP_PID" 2>/dev/null
	teardown
	rm -f "$ALIVE_MARK" 2>/dev/null
	exit 0
}

on_hup() { # SIGHUP: a reload request for most daemons, not a stop
	log "engine: caught SIGHUP, ignoring (the config is re-read every cycle)"
}

# Interruptible sleep: a foreground sleep delays the trap until procd SIGKILLs us.
nap() { # nap <seconds>
	sleep "$1" &
	NAP_PID=$!
	wait "$NAP_PID" 2>/dev/null
	NAP_PID=''
}

# -------------------------------------------------------------- one-shots ---

init_once() {
	mkrun
	CYCLE=0
	read_version
	write_version_file
	get_ipv6
	get_wandev
	refresh_wan_zones
}

if [ "$1" = "reconcile" ]; then
	# Hold the reconcile lock across init_once too, so the address/zone
	# discovery forks there cannot pile up behind a running pass, and a
	# Stop that lands while we wait is honoured via the stopped marker.
	mkrun
	acquire_reconcile_lock || exit 0
	if [ -f "$STOPPED_MARK" ]; then
		release_reconcile_lock
		exit 0
	fi
	init_once
	reconcile
	release_reconcile_lock
	heartbeat
	exit 0
fi

if [ "$1" = "restart-rule" ]; then
	_sec="$2"
	# a named section or the anonymous form "uci add" produces ("@config[0]");
	# the generator accepts both, so a restart must not reject one of them.
	printf '%s' "$_sec" \
		| $GREP_BIN -Eq '^([A-Za-z0-9_.-]+|@[A-Za-z0-9_]+\[[0-9]+\])$' \
		|| { log "restart-rule: bad section id '$_sec'"; exit 1; }
	[ -f "$PAUSEDIR/$_sec" ] && { log "restart-rule $_sec: rule is paused, not restarting"; exit 0; }
	init_once
	acquire_reconcile_lock || exit 1
	gen_desired || { release_reconcile_lock; exit 1; }
	flush_warnings
	_restarted=0
	while IFS="$TAB" read -r _sid _kind _port _key2 _cmd; do
		[ "$_sid" = "$_sec" ] || continue
		rm -f "$PIDDIR/$_sid-$_kind-$_port" "$ERRDIR/$_sid-$_kind-$_port.log" 2>/dev/null
		# whole marked subtree per key: listener + fork children, so an
		# established connection does not survive a rule restart
		kill_key_workers "$_key2"
		if [ "$KILLED_N" -gt 0 ]; then
			log "restart-rule $_sec: killed $KILLED_N worker(s) for $_kind $_port"
			_restarted=1
		fi
	done < "$DESF"
	release_reconcile_lock
	[ "$_restarted" = "0" ] && log "restart-rule $_sec: nothing to restart"
	sleep 1
	reconcile
	heartbeat
	exit 0
fi

if [ "$1" = "status" ]; then
	init_once
	scan_workers
	listener_pids
	# Read-only on purpose: status runs outside the reconcile lock, so
	# generating/publishing here would race the loop's desired/fw set,
	# and flushing would truncate the warnings it is about to log.  The
	# last generation's warnings are printed below as they stand.
	echo "engine loop  : $($PGREP_BIN -f '^(/bin/)?sh /etc/socat-boot.sh$' | tr '\n' ' ')"
	echo "version       : $(version_line) (built $BUILT)"
	echo "uptime        : $(uptime_s)s"
	echo "socat workers : $WORKER_COUNT (listeners $LIST_COUNT)"
	echo "log file      : $LOGF ($(line_count "$LOGF") lines)"
	echo "wan ipv6      : ${IPV6:-none}"
	echo "desired file  : $DESF ($(line_count "$DESF") listeners)"
	echo "--- state file ---"
	[ -f "$STATEF" ] && cat "$STATEF"
	[ -s "$WARNF" ] && { echo "--- warnings ---"; cat "$WARNF"; }
	exit 0
fi

if [ "$1" = "cleanup" ]; then
	# Stop path: drop our workers, the WAN accept rules and all runtime
	# state.  Leaving the accept rules behind would keep the ports open
	# after the user pressed Stop (and a later service binding that port
	# would be exposed).  Run under the reconcile lock and raise the
	# stopped marker first, so a one-shot reconcile that is queued behind
	# us (hotplug/reload) cannot resurrect workers or rules afterwards.
	mkrun
	acquire_reconcile_lock || log "cleanup: reconcile lock busy; proceeding anyway"
	teardown
	for f in "$RUNDIR"/* "$RUNDIR"/.[!.]*; do
		[ -e "$f" ] || [ -L "$f" ] || continue
		case "$f" in
			"$STOPPED_MARK"|"$REC_LOCKDIR") ;;
			*) rm -rf "$f" 2>/dev/null ;;
		esac
	done
	release_reconcile_lock
	rm -f "$HB" 2>/dev/null
	exit 0
fi

# ------------------------------------------------------------- main loop -----

acquire_loop_lock() {
	local lockdir="$RUNDIR/engine.lock" ident warned=0
	mkrun
	while true; do
		if mkdir "$lockdir" 2>/dev/null; then
			printf '%s %s\n' "$$" "$(proc_starttime "$$" 2>/dev/null)" > "$lockdir/pid" 2>/dev/null
			return 0
		fi
		if lock_stale "$lockdir"; then
			ident=$(lock_identity "$lockdir")
			log "clearing stale engine lock"
			lock_clear_if_same "$lockdir" "$ident"
			continue
		fi
		# No pid recorded yet: the winner writes it right after mkdir, so
		# give it a grace window and only clear a lock whose identity
		# (inode included) is unchanged across a second look.
		ident=$(lock_identity "$lockdir" 2>/dev/null)
		case "$ident" in
		" "*)
			sleep 2
			lock_clear_if_same "$lockdir" "$ident" && continue
			;;
		esac
		[ "$warned" = 0 ] && { log "another engine loop is active; idling this one"; warned=1; }
		sleep 30
	done
}

acquire_loop_lock
mkrun
LOOP_PID=$$
read_version
write_version_file

# An engine that died without a clean stop left its marker behind: report it
# (together with the last recorded exit reason) so a silent crash is visible
# in logread instead of just being an unexplained "engine started".
if [ -f "$ALIVE_MARK" ]; then
	_prev=""
	read -r _prev _prev_st < "$ALIVE_MARK" 2>/dev/null
	# Dead, or a recycled pid whose starttime no longer matches the
	# marker: either way the previous loop did not stop cleanly.
	_dead=0
	kill -0 "$_prev" 2>/dev/null || _dead=1
	if [ -n "$_prev_st" ]; then
		_prev_cur=$(proc_starttime "$_prev" 2>/dev/null)
		[ -n "$_prev_cur" ] && [ "$_prev_cur" != "$_prev_st" ] && _dead=1
	fi
	if [ -n "$_prev" ] && [ "$_prev" != "$$" ] && [ "$_dead" = "1" ]; then
		_le="none"
		[ -f "$RUNDIR/last-exit" ] && _le=$(cat "$RUNDIR/last-exit" 2>/dev/null)
		log "engine: previous loop (pid $_prev) exited without cleanup; last-exit: ${_le:-none}"
	fi
fi
write_alive_mark || log "engine: could not write the alive marker"
# A fresh loop supersedes any Stop tombstone: after a respawn the engine
# owns reconciliation again (and only the loop may clear the marker).
rm -f "$STOPPED_MARK" 2>/dev/null
sweep_orphans
# A deferred packaged-file apply that failed inside postinst leaves this
# marker: retry it once now, before the first reconcile, instead of
# staying silently pending until the next upgrade.
if [ -f "$RUNDIR/apply-pending" ]; then
	_apply_out=$(/usr/libexec/socat-reforged-apply-deferred 2>&1)
	if [ $? -eq 0 ]; then
		rm -f "$RUNDIR/apply-pending" 2>/dev/null
		[ -n "$_apply_out" ] && log "apply-deferred on start: $_apply_out"
	else
		log "apply-deferred on start failed: $_apply_out"
	fi
fi
# Rotate before the first cycle too: a crash-loop that dies before the
# cycle-end rotation would otherwise grow the tmpfs log without bound.
log_rotate
trap 'on_signal TERM' TERM
trap 'on_signal INT'  INT
trap 'on_hup'         HUP
trap 'on_signal QUIT' QUIT

log "engine started (pid $$, $(version_line), interval ${INTERVAL}s, socat=$SOCAT_BIN)"

while true; do
	CYCLE=$((CYCLE + 1))

	if [ $((CYCLE % V6_EVERY)) -eq 1 ] || [ -z "$IPV6" ]; then
		get_ipv6
	fi
	if [ $((CYCLE % V6_EVERY)) -eq 1 ] || [ -z "$WAN_DEV" ]; then
		get_wandev
	fi
	# firewall zones are only re-detected when something may have changed
	if [ $((CYCLE % FW_EVERY)) -eq 2 ] || [ ! -f "$RUNDIR/fw.zones" ]; then
		refresh_wan_zones
	fi

	reconcile

	if [ $((CYCLE % MEM_EVERY)) -eq 0 ]; then
		check_health
	fi

	# Proof of life.  While nothing changes the engine is deliberately silent
	# (zero log lines in a steady state is the point), but a log that stays
	# empty for hours looks broken — so poll it at a human cadence.  15 min, not
	# 15s: per-minute HEALTH spam is exactly what buried the real warnings in
	# the (small) syslog ring buffer before.
	if [ $((CYCLE % ALIVE_EVERY)) -eq 0 ]; then
		log "alive: workers=$WORKER_COUNT listeners=$LIST_COUNT mem=$(mem_pct)% uptime=$(uptime_s)s"
	fi

	# sync_firewall runs inside reconcile (under the lock, paired with
	# the generation it belongs to); traffic sync stays here.
	sync_traffic
	sample_traffic
	log_rotate
	heartbeat

	if debug_on && [ $((CYCLE % MEM_EVERY)) -eq 0 ]; then
		log "HEALTH: mem=$(mem_pct)% workers=$WORKER_COUNT listeners=$LIST_COUNT ipv6=${IPV6:-none} uptime=$(uptime_s)s"
	fi

	nap "$INTERVAL"
done
