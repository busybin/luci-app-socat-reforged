#!/bin/sh
# The engine must stop on SIGTERM: a foreground sleep in the loop delayed the
# trap past procd's 5 s timeout, which SIGKILLed it (no shutdown reason, no
# cleanup).  Drives the shipped nap()/on_signal() with a real signal.
# Usage: sh tests/host/engine-signal.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/lib.sh"

ENGINE=$REPO/root/etc/socat-boot.sh
INITD=$REPO/root/etc/init.d/socat-reforged
WORK=$HERE/.work-signal
rm -rf "$WORK"; mkdir -p "$WORK"

awk '/^on_signal\(\) \{/,/^\}/' "$ENGINE" > "$WORK/fn.sh"
awk '/^nap\(\) \{/,/^\}/'      "$ENGINE" >> "$WORK/fn.sh"
has 'the engine defines nap() (the interruptible sleep)' 'nap() {' "$(cat "$ENGINE")"
has 'nap() waits for a background sleep' 'wait "$NAP_PID"' "$(cat "$ENGINE")"
has 'the main loop naps instead of sleeping' 'nap "$INTERVAL"' "$(cat "$ENGINE")"
absent 'the main loop no longer uses a bare sleep' 'sleep "$INTERVAL"' "$(cat "$ENGINE")"
has 'the signal trap cancels the pending nap' 'kill "$NAP_PID"' "$(cat "$ENGINE")"
has 'the service gives the engine time to stop' 'procd_set_param term_timeout 20' "$(cat "$INITD")"

# the Stop guard must survive a recycled PID, and the temp files must be unique
has 'the alive marker records the process start time' 'write_alive_mark()' "$(cat "$ENGINE")"
has 'gen_desired uses a unique temp directory' 'MKTEMP_BIN -d "$RUNDIR/gen.tmp.XXXXXX"' "$(cat "$ENGINE")"
has 'publish_state uses a unique temp file' 'MKTEMP_BIN "$RUNDIR/state.XXXXXX"' "$(cat "$ENGINE")"
has 'the hotplug guard checks the marker start time' 'proc_starttime' "$(cat "$REPO/root/etc/hotplug.d/iface/99-socat-reforged")"
has 'the reload guard checks the marker start time' 'proc_starttime' "$(cat "$REPO/root/usr/libexec/socat-reforged-reload")"
has 'LuCI reload goes through the guarded script' 'cmd = shellquote(RELOAD)' "$(sed -n '/^function do_action/,/^}/p' "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc")"
has 'Pause checks the live engine before reconciling' 'if (engine_alive())' "$(sed -n '/^function do_pause/,/^}/p' "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc")"
# scoped to do_action's body: a whole-file grep (or a sed range anchored on
# the first 'rule_restart' mention, which is a comment) stays green even
# when the guard itself is deleted from the function that needs it
has 'rule_restart checks the live engine' 'engine_alive()' "$(sed -n '/^function do_action/,/^}/p' "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc")"
has 'an unmarked socat is never killed on argv match' 'leaving it alone' "$(cat "$ENGINE")"
check 'test scratch directories are git-ignored' 1 "$(grep -c '^\.work-\*/' "$REPO/.gitignore" || true)"

# the two functions plus stubs for what on_signal() touches on a router
{
	echo 'note_exit() { printf "%s\n" "$1" > "'"$WORK"'/exit-reason"; }'
	echo 'log() { :; }'
	echo 'kill_workers() { :; }'
	echo 'teardown() { echo torn > "'"$WORK"'/teardown-ran"; }'
	# a scratch file, never /dev/null: on_signal removes ALIVE_MARK, and
	# deleting the real device node (as root builds do) breaks every
	# later >/dev/null redirect in this and following suites
	echo 'ALIVE_MARK="'"$WORK"'/alive-mark"'
	cat "$WORK/fn.sh"
	echo 'trap "on_signal TERM" TERM'
	echo 'echo alive > "'"$WORK"'/started"'
	echo 'nap 15'
	echo 'echo "nap finished without a signal"'
} > "$WORK/loop.sh"
sh -n "$WORK/loop.sh" && rc=0 || rc=1
check 'the extracted loop is valid shell' 0 "$rc"

sh "$WORK/loop.sh" &
lpid=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
	[ -f "$WORK/started" ] && break
	sleep 0.1
done
start=$(date +%s)
kill -TERM "$lpid" 2>/dev/null
waited=0
while kill -0 "$lpid" 2>/dev/null; do
	sleep 0.1
	waited=$((waited + 1))
	[ "$waited" -gt 100 ] && break
done
took=$(( $(date +%s) - start ))
if [ "$waited" -gt 100 ]; then
	kill -9 "$lpid" 2>/dev/null
	begin 'the engine stops on SIGTERM at once'
	bad 'exit within 10s' 'still running'
else
	wait "$lpid" 2>/dev/null
	begin 'the engine stops on SIGTERM at once'
	if [ "$took" -le 2 ]; then ok; else bad 'exit within 2s' "${took}s"; fi
fi

begin 'the trap ran (the reason is recorded)'
if [ "$(cat "$WORK/exit-reason" 2>/dev/null)" = 'signal TERM' ]; then ok; else bad 'signal TERM' "$(cat "$WORK/exit-reason" 2>/dev/null)"; fi

check 'the trap tears down workers and rules before exiting' 1 "$([ -f "$WORK/teardown-ran" ] && echo 1 || echo 0)"

# log_rate on a freshly booted box: uptime < interval must not suppress the
# first line (there is no rate file yet; treating "never logged" as "logged
# at uptime 0" ate every rate-limited warning for the first interval after
# boot - CI caught this via the sim clash warning vanishing from the log).
mkdir -p "$WORK/ratelog"
{
	awk '/^is_uint\(\)/,/^}/' "$ENGINE"
	awk '/^log_rate\(\)/,/^}/' "$ENGINE"
} > "$WORK/rate.sh"
RATELOG="$WORK/ratelog" FAKE_UPTIME=100
uptime_s() { echo "$FAKE_UPTIME"; }
log() { echo "$1" >> "$WORK/rate.log"; }
# shellcheck disable=SC1090
. "$WORK/rate.sh"
: > "$WORK/rate.log"
log_rate fresh 900 'first warning'
check 'log_rate logs the first line on a fresh boot' 1 "$(grep -c 'first warning' "$WORK/rate.log")"
log_rate fresh 900 'second warning'
check 'log_rate suppresses an immediate repeat' 1 "$(grep -c 'warning' "$WORK/rate.log")"
check 'log_rate repeat was the suppressed one' 0 "$(grep -c 'second warning' "$WORK/rate.log")"
FAKE_UPTIME=1001
log_rate fresh 900 'third warning'
check 'log_rate logs again after the interval' 1 "$(grep -c 'third warning' "$WORK/rate.log")"

rm -rf "$WORK"
summary 'engine signal handling'
