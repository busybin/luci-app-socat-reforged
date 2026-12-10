#!/bin/sh
# ============================================================================
# tests/host/traffic.sh — per-rule byte counters
# ============================================================================
# The Traffic column is only as honest as the nft table behind it.  This suite
# runs the engine's own functions against a stub `nft` and checks what would
# be installed: one counter per (section, proto), a rule -> section map that
# stays in step with it, and no rebuild -- a rebuild resets every counter --
# while the rule set is unchanged.
#
# Usage: sh tests/host/traffic.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/lib.sh"

ENGINE=$REPO/root/etc/socat-boot.sh
WORK=$HERE/.work-traffic
rm -rf "$WORK"; mkdir -p "$WORK/bin" "$WORK/run"

# --- stub nft: records what it was asked to load, never touches a kernel ----
cat > "$WORK/bin/nft" <<'EOF'
#!/bin/sh
# Do not record absolute paths: the scratch files are git-ignored, but a bare
# path in an artifact is still an easy thing to commit by accident.
echo "$1 $(basename "$2")" >> "$NFT_CALLS"
[ "$1" = "-f" ] && cp "$2" "$NFT_SCRIPT"
exit 0
EOF
chmod 755 "$WORK/bin/nft"

# --- the engine's own functions, extracted the way engine-keys.sh does it ---
{
	sed -n '/^same_file() {/,/^}/p'    "$ENGINE"
	sed -n '/^traffic_spec() {/,/^}/p' "$ENGINE"
	sed -n '/^sync_traffic() {/,/^}/p' "$ENGINE"
} > "$WORK/fns.sh"

cat > "$WORK/env.sh" <<EOF
TAB=\$(printf '\t')
NFT_BIN=\$WORK/bin/nft
NFT_TABLE=socat_reforged
RUNDIR=\$WORK/run
DESF=\$RUNDIR/desired
TRAFDIR=\$RUNDIR/traffic
TRAFMAP=\$RUNDIR/traffic.map
TRAFSPEC=\$RUNDIR/traffic.spec
TRAFOK=\$RUNDIR/traffic.ok
TR_BIN=$(command -v tr)
AWK_BIN=$(command -v awk)
NFT_CALLS=\$WORK/nft.calls
NFT_SCRIPT=\$WORK/loaded.nft
export NFT_CALLS NFT_SCRIPT
log() { :; }
log_rate() { :; }
EOF

# one fixture with every kind the generator can emit
t=$(printf '\t')
{
	printf 'aa11%stcp%s8080%sk1%scmd\n'      "$t" "$t" "$t" "$t"
	printf 'aa11%stcp6%s8080%sk2%scmd\n'     "$t" "$t" "$t" "$t"
	printf 'bb22%sudp%s9000%sk3%scmd\n'      "$t" "$t" "$t" "$t"
	printf 'bb22%sudp%s9001%sk4%scmd\n'      "$t" "$t" "$t" "$t"
	printf 'cc33%sssltcp%s443%sk5%scmd\n'    "$t" "$t" "$t" "$t"
	printf 'dd44%sunix%s-%sk6%scmd\n'        "$t" "$t" "$t" "$t"
} > "$WORK/run/desired"

# shellcheck disable=SC1090
. "$WORK/fns.sh"
. "$WORK/env.sh"

# ------------------------------------------------------------- the spec ----
spec=$(traffic_spec)
check "a tcp rule yields one tcp line" \
	"tcp${t}aa11${t}8080" "$(printf '%s\n' "$spec" | sed -n 1p)"
check "dual-family rules collapse into one" \
	1 "$(printf '%s\n' "$spec" | grep -c "aa11")"
check "both udp ports share one rule" \
	"udp${t}bb22${t}9000 9001" "$(printf '%s\n' "$spec" | sed -n 2p)"
check "TLS listens on tcp" \
	"tcp${t}cc33${t}443" "$(printf '%s\n' "$spec" | sed -n 3p)"
check "a unix socket has no counter" \
	0 "$(printf '%s\n' "$spec" | grep -c unix)"
check "one line per section and proto" 3 "$(printf '%s\n' "$spec" | wc -l | tr -d ' ')"

# ------------------------------------------------------------- the table ---
sync_traffic
script=$(cat "$NFT_SCRIPT" 2>/dev/null)
has "declares its own table" "table inet socat_reforged {" "$script"
has "replaces the old one" "delete table inet socat_reforged" "$script"
has "counts before DNAT" "prerouting priority -150" "$script"
has "tcp counter" 'tcp dport { 8080 } counter comment "r1"' "$script"
has "udp counter carries both ports" 'udp dport { 9000,9001 } counter comment "r2"' "$script"
check "rule -> section map" "r1${t}aa11" "$(sed -n 1p "$TRAFMAP")"
check "map follows the counters" 3 "$(wc -l < "$TRAFMAP" | tr -d ' ')"

# unchanged rule set: no second load (a rebuild would zero every counter)
calls=$(wc -l < "$NFT_CALLS" | tr -d ' ')
sync_traffic
check "unchanged rules do not rebuild" "$calls" "$(wc -l < "$NFT_CALLS" | tr -d ' ')"

# ...but a changed one does
printf 'ee55%stcp%s7000%sk7%scmd\n' "$t" "$t" "$t" "$t" >> "$WORK/run/desired"
sync_traffic
check "a new rule rebuilds" "$((calls + 1))" "$(wc -l < "$NFT_CALLS" | tr -d ' ')"
has "the new rule is counted" 'tcp dport { 7000 } counter comment "r4"' "$(cat "$NFT_SCRIPT")"

# the generated ruleset must be something nft would accept
nft_path=$(command -v nft 2>/dev/null || true)
if [ -n "$nft_path" ] && [ "$nft_path" != "$WORK/bin/nft" ]; then
	err=$("$nft_path" -c -f "$NFT_SCRIPT" 2>&1 >/dev/null); rc=$?
	if [ "$rc" = 0 ]; then
		begin "nft accepts the generated ruleset"; ok
	elif printf '%s' "$err" | grep -qi 'operation not permitted\|cache initialization'; then
		# nft exists but cannot open netlink here (user namespace
		# without CAP_NET_ADMIN over the netns): an environment
		# limit, not a ruleset rejection - CI runs this for real
		echo "  (nft syntax check skipped: $err)"
	else
		begin "nft accepts the generated ruleset"; bad "valid ruleset" "$(cat "$NFT_SCRIPT")"
	fi
else
	echo "  (nft not installed: syntax check skipped)"
fi

# scratch files are git-ignored, but keep them free of machine paths too
check "generated env has no absolute repo path" 0 "$(grep -cE '/root/|/home/' "$WORK/env.sh" || true)"
check "generated call log has no machine path" 0 "$(grep -c '/root/' "$WORK/nft.calls" || true)"

rm -rf "$WORK"
summary "traffic counters"
