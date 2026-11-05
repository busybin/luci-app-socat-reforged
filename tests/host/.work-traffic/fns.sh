same_file() { # same_file <a> <b> - true when both exist with identical content
	[ -f "$1" ] && [ -f "$2" ] && cmp -s "$1" "$2"
}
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
