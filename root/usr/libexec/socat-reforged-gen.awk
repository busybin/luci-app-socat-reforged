# socat-reforged desired-state generator  (BusyBox awk compatible)
#
# stdin : the output of `uci show socat`
# -v ipv6=<addr>   WAN IPv6 address (empty = no IPv6 available)
# -v socat=<path>  socat binary to use
# -v desf=<file>   desired records : sid \t kind \t port \t key \t command
# -v warnf=<file>  warnings        : sid \t message
# -v fwf=<file>    firewall ports  : proto \t port \t src4 \t src6  ("igmp\t-\t-\t-" joins groups)
# -v pausef=<file> paused rules    : sid \t until   (temporarily stopped)
# -v stopf=<file>  auto-stopped     : sid \t attempts (gave up after N failed starts)
# -v schedf=<file> schedule state  : sid \t on|off  (rules with a schedule)
# -v dow=<1-7>     local day of week (ISO: Monday=1) for the schedules
# -v hm=<HH:MM>    local time of day for the schedules
#
# "key" is the argv of the listener with spaces removed; it is what the shell
# matches against the NUL-stripped /proc/<pid>/cmdline of a running worker, so
# it costs no fork to compare.
#
# Everything that reaches a command line is validated here (whitelists, port
# ranges, no shell metacharacters), so a bad UCI value can never produce a
# broken or dangerous command.
#
# Protocol matrix:
#   proto (listen)  : tcp | udp | ssl (OPENSSL-LISTEN) | unix (UNIX-LISTEN)
#   dest_proto (dial: tcp4 | udp4 | tcp6 | udp6 | ssl (OPENSSL)
#                      | unix (UNIX-CONNECT) | mcast (UDP4-DATAGRAM)
#   udp + mcast_group    : join a multicast group (ip-add-membership)
#   tcp4 + proxy         : SOCKS4a / HTTP CONNECT (the only proxy target)

# Which families actually produced a listener for the current port.
# The firewall line is published from these flags, never the other way round.
EMIT4 = 0
EMIT6 = 0

function unq(v,  p) {
	if (length(v) >= 2 && substr(v, 1, 1) == sq && substr(v, length(v), 1) == sq) {
		v = substr(v, 2, length(v) - 2)
		while ((p = index(v, esc)) > 0)
			v = substr(v, 1, p - 1) sq substr(v, p + 4)
	}
	return v
}

# Whitelist validation only: a simple character class behaves identically in
# mawk, gawk and BusyBox awk, and a whitelist can never admit a metacharacter.
function warn(sid, msg) { print sid "\t" msg > warnf }
function ok_host(v)  { return (v ~ /^[A-Za-z0-9._:-]+$/) }
# a user the listener's children run as (socat's ",user=").  Same character set
# Linux usernames allow, no metacharacters, so it can never become an option.
function ok_user(v)  { return (v ~ /^[A-Za-z_][A-Za-z0-9_-]*$/ && length(v) <= 32) }
function ok_name(v)  { return (v ~ /^[A-Za-z0-9_.-]+$/) }
# a UCI section id: a named section, or the anonymous form "uci show" prints
# ("@config[0]").  The engine sanitizes the id before using it as a file name,
# so the brackets are safe; without this a rule added with `uci add socat
# config` (no name) was parsed and then dropped as a "bad section id".
function ok_secid(v) { return (v ~ /^[A-Za-z0-9_.-]+$/) || (v ~ /^@[A-Za-z0-9_]+\[[0-9]+\]$/) }
function ok_flag(v)  { return (v == "" || v == "0" || v == "1") }
function ipport(v)   { v = plain_num(v); return (v ~ /^[0-9]+$/ && v + 0 >= 1 && v + 0 <= 65535) }
function ok_uint(v, lo, hi) { v = plain_num(v); return (v ~ /^[0-9]+$/ && v + 0 >= lo && v + 0 <= hi) }

# ---- per-rule schedule ------------------------------------------------------
# "HH:MM" -> minutes since midnight, or -1.  The engine always passes the
# current local time (dow/hm); without it a scheduled rule is skipped rather
# than guessed at (fail-closed: a forward must never run outside its window).
function sched_time(v,   h, m) {
	if (v !~ /^[0-9][0-9]:[0-9][0-9]$/) return -1
	h = substr(v, 1, 2) + 0
	m = substr(v, 4, 2) + 0
	if (h > 23 || m > 59) return -1
	return h * 60 + m
}

# "1-5", "6,7", "1,3-5"; ISO weekdays, Monday=1.  Empty = every day.  Fills
# the global SDAY[1..7]; returns 0 when the field is not a valid day list.
function sched_days(v,   n, i, j, p, a, b, arr) {
	for (i = 1; i <= 7; i++) SDAY[i] = 0
	if (v == "") {
		for (i = 1; i <= 7; i++) SDAY[i] = 1
		return 1
	}
	n = split(v, arr, ",")
	if (n < 1 || n > 7) return 0
	for (i = 1; i <= n; i++) {
		p = arr[i]
		gsub(/[ \t]/, "", p)
		if (p ~ /^[1-7]$/) { SDAY[p + 0] = 1; continue }
		if (p ~ /^[1-7]-[1-7]$/) {
			a = substr(p, 1, 1) + 0
			b = substr(p, 3, 1) + 0
			if (a > b) return 0
			for (j = a; j <= b; j++) SDAY[j] = 1
			continue
		}
		return 0
	}
	return 1
}

# Inside the window?  start == end means all day; start > end crosses
# midnight, and the early part then belongs to the previous day's schedule.
function sched_inside(ss, se, dow, hm,   prev) {
	if (ss == se) return SDAY[dow + 0]
	if (ss < se) return (hm >= ss && hm < se && SDAY[dow + 0])
	prev = dow - 1
	if (prev < 1) prev = 7
	return ((hm >= ss && SDAY[dow + 0]) || (hm < se && SDAY[prev]))
}
# absolute filesystem path (certificate/key/unix socket), no traversal
function ok_path(v) {
	return (v ~ /^\//) && (v ~ /^[A-Za-z0-9._\/-]+$/) && (index(v, "..") == 0)
}
# A listen socket is created and (when stale) deleted by root.  Keep it inside
# a runtime/tmp tree: an arbitrary path would let a rule point root's unlink at
# /etc/shadow.  /var/run and /run are /tmp on OpenWrt.
function ok_socket_path(v) {
	if (!ok_path(v)) return 0
	if (substr(v, 1, 9) == "/var/run/") return (length(v) > 9)
	if (substr(v, 1, 5) == "/run/") return (length(v) > 5)
	if (substr(v, 1, 5) == "/tmp/") return (length(v) > 5)
	return 0
}
# IPv4 multicast group 224.0.0.0 - 239.255.255.255
function ok_mgroup(v,  o) {
	if (v !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
	split(v, o, ".")
	if (o[1] + 0 < 224 || o[1] + 0 > 239) return 0
	if (o[2] + 0 > 255 || o[3] + 0 > 255 || o[4] + 0 > 255) return 0
	return 1
}

# A peer allowlist entry: "10.0.0.0/8" or "[2001:db8::]/32".  Brackets are
# added back for a bare IPv6 literal because socat's range= needs them, and a
# hostname is deliberately not accepted (it would resolve at bind time and
# silently widen the rule).
function ok_v4(s,  o, i, p) {
	if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
	split(s, o, ".")
	# plain_num() first: "+0" coercion of a leading-zero octet is
	# implementation-defined (BusyBox awk reads octal, gawk decimal), so
	# "0377" must be rejected as 377 > 255 on every awk, not accepted as
	# 255 on the router and refused on the test host.
	for (i = 1; i <= 4; i++) {
		p = plain_num(o[i])
		if (length(p) > 3 || p + 0 > 255) return 0
	}
	return 1
}

function norm_v4(s,  o, i, r) {
	split(s, o, ".")
	r = plain_num(o[1])
	for (i = 2; i <= 4; i++) r = r "." plain_num(o[i])
	return r
}

# Strict IPv6 literal: 1-4 hex digits per group, at most one "::"
# compression, no leading/trailing single colon, and (without "::")
# exactly 8 groups - an embedded dotted-quad tail counts as two.  A
# character-class check alone let ":::1", "1:2:3:4:5:6:7:8:9" and
# "12345::" through to the socat command line (dead listener) and, in
# bare form, into the firewall file (one bad src_ip fails fw4 check
# and the engine then removes *all* of our accept rules).
function ok_v6addr(a,  n, parts, i, p, ng, dc, tmp, at) {
	if (a !~ /:/) return 0
	if (a ~ /:::/) return 0
	if (substr(a, 1, 1) == ":" && substr(a, 1, 2) != "::") return 0
	if (substr(a, length(a), 1) == ":" && substr(a, length(a) - 1, 2) != "::") return 0
	dc = 0
	tmp = a
	while ((at = index(tmp, "::")) > 0) { dc++; tmp = substr(tmp, at + 2) }
	if (dc > 1) return 0
	n = split(a, parts, ":")
	ng = 0
	for (i = 1; i <= n; i++) {
		p = parts[i]
		if (p == "") continue
		if (p ~ /\./) {
			if (i != n || !ok_v4(p)) return 0
			ng += 2
			continue
		}
		if (p !~ /^[0-9A-Fa-f]{1,4}$/) return 0
		ng++
	}
	if (dc == 0) return (ng == 8)
	return (ng <= 7)
}

function norm_v6addr(a,  n, parts, i, r) {
	if (a ~ /\./) {
		n = split(a, parts, ":")
		parts[n] = norm_v4(parts[n])
		r = parts[1]
		for (i = 2; i <= n; i++) r = r ":" parts[i]
		return r
	}
	return a
}

function ok_cidr(v,  n, a, b, pb) {
	n = index(v, "/")
	if (n == 0) return 0
	a = substr(v, 1, n - 1)
	b = substr(v, n + 1)
	pb = plain_num(b)
	if (b !~ /^[0-9]+$/ || length(pb) > 3) return 0
	b = pb + 0
	if (a ~ /:/) {
		if (substr(a, 1, 1) == "[" && substr(a, length(a), 1) == "]")
			a = substr(a, 2, length(a) - 2)
		if (!ok_v6addr(a)) return 0
		return (b <= 128)
	}
	if (!ok_v4(a)) return 0
	return (b <= 32)
}

# "a,b , c" -> ",range=a,range=b,range=c"; sets CIDR_ERR on a bad entry.
# Empty entries are ignored; the count is capped so the command line stays
# bounded even if the field is pasted full of networks.
function cidr_opts(v,  arr, n, i, item, at, addr, pfx) {
	CIDR_ERR = ""; SRC4 = ""; SRC6 = ""; SRC4F = ""; SRC6F = ""
	if (v == "") return 0
	n = split(v, arr, ",")
	if (n > 16) { CIDR_ERR = "too many source ranges (max 16)"; return 0 }
	for (i = 1; i <= n; i++) {
		item = arr[i]
		gsub(/^[ \t]+/, "", item)
		gsub(/[ \t]+$/, "", item)
		if (item == "") continue
		if (!ok_cidr(item)) { CIDR_ERR = "bad source range, skip"; return 0 }
		at = index(item, "/")
		addr = substr(item, 1, at - 1)
		# Normalise every number before it is printed: socat reads a
		# leading-zero octet as octal (inet_aton) while nft/fw4 read it
		# as decimal, so a padded range would mean different networks
		# to the listener and to the firewall.
		pfx = plain_num(substr(item, at + 1)) + 0
		if (addr ~ /:/) {
			if (substr(addr, 1, 1) == "[") addr = substr(addr, 2, length(addr) - 2)
			addr = norm_v6addr(addr)
			SRC6 = SRC6 ",range=[" addr "]/" pfx
			SRC6F = SRC6F "," addr "/" pfx
		} else {
			addr = norm_v4(addr)
			SRC4 = SRC4 ",range=" addr "/" pfx
			SRC4F = SRC4F "," addr "/" pfx
		}
	}
	return 1
}

# awk's numeric coercion of a leading-zero string is implementation-defined:
# gawk and mawk read "0443" as 443, BusyBox awk as octal 291.  The router runs
# BusyBox awk, so a padded port must be normalised as a *string* - with "+ 0"
# it would silently become a different port on the device.
function plain_num(v) {
	sub(/^0+/, "", v)
	if (v == "") v = "0"
	return v
}

# listen_port may be a single port ("443") or a range ("30000-30010").
# Returns 0 and sets LP_FROM/LP_TO (plain decimals) on success.
# A range is expanded into one listener per port, so the span is capped: a
# typo like "1000-99999" must not turn into ~100k workers.  LP_CLAMPED is set
# when the cap kicked in so the caller can warn.
function lport_parse(v,  a, b, n) {
	LP_FROM = ""; LP_TO = ""; LP_CLAMPED = 0
	n = index(v, "-")
	if (n > 0) {
		a = substr(v, 1, n - 1); b = substr(v, n + 1)
		if (a !~ /^[0-9]+$/ || b !~ /^[0-9]+$/) return 1
		a = plain_num(a); b = plain_num(b)
		# plain_num() returns a string, so coerce for the bounds check:
		# without this "8080" > 65535 is a lexical comparison
		a = a + 0; b = b + 0
		if (a < 1 || b > 65535 || a > b) return 1
		if (b - a + 1 > LPORT_CAP) { b = a + LPORT_CAP - 1; LP_CLAMPED = 1 }
	}
	else {
		if (v !~ /^[0-9]+$/) return 1
		a = plain_num(v) + 0
		b = a
		if (a < 1 || b > 65535) return 1
	}
	LP_FROM = a; LP_TO = b
	return 0
}

# socat address host part: brackets are only valid around a *literal* IPv6
# address.  A hostname must go in unbracketed ("TCP6:example.org:80") or socat
# treats the brackets as part of the address and fails to resolve it — the
# "IPv6 domain silently does not forward" class of bug.
function dial_host(h) { return (h ~ /:/) ? "[" h "]" : h }

function emit(sid, kind, port, cmd,  key, dom, path, ci) {
	# One owner per listen socket: a second rule claiming the same
	# (protocol family, port) - or the same unix path - would only fail
	# to bind, flap against auto-stop, and still open the firewall port
	# (the fw line follows EMIT4/EMIT6 below).  The later rule is warned
	# about and skipped instead; the first one keeps the socket.
	# Multicast receivers are keyed by group too: several RECVFROM
	# listeners may share a port for *different* groups legitimately.
	if (kind == "unix") {
		ci = index(cmd, "UNIX-LISTEN:")
		path = substr(cmd, ci + 12)
		ci = index(path, ",")
		if (ci > 0) path = substr(path, 1, ci - 1)
		dom = "unix:" path
	} else if (kind == "tcp" || kind == "ssltcp") {
		dom = "t4:" port
	} else if (kind == "tcp6") {
		dom = "t6:" port
	} else if (kind == "udp") {
		dom = "u4:" port
		ci = index(cmd, "ip-add-membership=")
		if (ci > 0) {
			path = substr(cmd, ci + 18)
			ci = index(path, ":")
			if (ci > 0) dom = "u4m:" port ":" substr(path, 1, ci - 1)
		}
	} else {
		dom = "u6:" port
	}
	if (dom in LISTEN_USED) {
		if (!(sid SUBSEP dom in CONFL_WARNED)) {
			CONFL_WARNED[sid SUBSEP dom] = 1
			if (kind == "unix")
				warn(sid, "unix socket " path " already used by " LISTEN_USED[dom] ", skip")
			else
				warn(sid, "listen port " port " already used by " LISTEN_USED[dom] ", skip")
		}
		return
	}
	LISTEN_USED[dom] = sid
	key = cmd
	gsub(/ /, "", key)
	print sid "\t" kind "\t" port "\t" key "\t" cmd > desf
	if (kind == "tcp" || kind == "ssltcp" || kind == "udp") EMIT4 = 1
	if (kind == "tcp6" || kind == "udp6") EMIT6 = 1
}

# Global socat options go before the two addresses:
#   -T<n>   transfer timeout (per rule)
#   -ls -d  route socat's log through syslog (per rule "system_log")
#   -d -d   verbose transfer log (per rule "conn_log"; the engine captures
#           stderr in $RUNDIR/err and the UI tails it)
function build_cmd(addr,  o) {
	o = socat
	if (TMO != "")
		o = o " -T" TMO
	if (SYSLOG_ON == "1")
		o = o " -ls -d"
	if (CONNLOG == "1")
		o = o " -d -d"
	return o " " addr
}

BEGIN {
	FS = "\n"
	sq = sprintf("%c", 39)      # '
	bs = sprintf("%c", 92)      # backslash
	esc = sq bs sq sq           # UCI escaped quote: '\''
	nsec = 0
	NRAW = 0
	pending = 0
	cur = ""
	KA = "keepalive,keepidle=60,keepintvl=10,keepcnt=5"
	# max listeners one rule may spawn through a port range
	LPORT_CAP = 256
	if (ipv6 == "" || ipv6 == "-") ipv6 = ""
	# Rules with a temporary stop marker are left out entirely: no listener,
	# and no WAN port either (the firewall sync follows this file).
	if (pausef != "") {
		while ((getline pl < pausef) > 0) {
			split(pl, pf, "\t")
			if (pf[1] != "") PAUSED[pf[1]] = 1
		}
		close(pausef)
	}
	# Rules the engine gave up on (repeated start failures) are skipped like a
	# pause, so they keep no listener and no WAN port.  The marker is removed
	# by the engine when the rule is edited, disabled or resumed.
	if (stopf != "") {
		while ((getline sl < stopf) > 0) {
			split(sl, sf, "\t")
			if (sf[1] != "") STOPPED[sf[1]] = 1
		}
		close(stopf)
	}
}

# 1 when s ends inside an unclosed single-quoted UCI value.  A raw newline
# inside a value splits one `uci show` line into several physical lines;
# joining the continuations back keeps such a value one value (its
# validators then reject it) instead of letting the tail parse as fresh
# lines - up to a whole smuggled-in section.  The UCI quote escape is
# '\'' (close, escaped quote, reopen); the scan skips it as one unit.
function quote_open(s,   i, c, inq) {
	inq = 0
	for (i = 1; i <= length(s); i++) {
		c = substr(s, i, 1)
		if (c != sq) continue
		if (substr(s, i, 4) == esc) { i += 3; continue }
		inq = !inq
	}
	return inq
}

function parse_line(line,   rest,eq,val,lhs,dot,sec,optname,i) {
	if (substr(line, 1, 6) != "socat.")
		return
	rest = substr(line, 7)
	eq = index(rest, "=")
	if (eq == 0)
		return
	lhs = substr(rest, 1, eq - 1)
	val = unq(substr(rest, eq + 1))
	# header only when options follow it (see the pass-1 loop): an option
	# whose value is the word "config" must not become a section
	if (val == "config" && (lhs in owns)) {
		# A repeated section header (hand-edited UCI) must not emit the
		# rule twice: the global V table already holds the latest
		# values, so register the section once and let its following
		# options overwrite.
		if (!(lhs in SEC_SEEN)) {
			SEC_SEEN[lhs] = 1
			secs[++nsec] = lhs
		}
		return
	}
	# option line: split on the LAST dot (option names never contain one)
	dot = 0
	for (i = length(lhs); i > 0; i--)
		if (substr(lhs, i, 1) == ".") { dot = i; break }
	if (dot == 0)
		return
	sec = substr(lhs, 1, dot - 1)
	optname = substr(lhs, dot + 1)
	if (optname !~ /^[a-z][a-z0-9_]*$/)
		return
	V[sec, optname] = val
}

{
	if (pending) {
		cur = cur "\n" $0
	} else {
		cur = $0
	}
	if (quote_open(cur)) {
		pending = 1
		next
	}
	pending = 0
	raw[++NRAW] = cur
	cur = ""
}

END {
	if (pending) raw[++NRAW] = cur
	# A header is "socat.<lhs>=config" only when options follow it
	# ("socat.<lhs>.<opt>=..."), so collect those prefixes first.
	for (n = 1; n <= NRAW; n++) {
		l = raw[n]
		if (substr(l, 1, 6) != "socat.") continue
		r = substr(l, 7)
		e = index(r, "=")
		if (e == 0) continue
		h = substr(r, 1, e - 1)
		d = 0
		for (i = length(h); i > 0; i--)
			if (substr(h, i, 1) == ".") { d = i; break }
		if (d > 0) owns[substr(h, 1, d - 1)] = 1
	}
	for (n = 1; n <= NRAW; n++)
		parse_line(raw[n])

	for (i = 1; i <= nsec; i++) {
		sid    = secs[i]
		proto  = V[sid, "proto"]
		lp     = V[sid, "listen_port"]
		dproto = V[sid, "dest_proto"]
		dip    = V[sid, "dest_ip"]
		dp     = V[sid, "dest_port"]
		fam    = V[sid, "family"]
		prox   = V[sid, "proxy"]
		pserv  = V[sid, "proxy_server"]
		pport  = V[sid, "proxy_port"]
		ra     = V[sid, "reuseaddr"]
		fa     = V[sid, "firewall_accept"]
		en     = V[sid, "enable"]
		# socket options
		nodelay = V[sid, "nodelay"]
		backlog = V[sid, "backlog"]
		maxkids = V[sid, "max_children"]
		tmo     = V[sid, "timeout"]
		syslog  = V[sid, "system_log"]
		kalive  = V[sid, "keepalive"]
		laddr   = V[sid, "listen_addr"]
		# process + connection options (socat ",user=" on the listener,
		# ",retry=" on the dial)
		uuser   = V[sid, "user"]
		rtry    = V[sid, "retry"]
		# tls / unix paths
		ucert   = V[sid, "ssl_cert"]
		ukey    = V[sid, "ssl_key"]
		ucafile = V[sid, "ssl_cafile"]
		uverify = V[sid, "ssl_verify"]
		if (uverify == "") uverify = "1"   # documented default: verify the target
		upath   = V[sid, "unix_path"]
		dupath  = V[sid, "dst_unix_path"]
		# multicast
		mcgrp   = V[sid, "mcast_group"]
		mcif    = V[sid, "mcast_iface"]
		mclip   = V[sid, "mcast_localip"]
		mcdgrp  = V[sid, "mcast_dst_group"]
		mcdp    = V[sid, "mcast_dst_port"]
		mcttl   = V[sid, "mcast_ttl"]
		mcloop  = V[sid, "mcast_loop"]
		# peer allowlist: comma separated CIDRs -> socat range= options
		srcallow = V[sid, "src_allow"]
		# per-rule schedule + verbose transfer log
		sdays    = V[sid, "sched_days"]
		sstart   = V[sid, "sched_start"]
		send     = V[sid, "sched_end"]
		connlog  = V[sid, "conn_log"]

		SCHED_ON = ""
		if (en == "")                      # missing enable == enabled (UI default)
			en = "1"
		if (en != "1") {
			if (en != "0")
				warn(sid, "enable must be 0 or 1, treating as disabled")
			continue
		}
		if (sid in PAUSED)                 # temporarily stopped from the UI
			continue
		if (sid in STOPPED)                # gave up after repeated start failures
			continue
		if (!ok_secid(sid))                { warn(sid, "bad section id, skip"); continue }

		# ---- schedule: only run inside the window -------------------------
		# An invalid schedule is fatal for the rule (fail-closed): running a
		# forward outside the window the user asked for is worse than a
		# visible "skipped" warning.  The state goes to $schedf so the UI can
		# say "scheduled off" instead of "down".
		if (sdays != "" || sstart != "" || send != "") {
			if (sstart == "" || send == "") {
				warn(sid, "schedule needs both sched_start and sched_end, skip")
				continue
			}
			ss = sched_time(sstart)
			se = sched_time(send)
			if (ss < 0)      { warn(sid, "bad sched_start (HH:MM), skip"); continue }
			if (se < 0)      { warn(sid, "bad sched_end (HH:MM), skip"); continue }
			if (!sched_days(sdays)) { warn(sid, "bad sched_days (1-7, e.g. 1-5), skip"); continue }
			if (dow == "" || hm == "") {
				warn(sid, "no local clock for the schedule, skip")
				continue
			}
			dw = dow + 0
			hmi = sched_time(hm)
			if (dw < 1 || dw > 7 || hmi < 0) {
				warn(sid, "bad local clock for the schedule, skip")
				continue
			}
			if (sched_inside(ss, se, dw, hmi))
				SC_STATE = "on"
			else
				SC_STATE = "off"
			if (SC_STATE == "off") {
				# "off" is final right away: the rule is skipped either
				# way, so publishing it here cannot lie.
				if (schedf != "")
					print sid "\t" SC_STATE > schedf
				continue
			}
			# "on" is published only after every later validation has
			# passed (just before the emit loop): a rule rejected for a
			# bad proto/port/target must not report "scheduled on".
			SCHED_ON = sid
		}
		if (!ok_flag(connlog))             { warn(sid, "bad conn_log, skip"); continue }
		CONNLOG = (connlog == "1") ? "1" : ""
		if (proto != "tcp" && proto != "udp" && proto != "ssl" && proto != "unix") {
			warn(sid, "bad proto, skip"); continue
		}
		if (proto == "unix" && (upath == "" || !ok_socket_path(upath))) {
			warn(sid, "bad unix_path (must be under /var/run, /run or /tmp), skip"); continue
		}
		# Peer allowlist (socat range=).  A unix socket has no peer address,
		# so the field only means something on a network listener.
		SRC4 = ""; SRC6 = ""; SRC4F = ""; SRC6F = ""; V4OK = 1; V6OK = 1
		if (srcallow != "") {
			if (proto == "unix")
				warn(sid, "source ranges need a network listener, ignored")
			else {
				cidr_opts(srcallow)
				if (CIDR_ERR != "") { warn(sid, CIDR_ERR ", skip"); continue }
				# A family with no entry is not "everyone": falling back to
				# open would silently widen the rule, so that listener is
				# dropped instead (warned below, with the allow-all CIDR).
				V4OK = (SRC4 != "")
				V6OK = (SRC6 != "")
			}
		}
		if (!ok_flag(nodelay))             { warn(sid, "bad nodelay, skip"); continue }
		if (!ok_flag(syslog))              { warn(sid, "bad system_log, skip"); continue }
		if (!ok_flag(kalive))              { warn(sid, "bad keepalive, skip"); continue }
		if (laddr != "" && !ok_host(laddr)) { warn(sid, "bad listen_addr, skip"); continue }
		# a dotted quad must be a real one (0377-style octets rejected)
		# and is normalized: socat reads leading zeros as octal, the
		# firewall as decimal, and bind= must agree with both
		if (laddr ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
			if (!ok_v4(laddr)) { warn(sid, "bad listen_addr, skip"); continue }
			laddr = norm_v4(laddr)
		}
		if (laddr ~ /:/ && fam != "6" && (proto == "tcp" || proto == "udp"))
			warn(sid, "listen_addr is IPv6-only - the IPv4 listener stays on the wildcard")
		if (uuser != "" && !ok_user(uuser)) { warn(sid, "bad user, skip"); continue }
		if (rtry != "" && !ok_uint(rtry, 0, 3600)) { warn(sid, "bad retry, skip"); continue }
		# validated here, not only inside the multicast-receive branch: on a
		# dest_proto=mcast rule mcast_iface reaches the *dial* address, and
		# that branch is not taken when no group is joined
		if (mcif != "" && !ok_name(mcif))  { warn(sid, "bad mcast_iface, skip"); continue }
		if (!ok_flag(ra))                  { warn(sid, "bad reuseaddr, skip"); continue }
		if (!ok_flag(fa))                  { warn(sid, "bad firewall_accept, treating as 0"); fa = "0" }
		if (!ok_flag(uverify))             { warn(sid, "bad ssl_verify, skip"); continue }
		if (!ok_flag(mcloop))              { warn(sid, "bad mcast_loop, skip"); continue }
		if (backlog != "" && !ok_uint(backlog, 1, 65535)) { warn(sid, "bad backlog, skip"); continue }
		if (maxkids != "" && !ok_uint(maxkids, 1, 1000))  { warn(sid, "bad max_children, skip"); continue }
		if (tmo != "" && !ok_uint(tmo, 1, 86400))          { warn(sid, "bad timeout, skip"); continue }
		if (mcttl != "" && !ok_uint(mcttl, 1, 255))        { warn(sid, "bad mcast_ttl, skip"); continue }
		if (mcttl != "") mcttl = plain_num(mcttl) + 0
		if (mcttl == "") mcttl = "1"
		if (proto == "ssl") {
			if (ucert == "" || !ok_path(ucert)) { warn(sid, "bad ssl_cert, skip"); continue }
			if (ukey  == "" || !ok_path(ukey))  { warn(sid, "bad ssl_key, skip"); continue }
		}
		# globals build_cmd prefixes
		TMO = (tmo != "") ? plain_num(tmo) + 0 : ""
		SYSLOG_ON = (syslog == "1") ? "1" : ""

		# ---- listen ports: none for unix, single port or range otherwise ---
		if (proto == "unix") {
			LP_FROM = 0; LP_TO = 0
		}
		else if (lport_parse(lp) != 0) { warn(sid, "bad listen port, skip"); continue }
		if (LP_CLAMPED) warn(sid, "port range larger than " LPORT_CAP " ports, clamped")

		# ",reuseaddr" for this rule.  Computed here, before it is first used:
		# the multicast address below needs it, and RA is a *global* awk
		# variable, so leaving the assignment further down made a multicast
		# listener inherit the previous rule's value (a rule with
		# reuseaddr=0 silently stripped it from the next rule's group join,
		# and the first rule of a config never got it at all).
		RA = ""
		if (ra == "" || ra == "1")
			RA = ",reuseaddr"

		# ---- multicast receive (udp only) ----------------------------------
		MC_RECV = ""
		if (mcgrp != "") {
			if (proto != "udp") {
				warn(sid, "multicast group needs proto=udp, ignored")
				mcgrp = ""
			}
			else if (!ok_mgroup(mcgrp)) { warn(sid, "bad mcast_group, skip"); continue }
			else if (mclip != "" && !ok_v4(mclip)) { warn(sid, "bad mcast_localip, skip"); continue }
			else {
				# ip-add-membership=<group>:<local ip> joins the group (0.0.0.0 =
				# let the kernel pick); bind=<group> keeps two rules on the
				# same port from receiving each other's stream;
				# so-bindtodevice pins the receive interface.
				mcgrp = norm_v4(mcgrp)
				if (mclip != "") mclip = norm_v4(mclip)
				lp_if = mclip
				if (lp_if == "") lp_if = "0.0.0.0"
				MC_RECV = ",ip-add-membership=" mcgrp ":" lp_if ",bind=" mcgrp
				if (mcif != "")
					MC_RECV = MC_RECV ",so-bindtodevice=" mcif
				MC_RECV = MC_RECV RA SRC4
			}
		}

		# ---- dial side ------------------------------------------------------
		if (dproto != "tcp4" && dproto != "udp4" && dproto != "tcp6" && dproto != "udp6" \
		    && dproto != "unix" && dproto != "ssl" && dproto != "mcast") {
			warn(sid, "bad dest_proto, skip"); continue
		}
		if (fam != "" && fam != "4" && fam != "6") { warn(sid, "bad family, skip"); continue }

		if (dproto == "unix") {
			if (dupath == "" || !ok_path(dupath)) { warn(sid, "bad dst_unix_path, skip"); continue }
			DIAL = "UNIX-CONNECT:" dupath
		}
		else if (dproto == "mcast") {
			if (!ok_mgroup(mcdgrp)) { warn(sid, "bad mcast_dst_group, skip"); continue }
			mcdgrp = norm_v4(mcdgrp)
			if (!ipport(mcdp))      { warn(sid, "bad mcast_dst_port, skip"); continue }
			mcdp = plain_num(mcdp) + 0
			# UDP4-DATAGRAM is send-only, so a relayed stream expects nothing back
			DIAL = "UDP4-DATAGRAM:" mcdgrp ":" mcdp
			if (mcif != "")
				DIAL = DIAL ",ip-multicast-if=" mcif
			DIAL = DIAL ",ip-multicast-ttl=" mcttl
			if (mcloop == "1")
				DIAL = DIAL ",ip-multicast-loop=1"
		}
		else if (dproto == "ssl") {
			if (dip == "" || !ok_host(dip)) { warn(sid, "bad dest_ip, skip"); continue }
			if (dip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
				if (!ok_v4(dip)) { warn(sid, "bad dest_ip, skip"); continue }
				dip = norm_v4(dip)
			}
			if (!ipport(dp))                { warn(sid, "bad dest_port, skip"); continue }
			dp = plain_num(dp) + 0
			DIAL = "OPENSSL:" dial_host(dip) ":" dp
			if (uverify == "1") {
				# verify=1 without cafile uses the system CA store.  A dial
				# that silently skips validation is the default attack
				# surface, so "verify" is only off when it is explicitly 0.
				if (ucafile != "") {
					if (!ok_path(ucafile)) { warn(sid, "bad ssl_cafile, skip"); continue }
					DIAL = DIAL ",verify=1,cafile=" ucafile
				}
				else
					DIAL = DIAL ",verify=1"
			}
			else
				DIAL = DIAL ",verify=0"
		}
		else {
			if (dp == "" || !ipport(dp))    { warn(sid, "bad dest_port, skip"); continue }
			dp = plain_num(dp) + 0
			if (dip == "" || !ok_host(dip)) { warn(sid, "bad dest_ip, skip"); continue }
			# A v6 literal in a v4 address is accepted by socat at bind time
			# and then fails on every connection ("TCP4: wrong number of
			# parameters"), so the rule would look healthy and forward nothing.
			if (dip ~ /:/ && (dproto == "tcp4" || dproto == "udp4")) {
				warn(sid, "an IPv6 target needs dest_proto tcp6/udp6/ssl, skip")
				continue
			}
			# ...and its mirror image: getaddrinfo with AF_INET6 rejects a v4
			# literal on every connection ("Address family for hostname not
			# supported"), so the listener binds fine and the rule forwards
			# nothing while looking healthy.
			if (dip !~ /:/ && dip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ \
			    && (dproto == "tcp6" || dproto == "udp6")) {
				warn(sid, "an IPv4 target needs dest_proto tcp4/udp4, skip")
				continue
			}

			# dotted-quad destinations: strict-validate and normalize
			# (see the ssl branch) before any dial address is built
			if (dip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
				if (!ok_v4(dip)) { warn(sid, "bad dest_ip, skip"); continue }
				dip = norm_v4(dip)
			}
			if (prox != "" && prox != "none") {
				if (dproto != "tcp4") { warn(sid, "proxy only valid with tcp4 target, skip"); continue }
				if (pserv == "") pserv = "127.0.0.1"
				if (pport == "") pport = "1080"
				if (!ipport(pport))          { warn(sid, "bad proxy_port, skip"); continue }
				pport = plain_num(pport) + 0
				if (!ok_host(pserv))         { warn(sid, "bad proxy_server, skip"); continue }
				if (pserv ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
					if (!ok_v4(pserv)) { warn(sid, "bad proxy_server, skip"); continue }
					pserv = norm_v4(pserv)
				}
				# the proxy address is "SOCKS4A:<proxy>:<host>:<port>", so a v6
				# literal in the proxy field adds the colons the parser counts
				# fields on and socat refuses the address outright
				if (pserv ~ /:/)             { warn(sid, "proxy_server cannot be an IPv6 address, skip"); continue }
				if (prox == "socks4" || prox == "socks4a")
					DIAL = "SOCKS4A:" pserv ":" dip ":" dp ",socksport=" pport
				else if (prox == "http" || prox == "proxy")
					DIAL = "PROXY:" pserv ":" dip ":" dp ",proxyport=" pport
				else { warn(sid, "unknown proxy, skip"); continue }
			}
			else if (dproto == "tcp4") DIAL = "TCP4:" dip ":" dp
			else if (dproto == "udp4") DIAL = "UDP4:" dip ":" dp
			else if (dproto == "tcp6") DIAL = "TCP6:" dial_host(dip) ":" dp
			else                      DIAL = "UDP6:" dial_host(dip) ":" dp
		}

		# TCP_NODELAY on the dial side too (the listener carries its own copy)
		ND = ""
		if (nodelay == "1" && (dproto == "tcp4" || dproto == "tcp6"))
			ND = ",nodelay"

		# the listener's children run as this user (drop privileges after the
		# socket is open).  Empty = leave it alone (root).
		USR = ""
		if (uuser != "")
			USR = ",user=" uuser

		# ",retry=N": keep dialling a target that is not up yet instead of
		# giving up and dropping the connection.  Seconds, 0 = socat default.
		# Only for connection-oriented dials: socat rejects the option on a
		# UDP address ("retry not supported with this address type"), which
		# would kill every udp rule that set it.
		RTY = ""
		if (rtry != "" && plain_num(rtry) + 0 > 0 &&
		    dproto != "udp4" && dproto != "udp6" && dproto != "mcast")
			RTY = ",retry=" plain_num(rtry)

		# keepalive is on by default (a rule may switch it off)
		KAD = ""
		if (kalive != "0")
			KAD = "," KA

		# ...but a unix socket has no TCP keepalive: socat rejects the option
		# ("keepidle not supported with this address type")
		KADL = KAD
		if (dproto == "unix")
			KADL = ""

		# bind the listener to one local address; a v6 literal replaces the
		# automatic WAN IPv6 bind, a v4 literal is used as-is
		BIND4 = ""
		BIND6 = ""
		if (laddr != "") {
			if (laddr ~ /:/) BIND6 = ",bind=" laddr ",ip-freebind=1"
			else             BIND4 = ",bind=" laddr
		}

		# listener tuning options (tcp/ssl).  ",nodelay" must not reach a UDP
		# listener: socat refuses the option on UDP-LISTEN ("option "nodelay"
		# not supported with this address type") and the whole rule would die
		# on start, exactly like unix+keepalive and udp+retry before it.
		LOPT = ""
		if (nodelay == "1" && (proto == "tcp" || proto == "ssl"))
			LOPT = LOPT ",nodelay"
		if (backlog != "" && (proto == "tcp" || proto == "ssl"))
			LOPT = LOPT ",backlog=" plain_num(backlog) + 0
		if (maxkids != "" && (proto == "tcp" || proto == "ssl"))
			LOPT = LOPT ",max-children=" plain_num(maxkids) + 0

		# per-rule warnings: only once, not once per port
		if (fam == "6" && ipv6 == "" && proto != "unix")
			warn(sid, "IPv6-only listen but no WAN IPv6 address")
		if (laddr != "" && MC_RECV != "")
			warn(sid, "listen_addr is ignored on a multicast listener (bind=group is used)")
		# socat refuses bind= on a UDP6 listener ("port specification not allowed
		# in this bind option"), so a v6 listen_addr on a udp rule cannot be
		# honoured: say so instead of silently binding every v6 address
		if (proto == "udp" && MC_RECV == "" && laddr != "" && BIND6 != "")
			warn(sid, "listen_addr is ignored on an IPv6 UDP listener (socat limitation)")
		# Without a bind= the UDP6 listener sits on the v6 wildcard: LAN
		# and ULA peers can reach the forward too, and only the firewall
		# zone stands in between.  That asymmetric exposure (TCP6 binds
		# the WAN address) deserves a standing warning, not silence.
		if (proto == "udp" && MC_RECV == "" && fam != "4" && V6OK && ipv6 != "")
			warn(sid, "IPv6 UDP listener binds :: (socat has no bind= on UDP6-LISTEN)")
		# socat has no IPv6-capable OpenSSL listener (see the emit block), so an
		# explicit family=6 TLS rule cannot be honoured at all: skipping it with a
		# warning is better than starting a listener that dies on start.
		if (proto == "ssl") {
			if (fam == "6") {
				warn(sid, "TLS cannot listen on IPv6 with this socat, rule skipped")
				continue
			}
			if (fam != "4")
				warn(sid, "TLS listens on IPv4 only with this socat")
		}
		# multicast receive is UDP4-only (ip-add-membership on a v4 group), so
		# an IPv6-only multicast rule would produce no listener at all
		if (proto == "udp" && mcgrp != "" && fam == "6") {
			warn(sid, "multicast cannot listen on IPv6, rule skipped")
			continue
		}
		# socat's OpenSSL listener has no IPv6 capability, so a v6 listen_addr
		# on a TLS rule is dropped by the emit block; say so instead of binding
		# every IPv4 address without a word
		if (proto == "ssl" && BIND6 != "")
			warn(sid, "listen_addr is ignored on a TLS listener (IPv4 only)")
		# asking for certificate verification without a CA file is fine: socat
		# then uses the system trust store.  Only an explicit ssl_verify=0
		# turns validation off.
		if (dproto == "ssl" && uverify != "1" && uverify != "0")
			warn(sid, "ssl_verify must be 0 or 1, treating as 0")

		if (srcallow != "" && proto != "unix") {
			if (!V4OK && fam != "6")
				warn(sid, "source allowlist has no IPv4 range, IPv4 listener skipped (use 0.0.0.0/0 to allow all)")
			if (!V6OK && fam != "4" && ipv6 != "" && proto != "ssl")
				warn(sid, "source allowlist has no IPv6 range, IPv6 listener skipped (use ::/0 to allow all)")
			if (!V4OK && proto == "ssl")
				continue
		}

		# Every validation passed: a deferred "scheduled on" may publish now.
		if (SCHED_ON != "" && schedf != "")
			print SCHED_ON "\ton" > schedf

		for (lp = LP_FROM; lp <= LP_TO; lp++) {
			EMIT4 = 0; EMIT6 = 0
			if (proto == "unix") {
				# no port at all: one listener on the socket path, then done.
				# The engine removes a stale socket (kill -9 leaves one) and
				# refuses to start if the path exists and is not a socket, so
				# socat itself does not need unlink-early here.
				emit(sid, "unix", "-", build_cmd("UNIX-LISTEN:" upath ",fork" RA USR " " DIAL ND RTY KADL))
				break
			}
			if (proto == "tcp") {
				# ",pf=ip4" is not decoration: socat 1.8.0.0 (Ubuntu 24.04,
				# Debian 13) made a bare "TCP-LISTEN:port" a *dual-stack*
				# listener (AF_INET6 "::" with v6only=0), which then owns the
				# port for every IPv6 address as well — so the rule's own
				# TCP6-LISTEN with "bind=<wan v6>" died with "Address already in
				# use" and the rule stayed partial forever.  1.7.4 and 1.8.1
				# (OpenWrt) listen on 0.0.0.0, where pf=ip4 is a no-op, so
				# pinning it keeps the command identical in effect across
				# versions.
				if (fam != "6" && V4OK)
					emit(sid, "tcp", lp, build_cmd("TCP-LISTEN:" lp ",pf=ip4,fork" RA BIND4 LOPT KAD USR SRC4 " " DIAL ND RTY KADL))
				if (fam != "4" && V6OK && (ipv6 != "" || BIND6 != "")) {
					B6 = BIND6
					if (B6 == "") B6 = ",bind=" ipv6 ",ip-freebind=1"
					emit(sid, "tcp6", lp, build_cmd("TCP6-LISTEN:" lp ",fork" RA LOPT B6 KAD USR SRC6 " " DIAL ND RTY KADL))
				}
			}
			else if (proto == "ssl") {
				# socat's OPENSSL-LISTEN cannot listen on IPv6 at all: every v6
				# form of bind= (a literal, bracketed, or "::") fails with
				# getaddrinfo EAI_ADDRFAMILY, and without a bind it binds IPv4
				# only (1.7.4/1.8.1; 1.8.0.0 binds the whole v6 wildcard, which
				# also hides the worker from the engine — it looks for a TLS
				# listener in the IPv4 table — so pf=ip4 pins it back).  A second
				# OpenSSL listener for IPv6 would therefore die
				# on start and leave the rule "partial" forever with a
				# getaddrinfo error, so only the v4 listener is emitted and the
				# narrowing is warned about (the listener block above turned an
				# explicit family=6 into a skip, because that cannot be honoured).
				if (V4OK)
					emit(sid, "ssltcp", lp, build_cmd("OPENSSL-LISTEN:" lp ",pf=ip4,cert=" ucert ",key=" ukey ",verify=0,fork" RA BIND4 LOPT KAD USR SRC4 " " DIAL ND RTY KADL))
			}
			else {
				if (MC_RECV != "") {
					# multicast receive: RECVFROM + fork hands each datagram to a
					# child while the listener itself keeps running
					if (fam != "6" && V4OK)
						emit(sid, "udp", lp, build_cmd("UDP4-RECVFROM:" lp MC_RECV ",fork" USR SRC4 " " DIAL))
				}
				else {
					if (fam != "6" && V4OK)
						# ",pf=ip4" is not decoration: socat 1.8.0.0 (Ubuntu 24.04,
						# Debian 13) refuses a bare "UDP-LISTEN:port" with
						# "xioopen_ipdgram_listen(): unknown address family 0", while
						# UDP6-LISTEN and UDP4-RECVFROM carry the family in their name.
						# Pinning it costs nothing on 1.7.4 and 1.8.1 and keeps the
						# command portable across the socat versions the suite runs on.
						emit(sid, "udp", lp, build_cmd("UDP-LISTEN:" lp ",pf=ip4,fork" BIND4 LOPT USR SRC4 " " DIAL))
					# NB: socat rejects bind= on UDP6-LISTEN ("port specification not
					# allowed in this bind option"), and a plain UDP6-LISTEN binds the
					# v6 wildcard (v6only), so it coexists with the v4 listener.
					if (fam != "4" && V6OK && ipv6 != "")
						emit(sid, "udp6", lp, build_cmd("UDP6-LISTEN:" lp ",fork" USR SRC6 " " DIAL))
				}
			}

			# (a unix listener breaks out of this loop above, so it never
			# reaches this line: it opens no port on the wire)
			# Missing firewall_accept means "do not open the WAN": the UI
			# writes 0 explicitly, so only an explicit 1 may open a port.
		# A firewall port without a listener is a hole, not a convenience:
		# publish only the families that really got a listener this port.
		if (fa == "1" && (EMIT4 || EMIT6))
			print ((proto == "ssl") ? "tcp" : proto) "\t" lp "\t" \
				(!EMIT4 || SRC4F == "" ? "-" : substr(SRC4F, 2)) "\t" \
				(!EMIT6 || SRC6F == "" ? "-" : substr(SRC6F, 2)) > fwf
		}
		# joining a multicast group needs IGMP accepted on the WAN zones
		if (mcgrp != "" && fa == "1")
			print "igmp\t-\t-\t-" > fwf
	}
}
