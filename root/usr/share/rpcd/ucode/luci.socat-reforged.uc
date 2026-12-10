#!/usr/bin/env ucode

'use strict';

import { readfile, writefile, popen } from 'fs';
import * as fs from 'fs';
import { cursor } from 'uci';

/*
 * rpcd / ubus backend for luci-app-socat-reforged.
 *
 * The LuCI view talks to this ubus object instead of shelling out to
 * netstat/ps on every poll. rpcd-mod-ucode loads every .uc file below
 * /usr/share/rpcd/ucode/ and registers the objects each one returns.
 *
 * Methods (all return plain JSON):
 *
 *   status()              engine + per-rule live state (+ why a rule is down)
 *   test{...}             reachability test for one destination
 *   start / stop / restart
 *   reload                per-rule reconcile (only changed rules restart)
 *   rule_restart{sid}     restart exactly one rule
 *   rule_pause{sid,minutes} / rule_resume{sid}   temporary stop
 *   peers{sid}            established TCP peers of one rule
 *   rule_log{sid,lines}   tail of one rule's captured socat stderr
 *   migrate_scan          candidate rules from fw4 redirects + legacy socat
 *   log{lines}            tail of the engine's persistent log file
 *   log_clear             truncate that file
 *   update_check{force}   latest GitHub release vs the installed version
 *   update_install        download + install it (detached job)
 *   update_status         progress of that job (state file + log tail)
 *
 * This runs as root inside rpcd; which session may call which method is
 * governed by /usr/share/rpcd/acl.d/luci-app-socat-reforged.json.
 */

const HB_FILE   = '/var/run/socat-reforged.hb';
const STATE_FILE = '/var/run/socat-reforged/state';
const ENGINE_ALIVE = '/var/run/socat-reforged/engine.alive';
const PAUSEDIR   = '/var/run/socat-reforged/pause';
const SCHED_FILE = '/var/run/socat-reforged/scheduled';
const ERRDIR     = '/var/run/socat-reforged/err';
const AUTOSTOPDIR = '/var/run/socat-reforged/autostop';
const STARTSDIR  = '/var/run/socat-reforged/starts';
const TRAFDIR   = '/var/run/socat-reforged/traffic';  /* r<N>.dat samples */
const TRAFMAP   = '/var/run/socat-reforged/traffic.map'; /* r<N> -> sid */
const TRAF_POINTS = 240;                           /* points the sparkline gets */
const TRAFLIVE  = '/var/run/socat-reforged/traffic.live';  /* last live read */
const TRAFOK_FILE = '/var/run/socat-reforged/traffic.ok';  /* engine installed it */
const LOG_FILE  = '/var/log/socat-reforged.log';   /* engine's own log */
const LOG_LINES = 300;                             /* lines one call returns */
const RULE_LOG_LINES = 120;                        /* per-rule stderr tail */
const RULE_LOG_MAX = 400;                          /* hard cap for a caller */
const ENGINE   = '/etc/socat-boot.sh';
const CTL      = '/usr/libexec/socat-reforged-ctl';
const RELOAD   = '/usr/libexec/socat-reforged-reload';
const UCI_CFG  = 'socat';

const uci = cursor();

/* ---------------------------------------------------------------- helpers */

function read_trim(path) {
	const s = readfile(path);
	return (s == null) ? '' : trim(s);
}

function shell(cmd) {
	const p = popen(cmd, 'r');
	return p ? (p.read('all') ?? '') : '';
}

function shell_rc(cmd) {
	const p = popen(cmd, 'r');
	if (!p)
		return -1;
	p.read('all');
	return p.close();
}

/* rpcd's environment is not ours: keep the tool lookup explicit so a worker
 * count never depends on how rpcd was started. */
const SAFE_PATH = 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin ';

/* Bound control commands: a wedged init script must not hang the ubus call
 * (and with it the page) forever.  `timeout` is a BusyBox applet on OpenWrt
 * and coreutils elsewhere; probe once and fail open when it is absent. */
let timeout_prefix = null;
function cmd_timeout(cmd, secs) {
	if (timeout_prefix == null)
		timeout_prefix = (shell(SAFE_PATH + 'command -v timeout 2>/dev/null') != '') ? 'timeout ' : '';
	return (timeout_prefix != '') ? timeout_prefix + secs + 's ' + cmd : cmd;
}

function shellquote(s) {
	return "'" + replace(s ?? '', "'", "'\\''") + "'";
}

/* int() swallows trailing garbage ("1,sp=1" -> 1): require a real number. */
function to_int(v) {
	const t = sprintf('%s', v ?? '');   /* no global string constructor in ucode */
	if (match(t, /^-?[0-9]+(\.[0-9]+)?$/) == null)
		return 0;
	const n = int(t);
	return (n == null || n !== n) ? 0 : n;
}

/* Live byte counters straight out of nft.  The engine's ring is a 15 s
 * average, which is too coarse for a page that polls every 5 s: the number
 * would sit still for two polls and then jump. */
function read_counters() {
	const out = {};
	if (readfile(TRAFOK_FILE) == null)
		return out;
	const raw = shell(SAFE_PATH + 'nft -j list table inet socat_reforged 2>/dev/null');
	if (!raw)
		return out;
	let doc;
	try { doc = json(raw); }
	catch (e) { return out; }
	if (doc == null || doc.nftables == null)
		return out;
	for (let o in doc.nftables) {
		if (o.rule == null || o.rule.comment == null)
			continue;
		for (let e in o.rule.expr) {
			if (e.counter != null) {
				out[o.rule.comment] = to_int(e.counter.bytes);
				break;
			}
		}
	}
	return out;
}

/* bytes/s over the window since the previous poll.  A window shorter than a
 * second (two tabs polling) or longer than the poll timeout (page was closed)
 * is not a rate, so it is dropped and the caller falls back to the ring. */
function live_rates(counters, now) {
	const prev = {};
	for (let line in split(read_trim(TRAFLIVE), '\n')) {
		const p = split(line, '\t');
		if (length(p) >= 3)
			prev[p[1]] = { t: to_int(p[0]), b: to_int(p[2]) };
	}
	const out = {};
	const keep = [];
	for (let key in counters) {
		const cur = counters[key];
		push(keep, sprintf('%d\t%s\t%d', now, key, cur));
		const p = prev[key];
		if (p == null)
			continue;
		const dt = now - p.t;
		if (dt < 1 || dt > 30)
			continue;
		const db = cur - p.b;
		if (db < 0)                       /* the table was rebuilt */
			continue;
		out[key] = db / dt;
	}
	writefile(TRAFLIVE, length(keep) ? sprintf('%s\n', join('\n', keep)) : '');
	return out;
}

/* Per-rule traffic.  The ring (one "epoch bytes" line per engine cycle) is the
 * shape; the counters read now give the rate and the running total. */
function read_traffic() {
	const now = time();
	const counters = read_counters();
	const live = live_rates(counters, now);
	const map = read_trim(TRAFMAP);
	const out = {};
	if (!map)
		return out;
	for (let line in split(map, '\n')) {
		const f = split(line, '\t');
		if (length(f) < 2)
			continue;
		const key = f[0], sid = f[1];
		const liveTotal = (counters[key] != null) ? counters[key] : null;
		const liveRate = (live[key] != null) ? live[key] : null;
		const raw = read_trim(sprintf('%s/%s.dat', TRAFDIR, key));
		if (!raw) {
			/* the engine has not sampled this rule yet, but a counter is
			 * already there: report it instead of hiding the rule */
			if (liveTotal != null)
				out[sid] = { total: liveTotal, rate: liveRate ?? 0, series: [] };
			continue;
		}
		const samples = [];
		for (let l in split(raw, '\n')) {
			const p = split(l, ' ');
			if (length(p) < 2)
				continue;
			const t = to_int(p[0]), b = to_int(p[1]);
			if (t > 0)
				push(samples, [ t, b ]);
		}
		if (length(samples) < 2) {
			if (liveTotal != null)
				out[sid] = { total: liveTotal, rate: liveRate ?? 0, series: [] };
			continue;
		}
		/* a counter reset (the engine rebuilt the table) shows up as a
		 * negative delta: drop that one point instead of drawing a spike */
		const series = [];
		for (let i = 1; i < length(samples); i++) {
			const dt = samples[i][0] - samples[i - 1][0];
			const db = samples[i][1] - samples[i - 1][1];
			push(series, (dt > 0 && db >= 0) ? db / dt : 0);
		}
		const n = length(series);
		out[sid] = {
			total: (liveTotal != null) ? liveTotal : samples[n][1],
			rate: (liveRate != null) ? liveRate : series[n - 1],
			series: (n > TRAF_POINTS) ? slice(series, n - TRAF_POINTS) : series
		};
	}
	return out;
}

/* ------------------------------------------------- sockets from /proc/net --- */

/* Parse a /proc/net/{tcp,tcp6,udp,udp6} table into [{ local, remote, state }]. */
function net_table(path) {
	const out = [];
	const data = readfile(path);
	if (data == null)
		return out;

	const lines = split(data, '\n');
	for (let i = 1; i < length(lines); i++) {
		const l = trim(lines[i]);
		if (l == '')
			continue;
		const f = split(l, /\s+/);
		if (length(f) < 4)
			continue;
		const lp = hex(split(f[1], ':')[1]);
		const rp = hex(split(f[2], ':')[1]);
		if (lp == null)
			continue;
		push(out, { local: lp, remote: rp, state: f[3] });
	}
	return out;
}

/* /proc/net keeps IPv4 addresses as one little-endian 32-bit word and IPv6 as
 * four of them, so both need a byte swap before they read like an address. */
function fmt_v4(h) {
	if (h == null || length(h) != 8)
		return h ?? '';
	const o = [];
	for (let i = 6; i >= 0; i -= 2)
		push(o, `${hex(substr(h, i, 2))}`);
	return join('.', o);
}

function fmt_v6(h) {
	if (h == null || length(h) != 32)
		return h ?? '';
	const g = [];
	for (let w = 0; w < 4; w++) {
		const s = substr(h, w * 8, 8);
		const rev = substr(s, 6, 2) + substr(s, 4, 2) + substr(s, 2, 2) + substr(s, 0, 2);
		push(g, substr(rev, 0, 4));
		push(g, substr(rev, 4, 4));
	}
	/* longest run of zero groups -> "::" (purely cosmetic) */
	let bs = -1, bl = 0, cs = -1, cl = 0;
	for (let i = 0; i < 8; i++) {
		if (g[i] == '0000') {
			if (cs < 0) { cs = i; cl = 0; }
			cl++;
			if (cl > bl) { bl = cl; bs = cs; }
		} else { cs = -1; cl = 0; }
	}
	let out = '';
	for (let i = 0; i < 8; i++) {
		if (bl >= 2 && i == bs) { out += '::'; i += bl - 1; continue; }
		if (out != '' && substr(out, length(out) - 1, 1) != ':')
			out += ':';
		let grp = lc(replace(g[i], /^0+/, ''));
		out += (grp == '') ? '0' : grp;
	}
	return (out == '') ? '::' : out;
}

/* ------------------------------------------------------- port owners --- */

/* Which program holds a listening/bound port?  /proc/net/<proto> gives the
 * socket inode; /proc/<pid>/fd/* are symlinks to "socket:[inode]".  This
 * answers "port 8080 is already taken by dnsmasq" without forking ss/lsof
 * (neither is installed on a stock OpenWrt image). */
function socket_inodes(path, state) {
	const out = {};
	const data = readfile(path);
	if (data == null)
		return out;
	const lines = split(data, '\n');
	for (let i = 1; i < length(lines); i++) {
		const l = trim(lines[i]);
		if (l == '')
			continue;
		const f = split(l, /\s+/);
		if (length(f) < 10 || f[3] != state)
			continue;
		const inode = f[9];
		if (inode == null || inode == '0')
			continue;
		const p = hex(split(f[1], ':')[1]);
		if (p != null)
			out[inode] = p;
	}
	return out;
}

function do_port_owners() {
	const tables = [
		[ '/proc/net/tcp',  '0A' ],
		[ '/proc/net/tcp6', '0A' ],
		[ '/proc/net/udp',  '07' ],
		[ '/proc/net/udp6', '07' ]
	];
	const inodes = {};
	for (let i = 0; i < length(tables); i++) {
		const t = socket_inodes(tables[i][0], tables[i][1]);
		for (let k in t)
			inodes[k] = t[k];
	}
	if (length(inodes) == 0)
		return { ok: true, owners: [] };

	/* One fork: ls prints every fd as a symlink, so the socket inode to pid
	 * mapping comes for free.  (ucode's fs module has no readlink here.) */
	const out = shell(SAFE_PATH + 'ls -l /proc/[0-9]*/fd 2>/dev/null');
	const lines = split(out ?? '', '\n');
	const owners = [];
	const seen = {};
	/* busybox ls prints one "<pid>/fd:" header per process and bare names
	 * below it, so the pid comes from the header */
	let pid = '';
	for (let i = 0; i < length(lines); i++) {
		const head = match(lines[i], /^\/proc\/([0-9]+)\/fd:$/);
		if (head != null) {
			pid = head[1];
			continue;
		}
		if (pid == '')
			continue;
		const m = match(lines[i], / [0-9]+ -> socket:\[([0-9]+)\]$/);
		if (m == null || inodes[m[1]] == null)
			continue;
		const port = inodes[m[1]];
		const key = pid + ':' + port;
		if (seen[key] == true)
			continue;
		seen[key] = true;
		const comm = trim(readfile(`/proc/${pid}/comm`) ?? '');
		push(owners, { port, pid: to_int(pid), comm: (comm != '') ? comm : '?' });
	}
	return { ok: true, owners };
}

/* Established TCP connections from one /proc table, with real addresses. */
function net_conns(path, fam) {
	const out = [];
	const data = readfile(path);
	if (data == null)
		return out;
	const lines = split(data, '\n');
	for (let i = 1; i < length(lines); i++) {
		const l = trim(lines[i]);
		if (l == '')
			continue;
		const f = split(l, /\s+/);
		if (length(f) < 4 || f[3] != '01')
			continue;
		const la = split(f[1], ':');
		const ra = split(f[2], ':');
		if (length(la) < 2 || length(ra) < 2)
			continue;
		const lp = hex(la[1]), rp = hex(ra[1]);
		if (lp == null || rp == null)
			continue;
		push(out, {
			fam, lport: lp, rip: (fam == '6') ? fmt_v6(ra[0]) : fmt_v4(ra[0]), rport: rp
		});
	}
	return out;
}

/* ------------------------------------------------------------ live state */

/* Bound ports / active connections straight from /proc/net (no fork). */
function live_state() {
	const tcp = {}, udp = {}, conns = {};

	const tf = [ '/proc/net/tcp', '/proc/net/tcp6' ];
	for (let i = 0; i < length(tf); i++) {
		const arr = net_table(tf[i]);
		for (let j = 0; j < length(arr); j++) {
			const s = arr[j];
			if (s.state == '0A')
				tcp[s.local] = true;
			else if (s.state == '01' && s.remote != 0)
				conns[s.local] = (conns[s.local] ?? 0) + 1;
		}
	}

	const uf = [ '/proc/net/udp', '/proc/net/udp6' ];
	for (let i = 0; i < length(uf); i++) {
		const arr = net_table(uf[i]);
		for (let j = 0; j < length(arr); j++)
			udp[arr[j].local] = true;
	}

	return { tcp, udp, conns };
}

/*
 * Engine state.
 *
 * Liveness comes from the heartbeat the engine writes every cycle:
 *   "<uptime> <workers> <loop_pid>"
 * All age maths is in uptime seconds.  (The old code compared the state
 * file's mtime — an *epoch* timestamp — against /proc/uptime, so the 90s
 * staleness test could never fire.)
 */
const HB_MAX_AGE = 45;            /* three engine cycles (15s each) */

function hb_state() {
	const uptime = to_int(split(read_trim('/proc/uptime') + ' ', ' ')[0]);
	const hb = read_trim(HB_FILE);
	if (hb == '')
		return { age: -1, workers: 0, loop_pid: null };

	const f = split(hb, /\s+/);
	const t = to_int(f[0]);
	if (t <= 0)
		return { age: -1, workers: to_int(f[1]), loop_pid: null };

	return { age: uptime - t, workers: to_int(f[1]), loop_pid: (to_int(f[2]) || null) };
}

/* header of the state file (per-rule detail + version), or null when stale */
function state_meta() {
	const st = fs.stat(STATE_FILE);
	if (st == null || st.mtime == null)
		return null;

	if (st.mtime > 0 && (time() - st.mtime) > 60)
		return null;

	const data = readfile(STATE_FILE);
	if (data == null)
		return null;

	const first = split(data, '\n')[0];
	if (first == null || trim(first) == '')
		return null;

	/* engine <pid> <uptime> <listeners> <version> <build> <built> */
	const f = split(trim(first), /\s+/);
	return {
		loop_pid: (to_int(f[1]) || null),
		listeners: to_int(f[3]),
		version: f[4] ?? null,
		build: f[5] ?? null,
		built: f[6] ?? null
	};
}

function engine_state() {
	const hb = hb_state();
	const meta = state_meta();

	const loop_pid = hb.loop_pid ?? (meta != null ? meta.loop_pid : null);
	const fresh = (hb.age >= 0 && hb.age <= HB_MAX_AGE);
	const alive = (loop_pid != null && fs.stat('/proc/' + loop_pid) != null);

	/* last resort: worker count only, loop liveness unknown */
	let workers = hb.workers;
	if (hb.age < 0) {
		const n = to_int(trim(shell(SAFE_PATH + 'pgrep socat 2>/dev/null | wc -l')));
		if (n > 0)
			workers = n;
	}

	return {
		running: (fresh && alive),
		loop_pid: fresh ? loop_pid : null,
		listeners: meta != null ? meta.listeners : null,
		workers,
		age: hb.age,
		version: meta != null ? meta.version : null,
		build: meta != null ? meta.build : null,
		built: meta != null ? meta.built : null
	};
}

/*
 * Per-rule view of the engine's state file:
 *   { kinds: { tcp: 'up'|'down', tcp6: ... }, expected, listening, error }
 * Returns null when the file is missing or stale.
 */
function engine_rules() {
	const st = fs.stat(STATE_FILE);
	if (st == null || st.mtime == null)
		return null;

	/* the engine touches the file every cycle; epoch vs epoch, unlike the
	 * old code which compared this epoch mtime to /proc/uptime */
	if (st.mtime > 0 && (time() - st.mtime) > 60)
		return null;

	const data = readfile(STATE_FILE);
	if (data == null)
		return null;

	const out = {};
	const lines = split(data, '\n');
	for (let i = 1; i < length(lines); i++) {
		const l = trim(lines[i]);
		if (l == '')
			continue;
		const f = split(l, ' ');              /* sid kind port pid error... */
		if (length(f) < 5)
			continue;
		/* NB: the pid is the FOURTH field — the third is the port.  Reading
		 * f[2] here made every rule look alive (a dead rule kept its port
		 * number in that slot), which silently disabled down/partial
		 * detection and error reporting. */
		const sid = f[0], kind = f[1], pid = f[3];
		let err = '';
		for (let j = 4; j < length(f); j++)
			err += (j > 4 ? ' ' : '') + f[j];

		let r = out[sid];
		if (r == null) {
			r = { kinds: {}, expected: 0, listening: 0, error: null };
			out[sid] = r;
		}
		r.expected++;
		if (pid != '-')
			r.listening++;
		r.kinds[kind] = (pid != '-') ? 'up' : 'down';
		if (pid == '-' && err != '-' && err != '' && r.error == null)
			r.error = err;
	}

	return out;
}

/* -------------------------------------------------------------- config */

/* Character whitelist for anything that ends up in a socat address
 * (mirrors ok_host() in socat-reforged-gen.awk). */
function host_ok(s) {
	if (!s || length(s) > 253)
		return false;
	for (let i = 0; i < length(s); i++) {
		const c = substr(s, i, 1);
		const ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		           (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':';
		if (!ok)
			return false;
	}
	return true;
}

/* section ids become file names (pause markers), so keep them to the same
 * character set the generator/engine accept. */
/* Stop must be sticky: only a live engine loop may drive a one-shot
 * reconcile from a UI action.  The marker carries pid + /proc starttime so a
 * recycled pid cannot revive forwards. */
function engine_alive() {
	const raw = read_trim(ENGINE_ALIVE);
	const f = split(raw, ' ');
	if (length(f) < 2)
		return false;
	const pid = to_int(f[0]);
	if (pid <= 0 || fs.stat('/proc/' + pid) == null)
		return false;
	const stat = readfile(sprintf('/proc/%d/stat', pid));
	if (stat == null)
		return false;
	const at = index(stat, ') ');
	if (at < 0)
		return false;
	const rest = split(substr(stat, at + 2), ' ');
	/* starttime is field 22 of /proc/<pid>/stat; after the comm in
	 * parentheses that is index 19 of the remainder (the kernel uses
	 * single spaces).  Comparing only that field - not "any field
	 * equals the number" - keeps an unrelated counter that happens to
	 * equal the recorded starttime from passing a recycled pid off as
	 * our loop. */
	if (length(rest) <= 19)
		return false;
	return trim(rest[19]) == trim(f[1]);
}

function sid_ok(s) {
	if (s == null || length(s) > 64)
		return false;
	/* exactly the generator's ok_secid(): name or "@config[n]" */
	return match(s, /^[A-Za-z0-9_.-]+$/) != null ||
	       match(s, /^@[A-Za-z0-9_]+\[[0-9]+\]$/) != null;
}

/* The engine names its per-listener files "<sid>-<kind>-<port>" (and
 * "<sid>-<kind>-<port>.log" for stderr).  A plain "starts with sid-" test
 * matches another rule whose id starts with the same text ("a" vs "a-b"), so
 * the remainder must be a known kind followed by a port. */
function rule_file_match(name, sid, ext) {
	const prefix = sid + '-';
	if (substr(name, 0, length(prefix)) != prefix)
		return false;
	let rest = substr(name, length(prefix));
	if (ext != '') {
		if (length(rest) <= length(ext) ||
		    substr(rest, length(rest) - length(ext)) != ext)
			return false;
		rest = substr(rest, 0, length(rest) - length(ext));
	}
	return match(rest, /^(tcp|tcp6|udp|udp6|ssltcp|unix)-([0-9]+|-)$/) != null;
}

/* socat address host part: brackets only around a *literal* IPv6 address.
 * A hostname must go in unbracketed ("TCP6:example.org:80") or socat cannot
 * resolve it — the "IPv6 domain does not forward" class of bug. */
function dial_host(h) {
	return (index(h, ':') >= 0) ? `[${h}]` : h;
}

/* The absolute-path shape ok_path() enforces in the generator, so the Test
 * button refuses exactly what the engine would refuse. */
function path_ok(s) {
	if (s == null || s == '' || substr(s, 0, 1) != '/')
		return false;
	if (index(s, '..') >= 0)
		return false;
	for (let i = 0; i < length(s); i++) {
		const c = substr(s, i, 1);
		const ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' || c == '-';
		if (!ok)
			return false;
	}
	return true;
}

/* 224.0.0.0 - 239.255.255.255, the range ok_mgroup() accepts */
function mgroup_ok(s) {
	/* int() accepts trailing junk ("1,sp=1" -> 1), and this string ends up
	 * in a socat address where a comma starts an option. */
	if (match(s ?? '', /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/) == null)
		return false;
	const f = split(s, '.');
	for (let i = 0; i < 4; i++) {
		const n = to_int(f[i]);
		if (n < 0 || n > 255)
			return false;
	}
	const first = to_int(f[0]);
	return first >= 224 && first <= 239;
}

/* first port of a listen_port value that may be "443" or "30000-30010".
 * Used where a single number is needed (socket-table fallback lookup). */
function first_port(v) {
	if (v == null)
		return 0;
	const i = index(v, '-');
	return to_int((i > 0) ? substr(v, 0, i) : v);
}

/* every port a listen_port value covers; capped like the generator (256) */
function listen_ports(v) {
	const out = [];
	if (v == null || v == '')
		return out;
	const i = index(v, '-');
	if (i < 0) {
		const n = to_int(v);
		if (n > 0)
			push(out, n);
		return out;
	}
	const a = to_int(substr(v, 0, i)), b = to_int(substr(v, i + 1));
	if (a <= 0 || b < a)
		return out;
	const last = (b - a > 255) ? a + 255 : b;
	for (let p = a; p <= last; p++)
		push(out, p);
	return out;
}

/* Set by read_rules() when the UCI config exists but cannot be parsed.
 * Without it a corrupt config and an empty one are indistinguishable:
 * status answered ok with zero rules and every forward "down" with no
 * reason anywhere. */
let rules_load_failed = false;

function read_rules() {
	const rules = [];
	rules_load_failed = false;

	if (!fs.access('/etc/config/' + UCI_CFG)) {
		return rules;
	}

	try {
		uci.load(UCI_CFG);
	} catch (e) {
		rules_load_failed = true;
		return rules;
	}

	uci.foreach(UCI_CFG, 'config', function(s) {
		const sid = s['.name'];
		if (sid == null)
			return;
		push(rules, {
			sid,
			name: uci.get(UCI_CFG, sid, 'remarks') ?? '',
			enable: (uci.get(UCI_CFG, sid, 'enable') ?? '1') != '0',
			proto: uci.get(UCI_CFG, sid, 'proto') ?? 'tcp',
			listen: first_port(uci.get(UCI_CFG, sid, 'listen_port')),
			listen_raw: uci.get(UCI_CFG, sid, 'listen_port') ?? '',
			dest_proto: uci.get(UCI_CFG, sid, 'dest_proto') ?? 'tcp4',
			dest_ip: uci.get(UCI_CFG, sid, 'dest_ip') ?? '',
			dest_port: to_int(uci.get(UCI_CFG, sid, 'dest_port')),
			family: uci.get(UCI_CFG, sid, 'family') ?? '',
			proxy: uci.get(UCI_CFG, sid, 'proxy') ?? '',
			proxy_server: uci.get(UCI_CFG, sid, 'proxy_server') ?? '',
			proxy_port: to_int(uci.get(UCI_CFG, sid, 'proxy_port')),
			firewall_accept: (uci.get(UCI_CFG, sid, 'firewall_accept') ?? '0') == '1',
			sched_days: uci.get(UCI_CFG, sid, 'sched_days') ?? '',
			sched_start: uci.get(UCI_CFG, sid, 'sched_start') ?? '',
			sched_end: uci.get(UCI_CFG, sid, 'sched_end') ?? '',
			conn_log: (uci.get(UCI_CFG, sid, 'conn_log') ?? '0') == '1'
		});
	});
	uci.unload(UCI_CFG);

	return rules;
}

/* ------------------------------------------------------- temporary pause */

/* A pause is a file named after the section holding an epoch deadline; the
 * engine leaves the rule out (listener + WAN port) until it expires. */
function read_pauses() {
	const out = {};
	let names = null;
	try { names = fs.lsdir(PAUSEDIR); } catch (e) { return out; }
	if (names == null)
		return out;
	const now = time();
	for (let i = 0; i < length(names); i++) {
		const sid = names[i];
		const until = to_int(trim(readfile(`${PAUSEDIR}/${sid}`) ?? ''));
		if (until > now)
			out[sid] = until;
	}
	return out;
}

/* --------------------------------------------------------- rule schedule */

/* The generator evaluates each rule's schedule against the local clock every
 * cycle and writes "sid<TAB>on|off" here, so the page shows the same verdict
 * the engine acted on instead of recomputing it (and disagreeing around
 * midnight).  Missing file = no rule is scheduled. */
function read_sched() {
	const out = {};
	const data = readfile(SCHED_FILE);
	if (data == null)
		return out;
	const lines = split(data, '\n');
	for (let i = 0; i < length(lines); i++) {
		const l = trim(lines[i]);
		if (l == '')
			continue;
		const f = split(l, '\t');
		if (length(f) >= 2 && f[0] != '')
			out[f[0]] = (f[1] == 'on');
	}
	return out;
}

/* -------------------------------------------------- auto-stop / uptime --- */

/* The engine parks a rule that kept failing to start: $AUTOSTOPDIR/<sid> holds
 * "<config signature>TAB<attempts>".  Any edit or Resume clears it (the engine
 * does the config-change half on its own). */
function read_autostops() {
	const out = {};
	let names = null;
	try { names = fs.lsdir(AUTOSTOPDIR); } catch (e) { return out; }
	if (names == null)
		return out;
	for (let i = 0; i < length(names); i++) {
		const sid = names[i];
		const f = split(trim(readfile(`${AUTOSTOPDIR}/${sid}`) ?? ''), /[ \t]/);
		out[sid] = to_int(f[1] ?? 0);
	}
	return out;
}

/* A parked rule has no listener and no state lines, so its reason would be
 * gone.  The per-listener stderr log keeps it: report the last one so the page
 * can still say why the engine gave up. */
function rule_error_from_logs(sid) {
	let names = null;
	try { names = fs.lsdir(ERRDIR); } catch (e) { return ''; }
	if (names == null)
		return '';
	/* The newest stderr file carries the failure that parked the rule;
	 * lsdir order is unspecified, so a first-match return could surface
	 * an ancient bind error instead.  The tail is capped: a flooding
	 * listener can grow the file faster than the engine trims it. */
	let best = '', best_mtime = -1;
	for (let i = 0; i < length(names); i++) {
		const n = names[i];
		if (!rule_file_match(n, sid, '.log'))
			continue;
		const st = fs.stat(`${ERRDIR}/${n}`);
		const mt = (st != null && st.mtime != null) ? st.mtime : 0;
		if (mt < best_mtime)
			continue;
		const t = trim(readfile(`${ERRDIR}/${n}`) ?? '');
		if (t == '')
			continue;
		best_mtime = mt;
		best = (length(t) > 2000) ? substr(t, length(t) - 2000) : t;
	}
	return best;
}

/* Per-listener "<starts> <epoch> <fails>" written by the engine.  Exposed as
 * the rule's uptime (oldest listener) and how often it was (re)started. */
function read_uptime() {
	const out = {};
	let names = null;
	try { names = fs.lsdir(STARTSDIR); } catch (e) { return out; }
	if (names == null)
		return out;
	const now = time();
	for (let i = 0; i < length(names); i++) {
		/* the section id is the last field: a sid may contain a dash, the
		 * file name would then be ambiguous */
		const f = split(trim(readfile(`${STARTSDIR}/${names[i]}`) ?? ''), / /);
		const starts = to_int(f[0] ?? 0);
		const epoch = to_int(f[1] ?? 0);
		const sid = f[3] ?? '';
		if (sid == '' || starts < 1 || epoch < 1)
			continue;
		let r = out[sid];
		if (r == null) {
			r = { uptime: 0, starts: 0 };
			out[sid] = r;
		}
		const age = (now > epoch) ? (now - epoch) : 0;
		if (age > r.uptime)
			r.uptime = age;
		if (starts > r.starts)
			r.starts = starts;
	}
	return out;
}

/* ------------------------------------------------- firewall redirects --- */

/* fw4 redirects are DNATed in the kernel *before* a local listener sees the
 * packet, so a redirect on the same port takes that traffic away from socat.
 * A redirect that lands on exactly the host:port the rule would have used is
 * harmless (the packet still gets where it was meant to go) and is reported
 * as a note; only a redirect to a *different* target is a real conflict. */
function port_spans(v) {
	const out = [];
	const parts = split(trim(v ?? ''), /[ ,]+/);
	for (let i = 0; i < length(parts); i++) {
		const p = trim(parts[i]);
		if (p == '')
			continue;
		const d = index(p, '-');
		if (d < 0) {
			const n = to_int(p);
			if (n > 0)
				push(out, [ n, n ]);
		} else {
			const a = to_int(substr(p, 0, d)), b = to_int(substr(p, d + 1));
			if (a > 0 && b >= a)
				push(out, [ a, b ]);
		}
	}
	return out;
}

function spans_overlap(a, b) {
	for (let i = 0; i < length(a); i++)
		for (let j = 0; j < length(b); j++)
			if (a[i][0] <= b[j][1] && b[j][0] <= a[i][1])
				return true;
	return false;
}

/* a UCI list option comes back as an array (fw4 allows "list proto") */
function list_str(v) {
	return (type(v) == 'array') ? join(' ', v) : (v ?? '');
}

function proto_has(p, want) {
	const parts = split(lc(list_str(p)), /[ ,]+/);
	for (let i = 0; i < length(parts); i++) {
		const t = parts[i];
		if (t == want || t == 'all' || t == 'any' || t == 'tcpudp')
			return true;
	}
	return false;
}

/* fw4 "family" is empty (or "any") when the redirect covers both stacks */
function family_ok(rd_family, rule_family) {
	const f = lc(trim(list_str(rd_family)));
	if (f == '' || f == 'any')
		return true;
	if (f == 'ipv4')
		return rule_family != '6';
	if (f == 'ipv6')
		return rule_family != '4';
	return true;
}

function addr_key(v) {
	let s = trim(v ?? '');
	const e = index(s, ']');
	if (substr(s, 0, 1) == '[' && e > 0)
		s = substr(s, 1, e - 1);
	return lc(s);
}

function addr_v6(a) {
	return index(a, ':') >= 0;
}

function first_span_port(v) {
	const s = port_spans(v);
	return (length(s) > 0) ? s[0][0] : 0;
}

/* Does the redirect deliver to the place this rule forwards to?
 * "unknown" means the addresses cannot be compared (a zone target, or the
 * two sides are on different stacks) - that is not proof of a conflict. */
function compare_target(rd, r) {
	const them = addr_key(rd.dest_ip);
	const mine = addr_key(r.dest_ip);
	if (them == '' || mine == '' || addr_v6(them) != addr_v6(mine))
		return 'unknown';
	const dport = to_int(rd.dest_port);
	const want = (dport > 0) ? dport : first_span_port(r.listen_raw);
	if (them != mine || want != to_int(r.dest_port))
		return 'differ';
	return 'same';
}

let _fwcache = null, _fwcache_at = 0;

function read_redirects() {
	const out = [];
	if (!fs.access('/etc/config/firewall'))
		return out;
	/* the page polls every few seconds; the firewall config changes rarely */
	if (_fwcache != null && (time() - _fwcache_at) < 15)
		return _fwcache;
	try {
		uci.load('firewall');
	} catch (e) {
		/* keep the last good answer rather than reporting "no
		 * conflicts" while the firewall config is unparsable */
		return (_fwcache != null) ? _fwcache : out;
	}
	uci.foreach('firewall', 'redirect', function(s) {
		const sid = s['.name'];
		if ((uci.get('firewall', sid, 'enabled') ?? '1') == '0')
			return;
		/* only DNAT-style redirects take the port away from a listener */
		const target = lc(list_str(uci.get('firewall', sid, 'target') ?? 'dnat'));
		if (index(target, 'dnat') < 0)
			return;
		/* src_dport is the port matched on the incoming side; a redirect
		 * without it matches every port and cannot shadow one listener */
		const ports = list_str(uci.get('firewall', sid, 'src_dport'));
		if (ports == '')
			return;
		push(out, {
			sid,
			name: list_str(uci.get('firewall', sid, 'name')),
			proto: lc(list_str(uci.get('firewall', sid, 'proto'))),
			ports,
			family: list_str(uci.get('firewall', sid, 'family')),
			src: list_str(uci.get('firewall', sid, 'src')),
			dest_ip: list_str(uci.get('firewall', sid, 'dest_ip')),
			dest_port: list_str(uci.get('firewall', sid, 'dest_port'))
		});
	});
	uci.unload('firewall');
	_fwcache = out;
	_fwcache_at = time();
	return out;
}

function find_fw_conflicts(rules) {
	const red = read_redirects();
	const out = [];
	if (length(red) == 0)
		return out;
	for (let i = 0; i < length(rules); i++) {
		const r = rules[i];
		if (!r.enable || r.proto == 'unix')
			continue;
		const kind = (r.proto == 'ssl') ? 'tcp' : r.proto;
		const mine = port_spans(r.listen_raw);
		let hit = null, differ = null;
		for (let j = 0; j < length(red); j++) {
			const rd = red[j];
			if (!proto_has(rd.proto, kind) || !family_ok(rd.family, r.family))
				continue;
			if (!spans_overlap(mine, port_spans(rd.ports)))
				continue;
			const cmp = compare_target(rd, r);
			if (cmp == 'differ') {
				differ = rd;
				break;
			}
			if (hit == null)
				hit = rd;
		}
		const rep = differ ?? hit;
		if (rep == null)
			continue;
		push(out, {
			sid: r.sid, name: r.name, proto: kind,
			ports: r.listen_raw,
			conflict: (differ != null),
			redirect: {
				name: rep.name, sid: rep.sid, proto: rep.proto, ports: rep.ports,
				family: rep.family, src: rep.src, dest_ip: rep.dest_ip, dest_port: rep.dest_port
			}
		});
	}
	return out;
}

/* ------------------------------------------------------------ engine log */

/*
 * The engine appends every log line to a file (syslog is a small ring buffer
 * that is wiped on reboot).  The file is capped by the engine itself, so
 * reading it whole is bounded and fork-free.
 */
function do_log(args) {
	const want = to_int(args?.lines ?? 0);
	const n = (want > 0 && want <= 2000) ? want : LOG_LINES;

	const data = readfile(LOG_FILE);
	if (data == null)
		return { path: LOG_FILE, lines: [], error: 'log file not created yet' };

	const out = [];
	const all = split(data, '\n');
	const from = (length(all) > n) ? length(all) - n : 0;
	for (let i = from; i < length(all); i++) {
		const l = trim(all[i]);
		if (l != '')
			push(out, l);
	}

	return { path: LOG_FILE, size: length(data), lines: out };
}

function do_log_clear() {
	const rc = shell_rc(SAFE_PATH + ': > ' + shellquote(LOG_FILE));
	return { ok: (rc == 0), detail: (rc == 0 ? '' : `exit ${rc}`) };
}

/* ------------------------------------------------------------ self-update */

/*
 * "Check for updates" asks the GitHub release API *from the router*: the
 * install has to run here anyway, and the browser may not have a route to
 * github.com at all.  The answer is cached for six hours so a page that polls
 * its status cannot burn the unauthenticated API budget (60 requests/hour/IP).
 *
 * Installing is a *detached* job: the package postinst restarts rpcd, which
 * would kill the ubus call that started the install, so the helper writes its
 * progress to a state file plus a log and the UI polls those instead of
 * waiting for this reply.
 */
const VERSION_FILE   = '/usr/libexec/socat-reforged-version';
const UPDATE_SCRIPT  = '/usr/libexec/socat-reforged-update';
/* Root-owned runtime directory: /tmp is world-writable and its predictable
 * names could be pre-created as symlinks (a root write through one would
 * truncate an arbitrary file).  It must NOT be the engine's $RUNDIR: the new
 * package's postinst calls `socat-boot.sh cleanup`, which removes $RUNDIR
 * while this update job is still installing the remaining language packs. */
const UPDATE_DIR     = '/var/run/socat-reforged-update';
const UPDATE_STATE   = UPDATE_DIR + '/update.state';
const UPDATE_LOG     = UPDATE_DIR + '/update.log';
const UPDATE_CACHE   = UPDATE_DIR + '/update-cache.json';
const UPDATE_LOCK    = UPDATE_DIR + '/install.lock';
const UPDATE_TMP     = UPDATE_DIR + '/release.json';
const RELEASE_API    = 'https://api.github.com/repos/busybin/luci-app-socat-reforged/releases/latest';
const RELEASE_PAGE   = 'https://github.com/busybin/luci-app-socat-reforged/releases';
const UPDATE_UA      = 'luci-app-socat-reforged';
const UPDATE_TTL     = 21600;   /* seconds between automatic checks (6h) */
const UPDATE_LOG_MAX = 40;      /* lines of the install log the UI receives */

/* create the state directory 0700 before the first write */
function update_dir_ready() {
	return shell_rc(`${SAFE_PATH}mkdir -p ${shellquote(UPDATE_DIR)} && chmod 700 ${shellquote(UPDATE_DIR)}`) == 0;
}

/*
 * The self-update helper ships with every build (the Makefile has no
 * feed-only variant), so it is guarded by an allowlist instead: the download
 * URL must be a release asset of this repository, and the helper verifies
 * each file against the release's sha256sums before installing it as root.
 */
function update_supported() {
	return !!fs.access(UPDATE_SCRIPT);
}

/* PKG_VERSION out of the stamp install.sh / the package postinst wrote. */
function read_version_file() {
	const txt = readfile(VERSION_FILE);
	if (txt == null)
		return '';

	const lines = split(txt, '\n');
	for (let i = 0; i < length(lines); i++) {
		const kv = split(trim(lines[i]), '=');
		if (kv[0] == 'PKG_VERSION')
			return trim(kv[1] ?? '');
	}
	return '';
}

function installed_version() {
	const v = read_version_file();
	if (v != '')
		return v;
	/* hand-copied engine without a stamp: fall back to what it reports */
	const meta = state_meta();
	return (meta != null && meta.version != null) ? meta.version : '';
}

/* first integer in a version string: "4-1" -> 4, "V5" -> 5, "devel" -> null */
function version_number(v) {
	const m = match(sprintf('%s', v ?? ''), /([0-9]+)/);
	if (!m)
		return null;
	const n = int(m[1]);
	return (n !== n) ? null : n;
}

/* is the release newer than what is installed?  Kept in one place because the
 * cached answer has to be recomputed against the *current* version: after an
 * update the six-hour cache would otherwise keep offering the release that is
 * already installed. */
function newer_than(latest_tag, cur) {
	const ln = version_number(latest_tag);
	const cn = version_number(cur);
	/* a devel/unknown local version is offered the release rather than
	 * silently declared up to date */
	return (ln != null && (cn == null || ln > cn));
}

/* one line: "running <pid>" | "ok <version>" | "fail <reason>" */
function read_update_state() {
	const txt = read_trim(UPDATE_STATE);
	if (txt == '')
		return { state: 'idle', pid: 0, alive: null, version: '', detail: '' };

	const sp = index(txt, ' ');
	const state = (sp >= 0) ? substr(txt, 0, sp) : txt;
	const payload = (sp >= 0) ? trim(substr(txt, sp + 1)) : '';
	const pid = (state == 'running') ? to_int(payload) : 0;

	return {
		state,
		pid,
		/* only meaningful while it claims to be running: the process can die
		 * (or the box can be rebooted) leaving the file behind */
		alive: (state == 'running') ? (pid > 0 && fs.stat('/proc/' + pid) != null) : null,
		version: (state == 'ok') ? payload : '',
		detail: (state == 'fail') ? payload : ''
	};
}

function read_update_log() {
	const data = readfile(UPDATE_LOG);
	const out = [];
	if (data == null)
		return out;

	const all = split(data, '\n');
	const from = (length(all) > UPDATE_LOG_MAX) ? length(all) - UPDATE_LOG_MAX : 0;
	for (let i = from; i < length(all); i++) {
		const l = trim(all[i]);
		if (l != '')
			push(out, l);
	}
	return out;
}

function update_cache_read() {
	const s = readfile(UPDATE_CACHE);
	if (s == null)
		return null;
	try {
		const j = json(s);
		return (type(j) == 'object' && j != null) ? j : null;
	} catch (e) {
		return null;
	}
}

/*
 * Which downloader this box has.  uclient-fetch ships with the base system
 * (and is what /usr/bin/wget is on OpenWrt); curl is the fallback.  Certificate
 * verification stays ON: what we fetch here is installed as root afterwards.
 */
function fetch_cmd(url, out, timeout) {
	const t = (timeout > 0) ? timeout : 20;
	if (fs.access('/bin/uclient-fetch') || fs.access('/usr/bin/uclient-fetch'))
		return `uclient-fetch -q -T ${t} -U ${shellquote(UPDATE_UA)} -O ${shellquote(out)} ${shellquote(url)}`;
	if (fs.access('/usr/bin/curl') || fs.access('/usr/local/bin/curl'))
		return `curl -fsSL --connect-timeout ${t} -m ${t * 6} -A ${shellquote(UPDATE_UA)} -o ${shellquote(out)} ${shellquote(url)}`;
	return `wget -q -T ${t} --user-agent=${shellquote(UPDATE_UA)} -O ${shellquote(out)} ${shellquote(url)}`;
}

/* null when the file arrived, else why it did not */
function fetch_to(url, out, timeout) {
	const rc = shell_rc(`${SAFE_PATH}${fetch_cmd(url, out, timeout)} >/dev/null 2>&1`);
	if (rc != 0)
		return `the downloader exited with status ${rc}`;
	if (!fs.access(out))
		return 'the downloader produced no file';
	return null;
}

/* the release page is the only URL the view puts into an href: a cached
 * answer is writable by root only now, but a javascript: URL must never be
 * able to reach the page even if that changes back. */
function release_page_ok(url) {
	if (type(url) != 'string')
		return false;
	return match(url, /^https:\/\/github\.com\/busybin\/luci-app-socat-reforged\/releases(\/[0-9A-Za-z._-]+)?$/) != null;
}

/* the fields of a GitHub release the UI needs, in its own shape */
function release_info(raw, cur) {
	const assets = [];
	const list = raw?.assets ?? [];
	for (let i = 0; i < length(list); i++) {
		push(assets, {
			name: list[i]?.name ?? '',
			url: list[i]?.browser_download_url ?? '',
			size: list[i]?.size ?? 0
		});
	}

	const tag = raw?.tag_name ?? '';
	const ln = version_number(tag);
	const body = raw?.body ?? '';

	return {
		ok: true,
		current: cur,
		latest_tag: tag,
		latest: (ln != null) ? `${ln}` : '',
		update_available: newer_than(tag, cur),
		release_url: release_page_ok(raw?.html_url) ? raw.html_url : RELEASE_PAGE,
		published_at: raw?.published_at ?? '',
		notes: (length(body) > 4000) ? substr(body, 0, 4000) : body,
		assets,
		checked: time(),
		cached: false
	};
}

function do_update_check(args) {
	const cur = installed_version();

	if (!update_supported())
		return { ok: false, supported: false, current: cur,
		         error: 'the update helper is not installed' };

	const force = to_int(args?.force ?? 0) != 0;

	if (!force) {
		const c = update_cache_read();
		if (c != null && c.ok === true && to_int(c.checked) > 0 &&
		    (time() - to_int(c.checked)) < UPDATE_TTL) {
			c.current = cur;
			c.update_available = newer_than(c.latest_tag, cur);
			if (!release_page_ok(c.release_url))
				c.release_url = RELEASE_PAGE;
			c.cached = true;
			return c;
		}
	}

	if (!update_dir_ready())
		return { ok: false, error: 'the update state directory is not writable', current: cur };

	const err = fetch_to(RELEASE_API, UPDATE_TMP, 20);
	if (err != null)
		return { ok: false, error: 'GitHub could not be reached', detail: err, current: cur };

	const txt = readfile(UPDATE_TMP);
	let raw = null;
	try {
		raw = (txt != null) ? json(txt) : null;
	} catch (e) {
		raw = null;
	}
	if (raw == null || raw.tag_name == null)
		return { ok: false, error: 'GitHub returned an unexpected answer',
		         detail: (txt == null) ? '' : substr(txt, 0, 200), current: cur };

	const info = release_info(raw, cur);
	writefile(UPDATE_CACHE, sprintf('%J', info));
	return info;
}

/* apk on 25.x/snapshot, opkg on 24.10 and older.  Both packages are
 * Architecture: all, so one asset installs on every target. */
function pkg_ext() {
	if (fs.access('/usr/bin/apk') || fs.access('/bin/apk') || fs.access('/sbin/apk'))
		return '.apk';
	if (fs.access('/usr/bin/opkg') || fs.access('/bin/opkg') || fs.access('/sbin/opkg'))
		return '.ipk';
	return null;
}

function asset_named(assets, prefix, ext) {
	for (let i = 0; i < length(assets); i++) {
		const n = assets[i].name ?? '';
		/* suffix, not contains: "…apk.sig" carries the extension in the
		 * middle and is a signature file, not the package */
		if (index(n, prefix) == 0 && length(n) >= length(ext) &&
		    substr(n, length(n) - length(ext)) == ext)
			return assets[i];
	}
	return null;
}

/* exact name match: the checksum file must not be confused with a package */
function asset_exact(assets, name) {
	for (let i = 0; i < length(assets); i++)
		if ((assets[i].name ?? '') == name)
			return assets[i];
	return null;
}

/* Languages this package is installed in: socat-reforged.<lang>.lmo, in
 * either LuCI tree (Lua on 24.10, ucode on 25.x). */
function installed_langs() {
	const out = [];
	const dirs = [ '/usr/lib/lua/luci/i18n', '/usr/share/ucode/luci/i18n' ];
	for (let d = 0; d < length(dirs); d++) {
		let names = null;
		try { names = fs.lsdir(dirs[d]); } catch (e) { continue; }
		if (names == null)
			continue;
		for (let i = 0; i < length(names); i++) {
			const m = match(names[i], /^socat-reforged\.([A-Za-z0-9_-]+)\.lmo$/);
			if (m != null && index(out, m[1]) < 0)
				push(out, m[1]);
		}
	}
	return out;
}

function pick_assets(assets) {
	const ext = pkg_ext();
	const out = [];
	if (ext == null)
		return out;

	const app = asset_named(assets, 'luci-app-socat-reforged', ext);
	/* No app asset means there is nothing to update: returning only language
	 * packs would install those and then report "update installed". */
	if (app == null)
		return out;
	push(out, app);

	/* Every language pack that is installed here has to be updated as well,
	 * otherwise the page falls back to English on the next string change.
	 * The lmo files are the reliable inventory: one per installed language. */
	const langs = installed_langs();
	for (let i = 0; i < length(langs); i++) {
		const i18n = asset_named(assets, 'luci-i18n-socat-reforged-' + langs[i], ext);
		if (i18n != null)
			push(out, i18n);
	}
	return out;
}

function do_update_status() {
	const st = read_update_state();
	st.log = read_update_log();
	st.supported = update_supported();
	return st;
}

/* The package manager installs whatever we hand it as root, so only accept
 * assets from this repository's own release download path. */
/* An atomic directory lock: reading the state file and then checking a pid
 * leaves a window in which two callers can both start a root package install. */
function take_update_lock() {
	if (shell_rc(SAFE_PATH + 'mkdir ' + shellquote(UPDATE_LOCK) + ' 2>/dev/null') == 0)
		return true;
	/* A lock without a numeric pid is ordinarily fresh (the helper has
	 * not written it yet) and must be treated as busy.  But a caller that
	 * died between mkdir and spawn would then block updates forever, so
	 * a pid-less lock older than two minutes (its directory mtime) is
	 * stale too.  Only a recorded, dead pid is stale immediately. */
	const raw = trim(readfile(UPDATE_LOCK + '/pid') ?? '');
	if (match(raw, /^[0-9]+$/) == null) {
		const lst = fs.stat(UPDATE_LOCK);
		if (lst == null || lst.mtime == null || (time() - lst.mtime) < 120)
			return false;
		shell_rc(SAFE_PATH + 'rm -rf ' + shellquote(UPDATE_LOCK));
		return shell_rc(SAFE_PATH + 'mkdir ' + shellquote(UPDATE_LOCK) + ' 2>/dev/null') == 0;
	}
	const holder = to_int(raw);
	if (holder <= 0 || fs.stat('/proc/' + holder) != null)
		return false;
	shell_rc(SAFE_PATH + 'rm -rf ' + shellquote(UPDATE_LOCK));
	return shell_rc(SAFE_PATH + 'mkdir ' + shellquote(UPDATE_LOCK) + ' 2>/dev/null') == 0;
}

function release_update_lock() {
	shell_rc(SAFE_PATH + 'rm -rf ' + shellquote(UPDATE_LOCK));
}

function update_url_ok(url) {
	if (type(url) != 'string')
		return false;
	if (substr(url, 0, 8) != 'https://')
		return false;
	return match(url, /^https:\/\/github\.com\/busybin\/luci-app-socat-reforged\/releases\/download\/[^/]+\/[^/]+$/) != null;
}

function do_update_install() {
	const st = read_update_state();
	if (st.state == 'running' && st.alive)
		return { ok: false, error: 'an update is already running' };
	if (!fs.access(UPDATE_SCRIPT))
		return { ok: false, error: 'the update helper is not installed' };

	const info = do_update_check({ force: 1 });
	if (info.ok !== true)
		return { ok: false, error: info.error ?? '', detail: info.detail ?? '' };
	if (!info.update_available)
		return { ok: true, up_to_date: true, version: info.current };

	const picks = pick_assets(info.assets);
	if (length(picks) == 0)
		return { ok: false, error: 'the release has no package for this system' };

	/* Every file is checked against the release's sha256sums before the
	 * package manager runs it as root.  No checksum file = no install. */
	const sums = asset_exact(info.assets, 'sha256sums' + pkg_ext());
	if (sums == null)
		return { ok: false, error: 'the release has no checksum file' };
	if (!update_url_ok(sums.url))
		return { ok: false, error: 'the checksum file does not come from this project' };

	const urls = [ shellquote(sums.url) ];
	const names = [];
	for (let i = 0; i < length(picks); i++) {
		if (!update_url_ok(picks[i].url))
			return { ok: false, error: 'the release asset does not come from this project' };
		push(urls, shellquote(picks[i].url));
		push(names, picks[i].name);
	}

	/* Claim the run *after* every check passed and immediately before the
	 * spawn: an early claim left a permanent "running 0" state behind when a
	 * later URL check failed.  The tiny gap is covered by the helper's own
	 * write, and a second caller is refused once that file exists. */
	/* Claim the slot only after every check passed; the helper takes over
	 * this lock and releases it when the package install finishes. */
	if (!take_update_lock())
		return { ok: false, error: 'an update is already running' };
	if (writefile(UPDATE_STATE, 'running 0') == null) {
		release_update_lock();
		return { ok: false, error: 'the update state directory is not writable' };
	}

	/* setsid: the new package's postinst restarts rpcd, which must not take
	 * the install down with it */
	const pre = (fs.access('/usr/bin/setsid') || fs.access('/bin/setsid')) ? 'setsid ' : '';
	const rc = shell_rc(`${SAFE_PATH}${pre}${shellquote(UPDATE_SCRIPT)} ${join(' ', urls)} >/dev/null 2>&1 &`);
	if (rc != 0) {
		writefile(UPDATE_STATE, 'fail the update helper could not be started\n');
		release_update_lock();
		return { ok: false, error: 'the update helper could not be started', detail: `exit ${rc}` };
	}

	return { ok: true, started: true, version: info.latest_tag, files: names };
}

/* -------------------------------------------------------------- methods */

function do_status() {
	const rules = read_rules();
	const lv = live_state();
	const es = engine_state();
	const er = engine_rules();
	const pauses = read_pauses();
	const sched = read_sched();
	const autostops = read_autostops();
	const uptimes = read_uptime();
	const config_missing = !fs.access('/etc/config/' + UCI_CFG);

	const out = [];
	let enabled = 0, listening = 0, down = 0, paused = 0, scheduled = 0, stopped = 0, connections = 0, errors = 0;

	for (let i = 0; i < length(rules); i++) {
		const r = rules[i];
		const sock_up = (r.proto == 'udp') ? (lv.udp[r.listen] != null) : (lv.tcp[r.listen] != null);
		const conns = (r.proto == 'tcp' || r.proto == 'ssl') ? (lv.conns[r.listen] ?? 0) : 0;
		const st = er ? er[r.sid] : null;
		const puntil = pauses[r.sid];
		const sched_on = (r.sched_start == '' && r.sched_end == '' && r.sched_days == '')
			? null : (sched[r.sid] !== false);

		let status, error = null, paused_until = null;
		if (!r.enable) {
			status = 'disabled';
		}
		else if (puntil != null) {
			status = 'paused';
			paused_until = puntil;
		}
		else if (sched_on === false) {
			status = 'scheduled';
		}
		else if (autostops[r.sid] != null) {
			/* the engine gave up after repeated start failures */
			status = 'stopped';
			error = rule_error_from_logs(r.sid) || null;
		}
		else if (st != null) {
			/* the engine knows better than a port lookup */
			if (st.expected > 0 && st.listening == st.expected)
				status = 'listening';
			else if (st.listening > 0)
				status = 'partial';
			else
				status = 'down';
			error = st.error;
		}
		else {
			status = sock_up ? 'listening' : 'down';
		}

		if (r.enable) {
			enabled++;
			if (status == 'listening')
				listening++;
			else if (status == 'paused')
				paused++;
			else if (status == 'scheduled')
				scheduled++;
			else if (status == 'stopped')
				stopped++;
			else if (status != 'disabled')
				down++;
			if (error != null)
				errors++;
		}
		connections += conns;

		push(out, {
			sid: r.sid, name: r.name, enable: r.enable, proto: r.proto,
			listen: r.listen, dest_proto: r.dest_proto, dest_ip: r.dest_ip,
			dest_port: r.dest_port, family: r.family, proxy: r.proxy,
			proxy_server: r.proxy_server, proxy_port: r.proxy_port,
			firewall_accept: r.firewall_accept, status, conns, error,
			paused_until,
			autostop: autostops[r.sid] ?? null,
			uptime: (status == 'listening' || status == 'partial') && uptimes[r.sid] != null
				? uptimes[r.sid].uptime : null,
			starts: (status == 'listening' || status == 'partial') && uptimes[r.sid] != null
				? uptimes[r.sid].starts : null,
			sched_days: r.sched_days, sched_start: r.sched_start,
			sched_end: r.sched_end, conn_log: r.conn_log
		});
	}

	return {
		engine: es,
		counts: { total: length(out), enabled, listening, down, paused, scheduled, stopped, errors },
		connections,
		fw_conflicts: find_fw_conflicts(rules),
		/* the config file exists but UCI could not parse it: rules above
		 * is empty because reading failed, not because nothing is
		 * configured - the page must say so instead of "all down" */
		config_error: rules_load_failed,
		config_missing,
		/* whether this build carries the self-update helper: the view hides
		 * the update controls when it does not */
		update_supported: update_supported(),
		traffic: read_traffic(),
		rules: out
	};
}

function do_test(args) {
	const host = args?.dest_ip ?? '';
	const port = to_int(args?.dest_port);
	const dproto = args?.dest_proto ?? 'tcp4';
	const proxy = args?.proxy ?? '';
	let pserver = args?.proxy_server ?? '';
	let pport = to_int(args?.proxy_port);
	const upath = args?.dest_unix_path ?? '';
	const mgroup = args?.mcast_dst_group ?? '';
	const mport = to_int(args?.mcast_dst_port);

	/* A unix target has no address: the only meaningful test is opening its
	 * socket.  Without this the UI's Test button answered "unknown
	 * destination protocol 'unix'" for a perfectly valid rule. */
	if (dproto == 'unix') {
		if (!path_ok(upath))
			return { ok: false, detail: 'a unix target needs an absolute dst_unix_path' };
		const rcu = shell_rc(`${SAFE_PATH}socat -T3 -u /dev/null ${shellquote('UNIX-CONNECT:' + upath)} 2>/dev/null`);
		return (rcu == 0)
			? { ok: true, detail: 'connected to the socket' }
			: { ok: false, detail: `connection failed (socat exit ${rcu})` };
	}
	/* A multicast target is send-only: a datagram either leaves the box or
	 * it does not, and socat cannot report anything back. */
	if (dproto == 'mcast') {
		if (!mgroup_ok(mgroup) || mport <= 0 || mport > 65535)
			return { ok: false, detail: 'a multicast target needs mcast_dst_group and mcast_dst_port' };
		const rcm = shell_rc(`${SAFE_PATH}socat -T3 -u /dev/null ${shellquote(`UDP4-DATAGRAM:${mgroup}:${mport}`)} 2>/dev/null`);
		return (rcm == 0)
			? { ok: true, detail: 'multicast datagram sent (no handshake to verify)' }
			: { ok: false, detail: `send failed (socat exit ${rcm})` };
	}

	if (host == '' || port <= 0 || port > 65535)
		return { ok: false, detail: 'destination IP and port are required' };

	/* same character whitelist the generator enforces: this string reaches a
	 * command line, so it must not carry anything exotic */
	if (!host_ok(host))
		return { ok: false, detail: 'destination contains invalid characters' };

	/* host_ok() permits ':' (IPv6 literals), but the generator refuses an
	 * IPv6 literal on a v4 dial - it would bind and then fail on every
	 * connection.  Mirror that here, or the Test button blesses a rule
	 * the engine will never forward. */
	if (index(host, ':') >= 0 && (dproto == 'tcp4' || dproto == 'udp4'))
		return { ok: false, detail: 'an IPv6 target needs dest_proto tcp6/udp6/ssl' };

	/* connect-timeout bounds the dial itself; -T only bounds the transfer.
	 * Without it a black-holed target hangs the ubus call (and the UI). */
	let ro = '';
	let dial;
	if (proxy != '' && proxy != 'none') {
		if (dproto != 'tcp4')
			return { ok: false, detail: 'a proxy is only supported with a TCP/IPv4 target' };
		if (pserver == '')
			pserver = '127.0.0.1';
		/* the proxy server is concatenated into the socat address: the same
		 * whitelist the generator uses must apply here too */
		if (!host_ok(pserver))
			return { ok: false, detail: 'proxy server contains invalid characters' };
		/* the proxy address is built by colon-counting ("SOCKS4A:<proxy>:<host>:<port>"),
		 * so an IPv6 proxy literal breaks it - the generator refuses it too */
		if (index(pserver, ':') >= 0)
			return { ok: false, detail: 'proxy server cannot be an IPv6 address' };
		if (pport <= 0)
			pport = 1080;
		if (pport > 65535)
			return { ok: false, detail: 'proxy port is out of range' };
		ro = ',connect-timeout=5';
		if (proxy == 'socks4a' || proxy == 'socks4')
			dial = `SOCKS4A:${pserver}:${host}:${port},socksport=${pport}`;
		else if (proxy == 'http' || proxy == 'proxy')
			dial = `PROXY:${pserver}:${host}:${port},proxyport=${pport}`;
		else
			return { ok: false, detail: `unknown proxy type '${proxy}'` };
	}
	else if (dproto == 'tcp4') { dial = `TCP4:${host}:${port}`; ro = ',connect-timeout=5'; }
	else if (dproto == 'udp4') dial = `UDP4:${host}:${port}`;
	else if (dproto == 'tcp6') { dial = `TCP6:${dial_host(host)}:${port}`; ro = ',connect-timeout=5'; }
	else if (dproto == 'udp6') dial = `UDP6:${dial_host(host)}:${port}`;
	/* TLS targets were unsupported here too; verify=0 because the probe is a
	 * reachability check and the user's CA file is not what we are testing */
	else if (dproto == 'ssl') { dial = `OPENSSL:${dial_host(host)}:${port},verify=0`; ro = ',connect-timeout=5'; }
	else return { ok: false, detail: `unknown destination protocol '${dproto}'` };

	dial += ro;

	const rc = shell_rc(`${SAFE_PATH}socat -T3 -u /dev/null ${shellquote(dial)} 2>/dev/null`);

	if (dproto == 'udp4' || dproto == 'udp6')
		return { ok: (rc == 0), detail: (rc == 0 ? 'UDP probe sent (no handshake to verify)' : `socat exit ${rc}`) };

	return (rc == 0)
		? { ok: true, detail: 'connection succeeded' }
		: { ok: false, detail: `connection failed (socat exit ${rc})` };
}

/* Who is connected right now.  TCP only: UDP has no connection table, so the
 * page says so instead of showing an empty list that looks like "nobody". */
function do_peers(args) {
	const sid = args?.sid ?? '';
	if (!sid_ok(sid))
		return { ok: false, detail: 'bad section id' };

	const rules = read_rules();
	let rule = null;
	for (let i = 0; i < length(rules); i++)
		if (rules[i].sid == sid) { rule = rules[i]; break; }
	if (rule == null)
		return { ok: false, detail: 'no such rule' };
	if (rule.proto == 'udp')
		return { ok: true, sid, proto: 'udp', peers: [], note: 'UDP has no connection table' };

	const ports = listen_ports(rule.listen_raw);
	const fams = [];
	if (rule.proto == 'ssl' || rule.family == '' || rule.family == '4')
		push(fams, '4');
	if (rule.proto != 'ssl' && (rule.family == '' || rule.family == '6'))
		push(fams, '6');

	/* Read each connection table once: re-reading /proc/net/tcp* inside
	 * the port x family loop cost up to ports*families full table scans
	 * per call on a busy box. */
	const tabs = {};
	for (let f = 0; f < length(fams); f++)
		tabs[fams[f]] = net_conns((fams[f] == '6') ? '/proc/net/tcp6' : '/proc/net/tcp', fams[f]);

	const peers = [];
	for (let p = 0; p < length(ports); p++) {
		for (let f = 0; f < length(fams); f++) {
			const conns = tabs[fams[f]];
			for (let c = 0; c < length(conns); c++) {
				if (conns[c].lport != ports[p])
					continue;
				push(peers, { ip: conns[c].rip, port: conns[c].rport, fam: conns[c].fam, listen: ports[p] });
				if (length(peers) >= 200)
					return { ok: true, sid, proto: rule.proto, peers, truncated: true };
			}
		}
	}

	return { ok: true, sid, proto: rule.proto, peers };
}

/* ------------------------------------------------------- per-rule stderr */

/*
 * Every listener's stderr already goes to $RUNDIR/err/<sid>-<kind>-<port>.log
 * (that is how the page explains a rule that will not start).  A rule with
 * "conn_log" also passes `-d -d` to socat, so the same file then records each
 * transfer.  Reading it costs no fork and no new plumbing; the engine trims
 * oversized files every minute, and this call caps both the files it opens and
 * the lines it returns.
 */
function do_rule_log(args) {
	const sid = args?.sid ?? '';
	if (!sid_ok(sid))
		return { ok: false, detail: 'bad section id' };

	let rule = null;
	const rules = read_rules();
	for (let i = 0; i < length(rules); i++)
		if (rules[i].sid == sid) { rule = rules[i]; break; }
	if (rule == null)
		return { ok: false, detail: 'no such rule' };

	const want = to_int(args?.lines ?? 0);
	const n = (want > 0 && want <= RULE_LOG_MAX) ? want : RULE_LOG_LINES;

	let names = null;
	try { names = fs.lsdir(ERRDIR); } catch (e) { names = null; }
	if (names == null)
		return { ok: true, sid, proto: rule.proto, conn_log: rule.conn_log,
		         files: 0, lines: [], dir: ERRDIR };

	const lines = [];
	let files = 0;
	for (let i = 0; i < length(names) && files < 32; i++) {
		const name = names[i];
		if (!rule_file_match(name, sid, '.log'))
			continue;
		const path = `${ERRDIR}/${name}`;
		const st = fs.stat(path);
		if (st == null || (st.size ?? 0) > 262144)
			continue;
		const data = readfile(path);
		if (data == null || data == '')
			continue;
		files++;
		const all = split(data, '\n');
		for (let j = 0; j < length(all); j++) {
			const l = trim(all[j]);
			if (l != '')
				push(lines, l);
		}
	}

	const from = (length(lines) > n) ? length(lines) - n : 0;
	const out = [];
	for (let i = from; i < length(lines); i++)
		push(out, lines[i]);

	return { ok: true, sid, proto: rule.proto, conn_log: rule.conn_log,
	         files, lines: out, dir: ERRDIR };
}

/* ------------------------------------------------------------ migration --- */

/* Fields a migration candidate may carry.  The view validates them with the
 * same importCheck() the JSON import uses before anything reaches UCI, and the
 * generator validates them again on its next pass. */
function span_text(a, b) {
	return (a == b) ? `${a}` : `${a}-${b}`;
}

function first_list(v) {
	if (type(v) == 'array')
		return (length(v) > 0) ? `${v[0]}` : '';
	return `${v ?? ''}`;
}

/* A rule already listening on this port and forwarding to this target is the
 * same job: do not offer to add it twice. */
function same_rule(rules, c) {
	for (let i = 0; i < length(rules); i++) {
		const r = rules[i];
		if (r.proto != c.proto || r.listen_raw != c.listen_port)
			continue;
		if (r.dest_ip == c.dest_ip && `${r.dest_port}` == `${c.dest_port}`)
			return true;
	}
	return false;
}

function migrate_from_fw4(rules) {
	const out = [];
	const red = read_redirects();
	for (let i = 0; i < length(red); i++) {
		const rd = red[i];
		const spans = port_spans(rd.ports);
		if (length(spans) == 0)
			continue;
		const ip = first_list(rd.dest_ip);
		if (ip == '')
			continue;                       /* zone target: not a fixed forward */
		const dp = first_span_port(rd.dest_port);
		const v6 = addr_v6(addr_key(ip));
		const has_tcp = (trim(rd.proto) == '') || proto_has(rd.proto, 'tcp');
		const has_udp = (trim(rd.proto) == '') || proto_has(rd.proto, 'udp');
		const protos = [];
		if (has_tcp) push(protos, 'tcp');
		if (has_udp) push(protos, 'udp');
		if (length(protos) == 0)
			continue;

		for (let s = 0; s < length(spans) && s < 8; s++) {
			const lp = span_text(spans[s][0], spans[s][1]);
			for (let p = 0; p < length(protos); p++) {
				const proto = protos[p];
				const c = {
					source: 'fw4',
					source_sid: rd.sid,
					source_name: rd.name || rd.sid,
					remarks: rd.name || `fw4 ${rd.sid}`,
					enable: '0',
					proto,
					listen_port: lp,
					dest_proto: `${proto}${v6 ? '6' : '4'}`,
					dest_ip: addr_key(ip),
					dest_port: `${dp > 0 ? dp : spans[s][0]}`,
					family: (lc(trim(rd.family)) == 'ipv4') ? '4'
						: (lc(trim(rd.family)) == 'ipv6') ? '6' : '',
					firewall_accept: '1'
				};
				c.duplicate = same_rule(rules, c);
				push(out, c);
			}
		}
	}
	return out;
}

/* "host:port" / "[v6]:port" -> { host, port }, or null */
function split_hostport(s) {
	let host = '', port = '';
	if (substr(s, 0, 1) == '[') {
		const e = index(s, ']');
		if (e < 0 || substr(s, e + 1, 1) != ':')
			return null;
		host = substr(s, 1, e - 1);
		port = substr(s, e + 2);
	} else {
		let i = length(s) - 1;
		while (i >= 0 && substr(s, i, 1) != ':')
			i--;
		if (i < 1)
			return null;
		host = substr(s, 0, i);
		port = substr(s, i + 1);
	}
	if (!host_ok(host) || match(port, /^[0-9]+$/) == null)
		return null;
	const p = to_int(port);
	if (p < 1 || p > 65535)
		return null;
	return { host, port: p };
}

/*
 * The stock socat package stores its instances as `config socat` sections with
 * a raw SocatOptions line ("TCP4-LISTEN:8000,fork TCP4:192.168.1.20:80"), and
 * the old Lua app used the same section type with named options.  Both are
 * candidates for a one-click conversion; anything that cannot be expressed
 * exactly (TLS without its certificate, a proxy chain, custom options) is left
 * alone and counted as skipped instead of guessed at.
 */
function migrate_from_legacy(rules) {
	const out = [];
	const skipped = [];
	if (!fs.access('/etc/config/' + UCI_CFG))
		return { out, skipped };
	try {
		uci.load(UCI_CFG);
	} catch (e) {
		/* an unparsable config is not "nothing to migrate": say so in
		 * the skipped list instead of looking like a clean scan */
		rules_load_failed = true;
		push(skipped, { source: 'legacy', sid: '', reason: 'config could not be parsed' });
		return { out, skipped };
	}

	uci.foreach(UCI_CFG, 'socat', function(s) {
		const sid = s['.name'];
		const opts = s.SocatOptions ?? s.socat_options ?? '';

		if (opts != '') {
			const toks = split(trim(opts), /\s+/);
			let lt = '', dt = '';
			for (let i = 0; i < length(toks); i++) {
				const up = uc(toks[i]);
				if (lt == '' && index(up, '-LISTEN:') > 0)
					lt = toks[i];
				else if (dt == '' && (index(up, '-CONNECT:') > 0 ||
				         match(up, /^(TCP4?|UDP4?|TCP6|UDP6):/) != null))
					dt = toks[i];
			}
			if (lt == '' || dt == '') {
				push(skipped, { source: 'legacy', sid });
				return;
			}
			const c = parse_legacy_pair(lt, dt, sid);
			if (c == null) {
				push(skipped, { source: 'legacy', sid });
				return;
			}
			c.remarks = s.remarks ?? s.name ?? sid;
			c.duplicate = same_rule(rules, c);
			push(out, c);
			return;
		}

		/* the old Lua schema: same option names as ours, section type socat */
		if ((s.listen_port ?? '') == '' || ((s.dest_ip ?? '') == '' && (s.dest_proto ?? '') != 'unix')) {
			return;                          /* not something we can convert */
		}
		const proto = s.proto ?? 'tcp';
		if (proto != 'tcp' && proto != 'udp' && proto != 'ssl' && proto != 'unix')
			return;
		const c = {
			source: 'legacy',
			source_sid: sid,
			source_name: s.remarks ?? s.name ?? sid,
			remarks: s.remarks ?? s.name ?? sid,
			enable: '0',
			proto,
			listen_port: s.listen_port ?? '',
			dest_proto: s.dest_proto ?? 'tcp4',
			dest_ip: s.dest_ip ?? '',
			dest_port: s.dest_port ?? '',
			family: s.family ?? '',
			firewall_accept: s.firewall_accept ?? '0',
			unix_path: s.unix_path ?? '',
			dst_unix_path: s.dst_unix_path ?? '',
			src_allow: s.src_allow ?? ''
		};
		c.duplicate = same_rule(rules, c);
		push(out, c);
	});

	uci.unload(UCI_CFG);
	return { out, skipped };
}

/* one SocatOptions pair -> candidate, or null when it is not a plain
 * "listen -> dial" forward we can express as UCI */
function parse_legacy_pair(lt, dt, sid) {
	const lup = uc(lt);
	const c = {
		source: 'legacy', source_sid: sid, source_name: sid, remarks: sid,
		enable: '0', family: '', firewall_accept: '0'
	};
	let payload = null, fam = '';

	if (index(lup, 'OPENSSL-LISTEN:') >= 0)
		return null;                         /* needs a cert we cannot know */
	else if (index(lup, 'UNIX-LISTEN:') == 0) {
		payload = substr(lt, length('UNIX-LISTEN:'));
		const comma = index(payload, ',');
		if (comma > 0) payload = substr(payload, 0, comma);
		if (!path_ok(payload) ||
		    !(substr(payload, 0, 9) == '/var/run/' || substr(payload, 0, 5) == '/run/' || substr(payload, 0, 5) == '/tmp/'))
			return null;
		c.proto = 'unix';
		c.unix_path = payload;
		c.listen_port = '';
	} else {
		const kinds = [ 'TCP6-LISTEN:', 'TCP4-LISTEN:', 'TCP-LISTEN:',
		                'UDP6-LISTEN:', 'UDP4-LISTEN:', 'UDP-LISTEN:' ];
		let kind = '';
		for (let i = 0; i < length(kinds); i++) {
			if (index(lup, kinds[i]) == 0) { kind = kinds[i]; break; }
		}
		if (kind == '')
			return null;
		payload = substr(lt, length(kind));
		const comma = index(payload, ',');
		if (comma > 0) payload = substr(payload, 0, comma);
		if (match(payload, /^[0-9]+$/) == null)
			return null;
		const port = to_int(payload);
		if (port < 1 || port > 65535)
			return null;
		if (index(kind, 'UDP') == 0) c.proto = 'udp';
		else c.proto = 'tcp';
		if (index(kind, '6-') > 0) c.family = '6';
		else if (index(kind, '4-') > 0) c.family = '4';
		c.listen_port = `${port}`;
	}

	const dup = uc(dt);
	if (index(dup, 'UNIX-CONNECT:') == 0) {
		/* no +1: the character after the colon is the path's leading
		 * '/', and skipping it made every migrated unix target a
		 * relative path that path_ok() then rejected */
		const path = substr(dt, length('UNIX-CONNECT:'));
		const comma = index(path, ',');
		const p = (comma > 0) ? substr(path, 0, comma) : path;
		if (!path_ok(p))
			return null;
		c.dest_proto = 'unix';
		c.dst_unix_path = p;
		c.dest_ip = '';
		c.dest_port = '';
		return c;
	}
	if (index(dup, 'SOCKS4A:') == 0 || index(dup, 'PROXY:') == 0 ||
	    index(dup, 'OPENSSL:') == 0 || index(dup, 'SSL:') == 0)
		return null;

	let hp = null;
	if (index(dup, 'TCP6:') == 0) { hp = split_hostport(substr(dt, 5)); c.dest_proto = 'tcp6'; }
	else if (index(dup, 'TCP4:') == 0) { hp = split_hostport(substr(dt, 5)); c.dest_proto = 'tcp4'; }
	else if (index(dup, 'TCP:') == 0)  { hp = split_hostport(substr(dt, 4)); c.dest_proto = 'tcp4'; }
	else if (index(dup, 'UDP6:') == 0) { hp = split_hostport(substr(dt, 5)); c.dest_proto = 'udp6'; }
	else if (index(dup, 'UDP4:') == 0) { hp = split_hostport(substr(dt, 5)); c.dest_proto = 'udp4'; }
	else if (index(dup, 'UDP:') == 0)  { hp = split_hostport(substr(dt, 4)); c.dest_proto = 'udp4'; }
	else return null;
	if (hp == null)
		return null;
	c.dest_ip = hp.host;
	c.dest_port = `${hp.port}`;
	return c;
}

function do_migrate_scan() {
	const rules = read_rules();
	const fw = migrate_from_fw4(rules);
	const lg = migrate_from_legacy(rules);
	const all = [];
	for (let i = 0; i < length(fw); i++) push(all, fw[i]);
	for (let i = 0; i < length(lg.out); i++) push(all, lg.out[i]);
	return { ok: true, candidates: all, skipped: lg.skipped };
}

function do_pause(args) {	const sid = args?.sid ?? '';
	if (!sid_ok(sid))
		return { ok: false, detail: 'bad section id' };
	let found = false;
	const rules = read_rules();
	for (let i = 0; i < length(rules); i++)
		if (rules[i].sid == sid) { found = true; break; }
	if (!found)
		return { ok: false, detail: 'no such rule' };

	const minutes = to_int(args?.minutes ?? 0);
	if (minutes < 1 || minutes > 10080)
		return { ok: false, detail: 'minutes must be 1-10080' };

	/* the engine may be stopped (no run dir at all): create the whole path */
	shell_rc(SAFE_PATH + 'mkdir -p ' + shellquote(PAUSEDIR));
	const until = time() + minutes * 60;
	/* fs.writefile() returns null on failure, it does not throw */
	if (writefile(`${PAUSEDIR}/${sid}`, `${until}\n`) == null)
		return { ok: false, detail: 'could not write the pause marker' };
	if (engine_alive())
		shell_rc(SAFE_PATH + cmd_timeout(shellquote(ENGINE) + ' reconcile', 60) + ' >/dev/null 2>&1');
	return { ok: true, sid, until, minutes };
}

function do_resume(args) {
	const sid = args?.sid ?? '';
	if (!sid_ok(sid))
		return { ok: false, detail: 'bad section id' };
	let found = false;
	const rules = read_rules();
	for (let i = 0; i < length(rules); i++)
		if (rules[i].sid == sid) { found = true; break; }
	if (!found)
		return { ok: false, detail: 'no such rule' };
	fs.unlink(`${PAUSEDIR}/${sid}`);
	/* an auto-stopped rule also gets a clean failure counter, or it would be
	 * parked again on the very next pass */
	let names = null;
	try { names = fs.lsdir(STARTSDIR); } catch (e) { names = null; }
	if (names != null)
		for (let i = 0; i < length(names); i++)
			if (rule_file_match(names[i], sid, ''))
				fs.unlink(`${STARTSDIR}/${names[i]}`);
	fs.unlink(`${AUTOSTOPDIR}/${sid}`);
	if (engine_alive())
		shell_rc(SAFE_PATH + cmd_timeout(shellquote(ENGINE) + ' reconcile', 60) + ' >/dev/null 2>&1');
	return { ok: true, sid };
}

function do_action(what, arg) {
	let cmd;

	if (what == 'rule_restart' && !engine_alive())
		return { ok: false, detail: 'engine is stopped' };

	switch (what) {
	case 'start':        cmd = `${shellquote(CTL)} start`; break;
	case 'stop':         cmd = `${shellquote(CTL)} stop`; break;
	case 'restart':      cmd = `${shellquote(CTL)} restart`; break;
	case 'reload':       cmd = shellquote(RELOAD); break;
	case 'rule_restart': cmd = `${shellquote(ENGINE)} restart-rule ${shellquote(arg ?? '')}`; break;
	default:             return { ok: false, detail: 'unknown action' };
	}

	const rc = shell_rc(SAFE_PATH + cmd_timeout(cmd, 60) + ' >/dev/null 2>&1');
	return { ok: (rc == 0), detail: (rc == 0 ? '' : `exit ${rc}`) };
}

return {
	'luci.socat-reforged': {
		status: {
			call: function() {
				return do_status();
			}
		},
		test: {
			args: { dest_ip: '', dest_port: 0, dest_proto: 'tcp4', proxy: '', proxy_server: '', proxy_port: 0,
				dest_unix_path: '', mcast_dst_group: '', mcast_dst_port: 0 },
			call: function(request) {
				return do_test(request.args);
			}
		},
		start: {
			call: function() {
				return do_action('start');
			}
		},
		stop: {
			call: function() {
				return do_action('stop');
			}
		},
		restart: {
			call: function() {
				return do_action('restart');
			}
		},
		reload: {
			call: function() {
				return do_action('reload');
			}
		},
		rule_restart: {
			args: { sid: '' },
			call: function(request) {
				const sid = request.args?.sid ?? '';
				if (sid == '')
					return { ok: false, detail: 'section id is required' };
				return do_action('rule_restart', sid);
			}
		},
		peers: {
			args: { sid: '' },
			call: function(request) {
				return do_peers(request.args);
			}
		},
		rule_log: {
			args: { sid: '', lines: 0 },
			call: function(request) {
				return do_rule_log(request.args);
			}
		},
		migrate_scan: {
			call: function() {
				return do_migrate_scan();
			}
		},
		port_owners: {
			call: function() {
				return do_port_owners();
			}
		},
		rule_pause: {
			args: { sid: '', minutes: 0 },
			call: function(request) {
				return do_pause(request.args);
			}
		},
		rule_resume: {
			args: { sid: '' },
			call: function(request) {
				return do_resume(request.args);
			}
		},
		log: {
			args: { lines: 0 },
			call: function(request) {
				return do_log(request.args);
			}
		},
		log_clear: {
			call: function() {
				return do_log_clear();
			}
		},
		update_check: {
			args: { force: 0 },
			call: function(request) {
				return do_update_check(request.args);
			}
		},
		update_install: {
			call: function() {
				return do_update_install();
			}
		},
		update_status: {
			call: function() {
				return do_update_status();
			}
		}
	}
};
