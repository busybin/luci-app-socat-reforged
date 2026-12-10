#!/bin/sh
# ============================================================================
# tests/host/package-layout.sh — what the *package* looks like on a device
# ============================================================================
# Every other suite tests the code.  This one tests the thing users actually
# install, because three defects lived exactly there and no suite could see
# them:
#
#   * the engine, the procd init script and the ctl helper were committed
#     without the executable bit, and luci.mk ships `root/` with `cp -pR`, so
#     the package installed them 0644: procd could not start the service,
#     `/etc/socat-boot.sh` could not be run, and the LuCI Start/Stop buttons
#     failed with "permission denied";
#   * the postinst in the Makefile used `$$$(date ...)` and a bare `$'`, and a
#     Makefile `define` expands the first to `$(` and eats the second, so the
#     *shipped* postinst was a syntax error ("Unterminated quoted string") and
#     never created the config or enabled the service;
#   * `PKG_MAINTAINER` is not read by luci.mk (it is `LUCI_MAINTAINER`), so the
#     package metadata fell back to "OpenWrt LuCI community" and the LuCI URL.
#
# Usage: sh tests/host/package-layout.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/lib.sh"

MK=$REPO/Makefile
WORK=$HERE/.work-pkg
rm -rf "$WORK"; mkdir -p "$WORK"

# ------------------------------------------------------------------ bits ----
# files that are executed on the device (by procd, by ucitrack, by the UI)
execs="root/etc/socat-boot.sh
root/etc/init.d/socat-reforged
root/etc/hotplug.d/iface/99-socat-reforged
root/usr/libexec/socat-reforged-ctl
root/usr/libexec/socat-reforged-update
root/usr/libexec/socat-reforged-apply-deferred
root/usr/libexec/socat-reforged-reload"
# ...and the scripts a user runs from a checkout
for f in install.sh uninstall.sh; do execs="$execs
$f"; done

for f in $execs; do
	[ -x "$REPO/$f" ] && mode=yes || mode=no
	check "$f is executable" yes "$mode"
done

# data files only need to be readable (the engine runs awk -f on them)
for f in root/usr/libexec/socat-reforged-gen.awk root/usr/libexec/socat-reforged-zones.awk \
         root/usr/share/rpcd/ucode/luci.socat-reforged.uc htdocs/luci-static/resources/view/network/socat-reforged.js; do
	[ -r "$REPO/$f" ] && [ -s "$REPO/$f" ] && r=yes || r=no
	check "$f is readable and non-empty" yes "$r"
done

# ------------------------------------------------------------- layout -------
# luci.mk installs `root/` -> / and `htdocs/` -> /www; it does *not* know
# `files/`, which is how an empty package was shipped once.
check 'no files/ dir (luci.mk would ignore it)' 0 "$([ -d "$REPO/files" ] && echo 1 || echo 0)"
check 'the view is where luci.mk puts it' 1 \
	"$([ -f "$REPO/htdocs/luci-static/resources/view/network/socat-reforged.js" ] && echo 1 || echo 0)"
check 'the engine is under root/' 1 "$([ -f "$REPO/root/etc/socat-boot.sh" ] && echo 1 || echo 0)"
check 'the rpcd backend is under root/' 1 \
	"$([ -f "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc" ] && echo 1 || echo 0)"

# --------------------------------------------------------- Makefile meta ----
check 'PKG_VERSION is a bare number (apk needs that)' 1 "$(grep -cE '^PKG_VERSION:=[0-9]+$' "$MK")"
check 'LUCI_MAINTAINER is set (PKG_MAINTAINER is ignored)' 1 "$(grep -cE '^LUCI_MAINTAINER:=' "$MK")"
check 'LUCI_URL points at this repository' 1 \
	"$(grep -cE '^LUCI_URL:=https://github.com/busybin/luci-app-socat-reforged' "$MK")"
check 'LUCI_DESCRIPTION is set (package description)' 1 "$(grep -cE '^LUCI_DESCRIPTION:=' "$MK")"
check 'no stale PKG_MAINTAINER' 0 "$(grep -cE '^PKG_MAINTAINER:=' "$MK")"

# -------------------------------------------------- postinst under make -----
# The postinst is a Makefile `define`: `$$` becomes `$`, a bare `$'` loses the
# dollar and `$$$(` becomes `$(`.  Two static checks for the known shapes...
cat > "$WORK/scan.awk" <<'AWK'
# comments may quote the traps on purpose (that is how the next person learns
# about them); only real recipe lines are scanned
/^[[:space:]]*#/ { next }
/[^$]\$'/  { barequote++ }
/\$\$\$\(/ { triple++ }
END { printf "%d %d\n", barequote+0, triple+0 }
AWK
set -- $(awk -f "$WORK/scan.awk" "$MK")
check 'no bare $ before a quote (make eats the dollar)' 0 "$1"
check 'no $$$( in the Makefile (make expands it)' 0 "$2"

# ...and, when make is available, the real thing: expand the define exactly the
# way the OpenWrt build does and syntax-check the result.
if command -v make >/dev/null 2>&1; then
	awk '/^define Package\/luci-app-socat-reforged\/postinst$/{f=1;next} /^endef$/{f=0} f' "$MK" > "$WORK/body.mk"
	{
		echo 'define X'
		cat "$WORK/body.mk"
		echo 'endef'
		echo '$(info $(X))'
		echo 'all:'
		printf '\t@true\n'
	} > "$WORK/expand.mk"
	make -f "$WORK/expand.mk" > "$WORK/postinst.sh" 2>"$WORK/make.err"
	grep -v '^make' "$WORK/postinst.sh" > "$WORK/postinst.clean"
	mv "$WORK/postinst.clean" "$WORK/postinst.sh"
	if sh -n "$WORK/postinst.sh" 2>"$WORK/syntax.err"; then rc=0; else rc=1; fi
	check 'the expanded postinst is valid shell' 0 "$rc"
	has 'the postinst can create a missing config file' \
		'[ -f /etc/config/socat ] || : > /etc/config/socat' "$(cat "$WORK/postinst.sh")"
	has 'the backup name keeps its command substitution' \
		'init.d.socat.$(date +' "$(cat "$WORK/postinst.sh")"
	has 'the legacy init is backed up outside /etc/init.d' \
		'/etc/socat-reforged-backup/init.d.socat.' "$(cat "$WORK/postinst.sh")"
	has 'the legacy init backups are pruned' \
		'tail -n +6' "$(cat "$WORK/postinst.sh")"
	has 'the pgrep pattern keeps its anchor and quote' "'^(/bin/)?sh /etc/socat-boot.sh\$'" "$(cat "$WORK/postinst.sh")"
	# The old pattern ('/etc/socat-boot.sh$') matched *any* command line that
	# merely ended with the path — it killed the `docker exec ... /etc/
	# socat-boot.sh` that was running the install during the first stock-box
	# test.  Only "sh /etc/socat-boot.sh" (the engine loop) may match.
	if command -v pgrep >/dev/null 2>&1; then
		sh -c 'sleep 30 & wait; : /etc/socat-boot.sh' &
		vpid=$!
		for i in 1 2 3 4 5 6 7 8 9 10; do
			pgrep -f '/etc/socat-boot.sh$' | grep -qx "$vpid" && break
			sleep 0.1
		done
		old_hit=$(pgrep -f '/etc/socat-boot.sh$' | grep -cx "$vpid")
		new_hit=$(pgrep -f '^(/bin/)?sh /etc/socat-boot.sh$' | grep -cx "$vpid")
		kill "$vpid" 2>/dev/null
		wait "$vpid" 2>/dev/null
		check '...while the old pattern did match it' 1 "$old_hit"
		check 'the shipped pattern matches only the engine loop' 0 "$new_hit"
	fi
else
	printf '  %-46s %s\n' 'the expanded postinst is valid shell' '(skipped: no make)'
fi

# -------------------------------------------- prerm / postrm under make -----
# Without a prerm the package manager removes the files while the engine keeps
# forwarding, and its socat_reforged_* accept rules stay in /etc/config/firewall
# forever (WAN ports open for a package that is gone).
if command -v make >/dev/null 2>&1; then
	for hook in prerm postrm; do
		awk -v h="define Package/luci-app-socat-reforged/$hook" '$0 == h {f=1;next} /^endef$/{f=0} f' "$MK" > "$WORK/$hook.mk"
		{
			echo 'define X'
			cat "$WORK/$hook.mk"
			echo 'endef'
			echo '$(info $(X))'
			echo 'all:'
			printf '\t@true\n'
		} > "$WORK/expand-$hook.mk"
		make -f "$WORK/expand-$hook.mk" > "$WORK/$hook.sh" 2>/dev/null
		grep -v '^make' "$WORK/$hook.sh" > "$WORK/$hook.clean" && mv "$WORK/$hook.clean" "$WORK/$hook.sh"
		if sh -n "$WORK/$hook.sh" 2>/dev/null; then rc=0; else rc=1; fi
		check "the expanded $hook is valid shell" 0 "$rc"
		# apk execve()s these directly, so a missing shebang is ENOEXEC 127
		has "the $hook carries a shebang" '#!/bin/sh' "$(head -1 "$WORK/$hook.sh")"
	done
	has 'the prerm stops the engine and drops its firewall rules' \
		'/etc/socat-boot.sh cleanup' "$(cat "$WORK/prerm.sh")"
	has 'the prerm does nothing inside an image build' \
		'${IPKG_INSTROOT}' "$(cat "$WORK/prerm.sh")"
	has 'the postrm removes the legacy-init backup' \
		'/etc/socat-reforged-backup' "$(cat "$WORK/postrm.sh")"
	# an upgrade already goes through postinst (stop old engine, start new one);
	# letting the removal hooks run would wipe the run state for nothing
	for hook in prerm postrm; do
		IPKG_INSTROOT=/nonexistent sh "$WORK/$hook.sh" >/dev/null 2>&1 && rc=0 || rc=1
		check "the $hook is a no-op inside an image build" 0 "$rc"
		sh "$WORK/$hook.sh" upgrade >/dev/null 2>&1 && rc=0 || rc=1
		check "the $hook is a no-op on upgrade" 0 "$rc"
	done
else
	printf '  %-46s %s\n' 'prerm/postrm hooks' '(skipped: no make)'
fi

# a package manager parks a protected file it will not overwrite as
# <file>.apk-new; the helper takes those, and the postinst runs it before it
# restarts the service (otherwise the new package starts the previous engine)
DEFER=$REPO/root/usr/libexec/socat-reforged-apply-deferred
sh -n "$DEFER" 2>/dev/null && rc=0 || rc=1
check 'the deferred-copy helper is valid shell' 0 "$rc"
if [ -f "$WORK/postinst.sh" ]; then
	helper_line=$(grep -n 'socat-reforged-apply-deferred' "$WORK/postinst.sh" | head -1 | cut -d: -f1)
	restart_line=$(grep -n 'init.d/socat-reforged restart' "$WORK/postinst.sh" | head -1 | cut -d: -f1)
	[ -n "$helper_line" ] && [ -n "$restart_line" ] && [ "$helper_line" -lt "$restart_line" ] && rc=yes || rc=no
	check 'the postinst applies them before restarting the service' yes "$rc"
	stamp_line=$(grep -n '> /usr/libexec/socat-reforged-version' "$WORK/postinst.sh" | head -1 | cut -d: -f1)
	[ -n "$stamp_line" ] && [ -n "$restart_line" ] && [ "$stamp_line" -lt "$restart_line" ] && rc=yes || rc=no
	check 'the postinst writes the version stamp before the restart' yes "$rc"
else
	printf '  %-46s %s\n' 'the postinst applies them before restarting the service' '(skipped: no make)'
	printf '  %-46s %s\n' 'the postinst writes the version stamp before the restart' '(skipped: no make)'
fi

# behaviour, on a throw-away root: the deferred copy wins, nothing else moves
dr="$WORK/defer-root"
mkdir -p "$dr/etc" "$dr/usr/libexec"
printf 'old\n' > "$dr/etc/socat-boot.sh"
printf 'new\n' > "$dr/etc/socat-boot.sh.apk-new"
printf 'oldctl\n' > "$dr/usr/libexec/socat-reforged-ctl"
printf 'newctl\n' > "$dr/usr/libexec/socat-reforged-ctl.opkg-new"
printf 'keep\n' > "$dr/etc/not-ours"
sh "$DEFER" "$dr" >"$WORK/defer.out" 2>&1; rc=$?
check 'the helper succeeds when it applied the copies' 0 "$rc"
check 'the helper says what it applied' 2 "$(grep -c 'applied the packaged copy' "$WORK/defer.out")"
check 'the apk-new copy replaced the engine' new "$(cat "$dr/etc/socat-boot.sh")"
check 'the apk-new file is gone' 0 "$([ -e "$dr/etc/socat-boot.sh.apk-new" ] && echo 1 || echo 0)"
check 'the opkg-new copy replaced the ctl helper' newctl "$(cat "$dr/usr/libexec/socat-reforged-ctl")"
check 'a file nobody deferred is left alone' keep "$(cat "$dr/etc/not-ours")"
sh "$DEFER" "$dr" >"$WORK/defer.out" 2>&1; rc=$?
check 'a clean tree succeeds' 0 "$rc"
check '...and prints nothing' 0 "$(wc -c < "$WORK/defer.out")"

# --------------------------------------------- install.sh keeps the bits ----
# the manual path must chmod what it copies (that is why a manual deploy works
# while the package was broken)
check 'install.sh installs the engine 755' 1 "$(grep -c 'root/etc/socat-boot.sh /etc/socat-boot.sh 755' "$REPO/install.sh")"
check 'install.sh installs the init script 755' 1 "$(grep -c 'root/etc/init.d/socat-reforged /etc/init.d/socat-reforged 755' "$REPO/install.sh")"
check 'install.sh installs the ctl helper 755' 1 "$(grep -c 'root/usr/libexec/socat-reforged-ctl /usr/libexec/socat-reforged-ctl 755' "$REPO/install.sh")"
check 'install.sh installs the deferred-copy helper 755' 1 \
	"$(grep -c 'socat-reforged-apply-deferred /usr/libexec/socat-reforged-apply-deferred 755' "$REPO/install.sh")"
check 'install.sh keeps data files 644' 1 "$(grep -c 'socat-reforged-gen.awk /usr/libexec/socat-reforged-gen.awk 644' "$REPO/install.sh")"
# uci set cannot create a missing package file ("Entry not found"), so the
# section creation has to touch it first — the same guard is in the postinst
check 'install.sh can create a missing config file' 1 \
	"$(grep -c '|| : > /etc/config/socat' "$REPO/install.sh")"
# procd swallows a start issued while it tears the old instance down: the box
# then has its workers up and no engine, so both installers wait for the old
# loop and check that a new one really came up
has 'install.sh waits for the old engine loop' \
	"pgrep -f '^(/bin/)?sh /etc/socat-boot.sh$'" "$(cat "$REPO/install.sh")"
has 'install.sh reports an engine that did not come up' \
	'WARNING: the engine did not come up' "$(cat "$REPO/install.sh")"
if [ -f "$WORK/postinst.sh" ]; then
	has 'the postinst waits for the old engine loop' \
		'pgrep -f' "$(cat "$WORK/postinst.sh")"
	has 'the postinst reports an engine that did not come up' \
		'engine did not come up after the upgrade' "$(cat "$WORK/postinst.sh")"
fi

# ------------------------------------------------ self-update stays runnable --
# the "Update now" button exec's this helper through rpcd, and the ACL has to
# grant the three update methods (the view calls them, and an ungranted method
# only fails in the browser)
check 'install.sh installs the self-update helper 755' 1 \
	"$(grep -c 'root/usr/libexec/socat-reforged-update /usr/libexec/socat-reforged-update 755' "$REPO/install.sh")"
sh -n "$REPO/root/usr/libexec/socat-reforged-update" 2>/dev/null && rc=0 || rc=1
check 'the self-update helper is valid shell' 0 "$rc"
acl=$REPO/root/usr/share/rpcd/acl.d/luci-app-socat-reforged.json
for m in update_check update_status rule_log migrate_scan; do
	check "the ACL grants $m" 1 "$(grep -c "\"$m\"" "$acl")"
done
# installing a package needs root: keep it out of the app's ACL entirely
check 'the ACL does not grant update_install' 0 "$(grep -c '"update_install"' "$acl")"
check 'the ACL grants test only as a write method' 1 \
	"$(grep -c '"log_clear", "test"' "$acl")"
check 'the backend implements update_install' 1 \
	"$(grep -c 'update_install: {' "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc")"
for m in rule_log migrate_scan; do
	check "the backend implements $m" 1 \
		"$(grep -c "$m: {" "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc")"
done

# ucode has no global String(): a stray String() only fails at runtime on the router
check 'the backend never calls ucode-missing String()' 0 \
	"$(grep -c 'String(' "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc" || true)"

# the backend method stays (root and custom ACLs may grant it), but the
# app's own ACL must not hand reload to every session that can open the page
check 'the ACL does not grant reload' 0 "$(grep -c '"reload"' "$acl" || true)"
check 'LUCI_DEPENDS pulls firewall4 + nftables' 2 \
	"$(grep -o '+firewall4\|+nftables' "$REPO/Makefile" | wc -l | tr -d ' ')"

# No ucode interpreter exists on a plain dev/CI host, so the backend used
# to be checked by grep alone (a truncated or brace-broken .uc passed
# everywhere until it met a router).  This scanner walks the file outside
# strings/comments/templates and requires balanced delimiters; the router
# suite (tests/router/backend-checks.uc) remains the execution check.
cat > "$WORK/ucbalance.awk" <<'AWKEOF'
BEGIN { st = "n"; pd = 0; cd = 0; sd = 0; sp = 0; bad = 0 }
function fail(m) { if (!bad) { print "unbalanced: " m " near line " NR; bad = 1 } }
{
	line = $0
	for (i = 1; i <= length(line); i++) {
		c = substr(line, i, 1); nx = substr(line, i + 1, 1)
		if (st == "lc") continue
		if (st == "bc") { if (c == "*" && nx == "/") { st = "n"; i++ } continue }
		if (st == "sq" || st == "dq") {
			if (c == "\\") i++
			else if ((st == "sq" && c == "'") || (st == "dq" && c == "\"")) st = "n"
			continue
		}
		if (st == "tpl") {
			if (c == "\\") i++
			else if (c == "`") st = "n"
			else if (c == "$" && nx == "{") { sp++; bd[sp] = 0; cd++; st = "n"; i++ }
			continue
		}
		if (c == "/" && nx == "/") { st = "lc"; i++; continue }
		if (c == "/" && nx == "*") { st = "bc"; i++; continue }
		if (c == "'") { st = "sq"; continue }
		if (c == "\"") { st = "dq"; continue }
		if (c == "`") { st = "tpl"; continue }
		if (c == "(") { pd++; continue }
		if (c == "[") { sd++; continue }
		if (c == "{") { cd++; if (sp > 0) bd[sp]++; continue }
		if (c == ")") { pd--; if (pd < 0) fail("unmatched )"); continue }
		if (c == "]") { sd--; if (sd < 0) fail("unmatched ]"); continue }
		if (c == "}") {
			cd--
			if (cd < 0) fail("unmatched }")
			if (sp > 0) {
				if (bd[sp] == 0) { sp--; st = "tpl" }
				else bd[sp]--
			}
			continue
		}
	}
	if (st == "lc") st = "n"
	else if (st == "sq" || st == "dq") fail("unterminated string at end of line")
}
END {
	if (st == "bc") fail("unterminated comment")
	if (st == "tpl") fail("unterminated template string")
	if (sp > 0) fail("unterminated template expression")
	if (pd != 0 || cd != 0 || sd != 0)
		fail("open delimiters at end of file: ()=" pd " {}=" cd " []=" sd)
	exit bad
}
AWKEOF
awk -f "$WORK/ucbalance.awk" "$REPO/root/usr/share/rpcd/ucode/luci.socat-reforged.uc" >/dev/null 2>&1 && rc=0 || rc=1
check 'the ucode backend is delimiter-balanced' 0 "$rc"

# generated test scratch must never become a tracked artifact 
check 'test scratch directories are git-ignored' 1 "$(grep -c '^\.work-\*/' "$REPO/.gitignore" || true)"
check 'no scratch directory is tracked' 0 "$(git -C "$REPO" ls-files | grep -c '/\.work-' || true)"

rm -rf "$WORK"
summary 'package layout'
