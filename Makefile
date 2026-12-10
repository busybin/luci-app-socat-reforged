# luci-app-socat-reforged — release V9 (self-upstream)
# V8 keeps the vendor-agnostic behaviour of V7: the engine settings cover only
# what a stock OpenWrt router needs, and no ISP- or service-specific workaround
# ships with the package.
# Versioning: tag / Release = "V9", PKG_VERSION = "9" (see below).
# OpenWrt 25.x ucode-native LuCI for the custom socat forwarding engine.
# A ground-up rewrite ("reforged") of the classic Lua/CBI socat page, which
# cannot run on 25.x (no /usr/lib/lua tree). Distinct name to avoid clashing
# with luci-app-socat.
#
# Versioning: the git tag / GitHub Release use "V<integer>" (V2, V3, ...), but
# PKG_VERSION must be a bare number because the apk format (OpenWrt 25.x /
# snapshot) rejects versions that do not start with a digit. So PKG_VERSION is
# the release integer without the "V" (V2 -> 2).
#
# +uclient-fetch is for the "check for updates / update now" button: it is the
# HTTPS downloader that ships with the base system (curl/wget are fallbacks).

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-socat-reforged
PKG_VERSION:=9
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE

LUCI_TITLE:=LuCI support for Socat (Reforged, custom engine)
LUCI_DESCRIPTION:=Port forwarding manager backed by a self-healing custom socat \
	engine: TCP/UDP over IPv4 and IPv6, TLS, unix sockets and multicast, with a \
	procd service, per-rule live status and a ucode backend.
LUCI_DEPENDS:=+luci-base +socat +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +uclient-fetch +ca-bundle +firewall4 +nftables
LUCI_PKGARCH:=all
# luci.mk reads these two (a bare PKG_MAINTAINER is silently dropped, and URL
# then falls back to the LuCI feed).
LUCI_MAINTAINER:=busybin <65460344+busybin@users.noreply.github.com>
LUCI_URL:=https://github.com/busybin/luci-app-socat-reforged

# The package ships the engine (/etc/socat-boot.sh + the generator awk in
# /usr/libexec) and its procd service (/etc/init.d/socat-reforged). Enable the
# service on install and migrate off a legacy init that runs the same engine,
# so only one loop can ever run.
#
# This is a Makefile `define`, not a plain script, so the escaping matters:
# `$$` becomes `$`, a *bare* `$'` silently loses the dollar (which made the
# pgrep pattern below an unterminated quote and broke the whole postinst), and
# `$$$(` expands to `$(` as a make variable reference (which turned the backup
# name into a literal "$").  Shell substitutions need `$$(`, literal dollars
# need `$$`.
define Package/luci-app-socat-reforged/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	[ -f /etc/config/socat ] || : > /etc/config/socat; \
	if ! uci -q get socat.reforged >/dev/null 2>&1; then
		uci set socat.reforged=internal
		uci set socat.reforged.note='managed by luci-app-socat-reforged'
		uci commit socat
	fi
	if [ -f /etc/init.d/socat ] && grep -q socat-boot.sh /etc/init.d/socat 2>/dev/null; then
		/etc/init.d/socat stop >/dev/null 2>&1
		/etc/init.d/socat disable >/dev/null 2>&1
		rm -f /etc/rc.d/S??socat /etc/rc.d/K??socat
		mkdir -p /etc/socat-reforged-backup 2>/dev/null
		cp -p /etc/init.d/socat /etc/socat-reforged-backup/init.d.socat.$$(date +%Y%m%d-%H%M%S) 2>/dev/null
		ls -1t /etc/socat-reforged-backup/init.d.socat.* 2>/dev/null | tail -n +6 | while read -r b; do rm -f "$$b"; done
		rm -f /etc/init.d/socat
		ubus call service delete '{"name":"socat"}' >/dev/null 2>&1
	fi
	ubus call service delete '{"name":"socat-reforged"}' >/dev/null 2>&1
	# wait for the old loop, then restart and check a new one really came up:
	# procd swallows a start issued while it is still tearing the old instance
	# down, which leaves the box with its workers up and no engine
	for i in 1 2 3 4 5 6 7 8 9 10; do
		pgrep -f '^(/bin/)?sh /etc/socat-boot.sh$$' >/dev/null 2>&1 || break
		sleep 1
	done
	for p in $$(pgrep -f '^(/bin/)?sh /etc/socat-boot.sh$$' 2>/dev/null); do kill -9 "$$p" 2>/dev/null; done
	[ -x /etc/socat-boot.sh ] && /etc/socat-boot.sh cleanup >/dev/null 2>&1
	[ -x /usr/libexec/socat-reforged-apply-deferred ] && \
		/usr/libexec/socat-reforged-apply-deferred >/dev/null 2>&1
	# the engine reads the stamp at startup; write it before the restart
	{ echo "PKG_VERSION=$(PKG_VERSION)-$(PKG_RELEASE)"; \
	  echo "BUILD=$(PKG_VERSION)-$(PKG_RELEASE)"; \
	  echo "BUILT=package"; } > /usr/libexec/socat-reforged-version
	/etc/init.d/socat-reforged enable
	/etc/init.d/socat-reforged restart
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		pgrep -f '^(/bin/)?sh /etc/socat-boot.sh$$' >/dev/null 2>&1 && break
		/etc/init.d/socat-reforged restart >/dev/null 2>&1
		sleep 1
	done
	pgrep -f '^(/bin/)?sh /etc/socat-boot.sh$$' >/dev/null 2>&1 || \
		logger -p err -t socat-reforged 'engine did not come up after the upgrade; start it with /etc/init.d/socat-reforged restart'
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache*
	/etc/init.d/rpcd reload 2>/dev/null || /etc/init.d/rpcd restart
	exit 0
}
endef
# Removal: the files disappear, but a running engine does not.  Without this
# the socat workers keep forwarding (procd only loses its init script) and the
# socat_reforged_* accept rules stay in /etc/config/firewall forever, keeping
# WAN ports open for a package that is no longer installed.
#
# Both hooks are for removal only: opkg runs them with "upgrade" as $1 during
# an upgrade, where the postinst already stops the old engine and starts the
# new one, and apk maps them to pre-/post-deinstall.  Running on upgrade would
# drop the run state (update progress, parked rules, error logs) for nothing.
define Package/luci-app-socat-reforged/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${1:-remove}" = upgrade ] && exit 0
[ -x /etc/init.d/socat-reforged ] && /etc/init.d/socat-reforged disable >/dev/null 2>&1
[ -x /etc/socat-boot.sh ] && /etc/socat-boot.sh cleanup >/dev/null 2>&1
# cleanup stops the workers but not the loop itself; a loop that survives
# the package removal would respawn forwards whose files are gone, the
# same failure the postinst guards against on the way in
for i in 1 2 3 4 5; do
	pgrep -f '^(/bin/)?sh /etc/socat-boot.sh( |$$)' >/dev/null 2>&1 || break
	sleep 1
done
for p in $$(pgrep -f '^(/bin/)?sh /etc/socat-boot.sh( |$$)' 2>/dev/null); do kill -9 "$$p" 2>/dev/null; done
ubus call service delete '{"name":"socat-reforged"}' >/dev/null 2>&1
exit 0
endef

define Package/luci-app-socat-reforged/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${1:-remove}" = upgrade ] && exit 0
rm -rf /etc/socat-reforged-backup /var/run/socat-reforged /var/run/socat-reforged-update
# the heartbeat file lives in /var/run itself, outside the run directory
rm -f /var/run/socat-reforged.hb
rm -f /usr/libexec/socat-reforged-version
# the internal engine section is ours; user forwards in the same file stay
if [ -f /etc/config/socat ] && command -v uci >/dev/null 2>&1; then
	uci -q delete socat.reforged
	uci commit socat
fi
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
