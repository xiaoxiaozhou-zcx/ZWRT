# SPDX-License-Identifier: GPL-3.0-or-later
#
# stunpunch - STUN NAT traversal daemon + integrated edge gateway
#
# One package, one binary, one service and one UCI configuration.  The edge
# gateway (reverse proxy / DDNS / ACME / port forwarding) is compiled into
# stunpunchd and runs as an in-process thread, rather than as a separate
# stunpunch-proxy package.

include $(TOPDIR)/rules.mk

PKG_NAME:=stunpunch
PKG_VERSION:=1.3.0
PKG_RELEASE:=12

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=stunpunch contributors
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/stunpunch
  SECTION:=net
  CATEGORY:=Network
  TITLE:=STUN NAT traversal daemon with integrated edge gateway
  URL:=https://github.com/xiaoxiaozhou-zcx/stunpunch
  DEPENDS:=+libopenssl +libuci +libjson-c +nftables-json +ca-bundle +rpcd
  CONFLICTS:=stunpunch-proxy
endef

define Package/stunpunch/description
  Lightweight STUN NAT traversal daemon.  It keeps a NAT mapping alive via
  STUN binding requests, discovers the external ip:port, detects the NAT
  type and relays traffic to a LAN service.  The reverse proxy, TXT rules,
  DDNS, ACME certificates and IPv4/IPv6 port forwarding are built into the
  same stunpunchd binary and managed from one LuCI menu.
endef

define Package/stunpunch/conffiles
/etc/config/stunpunch
/etc/stunpunch/
endef

STUNPUNCH_SRCS := \
	stunpunch.c \
	edge/edge_main.c \
	edge/relay.c \
	edge/proxy.c \
	edge/crypto_util.c \
	edge/http_client.c \
	edge/dns_cloud_a.c \
	edge/dns_cloud_b.c \
	edge/dns_rest.c \
	edge/cfg_compile.c \
	edge/acme_ddns.c

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -std=gnu11 -Wall -Wextra -Os \
		-ffunction-sections -fdata-sections -DSTUNPUNCH_EDGE_EMBEDDED=1 \
		-I$(PKG_BUILD_DIR) -I$(PKG_BUILD_DIR)/edge \
		$(addprefix $(PKG_BUILD_DIR)/,$(STUNPUNCH_SRCS)) \
		$(TARGET_LDFLAGS) -Wl,--gc-sections -pthread \
		-lssl -lcrypto -luci -ljson-c \
		-o $(PKG_BUILD_DIR)/stunpunchd
endef

define Package/stunpunch/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/stunpunchd $(1)/usr/sbin/
	$(TARGET_CROSS)strip $(1)/usr/sbin/stunpunchd

	$(INSTALL_DIR) $(1)/usr/libexec/stunpunch
	$(INSTALL_BIN) ./files/edge/edge-ctl $(1)/usr/libexec/stunpunch/edge-ctl
	$(INSTALL_BIN) ./files/edge/fw4-include.sh $(1)/usr/libexec/stunpunch/fw4-include.sh

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./files/rpcd/luci.stunpunch_edge $(1)/usr/libexec/rpcd/luci.stunpunch_edge

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/stunpunch.init $(1)/etc/init.d/stunpunch
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/hotplug/96-stunpunch $(1)/etc/hotplug.d/iface/96-stunpunch
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/stunpunch.config $(1)/etc/config/stunpunch

	$(INSTALL_DIR) $(1)/etc/stunpunch/edge/certs \
		$(1)/etc/stunpunch/edge/accounts $(1)/etc/stunpunch/edge/state

	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/input
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/forward
	$(LN) /var/run/stunpunch/edge/fw4-input.nft $(1)/usr/share/nftables.d/chain-pre/input/96-stunpunch-edge.nft
	$(LN) /var/run/stunpunch/edge/fw4-forward.nft $(1)/usr/share/nftables.d/chain-pre/forward/96-stunpunch-edge.nft
endef

define Package/stunpunch/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0

# Keep existing edge-gateway settings when upgrading from the old split
# stunpunch-proxy package.  Only append the edge sections if they are not
# already present in the unified configuration.
if [ -f /etc/config/stunpunch_proxy ]; then
	if ! uci -q get stunpunch.config >/dev/null 2>&1; then
		uci -q set stunpunch.config=main
		uci -q set stunpunch.config.enabled='0'
	fi
	if ! grep -Eq 'config (proxy|ddns|cert|portfwd)' /etc/config/stunpunch 2>/dev/null; then
		awk '/^config (proxy|ddns|cert|portfwd)/{found=1} found' /etc/config/stunpunch_proxy >> /etc/config/stunpunch
	fi
	if [ "$(uci -q get stunpunch_proxy.config.enabled 2>/dev/null || echo 0)" = "1" ]; then
		uci -q set stunpunch.config.enabled='1'
	fi
fi
if [ -d /etc/stunpunch_proxy ]; then
	mkdir -p /etc/stunpunch/edge
	cp -a /etc/stunpunch_proxy/. /etc/stunpunch/edge/ 2>/dev/null || true
fi

# APK keeps the existing /etc/config/stunpunch on upgrades and writes the
# package default to stunpunch.apk-new.  When the existing file came from the
# old core-only package it has no edge `config main` section; pull only that
# block from the default file so the edge gateway can start without asking the
# user to merge configs by hand.
if [ -f /etc/config/stunpunch.apk-new ] && ! grep -Eq '^config main([[:space:]]|$$)' /etc/config/stunpunch 2>/dev/null; then
	printf '\n' >> /etc/config/stunpunch
	awk '
		/^config / {
			if (in_main) exit
			if ($$0 ~ /^config main([[:space:]]|$$)/) in_main = 1
		}
		in_main { print }
	' /etc/config/stunpunch.apk-new >> /etc/config/stunpunch
	rm -f /etc/config/stunpunch.apk-new
fi
uci -q commit stunpunch >/dev/null 2>&1 || true

# Stop the old separate daemon if it is still installed; the unified
# stunpunchd owns the edge gateway from now on.
if [ -x /etc/init.d/stunpunch_proxy ]; then
	/etc/init.d/stunpunch_proxy stop >/dev/null 2>&1 || true
	/etc/init.d/stunpunch_proxy disable >/dev/null 2>&1 || true
fi

rm -f /tmp/luci-indexcache.* 2>/dev/null || true
rm -rf /tmp/luci-modulecache/ 2>/dev/null || true
/etc/init.d/stunpunch enable >/dev/null 2>&1 || true
/etc/init.d/stunpunch restart >/dev/null 2>&1 || /etc/init.d/stunpunch start >/dev/null 2>&1 || true
/etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
endef

define Package/stunpunch/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ "$${PKG_UPGRADE}" != "1" ]; then
	/etc/init.d/stunpunch stop >/dev/null 2>&1 || true
	/etc/init.d/stunpunch disable >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/stunpunch/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ "$${PKG_UPGRADE}" != "1" ]; then
	nft delete table inet stunpunch_edge >/dev/null 2>&1 || true
	uci -q delete firewall.stunpunch_edge >/dev/null 2>&1 && uci -q commit firewall >/dev/null 2>&1 || true
	rm -rf /var/run/stunpunch/edge
	rm -f /var/run/stunpunch/edge.run /var/run/stunpunch/edge.pid
	rm -f /tmp/luci-indexcache.* 2>/dev/null || true
	rm -rf /tmp/luci-modulecache/ 2>/dev/null || true
fi
exit 0
endef

$(eval $(call BuildPackage,stunpunch))
