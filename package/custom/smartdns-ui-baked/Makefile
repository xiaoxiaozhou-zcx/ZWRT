include $(TOPDIR)/rules.mk

PKG_NAME:=smartdns-ui-baked
PKG_VERSION:=48.4
PKG_RELEASE:=1
PKGARCH:=aarch64_cortex-a53

include $(INCLUDE_DIR)/package.mk

define Package/smartdns-ui-baked
  SECTION:=net
  CATEGORY:=Network
  TITLE:=SmartDNS WebUI (prebuilt 48.4-r1)
  DEPENDS:=+smartdns
  PKGARCH:=aarch64_cortex-a53
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/smartdns-ui-baked/install
	$(INSTALL_DIR) $(1)/usr/share/smartdns
	$(CP) $(CURDIR)/files/usr/share/smartdns/wwwroot $(1)/usr/share/smartdns/wwwroot
	find $(1)/usr/share/smartdns/wwwroot -type d -exec chmod 755 {} +
	find $(1)/usr/share/smartdns/wwwroot -type f -exec chmod 644 {} +
	$(INSTALL_DIR) $(1)/usr/lib
	$(INSTALL_BIN) $(CURDIR)/files/usr/lib/smartdns_ui.so $(1)/usr/lib/smartdns_ui.so
endef

$(eval $(call BuildPackage,smartdns-ui-baked))
