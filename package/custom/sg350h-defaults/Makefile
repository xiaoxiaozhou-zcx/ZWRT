include $(TOPDIR)/rules.mk

PKG_NAME:=sg350h-defaults
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define Package/sg350h-defaults
  SECTION:=base
  CATEGORY:=Base system
  TITLE:=SG350H stale LuCI theme self-heal
  PKGARCH:=all
endef

define Package/sg350h-defaults/description
 Resets a stale luci.main.mediaurlbase to the stock Design theme when the
 previously selected theme is no longer installed (e.g. after dropping a
 vendored theme), so LuCI never boots with missing static assets.
endef

define Build/Compile
endef

define Package/sg350h-defaults/install
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/30-sg350h-theme-heal $(1)/etc/uci-defaults/
endef

$(eval $(call BuildPackage,sg350h-defaults))
