# SPDX-License-Identifier: GPL-3.0-or-later

include $(TOPDIR)/rules.mk

PKG_NAME:=spoofskipper
PKG_VERSION:=$(SPOOFSKIPPER_VERSION)
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE
PKG_SOURCE_DATE_EPOCH:=$(SOURCE_DATE_EPOCH)

include $(INCLUDE_DIR)/package.mk

# The Go release build already strips the binary.
RSTRIP:=:

define Package/spoofskipper
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Spoofskipper outbound manager
  URL:=https://github.com/stek29/spoofskipper
  # Resolve these runtime dependencies on the router. The SDK packages two
  # prebuilt static executables and does not need to rebuild the kernel feed.
  EXTRA_DEPENDS:=ca-bundle (>=0),kmod-tun (>=0),nftables-json (>=0),ip (>=0)
endef

define Package/spoofskipper/description
  Manages outbound subscriptions, probes and selectors with an embedded sing-box.
endef

define Package/spoofskipper-ui
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Spoofskipper sing-box dashboard
  URL:=https://github.com/SagerNet/sing-box-dashboard
  PKGARCH:=all
  LICENSE:=GPL-3.0-or-later
  LICENSE_FILES:=dashboard-licenses/LICENSE dashboard-licenses/THIRD_PARTY_NOTICES.md
endef

define Package/spoofskipper-ui/description
  Optional static sing-box dashboard served by the native sing-box api service.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/spoofskipper/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/lib/upgrade/keep.d
	$(INSTALL_DIR) $(1)/usr/libexec $(1)/usr/share/licenses/spoofskipper
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface $(1)/usr/share/spoofskipper
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/spoofskipper $(1)/usr/bin/spoofskipper
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/spoofskipper-capture-cleanup $(1)/usr/libexec/spoofskipper-capture-cleanup
	$(INSTALL_BIN) ./files/spoofskipper.init $(1)/etc/init.d/spoofskipper
	$(INSTALL_DATA) ./files/spoofskipper.hotplug $(1)/etc/hotplug.d/iface/90-spoofskipper
	$(INSTALL_DATA) ./files/fw4-resync $(1)/usr/share/spoofskipper/fw4-resync
	$(INSTALL_DATA) ./files/spoofskipper.keep $(1)/lib/upgrade/keep.d/spoofskipper
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(1)/usr/share/licenses/spoofskipper/LICENSE
endef

define Package/spoofskipper-ui/install
	$(INSTALL_DIR) $(1)/usr/share/spoofskipper/dashboard
	$(INSTALL_DIR) $(1)/usr/share/licenses/spoofskipper-ui
	$(CP) $(PKG_BUILD_DIR)/dashboard/. $(1)/usr/share/spoofskipper/dashboard/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/dashboard-licenses/* $(1)/usr/share/licenses/spoofskipper-ui/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/dashboard/licenses/NotoColorEmoji-OFL.txt $(1)/usr/share/licenses/spoofskipper-ui/
endef

$(eval $(call BuildPackage,spoofskipper))
$(eval $(call BuildPackage,spoofskipper-ui))
