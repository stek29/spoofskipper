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
  EXTRA_DEPENDS:=ca-bundle (>=0),kmod-tun (>=0),kmod-nft-core (>=0)
endef

define Package/spoofskipper/description
  Manages outbound subscriptions, probes and selectors with an embedded sing-box.
endef

define Package/spoofskipper-nowarp
  $(call Package/spoofskipper)
  TITLE:=Spoofskipper outbound manager without WARP
  # Both variants own the same paths; install exactly one. The APK backend
  # ignores CONFLICTS, so declare the conflict as an apk "!name" dependency.
  EXTRA_DEPENDS:=ca-bundle (>=0),kmod-tun (>=0),kmod-nft-core (>=0),!spoofskipper
endef

define Package/spoofskipper-nowarp/description
  Spoofskipper built without the WireGuard (WARP) endpoint and the gVisor
  stack. Profiles with wireguard endpoints or gvisor/mixed TUN stacks are
  rejected.
endef

define Package/spoofskipper-ui
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Spoofskipper Clash dashboard
  URL:=https://github.com/MetaCubeX/Yacd-meta
  PKGARCH:=all
  LICENSE:=MIT
  LICENSE_FILES:=clash-ui-licenses/LICENSE clash-ui-licenses/THIRD_PARTY_NOTICES.md clash-ui-licenses/clash-ui-npm-notices.md clash-ui-licenses/Twemoji-Mozilla-LICENSE.md
endef

define Package/spoofskipper-ui/description
  Optional static Yacd-meta dashboard for the Spoofskipper Clash API.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Configure
endef

define Build/Compile
endef

# $(1): destination root, $(2): directory holding the engine binary.
define Spoofskipper/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/lib/upgrade/keep.d
	$(INSTALL_DIR) $(1)/usr/libexec $(1)/usr/share/licenses/spoofskipper
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface $(1)/usr/share/spoofskipper
	$(INSTALL_BIN) $(2)/spoofskipper $(1)/usr/bin/spoofskipper
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/spoofskipper-capture-cleanup $(1)/usr/libexec/spoofskipper-capture-cleanup
	$(INSTALL_BIN) ./files/spoofskipper.init $(1)/etc/init.d/spoofskipper
	$(INSTALL_DATA) ./files/spoofskipper.hotplug $(1)/etc/hotplug.d/iface/90-spoofskipper
	$(INSTALL_DATA) ./files/fw4-resync $(1)/usr/share/spoofskipper/fw4-resync
	$(INSTALL_DATA) ./files/spoofskipper.keep $(1)/lib/upgrade/keep.d/spoofskipper
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(1)/usr/share/licenses/spoofskipper/LICENSE
endef

define Package/spoofskipper/install
	$(call Spoofskipper/install,$(1),$(PKG_BUILD_DIR))
endef

define Package/spoofskipper-nowarp/install
	$(call Spoofskipper/install,$(1),$(PKG_BUILD_DIR)/nowarp)
endef

define Package/spoofskipper-ui/install
	$(INSTALL_DIR) $(1)/usr/share/spoofskipper/clash-ui
	$(INSTALL_DIR) $(1)/usr/share/licenses/spoofskipper-ui
	$(CP) $(PKG_BUILD_DIR)/clash-ui/. $(1)/usr/share/spoofskipper/clash-ui/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/clash-ui-licenses/* $(1)/usr/share/licenses/spoofskipper-ui/
endef

$(eval $(call BuildPackage,spoofskipper))
$(eval $(call BuildPackage,spoofskipper-nowarp))
$(eval $(call BuildPackage,spoofskipper-ui))
