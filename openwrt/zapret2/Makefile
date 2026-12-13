# SPDX-License-Identifier: GPL-3.0-or-later

include $(TOPDIR)/rules.mk

# PKG_VERSION is the upstream release without the leading v (see upstream.env).
# The package revision is the feed's major version, so every published release
# carries a unique zapret2 file name even when upstream is unchanged.
PKG_NAME:=zapret2
PKG_VERSION:=$(ZAPRET2_VERSION)
PKG_RELEASE:=$(ZAPRET2_RELEASE)
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE.txt
PKG_SOURCE_DATE_EPOCH:=$(SOURCE_DATE_EPOCH)

include $(INCLUDE_DIR)/package.mk

# Upstream ships the binary stripped.
RSTRIP:=:

define Package/zapret2
  SECTION:=net
  CATEGORY:=Network
  TITLE:=zapret2 nfqws2 packet desync for call traffic
  URL:=https://github.com/bol-van/zapret2
  # Resolve these on the router. nfqws2 is static; queueing needs the nft queue
  # module. firewall4 provides the nft tool and names the WAN devices.
  EXTRA_DEPENDS:=firewall4 (>=0),kmod-nft-queue (>=0),kmod-nft-core (>=0)
endef

define Package/zapret2/description
  Prebuilt upstream nfqws2 with a procd service and fw4 rules that queue UDP
  call traffic (Discord voice, STUN, FaceTime) leaving the WAN zone, in a
  table of its own that never touches fw4.
endef

# Only the strategy is a conffile. The queue rules are package mechanics tied to
# the flags the init script passes, so they live under /usr/share and are
# replaced on every upgrade.
define Package/zapret2/conffiles
/etc/zapret2/nfqws2.conf
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/zapret2/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/zapret2
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface $(1)/etc/uci-defaults
	$(INSTALL_DIR) $(1)/usr/share/zapret2/lua $(1)/usr/share/zapret2/files
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d $(1)/usr/share/licenses/zapret2
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nfqws2 $(1)/usr/bin/nfqws2
	$(INSTALL_BIN) ./files/zapret2-wan-ifs $(1)/usr/libexec/zapret2-wan-ifs
	$(INSTALL_BIN) ./files/zapret2.init $(1)/etc/init.d/zapret2
	$(INSTALL_DATA) ./files/zapret2.hotplug $(1)/etc/hotplug.d/iface/95-zapret2
	$(INSTALL_BIN) ./files/zapret2.uci-defaults $(1)/etc/uci-defaults/90-zapret2
	$(INSTALL_DATA) ./files/zapret2.fw4include $(1)/usr/share/zapret2/fw4-include
	$(INSTALL_DATA) ./files/nfqws2.conf $(1)/etc/zapret2/nfqws2.conf
	$(INSTALL_DATA) ./files/rules.nft $(1)/usr/share/zapret2/rules.nft
	$(INSTALL_DATA) ./files/zapret2.keep $(1)/lib/upgrade/keep.d/zapret2
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/zapret-lib.lua $(PKG_BUILD_DIR)/zapret-antidpi.lua \
		$(PKG_BUILD_DIR)/zapret-auto.lua $(1)/usr/share/zapret2/lua/
	$(INSTALL_DATA) ./files/quic_initial_dbankcloud_ru.bin $(1)/usr/share/zapret2/files/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE.txt $(1)/usr/share/licenses/zapret2/LICENSE
endef

# No postinst: the SDK already runs default_postinst, which applies uci-defaults
# (registering the fw4 script include) and enables and starts the service. The
# init script logs a rejected rules file.
# default_prerm stops the service, which removes the table; remove it again
# defensively and unregister the include. The table is separate from fw4, so no
# firewall reload is needed.
define Package/zapret2/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	nft delete table inet zapret2 >/dev/null 2>&1
	uci -q delete firewall.zapret2 && uci -q commit firewall
}
exit 0
endef

$(eval $(call BuildPackage,zapret2))
