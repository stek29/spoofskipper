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
  # module and fw4 loads the rules the package adds to its table.
  EXTRA_DEPENDS:=firewall4 (>=0),kmod-nft-queue (>=0),kmod-nft-core (>=0)
endef

define Package/zapret2/description
  Prebuilt upstream nfqws2 with a procd service and fw4 rules that queue UDP
  call traffic (Discord voice, STUN, FaceTime) leaving the WAN zone.
endef

define Package/zapret2/conffiles
/etc/zapret2/nfqws2.conf
/etc/zapret2/rules.nft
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
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/etc/zapret2
	$(INSTALL_DIR) $(1)/usr/share/zapret2/lua $(1)/usr/share/zapret2/files
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/table-post $(1)/lib/upgrade/keep.d
	$(INSTALL_DIR) $(1)/usr/share/licenses/zapret2
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nfqws2 $(1)/usr/bin/nfqws2
	$(INSTALL_BIN) ./files/zapret2.init $(1)/etc/init.d/zapret2
	$(INSTALL_DATA) ./files/nfqws2.conf $(1)/etc/zapret2/nfqws2.conf
	$(INSTALL_DATA) ./files/rules.nft $(1)/etc/zapret2/rules.nft
	$(INSTALL_DATA) ./files/zapret2.nft $(1)/usr/share/nftables.d/table-post/20-zapret2.nft
	$(INSTALL_DATA) ./files/zapret2.keep $(1)/lib/upgrade/keep.d/zapret2
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/zapret-lib.lua $(PKG_BUILD_DIR)/zapret-antidpi.lua \
		$(PKG_BUILD_DIR)/zapret-auto.lua $(1)/usr/share/zapret2/lua/
	$(INSTALL_DATA) ./files/quic_initial_dbankcloud_ru.bin $(1)/usr/share/zapret2/files/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE.txt $(1)/usr/share/licenses/zapret2/LICENSE
endef

# Enable and start the service as usual, then load or drop the fw4 include.
# Queueing uses bypass, so packets pass while nfqws2 is down. A failed reload
# keeps the running ruleset.
define Package/zapret2/postinst
#!/bin/sh
[ "$${IPKG_NO_SCRIPT}" = 1 ] && exit 0
[ -s "$${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "$${IPKG_INSTROOT}/lib/functions.sh"
default_postinst "$$0" "$$@"
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/firewall reload >/dev/null 2>&1 || :
exit 0
endef

define Package/zapret2/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/firewall reload >/dev/null 2>&1 || :
exit 0
endef

$(eval $(call BuildPackage,zapret2))
