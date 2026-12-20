include $(TOPDIR)/rules.mk

PKG_NAME:=ha-filesync
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=Francynox

include $(INCLUDE_DIR)/package.mk

define Package/ha-filesync
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Standalone HA file and directory synchronization over SSH
  DEPENDS:=+ucode +ucode-mod-digest +ucode-mod-fs +ucode-mod-log +ucode-mod-uci
  PKGARCH:=all
endef

define Package/ha-filesync/description
 Lightweight sender-to-receiver file and directory synchronization for
 OpenWrt HA router pairs over Dropbear/OpenSSH using pure ucode with
 two-step SHA-256 diffing, staged UCI validation, atomic file updates,
 and safe service reload/restart.
endef

define Package/ha-filesync/conffiles
/etc/config/ha-filesync
/etc/ha-filesync/
endef

define Build/Compile
endef

define Package/ha-filesync/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/ha-filesync \
		$(1)/etc/config/ha-filesync

	$(INSTALL_DIR) $(1)/etc/ha-filesync

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/ha-filesync \
		$(1)/etc/init.d/ha-filesync

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/usr/bin/ha-filesync \
		$(1)/usr/bin/ha-filesync

	$(INSTALL_DIR) $(1)/usr/share/ucode/ha_filesync
	$(INSTALL_DATA) ./files/usr/share/ucode/ha_filesync.uc \
		$(1)/usr/share/ucode/ha_filesync.uc
	$(INSTALL_DATA) ./files/usr/share/ucode/ha_filesync/*.uc \
		$(1)/usr/share/ucode/ha_filesync/

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./files/usr/libexec/rpcd/ha-filesync \
		$(1)/usr/libexec/rpcd/ha-filesync
endef

define Package/ha-filesync/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
}
exit 0
endef

define Package/ha-filesync/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/ha-filesync stop >/dev/null 2>&1 || true
	/usr/bin/ha-filesync setup --clear >/dev/null 2>&1 || true
}
exit 0
endef

define Package/ha-filesync/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
}
exit 0
endef

$(eval $(call BuildPackage,ha-filesync))
