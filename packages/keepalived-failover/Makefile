include $(TOPDIR)/rules.mk

PKG_NAME:=keepalived-failover
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=Francynox

include $(INCLUDE_DIR)/package.mk

define Package/keepalived-failover
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Keepalived VRRP failover service manager
  DEPENDS:=+keepalived +ucode +ucode-mod-fs +ucode-mod-log +ucode-mod-uci
  CONFLICTS:=keepalived-sync
  PROVIDES:=keepalived-sync
  PKGARCH:=all
endef

define Package/keepalived-failover/description
 Declarative UCI-driven service failover manager for Keepalived. Replaces
 hardcoded hotplug scripts by mapping VRRP instance and sync group state
 transitions (MASTER, BACKUP, FAULT, STOP) to OpenWrt init script actions.
endef

define Package/keepalived-failover/conffiles
/etc/config/keepalived-failover
endef

define Build/Compile
endef

define Package/keepalived-failover/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/keepalived-failover \
		$(1)/etc/config/keepalived-failover

	$(INSTALL_DIR) $(1)/etc/hotplug.d/keepalived
	$(INSTALL_DATA) ./files/etc/hotplug.d/keepalived/50-failover \
		$(1)/etc/hotplug.d/keepalived/50-failover

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/usr/bin/keepalived-failover \
		$(1)/usr/bin/keepalived-failover

	$(INSTALL_DIR) $(1)/usr/share/ucode
	$(INSTALL_DATA) ./files/usr/share/ucode/keepalived_failover.uc \
		$(1)/usr/share/ucode/keepalived_failover.uc

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./files/usr/libexec/rpcd/keepalived-failover \
		$(1)/usr/libexec/rpcd/keepalived-failover
endef

define Package/keepalived-failover/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
}
exit 0
endef

define Package/keepalived-failover/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -rf /var/run/keepalived-failover /var/lock/keepalived-failover.lock
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
}
exit 0
endef

$(eval $(call BuildPackage,keepalived-failover))
