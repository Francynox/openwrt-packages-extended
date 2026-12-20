include $(TOPDIR)/rules.mk

PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=Francynox

LUCI_TITLE:=LuCI support for Keepalived Failover Service Manager
LUCI_DESCRIPTION:=LuCI web interface to manage OpenWrt init services on Keepalived VRRP failover transitions.
LUCI_DEPENDS:=+luci-app-keepalived +luci-base +keepalived-failover

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
