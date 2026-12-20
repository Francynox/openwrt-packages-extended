include $(TOPDIR)/rules.mk

PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=Francynox

LUCI_TITLE:=LuCI support for HA File Sync
LUCI_DESCRIPTION:=LuCI web interface for standalone sender-to-receiver file and directory synchronization with per-file status tracking and on-demand force sync.
LUCI_DEPENDS:=+luci-base +ha-filesync

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
