include $(TOPDIR)/rules.mk

PKG_LICENSE:=Apache-2.0
PKG_PROVIDES:=luci-app-firewall

LUCI_TITLE:=Extended Firewall and port forwarding application
LUCI_DESCRIPTION:=LuCI web interface for firewall4-extended with Zone Groups, multi-zone rules and forwardings, dual-zone NAT, tri-state NAT Reflection, granular DNAT filter rules, capsule UI, and structured filtering.
LUCI_DEPENDS:=+luci-base +firewall4

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
