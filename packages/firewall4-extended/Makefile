include $(TOPDIR)/rules.mk

PKG_NAME:=firewall4-extended
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/Francynox/firewall4-extended.git
PKG_SOURCE_DATE:=2026-12-12
PKG_SOURCE_VERSION:=51f976274360b2c496d644f3e87b693be7d1a4e6
PKG_MIRROR_HASH:=cbcc0b0ed8dfc7a97facd29233e0f851efd5421a0e1c8a9bf043f0582a9f27ee

PKG_LICENSE:=ISC
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/firewall4-extended
  SECTION:=net
  CATEGORY:=Base system
  TITLE:=OpenWrt 4th gen firewall (extended)
  URL:=https://github.com/Francynox/firewall4-extended
  DEPENDS:= \
	+kmod-nft-core +kmod-nft-fib +kmod-nft-offload \
	+kmod-nft-nat \
	+nftables-json \
	+ucode +ucode-mod-fs +ucode-mod-ubus +ucode-mod-uci
  EXTRA_DEPENDS:=ucode (>=2022.03.22)
  PROVIDES:=firewall4 uci-firewall
  CONFLICTS:=firewall4
  PKGARCH:=all
endef

define Package/firewall4-extended/description
 This package provides an extended nftables-based implementation of the UCI
 firewall supporting Zone Groups, multi-valued zone lists, granular per-DNAT
 filter rules, and decoupled NAT reflection.
endef

define Package/firewall4-extended/conffiles
/etc/config/firewall
/etc/nftables.d/
endef

define Package/firewall4-extended/install
	$(CP) -a $(PKG_BUILD_DIR)/root/* $(1)/
endef

define Build/Compile
endef

$(eval $(call BuildPackage,firewall4-extended))
