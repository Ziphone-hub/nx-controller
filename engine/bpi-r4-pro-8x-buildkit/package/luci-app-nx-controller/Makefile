include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI settings for NX Controller
LUCI_DEPENDS:=@TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4-pro-8x +luci-base +nx-controller +nx-backup
LUCI_PKGARCH:=all
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature for the local feed scanner
