include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for NX-Agent
LUCI_DEPENDS:=+luci-base +rpcd +jshn +nx-agent
LUCI_PKGARCH:=all
PKG_VERSION:=0.2.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)

define Build/Prepare/luci-app-nx-agent
	find "$(PKG_BUILD_DIR)/root" "$(PKG_BUILD_DIR)/htdocs" -type d -exec chmod 0755 {} +
	find "$(PKG_BUILD_DIR)/root" "$(PKG_BUILD_DIR)/htdocs" -type f -exec chmod 0644 {} +
	chmod 0755 "$(PKG_BUILD_DIR)/root/usr/libexec/rpcd/nx-agent"
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature for the local feed scanner
