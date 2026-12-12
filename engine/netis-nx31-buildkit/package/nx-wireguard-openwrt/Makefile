include $(TOPDIR)/rules.mk

PKG_NAME:=nx-wireguard-openwrt
PKG_VERSION:=0.3.0
PKG_RELEASE:=8
PKG_BUILD_DEPENDS:=golang/host
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-values.mk

define Package/nx-wireguard-openwrt
  SECTION:=net
  CATEGORY:=Network
  TITLE:=NX Controller service WireGuard for OpenWrt
  DEPENDS:=@TARGET_mediatek_filogic +firewall4 +procd +ubus +uci +jsonfilter +jshn +ip-full +wireguard-tools +kmod-wireguard +flock +coreutils-stat
endef

define Package/nx-wireguard-openwrt/description
  Start the NX Controller service WireGuard tunnel with scoped firewall4 rules and rollback.
endef

define Package/nx-wireguard-openwrt/conffiles
/etc/config/nx_wireguard
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	cd "$(PKG_BUILD_DIR)" && \
		GOENV=off GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
		GOOS=$(GO_OS) GOARCH=$(GO_ARCH) GOARM64=$(GO_ARM64) \
		GOCACHE="$(GO_BUILD_CACHE_DIR)" GOMODCACHE="$(GO_MOD_CACHE_DIR)" \
		"$(STAGING_DIR_HOSTPKG)/lib/go-$(GO_HOST_VERSION)/bin/go" \
		build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" \
		-o nx-wireguard ./cmd/nx-wireguard
endef

define Package/nx-wireguard-openwrt/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/config $(1)/etc/uci-defaults \
		$(1)/lib/upgrade/keep.d $(1)/usr/share/nftables.d/chain-pre/input \
		$(1)/usr/share/nftables.d/chain-pre/output \
		$(1)/usr/share/nftables.d/table-pre $(1)/usr/share/nftables.d/ruleset-post $(1)/etc/nx-wireguard
	chmod 0700 $(1)/etc/nx-wireguard
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nx-wireguard $(1)/usr/sbin/nx-wireguard
	$(INSTALL_BIN) ./files/usr/libexec/nx-wireguard-openwrt $(1)/usr/libexec/nx-wireguard-openwrt
	$(INSTALL_BIN) ./files/usr/libexec/nx-wireguard-firewall $(1)/usr/libexec/nx-wireguard-firewall
	$(INSTALL_BIN) ./files/usr/libexec/nx-wireguard-cron $(1)/usr/libexec/nx-wireguard-cron
	$(INSTALL_BIN) ./files/etc/init.d/nx-wireguard $(1)/etc/init.d/nx-wireguard
	$(INSTALL_CONF) ./files/etc/config/nx_wireguard $(1)/etc/config/nx_wireguard
	$(INSTALL_DATA) ./files/etc/uci-defaults/81-nx-wireguard $(1)/etc/uci-defaults/81-nx-wireguard
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/nx-wireguard-openwrt $(1)/lib/upgrade/keep.d/nx-wireguard-openwrt
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/input/30-nx-wireguard.nft \
		$(1)/usr/share/nftables.d/chain-pre/input/30-nx-wireguard.nft
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/output/30-nx-wireguard.nft \
		$(1)/usr/share/nftables.d/chain-pre/output/30-nx-wireguard.nft
	$(INSTALL_DATA) ./files/usr/share/nftables.d/table-pre/30-nx-wireguard.nft \
		$(1)/usr/share/nftables.d/table-pre/30-nx-wireguard.nft
	$(INSTALL_DATA) ./files/usr/share/nftables.d/ruleset-post/30-nx-wireguard.nft \
		$(1)/usr/share/nftables.d/ruleset-post/30-nx-wireguard.nft
endef

define Package/nx-wireguard-openwrt/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
/usr/libexec/nx-wireguard-cron install || exit 1
if /etc/init.d/cron enabled && ! /etc/init.d/cron running >/dev/null 2>&1; then
    /etc/init.d/cron start
fi
endef

define Package/nx-wireguard-openwrt/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" != 1 ] || exit 0
/usr/libexec/nx-wireguard-openwrt stop || exit 1
/usr/libexec/nx-wireguard-cron remove
endef

$(eval $(call BuildPackage,nx-wireguard-openwrt))
