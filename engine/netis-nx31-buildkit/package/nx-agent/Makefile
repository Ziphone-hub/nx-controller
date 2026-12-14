include $(TOPDIR)/rules.mk

PKG_NAME:=nx-agent
PKG_VERSION:=0.3.0
PKG_RELEASE:=9
PKG_BUILD_DEPENDS:=golang/host
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-values.mk

define Package/nx-agent
  SECTION:=net
  CATEGORY:=Network
  TITLE:=NX Controller device registration agent
  DEPENDS:=@TARGET_mediatek_filogic +uci +wireguard-tools +flock +coreutils-stat +ubus +jsonfilter +ca-bundle
endef

define Package/nx-agent/description
  Manage the local WireGuard identity and register it with NX Controller over HTTPS.
  Verify and accept manually requested Netis NX31 firmware upgrades.
endef

define Package/nx-agent/conffiles
/etc/config/nx_agent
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
		-o nx-agent-register ./cmd/nx-agent-register
endef

define Package/nx-agent/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec $(1)/etc/config $(1)/etc/uci-defaults $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) ./files/usr/sbin/nx-agent $(1)/usr/sbin/nx-agent
	$(INSTALL_BIN) ./files/usr/sbin/nx-safe-sysupgrade $(1)/usr/sbin/nx-safe-sysupgrade
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nx-agent-register $(1)/usr/sbin/nx-agent-register
	$(INSTALL_BIN) ./files/usr/libexec/nx-agent-cron $(1)/usr/libexec/nx-agent-cron
	$(INSTALL_DATA) ./files/usr/libexec/nx-agent-enroll $(1)/usr/libexec/nx-agent-enroll
	$(INSTALL_CONF) ./files/etc/config/nx_agent $(1)/etc/config/nx_agent
	$(INSTALL_DATA) ./files/etc/uci-defaults/80-nx-agent $(1)/etc/uci-defaults/80-nx-agent
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/nx-agent $(1)/lib/upgrade/keep.d/nx-agent
endef

define Package/nx-agent/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
/usr/libexec/nx-agent-cron install || exit 1
if /etc/init.d/cron enabled && ! /etc/init.d/cron running >/dev/null 2>&1; then
    /etc/init.d/cron start
fi
endef

define Package/nx-agent/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" != 1 ] || exit 0
/usr/libexec/nx-agent-cron remove
endef

$(eval $(call BuildPackage,nx-agent))
