include $(TOPDIR)/rules.mk

PKG_NAME:=nx-controller
PKG_VERSION:=0.3.0
PKG_RELEASE:=21
PKG_BUILD_DEPENDS:=golang/host
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-values.mk

NX_GO:=$(STAGING_DIR_HOSTPKG)/lib/go-$(GO_HOST_VERSION)/bin/go
NX_GO_ENV:=GOENV=off GOTOOLCHAIN=local GOWORK=off \
	GOCACHE="$(GO_BUILD_CACHE_DIR)" GOMODCACHE="$(GO_MOD_CACHE_DIR)"

define Package/nx-controller
  SECTION:=admin
  CATEGORY:=Administration
  TITLE:=NX Controller for BPI-R4 Pro 8X
  DEPENDS:=@TARGET_mediatek_filogic +procd +uci +coreutils-stat +wireguard-tools +firewall4 +flock
endef

define Package/nx-controller/description
  Run NX registration, WireGuard job delivery and administration on BPI.
  Configure the database and TLS files before enabling any service instance.
endef

define Package/nx-controller/conffiles
/etc/config/nx_controller
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
	cd "$(PKG_BUILD_DIR)" && \
		export $(NX_GO_ENV) GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org && \
		"$(NX_GO)" mod download && "$(NX_GO)" mod verify && "$(NX_GO)" mod vendor && \
		cmp go.mod "$(CURDIR)/src/go.mod" && cmp go.sum "$(CURDIR)/src/go.sum"
endef

define Build/Compile
	cd "$(PKG_BUILD_DIR)" && \
		$(NX_GO_ENV) GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
		GOOS=$(GO_OS) GOARCH=$(GO_ARCH) GOARM64=$(GO_ARM64) \
		"$(NX_GO)" build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" \
		-o nx-controller ./cmd/nx-controller
endef

define Package/nx-controller/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_DIR) $(1)/usr/libexec $(1)/usr/share/nftables.d/chain-pre/input
	$(INSTALL_DIR) $(1)/usr/share/nx-controller
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nx-controller $(1)/usr/sbin/nx-controller
	$(INSTALL_BIN) ./files/usr/sbin/nx-controller-mode $(1)/usr/sbin/nx-controller-mode
	$(INSTALL_BIN) ./files/etc/init.d/nx-controller $(1)/etc/init.d/nx-controller
	$(INSTALL_BIN) ./files/usr/libexec/nx-controller-seed-installation $(1)/usr/libexec/nx-controller-seed-installation
	$(INSTALL_BIN) ./files/usr/libexec/nx-controller-enrollment-firewall $(1)/usr/libexec/nx-controller-enrollment-firewall
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/input/35-nx-controller-enrollment.nft \
		$(1)/usr/share/nftables.d/chain-pre/input/35-nx-controller-enrollment.nft
	$(INSTALL_CONF) ./files/etc/config/nx_controller $(1)/etc/config/nx_controller
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/nx-controller $(1)/lib/upgrade/keep.d/nx-controller
	$(INSTALL_DATA) ./files/usr/share/nx-controller/admin-wireguard.uci.example \
		$(1)/usr/share/nx-controller/admin-wireguard.uci.example
	$(INSTALL_DATA) ./files/usr/share/nx-controller/admin-wireguard-device-access.nft.example \
		$(1)/usr/share/nx-controller/admin-wireguard-device-access.nft.example
endef

$(eval $(call BuildPackage,nx-controller))
