include $(TOPDIR)/rules.mk

PKG_NAME:=nx-bpi-connect
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/nx-bpi-connect
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Connect an existing Filogic OpenWrt router to a paired NX Controller
  DEPENDS:=@TARGET_mediatek_filogic +nx-agent +nx-wireguard-openwrt
endef

define Package/nx-bpi-connect/description
  Request operator approval on the paired BPI and connect using a locally
  generated identity. Disable with nx-bpi-connect disable.
endef

define Build/Compile
endef

define Package/nx-bpi-connect/install
	$(INSTALL_DIR) $(1)/usr/share/nx-bpi-connect $(1)/usr/libexec $(1)/usr/sbin $(1)/etc/init.d
	$(INSTALL_DATA) ./files/profile.json $(1)/usr/share/nx-bpi-connect/profile.json
	$(INSTALL_DATA) ./files/nx-bpi-connect-control $(1)/usr/libexec/nx-bpi-connect-control
	$(INSTALL_BIN) ./files/nx-bpi-connect $(1)/usr/sbin/nx-bpi-connect
	$(INSTALL_BIN) ./files/nx-bpi-connect.init $(1)/etc/init.d/nx-bpi-connect
endef

define Package/nx-bpi-connect/preinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
ubus call system board | jsonfilter -e '@.release.target' | grep -Fxq 'mediatek/filogic' || {
    echo 'nx-bpi-connect requires an OpenWrt mediatek/filogic client.' >&2
    exit 1
}
[ ! -e /etc/config/nx_controller ] && [ ! -e /etc/nx-enrollment/profile.json ] &&
    [ ! -e /etc/nx-discovery/profile.json ] || {
    echo 'An existing controller, firmware discovery profile or invitation already manages this system.' >&2
    exit 1
}
endef

define Package/nx-bpi-connect/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
/usr/sbin/nx-agent standalone-claim || exit 1
/etc/init.d/nx-bpi-connect enable && /etc/init.d/nx-bpi-connect start
endef

define Package/nx-bpi-connect/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" != 1 ] || exit 0
/usr/sbin/nx-bpi-connect disable
endef

$(eval $(call BuildPackage,nx-bpi-connect))
