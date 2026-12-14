include $(TOPDIR)/rules.mk

PKG_NAME:=nx-backup
PKG_VERSION:=0.1.0
PKG_RELEASE:=8
PKG_FILE_DEPENDS:=$(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/nx-backup
  SECTION:=admin
  CATEGORY:=Administration
  TITLE:=Scheduled NX Controller backup and automatic recovery
  DEPENDS:=@TARGET_mediatek_filogic +block-mount +flock +jsonfilter +coreutils-stat +uci
  PKGARCH:=all
endef

define Package/nx-backup/description
  Schedule encrypted NX Controller backups on a mounted data volume.
  The ARM64 nx-controller binary is supplied separately in the release kit.
endef

define Package/nx-backup/conffiles
/etc/config/nx_backup
endef

define Build/Compile
endef

define Package/nx-backup/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/config $(1)/etc/uci-defaults $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) ./files/usr/sbin/nx-backup $(1)/usr/sbin/nx-backup
	$(INSTALL_BIN) ./files/usr/sbin/nx-ssd-restore $(1)/usr/sbin/nx-ssd-restore
	$(INSTALL_BIN) ./files/usr/sbin/nx-ssd-recover $(1)/usr/sbin/nx-ssd-recover
	$(INSTALL_DATA) ./files/usr/libexec/nx-backup-common $(1)/usr/libexec/nx-backup-common
	$(INSTALL_BIN) ./files/usr/libexec/nx-backup-cron $(1)/usr/libexec/nx-backup-cron
	$(INSTALL_BIN) ./files/etc/init.d/nx-backup $(1)/etc/init.d/nx-backup
	$(INSTALL_BIN) ./files/etc/init.d/nx-ssd-recover $(1)/etc/init.d/nx-ssd-recover
	$(INSTALL_CONF) ./files/etc/config/nx_backup $(1)/etc/config/nx_backup
	$(INSTALL_DATA) ./files/etc/uci-defaults/82-nx-backup $(1)/etc/uci-defaults/82-nx-backup
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/nx-backup $(1)/lib/upgrade/keep.d/nx-backup
endef

define Package/nx-backup/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
/usr/libexec/nx-backup-cron install || exit 1
if /etc/init.d/cron enabled && ! /etc/init.d/cron running >/dev/null 2>&1; then
    /etc/init.d/cron start
fi
endef

define Package/nx-backup/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" != 1 ] || exit 0
/usr/libexec/nx-backup-cron remove
endef

$(eval $(call BuildPackage,nx-backup))
