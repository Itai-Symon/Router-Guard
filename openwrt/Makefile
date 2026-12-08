#
# OpenWrt package definition for router-guard.
#
# To build:
#   ln -s /path/to/repo/openwrt  SDK/package/router-guard
#   cd SDK
#   make package/router-guard/compile V=s
#
# The resulting ipk will be under SDK/bin/packages/.
#

include $(TOPDIR)/rules.mk

PKG_NAME    := router-guard
PKG_VERSION := 1.0
PKG_RELEASE := 1

PKG_BUILD_DIR := $(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/router-guard
  SECTION  := net
  CATEGORY := Network
  TITLE    := Router Guard — domain watchlist alerter
  DEPENDS  := +libpcap +libcurl
endef

define Package/router-guard/description
  Passive packet sniffer that sends HTTP alerts whenever a device on
  the network accesses a domain from a watchlist.  Inspects DNS
  responses, HTTP Host headers, and TLS ClientHello SNI fields.
endef

# Copy source files into the SDK build tree.
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(CURDIR)/src/*.c $(CURDIR)/src/*.h $(PKG_BUILD_DIR)/
endef

# Compile all C files in one shot.  No sub-Makefile needed.
define Build/Compile
	$(TARGET_CC) \
		$(TARGET_CFLAGS) -std=c11 -Wall -Wextra -O2 \
		$(PKG_BUILD_DIR)/*.c \
		-I$(PKG_BUILD_DIR) \
		-o $(PKG_BUILD_DIR)/router-guard \
		$(TARGET_LDFLAGS) -lpcap -lcurl
endef

define Package/router-guard/install
	$(INSTALL_DIR)  $(1)/usr/sbin
	$(INSTALL_BIN)  $(PKG_BUILD_DIR)/router-guard  $(1)/usr/sbin/router-guard
endef

$(eval $(call BuildPackage,router-guard))
