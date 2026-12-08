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

# Sources are fetched from the upstream git repo rather than vendored into
# the package.  Override PKG_SOURCE_VERSION on the make command line (or
# via sed in CI) to pin a specific commit:
#   make PKG_SOURCE_VERSION=<sha> package/router-guard/compile
PKG_SOURCE_PROTO   := git
PKG_SOURCE_URL     := https://github.com/Itai-Symon/Router-Guard.git
PKG_SOURCE_VERSION := main
PKG_SOURCE         := $(PKG_NAME)-$(PKG_VERSION)-$(PKG_SOURCE_VERSION).tar.xz
PKG_MIRROR_HASH    := skip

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

# Default Build/Prepare from package.mk unpacks PKG_SOURCE into PKG_BUILD_DIR.
# After that, sources live at $(PKG_BUILD_DIR)/src/.

define Build/Compile
	$(TARGET_CC) \
		$(TARGET_CFLAGS) -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -O2 \
		$(PKG_BUILD_DIR)/src/*.c \
		-I$(PKG_BUILD_DIR)/src \
		-o $(PKG_BUILD_DIR)/router-guard \
		$(TARGET_LDFLAGS) -lpcap -lcurl
endef

define Package/router-guard/install
	$(INSTALL_DIR)  $(1)/usr/sbin
	$(INSTALL_BIN)  $(PKG_BUILD_DIR)/router-guard  $(1)/usr/sbin/router-guard
endef

$(eval $(call BuildPackage,router-guard))
