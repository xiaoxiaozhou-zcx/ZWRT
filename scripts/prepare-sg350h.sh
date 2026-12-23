#!/bin/sh
set -e
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Use the vendored mwan3 3.6.12 instead of the feed copy.
rm -rf package/feeds/packages/mwan3 package/feeds/luci/luci-app-mwan3

# Redirect LuCI SmartDNS to the prebuilt Arm64 UI package.
LUCI_MK="feeds/luci/applications/luci-app-smartdns/Makefile"
if [ -f "$LUCI_MK" ]; then
  sed -i 's#+PACKAGE_luci-app-smartdns_INCLUDE_WebUI:[^ ]*#+PACKAGE_luci-app-smartdns_INCLUDE_WebUI:smartdns-ui-baked#' "$LUCI_MK"
  grep -q 'INCLUDE_WebUI:smartdns-ui-baked' "$LUCI_MK" || { echo "ERROR: SmartDNS UI dependency redirect failed"; exit 1; }
  if grep -q 'smartdns-ui-baked-baked' "$LUCI_MK"; then
    echo "ERROR: duplicate SmartDNS UI dependency"; exit 1
  fi
fi

SMARTDNS_MK="feeds/packages/net/smartdns/Makefile"
if [ -f "$SMARTDNS_MK" ]; then
  python3 scripts/patch-smartdns-prebuilt.py "$SMARTDNS_MK"
fi

# SG350H: inject WAN RA /64 as class CU for lan3.444 (odhcp6c)
python3 scripts/patch-odhcp6c-ra-prefix.py package/network/ipv6/odhcp6c/files/dhcpv6.script
