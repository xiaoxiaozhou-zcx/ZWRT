# Upstream tracking

- Baseline upstream commit: `7ed52d7361` (fxfall/ZWRT `next`, 2026-12-17; kernel 7.3.9, OpenWrt 25.12 sync, zte-meshd 3.0.0-r12 / luci-app-zte-mesh r7, SE-DDR decommission, SG350H SUnreclaim fix)
- Upstream line: ZWRT v4.0 / ZFP V4.0 (3-layer flowtable-fnoffload-npu accel PR-1..4)
- Local-only additions: `package/custom/` (stunpunch, luci-app-stunpunch,
  smartdns-ui-baked, sg350h-defaults), `package/thirdparty/` (mwan3 3.6.12),
  `sg350h-dualwan.config`, build/release CI workflows.
- Vantage theme vendoring has been dropped; `sg350h-defaults` only repairs a
  stale `luci.main.mediaurlbase` and never selects a theme for the user.
- RA prefix injection: `package/network/ipv6/odhcp6c/files/dhcpv6.script`
  exposes WAN RA /64 as `class=CU` for `network.CU` / `lan3.444`; ensured in
  every build by `scripts/patch-odhcp6c-ra-prefix.py` called from
  `scripts/prepare-sg350h.sh`.
