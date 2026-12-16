# Upstream tracking

- Baseline upstream commit: `15f21c4a13` (fxfall/ZWRT `next`, 2026-12-16; kernel 7.3.9, zte-meshd 3.0.0-r8, mesh channel/bandwidth control + node firmware upgrade)
- Upstream line: ZWRT v4.0 / ZFP V4.0 (3-layer flowtable-fnoffload-npu accel PR-1..4)
- Local-only additions: `package/custom/` (stunpunch, luci-app-stunpunch,
  smartdns-ui-baked, sg350h-defaults), `package/thirdparty/` (mwan3 3.6.12),
  `sg350h-dualwan.config`, build/release CI workflows.
- Vantage theme vendoring has been dropped; `sg350h-defaults` only repairs a
  stale `luci.main.mediaurlbase` and never selects a theme for the user.
