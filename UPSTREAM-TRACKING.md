# SG350H 上游跟进清单

- 基线：`4c7ede70`（fix17）
- 原则：只 cherry-pick 与 SG350H / ZX279133 / PON / NPU / SQM / 双 WAN 强相关的修复；不整体 merge 上游。
- 已纳入：
  - `9524f0ef` — #117 `net: zx279133: fix USCH_IND_CMD RAM selector shift in native QoS path`
  - `799ce851` — #119 `zte-sqm: add oaf.db icon/validation and restore zero-heuristic SQM options`
- 暂不纳入：
  - #122 FIT 多配置、#123 F7615/ZX279051 PHY、#127 DDM 光功率、#128 LED、#129 IPTV、#130 64 位 SN
- 规则：每个候选先在 audit 分支构建；同文件/同功能链的前置提交必须一起拿；不做 `merge upstream/master`。
