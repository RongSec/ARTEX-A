---
name: rea-vuln-verification
description: 逆向或分析拿到「结论」后，把它推进成「可复算/可复现的最小验证」时使用——签名算法复算、硬编码密钥实际调用、逆向出的接口实际打一遍、可疑路径（溢出/校验绕过/加密弱点）的最小 PoC、两个版本/两个样本的行为差异验证，以及证据链收口（观察/推断/未知三分、对照记录）。与 pentest-verification 分工：pentest-verification 是落库前的影响阶梯自检，本技能是逆向→验证的技术执行链；两者先后配合。
tags:
  cwe: [CWE-321, CWE-327, CWE-798, CWE-489]
  attack: [T1587.004, T1200, T1059]
  class: [verification, reverse, poc, evidence]
---

> **ARTeX 平台适配（REA MCP 已接入）**：平台已注册官方 REA MCP 服务 `rea`，工具名前缀为 `mcp__rea__`。验证前可用 `mcp__rea__compare_artifacts`、`mcp__rea__compare_bundles`、`mcp__rea__correlate_static_and_runtime`、`mcp__rea__build_call_path`、`mcp__rea__find_changed_behavior`、`mcp__rea__match_native_functions`、`mcp__rea__export_evidence_bundle` 做静态/运行对照；只有 MCP 报错或工具不存在时，才用下方 Python/gdb/curl 命令兜底。
> `record_fact` / `report_finding` / `insert_assets` / `poc_scaffold` / `search_vulns` 等平台工具照常使用；复算与请求结果必须落 `record_fact` 或 `save_evidence`。
> 非 Web 目标材料先用 `register_artifact` 登记、用 `list_artifacts` 查看；不要当普通 Web 目标扫描。

# 逆向结论验证 · rea 方法论翻译

> **出处**：本技能的方法论翻译并适配自 [morluto/rea](https://github.com/morluto/rea)
> （MIT License）的 `reverse-engineer-anything` 技能及其
> `references/evidence-workflows.md`（上游提交 eac728f39d5daa45654ba29363b13fe45a383973）。
> 只做方法论与工具链映射，不搬运 rea 代码。上游原文镜像在 `references/upstream/`，
> 由 `scripts/sync-rea-skills.sh` 按 pin 版本维护。

## 触发条件

**用本技能**：逆向拿到了密钥/算法/接口/可疑路径（来自 `rea-binary-reversing` /
`rea-app-behavior-analysis` / `binary-mobile-reversing`），要把它变成**可复算的事实**；
或者要证明两个版本/两个样本间的行为差异、复现崩溃/越界路径、把静态线索推进到最小 PoC。

**不用本技能**：纯 Web 参数级注入/越权验证 → `web-attack-methods`；落库前的影响阶梯
自检 → `pentest-verification`；未知漏洞面的通用挖掘 → `vuln-hunting`。

## 与平台的衔接

| 场景 | 平台能力 |
|---|---|
| PoC 骨架 | `poc_scaffold`（sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race 类别）生成可运行骨架，改参数即跑 |
| 复算/复现脚本 | Bash + Python（宿主）；脚本与输出落盘进 runDir |
| 服务端验证 | 逆向出的接口 → `session_login`/`http_request`/`auth_request` 打真接口 |
| 回连验证 | SSRF/盲打类用平台 `listener_start` 回连（禁公共 oast 域名） |
| 证据固定 | 复算前后值、脚本、输出 → `save_evidence`；结论 → `record_fact` / `report_finding` |
| 崩溃/溢出路径 | gdb/pwntools（宿主按需装），只对自有样本做 |

## 核心纪律（rea 翻译）

1. **验证 = 复算，不是复述**：逆向结论只有被独立复算/复现才算数。
   签名算法必须自己实现一遍并比对结果；密钥必须真调一次接口；「看起来像」不算验证。
2. **最小证明优先**：先做成本最低的证明（能证明的层级见 pentest-verification 影响阶梯），
   不为了「完整」把 PoC 写成完整利用链；利用只到证明影响为止。
3. **每步留对照**：修改前值 / 请求 / 修改后值三件套；差异按「事实差异」记录，
   不推断动机；验证不了的就写「未验证 + 原因」，不糊。

## 工作流

### 1. 结论登记（先立台账）

从上游 skill 的 fact 里挑出待验证项，逐条登记：
`结论 → 来源证据 → 验证方式（复算/调用/差异对照）→ 预期 → 实际 → 状态`。
一条验证完成再开下一条，避免「结论连着结论」最后无法归因。

### 2. 复算类（签名/加密/序列化）

```python
# 骨架：独立实现逆向出的算法，用同一输入比对输出
# 输入：逆向 fact 里的输入样本；期望：与目标/流量中的输出一致
```

- 还原算法到「可复算」：参数补齐（盐/IV/填充模式/编码顺序），写清每一步依据；
- 比对对象优先取**运行事实**（`rea-app-behavior-analysis` 的 hook 输出或抓包里的真实值）；
- 不一致 → 回查逆向结论，找缺的步骤（时间戳参与？字典序？随机盐？）。

### 3. 调用类（密钥/接口实际打一遍）

- 硬编码密钥 → 直接调 API：能列数据/调接口 = L2/L3 证据（配合 pentest-verification 定级）；
- 逆向出的接口 → 构造请求实际访问：无 token/低权 token/换对象 id 各打一次，记录 status 与差异；
- 客户端才做的校验（签名/加密）→ 重点验证**服务端是否真的校验**：复算签名后篡改参数
  再发，看服务端接受与否。

### 4. 路径类（溢出/校验绕过/加密弱点的最小 PoC）

- 崩溃/越界：gdb/pwntools 最小触发样本（自有样本/测试环境），记录崩溃点与栈；
- 校验绕过（root/证书/签名）：只对自有测试包做，证明「可读到流量/可绕过」即可；
- 加密弱点（弱算法/硬编码 IV/密钥调度）→ 证明到「可解密该通道流量」级别；
- 一切只到**证明影响**为止，不写完整后门/持久化（红线与 pentest-verification 同源）。

### 5. 差异对照类（版本/样本对比）

- 同函数：两个版本各取反汇编/hook 输出，差异逐条按字节/行对照；
- 同接口：两个样本各打一次，对照响应差异；
- 结论写「事实差异清单」，动机解释单独标注为推断。

### 6. 收口（证据链与状态）

- 每条待验证项收口为：**已验证（附复算脚本+输出）/ 部分验证（说明差哪步）/ 未验证（原因）**；
- 已验证且达到影响阶梯 → `report_finding`（先过 `pentest-verification` 清单）；
- 全部收口后写一条 fact 汇总台账，供后续意图/报告引用。

## 输出规范

- 复算脚本 + 输入 + 输出 → `save_evidence`（脚本可重跑是硬要求）；
- fact 必带：结论原文、验证方式、复算依据、结果与置信度（观察/推断/未知）；
- finding 证据至少含：目标、方法、请求/命令、原始响应/输出、影响层级（L0-L4）；
- 未验证/部分验证也要落 fact——写清卡点，比留白强。

## 工具链映射（rea bridge → 平台现有能力）

| rea 能力 | 平台落地方式 | 决策 |
|---|---|---|
| Evidence 引用/分页/对照（evidence-workflows） | fact/evidence 体系 + 本技能的台账纪律 | 方法论映射 |
| `compare_functions` / `match_native_functions` | r2/Ghidra 两版本对照 + diff | 直接映射 |
| pwntools/pwndbg（bridge） | 宿主 gdb/pwntools，按需装 | 复用宿主 |
| 崩溃转储分析（inspect_recorded_crash） | gdb 载入 core 回放 | 直接映射 |
| 服务端验证（bridge 无对应，平台原生） | session_login/http_request/poc_scaffold/listener | 平台原生能力 |
