---
name: source-code-hunting
description: 拿到目标源码/仓库（白盒或泄露源码）做代码审计时调用——危险 sink 定位、框架模式识别、git 历史挖掘、依赖 CVE、semgrep/gitleaks 用法与从代码到可利用性的验证路径。
tags:
  cwe: [CWE-89, CWE-78, CWE-502, CWE-22, CWE-798, CWE-287]
  attack: [T1552.001, T1213]
  class: [whitebox, code-audit, sast, secrets]
---

> **ARTeX 平台适配**：本技能来自 Pojun 技能库，工具名按以下方式落地：
> `record_fact` / `report_finding` / `insert_assets` / `poc_scaffold` / `search_vulns` 同名可用；
> `save_evidence` 可用（未绑定时用 `record_fact` 记录路径与 SHA-256）；
> `http_probe` / `http_request` / `auth_request` / `diff_responses` / `session_login` / `listener_start` 未内置，用 Bash + curl/python 或浏览器工具完成，结果用 `record_fact` 记录；
> `code_audit` / `code_trace` / `js_audit` 未内置，用 Bash + ripgrep/semgrep/readelf/strings/jadx 等完成。
> 非 Web 目标材料先用 `register_artifact` 登记、用 `list_artifacts` 查看；不要当普通 Web 目标扫描。
# 源码审计方法论

## 硬性工作流（拿到源码后的固定三步，不得跳步）

> **AI 审计是主体**：本技能的方法、repo_map、grep/semgrep/gitleaks 或任何扫描统计都只用于定位和辅助线索；危险面计数为 0 或工具没命中不等于没有漏洞。必须由你阅读入口、路由、鉴权、中间件、数据流与危险调用，推理可达性和参数可控性，不能用规则匹配或工具摘要代替 AI 代码审计。

1. **先做源码审计（第一步，不是可选项）**：先登记材料，再用 `source-audit` 做 repo_map 结构导航，然后按下面的 sink 驱动方法做定向审计（AI 逐入口阅读推理），产出候选漏洞清单并逐条 `record_fact`：`文件:行号 + sink + 参数来源 + 鉴权/过滤链 + 是否可达 + 待验证假设`。项目再小也要先读入口/路由/鉴权/数据访问代码，禁止拿到源码直接当普通 Web 目标扫。
2. **再验证候选漏洞**：对每条候选构造请求/脚本在授权目标（或本地起服务）实际验证或证伪，拿到请求与响应事实；静态结论不能直接当确认漏洞。验证结果回写 fact/finding，写明已验证 / 已证伪 / 需环境。
3. **测试过程中回头比对源码**：出现异常响应、路由差异、鉴权/权限结果不符、报错栈、参数校验行为时，必须回到源码定位对应路由、中间件、处理函数与调用链，核对线上行为与代码逻辑是否一致，再修正 payload 或候选结论。确认的 `report_finding` 证据必须同时包含：**代码证据（文件:行号 + 关键片段）** 与 **运行证据（原始请求/响应）**；只有代码推断的标注「代码审计，未验证」，不得标 high/critical。

> 审计完成后的验证/利用意图不需要重新加载本 skill；若意图给出源码路径（或 APP 反编译、小程序解包产物路径），直接查阅代码辅助构造请求与验证即可。调用 `report_finding` 时，`name` 由你直接写成简洁明了的中文标题（接口/组件 + 漏洞类型，8-24 字左右），不要依赖系统规则抽取。

## 先做三件事（比逐行读快 10 倍）

1. **看仓库全貌**：语言/框架/入口文件/路由表/依赖清单（pom.xml/package.json/go.mod/requirements.txt）；
2. **找秘密**：`gitleaks detect --source . -v`、`semgrep --config p/secrets`；`.env`/配置/硬编码 AK；
3. **git 历史**：`git log --oneline --all | head -50`、`git log -p -- .env`（删除过又提交的密钥仍在历史里）。

## sink 驱动审计（从危险函数反向找输入）

| 类型 | 语言 | sink 关键词 |
|---|---|---|
| SQLi | Java/PHP/Py/Go | `Statement.execute*`、`${}`拼接、`db.Raw`、`cursor.execute(f"` |
| 命令注入 | 全部 | `Runtime.exec`、`ProcessBuilder`、`os.system`、`subprocess(...,shell=True)`、`exec.Command("sh","-c"` |
| 反序列化 | Java | `ObjectInputStream`、`readObject`、Fastjson `JSON.parse*`、XStream |
| SSRF | 全部 | `http.Get(req.Param`、`requests.get(`、`urllib`、`new URL(input)` |
| 文件 | 全部 | `../`拼接、`os.path.join(base, user)`、`FileInputStream(user)`、`sendFile` |
| 模板注入 | Java/Py | `Template.process`、`render_template_string`、`new Template(input)` |
| 越权 | 全部 | 直接用请求 id 查库（无 owner 校验）、`findById(param)` 后不比对当前用户 |

## 框架模式（国内常见）

- 若依 RuoYi：`@PreAuthorize` 缺失、`/common/download?fileName=`（路径穿越）、`gen` 模块 SQL 注入；
- Spring Boot：`@RequestMapping` 通配、Actuator 暴露、SpEL 注入点（`#{...}`）；
- ThinkPHP：`input()` 直接进 `whereRaw`、`invokeFunction`、多语言 `lang` 参数 LFI；
- JeecgBoot：`/jmreport/*`、Freemarker 模板注入、`queryTableData` SQL；
- Laravel：`unserialize`、`.env` 暴露、`Debugbar`；
- Django：`raw()`/`extra()`、`mark_safe`、`DEBUG=True`。

## 从代码到可利用性

1. 确认入口可达（路由/鉴权过滤器是否拦）；
2. 确认参数可控（谁传进来、有没有校验）；
3. 本地起服务验证或构造与线上一致的请求（用 `http_probe`/curl 打真实目标）；
4. 代码级证据 + 实际回显 = 高可信；只有代码推断 → 最多 medium 且注明「代码审计，未验证」。

## semgrep / 依赖

- `semgrep --config auto .` 快速起量，重点看 high confidence 项；
- 依赖：`mvn dependency:tree`/`npm audit`/`gosum` + `search_vulns` 匹配版本；
- 依赖命中同样要行为验证（版本匹配 ≠ 漏洞）。

## 输出

- 每个候选点写 fact：文件:行号、sink、输入来源、是否可达、验证状态；
- 确认后 report_finding 的 evidence 附代码片段 + 实际请求响应；
- 修复建议具体到函数级（参数化/白名单/编码）。
