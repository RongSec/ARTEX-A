---
name: rea-binary-reversing
description: 目标涉及原生二进制、固件或打包产物的二进制逆向时使用——ELF/PE/Mach-O/.so/.dylib、UEFI 固件与 ESP 镜像、Go/Rust/.NET NativeAOT 二进制、PyInstaller/Bun/Deno 打包可执行、内核模块、崩溃转储、PE 证书/导入表/覆盖层等格式感知解析。覆盖「先按格式路由、再静态拆解」的完整链路：样本固定、格式识别、加固检查、符号/字符串/元数据恢复、反汇编与伪代码还原，以及「静态结论 ≠ 运行事实」的证据纪律。移动端 APK/IPA 的 Java/资源层拆解走 binary-mobile-reversing 或 apk-reverse，本技能负责其中的原生（.so/Mach-O）部分与桌面/服务端二进制。
tags:
  cwe: [CWE-798, CWE-312, CWE-200, CWE-489, CWE-295]
  attack: [T1027, T1105, T1409, T1587.001]
  class: [reverse, binary, native, forensics]
---

> **ARTeX 平台适配（REA MCP 已接入）**：平台已注册官方 REA MCP 服务 `rea`，工具名前缀为 `mcp__rea__`。样本/产物逆向优先调用 MCP：`mcp__rea__open_binary` → `mcp__rea__inspect_artifact` / `inspect_go_binary` / `inspect_rust_binary` / `inspect_python_pyc` / `inspect_apk_signature` / `inspect_deb_package` / `inspect_managed_artifact` / `inspect_firmware_regions` / `extract_artifact` → `mcp__rea__export_evidence_bundle` / `close_binary`。只有 MCP 报错或工具不存在时，才用下方 Bash 命令（file/readelf/objdump/strings/binwalk/r2/gdb）兜底。
> `record_fact` / `report_finding` / `insert_assets` / `search_vulns` 等平台工具照常使用；任何 MCP 或 Bash 结论都要先 `sha256sum` 并落 `record_fact`（区分 observed/inferred）。
> 非 Web 目标材料先用 `register_artifact` 登记、用 `list_artifacts` 查看；不要当普通 Web 目标扫描。

# 二进制逆向 · rea 方法论翻译

> **出处**：本技能的方法论翻译并适配自 [morluto/rea](https://github.com/morluto/rea)
> （MIT License）的 `reverse-engineer-anything` 技能及其 `references/native-and-artifacts.md`
> （上游提交 eac728f39d5daa45654ba29363b13fe45a383973）。只做方法论与工具链映射，
> 不搬运 rea 代码。上游原文镜像在 `references/upstream/`，由 `scripts/sync-rea-skills.sh`
> 按 pin 版本维护。

## 触发条件

**用本技能**：任务给了或发现了 `.so/.dylib/.exe/.elf/Mach-O 可执行`、固件镜像、内核模块、
core/crash 转储、PyInstaller/Bun/Deno 单文件、PE 资源/证书/覆盖层、Go/Rust 元数据恢复、
从 APK/IPA 里分流出来的 `.so` 深挖、Unity IL2CPP `global-metadata.dat` 等。

**不用本技能**：
- 纯源码仓库分析 → `source-code-hunting`（code_audit/code_trace 工具链）；
- APK/IPA 的 Java/Smali/资源层 → `binary-mobile-reversing`（入口）与 `apk-reverse`（深度）；
- 小程序包 → `mini-program`；JS/Electron 的 JS 层 → js_audit + `rea-app-behavior-analysis`。

## 与平台的衔接（先读这段）

| 场景 | 平台能力 |
|---|---|
| 样本固定 | 收到二进制先 `sha256sum` → `save_evidence` 存档登记哈希（先哈希再动手） |
| 拆解结论 | 函数/字符串/密钥/元数据 → `record_fact` 落库（地址、来源文件、置信度） |
| 密钥/接口/签名 | 逆向拿到后转验证：`rea-vuln-verification`；接口进 `insert_assets` |
| 已知组件 CVE | 版本/依赖恢复后 → `search_vulns` / `scan_with_nuclei` |
| 长分析任务 | 大固件批量提取 → `job_start` 后台作业，别占单意图墙钟 |

## 核心纪律（rea 三铁律，翻译）

1. **先路由再动手**：任何二进制先用 `file` + magic 字节定格式，再选工具链。
   格式错了后面全是噪声——不要凭文件名/后缀猜格式。
2. **观察 / 推断 / 未知三分**：每条结论标注属于哪类。静态分析看到的是**事实候选**，
   不是运行事实；「静态差异」不得写成「行为差异」，运行时确认走 `rea-app-behavior-analysis`。
3. **摘要优先、分页取细节**：大二进制先拿文件头/段表/导入导出摘要，
   再按需聚焦到函数/字符串/字节区间；不把整个反汇编一次性摊开。

## 工作流

### 1. 样本固定与格式路由（Triage）

```bash
sha256sum target.bin          # 先哈希 → save_evidence
file target.bin               # magic 识别，不要只看后缀
xxd target.bin | head -4      # 手看 magic：\x7fELF / MZ / CF FA ED FE(Mach-O) / 0xE9(ESP)
```

| 格式 | 路由 |
|---|---|
| ELF | readelf/objdump；`.so` 重点：导出表、PLT/GOT、init_array |
| PE | pefile 脚本或 `objdump -x`；重点：导入表、TLS 回调、覆盖层、Authenticode |
| Mach-O / 通用二进制 | `lipo -thin` 后 `otool -l`；重点：`__text`/`__objc`、LC_* |
| 固件/ESP | binwalk/uextract 分层解包；ESP 看 `0xE9` 头；解出再逐层递归 |
| Go 二进制 | `go version -m target.bin` 或 readelf 找 `go.buildinfo`；符号表还原函数名 |
| Rust | cargo-auditable 段（`readelf -S` 找 `.dep-v0`） |
| .NET NativeAOT | 按原生 PE/ELF 走；元数据恢复见 `references/native-and-artifacts.zh.md` |
| PyInstaller/Bun/Deno 单文件 | 先按容器拆（pyinstxtractor / bun 模块图 / deno vfs），再分析内层 |
| IL2CPP | `global-metadata.dat` 配对二进制，恢复类/方法名（il2cppdumper 思路） |
| 崩溃转储/core | gdb 载入回放栈；Apple `.ips` 用符号化工具 |

### 2. 加固与元数据检查（先扫面）

```bash
checksec --file=target.bin            # PIE/NX/RELRO/canary 摘要
readelf -hW target.bin                # 头与类型
readelf -SW target.bin | grep -E '\.(text|rodata|data|bss|init_array)'   # 段布局
objdump -T target.bin | grep -iE 'exec|system|socket|crypt|mmap'          # 危险导入
readelf -Ws target.bin | grep -iE 'key|secret|pass|token|sign|verify|decrypt'  # 敏感符号
strings -n8 target.bin | grep -iE 'https?://|api[_-]?key|secret|BEGIN |password' 
```

产出：**加固面清单**（哪些缓解开着/关着）、**危险导入表**、**敏感符号与字符串集**。
全部落 fact，URL/密钥全文保留（报告里掩码）。

### 3. 反汇编 / 反编译（按问题聚焦，不整包摊开）

- **只回答当前问题**：拿函数列表 → 定位入口/回调 → xrefs → 伪代码，逐层聚焦；
  不为了「全面」而反编译每个函数。
- 宿主工具链（按需装）：`radare2`（`r2 -A target.bin` → `afl`/`axt`/`pdf @ main`）、
  `ghidra`（headless：`analyzeHeadless <proj> <name> -import target.bin -postScript ...`）、
  `objdump -d -M intel`（无工具时的兜底）。
- 目标函数类型速查：密码学函数（AES 展开轮常量）、签名/校验分支（`verify` 前紧邻
  `strcmp`/`memcmp`）、协议封包（`send`/`recv` 前的长度字段）、反调试（`ptrace`/`IsDebuggerPresent`）。

### 4. 结论与证据

- 每条结论写清：**观察（字节/汇编事实）→ 推断（语义）→ 未知（还差什么）**；
- 密钥/算法/可疑路径 → `record_fact` + 落进 `rea-vuln-verification` 的验证队列；
- 加固缺陷（如 NX 关闭、无签名校验）→ `report_finding`（带 checksec/readelf 原始输出证据）；
- 静态结论里发现「需要运行时确认」的 → 派/转 `rea-app-behavior-analysis`，不要猜。

## 工具链映射（rea bridge → 平台现有能力）

| rea 能力（bridge/MCP 工具） | 平台落地方式 | 决策 |
|---|---|---|
| `inspect_binary_hardening` | Bash `checksec` / `readelf -lW` | 直接映射，不封装 |
| `inspect_pe_imports/certificates/load_config` | `objdump -x` / pefile Python 一行脚本 | 直接映射 |
| `inspect_native_exports` / `inspect_elf_*` | `readelf` / `objdump -T` | 直接映射 |
| `inspect_go_binary` / `inspect_rust_binary` | `go version -m` / readelf 段解析 | 直接映射 |
| `open_binary` + Ghidra/IDA/Cutter provider | 宿主工具（r2/ghidra headless/objdump），`hosttools` 按需装 | 复用宿主，不做 Go 封装（理由见 docs/rea技能集成.md） |
| `inspect_il2cpp_metadata` / `inspect_python_pyc` / 各打包格式 | Bash + 现成开源小工具（il2cppdumper/pycdc 等，宿主按需装） | 复用宿主 |
| `extract_firmware`（binwalk/unblob） | Bash `binwalk -e` / `unblob` | 直接映射 |
| `inspect_yara_matches` | Bash `yara`（宿主） | 直接映射 |

## 输出规范

- fact 必带：样本 sha256、来源文件、字节/符号证据原文、置信度（观察/推断/未知）；
- finding 必带：checksec/readelf/objdump 原始输出（存 evidence）、影响面（对谁可利用）；
- 不宣称静态分析看到了运行行为；不确定就写「未运行时确认，需动态观察」；
- 收尾：`references/native-and-artifacts.zh.md` 有各格式的深挖速查，按需展开。
