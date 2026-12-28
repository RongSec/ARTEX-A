# 原生与打包产物深挖速查（rea 翻译版）

> 翻译并浓缩自 morluto/rea（MIT License）`reverse-engineer-anything` 技能的
> `references/native-and-artifacts.md`（上游提交 eac728f39d5daa45654ba29363b13fe45a383973），
> 已把 rea MCP 工具名映射为平台可用的 Bash/宿主工具。原文镜像见 `references/upstream/`。

## 0. 通用纪律

- 每个样本先定 **SHA-256 身份**（`sha256sum` → `save_evidence`）；后续所有结论都挂这个身份，
  换文件/重打包后身份变了，旧结论不得混用。
- **摘要优先**：大二进制先拿「文件头 + 段表 + 导入导出摘要」，聚焦时再取单函数/字节区间；
  不要一次摊开整个反汇编。
- 静态结论 ≠ 运行事实：本文件全部是静态手法；「运行时是否真走到」是
  `rea-app-behavior-analysis` 的职责，静态侧只写候选。

## 1. 按格式路由（快速表）

| 目标 | 首选工具链 | 要点 |
|---|---|---|
| ELF（Linux 二进制/.so） | `readelf -hW/-SW/-lW`、`objdump -d -M intel` | 看 `init_array`（main 之前跑什么）、PLT/GOT、`-z` 段权限 |
| PE（Windows exe/dll） | `objdump -x` 或 pefile 脚本 | 导入表、TLS 回调、覆盖层（overlay：`certutil -dump` 或按节表尾部算偏移）、Authenticode |
| Mach-O | `lipo -thin` 后 `otool -l/-tv` | 通用二进制先 thin；LC_* 与 `__objc` 段 |
| 固件/ESP | `binwalk -e`、`unblob` | ESP 看 `0xE9` magic；解出文件系统再逐层递归 |
| Go 二进制 | `go version -m target.bin`；readelf 找 `go.buildinfo` | 符号表自带函数名（非 strip 时）；字符串是 `(ptr,len)` 无 NUL |
| Rust | `readelf -S` 找 `.dep-v0` 段（cargo-auditable） | 依赖清单可用于 CVE 匹配（→ `search_vulns`） |
| .NET NativeAOT | 按原生 PE/ELF 走，元数据另查 | 伪代码可能可用；元数据恢复受限，参考 upstream 原文 NativeAOT 节 |
| PyInstaller | pyinstxtractor 思路解 CArchive | bootloader 只是壳，应用层在 CArchive 里 |
| Bun 单文件 | 模块图是应用层 | 抽取内嵌 JS 后走 js_audit |
| Deno 单文件 | 内嵌 vfs 是应用层 | 抽出文件与兼容 JS 再分析；env 值与 CA 字节按计数/长度记录，不跑程序 |
| IL2CPP | `global-metadata.dat` + 配对二进制 | 恢复类/方法名后再进反汇编 |
| 内核模块 (.ko) | `modinfo`、`readelf` | 版本与 `CONFIG_*` 一起记录 |
| 崩溃转储 core | gdb `-batch -ex bt` 载入回放 | 历史 PID 不选活进程；`.ips` 用符号化工具 |
| 证书/签名类 | `osslsigncode`/`codesign`/`apksigner` | 只取身份与完整性事实，不下「可信」结论 |

## 2. 加固检查（`inspect_binary_hardening` 等价）

```bash
checksec --file=target.bin
readelf -lW target.bin | grep -E 'GNU_STACK|GNU_RELRO'   # NX / RELRO
readelf -hW target.bin | grep Type                        # PIE
```

产出「缓解开/关清单」→ 弱缓解（如栈可执行、无 RELRO）是 finding 素材（带原始输出证据）。

## 3. 元数据与符号恢复

- **Go**：`go version -m`（编译版本、模块版本、构建设置）；`include_string_literals` 思路 =
  read-only 段里找字对齐 `(ptr,len)` UTF-8 串（`strings -n8 -el` 或 `r2 /az`）。
- **Rust**：cargo-auditable 依赖清单 → 生成 CycloneDX 思路 → 直接 `search_vulns`。
- **Maven/Gradle 元数据**：pom.xml / .module 里的依赖版本 → CVE 匹配。
- **PE 证书/导入/加载配置**：分别记录，不推断「签名=可信」。
- **导出表**：`objdump -T`（ELF）/ `dumpbin /exports` 思路（PE）——API 面清单。

## 4. 聚焦反汇编（只回答当前问题）

1. 函数列表：`r2 -A target.bin -c 'afl'` 或 `nm`；
2. 定位入口/回调：main、init_array、导出函数、事件回调（GUI 消息表）；
3. 交叉引用：`axt <addr>`（r2）或 Ghidra references；
4. 伪代码：ghidra headless `analyzeHeadless` + 反编译脚本（宿主按需装），或直接读汇编；
5. 密码学识别：AES 轮常量、SHA 初始向量、Base64 表；签名校验前找 `memcmp/strcmp`。

Ghidra 跨进程可编辑分析（上游的 checkpoint 工作流）在平台侧的等价做法：
项目目录固定到任务 runDir，`save_evidence` 登记分析数据库路径，后续意图复用，
不重复冷导入。

## 5. 包与抽取（Packages and extraction）

- 先看容器身份（ZIP/APK/IPA/MSIX/DMG/PyInstaller），再用对应解包器；
- 解包产物每个文件登记哈希（`save_evidence`），保持「源文件范围」可追溯；
- 部分解包失败 ≠ 该文件不存在（coverage 声明写清）。

## 6. 版本对比（native function matching 等价）

- 两版本各取函数列表 + 命中函数的字节/伪代码，先按唯一名配对，再对比字节；
- 只为「匹配」而反编译所有函数 = 浪费；只对选中函数做；
- 差异 = 「静态差异（行为候选）」，行为差异需 `rea-app-behavior-analysis` 运行对照确认。
