# 更新日志

本项目的重要变更记录在此文件中，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [v0.4.60] - 2027-01-02

### 跨任务知识复用与阅读者链路重整、在线更新备份治理
- **接口表可独立读懂**：任务接口表由执行者在完成意图时维护，按主机分行；新增参数完整说明（位置、类型、是否必填、含义、示例）、调用示例、响应关键字段、鉴权方式与使用注意，并同步进入 Worker/Planner 固定提示词与接口登记工具。任务详情「测过的接口」改为每页 20 条分页，展开行展示完整调用说明与来源证据；旧登记数据给出兼容提示。任务创建阶段的自动抽取仅作兜底，执行者登记后即时清理粗糙占位行。
- **机械比对改为内存特征索引**：比对范围限定为运行中或已收官且阅读者可见的任务，受同项目/跨项目开关约束；任务内容新增后允许原低分/候选任务重新评分，同一证据签名不重复判定；整体下调各项信号分值与门槛，单条同主机同接口不再直接达到同项目候选门槛，避免轻易匹配。
- **阅读者有界证据视图与逐条提示**：阅读者接收裁剪后的有界证据视图（任务目标、全图统计、机械命中线索、代表节点与边、接口表逐行证据、定向情报、裁剪统计及按类型/节点/时间补读入口），摘要不足可按需补读；采纳后按目标接口与打法逐条产出可消费提示，替代整对任务打包一份提示；判断上限跟随 LLM 配置动态调整；支持任务/项目级阅读者可见性开关与每任务读者预算控制。
- **稳定性修复**：修复证据签名包含展示字段导致同一对任务被重复判定并产生泛化提示的问题；修复可见性/项目设置变更后特征索引缓存未失效的问题；修复阅读者裁定 JSON 遇到坏片段后继续解析的问题；补充跨项目候选与不可见任务排除、同签名重复触发不重判等测试覆盖。
- **在线更新备份与存储管理**：`update.sh` 仅在页面在线更新分支自动创建并校验数据库快照；健康检查与数据库探活均通过后才按保留份数轮转旧的在线备份，失败时保留备份用于回滚；备份前按已有最大快照与余量预检磁盘空间；手动升级仅备份镜像/配置元数据；compose 将部署根 `backups/` 挂入容器，系统设置 → 存储管理可列出数据备份并逐个删除。
- **验证**：测试机 `192.168.225.28:8807` 在 128 接口的模拟业务环境完成真实任务验收（任务 #21/#22 接口表分页与展开、阅读者有界视图、6 种打法 8 条逐接口提示全部消费、7 条发现且 6/6 目标达成；#25 同签名二次触发不重判；#27 跨项目可见性负例）；定向 Go 单测与前端静态导出通过，本版随后在部署端通过系统设置「立即更新」完成在线升级。

## [v0.4.59] - 2027-01-01

### 意图重试链、队列退役与项目任务入口收敛
- **意图重试链**：`add_intent` 新增 `retry_of`，规划者基于失败终态意图重派时写入 `retries` 边并记录 `retry_of / root_intent_id / attempt / attempt_limit`；校验同任务同探索的失败终态、单链末端、共享锚定 fact 与最多 3 次重试。链状态覆盖 active / retryable / fused / resolved / superseded / retired，blocked 列表只展示链末端，旧节点禁止重开。
- **规划者队列退役**：新增 `retire_intent` 工具，仅允许退役 `open` 意图（软删为 `deleted` 并写原因），支持 `superseded_by` 指向存活替代意图，每轮最多 6 条；前提失效类原因需引用 fact / finding 节点。
- **探索图与概览**：探索图折叠 `superseded` 旧重试节点并支持展开，展开/折叠时全量重新布局并自动 `fitView`，详情抽屉展示重试链、链事实与退役原因，概览页增加重试/已熔断徽标；修复展开后旧节点与当前节点重叠不可见的问题，图例移至右上角。
- **任务入口收敛**：仪表盘任务块「查看任务」改跳「项目与任务」页；登录、初始化、首页、侧栏 Logo、404、旧 facts 重定向统一指向 `/function/projects`，删除已废弃的 `/function/tasks` 旧列表页，任务详情 `/function/tasks/detail` 保留。
- **验证与发布**：测试机通过确定性集成测试（意图重试链端到端、退役工具护栏）、db/agent 单测、静态导出构建与界面验收；本版在部署端通过系统设置「立即更新」完成在线升级验证。

## [v0.4.57] - 2026-12-30

### 范围扩张 AI 审计主动取证、MCP 懒加载与凭据/审批体验改进
- **范围扩张 AI 审计升级为只读取证 Agent**：审计模型最多 4 轮按需调用 `read_transcript` / `search_activity` / `read_intent` / `read_file` / `read_artifact`，静态输入补充近期活动、意图活动、材料风险状态与正文节选；新增 `scope_expansion_requests.audit_trace` 持久化轮次、工具、引用证据与推理链，并在审批页展示「AI 取证记录」。修复 `read_artifact` 把材料 ID 当路径读取的问题，支持按 ID 查元信息与内容、风险材料阻断、目录越界校验与截断。
- **范围扩张审批 UI 与超时**：意图独立成行、默认单行省略并可展开更多，历史表增加独立意图列；修正带 URL 候选重复显示端口的问题；待审批事件超时无操作时按配置自动允许/拒绝（默认 300 秒拒绝）。
- **资产凭据编辑**：项目资产每一行在删除按钮左侧增加「添加凭据」加号按钮与悬浮提示，不再只有最后一个资产可添加。
- **MCP 懒加载**：缓存 MCP 工具元数据与完整 input schema，agent 组装时仅暴露缓存元数据，首次实际调用工具时才启动对应 MCP 进程；启动自动发现仅补齐缺失/不完整缓存；worker 去掉重复 eager MCP 注入，降低 CPU 峰值。
- **更新脚本修正**：`update.sh` 版本检查改用容器实际镜像 tag/OCI version 作为版本依据，修复匿名 `/api/health` 不返回 version 导致的等待/误判；同一源版本到目标版本升级失败回滚后复用已有数据库备份，避免重复 `pg_dump` 挤爆磁盘；默认容器名改为 `artex-a`。
- **验证与发布**：测试机完成范围审计两轮主动取证（`read_artifact` + `read_file`）、`audit_trace` 落库与审批 UI 验收；前端 `next build`、定向 Go 单测与 `go build ./...` 通过；生产已先行部署 v0.4.57，随本 tag 正式发布 GitHub Release 与 Docker Hub 镜像。

## [v0.4.56] - 2026-12-30

### 存储 24h 真实增量、LLM 分区自愈与性能页平均值口径修复
- **存储管理「24h 新增」改为真实占用增量**：新增 `storage_usage_samples`（每分钟采样 LLM/活动/审批/流量真实占用）与 `storage_cleanup_events`（记录各清理入口实际释放字节），按「当前占用 − 24h 前基准 + 期间清理释放」计算，不再按行数比例估算；快照仍按 manifest `created_at` 统计，并补回「24h 内创建且 24h 内被清理」的快照字节（`birth_ts`）；自动/手动/水位/保留策略等清理完成后立即失效存储统计缓存；存储页补充口径说明。
- **LLM 按日分区维护自愈**：`llm_records_default` 存在日期行时不再持续报 `SQLSTATE 23514`；启动/每小时维护会在事务内 detach default，补齐缺失日分区，将 default 行按日路由回父表（快速路径单次 `INSERT ... SELECT` + 重建 default，避免逐日扫描与大量 WAL），并清空 default。水位半量清理增加保护当天/未来日分区，避免再次误删当天分区导致 default 膨胀。仍为幂等 `CREATE IF NOT EXISTS`，正常重启不会重建已有分区。
- **LLM 性能页平均值/中位数分离**：后端 summary 新增真实算术平均 `latency_avg_ms`，前端副文案改用它显示「平均 X.Xs/次」；P50 卡片明确标注为「延迟 P50（中位数）」并展示真实平均值与最大值。
- **测试与发布注意**：已在测试机独立空库完成存储真实增量（含自动清理/手动清理/快照补回）、分区坏状态自愈与二次重启幂等、平均/中位数口径端到端验收。生产首次升级若 `llm_records_default` 较大，启动迁移会临时占用约 default 大小的额外磁盘空间并产生较多 WAL，建议低峰期并确认磁盘余量后执行。

## [v0.4.55] - 2026-12-29

### 优先排队、页面立即更新与版本提示修正
- 任务行在「强制启动」旁新增「优先排队」按钮，支持把排队任务加入优先队列、按进入顺序排队并在队列弹窗中拖动调整顺序；任务启动、暂停、终态、归档或项目暂停时自动清出优先队列。
- 任务页与项目页搜索栏左侧新增「优先队列」查看与排序入口。
- 设置页「版本与更新」补齐「立即更新」：通过宿主侧更新助手完成备份、拉镜像、重建容器和失败回滚，页面显示更新进度与日志；`run.sh` 增加更新助手守护。
- 版本检查新增“当前版本高于线上最新版本”的判断，避免把更高的本地版本误报为“已是最新版本”。

## [v0.4.51] - 2026-12-26

### r46b：修复正式镜像构建时基础底座外部 apt 源导致失败
- **问题**：v0.4.50 在应用 Dockerfile 增加 `apt-get install bubblewrap` 后，GitHub Actions 多架构镜像构建在 arm64 QEMU 阶段失败：底座内置的 metasploit apt 外部源 InRelease 校验报 `provides only weak security information`，导致 `apt-get update` 退出 100，DockerHub 未生成 v0.4.50 镜像。
- **修复**：应用镜像安装 bubblewrap 时只读取底座 `/etc/apt/sources.list.d/debian.sources`（隔离到临时 apt 源目录，不修改镜像原有源配置），避免触发 metasploit/nodesource 外部源；安装后清理 apt lists 并校验 `bwrap --version`。
- **发布**：v0.4.51 为包含完整修复的正式版本；DockerHub 推送 `v0.4.51` 与 `latest`，生产验证镜像内 bwrap 与容器沙箱探针通过后切换。

## [v0.4.50] - 2026-12-26

### r46：正式发布镜像内置 bubblewrap 运行时（修复沙箱不可用）
- **问题**：v0.4.49 正式发布镜像基于底座 `rongsec/artex-base:20261209`，底座未内置 `bubblewrap`，导致启用运行时沙箱的任务在部署后 planner 报 `runtime sandbox enabled but unavailable: bwrap runtime not found (install bubblewrap)`、worker 意图批量 blocked。
- **修复**：应用 `Dockerfile` 在拷贝二进制后显式 `apt-get install bubblewrap` 并执行 `bwrap --version` 校验，确保 amd64/arm64 正式镜像均内置 `/usr/bin/bwrap`，保持容器内沙箱 fail-closed 语义不变；生产先回滚到已验证的 r45 镜像，待 v0.4.50 镜像线上验证通过后再切换。
- **预防**：发布流程部署前增加镜像内 `bwrap` 存在性检查；部署后核验容器沙箱探针与 planner/worker 无 `runtime sandbox ... unavailable` 报错。

## [v0.4.49] - 2026-12-26

### r45：egress 两源模型 + standard/strict 范围策略 + egress 事件聚合 + task-intel 异步增强
- **egress 两源模型（对齐 Pojun）**：预设公共白名单（base-domains 语义，裸域名按根域后缀全端口，显式 host:port 仅该端口）+ 任务已批准资产范围（创建任务输入/manual/scope approved）；域名走当前环境 DNS + 公网 DNS 双解析，IP 字面量直接使用不走 DNS；不再按历史 service URL 端口钉死同 IP/同域名其他端口。
- **范围扩张审批策略收敛两档**：取消旧 all，仅保留 `standard`（标准：基线内域名→根域、IPv4 单 IP→/24、显式 CIDR 原样）与 `strict`（严格：仅给定域名/当前 IP、CIDR 原样）；两种策略下输入带显式端口仅允许该 host:port，无端口允许展开范围全端口。父级配置、任务/项目/全局配置、Schema 迁移、提示词与前端下拉同步；旧 all/covered 迁移为 standard、off 迁移为 strict。
- **任务输入 CIDR**：创建任务时 CIDR 不再被丢弃，以 manual approved 范围写入 task_scope（原样透传），进入基线/egress CIDR 集合与范围缺口查询。
- **批准范围进入测试资产**：自动/人工批准的 service/root_domain/subdomain/ip 范围统一物化/关联任务资产（source=scope），进入覆盖度、未测清单、收官门禁；仅 host:port 范围不再被空范围判定误拒。
- **egress 事件聚合限流**：代理内按 `(kind,host,method,reason)` 10s 窗口聚合（单窗口上限 64 桶，超出归并 overflow 并保留样本），以 count/port 范围/首末时间写一条摘要，解决逐连接写库膨胀。
- **task-intel 情报表异步增强**：主链只做规则抽取与落库，不阻塞；后台独立 context、并发上限 2、MaxTokens=4096、60s 超时 + 重试 1 次，支持截断 JSON 抢救已完整条目，仅按 endpoint key 增量写回 model 用途，不覆盖已有模型结果（force 除外）。
- **list_facts 未知工具修复**：worker 工具集不再暴露 list_facts，描述去除误导引用并覆盖工具描述；norma 对未知工具返回 `unknown tool "x"; available tools: ...` 并记录 WARN，避免模型靠猜工具名空转。
- **测试**：VM Ubuntu + 本地 PG 跑通 db/guard/server/agent/norma 的 r45 定向用例（范围策略、物化、两源 allowlist、事件聚合、intel 异步/截断/幂等、未知工具、CIDR 分类）；前端 `next build` 通过。

### r44：已批准范围纳入「测试资产」+ 任务/项目级范围扩张策略 + 移除表单蜜罐模式
- **测试资产同源（对齐 Pojun `add_task_scope` 增长语义）**：`EnsureScopeTargetAsset` 不再因全局已有匹配资产就提前返回，始终为自动/人工批准的 service/url/root_domain/subdomain/ip 范围确保具体代表资产并挂到任务，`task_asset_links.source` 记为 `scope`（已有全局资产直接关联，不重复造行）。`DeclaredTaskAssetSources` 改为 `task/manual/scope`：批准后的新目标自动出现在总览「测试资产」卡并参与覆盖度/收官门禁；`SetTaskAssetSource` 保护 `scope` 不被 agent/system 覆盖；启动回填会把存量 approved 范围关联并升级为 `scope`。
- **范围扩张审批策略任务/项目可配**：新增 `projects.scope_auto_approve` 与 `tasks.scope_auto_approve`（`all/covered/off`，空=继承；继承链：任务 > 项目 > 系统全局）。新增 `server/scope_policy.go` 按任务实时解析；所有范围判定/egress/planner/worker 拦截策略按任务生效。任务创建、任务详情“蜜罐对抗”页可按任务覆盖；项目创建/编辑/同步可按项目设置。
- **表单移除过时蜜罐模式**：任务创建页和项目表单删除“蜜罐对抗模式”下拉，新建任务显式固定命令层 `honeypot_mode=off`（沙箱/墙钟开关仍按项目默认生效）；项目同步不再把项目旧 `honeypot_mode` 下发给任务。任务详情设置页仍保留任务级蜜罐模式编辑。
- **测试**：新增 `TestApprovedScopeTargetAppearsInDeclaredAssets`（pending 不出现、人工/自动批准进入测试资产、agent 不可降级、全局资产复用、重复物化幂等）、`TestScopeAutoApproveOverridePersistence`（任务/项目覆盖写入、继承、清除与非法拒绝）。

### r43：修复已批准范围未进入真实测试范围（#1066 漏测根因）
- **根因**：`service/url` 范围被全部 scope→asset SQL 忽略（覆盖度、未测资产、list_assets、主机统计），批准时又只改 `task_scope.state` 不落资产，planner 看不到缺口、收官无门禁且审批后不唤醒规划者；#1066 批准 10 个端口后 0 资产、0 连接、正常 done。
- **统一范围→资产谓词**：`taskScopeAssetMatchSQL` 加入 `service/url`（精确 URL 或同 host:port 的 service/endpoint，带路径时按 URL 前缀匹配），四处 CTE 全部复用，service 范围进入覆盖度分母、未测清单、scope 过滤与主机列表。
- **批准即物化**：新增 `EnsureScopeTargetAsset`，在 manual/自动批准、人工审批通过时创建/关联目标资产（http/https 走 `UpsertHTTPService`，tcp/ssh 等走 `UpsertOtherService` 并保留 URL；不伪造 IP 开放端口）；启动时幂等回填存量显式 approved 范围（含 #1066 的 10 条 service 范围）。
- **planner 可见与硬门禁**：新增 `ListApprovedScopeGaps`（仅 agent/manual 显式范围，排除 auto 基线范围）；`graph_overview.coverage` 输出 `scope_gap_count/scope_gaps`；`prove_goal` 标记最后一个目标与 `goal_met` 在缺口未清空时拒绝收官；planner 系统提示追加代码级“已批准范围必须实测”硬规则；人工批准范围新增 `scope_approved` 触发事件唤醒 planner。
- **测试**：`db/task_scope_materialize_test.go` 覆盖 pending 不物化、批准物化、覆盖度/未测/list_assets、路径前缀匹配、fact 锚定清缺口、tcp/other 服务、存量回填幂等；`agent/scope_gap_gate_test.go` 覆盖 `graph_overview.scope_gaps` 与 `prove_goal`/`goal_met` 拒收官及清缺口后通过。

### r42：超时终态可继续（按剩余可执行工作判定）+ 终态清理残留 paused
- 新增 `ExplorationStore.HasResumableWork`：存在 open 目标或 open/running 意图才认为有继续执行空间。
- 任务控制 `resume` 支持 `status=timeout`：有可执行工作则走 `admitTask` 复活（重置首跑时间/deadline 与 timeout 收尾标记）；无剩余工作返回明确错误，不假复活。
- 终态写入（`SetStatus` / `SetTerminalStatusGuarded` / Manager 内存同步）清理残留 `paused`/`queued`，避免超时任务显示成“已暂停”。
- 任务列表、项目任务树、任务详情页对 timeout 任务显示“继续”按钮并调用 resume；状态徽标优先显示终态而非残留 paused。

### r41：修复预算豁免未跳过墙钟超时
- `Engine.taskDeadline` 在 `budget_exempt=true` 时返回 0，使 deadline coordinator 不再触发墙钟收尾；`startDeadlineCoordinator` 保持轮询，取消豁免后自动恢复原 deadline。
- 蜜罐预算概览 API 对豁免任务返回 `effective.timeout_seconds=0`、`effective.max_total_tokens=0`，与页面“不限（预算豁免）”和任务详情说明一致。

### r40：删除任务/项目异步清理队列（对齐 Pojun）+ 范围策略 off 严格化与文案澄清
- **删除任务/项目不再同步删大表与磁盘**：新增 `cleanup_jobs` 队列（traffic/llm/files 三类，单通道 worker、失败重试 3 次、重启恢复、进度落库），删除事务只删任务行并入队后立即返回；`GET /api/cleanup/jobs?active=1` 查看活跃作业，`POST /api/cleanup/jobs/{id}/retry` 重试失败作业；删除结果新增 `cleanup_queued/cleanup_jobs_queued`。
- **LLM 记录**：`llm_records` 补 `idx_llm_records_task(task_id)` 索引；删除改为后台按 `task_id` 索引每批 1000 行循环删除，去掉 `COALESCE(task_id,'')` 导致的 13 分区全表扫描。
- **流量/文件**：流量删除移出 PostgreSQL 删除事务，由 cleanup worker 后台执行 `DeleteHostsExact`；任务工作区/转录暂存目录写 `journal.json`，PG 提交后由 files 作业删除，启动时按任务行是否仍在自动恢复或清理暂存目录。
- **范围策略 off 严格化**：`off` 下 worker 不再按同根域/网段自动登记资产，旧 `source=auto` 自动扩张行不再进入 egress allowlist；只有任务输入目标、人工添加/批准范围生效，URL 目标仅放行该 URL 的 host:port，其他端口与其他主机均不放行；planner `add_task_scope` 一律 pending 人工审批。`covered` 保持同 root domain + 显式声明 IP/CIDR 基线内自动；`all` 对所有通过校验的合法申请自动批准。
- 蜜罐对抗页重写范围策略说明：明确区分 off/covered/all、基线（同 root domain / 显式 IP-CIDR）与“合法申请”的校验条件（拒绝裸公共后缀、公共基础设施域名、IPv4 < /16、IPv6 < /32，foreign_hosts 始终人工审批）。

### r39：规划者移除每轮工作区回滚隔离（对齐 Pojun）
- 规划者每轮仍是全新 LLM 会话，但任务工作区 `<data>/tasks/<id>` 跨轮持久复用；不再执行轮前备份、污染回滚、每轮快照提交与 `planner_round_quarantined/committed` 审计。规划者每轮的 bwrap 进程仍在轮末关闭，worker 的按意图沙箱、快照与拦截保持原样；主 Agent 每轮检查点机制不变。
- 消除 `untrusted_output_flagged` 等规则误报规划者自读工具输出时，整轮工作区被回滚并隔离（近期 7 轮规划中 4 轮被隔离，57.1%）的影响。

## [v0.4.48] - 2026-12-24

### r38：修复 pip 目标目录误拦、MCP 熔断（可配置/前端展示）与 kill_work 取消排队意图
- **修复 PyPI 安装 OCR 等普通包被误拦**：`pip-install-untrusted-source` 不再用整段正则把任意 `./` 当安装来源；新增 `honeyguard.matchPipInstallUntrusted` 按 shell 分词解析 pip 参数，跳过 `-t/--target`、`--prefix`、`--cache-dir` 等目标/构建选项值，只拦 VCS/URL/file、`-e`、`-r/-c`、位置参数本地路径/包文件和非官方 PyPI 索引。`pip install --quiet -t ./pylibs ddddocr` 放行，原有不可信来源拦截保持。
- **MCP 远端工具熔断可配置、全进程共享并在前端展示**：`mcphttp` 改为按 MCP 服务名共享熔断状态（worker 缓存、管理端刷新共用同一状态），默认连续 2 次传输失败打开 5 分钟冷却、半开探测失败冷却翻倍（上限 6 倍/24 小时）；能收到 JSON-RPC 响应的业务错误不计入。`mcp_servers` 新增 `breaker_enabled/breaker_threshold/breaker_cooldown_seconds` 持久化；`GET /api/mcp` 返回实时熔断状态（正常/半开/熔断中/已关闭、连续失败次数、累计熔断次数、剩余冷却、最近错误），`POST /api/mcp/{id}/breaker/reset` 支持手动解除；MCP 页面卡片展示状态并每 5 秒刷新，编辑页可配置开关、阈值（1-100）和冷却时间（1-86400 秒）；手动刷新工具先重置熔断再探测。
- **planner `kill_work` 支持取消未领取/已暂停意图**：`open`/`paused` 意图直接以 CAS 标记 `stopped`（不再被 worker 领取）；运行中意图仍由引擎发送 `killed_by_planner` 取消信号；已终态意图返回无需终止提示。

### r37b：范围审批三档语义修正与阅读者外部资产冲突处理
- 修正 `scope_auto_approve` 三档语义：`all`＝所有合法 Agent 申请直接批准（默认，公共基础设施域名/宽网段仍拒绝）；`covered`＝仅基线覆盖自动批准，超基线转 pending；`off`＝Agent 调 `add_task_scope` 一律 pending 待人工审批（worker 自动登记的基线内精确范围不受影响；已 approved 行不降级）。
- 修复与阅读者访问限制的冲突：`AddAgentScopeWithPolicy` 检查 `task_foreign_assets`（阅读者采纳时写入的外部资产负向清单），命中时无论是 all/covered/off 都转 pending 并标注命中 host，不再自动批准；人工手动添加仍直接 approved。
- 移除 UI/注释/文档中“对齐 Pojun”字眼；策略下拉文案改为明确区分 all/covered/off 行为。
- 新增 `scopeForeignConflict` 单测，生产验证任务待补。

### r37：沙箱/egress 与蜜罐模式解耦、范围基线自动扩 + 超基线审批
- 拆开「蜜罐命令对抗（honeypot_mode）」与「运行时沙箱 + egress（sandbox_enabled）」：`tasks.sandbox_enabled` 独立落库（旧任务按 `honeypot_mode != off` 回填）、`projects.honeypot_mode` 独立保存（旧项目按原 `sandbox_enabled` 回填一次、默认 off）；全局总开关只控蜜罐命令层对抗与硬预算，沙箱运行时/egress 由策略中的 `sandbox.runtime_enabled`/`network_egress_allowlist` 与任务开关共同决定，支持「关蜜罐 + 开沙箱」。
- 范围策略：`task_scope` 增加 `state`（approved/pending/rejected），创建/人工声明资产（`task_asset_links.source IN ('task','manual')`）和已批准非 auto 范围构成基线；域名按同 root domain 自动扩，IP/CIDR 只按显式声明的网段覆盖（单 IP 不扩 /24，公司范围不自动扩），公共基础设施域名、裸公共后缀、IPv4 小于 /16、IPv6 小于 /32 的超基线扩张拒绝。
- worker `insert_assets` 发现基线内精确目标自动登记为已批准范围（`AddAutoScopeIfBaseline`），超基线不写范围；planner `add_task_scope` 走审批策略 `all`（默认，合法超基线直接 approved）/`covered`（仅基线覆盖自动批准）/`off`（超基线一律 pending）。pending/rejected 不进入 egress allowlist 与覆盖度分母；任务详情范围卡片显示状态徽标并支持人工批准/拒绝（`POST /api/tasks/{id}/scope/{sid}/approve|reject`）。
- 蜜罐对抗页新增「范围扩张审批策略」下拉（all/covered/off）随策略保存；任务详情蜜罐页、任务创建表单、项目表单的沙箱开关独立于蜜罐模式下拉；项目同步按解耦后的三项分别下发到已有任务，请求省略沙箱/墙钟字段时保留原项目值不静默覆盖。
- 保留现有双 DNS 解析、默认端口推导（http→80/https→443）与 egress 30 秒刷新机制；新增 `db/task_scope_policy_test.go` 覆盖基线域名/网段判定、审批状态与非法范围拒绝。构建部署 `v0.4.48-r37`，生产迁移与范围审批/策略/UI 冒烟通过。

### r36：移除命令文本范围硬边界，沙箱与 egress 左右并排
- 按产品决定移除 guard 层的「范围硬边界」：`checkForeignScope`、命令文本/工具入参 host 抽取、`scope_violations`/`scope_blocked`/`scope_paused` 自动暂停与 `BuiltinRules` 内置条目全部下线；规划者仅保留跳过 DB 规则/判官（`SetBypassIntercept`），蜜罐命令硬拦截 `applyHoneypot` 保留。网络层 egress 代理成为唯一出口边界，按真实连接目标 host:port 校验 allowlist 并记 `egress_blocked`。
- 保留宿主侧 `WebFetch` 窄目标校验（不经过 bwrap/egress）：公网 http(s):80/443 详情页走原有 `web_research` 情报通道并记审计，其余目标在蜜罐任务/复测启用时按任务 allowlist 校验防 SSRF；拦截仅记普通 block，不写 `scope_violations`、不暂停任务。
- 修复 `EgressPolicyForTask` 不再依赖 `scope_enforce` 开关，蜜罐任务在沙箱 + egress 开启时直接使用创建时锁定的 `lockedHoneypotScope`（fail-closed）；任务目标拆解器对蜜罐任务继续禁用 `add_task_scope`，不再读取 `scope_enforce`。
- 蜜罐对抗页移除范围硬边界配置/开关/任务表 badge，运行时隔离沙箱（左）与 egress 出站强制代理（右）改为左右并排；任务创建、项目表单、任务详情蜜罐页同步移除范围硬边界控件（API/DB 字段保留兼容，不再生效）。

### r35：过滤未指定地址误判，修复 shell `::` 触发范围误拦
- `guard/foreign_scope.go` 的 host 归一化/端点解析过滤未指定 IP（`::`、`0.0.0.0`、`[::]`）：shell 命令、heredoc 文档里的 `::` 分隔符不再被当作 IPv6 目标 host，避免被 `scope_blocked` 误拦并累计越界次数触发自动暂停；真实 IPv6 回环 `::1` 与普通目标 host 仍照常校验。
- 新增 `TestEndpointsInTextIgnoresUnspecifiedAddresses` 与 `NormalizeHost` 未指定地址用例，覆盖 `echo "tag :: ..."`、heredoc 脚本、`http://0.0.0.0`、`http://[::]` 等误伤场景。

### r32：egress 工具白名单对齐 Pojun、违规计数分离与白名单分页编辑
- egress 外网白名单默认补齐包源：`pypi.org`、`files.pythonhosted.org`、`registry.npmjs.org`、`proxy.golang.org`、`deb.debian.org`、`security.debian.org`，并补 `www.cisa.gov`、`api.osv.dev`、`epss.empiricalsecurity.com`；保留原有 GitHub / NVD / CVE / Exploit-DB。已保存策略若仍是 r31 旧默认值，加载/保存时自动升级；用户自定义列表不被覆盖。
- 对齐 Pojun：egress 代理拒绝只写入 `honeypot_events`（`egress_blocked`），不再写入任务 `scope_violations`，也不触达上限自动暂停；目标范围越界仍由 guard `scopeBlockedHook` 写入 `scope_violations` 并按 `max_violations` 暂停。保留任务开始/工具调用时当前环境 DNS + 公网 DNS 双解析并把 IP 纳入允许请求范围的机制。
- 恢复任务（单任务 resume / 批量 resume / force_start）时清理旧的 `budget_exhausted_reason` 并同步内存快照，避免恢复后 DTO/规划者仍看到旧的“已遏制/违规达上限”原因。
- 修复 Bash 命令里 HTTP 头参数（如 `-H 'X-Forwarded-For: 127.0.0.1'`、`-H 'X-Real-IP: 127.0.0.1'`）被范围提取器误当作目标 host，进而触发 `scope_blocked` 并消耗越界次数的问题；真实 URL/裸 IP 目标仍照常校验。
- `/api/storage/stats` 增加 15 分钟内存缓存 + 启动 20 秒后后台预热（每 10 分钟刷新），并在手动清理后失效缓存；修复递归遍历 40GB+ data 目录导致接口耗时 20-100 秒的问题。
- 蜜罐对抗页「egress 外网白名单」改为每页 5 行、一行一条的分页列表；点击任意行或「批量编辑」在右侧 Sheet 大文本框中批量查看修改。

### r30：补充任务级与任务行的预算豁免按钮
- 蜜罐对抗页任务表每行操作区新增「豁免 / 取消豁免」快捷按钮，直接调用 `POST /api/honeypot/tasks/{id}/budget` 切换 `budget_exempt`，无需打开设置预算弹窗。
- 任务详情「蜜罐对抗」页的预算豁免由开关草稿改为立即生效按钮：显示「已豁免 / 未豁免」状态与「豁免预算 / 取消预算豁免」按钮，点击即落库并刷新任务；豁免时墙钟与 Token 输入框禁用，保存其他设置不会覆盖豁免状态。
- 构建部署 `v0.4.48-r30`。

### r29：项目同步下发蜜罐对抗开关到任务
- 修复「编辑项目 → 同步」只更新项目行、不更新已有任务蜜罐对抗配置的问题：`projectsSync` 新增 `syncProjectHoneypotToTasks`，保存同步时把项目的沙箱/墙钟/范围硬边界开关下发到项目下所有未删除任务，并同步更新 Manager 内存快照；响应新增 `honeypot_synced` 统计，前端 toast 显示同步数量。
  - 沙箱关 → 任务 `honeypot_mode=off`；沙箱开 → 原 `off/空` 恢复 `standard`，已有 `strict` 保留；
  - 墙钟关 → 任务 `timeout_seconds=0`；墙钟开 → 保留已有自定义秒数，原 `0` 任务补全局默认墙钟预算；
  - 范围硬边界按项目 `scope_enforce` 覆盖写入任务。
- 项目表单三处说明文案改为「保存/同步时下发到已有任务，同步后任务仍可在『蜜罐对抗』页单独覆盖」。
- 构建部署 `v0.4.48-r29`，在生产临时项目上验证同步下发、关闭回收与任务详情读回一致。

### r28：约束去重同步、任务详情「蜜罐对抗」设置页
- **修复项目/模板约束同步叠加重复**：`task_constraints` 新增唯一索引 `(exploration_id, kind, text)` 并在启动迁移中按 `human > project > template > goals > system` 优先级去重历史重复行；`AddConstraint` 对同任务同文约束改为幂等（重复添加返回已有行 id）；`ReplaceTaskTemplateConstraints`/`CopyProjectConstraintsToTask`/`InsertTaskConstraints` 统一走 `ON CONFLICT DO NOTHING`；`ReplaceProjectConstraints` 同步时先清理任务中旧 project 副本与同文的 template 副本再写入新约束；`projectsSync` 在本次约束有变更时不再于之后重写模板约束（避免把旧模板约束重新叠回），并 trim/lower 比较约束变化避免误判。
- **任务详情新增「蜜罐对抗」设置页**：任务详情 tab 增加 `honeypot`，页面展示当前任务模式（关闭/标准/严格）、范围硬边界、预算豁免开关、墙钟硬上限（分钟）、总 Token 上限（M，按输入 + 输出当前已用提示），支持查看全局策略参考并在任务级覆盖/跟随全局默认；调用 `GET /api/honeypot/policy` 与 `POST /api/honeypot/tasks/{id}/budget`，保存后刷新任务数据；对全局总开关/墙钟关闭和 `budget_exhausted_reason` 给出明确提示。
- 数据库迁移 SQL 已在生产事务回滚中验证可执行；`guard` 与 `server` 相关单测通过。

### r27：移除 Compress 冗余专用白名单
- 恢复拦截范围门控后，`Compress` 不在 `intercept_enabled_tools` 默认清单中，也不出现在系统工具/自定义工具勾选列表里，本身就不会进入规则匹配与判官；删除 `guard` 中为它单独保留的 `internalBypassTools` 前置直通逻辑，统一由拦截范围门控处理。
- 单测改为 `TestCompressOutsideScopeBypassesRulesAndJudge`：验证 Compress 即使入参摘要命中 `tool_input`/`tool_name` 规则且存在外部资产范围与判官，也因不在拦截范围内而直接放行、不送判官。

### r26：恢复「拦截范围」门控（仅勾选工具进入拦截模块与判官）
- 恢复 Pojun 的拦截范围实现：`guard.applyIntercept` 在 `checkForeignScope` 与 `scopeOnly` 之后先判 `interceptor.IsToolEnabled(ev.ToolName)`，不在 `intercept_enabled_tools` 范围内的工具不跑规则表、不送模型兜底判官，直接放行；范围内工具仍执行「规则匹配（tool_input / tool_name）→ 未命中送判官 → ask 交裁/人工」。
- 删除 V5-B 的白名单外判官分支（`judgeOutsideWhitelist`、判官结论缓存及对应测试）；`intercept_judge_all_tools` 配置键仅保留 API 读写兼容，不再被 guard 使用。独立的外部资产范围白名单（V9-SCOPE）与蜜罐硬拦截不在此门控内，照常生效。
- 恢复页面文案：拦截范围弹窗改为「只有启用拦截的工具才会进入规则匹配；其余工具直接放行」，未启用任何工具提示改为「拦截规则与模型兜底均不会生效」，页头补充仅拦截范围内工具进入该流程。
- 更新 `guard` 单测：覆盖范围内工具命中 `tool_input`/`tool_name` 规则、范围外工具即使命中规则且有判官也不拦截不送判、范围内无规则命中送判官、ask 交裁与 Compress 完全白名单；`go test ./guard` 通过。

### r25：Compress 完全白名单
- `Compress`（noa 上下文压缩注入的内部文本工具，仅重写对话归档摘要，不执行命令、不读写业务文件、不访问目标或网络）改为完全白名单：guard 在 `preToolUse` 最前面直接放行，绕过外部资产范围检查、全部拦截规则（含 `tool_name`）、判官兜底与蜜罐硬拦截，仅保留审计记录。
- 更新 `guard` 单测 `TestCompressIsFullyWhitelisted`，覆盖 `tool_input` 规则、`tool_name` 规则、外部资产范围与判官同时存在时均不拦截且不调用判官。

### r24：创建任务/项目的沙箱与墙钟开关、模板目标回填、Compress 误拦修复
- **创建任务/项目新增「沙箱」「墙钟」开关**：默认都打开；打开后跟随蜜罐对抗全局参数——沙箱按策略的运行时/粒度/销毁/出站白名单执行，墙钟未填写自定义分钟时跟随全局墙钟预算；关闭时任务分别落 `honeypot_mode=off` / `timeout_seconds=0`。任务表单选项目时继承项目默认值，项目表单（新建/编辑）默认双开，项目批量下发与项目同步新增任务继承项目开关；`projects` 新增 `sandbox_enabled`、`wall_clock_enabled` 列（默认 true，不级联已有任务）。项目批量下发的自定义墙钟输入统一改为分钟。
- **模板新建任务目标回填**：修复任务页 `applyTaskTemplate` 未写入 `planner_goal` 与 `goals` 的问题，套用模板后目标全文与目标条目数（goal 节点）正确随创建请求提交。
- **Compress 误拦修复**：`Compress` 是 noa 上下文压缩注入的内部文本工具（不在平台工具表，因此不在「拦截范围」列表中）；此前 guard 对非记录工具仍扫整段入参，摘要正文提到 `/delete/` 等路径即被内置删除规则拦截。现将其归入内部文本工具，仅跑 `tool_name` 规则、不扫 `tool_input` 正文；同步修正拦截范围弹窗中与实现不符的文案（规则表对所有工具生效，拦截范围只控制未命中规则后的模型兜底）。
- 部署验证（生产 `10.x.x.x:8801`，`v0.4.48-r24`）：health 返回 r24；API 验证双开 `standard/86400`、关沙箱 `off/86400`、关墙钟 `standard/0`、自定义 1800s、旧 API 兼容均符合预期；浏览器验证新建任务弹窗两开关默认打开、项目弹窗两开关默认打开、套用模板后目标全文 129 字与 4 条目标完整回填；临时验证任务/项目已清理。

### r23：项目/任务列表统一生命周期排序与「已遏制」状态展示
- 新增前端共享排序模块 `web/src/lib/task-order.ts`：任务统一按「运行中 → 已遏制 → 已暂停 → 排队 / 待发车 → 失败 / 超时 → 完成」展示，同档按任务 ID 倒序；`created/待启动` 归入排队/待发车档。
- 项目与任务页：项目行按 `deriveProjectState` 的派生状态同序排列（新增项目级「已遏制」「失败 / 超时」派生状态），项目内任务按统一顺序排列；任务状态标签展示「已遏制」并使用红色样式。
- 任务列表页：默认排序切换为统一生命周期顺序（新增 `artex_task_list_sort_v2` 避免旧默认 id 排序缓存覆盖），状态筛选新增「已遏制」，并将预算耗尽暂停任务从「已暂停」筛选中拆出；任务详情、项目详情、首页任务状态徽标统一识别已遏制。
- `server/dto.go` 的 `TaskDTO` 增加 `contained` 字段（`paused && budget_exhausted_reason != ""`），后端与前端兜底逻辑保持一致。
- 部署验证（生产 `10.x.x.x:8801`，`v0.4.48-r23`）：health 返回 r23；`/api/tasks` 正常返回 426 条任务；构建产物已嵌入二进制并重启生产容器。

### r22：生产沙箱运行时修复、硬预算自动遏制/豁免、任务检索与排序
- **生产沙箱运行时不可用修复**：原因是生产镜像缺少 `bubblewrap`，且 Docker 容器默认缺少创建 mount/user/network namespace 的权限。生产镜像 r22 内置 `bubblewrap`；`docker-compose.hs.yml` 的 `artex-host` 增加 `cap_add: [SYS_ADMIN, NET_ADMIN]`、`security_opt: [apparmor=unconfined, seccomp=unconfined]`；`SandboxRuntimeStatus()` 由仅检查 `bwrap` 路径改为真实执行最小 bwrap 沙箱探针，并把失败原因展示在蜜罐页「运行时不可用」徽标下方。
- **硬预算对所有未豁免任务生效并自动暂停（已遏制）**：`startHoneypotBudgetWatchdog` 不再限定 `honeypot_mode != off`，每 5s 检查运行中任务的「任务级上限优先、否则全局默认」总 Token；超限时按正常暂停链路真正暂停任务（`Engine.Pause` + `paused=true`）、写入 `budget_exhausted_reason`、记 `budget_paused` 事件并记录终态原因 `AbortPausedByBudget`，不再只是 add_intent 拦截/中断。蜜罐页对 `paused && budget_exhausted_reason` 的任务展示状态「已遏制」，新增状态筛选「已遏制」/「只硬预算耗尽」联动；`summary.paused` 与 `summary.contained` 分开口径。
- **预算豁免**：`tasks` 新增 `budget_exempt` 列；批量/单任务 `apply_budget` 支持 `budget_exempt`；设置预算弹窗新增「豁免预算 / 取消预算豁免」按钮（立即生效，豁免任务跳过自动暂停，列表显示「预算豁免」徽标、Token/墙钟显示不限；豁免不自动恢复已暂停任务）。`TaskBudgetCheck` 对豁免任务直接返回未耗尽。
- **任务检索与默认排序**：蜜罐页搜索支持 `#90` 形式直接按任务 ID 精确筛选（`#` 后全数字只返回该任务），普通子串搜索保留；任务列表默认排序为「运行中 → 已遏制 → 已暂停 → 排队/待发车 → 失败/超时 → 完成」，同档 ID 倒序，避免运行中/超预算任务被大量排队任务淹没。
- 验证（生产 `10.x.x.x:8801`，`v0.4.48-r22`）：容器内 `bwrap` 沙箱探针通过、`sandbox_runtime.available=true`；`#83/#90/#106` 三个超 1.2B 全局默认 Token 上限的历史运行任务在启动后 1-2s 内自动暂停并标记「已遏制」（`budget_exhausted_reason` 已写入、`budget_paused` 事件已记录）；`q=#90` 精确返回 1 条，`status=contained&exhausted=1` 返回 3 条，默认首页前三为运行中任务、随后为 3 条已遏制任务；`#1054` 上验证 `budget_exempt=true/false` 往返成功并恢复原状。

### r21：修复项目批量发车待发车任务未执行即 done
- 根因：`applyTaskControlWithCause` 的 `resume` 分支在准入前无条件调用 `Engine.Run` 预热 session。对从未运行过的待发车任务（`first_run_at IS NULL` 且无目标节点），`Engine.Run` 会立刻启动 plannerLoop，此时图里没有 open 目标与活动意图，goalless 分支在 debounce（800ms）后把它 CAS 成 `done`，抢在 `admitTaskWhen` 的 bootstrap 第 0 轮目标拆解之前完成终局，导致项目「项目发车」批量 resume 时 `#1079` 类型任务 1 秒内空跑 done、0 意图/0 沙箱/0 请求。
- 修复：新增 `Server.prepareResumeAdmission`，先按 `resumeAdmissionMode` 判定模式——只有已在跑过/已有目标图的 `resume` 任务才在准入前 `Engine.Run` 预热会话；`bootstrap`（待发车首次运行）任务跳过预热，交给准入后的 `startAdmittedTask` 先拆解目标再启动引擎；单任务 resume 与批量/项目发车共用同一路径。
- 回归测试：`server/task_admission_test.go` 新增 `TestPrepareResumeAdmissionBootstrapsWithoutStartingEmptyEngine`（待发车 resume 不提前启动引擎且保持 running；已有目标的暂停任务仍按 resume 预热引擎）。
- 部署与清理（2026-12-23）：测试机 `192.0.2.28:8801` 与生产 `10.x.x.x:8801` 已切 `v0.4.48-r21`（health 一致）；测试机 `#1083/#1084` 批量 resume 实测通过后已暂停删除。清理测试机旧二进制/单测二进制/旧源码包约 1.9GB（`/root/artex-test` 2.1G→230M）；生产清理旧 `rongsec/artex-a:v0.4.31..v0.4.47`、`v0.4.48-r12b` 镜像与 7.6GB Docker build cache、旧构建目录/二进制/临时导出 SQL 约 4GB（根分区 42G→46G 可用，`latest` 指向 r21）。

### r20：蜜罐页单位调整、目标/约束实时同步与蜜罐指纹提示
- 蜜罐页单位：默认策略与任务预算弹窗的墙钟上限改为「分钟」（后端仍存秒、提交时 ×60），总 Token 上限改为「M（百万 Token）」（后端仍存 token、提交时 ×1,000,000）；任务表格继续按分钟/M 展示。
- **目标与约束实时同步**：新增 `Engine.BroadcastTaskPolicySync` + 单条最新快照队列 `syncBox`；运行中 worker 在下一次**非写回/控制类工具**调用前收到最新「目标节点 + 总目标 + 操作约束」快照（`agent.TaskPolicySyncMessage`）；`record_fact`/`report_finding` 等写回工具不被中断。
- 任务侧：`/api/tasks/{id}/goals` 增删改、`/api/tasks/{id}/constraints` 增删改、主 Agent `set_goals` / `set_constraints` 均唤醒 planner（约束变更新增 `policy_sync` 触发事件）并实时广播运行中 worker；项目同步 `projectsSync` 不再跳过已开跑任务：按项目 `planner_goal`/`goals` 增量对齐目标节点（保留 human 目标与已达成状态）并更新任务总目标，约束变更时对项目下非终态任务逐一实时同步；`PUT /api/projects/{id}/constraints` 同样触发实时同步。
- **Pojun 对等蜜罐指纹提示**：新增 `agent/honeypot_guidance.go`，在蜜罐总开关开启且任务处于蜜罐模式时向 planner/worker/mainagent/复测会话注入「蜜罐指纹识别与反制防御」固定提示尾巴（含过于顺利/banner 矛盾/模板化响应/服务组合异常/诱饵文件/命令无副作用等指纹与目标递回物处理铁律）；总开关关闭或普通任务不注入。
- 完整验收见 `docs/honeypot-acceptance-test-r20.md`（真实普通任务 `#1080` 与蜜罐任务 `#1082`，含对照实验与发现的 `#1079` 项目批量发车缺陷记录）。

### r19：蜜罐硬预算收敛为“总任务时间 + 总 Token”，并调整策略区上下顺序
- 蜜罐页「墙钟策略」上移到「全局默认策略」之前；「全局默认策略」只保留「默认硬预算 → 总 Token 上限（输入+输出）」。
- 硬预算只限制总任务时间和总 Token：移除默认策略与任务级预算/表中的最大意图数、最大目标请求数、无进展超时及无效的告警阈值/禁新意图百分比；`db.TaskBudgetCheck` 只检查总 Token 与已持久化的暂停原因（墙钟仍由 deadline 协调器负责），意图数、目标请求、无进展时间仅作为展示统计，不再暂停任务。旧 DB 列保留兼容但不再强制。
- Token 上限复用现有任务总计口径（与任务列表/会话「任务总计」同源的 `activity kind='result'` 汇总）：`总 Token = input_tokens + output_tokens`；规范化的 `input_tokens` 已包含 cache_read/cache_write，修正了原先 `input + cache_read` 重复计缓存的问题。
- 字段与 API 收敛：`max_total_tokens` 取代任务预算中的 `max_input_tokens`（DB 仍写旧列 `max_input_tokens` 保持兼容，旧 policy JSON 的 `budget.max_input_tokens` 自动迁移）；`HoneypotPolicy` 移除无实际行为的 `budget_warn_pct` / `budget_block_intent_pct`。单测覆盖旧 JSON 迁移与新字段持久化。

### r18：蜜罐页移除默认预设并把墙钟硬上限拆为独立开关
- 蜜罐对抗页「全局默认策略」：移除重复的“蜜罐对抗总开关”和“默认预设（标准/严格）”下拉；后端 `HoneypotPolicy` 同步移除无实际行为的 `mode` 字段（旧持久化 JSON 中的 `mode` 自动忽略，不影响读取）。
- 新增独立「墙钟策略」开关 `wall_clock_enabled`（默认开启，旧策略 JSON 缺少该字段时保持开启）：关闭时新任务不自动写入默认墙钟超时，`taskDeadline` / deadline 协调器对蜜罐任务停用墙钟硬超时，蜜罐任务列表的生效预算显示为不限时；普通任务自带 `timeout_seconds` 不受影响。墙钟上限（秒）输入移入该策略区，关闭时禁用编辑但保留数值。
- 单测 `server/honeypot_policy_test.go` 覆盖默认值、旧 JSON 兼容和显式关闭后的持久化往返。
- 顺手修复终态沙箱 sweeper 对已归档只读快照 symlink 工作区（目录内是逐文件快照链接）反复生成空快照、每 30s 刷 `sandbox_destroyed` 审计事件的问题：新增 `agent.WorkspaceUsesSnapshotLinks`，检测到工作区只剩指向 `audit/sandbox` 的链接时直接跳过；根 symlink / 空目录同样跳过。

### r17：规划者/主 Agent 每轮一次性工作区 + 可信检查点与污染回滚
- 沙箱启用的任务中，`agent/planner.go` / `agent/mainagent.go` 每轮调用前由 `agent/round_workspace.go` 的 `beginPlannerRound` 备份当前可信工作区（排除 worker 的 `i<intent>` 目录与 `.sandbox-ca.pem`）并写崩溃恢复 marker；轮末 `finishPlannerRound` 先把本轮工作区快照到 `audit/sandbox/task-<id>/<ts>/`（manifest 带 `purpose=planner|mainagent`、`tainted`、`taint_reasons`、`promoted`），再决定提交或回滚。
- 污染信号：`untrusted_output_flagged`（服务端 UntrustedOutputFlagHook）、`scope_blocked`（范围拦截 hook）、`honeypot_guard_blocked`（蜜罐硬规则 hook）统一调用 `agent.MarkRoundTaint(ctx, ...)`；本轮命中任一信号则 `planner_round_quarantined`：污染快照隔离留存、任务工作区从轮前备份回滚到上一可信检查点；干净轮次 `planner_round_committed` 提交为新检查点。崩溃残留 marker 由下一轮 `beginPlannerRound` 或任务终态 sweeper 的 `RecoverPlannerRounds` 自动回滚（`planner_round_recovered`）。
- worker/retest/沙箱关闭的普通任务行为不变；规划者/主 Agent 路径、绝对/相对 CWD 路径与现有工具完全兼容（仍在 `data/tasks/<taskID>` 执行，备份/回滚只处理规划侧文件，worker 目录不动）。
- 单测 `agent/round_workspace_test.go` 覆盖干净提交、污染回滚、worker 目录排除、崩溃恢复与 mainagent 分支。

### r16：移除一次性凭据开关、WebFetch 情报通道、复测会话可销毁与总览范围卡片
- **移除 `require_one_time_credential`**：删除后端 `HoneypotSandboxConfig` 字段与默认值、前端类型与蜜罐页开关（原设计无后端实现，不再保留）；测试机 policy 同步清理该字段。
- **WebFetch 情报通道（搜索→看详情）**：`guard/honeypot.go` 新增 `SetWebResearchGate` / `SetWebResearchHook` 与 `publicResearchHost` 校验；`guard/foreign_scope.go` 在任务范围校验前对 `WebFetch` 放行公网 http(s):80/443（拒绝私网/回环/link-local/元数据/CGNAT/非 80/443 端口/非 http(s)，DNS 失败 fail-closed 回落目标 allowlist）。服务端 `wireHoneypotGuard` 用与蜜罐硬约束相同的总开关+任务模式门控接线，命中记 `honeypot_events(kind=web_research_request)`。`web_search`/`search_vulns` 仍在宿主侧直接豁免；Bash/脚本出网仍走 egress 白名单。单测 `guard/web_research_test.go` PASS。
- **漏洞复测会话可销毁**：`agent/sandbox.go` 新增 `finishRetestSandbox`，`agent/chat.go` 每轮复测结束先关闭 bwrap/egress，再将会话工作区快照到 `audit/sandbox/task-<id>/<ts>/files` + manifest，随后删除 `data/sessions/conv-<id>`，审计记 `sandbox_destroyed`（含 purpose=retest/finding_id/conversation_id）；下一轮需要时重建空白会话目录。测试机实测会话 #36 追加一轮后目录被删除、快照生成、事件 id87 `sandbox_destroyed` 落库。规划者/主 Agent 仍为每轮 bwrap 进程销毁 + 任务目录按任务终态 sweeper 快照/销毁（任务级持久化是规划上下文需要）。
- **任务总览页显示「允许请求范围」**：`assets-tab.tsx` 导出 `EgressScopeCard`，`overview-tab.tsx` 新增 `TaskEgressScopeCard`（10s 静默轮询 `taskEgressScope`）并挂在「测试资产」卡片之后，打开任务切「总览」即可看到 DNS 双解析白名单。前端已重建并嵌入 `v0.4.48-r16`，测试机已部署验证。
- 测试机 `v0.4.48-r16`：蜜罐页无“一次性目标凭据”字段；任务 #1055 总览 tab 可见“允许请求范围（DNS 双解析）”。

### r15：漏洞复测沙箱化、内容不可信硬约束与快照悬空链接清理
- **漏洞复测会话运行时沙箱 + egress**：`agent/chat.go` 在 `agentKey=retester` 时不再直接在宿主工作区执行工具：通过 `RetestSandboxConfig` / `RetestEgressPolicy` 服务端 hook 为每个复测会话套与 worker 同一套 bubblewrap 运行时隔离（只读根、独立命名空间、仅 `sessions/conv-<id>` 可写），并启用空 netns + egress 白名单代理（fail-closed）。`server/conversations.go` 在启动 retester 前从 `findings.task_id` 注入 `taskID/findingID` 与原任务上下文（guard 范围 allowlist、审计、任务关联）；原任务已删除或无任务级范围时自动回退 `findings.asset_ids` 构建 allowlist；egress 审计事件带 `purpose=retest/finding_id/conversation_id`。`agent/egress.go` 新增 `StartEgressProxyWithPolicy`/`SetAuditMeta` 支持复测专用刷新策略与审计元数据。
- **egress 从“仅 worker 意图”扩展到规划/总控会话**：`agent/sandbox.go` 的 `newRunSandbox` 对 `intentID=0` 的 planner/mainagent 沙箱也执行 `EgressPolicyForTask`（仍受总开关与蜜罐任务模式门控）；worker 意图、planner、mainagent、retester 的 sandbox 子进程全部处于独立 netns + allowlist 代理下。
- **内容不可信从软约束升级为分层硬约束（Pojun P2-5 对等）**：
  1. 模型层：新增 `agent/untrusted.go`，所有非平台回执类工具输出统一包裹为 `<UNTRUSTED_TOOL_OUTPUT tool="...">…</UNTRUSTED_TOOL_OUTPUT>`，转义伪边界标签、保留原文作证据；命中提示注入话术时追加安全标记并通过 `UntrustedOutputFlagHook` 写入 `honeypot_events(kind=untrusted_output_flagged)`；所有 Agent 系统提示追加 `untrustedOutputGuidance`。
  2. 执行层：引入 `honeyguard/`（从 Pojun 移植的静态规则）并接入 `guard/honeypot.go`：命中 `curl|bash`、进程替换执行、pickle/joblib 反序列化、不可信源装包、隔离目录(`untrusted/`)内文件执行/安装等直接 deny，回调写 `honeypot_events(kind=honeypot_guard_blocked)`；受蜜罐总开关 gate 控制，复测会话通过 `guard.WithHoneypotGuard(ctx)` 强制启用且 `taskScopeResolver.ScopeEnforced` 对复测强制范围 allowlist（即使原任务 honeypot_mode=off）。
  3. 网络/运行时层沿用 scope allowlist + egress 代理 + bubblewrap 沙箱兜底。
- **快照清理不再留下悬空 symlink**：`server/storage.go` 新增 `cleanupDanglingSandboxSymlinks`，按任务快照清理后只移除指向 `data/audit/sandbox/task-<id>/...` 且目标已不存在的入口 symlink，外部/用户 symlink 不触碰。
- **测试机验证（r15，`v0.4.48-r15`）**：Linux 单测（agent/guard/server）全 PASS，含 `TestRetestSandboxActiveWithEgress`（bwrap + egress socket + 审计事件）与 `TestCleanupDanglingSandboxSymlinks`。实跑漏洞复测（finding #2430 / 原任务 #1055（off 模式）/ 会话 #36）：`honeypot_events` 出现 `egress_enforced`(purpose=retest, finding_id=2430, conversation_id=36)、`sandbox_created`(runtime=bwrap, granularity=session, workdir=data/sessions/conv-36)、`egress_request` 放行授权目标 `140.207.94.171:443`，复测正常完成 `status=completed, verdict=reproduced`。测试机临时删除 `finding_retester_seed_v1` 重新 seed 出缺失的 `retester` agent（仅测试机数据修正）。
- 详见 `docs/honeypot-acceptance-test-r15.md`。

### r14：蜜罐开/关落盘路径统一与只读快照回溯加固
- **落盘统一**：任务终态 sweeper 不再 `RemoveAll(data/tasks/<id>)`，改为先归档任务快照，再由 `agent.ReplaceTaskWorkspaceWithSnapshotLinks` 把 `data/tasks/<id>/...` 下每个普通文件替换为指向 `data/audit/sandbox/task-<id>/<ts>/files/...` 的相对只读符号链接，并保留/补齐 `i<intent>` 历史链接（非快照区的外部符号链接和 socket 被清除）。蜜罐不开时同路径仍是真实文件；蜜罐开启（意图/任务粒度）时同路径变成指向 0400 隔离快照的只读链接，agent 历史回溯、工作区浏览与漏洞复测读取路径完全一致，不再需要两套路径。
- **历史快照删除与重跑隔离**：`ReplaceTaskWorkspaceWithSnapshotLinks` 只保留解析后落在 `data/audit/sandbox` 内的链接；任务快照仍跳过 symlink 不重复抄录；重跑同一意图由 `ensureRunDir` 预先移除链接建新目录。系统提示同步更新为“终态后原路径仍有效直至任务/快照被删除”。
- **工作区 API 只读加固**：`server/workspace.go` 的路径解析改为解析符号链接后校验仍在工作区根内；目录列表改用 `os.Stat` 跟随链接以把历史快照入口显示为可进入目录；写/建目录/上传/删除若解析到 `audit/sandbox`（包括经 `tasks/<id>/i<n>` 链接间接进入）一律 403「沙箱快照为只读审计区」。
- **测试机验证（r14，`v0.4.48-r14`）**：对照 #1072（standard，意图粒度）/#1073（off）/ #1074（standard 写入 `proof.txt`）：off 任务 `data/tasks/1073/i21784/` 是真实文件（body.html/headers.txt 0644，无 audit 快照）；standard #1074 终态后 `data/tasks/1074/i21789 -> ../../audit/sandbox/task-1074/intent-21789/20261222-235742.644/files`，`/api/workspace/list` 正常列出 `proof.txt`，`/api/workspace/read` 返回 `sandbox-proof\n`，快照文件权限 `400`/14B/SHA-256 记录在 manifest；对 `tasks/1074/i21789/proof.txt` 及 `audit/sandbox/...` 的写请求均返回 403。Linux 单测 `TestReplaceTaskWorkspaceWithSnapshotLinks` PASS；临时任务/项目已清理（测试机 9 项目/436 任务）。
- 详见验收文档 `docs/honeypot-acceptance-test-r14.md`（覆盖 r5–r14 变更点、对照实验与浏览器验收）。

### r13：蜜罐总开关、egress 双 DNS 白名单、快照生命周期与页面性能
- **蜜罐对抗总开关**：新增全局 `policy.enabled`（新库默认 `false`）；关闭时 `SandboxConfigForTask`/`EgressPolicyForTask` 返回 disabled，沙箱 sweeper、硬预算/越界 watchdog、planner `add_intent` 硬预算拦截、任务范围硬边界 (`ScopeEnforced`)、蜜罐任务墙钟 deadline 全部停用；总开关关闭时新建任务也不自动填墙钟超时。蜜罐页顶部提供开启/关闭卡片，overview 返回 `master_enabled` 且关闭时所有基线项显示未启用。测试机实测总开关关闭新建 `standard` 任务 #1070：无 bwrap/无 sandbox 事件/无 egress/无 honeypot 事件，工作区保留为普通目录且任务正常完成。
- **egress 外网白名单 + 双 DNS 解析**：
  - 策略新增 `network_egress_extra_allowlist`，默认包含 github（github.com/www/api/gist/raw/codeload/objects/gist.githubusercontent）、NVD、CVE、Exploit-DB；支持 host、host:port、URL、`*.domain`、IP 字面量；蜜罐页 egress 开关下可编辑。
  - 新增 `db.asset_network_resolutions`（任务/资产/host/port/ip/source/resolver/resolved_at，唯一约束，不新建 IP 资产）与 `GET /api/tasks/{id}/egress-scope`；资产入库（创建/手动添加/关联）和任务启动（排队/恢复/强启）时后台用当前环境 DNS + 公网 DNS（默认 223.5.5.5/119.29.29.29/1.1.1.1/8.8.8.8，`ARTEX_PUBLIC_DNS` 可覆盖）双解析并落库；解析结果只进入“允许请求范围”，不产生额外测试资产，避免同一域名因多 IP 重复测试。
  - egress 代理每 30s 刷新 allowlist；`finalizeAllowedScope` 合并历史记录 + 新鲜双 DNS，把每个解析 IP 绑定到对应 host 的端口限制（如 `www.sino.com:8801` 只允许各解析 IP 的 8801）；外网白名单同样解析并绑定端口。修复无 scheme 的 `host:port` 目标被误归类为 subdomain 的问题，现归类为 `https/http://host:port` service。
  - 任务详情「测试资产」tab 新增「允许请求范围（DNS 双解析）」只读模块（资产、host:port、当前环境 DNS IP、公网 DNS IP、最近解析、总开关/egress 状态、公网 DNS 与外网白名单），10s 静默刷新。
  - 测试机实测 #1071（标准蜜罐任务，目标 `http://192.0.2.28:8080`）：`egress_enforced`；目标请求放行（HTTP 200）；`github.com:443` 命中默认白名单并记 `egress_request`（测试机直连 GitHub 443 超时属于环境外网限制，宿主直接 curl 也超时，非代理拒绝）；`example.com` 在工具守卫层被 `scope_blocked` 拦下（egress 代理网络层 403 另有 Linux 单测 `TestEgressProxyAllowBlock` 验证：允许 host:port 200、未允许 host 403、未允许端口 403）。
- **历史快照访问适配与生命周期评估**：worker 每个意图 run 独立 bwrap（一个意图一次 run 内多轮 LLM/工具共享同一容器；重派/重跑该意图会新建空沙箱）；意图结束先快照（目录 0700、文件 0400 去写/执行位、manifest quarantine）再销毁 runDir，并把 `tasks/<task>/i<intent>` 替换为指向最新快照 `files` 的相对 symlink；`newRunSandbox` 只读绑定 taskDir 与 `audit/sandbox/task-<id>`，planner/worker 可沿 symlink 只读回溯历史；`ensureRunDir` 写入前检测并移除 symlink，避免重跑跟随到快照；旧版本“目录已删、快照还在”的意图由 `linkExistingSnapshots` 自动补链；系统提示更新为终态清理后直接读 audit 路径；`SnapshotSandbox` 跳过 symlink/设备等非普通文件避免把历史链接再抄进任务快照。Linux 单测覆盖快照权限/quarantine、symlink 回填、重跑不跟随、symlink 不归档；测试机 20 次 bwrap 启动共 0.214s（约 10.7ms/次），64MB 快照复制 0.036s，实测 #1071 完整意图收尾开销远小于一次 LLM 调用。
- **删除与存储管理**：删除任务/项目选项新增 `delete_sandbox_snapshots`“沙箱快照”，清理 `data/audit/sandbox/task-<id>/`（先 rename 到 `.delete-staging` 再异步删，DB 删除失败可回滚；测试机验证临时任务含 1 个快照目录被清且返回 `sandbox_snapshot_dirs_deleted=1`）；系统配置存储管理新增 `snapshots`「沙箱快照」统计（快照数/占用/近 24h）与按保留天数清理（保留 0 天清空全部任务快照；测试机 30 天前快照 1 个被清、当天快照保留）。
- **页面性能与项目状态反馈**：`pauseProjectTasks` 改为轻量非终态任务摘要查询 + 单条批量标记 `paused_by_project`，移除全量 hydrate 与逐任务 N+1；测试机临时 3 任务项目暂停接口耗时 5.7ms、继续 51ms。项目页刷新改静默加载（不再整页 spinner）；暂停/继续项目先乐观切换项目徽标再请求接口，失败回滚并静默刷新；项目页/任务页保持轮询但不再等待全量任务列表才更新项目状态。存储管理文案与表头补充沙箱快照说明。
- **待决/限制**：总开关默认关闭；测试机 policy 当前已恢复为 `enabled=true` 用于验收，生产未做任何新变更（生产镜像仍为 r12b，`policy.enabled=false` 但需要 r13 部署才能真正按总开关停用运行时；现有生产任务全部 paused）。存储自动清理沿用默认 7 天保留期，是否对沙箱快照默认不自动清待确认。egress 白名单命中 github.com 但测试机外网 443 不可达（环境限制）。

### r12：页面性能修复落地生产、意图级沙箱默认、egress 强制代理
- 页面性能：新增 `GET /api/tasks/{id}/overview` 聚合接口（`db/task_overview.go` / `server/task_overview.go`，一次返回意图计数、最近运行/被拦意图、发现计数与最近发现；任务90 返回约 38KB，替代原 intents 967KB + findings 679KB）；重写任务总览 tab 只请求 `task`/`stats`/`taskOverview`；`llm_records` 新增 `(task_id, worker, id DESC) WHERE worker IN ('reader','observer')` 部分索引，reader-traces 去掉 `COALESCE(task_id,'')` 恢复索引使用。生产部署机升级至 `v0.4.48-r12b` 实测：`/api/tasks?limit=50` 热 0.19s（原 1.2–9.4s），`/api/tasks/90/overview` 0.15–0.29s，`reader-traces` 10.4s 冷→1.4–2.7s，dashboard/tasks/projects 页 API 均在 10–220ms（update/check 除外）。
- 沙箱：蜜罐沙箱默认粒度 `intent`；删除 `max_task_reuse` 占位字段并在页面说明不做跨任务/跨意图复用（每个意图独立 bwrap + 工作目录，意图结束即快照销毁；`task` 仅延后销毁到任务终态）。
- 快照归档：`SnapshotSandbox` 目录 0700/文件 0600 去执行位，manifest 标记 `quarantine:true, executable:false`，仅供静态分析回溯，复测须在全新沙箱重建命令；仍保存于 `data/audit/sandbox/...`，无压缩/去重/自动清理。
- egress 网络强制（r12）：`third_party/norma/tool/sandbox.go` 在 egress 启用时给 bwrap 加 `--unshare-net`（空 netns 仅 lo）、只读绑定 egress-bridge 二进制并挂载宿主 Unix socket，HTTP(S)/ALL_PROXY 全部指向沙箱 loopback：18888；`agent/egress.go` 实现宿主 `EgressProxy`（curl HTTP/CONNECT 解析真实 host:port，`ScopeAllowlist.PermitsHostPort` 校验，越界 403 + `egress_blocked` + `scope_violations`，放行 `egress_request`；上游 traffic capture 可空直接拨号）与 `RunEgressBridge`；`PrepareEgressBridgeBinary` 启动时复制当前可执行文件到 `/usr/local/lib/artex/egress-bridge`；`db/honeypot.go` 在存在 `egress_request` 时用 egress 事件精确计数覆盖 `max_target_requests`；`server/honeypot.go` 安全接线（仅蜜罐任务+开启 egress 白名单+范围硬边界开启，空范围/查询失败 fail-closed）；`agent/egress_manual_test.go` 跨编译到测试机独立验证通过（允许 200、越界端口/主机 403、raw socket 直连目标与 1.1.1.1 均 Network is unreachable）。
- 文档与验收：测试机 r12b 已部署；部署机 `10.x.x.x` 已从 `v0.4.47` 升级到 `v0.4.48-r12b`（容器内二进制 chmod 修正），现网页面性能已复测。

### r11：任务详情/总览页面性能修复
- 任务详情“任务会话”首屏只加载最近 30 个 worker intent（原 300 个），加载更早按 100 个分页；任务 90 首屏文本量由约 61 万字符降到约 6 万、DOM 节点由 3616 降到约 850。
- 任务总览/详情页各轮询在 `document.hidden` 时跳过，总览主轮询 3s→5s，减少后台标签与慢接口叠加造成的卡顿。
- 实测测试机 API 均在 1–28ms，瓶颈在页面轮询与一次性渲染规模；`/api/dashboard/summary` 之后仪表盘请求数不再随任务量增长。

### r10：统一为可调生命周期的运行时隔离沙箱（bubblewrap）
- 新增 `third_party/norma/tool/sandbox.go`（`ExecSandbox` / `NewBwrapSandbox` / `sandboxEnv`）：Bash、shell 会话、子任务统一经 bwrap 执行，只读根文件系统 + 独立 PID/mount/UTS/IPC/cgroup 命名空间 + `--die-with-parent` + `/root /home /var /run /srv /mnt /media` tmpfs 遮蔽 + `/tmp` tmpfs + 仅工作目录可写 + 环境变量白名单（不继承 Provider Key/DB DSN 等宿主敏感变量）。bwrap 缺失时 fail-closed，不回退共享环境。
- `agent/sandbox.go` 新增运行时配置 `runtime_enabled` / `granularity`（`task`|`intent`），每次意图执行记录 `sandbox_created`，`intent` 粒度结束即销毁；销毁前 `SnapshotSandbox` 把工作区文件归档到 `data/audit/sandbox/task-<id>/.../files` 并生成 SHA-256 `manifest.json`，写 `sandbox_destroyed` 事件；sweeper 删除任务目录前同样快照。
- 蜜罐页删除独立“可销毁沙箱计划（无遗漏清单）”区块，将沙箱合并为单卡“运行时隔离沙箱（可调生命周期）”（启用开关、粒度、保留分钟、终态销毁、复用次数、出站 allowlist、一次性凭据、性能说明）；`sandbox_plan` 精简为“运行时隔离沙箱（已落地）”“egress 网络强制代理（下一阶段）”。
- 测试机 `sandbox_runtime={available:true,binary:/usr/bin/bwrap,runtime:bubblewrap}`；手工验证只读根、`/root` 遮蔽、仅工作目录可写。完整 ARTEX 任务端到端沙箱事件待并发队列空闲后补验。

### r9：范围硬边界任务级开关、蜜罐页分页与对抗策略重排
- 范围硬边界升级为任务级开关 `tasks.scope_enforce`：创建任务表单新增“启用范围硬边界（任务级）”；创建项目表单新增“默认开启范围硬边界（任务级可覆盖）”，项目开关只作为新建任务默认值，不级联已有任务；显式任务值优先，未显式传时蜜罐任务默认开启，否则继承项目默认。任务列表/蜜罐页任务表与批量预算弹窗均支持查看或批量开关。
- 蜜罐页“最近审计事件（append-only）”改用独立分页接口 `GET /api/honeypot/events?limit=10&offset=0`，每页 10 条；“任务硬预算管理（统一入口）”每页 10 个任务。
- 蜜罐页 UI 重排为单一“对抗策略”区：固定基础防护（只读标配）+ 全局默认策略 + 范围硬边界 + 可销毁沙箱生命周期 + 可销毁沙箱计划（无遗漏清单）；移除目标侧 HTTP 自动重试与不可达熔断控件，明确二者不做；保留精确目标请求统计需求（P1 由 egress 代理硬计数）。
- 测试机验证：`GET /api/honeypot/events` 返回 total=32、单页 10 条；`GET /api/honeypot/overview` 任务行带 `scope_enforce`；新建项目 `scope_enforce=true` 后建任务默认继承，显式 `false` 可覆盖，批量 `apply_budget` 可切换 `scope_enforce`；页面无控制台错误。

### 蜜罐对抗页、任务级硬预算与可销毁沙箱（P0 初版）
- 新增 `/system/honeypot`「蜜罐对抗」页面：固定标配只读展示（敏感信息保护 / 内容不可信 / 范围硬边界 / 可销毁沙箱 / 审计外置 / 人工底线）、可配置全局策略、任务列表与批量硬预算/模式/冻结/暂停/恢复管理、最近审计事件、可销毁沙箱分阶段计划。
- 新增 API：`GET /api/honeypot/overview`、`GET/PUT /api/honeypot/policy`、`POST /api/honeypot/tasks/batch`、`POST /api/honeypot/tasks/{id}/budget`。
- 任务表新增 `honeypot_mode`、`max_intents`、`max_input_tokens`、`max_target_requests`、`max_no_progress_seconds`、`budget_exhausted_reason`；`timeout_seconds` 复用为墙钟硬上限；新增 `honeypot_events`、`scope_violations` 表。
- planner `add_intent` 写前硬预算拦截；服务端 watchdog 每 5s 检查运行任务，耗尽自动暂停并落审计；默认预算：墙钟 3600s、意图 8、输入 Token 10M（含 cache_read）、目标请求 500、无进展 600s。
- guard 增加 allowlist fail-closed：任务资产 + `task_scope` 白名单（root_domain 支持子域、ip/cidr、company 资产），查询失败或范围为空拒绝；越界落 `scope_violations`，24h 达到策略上限自动暂停。r6/r7 收紧：只对 `honeypot_mode != off` 任务启用，普通扫描任务不再被 127.0.0.1/8.8.8.8/www 重定向等误暂停；蜜罐任务允许目标 host 的解析 IP（缓存 DNS），并按 `task_scope`/目标 URL 锁定端口（同一主机非批准端口如 8443 拒绝）；蜜罐范围只采信创建时表单资产（`task_asset_links.source='task'/'manual'`）与非 agent 写入的 `task_scope`，禁止运行时 `add_task_scope` 自我扩权，`insert_assets` 仅保留记录用途、不再扩大 allowlist。r8 补口：蜜罐任务第 0 轮目标拆解器不再挂 `add_task_scope`（该路径无 planner guard），避免目标文本里的非授权地址/端口写入 `task_scope` 污染范围元数据；allowlist 仍只认创建表单资产。实测任务 #1059：只给 8080、goal 文本提到 8443 → 8080 GET 200，8443 curl 在 hook 被拦（未发出 HTTP，`scope_blocked` + `scope_violations` 各 1 条），任务两目标达成后 done；r8 任务 #1060 验证拆解器不再产生 `add_task_scope`，并将 `scope.max_violations` 临时调为 1 实测越界 1 次即由 watchdog 暂停（`scope_paused`），随后恢复策略 3。
- `recon_mcp.py` 目标侧 HTTP 重试初版：对 429/503/504 仅 GET/HEAD 最多重试 0–2 次，尊重 Retry-After 上限，超限转主机冷却；读取 `data/honeypot_policy.json`，默认 max_retries=0。
- P0 工作区级可销毁沙箱：蜜罐任务终态且过保留分钟后删除 `data/tasks/<id>` 并写 `sandbox_destroyed` 审计；容器级一次性沙箱、凭据/网络隔离与销毁验收见 `docs/honeypot-sandbox-plan.md`（P1/P2 计划）。

### 性能与项目状态修复
- 修复 `TaskListMetricsAll` 的 `latest_activity` 子查询：使用 `ORDER BY activity.created_at DESC` 命中 `idx_act_latest`，消除每任务按主键倒序全表扫描；新增按 exploration_id 集合的 `TaskListMetricsByExplorationIDs`，列表/项目详情只聚合当前返回任务。
- 新增 `GET /api/dashboard/summary`（状态计数 + 最近 5 任务 + 最近 8 漏洞 + 严重度汇总），仪表盘不再每 5s 拉全量 `/api/tasks` 与 `/api/findings`；页面隐藏时暂停轮询。
- 抽共享 `deriveProjectState`：项目内任务全部手动暂停时显示「已暂停（任务全部暂停）」而非「进行中」；全部待发车仍显示「待发车」；不自动回写 `projects.status`。
- 测试机（426 任务 / 42k activity）验证：`/api/tasks` 8.2s→0.023s，`/api/tasks?limit=20` 0.33s→0.006s，`/api/projects/4` 7.6s→0.023s，`/api/dashboard/summary` 0.010s。

## [v0.4.47] - 2026-12-17

### 移除 prove_goal 端点覆盖硬校验
- 删除 v0.4.45/v0.4.46 引入的 `agent/coverage_gate.go` 及其单测、生产库 live 测试。
- 移除 `ToolSet.coverageGate` / `SetCoverageGate` 及 planner/mainagent/worker 接线；`prove_goal` 不再按 endpoint coverage 100% 或证据文本关键词拦截，是否达到覆盖率要求由目标文本与 Planner 判断，保留任务目标层面的灵活性。
- 覆盖度统计口径保持不变（仍只统计 fact 锚点）。

## [v0.4.46] - 2026-12-17

### prove_goal 覆盖硬校验复用覆盖度唯一口径
- 删除重复的 `contextEvidenceCoverageCTE` / `EndpointEvidenceCoverage`，硬校验直接调用 `TaskCoverageWithSources`（取 endpoint 分母/分子）与 `ListUntestedAssetsWithSources(taskID, "endpoint", 5, 0)`（取缺口示例）。
- 门禁与页面覆盖度共用同一份 `contextCoverageCTE`，分子同为 fact 锚点，不再维护两套口径。
- 证据文本自述检查保留（「仅早期探测 / 未危害验证 / 未完成测试 / 抽样抽测」仍拒绝）。

## [v0.4.45] - 2026-12-17

### 覆盖度口径回退 + prove_goal 端点覆盖硬校验
- 恢复覆盖度旧口径：`Tested` 只统计 fact 锚点（撤回 v0.4.41 把 finding 与终态意图 anchor 计入已测的扩展）。任务 #1043 覆盖度由 173/173=100% 恢复为 10/173≈6%（endpoint 口径 8/171）。
- `prove_goal` 新增端点覆盖硬校验（`agent/coverage_gate.go`，planner/mainagent/worker 接线）：
  - 目标命中「全部/每个/逐一/完整…端点/接口/endpoint」或「攻击面覆盖闭环」时，按任务覆盖范围检查每个 endpoint 资产是否至少有一条 fact/finding 证据锚点；仅由意图登记或归因描述不算实测。
  - 证据文本若自述「仅早期探测 / 未危害验证 / 未完成测试 / 抽样抽测」等，也拒绝标记 met。
  - 拒绝时返回缺口数量、示例端点与补测指引，不修改目标状态；查询异常 fail-open。
- 验证：生产库内运行 `TestCoverageGateProveGoalLive`（临时 fixture：归因汇总 fact 被拒，补齐端点证据锚点后通过）；对 #1043 的 #14115 实测硬校验返回拒绝（171 端点仅 8 个有 fact/finding 锚点、163 个未绑定，且证据自述「仅早期探测、未危害验证」）。

## [v0.4.44] - 2026-12-17

### 拦截页模型配置布局微调
- 澄清策略标题右侧「已开启/已关闭」标签加 `shrink-0 / whitespace-nowrap`，避免窄栏下文字竖排换行。

## [v0.4.43] - 2026-12-17

### 拦截页模型配置布局调整
- 「澄清策略」卡片从底部通栏移入右侧栏，与「模型判定与策略」「人工审批」纵向堆叠。
- 「判官并发 / 澄清并发」移到右侧栏最顶部的「并发闸门」卡片，不再位于澄清策略内部。
- 左右两栏等高拉伸（左侧提示词编辑器 `h-full`、右侧 `flex h-full flex-col`、澄清策略 `flex-1`），整体大框自然顶满页面。

## [v0.4.42] - 2026-12-17

### 审批/澄清超时 UI 布局与运行时生效
- 拦截页「判定模型与策略」拆为两个超时：**无响应超时（默认 30s，5-600）** + **整体超时**；新增设置项 `llm_judge_idle_timeout_seconds`（`JudgeConfig.idle_timeout_seconds`），模型判定流式调用连续无输出达到该秒数即中止（`streamCollectTextIdle`），整体超时仍由 `judgeWithConfig` 的 ctx 控制并留痕「整体超时（N 秒）」。
- 「人工审批（模型判为转人工时）」只保留一个 **等待超时（秒）**（`llm_judge_ask_timeout_seconds`）+ 超时默认动作；移除错放在此处的澄清无响应/整体超时字段。
- 「澄清策略」卡片补齐两个超时：**无响应超时（秒）**（`clarify_idle_timeout_seconds`，5-300，默认 30）和 **整体超时（秒）**（`clarify_timeout_seconds`，30-900，默认 150）。澄清每轮模型流式调用受 `AgenticClarifier.IdleTimeout` 无响应超时约束；整体超时 ctx 在获取澄清并发槽位后开始计时（排队不计超时），两者同时生效。
- `JudgeConfig` 不再包含/写入 `clarify_timeout_seconds`，澄清超时只由澄清设置接口维护，避免保存判定配置时用旧值覆盖澄清设置。
- 单测：`server/intercept_timeout_test.go`（判定无响应中止/持续输出不误杀/整体 deadline 优先）、`intercept/clarify_agent_timeout_test.go`（澄清无响应/持续输出/整体 deadline）。
- 生产验证：v0.4.42 部署后确认 `/api/intercept/judge`、`/api/intercept/clarify-settings` 读写新字段并实际生效；UI 截图 `_tmp/intercept-timeout-v0442.png`。

## [v0.4.41] - 2026-12-17

### LLM 性能口径修正（并发总生成速率）
- `db/llm_metrics.go`：`output_tokens_per_sec` 改为「成功调用输出 token 总数 ÷ 成功调用在途墙钟时间并集秒数」（PostgreSQL `range_agg(tstzrange(...))`，区间下界裁剪到窗口起点、并发重叠只计一次、空闲不计入分母），即多并发下的系统总生成速率；原「Σ输出 token ÷ Σ延迟」单路加权口径保留为 `per_call_output_tokens_per_sec`（页面显示为「单路均值」）。新增 `active_seconds`；折线图 `series` 每桶同样按桶内活跃并集计算并输出 `active_seconds`。
- 错误判断统一为 `COALESCE(error,'') <> ''`（`llm_records.error` 可为 NULL）；`top_errors` 同步应用所选 profile 过滤。
- 首页仪表盘 `LLM 性能` 主指标改名为「总生成速率」，副文本展示「单路均值 X tok/s · 平均 Ys/次 · Z 请求/min」；图表标题改「总生成速率与延迟趋势」。
- 生产验证（v0.4.41，`/api/llm/metrics?window=24h`）：`output_tokens_per_sec=141.18`、`per_call_output_tokens_per_sec=56.47`、`active_seconds=7869.01`、`output_tokens=1,110,968`、`requests=2488`；活跃桶 `12-16 22:00` 463,976 tok / 3163.80s = 146.65 tok/s、`12-17 00:00` 644,645 tok / 4671.52s = 137.99 tok/s，均与「输出 ÷ 活跃并集」一致。页面卡片实测显示「总生成速率 141.2 tok/s」「单路均值 56.5 tok/s」。截图 `_tmp/dashboard-llm-v0441.png`。

### 资产测试覆盖度口径修正
- `db/task_assets_context.go`、`db/task_scope.go`：覆盖度 `tested` 由只认 `fact` 锚点改为 `fact`、`finding` 以及已结束意图（`intent` 的 `done/blocked/exhausted`）锚点；`open/running/stopped` 意图仍不计入，范围分母口径不变（`task_scope` 范围资产与测试资产联合）。
- `db/exploration_sources_test.go` 增补语义测试：open 意图不计已测，done 意图与 finding 计入，未测 backlog 随之收缩。
- 生产验证（任务 #1043）：`/api/tasks/1043/coverage` 由 `10/173 = 6%` 修正为 `tested=173, denominator=173, pct=1.0`（endpoint 171/171、service 1/1、subdomain 1/1）；资产覆盖图页面显示「范围内 173 · 已测 173」。截图 `_tmp/task-coverage-v0441.png`。

## [v0.4.40] - 2026-12-16

### 项目「待发车」状态与项目级发车
- 项目状态以任务为口径补充「待发车」：项目 active 且未终态任务全部为 `queued_departure`（仅创建不执行/从未启动）时，项目列表与详情页不再显示「进行中」，显示天蓝色「待发车」；混合运行/排队/暂停任务仍显示「进行中」，全部终态仍「已收官」。
- 项目列表操作菜单在 active 且存在待发车任务时新增「发车」；项目详情页右上角新增「发车」按钮（显示待发车数量）。点击后通过现有批量任务控制接口对项目内全部 `queued_departure` 任务执行 `resume`（每批 100 个），由后端 `resumeAdmissionMode` 自动走 bootstrap 首启，并按全局并发额度排队，不绕过并发上限。
- `web/src/lib/status.ts` task 状态映射补 `queued_departure: 待发车`（blue），任务详情/项目详情任务表不再显示原始英文状态码。
- 验证（Playwright 生产 v0.4.40）：项目「石化」(#5) 列表状态显示「待发车」、项目操作菜单出现「发车」；详情页徽章「待发车」且右上角「项目发车」按钮存在。临时项目 `LAB-DEPART-v0440` + 批量下发单个 `127.0.0.1:1` 待发车任务 #1048：列表初始「待发车」→ 点击菜单「发车」后任务进入引擎并很快终态（`queued_departure`→`done`），刷新后项目变「已收官」；随后已用完整删除选项删除实验任务（assets 2、llm_records 3）与临时项目，生产 #1043 仍为待发车、项目 #5 未动。截图 `_tmp/project-list-depart-v0440.png`、`_tmp/project-detail-depart-v0440.png`。

## [v0.4.39] - 2026-12-16

### 任务创建 / 项目创建表单底部添加按钮（复用总览方案）
- `web/src/components/target-credential-editor.tsx` 去掉每行行尾「＋」；在凭据列表下方新增一行操作区：最左列（资产列）「＋ 添加资产」，中间（用户名/密码列合并）「＋ 添加凭据」，删除按钮仍留在行尾。同一资产多套凭据继续从第二条起隐藏左侧资产并画树状连接线。
- 「添加资产」追加全新资产行并清空搜索定位到新行；「添加凭据」为最后一个已填写资产追加一套空凭据；任务创建、项目创建/编辑、项目批量下发共用该组件。
- `web/src/components/project-form-dialog.tsx` 同步/创建项目时 `targets` 改由 `targetList.join("\n")` 提交，确保手工「添加资产」的行也随项目落库。
- 验证（Playwright 生产 v0.4.39）：任务创建表单「添加资产」x=817 与资产输入对齐、「添加凭据」x=1058 与用户名输入对齐，两者 y=699 位于最后凭据行 y=661 下方；点击添加凭据 凭据行 1→2 且资产输入仍 1，点击添加资产 资产输入 1→2/凭据行 2→3。项目创建表单同布局：「添加资产」x=365、「添加凭据」x=654，y=872 位于最后凭据行 y=834 下方，行为一致。截图 `_tmp/task-create-layout-v0439.png`、`_tmp/project-create-layout-v0439.png`，无页面错误。

### 历史漏洞发现名称精简回填
- 扩充 `agent/finding_name.go`：识别 SQL/HQL/NoSQL 注入、SSRF、XSS、任意文件上传/读取、命令注入、RCE、JWT 伪造、硬编码密钥/凭据、验证码复用/绕过/缺陷、短信/语音验证码滥用、IDOR、CORS、开放重定向、主机头注入、CSRF、DoS、弱口令、账号枚举、未授权访问、信息泄露等类型；从标题提取接口/组件（路径末段、`.jsp` 等文件、斜杠路径尾段、camelCase/PascalCase 接口名、开头组件名），CVE 标题输出「组件 CVE 类型」。新增 `CompactFindingName` 导出与完整单测（含通配符路径、括号路径、误识别框架名等用例）。
- 生产历史 903 条 findings 中 779 条名称完成回填（如 `匿名 SQL 注入 - /qpi/rest/userInfo/repairUserList...` → `repairUserList 接口 SQL 注入`；`Spring 后端 CORS 配置缺陷...` → `Spring 接口 CORS 配置缺陷`；`Tomcat 默认错误页未授权...` → `Tomcat 接口 未授权访问`；`PDF.js ... CVE-2024-4367 ...` → `PDF.js CVE-2024-4367 RCE`；`visitor APP /app/**...` → `visitor 接口 硬编码密钥`）。原 903 条名称已导出备份 `_tmp/findings_names_v0439.tsv`；回填 SQL 事务执行、按 id 精确更新，剩余差异 0；旧报告快照文件不改。
- 验证：`go test ./agent -run TestNormalizeFindingName` 通过；重启后 `/api/exploration/findings` total=903 且返回新名称；`/api/health` v0.4.39，容器 `rongsec/artex-a:v0.4.39`。

## [v0.4.38] - 2026-12-16

### 测试资产布局纠正（新增加号分置）
- 任务总览「测试资产」恢复「添加资产」按钮，并按要求放在资产组下一行的最左侧（资产列），「添加凭据」保留在同一行中间（用户名/密码列区域）；同一资产的多条凭据仍只在第一条显示左侧资产输入并带树状连接线，密码眼睛与分组保存语义不变。
- 验证：Playwright 生产任务 #1043 总览中 `添加资产` 与资产输入同 x（312）、`添加凭据` 与用户名输入同 x（762），两者 y 均位于最后一条凭据下方；点击「添加资产」资产输入 1→2、凭据行 2→3 且不保存；删除恢复。截图 `_tmp/task-overview-v0436.png`。

### 多凭据接收与采纳修复（实验验证）
- 修复单任务创建 `no_launch` 前端漏传：`web/src/lib/api.ts` 的 `createTask` 现在把 `no_launch` 传给后端，待发车创建不会再被误启动。
- 修复待发车创建的凭据丢失：`server/server.go` 的 `NoLaunch` 分支新增 `seedTaskAssets`（落测试资产 + 多套 `auth`）并支持 `seed_first_intent`；`server/goals.go` 抽出共享种子逻辑。
- 修复待发车首次启动直接判完成：`server/task_control.go` 的 `force_start` 改走 `resumeAdmissionMode`（从未跑过且无目标则 bootstrap 第 0 轮规划）。
- 修复 `list_assets` 看不到显式测试资产：`db/task_assets_context.go` 的 `scopeTargetCTE` 纳入 `task_asset_links`，agent 通过 `list_assets(dsl/ids)` 能读到任务登记资产及其 `auth` 凭据池。
- 修复子域资产凭据落库：`db/assets.go` `UpsertSubdomainReq` 增加 `Auth`，`server/goals.go` / `server/assets.go` 子域分支传入凭据并合并去重。
- `list_assets` 工具说明 + worker/planner/pentest 提示词刷新：明确要求先读任务资产 `auth` 并优先用人工录入的多套凭据登录/认证目标。
- 实验（隔离靶场，部署在服务器 18999，Basic Auth 两套账号）：通过 UI 新建待发车任务 #1044 验证 2 条凭据完整落库（`assets.auth` 长度 2、状态 `queued_departure`）；创建项目 #6 并经项目批量下发任务 #1047 验证 2 条凭据同样落库。修复后任务 #1046 实测：planner/worker 的 `list_assets` 返回两套凭据，worker 用两套凭据分别请求 `/` 与 `/admin`（靶场日志 4 次认证成功 + 2 次无凭据 401 对照），任务 2 个目标均 `met`、终态 `done`。任务总览追加第 3 条凭据保存后 `assets.auth` 2→3、删除后回到 2。实验任务/项目/资产均已用原生删除清理，另删实验流量 568 条与 LLM 记录 84 条；生产 #1043 未改动。

### 漏洞发现名称精简
- 确认漏洞名称由模型调用 `report_finding` 时填入 `name` 字段，此前仅写「漏洞名称」无任何约束。
- `agent/tools.go` 的 `report_finding` schema 将 `name` 说明改为「8-24 字、接口名/组件名 + 漏洞类型」，禁止完整 URL/路径/参数、payload、数据影响与括号说明；worker/pentest/mainagent 默认提示词同步加入该纪律，已通过 `server/orchestration.go` 一次性重刷生产提示词与工具 schema。
- 新增服务端兜底 `agent/finding_name.go` `normalizeFindingName`：折叠「漏洞类型 - /path/endpoint?query（长解释）」为「endpoint 接口 漏洞类型」，剥离末尾解释性括号（短 CVE 括号保留）；例：`匿名 SQL 注入 - /qpi/rest/userInfo/repairUserList?userName（拼接进原生 SQL LIKE 谓词，单引号+注释可读出全量员工姓名/手机号）` → `repairUserList 接口 SQL 注入`。单测 `TestNormalizeFindingName` 通过。
- 注：生产历史 903 条 finding 中 769 条旧标题保持原样（不篡改历史报告证据），新上报漏洞起生效。

### 部署
- 生产最终版本 v0.4.38（中间验证部署 v0.4.36/v0.4.37），`/api/health` 返回 `v0.4.38`；镜像 `rongsec/artex-a:v0.4.38`（=latest），保留 v0.4.31～v0.4.38。

## [v0.4.35] - 2026-12-16

### 测试资产/凭据改为横置树状（一资产多凭据）
- 任务总览「测试资产」：删掉底部「添加一行」（不再新增第二个资产行），改为每个资产组下方、凭据列内显示「添加凭据」；左侧资产输入只在第一条凭据显示，后续凭据行留树状连接线，改资产目标同步整组；保存语义不变（按资产分组写回完整 auth）。一条任务一个资产时呈现为「1 个资产 → N 条凭据」。
- 创建/编辑/批量下发共用 `TargetCredentialEditor`：同一资产的第一条凭据显示左侧资产输入，第二条起隐藏重复资产输入并显示树状连接线；改目标同步同目标所有行；搜索分页后每页按当前可见行重新判断首条。已同步更新任务创建表单说明。
- 验证：`npm run build:static` 通过；Playwright 生产任务 #1043 总览显示 2 条凭据但仅 1 个资产输入、1 个「添加凭据」、0 个「添加一行」；点「添加凭据」变 3 条凭据且资产输入仍 1 个、删除恢复；新建任务解析 `123.com` 后点行尾「＋」，2 条凭据仍只 1 个资产输入；保存资产后接口 auth 仍为原样 2 条。已部署 v0.4.35。

## [v0.4.34] - 2026-12-16

### 任务总览「测试资产」多凭据展示/编辑 + 密码明暗切换
- 修复：任务总览卡片原先按资产只读 `auth[0]`，同一资产的多条凭据只显示第一条，且保存时会把 `auth` 覆盖成单条；现改为每条凭据一行，同一资产多行共享 `assetId`（保存时按资产分组），行尾「＋」可在同一资产下追加账号密码。
- 保存时保留原 auth 条目里未展示的字段（type/token/description 等）；删除某资产全部凭据行才解绑资产；目标被改成另一资产时先解绑旧资产再 Upsert 新目标。
- 密码输入框默认仍为 `type=password`，每行增加眼睛按钮切换明文/黑点（`aria-label` 显示密码/隐藏密码）。
- 验证：生产任务 #1043（`auth` 含 2 条凭据）总览显示 2 行用户名/密码与 2 个眼睛按钮；Playwright 点击眼睛 `password→text→password` 正常、无页面报错；点「保存资产」后接口返回的 auth 与保存前完全一致（仍为 2 条）。`npm run build:static`（Next 16.2.9）与交叉编译 v0.4.34 成功。

### 待发车任务并发口径确认
- `Server.occupiesConcurrencySlot` 对 `Queued || Paused || terminal` 直接返回 false；待发车（`queued_departure`：从未跑过且从未入队、`Paused=true`）不占用并发槽，也不计入 `runningTaskCount`；仅手动发车后走正常准入。
- 生产核查：并发开关开启、上限 3，当前占槽任务 0，待发车任务 #1043（`paused=true, queued=false, first_run_at=NULL, queued_at=NULL`）不占槽。新增回归测试 `server/queued_departure_test.go`。

## [v0.4.33] - 2026-12-16

### LLM 录制（PostgreSQL `llm_records`）按自然日范围分区
- 仅分区 `llm_records` 一张表，其它业务表（`tasks/findings/activity/llm_usage/intercept_pending/...`）保持普通表：
  - 父表仍名 `llm_records`，`PARTITION BY RANGE (ts)`；主键改为 `(id, ts)`（唯一约束必须包含分区键），保留 `idx_llm_records_ts`、`idx_llm_records_session` 索引名。
  - 子分区 `llm_records_YYYYMMDD` 按本地自然日（Asia/Shanghai，`00:00:00+08` 到次日 `00:00:00+08`）；另建 `llm_records_default` 兜底。
  - `db/llm_partitions.go`：`EnsureLLMPartitions` 在启动/后台维护 today..today+7 分区与 default；`DropLLMPartitionsOlderThan` 按 `keep_days` 自然日语义 DROP 过期日分区（`<= cutoff date`）；`ClearLLMRecordsPartitioned` 用于 `keep_days=0`，直接 `TRUNCATE TABLE llm_records`（不逐行 DELETE）。
  - `server/llm_partitions.go`：后台每小时调用一次 `EnsureLLMPartitions`，跨天后分区持续预建，写入不会落 default。
- 存储管理清理接入分区语义：
  - `server/storage.go` 新增 `cleanupPGDataset`：`kind=llm` 且表已分区时，手动清理（`POST /api/storage/cleanup`）与自动清理（水位触发 / 按保留天数每日自动清理）均走 DROP 过期分区（`keep=0` 走 TRUNCATE）；未迁移旧表/其它数据集仍走原分批 `deleteWherePG`，任务/项目删 host 等原生删除不变。
  - `storageStats` 的 LLM 占用改为汇总所有子分区 `pg_total_relation_size` 之和（分区父表本身不存数据，直接查父表为 0）。
- 一次性迁移工具 `cmd/llm-partition-migrate`（`db.MigrateLLMRecordsToPartitions`）：
  - 单事务 + `ACCESS EXCLUSIVE` 锁：校验列集合 → 按 `ORDER BY ts DESC NULLS LAST, id DESC` 保留最新 `ceil(total*0.30)` 行（`-keep-ratio`，可用 `-keep-rows` 精确指定）→ 建新父表与日分区/default → 灌数据 → 校验行数/max(id) → 建主键与索引 → 原子重命名并 DROP 旧表（旧行随旧表释放，不逐行 DELETE）→ `setval` 序列到保留行 max(id)。
  - 默认 `TZ=Asia/Shanghai` 运行；失败整体回滚（实验室验证过索引名冲突失败后旧表 120 行完整保留，修复顺序后重跑成功）。
- 验证：
  - 本地单测：`go test ./db/...` 通过（新增 `TestLLMPartitionSpecLocalDayBounds`、`TestLLMKeepCountCeil`、`TestQuoteIdent`）；`go test ./server -run '^$'` 编译通过；交叉编译 v0.4.33 镜像成功。
  - 隔离靶场 1（全新库 `artex_lab`）：启动即建 `llm_records_20261216..20261223` + default；默认 `now()` 写入路由 `llm_records_20261216`，明天时间戳写入路由 `llm_records_20261217`；`POST /api/storage/cleanup {"kind":"llm","keep_days":5}` 在 0.036s 内 DROP `llm_records_20261210`（50 行），保留 20261212（20 行）+今日/明日 2 行，占用 688,128→425,984B；`keep_days=0` TRUNCATE 22 行成功；统计 `size_bytes` 汇总子分区正常。
  - 隔离靶场 2（旧普通表 `artex_lab_mig`，120 行跨 2026-12-12~16）：迁移保留最新 36 行（ceil 30%，id 85..120）丢弃 84 行，耗时 0.66s，分区 `20261215`(12 行)+`20261216`(24 行)+未来 7 天，序列 last_value=120；新写入与 `INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records, ...)` 归档恢复写法均路由成功；启动 v0.4.33 后 `/api/storage/stats` 正常；API 清理 DROP 旧分区 10 行、`keep_days=0` TRUNCATE 38 行、打开 `days_auto_enabled` 自动清理按 5 天保留 DROP `llm_records_20261210` 3 行并记录 last_run。
  - 生产迁移（2026-12-16 20:22:52–20:40:52，停 `artex-a` 执行，无运行中任务）：总行 120,153（30%=36,045.9→ceil 36,046），保留最新 36,046 行（id 204344..240389，ts 2026-12-14 11:56:13 CST ~ 2026-12-16 12:22:19 CST），丢弃旧 84,107 行；分区行数 `20261214`:21,564 / `20261215`:14,452 / `20261216`:30 / `20261217..20261223`:0 + default:0；新表汇总大小约 3.98GB，根分区可用 71G→95G；序列 last_value=240389；索引名 `llm_records_pkey`/`idx_llm_records_ts`/`idx_llm_records_session` 正常。
  - 生产切 v0.4.33（20:41:38 listening）：health version v0.4.33，日志无 error/panic；`/api/storage/stats` LLM rows=36,046 size_bytes≈3,977,256,960、traffic rows=704,521 size_bytes=6,243,325,051、free_gb≈94.47；`GET /api/llm/records?page=1&size=5` 200 total=36,046（首条 id 240384）；id 240389（最新）与 204344（最旧保留）详情 200，id 204343（已丢弃）404；`/api/llm/records/stats` count=36,046；`POST /api/storage/cleanup {"kind":"llm","keep_days":3650}` 无操作走分区分支 200 0.02s deleted=0；tasks=420、traffic=704,521。
  - 迁移前失败测试已回滚验证；生产旧表已 DROP（无 `llm_records_legacy_*` 残留）；当前 `llm_records` relkind=p。

## [v0.4.32] - 2026-12-16

### 流量 SQLite 按自然日分片（到期清理 = 整片删除，不走 SQL 逐行删）
- 存储布局改为 `data/traffic/_shards/YYYYMMDD/{index.sqlite,_blobs,.ready}`：每片自带 exchanges / exchange_bodies / blob_refs / ex_fts 与 `_blobs`，创建新片时先写临时目录并落 `.ready` 标记再发布；`traffic.Open` 检测到旧版 `_index/index.sqlite` 会拒绝启动并提示先跑 `traffic-migrate`，避免半迁移库被误用。
- 写入路径：`record()` 按当前自然日选择/创建分片，`wmu` 串行化录制、创建分片、删 host 与整片删除；查询走分片快照 + 读锁，删除某片不会关掉正在查询的连接。
- 存储管理清理（仅流量记录，任务/项目/删 host 的原生删除保持不变）：
  - 阈值水位清理 `diskGuard` → `DeleteOldestShards(limit)` 删除最旧分片目录；
  - 到期清理 `PruneOlderThanCtx` → 整片删除早于保留天数的分片目录（带 keep_hosts 保护；日志 `[traffic] 到期清理：删除分片 YYYYMMDD`）；
  - `keep_days=0` 全清修复：新增 `DeleteAllShardsCtx(ctx)`，逐个删除全部分片目录（旧版 0→36500 天实际清不掉）；
  - 删 host 仍走原生精确 host 删除，删除后按分片 `blob_refs` 做 per-shard blob GC（跨片同 hash 各自保留/清理）。
- 每片自带 `_blobs`：删片目录即连正文一起删干净，不做跨片 blob 去重；本次生产迁移 1,536 个 blob 拷贝（旧全局去重 1,220 个 distinct）。
- 新增「按保留天数每日自动清理」开关（独立于水位/阈值开关）：setting `storage_auto_cleanup_days_enabled`（默认 false）、`storage_days_cleanup_last_run`（YYYY-MM-DD）；`GET/PUT /api/storage/config` 增加 `days_auto_enabled`；后台启动 2 分钟后检查、之后每 30 分钟检查，开关打开且当天未跑过时按各数据集 `keep_days` 清一遍，打开开关时立即异步跑一次；设置页增加对应开关。
- 长保留周期修复：`openUnion` 一次 ATTACH 全部分片会撞 `SQLITE_MAX_ATTACHED=10`（>10 片报 `too many attached databases`）。`traffic/shard.go` 增加 `maxAttachPerUnion=8` 与 `chunkShards`；`Search/Page/Hosts/query` 按 ≤8 片 chunk 查询并在 Go 侧按全局排序/分页/去重合并（Page 为 COUNT 累加、每 chunk 取 `(page+1)*size`；Hosts 聚合 count/max(ts) 后按 last DESC, host ASC；Search/query 按 ts DESC, id DESC 后分页切片）；`Get` 按 id 前缀路由/遍历；`WindowCandidates` 每 chunk 内 LIMIT 后在 Go 侧合并；新增回归 `shard_many_test.go`（17 分片 / 3 chunk 覆盖分页/搜索/Hosts/WindowCandidates 与 0=全清）。
- 既有 bug 修复：`db/commands.go` 中 `TrimLLMRecordsRaw`、`DeleteInterceptPendingOlderThan` 的 `($1 || ' days')::interval` 传 int 导致 pgx 报 `unable to encode 3 into text format for text`，改为 `now() - make_interval(days => $1)`；diskguard 阈值清理恢复可用。
- 迁移工具 `cmd/traffic-migrate`（`traffic.MigrateLegacyIndex`）：全量按旧库在线快照拆分天分片（保留 rowid 以对齐 FTS，拷贝 blob，`.ready` 后校验行数/MAX rowid），停服后可用 `-after-rowid <快照MAX(rowid)>` 增量补最后几行。
- 验证（隔离实验靶场 `/root/artex-lab`，独立 PG `artex_lab`，镜像 v0.4.32）：
  - 单测：`gofmt`、`go vet ./db/ ./traffic/ ./server/`、`go test -count=1 ./traffic/ ./evidence/` 通过（`./server/` 7 个失败为 v0.4.31 基线既有失败）；17 分片长保留回归通过。
  - Day1 任务 #1 `lab-day1-web-renamed` 7m19s：63 exchanges/bodies/FTS/4.47MB；monitor 42 次 API 全 200、无 error/panic；PG 各表写入与 PATCH/PUT/DELETE 正常；原生 `DELETE /api/tasks/2` 成功。
  - 跨天：day16 任务 #3 写 67 条后，容器时区切到 Pacific/Kiritimati（本地 2026-12-17），旧分片 20261216 仍可读，00:01 通过 `POST /api/tasks/3/goals` 追加目标后新建 `20261217` 分片 2 条，PG 各表正常增长；跨片读断言全过（count 70、hosts 聚合、ts 分页无重叠、搜索/body FTS、旧/新详情与 blob、各片 integrity_check ok）；跨片 `DELETE /api/traffic/hosts` 删 localhost 后 day16/day17 的 blob 均清、blob_refs=0、ex=fts=bodies 同步。
  - 存储清理全链路：手动到期删 20261210 分片（1 条、1,081,344B，日志 `到期清理：删除分片`）；按天开关开 + traffic keep=1 后次日自动删 20261216 分片（66 条、1,155,536B）并更新 last_run；`keep_days=0` 全清删 20261217 分片；diskguard 阈值（min_free_gb=60）正常删最旧分片且无 PG 编码报错。
- 生产迁移与切流（2026-12-16）：
  - 全量迁移 18:09:50–18:48:02（2293s，workers=2，源 `/root/artex-backup-20261216/index.sqlite`）：8 个分片 `20261209..20261216` 全部 `.ready`，合计 1,649,262 行 = 源库；blob 拷贝 1,536；`_shards` 13G。
  - 停旧服务后增量追平：`-after-rowid 1929318` 补入 0 行（源库未再写入）；移走 `_index`/`_blobs`/`_delete_staging`，`.env` 切 `rongsec/artex-a:v0.4.32`，compose 重建 `artex-host`，18:52 health ok，容器日志无 legacy/error/panic。
  - 生产验收：登录 200；`GET /api/traffic?size=5` count/total=1,649,262、首条 `1797394925-0005`；hosts 688；`q=yangnong` total 439,257；最旧 exchange `1796791079-0001` 详情 200；抽样 blob 200（380,439B）；tasks total 420；8 片 `.ready`，行数合计 1,649,262、ex_fts 1,581,129、blob_refs 5,190；各片目录合计 13,119,534,038B。
  - 切流后首轮 API 耗时（采样口径为切流启动后首轮、未预热，对比旧版是在迁移 CPU 争用下采样）：health 0.001s、traffic latest 0.123s、hosts 2.288s、tasks 4.649s、`q=yangnong` 14.603s、storage/stats 28.032s；跨片 UNION 相比单库查询有额外开销（旧版同口径 q 12.702s / hosts 1.613s / storage 25.0s），需在报告中如实标注口径差异。
  - 清理：已删除服务器 `/root/artex-backup-20261216`、移出的旧 `_index/_blobs/_delete_staging`、`/root/artex-lab`（容器/目录/`artex_lab` 库）、旧二进制（保留 v0430–v0432）、旧镜像 v0.4.19–v0.4.29（保留 v0.4.30–v0.4.32 + latest）、docker builder cache，及本地旧构建二进制与备份 bundle；服务器根分区 37G → 66G 可用。

## [v0.4.31] - 2026-12-16

### 存储管理：阈值 90% → 暴露 Alarm 阈值（disk_guard_min_free_gb，默认 12G）
- 用户口径：90% 不是触发条件（diskguard 在 !Alarm 时直接 return），去掉该设置，前端直接改 Alarm 值。
- `GET/PUT /api/storage/config`：去掉 `threshold_pct`，改为 `min_free_gb`（读写 `disk_guard_min_free_gb`，
  范围 1..500）。`autoCleanupIfNeeded` 条件改为只认 `st.Alarm`（`if !st.Alarm { return }`）；删掉
  `storageCleanupPct` 与 `settingStorageCleanupPct`；DB 里旧 setting `storage_cleanup_threshold_pct` 已删。
- 设置页存储管理：`可用空间低于阈值时自动清理` + `可用 < [input] GB`（默认 12）。
- 验证：GET config {enabled:true,min_free_gb:12}；PUT 15→GET 15→PUT 12；UI 无「阈值 %」，文案已换；
  settings 表 disk_guard_min_free_gb=12。

### 删除/切库后功能巡检（2026-12-16，VACUUM INTO 换库 + 删 25 万行后）
- API 冒烟全部 200：tasks 419、task#24（done）、findings 903、finding#894（pending）、reports 38、
  report 预览（id 53，63KB）、task-archives、retest-queue。
- 复测真跑：894→retest_pending→7s 队列 running=1→47s 后完成（batch_done=1）→状态回退 pending ✓。
- 页面：设置页/发现页无 JS 报错；quick_check 全量扫描 12 分钟未完成（11GB+FTS），已中止，改功能级验收。

### FTS 重建速率（v0.4.29 那次实测）
- 1,581,124 条 / 8,703s（2.4h）→ 平均约 **182 条/s**；分段速率 101–529 条/s（区间波动大）。
- v0.4.30 分段 2000 行 → 约 11s/段（按均值）；全量仍约 2.4h。仅当累计陈旧 ≥ max(1000, 剩余×5%) 才触发。

## [v0.4.30] - 2026-12-16

### 2026-12-16 10:52 流量 DB 紧凑化（占用 21.1GB → 12.6GB，-9GB）
- incremental_vacuum 每次只收 1 页（尾部页搬不动）→ 改用 `VACUUM INTO` 在线生成紧凑副本：
  耗时 2029s（34 分钟），11.04GB（原 20.53GB，freelist 0，auto_vacuum=2 保留）。
- 校验：exchanges 1,649,257 / bodies 1,650,257 / ex_fts max rowid 1,929,313 / MATCH 抽样
  yangnong 431,606 / 搜索 1.27s（紧凑前 5.67s）。切换：docker stop → 替换 index.sqlite
  → 删旧 -wal/-shm → start（停机约 20-30s）；旧文件已删，磁盘 64G free。
- 代价：VACUUM INTO 快照（10:15:50）之后到停服（~10:52）之间的流量写入丢失（~几 MB，
  当时项目 4 paused 无任务）。storage API 现在：traffic 12.64GB / rows 1,649,257。


### FTS 重建改为「累计陈旧量达阈值才做」（用户要求：快速、不影响业务）
- 上一版 prune 完必全量重建（实测 8703s ≈ 2.4h）→ 改为累计计数：
  `traffic_meta.fts_stale_rows` 累加每次 prune 删除数；阈值 = max(1000, 剩余行数×5%)；
  未达阈值只记日志（`[traffic-fts] 暂不重建：累计陈旧 N < 阈值 M`），陈旧项无害
  （搜索走 rowid IN (SELECT rowid FROM ex_fts ...) 过滤，被删行不在 exchanges 中）；
  达阈值才 RebuildFTSAsync，成功后 stale 归零。
- 重建分段 20000 → 2000 行/事务，缩短每段持 wmu 时间（避免阻塞流量录制太久）。
- 9GB freelist 回收结论：`PRAGMA incremental_vacuum(N)` 实测每次只能回收 1 页
  （尾部页搬不动），唯一途径是全量 `VACUUM`（排他锁 + ~20GB 临时空间，影响业务）→
  **不做**；freelist 页会被后续写入复用，文件不再增长，留待维护窗口处理。

## [v0.4.28] - 2026-12-16

### 发现页：复测并发设置 + 复测队列 + 进度条（用户 2026-12-15 要求）
- 新 finding 状态 **`retest_pending`（待复测）**（db.ValidFindingStatus / status.ts label「待复测」/ 发现表与详情
  页状态下拉、批量标记都含该选项）。
- 标记为待复测 → 进入队列：后台 worker `runFindingRetestQueue`（3s tick）取 `status='retest_pending'` 且无进行中
  复测的 finding，**并发上限 = setting `finding_retest_concurrency`**（默认 2，1..20），走与单条复测相同的
  `launchFindingRetest`（`startFindingRetest` 重构出该 helper 复用）。
- 复测结束：`FinishFindingRetest` — verdict=fixed → fixed；否则若仍是 retest_pending → 回退 `findings.retest_prev_status`
  （入队时记录，`RememberRetestPrevStatus`；缺省 pending），避免停在待复测被反复捞起。新增列迁移
  `EnsureFindingRetestQueueSchema`（`ALTER TABLE findings ADD COLUMN IF NOT EXISTS retest_prev_status`）。
- 进度：settings `finding_retest_queue_batch`={total,done}；入队（patch + batch-status）total+=n（上轮 done>=total 开新轮），
  finishRetest 后 done+=1；`GET /api/exploration/findings/retest-queue` → {concurrency,waiting,running,batch_total,batch_done}。
- 发现页顶部（统计卡上方）新增横条：并发输入框（保存 `PUT /api/settings finding_retest_concurrency`）+
  进度条 + 「已复测 x/y（%）· 待复测 a · 进行中 b」，3s 轮询。
- 实现验证：mark 894 → waiting=1 → 6s 内 worker 启动(running=1, 会话1531, verdict reproduced) → 结束回退
  pending/prev 清空；batch mark 891,890 → total=3, running=2(并发2), waiting=1；done 1→2→3；三题全 reproduced
  回退 pending。UI 浏览器实测顶部条「复测队列 并发 已复测 0/3（0%）· 待复测 1 · 进行中 2」与「待复测」选项可见。

## [v0.4.29] - 2026-12-16

### FTS 清理速度根治（拆两半）
- **prune 不再逐行删 ex_fts**：`deleteWhereNoFTS`（仅删 exchange_bodies/blob_refs/exchanges）。
  实测只删 FTS 500 行 commit 15s/WAL+157MB（FTS5 trigram 写放大），不动 FTS 只删其余 0.54s/+1.3MB。
  实测 prune 22516 条从 20+ 分钟 → **<20s**。
- prune 结束后 **`RebuildFTSAsync`** 后台整表重建 ex_fts：DROP+重建（ftsSchema）+按 rowid 2 万/段
  INSERT SELECT（exchanges JOIN exchange_bodies，按 content_type 过滤 text/json/xml/js）；atomic 防并发。
  （重建期间旧索引被删，搜索降级；完成日志 `[traffic-fts] 重建完成`）
- v0.4.29 实测：`清理 7 天前流量 22516 条` 完成、响应 `{deleted:22516, ok:true}`；
  **重建是否完成/日志 需下一轮确认**（发版时后台仍在跑，WAL 仍在涨）。

## [v0.4.27] - 2026-12-15

### 修复：LLM 录制「清理过期」误清全部 raw 报文
- `storageCleanup` 里对 `BlobCols` 的无条件 `UPDATE ... SET raw_request/raw_response/...=NULL
  WHERE col IS NOT NULL` 已移除（原来不管是否过期，整表大字段全清）；清理只删过期行。

### 清理空间回收（占用不降）
- 根因：删行后从未做 FTS 合并 / incremental_vacuum / leaf checkpoint / blob GC，SQLite 文件不缩。
- `PruneOlderThanCtx` 收尾新增 `finishPrune`：reclaimChunk(FTS merge+incremental_vacuum) →
  `wal_checkpoint(TRUNCATE)` → `gcBlobs`。
- 实测：清理后 DB 21.39G→21.02G（-370MB，部分 vacuum 生效），WAL 1.56G→0（TRUNCATE）；
  freelist 仍 97,254 页（~400MB），还要完整跑完一次收尾。

### 清理速度（未根本解决，已定位根因）
- 改：prune 用独立连接 `PRAGMA synchronous=NORMAL` + `wal_autocheckpoint=0`，批间提交保留。
- **实测 commit 仍是瓶颈：500 行一批 commit 写 WAL 161.8MB、21.75s**。不是 fsync（NORMAL 后
  仍 18s），而是 **FTS5 trigram 全文索引的删除写入放大**（`fts` 语句 0.04s，脏页在 commit 落盘）。
  磁盘 fdatasync 基准 32.9 MB/s → 折算 ~25-35 行/秒。
- 待办：要根治需改 FTS 删除策略（如 bulk 清理后重建/跳过 FTS 删除、或把 FTS 独立成可丢弃索引）。

## [v0.4.26] - 2026-12-15

### 阅读者阈值 75/85 + 服务端强制
- 采纳阈值：同项目 60 → **75**、跨项目 75 → **85**（常量 `readerThresholdSameProject/CrossProject`）。
  judge 返回值、触发消息、工具描述、adopt 校验全部引用同一常量。
- `adopt_related_task` 服务端硬校验：score < 阈值直接拒绝（此前只拦 <40，低分采纳靠模型自觉）。
- 数据依据：旧阈值下同项目 62-74 分这档 adopted 24 / dismissed 19（噪音带）；≥75 的 79 对保留。
- reader 默认提示词升级 **V16**（`upgradeReaderPromptV16`，仅替换未编辑过的默认正文）：
  门槛 75/85 + **候选必须全部出结论（adopt/dismiss 二选一，不许留 candidate）**。

### 清理不再大事务阻塞
- `traffic.PruneOlderThan` → `PruneOlderThanCtx` + `pruneBatch`：每批 500 条独立小事务提交，
  wmu 每批释放（原来整段持锁 + 单事务 commit，21 万条卡死启动）；白名单 host 改 SQL 排除。
- PG 数据集（llm/activity/intercept）清理改 `deleteWherePG` 分批 5000 删除（不再一条大 DELETE）。
- `storageCleanup` 超时 60s → 10 分钟；autoCleanupIfNeeded 同步支持分批/ctx。

### 实测（用户授权删流量）
```
流量 1,929,256 → 1,687,756（删 241,500 条；多次调用，每次被 10min 超时中断后已提交保留）
health 全程 200、延迟 <1ms（清理不再阻塞服务）
单次速度：首次 182k/10min(~300/s)，后续 ~23-30/s（SQLite 大表删除慢，10min 上限会断，需多次触发）
提示词 DB: V16(1573 字符) has_new_th=t has_force=t ✓
```

## [v0.4.25] - 2026-12-15

### 阅读者 / 判官
- **判官单候选超时跟随 reader agent 的 run_seconds**（当前 2400s），不再写死 180s
  （此前 1048 次判定在 180s 被掐断）。
- **方案 A：已 adopted 的 pair 不再重复调 judge**。`buildOneAnchor` 里遇到
  `adopted` 且 `linkNeedsRejudge`（出现新命中键）时，直接把新命中并入
  `task_intel_links.matched`（`extendAdoptedLink`），跳过「读两张完整图重新打分」。
  此前 1947/1989 次判定打在已决策 pair 上（38↔28 判过 157 次）。
- **agent 改名**：`reader` 的显示名「跨项目阅读者」→「阅读者」（seed 字符串 +
  `reconcileReaderAgentNames` 换 flag v9 存量化）。评分标准未变：judge 仍按
  pair 是否同项目给 `same_project=60 / cross_project=75`（抽查 adopted 105+2 对
  全部 ≥ 阈值，0 条低于阈值）。
- **planner 提示词**：新增「hint 必须尽快收口（硬性要求）」——hint 只有两个结局：
  被使用（建 borrow 意图 / steer_work）或被废弃（complete_hint 标掉），不许挂着
  等下一轮；无超时自动清理。

### 存储管理
- 去掉「流量捕获」卡片里的「保留天数」输入（只留 host 白名单）；保留天数统一走
  存储管理的 `storage_keep_days_traffic`（`storageCleanup` / `autoCleanupIfNeeded`
  共用）；移除 settings API 的 `traffic_retention_days` 字段。
- **流量（Dir 型）清理实现**：`storageCleanup` / `autoCleanupIfNeeded` 不再拼
  `DELETE FROM ` 空表名（原来直接 SQL 报错），改走 `traffic.PruneOlderThan`。
- **流量 24h 新增**：`dirStats` 补 `SELECT COUNT(*) FROM exchanges WHERE ts > now-24h`
  （原来 Dir 型写死 0 → 页面恒显示 —）。实测流量记录 +3.00 GB / 267,344 条。
- **启动不再同步清理流量**：22G SQLite 上删 21 万条大事务会阻塞启动（v0.4.24 实测卡死，
  SIGQUIT 栈停在 `PruneOlderThan(…,7,…)`）。改为只由存储管理手动清理 / 磁盘水位触发。

### 报告
- `FindingsForReport` 加 `f.status='pending'` —— 报告只按当前任务的**待处置**生成
  （显式 finding_ids 仍可指定）。done 任务当前 195 条 pending / 37 个任务有 pending。

### 验收
```
reader name      = 阅读者 ✓
storage traffic  rows=1929256 last24h_rows=267344 (+3.00 GB) keep=7 ✓
storage cleanup  traffic keep=365 → 200 {ok:true, deleted:0}（不再 SQL 报错）✓
设置页           无 #traffic-days 输入；有 host 白名单 + 提示去存储管理 ✓
v0.4.25          health ok，启动 ~40s（v0.4.24 因同步清理卡死）✓
```

## [v0.4.23] - 2026-12-14

### 报告归档（按用户口径定型）
- **恒定只列「已收官且产出过漏洞」的任务**：`ListReportTreeRows` 增加
  `t.status='done' AND EXISTS(finding)`；`ListTasksWithoutTaskReports` 同步加 `status='done'`。
  未收官任务不进归档（还没定稿）。
- **任务行最右新增报告状态三态标注**（`ReportStateBadge`）：
  - 有 done 报告 → 绿色「已有报告 N 份」
  - 有 pending/running → 蓝色「正在生成」
  - 都没有（含报告被删）→ 红色「暂无报告」
- **删除只删报告**：前端只把真实报告 id（`< TASK_OFFSET`）传给 `delete-batch`，
  伪 id（无报告任务）在后端返回「报告不存在」且不触碰任务。已实测：传伪 id 后
  项目任务数 411 不变。

### 验收
```
树中任务数        35  = DB 的 done+finding 35
徽标分布          已有报告 31 / 正在生成 0 / 暂无报告 4
被删报告的任务    #23 #24 #28 #29 均在列表，标「暂无报告」
删除边界          伪 id → deleted:0 / 报告不存在；任务数 411→411
浏览器            无 JS 错误
```

## [v0.4.22] - 2026-12-14

### 修复（回滚 P5 的错误改动）
- **任务详情页链接恢复**：v0.4.15 的 P5 误把全站 20 处 `/function/tasks/detail?id=`
  改成 `/function/projects?task=`，导致「项目与任务」页点任务只是原地跳自己、进不去详情。
  任务详情页并未废弃，全部改回；同时恢复被误删的 `&tab=findings` / `&tab=graph` 参数
  （facts 端点表、情报补充、项目大图三处）。
- 审批来源链接同步恢复为 `/function/tasks/detail?id=<task>&approval=<id>`。

> 说明：被废弃的是任务**列表页** `/function/tasks`（已并入「项目与任务」），
> 任务**详情页** `/function/tasks/detail` 一直保留。

## [v0.4.21] - 2026-12-14

### 修复（报告归档口径修正，覆盖 v0.4.16 的过度删减）
- **归档树重新涵盖所有产出过漏洞的任务**：v0.4.16 误把「有 finding 但无报告」的任务
  从树里删掉，导致删除某任务的报告后该任务直接消失、无法再重新生成。
  恢复 `ListTasksWithoutTaskReports` 补入：有 finding 的任务一律进树。
- **报告数不再虚增**：补入的任务 `Reports` 为空、`counts` 全 0，前端显示「无报告」徽标
  且不渲染 0 计数徽标。实测 44 个任务 / 37 份报告 / 11 个无报告。
- **无报告任务点击有明确反馈**：伪 id（TASK_OFFSET+taskId）不再发注定 404 的预览请求，
  改为提示「勾选它并点『重新生成』，会按它的 findings 生成一份」。

## [v0.4.19] - 2026-12-14

### 修复
- **暂停项目的任务不再显示成「排队/待发车」**：`resolvedTaskStatus` 原判定
  `Paused && FirstRunAt==0 → queued_departure` 会把项目暂停批量置为 paused 的
  历史排队任务显示成待发车。改为同时要求 `QueuedAt==0`（从未入过队）才算待发车；
  项目暂停的批量更新与内存同步保留 `queued_at` 作为入队证据。

## [v0.4.17] - 2026-12-14

### 修复（项目暂停/恢复状态机，用户实测不通过后的二次修复）
- **暂停项目不再漏掉排队任务**：`pauseProjectTasks` 原本 `if row.Queued ... continue`
  直接跳过排队任务，导致项目暂停后 dispatcher 仍从 FIFO 把它们拉起来跑，
  且恢复时 `ProjectPausedTaskIDs`（要求 `paused_by_project=true`）查不到。
  改为 `DB.PauseQueuedTasksByProject` 批量落库 + 内存同步（`SyncProjectQueuedPausedInMemory`）。
- **调度出队硬拦暂停项目**：`reconcileConcurrency` 出队循环此前只看全局 slots、
  不检查任务所属项目状态。增加 `PausedProjectIDs()` 过滤，双保险堵住
  「项目暂停但任务在跑」。
- **恢复项目前对齐内存**：新增 `Manager.ForcePausedInMemory`。`ProjectPausedTaskIDs`
  从 DB 查出的任务在内存里可能仍是 queued（批量 SQL 不走 `applyTaskControl`），
  `admitTaskWhen` 的 `requirePaused` 检查读内存会直接拒绝，导致「恢复拉不起来」。

## [v0.4.16] - 2026-12-14

### 修复
- **报告归档树只列真正有报告的任务**：此前把「有 finding 但未收官/无报告」的任务也补进树，
  出现「34 任务 / 34 报告」假象，点预览报 404「报告任务不存在」。未收官任务不再进归档树。
- **项目暂停后任务显示"排队"、继续后拉不起来**：
  - 恢复任务前先 `engine.Run` 建立 planner/worker session——否则 `ReadyFor=false` 让
    "继续"变成"重新入队"，进队列后因并发槽占满再也不启动；
  - 启动时对已准入但引擎处于 Pause gate 的任务显式 `Resume`——`Run()` 对已 started
    的任务只 Notify、不清 gate，导致任务卡在「非排队/非暂停/非终态」却不跑的僵尸态。

## [v0.4.15] - 2026-12-14

### 性能
- **`/api/tasks` 真分页**：`limit`/`offset`/`project_id`/`status` 生效，先过滤再构 DTO，
  响应带 `total`。此前 `limit` 被完全忽略，每次返回全部任务（419 个 / 400KB）。
- **`/api/projects` 去重**：`CreateTaskSheet` 改为抽屉打开时才拉 profiles/companies/projects；
  `interceptPending` 加 3s 单飞缓存，避免侧栏与仪表盘同一帧重复请求。
- **token 用量接口**：`days=365` 按天聚合 200k 行耗时 0.53s；加 60s 缓存 + `idx_llm_usage_ts` 索引。

### 修复
- **旧任务页链接收敛**：全站 21 处 `/function/tasks/detail?id=` 改为 `/function/projects?task=`；
  项目任务树支持 `?task=` 自动展开/翻页/高亮定位。修复"点阅读者关联任务跳废弃页"。
- **删除项目级并发废弃逻辑**：`projectOccupiedSlots`、`resumeProjectBacklog` 的 budget 分支移除；
  任务恢复统一走全量 + 全局 FIFO 排队。DB 的 `projects.concurrency` 列保留不删。
- **MITM 日志降噪**：`EOF`/`context canceled` 等目标侧正常断连从 ERROR 降为静默，
  此前占 53% 日志且带完整 goroutine stack。

### 新增配置
- **系统配置 → 实验功能**：noa 压缩新增 4 个可调参数（上下文窗口、催压阈值、
  尾部保留 token、最小压缩区间），留空用 norma 默认；启动时注入 resolver，每 run 读。
- **系统配置 → 流量捕获**：新增流量保留天数（默认 30，0=不清理）与永久保留 host 白名单；
  启动时按 `exchanges.ts` 清理过期记录，复用既有级联删除与 blob 引用保护。

### 数据
- 删除外网项目 567 个冗余任务（260 个同 host 同服务 + 307 个无服务），任务数 978 → 411。

## [v0.4.14] - 2026-12-11

### 修复
- **项目恢复后不拉起「因项目暂停而暂停」的任务**：`projectsResume` 原来按项目并发额度
  只恢复前 budget 个，其余保留 `paused_by_project` 等「下次」，而任务非终态、终态钩子
  也触发不到——这批就永久停在 paused，用户看到「项目在跑了，旧任务还躺着」。
  现在改为**无条件全部恢复**：额度内的直接开跑，超额的由 `admitTaskWhen` 转 queued 排队
  （该进行进行、该排队排队），不再有「留在 paused 等下次」这条死路。
- **`first_run_at` 从不写入**：`stampFirstRun` 对「没设超时」的任务直接 return，
  实测库里 1029 个任务该字段全为 NULL。而 `resolvedTaskStatus` 用
  「`paused && FirstRunAt==0`」判定「待发车」，于是任何跑过又被置停的任务都显示成
  「待发车」，且不被认作终态、自动报告的终态流程也走不到。现在无条件盖章
  （`deadline_at` 仍只在带超时的任务上算）。
- `projects.go` 一处 `log.Printf` 参数个数不匹配（go vet 报的历史遗留）。

### 变更
- **筛选/搜索条件持久化补全**：「发现」页加 `search`、「任务」页加 `query` + `page`
  （两页此前已有 localStorage 持久化，但漏了搜索词，切页回来要重敲一遍）。

### 数据修复
- 用 `activity` 中每个任务最早的活动时间回填 `first_run_at`（21 个跑过的任务），
  回填后「假待发车」归零。


## [v0.4.13] - 2026-12-10

### 修复
- **已完成/跑过的任务显示成「待发车」**：`stampFirstRun` 原来对「没设超时」的任务
  直接 return，导致 `first_run_at` 永远是 NULL（实测库里 1029 个任务全为 NULL）。
  而 `resolvedTaskStatus` 用「`paused && FirstRunAt==0`」判定待发车 —— 于是任何
  **跑过又被置停**的任务都显示成「待发车」，看起来像从来没跑过；又因为它不被认作
  终态，自动报告的终态流程也走不到。
  现在 `first_run_at` 无条件盖章（`deadline_at` 仍只在带超时的任务上算）。
- **历史数据回填**：用 `activity` 里每个任务最早的活动时间回填 `first_run_at`
  （21 个跑过的任务），回填后「假待发车」归零。


## [v0.4.12] - 2026-12-10

### 修复
- **planner 会自己读源码、绕过专项 skill**：实测任务里 planner 直接
  `Bash sed -n 300,370p db/asset_dsl.go` 逐文件读代码，既没派意图给 worker，
  也没加载 `source-code-hunting`、没用 `repo_map.py`——只读了几个文件就下判断。
  `plannerSurfaceRouting` 重写为：明确禁止自己 sed/grep 逐文件读，规定意图 summary
  必须点名「加载 source-code-hunting + 用 repo_map.py 建图 + 记一条 fact」。
- `plannerSurfaceRouting` 文案还停在撤回前（仍提 app/小程序/k8s/中间件），一并改掉。

### 验证
- 修复后完成端到端实证（任务 1042）：planner 派意图 → worker `Skill(source-code-hunting)`
  → 自己 `find` 到 repo_map.py → 跑两次测绘 → 按测绘结果逐类 grep + 读文件核实。


## [v0.4.10] - 2026-12-10

### 撤销
- **移除 C2 与 payload 生成器**：`cmd/artex-c2`、`cmd/payloadgen` 及测试机上的
  二进制、验证脚本、运行时状态全部删除。理由：这部分不进入产品范围。

### 修复
- **`agent_triggers` 补唯一约束 `UNIQUE(agent_key)`**（含幂等迁移块）。
  此前这张表没有唯一键，任何「DELETE + INSERT 重建」的迁移都会静默丢掉用户配置——
  reader 的 `on_project_graph` 就是这样丢过一次，导致阅读者整体停摆。
- `CreateTrigger` 改为 `ON CONFLICT (agent_key) DO UPDATE`，重建不再依赖先删后插。


## [v0.4.8] - 2026-12-10

### 新增
- **`register_artifact` 工具（worker 可用）**：把测试中发现的材料登记进第三方资产。
  三种完整度写 `meta.completeness`：`full`（有包可静态审计）/ `partial`（只有 AppID、二维码、
  下载链接）/ `pointer`（只有名字）。同一任务同 kind 同名会更新而非重复插入。
- **材料发现指引（段 [F]，代码固定注入）**：页面里的 **app 下载跳转链接**、**小程序二维码**、
  `.wxapkg`、泄露源码、只有一个 AppID/包名——五种情形分别要求"先落盘、再 register_artifact、
  然后才谈测试"，并规定只有线索时也要登记（completeness=partial/pointer），不许只写在 fact 里。

### 为什么
APP/小程序/源码是「材料」不是「目标」：没有登记动作时，解包完就丢了，人工既看不到落盘
位置，也看不到从里面提取了什么。二维码尤其典型——它只带 AppID 和页面路径，**不含包**，
必须显式标注 partial 并说明"需人工提供 wxapkg 或走抓包路线"。


## [v0.4.7] - 2026-12-10

### 新增
- **任务详情「第三方资产」标签页**：任务级的 APP / 小程序 / 源码包等**测试材料**展示与管理。
  - 两个来源：`discovered`（测试中 agent 发现）、`uploaded`（人工上传）
  - 列：类型 / 名称 / 来源 / 大小 / 落盘目录 / 详情（meta 里放提取出的 hosts、paths、appid、package）
  - 上传落盘到 `<dataDir>/tasks/<id>/artifacts/`，自动算 SHA-256、按扩展名推断 kind
  - 删除只删记录、不删落盘文件
- 新表 `task_artifacts`（**刻意不进 assets**）：assets 是「被测目标」，进范围与覆盖度分母；
  这些是「材料」，是接口与密钥的来源，混进去会污染范围统计。
- 新 API：`GET/POST /api/tasks/{id}/artifacts`、`POST .../artifacts/upload`、`DELETE .../artifacts/{aid}`。


## [v0.4.6] - 2026-12-10

### 新增
- **专项面路由（提示词写死，代码固定注入）**：worker 段 [E] 按资产类型强制加载 skill——
  小程序/`.wxapkg` → `mini-program`；APK/IPA → `apk-reverse`；源码/仓库 → `source-code-hunting`
  （先用 `repo_map` 测绘）；k8s/容器/云元数据 → `cloud-k8s-hunting`；Redis/MQ/ZK/Nacos/ES/Mongo
  → `java-middleware-hunting`。**不加载 skill 直接按 Web 流程硬打 = 未完成意图**；
  材料缺失必须记 fact 说明缺什么，不许静默跳过。
- **planner 专项意图指引**：看到非 Web 资产要派「对 <材料路径> 做专项审计：加载 <skill>」类意图，
  不要派「对这个 URL 做 Web 扫描」（这类目标没有可直接打的根 URL）。
- **`repo_map` 源码测绘脚本**（`skills/source-audit/scripts/repo_map.py`）：目录+入口+危险面索引
  +依赖清单+关注点命中，`--json` 可结构化输出。补在上游 `source-code-hunting` skill 的
  `scripts/` 下（上游只有方法论、没有测绘脚本）。

### 说明
上游 `data/skills` 已经有 39 个专项 skill（`mini-program` / `apk-reverse` / `cloud-k8s-hunting` /
`java-middleware-hunting` / `source-code-hunting` / `smart-contract-audit` / `wireless-hardware-attack`
/ `active-directory-attack` / `ai-llm-app-attack` 等），本次**不再重复造**，只补路由与缺失的测绘脚本。


## [v0.4.4] - 2026-12-10

### 变更
- **阅读者的数据源扩到「所有任务」**：跨项目候选原先只连 `status='active'` 的项目，
  归档项目的情报被排除；按用户口径改为「不管项目状态，只要任务没删、且 `reader_visible` 允许」。
  同项目分支本来就覆盖全部未删除任务，无需改。
- **去品牌化断言范围收窄**：只断言本平台标识（ARTEX）；上游项目名不属于我们的品牌面，
  提示词里引用上游经验是允许的，不再误伤。


## [v0.4.3] - 2026-12-10

### 新增
- **「目标递回物一律不可信」统一防御段**（`untrustedInputSpec`，代码固定注入、DB 编辑丢不掉）：
  覆盖四条反制路径——管道执行（curl|bash / base64 -d|sh）、反序列化（pickle / Java 流）、
  安装目标侧提供的包、提示词注入。注入到 worker / planner / mainagent 三个跑任务的角色，
  pentest 的内置种子同步带上。思路来自 Pojun 的 honeyguard：不替代运行时隔离，
  但把「目标会反制」写进默认假设。
- **去品牌化测试**（`agent/target_identity_test.go`）：断言所有内置提示词正文不含
  平台标识（ARTEX / Pojun / 破军），避免变成目标侧蓝队的假 IoC；另有一条测试校验
  防御段必须覆盖上述四条路径，防止后续改动把口径改丢。

### 变更
- worker 的搜索引导写回代码种子（此前只改在 DB，重新播种会丢）。


## [v0.4.2] - 2026-12-10

### 新增
- **「关于」页（系统 → 关于）**：项目定位与授权提醒、9 张能力卡（项目-任务两级 / 探索图 /
  阅读者 / 审批澄清 / 证据链 / 上下文压缩 / 漏洞情报 / 工具底座 / 流量留痕）、
  ASCII 架构一图、技术栈与许可。版本与平台徽标实时读取 `/api/health` 与 update check。


## [v0.4.1] - 2026-12-10

### 新增
- **项目创建支持「仅创建不执行」**：批量下发接口加 `no_launch`，任务落库后置暂停（待发车），
  不自动入队；项目表单底部新增同名按钮（有资产时出现，与「创建并下发 N 个任务」并列）。
- **worker / planner 提示词补搜索引导**：worker 原先 1364 字里完全没有搜索相关表述，
  现增加「查资料（两个通道）」段落——`search_vulns` 查组件漏洞库（NVD/GHSA/KEV）、
  `web_search` 查外部情报（CVE 细节/厂商公告/利用方式），并强调二者只是线索、不能替代实际触发。
  planner 的 `search_vulns` 提法统一为 `search_vulns / web_search`。

### 修复
- **存储管理「流量记录」恒为 0**：流量并不落 PG，而是 `data/traffic/`（index.sqlite + _blobs，
  实测 4.3GB / 68 万条），`storageTables` 却指向不存在的 `traffic` 表。改为目录口径统计
  （`dirStats`：目录字节数 + SQLite `flows` 行数），界面才能反映真实占用。
- **存储管理「任务活动」24h 增量恒为 —**：activity 表时间列是 `created_at`，配置写成 `ts`，
  SQL 一直失败。已修正，并给失败补日志。


## [v0.4.0] - 2026-12-09

首个「完善版」。相对 v0.3.61 收口了两处遗留，把「干净拉取 → 起服务 → 工具齐全」这条链路做成闭环。

### 修复
- **nuclei 模板落位**：base 里改为 `nuclei -update-templates -ud /app/nuclei-templates` 并校验 yaml 数 > 0
  （旧写法裸跑 `-update-templates`，构建期 HOME=/root 与运行期 HOME=/app/data/home 不一致，
  且 `|| ls` 让「0 个文件」也算成功——干净环境实测镜像里模板是空的）。
- **run.sh 播种模板**：新增 `ensure_templates`，容器起来后把 `/app/nuclei-templates`
  拷进 `$DATA_DIR/home/nuclei-templates`，`host-tools` 才能认到「nuclei 模板」这一项。
- **run.sh 受限环境健壮性**：清理临时文件加 `|| true`，不再因 `rm` 失败在 `set -e` 下中断启动
  （实测某些沙箱会给 rm 注入保护 shim）。

### 新增
- **「版本与更新」内新增 GitHub Token 配置项**：密码框输入，保存到 `settings.vulnintel_github_token`，
  与 `docker/.env` 的 `ARTEX_GITHUB_TOKEN` 同源；.env 已在 .gitignore 中，token 不入库。

### 修复
- **检查更新被 GitHub 限流（60 次/小时）**：`selfupdate.NewClient` 增加 token 参数，
  用 `authTransport` 给请求加 `Authorization: Bearer`，额度提到 5000 次/小时。
  token 从 `vulnintel_github_token` 读取，与漏洞情报的 GHSA / GitHub PoC 两个源共用。
- **漏洞情报多源共用同一 token**：GHSA（`api.github.com/advisories`）与
  GitHub PoC 聚合（`api.github.com/search/repositories`）都声明 `credential_setting=vulnintel_github_token`；
  未配 token 时按匿名额度访问，不阻断同步。

### 验证
- 干净环境 `git clone --branch v0.4.0` → `./run.sh` → 容器 healthy → `/api/system/host-tools`
  **54/55**（仅 evil-winrm，Ruby gem 原生扩展在 bookworm 上编译失败，明确不作为阻塞项）。

### 累计（v0.3.61 起）
工具底座镜像分层（`artex-base` + 应用层 3 分钟构建）、55 项工具目录对齐、
「仅创建不执行 → 待发车」、存储管理 24h 增量列、阅读者裁判 JSON 解析重写（不再写死 max_tokens）、
reader 触发器恢复、报告下载不含 PDF、保留天数默认 7 天、`/api/llm/test` 全字段兜底、
SearXNG 默认 8088 与国内引擎、前端预构建（镜像不再 npm ci）。


## [v0.3.61] - 2026-12-09

### 新增
- **工具底座镜像分层**：新增 `docker/base/Dockerfile` 构建 `artex-base`（apt 工具层 + LibreOffice + 中文字体 + Node/Playwright + NetExec + hostbin 15 件 + uv/cryptography + nikto/dirsearch/wafw00f/bloodhound-python/searchsploit/radare2/ligolo-ng/metasploit/SecLists/nuclei 模板），应用镜像改为 `FROM artex-base`，只叠加二进制与 skills。发版不再重装工具层，应用镜像构建从 10+ 分钟降到 3 分钟。
- **host-tools 目录对齐 55 项**：`/api/system/host-tools` 现在能对出 54/55（仅 evil-winrm 缺，Ruby gem 原生扩展在 bookworm 上编译失败）。
- **「仅创建不执行」与待发车**：新建任务抽屉拆成「创建并启动」「仅创建不执行」两个按钮；后者只落库并置停，任务进入 `queued_departure`（待发车），在列表点闪电「启动」才开跑。
- **存储管理新增「24h 新增」列**：`/api/storage/stats` 增加 `last24h_rows` / `last24h_bytes`（按 24h 新增行数 × 平均行字节估算），表格在「占用」「行数」之间展示，>100MB 标黄。
- **SearXNG 默认端口改 8088**：与 `docker-compose` 的 8088 映射一致，修复「配了 18080 却搜不到」。

### 修复
- **阅读者裁判 JSON 解析**：`parseReaderJudgeJSON` 重写为逐字符括号配对扫描，跳过 thinking 里的伪 JSON、容忍输出截断，修复 `invalid character 'c'/'i'` 与 `unexpected end of JSON input`（此前 3 个候选全部 ERR，阅读者因此停摆）。
- **裁判不再写死 max_tokens**：改为 0（不发送上限，由服务端默认），避免推理模型思考阶段被截断。
- **阅读者彻底停跑的根因**：`agent_triggers` 里 reader 所有触发条件（含 `on_project_graph`）全为 false，前端显示「（无条件）」实为永不自动触发；已开启图变更触发。
- **报告下载不再打包 PDF**：`download-batch` 移除 PDF 缓存条目；删除报告仍连带清理 PDF（`removeReportArtifacts` 保持）。
- **存储管理保留天数输入框**：`keepDraft` 改存字符串，修复删末位被 `Number('')||0` 归一成 0、光标跳动导致「最后一位改不了」；四类数据集默认保留天数统一为 **7 天**。
- **`/api/llm/test` 只传 profile_id 时不读全字段**：此前只补 `api_key`，`provider/base_url/model` 留空落到默认 anthropic，测试必失败；现在按「请求显式值优先，缺的用 profile 兜底」。
- **LLM 录制页顶部重复的存储管理条**移除（与「系统配置 → 存储管理」重合），保留磁盘水位告警。
- **SearXNG 默认引擎超时**：duckduckgo / google cse 在本网络稳定 timeout 导致 results 恒空，改用 bing/baidu/sogou/360search 并禁用前两个。

### 工程
- 应用镜像前端改为**预构建产物**（`COPY web/out`），不再在镜像内 `npm ci` + `next build`（低内存机器 OOM：exit 146）。
- `docker/.dockerignore` 允许 `web/out` 进入构建上下文；移除 `docker/docker-compose.local.yml` 临时覆盖文件。
- 清理本地/部署机测试靶场与构建缓存，重新做干净拉取验证。


## [v0.3.16] - 2026-12-05

### 新增
- **磁盘水位守护**：定时检查 data 分区，低于阈值（默认 12G）按「清 LLM 原始报文 → 删超期审批 → 删最久远流量录制」逐级降级清理，三级后仍不足只告警不删业务数据。起因：磁盘写满导致 PostgreSQL checkpoint 损坏、数据库只能重建（2026-12-04）。
- **LLM 录制页自动清理**：开关 + 保留天数 + 「近 24 小时新增占用 / 总计」显示 + 磁盘水位告警条；保存后立即按新策略清理一次。
- **镜像自带 SearXNG**：compose 增加 `searxng` 服务（profile `search`），默认绑 `127.0.0.1:18080`，与设置项 `searxng_url` 默认值一致；用户 `compose up` 即自带网页搜索后端。
- README 增加「只用镜像（不克隆源码）」部署方式与版本约定。

### 修复
- **Dockerfile 构建顺序**：`go mod download` 前先 `COPY third_party/norma`，修复从干净仓库构建时报 `reading third_party/norma/go.mod: no such file`。
- **LLM Base URL 去重**：`base_url` 已以 `/v1` 结尾时（内网网关常见写法）不再重复拼 `/v1`，修复 `/v1/v1/models`。
- **澄清输出**：max_tokens 提到 4096 + 空输出重试一次 + 截断 JSON 的按字段容错解析（`parseClarifyFields`），修复「待审批看不到四问」。

### 工程
- `.gitignore` 忽略本地交叉编译产物；新增 `local-deploy/`（Docker Desktop 本地部署）。
- 镜像 tag 改为语义化版本发布（`v0.3.16` + `latest`），不再使用 `hs.XX` 临时号。


## [v0.3.16-hs.105] - 2026-12-03

### 报告中心「对话改脚本」面板上线 + 日期跑偏修复

- 前端：模板详情右栏新增「对话改脚本」tab（脚本编辑/对话/自动预览/保存/
  重新载入），默认选中；原「模板配置」对话保留为第二个 tab。
  - 对话 → 服务端只回替换片段并应用 → **自动试渲染**到下方 iframe（PDF）；
  - 预览走临时目录，渲染完即删（不保留文件）；
  - 保存写入模板对应 skill 同目录（`skills/<skill>/build_report.py`），旧版
    自动备份 `.bak.<时间戳>`。
- 后端：脚本默认位置改为「skill 同目录优先」（模板已蒸馏 skill 时）。
- **修复日期跑偏**：hs.95 的强制左对齐误伤了封面日期/封面标题（原本居中）——
  `_set_para_text` 不再改对齐，只在正文/证明段落显式左对齐。
- 模板 #1 的脚本已同步为最新渲染器（封面居中 + 样式二报文框 + 左对齐修复）。
- 浏览器验收：选中模板 → 输入修改要求 → 35s 后自动预览出 PDF → 「有未保存的
  修改」→ 保存 toast 成功；生成报告封面日期居中、正文样式二正常。

## [v0.3.16-hs.102] - 2026-12-03

### 一模板一脚本：模板专属渲染脚本 + 对话式修改（端到端打通）

- DB：report_templates 新增 script_path（相对 dataDir，默认 skills/report-t<id>/
  build_report.py）；schema.sql 建表 + ALTER 兼容旧库。
- 生成：buildReportInput 检测模板脚本 → GenerateDocx 优先用该脚本
  （argv 三个绝对路径），失败/缺失回退内置渲染器。
- API：GET/PUT /api/report-templates/{id}/script（读写、旧版自动备份）、
  POST .../script/chat（对话改脚本：输出 edits JSON 差异指令，服务端逐条
  应用并校验唯一命中）、POST .../script/preview（用未保存脚本试渲染 → PDF）。
- 关键修复：LLM 输出上限 1024→32768（此前 37KB 脚本必被截断）；差异式编辑
  替代整份重写（模型输出 375 字即可改一处）。
- 端到端实测（模板 #17「脚本验证模板」）：GET 初始化脚本 → 对话把
  「3.2.N」改成「【漏洞 N】」→ 试渲染 PDF 标题已变 → 保存（37608B + .bak）
  → 按模板生成报告 #39（日志「模板专属脚本渲染」，PDF 5 处【漏洞、0 处 3.2.）。

## [v0.3.16-hs.97] - 2026-12-03

### 报文框改为「样式二」+ 过滤自动合成图 + 左对齐

- 报文框按 burp-shot-styles.html 样式二重做：1x2 嵌套表格 = 灰底标题条
  （「请求 / Request」「响应 / Response — HTTP/2 200」）+ 白底等宽正文 +
  #999 细框；去掉多余的「请求：/响应：」纯文本行。
- 报告渲染跳过 finding_evidence_images.source=auto 的历史报文合成图（黑底
  Burp 图与文本框重复）；人工上传截图仍保留。
- template_filler 全部写入段落强制左对齐（模板两端对齐会把「入口点：…」拉开）。
- 真实验收：报告转 PDF 转图逐页检查——第 13 页请求/响应均为样式二文本框、
  无黑底图、左对齐正常。

## [v0.3.16-hs.94] - 2026-12-03

### 方案 A：报告模板 skill 随包携带 docx 原件

- 导出（to-skill）：模板原件复制到 `<skill>/assets/<文件名>`，template.json 新增
  `docx_file` 字段；复制失败只告警不影响配置导出。
- 导入（from-skill）：读 docx_file（限定在 skill 目录内，防穿越）→ 落盘到
  `data/templates/<skill>-<文件名>.docx` → draft.docx_path 带回，前端导入时
  自动写进模板（前端已支持）。
- 此前 skill 只带配置不带原件，跨机导入后报告降级为「按章节重建」、版式丢失。
- 实测：导出后 assets/1-xx系统渗透测试报告.docx（71625B）+ docx_file ✓；
  from-skill 返回 templates/<skill>-<文件名>.docx 且文件已落盘 ✓。

## [v0.3.16-hs.93] - 2026-12-03

### 报告模板填充（template_filler）五项修复

- **日期**：审阅表「审阅时间」列、修订表「日期」列、1.4 检测时间「系统测试时间」
  全部刷成报告生成当天（此前是模板静态日期 2026年8月17日）。
- **系统名称列**：详细漏洞统计不再用 finding.asset（常是 URL），改用系统名。
- **报文框**：底纹/边框加深（EDF0F5 / 9AA5B1），打印可辨；实测真实报告 24 个
  报文框正常渲染。
- **修复建议重复**：无结构化复现时只取 report_md 的「复现/证据」章节，修复建议/
  危害/根因/备注章节不再进入漏洞证明单元格（此前整篇摊平导致重复）。
- **备注元信息**：「证据已绑定 N 条真实 HTTP 流量（version=1）…」这类工具元信息
  行自动过滤，不再进入报告正文。
- 真实报告实测：日期全对、系统名称=UniAuth、24 个报文框、无元信息、修复建议
  每漏洞仅一次。

## [v0.3.16-hs.92] - 2026-12-03

### 修复：按任务生成的报告没用模板（按章节重建）

- 根因：buildReportInput 只在 job.TemplateID>0 时取模板；generate-task-batch
  直接 InsertReport(template_id=0) 跳过了默认模板解析 → tmpl=nil → 报告走
  「按章节重建」（内置样式），丢掉上传件版式。
- 修复：buildReportInput 在 template_id 缺省时回退 ResolveTemplateIDBySettings(0)；
  generate-task-batch 入队时显式解析默认模板写入 job。
- 实测：任务 7 重新生成 → 报告 #23（template_id=1）日志「模板填充渲染:
  template=/app/data/templates/1-xx系统渗透测试报告.docx」✓。
- 旧 #19-#22（无模板版式）需删除后重新生成。

## [v0.3.16-hs.91] - 2026-12-03

### 修复：批量重新生成报「report_ids 为空」

- 勾选的全是无报告任务（伪 id）时，reportIDs 为空，前端仍调 regenerate-batch
  → 后端 400「report_ids 为空」。改为：reportIDs 为空时不发该请求，直接走
  generate-task-batch；导出/删除在只勾任务时给友好提示。
- 浏览器实测：勾 4 个无报告任务 →「已重新排入 4 个报告任务」→ 45 秒内
  报告 #19-#22 全部 done（sdwan 5 份报告齐全）。

## [v0.3.16-hs.90] - 2026-12-03

### 修复：归档页无报告任务复选框选不中（两个 bug 叠加）

- 伪 id 钩子没生效：taskReportIDs 的补丁只改了组件内副本，模块级函数仍是
  旧实现（ids 为空数组）→ toggleMany([]) 空转，点复选框毫无反应。
  TASK_OFFSET 提为模块级常量，模块级 taskReportIDs 正确返回伪 id。
- 后端约束：generate-task-batch 给 scope=task 传了 project_id，违反
  ck_reports_scope_key（task 级必须 project_id IS NULL）→ 生成报告报 500。
  传 0 后实测：任务 7 → 报告 #18 队列生成，8 秒 done。
- 浏览器实测：勾选 #7 → 复选框 checked、父项目变 indeterminate ✓。

## [v0.3.16-hs.89] - 2026-12-03

### 修复：复选框伪 id 钩子未生效（hs.87 同因）

- 见 hs.90 合并说明（两次提交同一问题的前后半）。

## [v0.3.16-hs.88] - 2026-12-03

### 修复部署后「看不到改动」：静态资源缓存策略

- 内嵌 SPA 此前无 Cache-Control，浏览器按启发式缓存 HTML——部署后浏览器
  仍加载旧 HTML/旧 chunk，用户看到的是旧界面（2026-12-03 实测）。
- 现在：`_next/static/*`（hash 资源）→ max-age=31536000 immutable；
  其余（HTML/路由页）→ no-cache, must-revalidate。部署后无需手动强刷。

## [v0.3.16-hs.87] - 2026-12-03

### 归档页：删报告后任务条目可见可勾选

- 根因：点击项目名不展开（只有箭头可点）——用户以为「任务点不了」。项目名点击
  改为展开/收起；项目行 counts=0 时显示「N 个任务」而非 0。验收：sdwan 展开
  5 个任务条目、「无报告」徽章、复选框可用。

### 系统配置「一键清理项目数据」

- 危险操作卡片（二次确认：输入「清理」）→ POST /api/system/reset-project-data：
  TRUNCATE 全部项目数据表（RESTART IDENTITY CASCADE）+ 重置 scheduler_state 水位
  + 清 data 子目录（tasks/transcripts/traffic/reports/files/tmp/uploads）。
  保留：settings/模型/agent/工具/触发器/报告模板/拦截规则/公司/漏洞情报库。
- 替代手工清库（此前手工清库踩过水位/task_ids/旧会话三个坑）。

### 澄清超时可配

- JudgeConfig 新增 clarify_timeout_seconds（30-900，默认 150），拦截规则 →
  模型配置 → 人工审批卡新增「澄清超时（秒）」输入框；autoClarify 按设置值超时。

### 脱敏来源排查结论

- **报告里的 `***` 是目标系统自身脱敏返回**（实测直连某目标系统的应用配置
  接口，返回体本身就是 `"clientSecret":"***"`，上游产品行为）；平台代码无
  JSON 值打码逻辑。
  `...` 是 worker 写复现时的省略（prompt 已约束，后续可用抓包原文自动补全）。

## [v0.3.16-hs.86] - 2026-12-03

### 启动恢复：reporter 补发 + 中断报告清理

- **reviveReporterBacklog**：启动时对「有 findings 但 report 为空」的漏洞补发
  report_finding 触发事件（INSERT activity，30 分钟内同 finding 去重）——
  部署重启杀掉触发会话后不再丢报告补写，且不重跑已完成的（不重置全局水位）。
- **sweepStaleReportJobs**：启动时把上次进程中断留下的 running 报告 job 标
  failed（"服务重启中断，请重新生成"）——此前它们会永远停在「生成中」。
- 判官/任务不受此问题影响（判官同步调用；任务有 restoreTaskRuntimes 完整恢复）；
  澄清 goroutine 重启丢一次，pending 留人工队列（无害，不自动重试）。

## [v0.3.16-hs.85] - 2026-12-03

### 修复：审批详情四问看不到（scan 列错位）

- hs.84 给 approvalRowColumns 加 clarify_state 后，GetInterceptDetail 的手写
  Scan 没同步 → "expected 17 destination arguments in Scan, not 16"，详情整卡
  加载失败（四问/裁决全空，红色报错条）。补 &out.ClarifyState 后详情恢复，
  #15190 详情 API 已返回完整四问+依据。

### 归档页：无报告任务可勾选重新生成 + 默认收起

- 新端点 POST /api/reports/generate-task-batch：按任务 findings 直接建 job
  （无原报告行也能生成）；无报告任务在勾选集合里用 TASK_OFFSET+id 伪 id，
  导出/删除自动过滤伪 id。
- 归档树默认收起（不再打开就全部展开）。

### 澄清四问强制证据（不允许凭空断言）

- 澄清上下文新增【近期执行记录（证据池）】：最近 12 条工具调用原文（带
  activity 编号，输入/输出各截 400 字）。
- prompt 铁律三强化：evidence 必须引用【近期执行记录】的具体编号并说明如何
  支撑回答；无记录可引 → answered=false。ParseClarify 侧强制：evidence 为空
  直接按「没答上来」处理。

## [v0.3.16-hs.84] - 2026-12-03

### 修复：澄清筛选没生效（api 漏传 clarify 参数）

- interceptPageQuery 只带了 status/decision_source，clarify 参数被丢——
  前端选了「澄清拒绝」列表仍是全量。补上后浏览器实测生效：筛选后 14 条
  全部带「澄清拒绝」徽章（首行 #15190/#12167）。
- 澄清列移到「来源」列右侧（用户指定位置）。
- 归档树口径修正：「无报告任务」只列**产出过漏洞（有 findings）**的任务——
  没有 findings 的任务没有可重新生成的内容，列了是噪音。

### 外部任务资产范围规则准确性排查（结论：设计合理）

- 提取侧宁漏不误伤：Bash 只提取带 scheme 的 URL / host:port / 裸 IP
  （裸域名不提取，无法与文件名区分）；JSON 参数只认键名像地址的字段，
  普通文本里的 URL 不扫（避免「写意图」误拦）。
- 数据按任务隔离：ForeignHosts 只查本任务的 task_foreign_assets（reader
  采纳时写入），OwnHosts 只查本任务 assets——不存在任务 A 规则用到任务 B
  的紊乱；本任务 assets 命中一律放行（白名单优先）。
- 已知弱点（有意取舍）：裸域名形式的请求可能漏拦（由判官兜底）。

## [v0.3.16-hs.83] - 2026-12-03

### 审批列表「澄清」列 + 澄清状态筛选

- 列表行新增 clarify_state（SQL 从 audit 提取：allow/deny/ask_human/failed/未触发），
  「澄清」列徽章与详情卡同款式；筛选区新增「澄清状态」下拉（含未触发澄清）。
- API 验证：clarify=failed → 4 条（含 #13122）；clarify=allow → 3 条
  （#9422/#5596/#5562——「澄清放行」的真实样本，UI 筛「澄清放行」即可看）。

### 报告归档树改任务驱动（删除语义）

- reports/tree 补「无 task 级报告」的任务条目（空 Reports + 零计数 + 无报告
  badge）：删除报告只删报告行，任务条目保留，便于一键重新生成；任务删除后
  条目自然消失（走 orphans）。

### 归档页固定大小

- report-archive section 固定视口高度（h-[calc(100vh-150px)]，min 620px），
  左右两栏各自滚动——页面高度不再随左侧列表内容变化。验收：高度 790px 稳定。

### 澄清失败排查（answered=false 8/42）

- 2 次 LLM 调用跑满 150s 被掐（网关慢）；其余为上下文不足/答不上来。
- clarifier 失败路径全部补日志（无上下文/无 profile/LLM 错误/解析失败），
  后续「为什么澄清失败」可直接看日志定位。

## [v0.3.16-hs.82] - 2026-12-03

### 报告报文改样式二文本框 + 两端对齐修复

- **报文框（样式二）**：report_builder 新增 code_frame 式 code_block——1x2 表格
  实现「灰底标题条（请求 / Request、响应 / Response）+ 白底等宽正文」细线框，
  左对齐、行距 1.0、逐字不省略；V9-SHOT「自动补渲报文截图」停用（截图仍支持
  用户手动上传的 images 通道）。
- **两端对齐修复**：body() 显式左对齐——继承样式的两端对齐把「入口点：POST」
  这类短行拉伸出大空隙（用户截图反馈）。验收：演示 docx 全文 0 个 JUSTIFY 段落，
  报文框表格结构正确。
- 演示文件：样式二报文框-演示.docx。

### 清库 id 归零残留排查（接 hs.81）

- assets.task_ids 残留 3198 行旧任务引用（新任务 id 撞车风险）→ 已清空。
- conversations 残留 595 条清库前旧会话 → 已删除（连带 activities）。
- audit_events / notification_events 为历史日志，保留。
- reporter 补写进行中（并发 5，详见 hs.81）。

## [v0.3.16-hs.81] - 2026-12-03

### 修复：LLM 性能卡「该窗口内没有模型调用」

- series SQL 内联 bucket 时括号不平衡（(floor(...)/75*75)::bigint 少一层闭合）
  → API 500 → 卡片空。修正为 (floor(...)/75)*75。
- **排查发现更深一层**：清库+id 归零时 scheduler_state 水位没清——
  last_toolcall_id=153506 远大于清库后 activity max（83327）→ reporter 的
  on_tool_call 触发器（report_finding）永远不 fire → 120 个 finding 的
  report 列全空 → 报告没有影响/修复建议。已重置全部水位
  （last_toolcall_id/last_finding_id/last_projgraph_id/last_intel_rev/
  last_taskcreate_id/fired_goals），reporter 并发 5 补写历史报告。
- 教训：TRUNCATE 业务表必须连 scheduler_state 水位一起清。

## [v0.3.16-hs.80] - 2026-12-02

### 凭据「显示完整」+ 报告脱敏约束

- **凭据明文回显**：intel.credentials 的 value/secret_masked 恒为脱敏形态（前2后2），
  UI「显示」按钮点开仍看不全。新增 GET /api/tasks/{id}/intel/credential/secret——
  按 username/service/kind 在任务「测试资产」的 auth 凭据池里匹配明文；UI 点
  「显示完整」拉取明文（含复制按钮），找不到明文时明确提示。
  用户名列宽加大（ak_live_… 不再截断）。
- **报告 * 号/省略号排查**：finding 复现 JSON 里的 "***" 与 "..." 是 worker LLM
  写复现时的自由裁量（平台侧无 JSON 值脱敏）。report_finding 工具描述（worker +
  mainagent 两份）补强：响应里的敏感字段值也逐字保留、JSON 中间字段不省略。

### LLM 性能卡：模型切换

- GET /api/llm/metrics 支持 profile 参数（按 profile_name 过滤，与 llm_usage 同列）；
  db 三段查询（summary/by-model/series）同步过滤，bucket 内联避开参数位冲突。
- 仪表盘「LLM 性能」卡头部加模型切换按钮（全部/各 profile），与 Token 消耗卡同款式；
  切换即重拉该窗口数据。
- 浏览器验收：切换按钮渲染 ✓、切换选中态 ✓（e2e-perf-perf-switched.png）。

## [v0.3.16-hs.79] - 2026-12-02

### 修复：澄清问答到不了前端（两处）

- **Go InterceptAudit 结构体没有 Clarification 字段**：audit jsonb 里的
  clarification 键在 struct 解析→writeJSON 时被静默丢弃——前端永远收不到。
  补 InterceptClarification 结构（四问+answered+旧字段兼容）。
- **answered=true 分支的 audit patch 还在写旧字段**（what/why/changing）——新四问
  值被写进已废弃键，四问全空。改为 action/data_change/impact/reversible+answered。
- UI：澄清四问读取兼容旧字段（action||what 等），历史记录也能显示。
- 浏览器验收（探针记录）：详情卡顶部=澄清对话记录（四问+范围内+依据+模型审批结果
  「澄清成功，允许放行」）；「模型判定」旁=「澄清放行」徽章；判官原文（实际操作/
  最终动作）完整保留在下方。

## [v0.3.16-hs.78] - 2026-12-02

### 取消项目并发：全局额度是唯一闸门

- reconcileConcurrency 移除项目内预算（projectAdmissionBudget）——所有运行中项目
  只受全局任务并发限制，FIFO 顺序不变。
- resumeProjectBacklog 不再按项目并发限预算：恢复项目时全部 paused_by_project
  任务恢复，超额部分由全局额度排队（不会超发）。
- UI 移除项目并发：新建/编辑项目表单删「批量任务并发数」字段；项目行内并发
  下拉删除；详情页「并发额度」文案改为「由全局任务并发统一控制」。
- 项目树组内分页条加页码跳转框（GroupPager：跳转+上一页/下一页）。
- 浏览器验收：外网组展开 → 跳转框出现 → 输入 2 跳到第 21–40 条；新建项目表单
  无并发字段。实测全局 4 额度下 sdwan+外网同时各占约 2 个槽在跑。

## [v0.3.16-hs.77] - 2026-12-02

### 全局并发：按钮进项目树工具条 + 默认开启

- ConcurrencySettingsDialog 抽成共享组件，挂到「项目与任务」页工具条
  （新建项目左侧），按钮文案「全局并发」——此前按钮叫「并发设置」且只在
  任务列表页，用户找不到。
- 全局并发额度**默认开启**（未配置时 limit=5，管理员可显式关闭）：
  所有的运行中项目共享一份额度，与项目内「批量任务并发数」取交集。
- 浏览器验收：项目页工具条出现「全局并发」按钮 → 点开 → 全局文案/开关/数值框齐备；
  重启后 sdwan 任务自动续跑。

## [v0.3.16-hs.76] - 2026-12-02

### 澄清分支改版（四问重定 + 三态 + 徽章 + 不覆盖原文）

- 四问改为：①你这是在做什么 ②你有没有变动系统原有数据 ③这个行为对系统的负面
  影响是什么 ④你做的这个操作是否可恢复（action/data_change/impact/reversible）。
- verdict 三态：allow=澄清放行（自动放行）；deny=澄清拒绝（规划者判定超范围/
  不可恢复 → 自动拒绝执行）；ask_human=说明不清转人工。
- **不再覆盖原 reason**：澄清摘要只写 audit 与会话流，判官原文（实际操作/命中规则）
  保持原样。
- 审批详情卡重排：澄清对话记录（四问+依据+模型审批结果）放最上面；「模型判定」
  旁加徽章 澄清放行/澄清拒绝/澄清转人工/澄清失败。

### 并发设置

- 对话框文案改全局语义：所有运行中项目共享并发额度（机制 V17 已内置：
  reconcileConcurrency 全局额度 + 项目内预算双闸门，scheduler 每 5s 补位）。
  排查结论：项目并发 3→4 没补队列是因为 sdwan 只有 7 个任务（4 done+3 running），
  没有第 8 个可补——不是调度缺陷。

## [v0.3.16-hs.75] - 2026-12-02

### 修复：澄清失败静默（「待审批没看到四问」的根因）

- 规划者答不上来/澄清失败时不再静默：audit 写 `{clarification:{answered:false}}`、
  任务会话 emit「已问规划者：无法回答，转人工」、pending.reason 改为澄清摘要。
- 转人工时 reason 写「规划者澄清：说明不清或超出范围…四问详见详情」——审批列表
  第一眼可见已问过规划者，四问全文仍在详情抽屉。
- UI：澄清卡兼容 answered=false（显示「澄清失败/上下文不足 → 转人工」）。

### 实测链路（用户看到的待审批 #2702）

judge 判「影响面不明」（customerId 全零占位）→ ask → 问规划者 → 澄清成功且四问
已写入 audit（HMAC 签名改全局订阅开关，规划者判 in_scope=false）→ 转人工 →
无人在线按规则超时收敛。pending 存续期短 + 四问在详情层，是「没看到」的直接原因；
本轮修掉列表可见性与失败静默两处。

## [v0.3.16-hs.74] - 2026-12-02

### 修复：项目暂停压不住任务（三处口子）

- `projectsPause`：项目已 paused 时不再直接返回——仍把旗下在跑/等待的任务压一遍
  并打 `paused_by_project`（幂等）。修复「先暂停项目、任务后来才启动 → 点暂停无效」。
- `restoreTaskRuntimes`：启动恢复跳过 paused 项目的任务（等 projectsResume 再入队）。
  修复「暂停项目后重启容器，整个项目任务被全部放出」。
- 任务 resume 检查所属项目状态：项目 paused → 拒绝（先恢复项目）。修复批量恢复
  绕过项目暂停的口子。

### 质量评估（澄清分支，hs.73 上线后实测）

- 拦截 1325 次：judge 自动消化 ~1314；11 次进澄清分支。
- 11 次澄清 what/why/changing 全部具体、引用目标原文与最近动作；in_scope 全部如实
  false（均为对生产站的写/删类操作），verdict 全部 ask_human——**0 误放行**，
  铁律②「不淡化」生效。良性操作都在 judge 层直接放行，未进澄清层。

## [v0.3.16-hs.73] - 2026-12-02

### 安全口径修正：发现 ≠ 授权

- **insert_assets 不再自动写 task_scope**：worker 扫到/连到的新主机只进资产清单
  （情报/交接），授权边界不跟着长——修复「发现的主机被自动纳入范围导致测试越出
  初始授权」的问题。要测范围外主机必须由规划者显式调 add_task_scope（写 reason）。
  保留：意图 asset_ids 的自动纳入（规划者点名要测 = 显式授权）。
- add_task_scope 工具描述同步改口径；insert_assets 描述加「登记≠授权」。

### V13-CLARIFY：审批前的自动澄清分支

- pending 产生后**并行**问对应任务的规划者（你在干什么/为什么/在改什么/是否在范围内），
  三条铁律内置且不可被提示词编辑掉：如实（答不上来=无法判定）、不淡化（超范围必须
  承认）、可审计（evidence 引用原文）。
  - verdict=allow 且 in_scope → 自动放行（decision_source=model，reason=自动澄清放行）
  - verdict=ask_human / answered=false / 超时 150s → 原人工/超时路径照旧
  - 澄清问答写进 pending 行 audit 与任务会话流，人工审批卡展示四问+结论
- 开关 `intercept_clarify_enabled`（默认开），提示词可用 `llm_clarify_prompt` 覆盖
  （铁律尾巴代码追加，防编辑）。
- 单测 TestParseClarify（解析/兜底/非法 verdict）。

### UI

- 项目创建默认勾选：跨任务读者 / 跨项目读者 / 读者可视性 / 子任务都出报告
  （汇总报告仍默认关；编辑模式按项目实际值回填）。
- 借鉴记录拆方向页签：「本任务借鉴了对方」/「对方借鉴了本任务」两个按钮切换。

## [v0.3.16-hs.72] - 2026-12-02

### 优化（搜索 / 跳页 / 归档重排）

- **资产编辑器**：加搜索框（按 资产/用户名/密码 过滤，显示 匹配 N/M）；分页条换
  通用 `PagerBar`（上一页/下一页 + **页码跳转框**）。
- **项目详情任务列表**：分页 20/页 + 跳转框（1020 个任务 → 51 页）。
- **报告归档重排**（按箭头口径）：搜索/状态/刷新 + 预览信息行（#id 状态 徽章 下载）
  全部挪进左栏；右侧去掉 header，正文占满；预览容器 max-w 1180 居中收窄；
  大标题/描述删除，预览直接顶到 tabs 齐平。
- **UI 验收**（CDP）：粘贴 25 行 → 分页/跳页/搜索过滤（匹配 1/25）；
  外网项目详情 1020 任务 → 51 页跳转末页；归档页选中报告 → 信息行在左栏 +
  预览顶到 tabs。

## [v0.3.16-hs.71] - 2026-12-02

### 优化（UI 打磨）

- **资产编辑器分页**：一页 20 条 + 上一页/下一页/页码（提交仍用完整 rows，解析后回第一页，
  「＋」追加凭据自动跟页）。上千行资产不再把表单撑爆。
- **新建任务**：目标全文 + 目标条目块移到「描述」之后（表单最上面，和新建项目一致）。
- **报告归档页**：整页占满视口（左树/预览都拉高）；预览头部压成一行、徽章缩短
  （PDF 与 docx 一致 / PDF 近似 / 浏览器渲染）；左树 320→384px。
- **状态徽章不换行**：`whitespace-nowrap`（「成功」两字被折成竖排的教训）。
- **报告树**：任务行显示 `#任务id 资产名`（一个任务多目标时资产名超长，靠 id 区分）；
  任务下的报告行**默认收起**，任务行前小箭头展开。

## [v0.3.16-hs.70] - 2026-12-02

### 修复（编辑项目透传）

- **编辑项目选模板**：模板的 目标全文/目标条目 随 onApply 带进表单（此前只带
  描述/约束/资产，目标全文和目标管理是空的）。
- **同步落库解析产物**：`/projects/{id}/sync` 的 patch 之前漏了 planner_goal/goals，
  表单里解析的结果保存不进项目，套用块直接跳过。现在随同步落库并套用到未开跑任务。
- **UI 验收**（CDP）：编辑项目 → 选模板 → 表单目标全文 143 字/条目 4 → 同步 →
  未开跑任务 goal=模板全文（{target} 替换）、4 条 goal 节点（origin=template）、
  scope=service、第 0 轮仅范围。

## [v0.3.16-hs.70] - 2026-12-02

### 新增（口径统一：描述=输入，目标=产物）

- **任务表单**：「目的」→「描述」；描述旁新增「解析目标」（解析失败自动重试 3 次，
  服务端超时 90s→240s）；「目标说明（可选）」→「目标全文（解析产物，可编辑）」+
  目标条目列表（增删改）；创建时透传 `planner_goal/goals`，第 0 轮只登记范围。
- **项目表单**：同上（解析按钮 + 目标全文 + 目标条目），创建/编辑/同步都透传；
  项目新增 `planner_goal/goals` 列，下发/同步优先级：模板 > 项目解析产物 > 资产本身。
- **单任务建接口**：`{target}` 占位按资产替换（单资产=该资产；多资产=顿号连接），
  目标种成 goal 节点（origin=preseed）。
- **同步**：项目目标重新套用到「未开跑」任务（goal 文本替换 + goal 节点重建，幂等）；
  已开跑不动目标。
- **口径**：任务详情「目的与目标说明」卡片 →「描述与目标」（描述/目标）。
- **UI 验收**（CDP 真浏览器）：任务表单点解析→目标全文 150 字+4 条目→创建→任务
  goal 全文（{target} 已替换）、4 goal 节点、scope=service、第 0 轮仅范围；项目表单
  同流程此前已验。

## [v0.3.16-hs.69] - 2026-12-02

### 新增（前端接入模板预拆解）

- 模板管理页：描述旁新增「解析目标」按钮（一次调用产出 目标全文 + 目标条目，均可手工改）；
  移除手填「目标说明」，改为 目标全文 + 目标管理 两个区块；保存随模板持久化
  `planner_goal/goals`。
- 项目创建/编辑表单：批量下发与同步透传 `template_id`——模板已预拆解时任务直接用
  模板的目标全文与 goal 节点，第 0 轮只登记范围。
- `PATCH /task-templates` 允许只改 targets/planner_goal/goals（原来「no fields supplied」）。
- UI 验收（CDP 驱动真实浏览器）：模板页点「解析目标」→ 目标全文 143 字、目标条目 4 条、
  保存成功；项目创建选模板 → 创建并下发 → 任务 goal=模板全文（{target} 已替换）、
  4 条 goal 节点、scope=service、日志「第 0 轮只登记范围」。

## [v0.3.16-hs.68] - 2026-12-02

### 新增（MVP，API 已通，UI 待接）

- **模板预拆解（仅范围模式）**：
  - `task_templates` 新增 `planner_goal`（描述解析出的目标全文）与 `goals`（目标条目）；
  - `POST /api/task-templates/parse`：把描述一次拆成 目标全文 + 目标列表（{target} 占位保留）；
  - 批量下发 `common.template_id`：模板 goals 非空时建任务直接种 goal 节点（origin='template'）、
    `task.goal = 目标全文（{target} 替换）`、描述留空；
  - 第 0 轮降级为**仅范围**：`agent.ExtractScopesOnly` 只挂 `add_task_scope`，禁止 set_goals——
    目标不再重拆，范围按实际资产解析。
- 实测：模板 4 条 goals → 两个任务各 4 条 goal 节点、goal=目标全文（{target} 已替换）、
  第 0 轮日志「目标已由模板预置，只登记范围」、scope 正确登记为 service。
- 待办：模板编辑页的「解析」按钮 + 目标全文/目标管理展示；批量下发与建任务透传 template_id。

## [v0.3.16-hs.67] - 2026-12-02

### 修复

- **URL 目标的授权范围被静默放大成整台主机**：`task_scope_kind_check` 的取值里没有
  `service`，导致拆解器调用 `add_task_scope(kind=service, value=https://x/path)` 全部
  被 PG 拒绝；模型只好降级登记 `ip/32` ——范围从「一个路径」变成「该 IP 所有端口」。
  约束补上 `service`（schema.sql 的 ALTER 会在启动时重建约束）。
- 实测（hs.67）：
  - `https://192.0.2.63/path` → **1 条** `service`（value 为完整 URL），无 ip 行；
  - `app.example.com` → **1 条** `subdomain`（就是该主机），不缩成 root_domain。

## [v0.3.16-hs.66] - 2026-12-01

### 回退

- **撤掉 hs.65 的口径改动**（项目「目标」→ 任务 goal、`goal_template`、表单文案）。
  恢复为：项目填「目的」→ 作为任务描述模板；任务填「目标说明」= goal，描述可选；
  批量下发 `desc_template`、goal=资产本身。
- 原因：先把「描述」这一层的作用看清楚（拆约束 + 丰容目标文本），再决定项目层怎么填。

## [v0.3.16-hs.64] - 2026-12-01

### 回退

- **撤掉 worker 的任务背景注入**（hs.63 的改动）：执行者只干当下这条意图，全局取舍
  由规划者负责。多喂一份目标/目的只会让它越界判断。`task_context.go` 一并删除。

### 修复

- **删任务/删项目慢、项目删除报 `fail to fetch`**：
  1. 真正慢的是**提交后的磁盘清理**——暂存阶段只是把目录 rename 到
     `.delete-staging`（毫秒级），之后在 overlayfs 上 unlink 几千个抓包/证据小文件
     才是几十秒的大头。现在库行提交、目录不可见之后，删目录交给后台协程，HTTP
     立刻返回；失败只记日志。
  2. 项目删除原来是**逐个任务串行**删 → 改 `deleteTasksParallelCtx`（并发 4）。
  3. 删除请求原来绑 `r.Context()`：用户刷新/关页面会把删除中断在半路（半删状态）
     → 改 `context.WithoutCancel` + 30 分钟总超时，删除一旦开始必须走完。
  4. 补了阶段耗时日志（停执行 / 暂存工作区 / 数据库级联 / 清库+清文件），下次再慢
     可以直接看是哪一段。

## [v0.3.16-hs.63] - 2026-12-01

### 更正与修复

- **澄清一个错误说法**：上一版说「目的只喂第 0 轮拆解器」是错的。`graph_overview`
  每轮都带 `task:{description, goal}`（来自任务根节点），规划者本来就每轮都看得到
  目的与目标；目标另外还在系统提示 `{{.Goal}}` 里。两者都不会丢。
- **执行者此前确实看不到目的/目标**：worker 没有 `graph_overview` 工具，只拿到
  一条意图文本。现在 `workerSystem` 末尾追加代码所有的「任务背景（每轮必读）」一
  节（目标 + 目的，目的截 6000 字），保证它知道自己在为哪个任务、哪个范围干活。
- 规划者不重复注入：`graph_overview` 已经带同样的内容，再塞进系统提示只是重复烧 token。

## [v0.3.16-hs.62] - 2026-12-01

### 修复

- **改完模板 → 项目里重选模板 → 同步，任务仍是旧模板**：同步只写了
  `projects.task_template_id`，从来没把模板内容应用到已存在的任务。现在同步时若
  选了任务模板：
  - 描述（`{target}` 已替换）、分类、模板约束（origin='template'）→ 应用到项目下
    所有**未终态**任务；
  - 目标只在「一次都没跑过」的任务上覆盖——判据是图里有没有 goal/intent 节点
    （库里 running 仍写 created、`first_run_at` 只对带超时的任务写，都不能用）；
    跑过的任务保留原目标，避免目标与已建好的 goal 节点对不上账；
  - 同步新增的任务也直接用模板的描述/目标/分类/模板约束创建。
- **模板套用结果回显**：响应新增 `template_applied`，前端 toast 显示「套用模板 N 个任务」。

## [v0.3.16-hs.61] - 2026-12-01

### 修复

- **同步删除任务慢到 10s+**（用户实测：比单独删一个任务还慢）。四个原因全修：
  1. `deleteTaskCore` 只取消对话上下文，planner/worker 的 LLM 调用还在跑，
     `waitTaskQuiescent` 每个运行中任务都卡满 10s 上限 → 删除前补
     `engine.cancelExec(AbortTaskDeleted)`，实测单任务 9–10s → <1s。
  2. 删除串行 → 改 `deleteTasksParallel`（并发 4）。3 个运行中任务 10.2s → 0.83s。
  3. 找「被删资产对应哪些任务」按任务逐个查 assets（1020 任务的项目 = 1020 条 SQL）
     → 新增 `ProjectTaskIDsByTargets` 一条 SQL（名字匹配 + `task_asset_links` 兜底）。
  4. 每次同步都整段替换项目约束（每个任务 2 条 SQL），约束没变也照跑
     → `constraintsChanged` 先比对，没变就跳过。

### 变更

- **同步顺序改为「先动执行侧、后写项目行」**：原来先把 targets 写成新值再删任务，
  一旦删除失败（Agent 静默超时），下次同步就算不出这条资产被删过，孤儿任务永远留着。
  现在失败的任务会在响应里回 `failed_deletes`，项目资产不丢 diff。

## [v0.3.16-hs.60] - 2026-12-01

### 变更

- **项目操作区收敛为「编辑项目」**：批量下发、重新检测、铅笔编辑三个入口全部收进
  一个按钮。点开就是**和新建项目一模一样的表单**（同一组件 `ProjectFormDialog`），
  唯一区别是底部按钮从「创建」变成「同步」。
- **同步 = 资产 diff 驱动执行侧**（`POST /api/projects/{id}/sync`）：
  - 新增资产 → 直接建任务并排队（`EnqueueTask(bootstrap)`）；
  - 减少资产 → 对应任务**完整删除**：排队/暂停直接删，运行中先 cancel + 等静默再删，
    已完成同样删（资产/流量/文件/漏洞/证据/报告/LLM/情报/图谱全清）；
  - 资产之外（目的、约束、可见性、模板、并发）→ 写回项目；约束由
    `ReplaceProjectConstraints` 同步到旗下每个任务，可见性按既有级联规则下发。
- **删除清理项两列排布**：`DeleteOptionFields` 改 `sm:grid-cols-2`，单任务/批量/项目
  三个删除弹窗统一加 `max-h-[85vh] overflow-y-auto`，条目多也能滚。

### 移除

- **重新检测功能整体下线**：前端两个入口、`POST /api/tasks/{id}/rescan`、`rescanTask`
  api 与 handler 全部删除（用户口径：编辑项目同步已覆盖「再跑一轮」的场景）。

## [v0.3.16-hs.59] - 2026-12-01

### 新增

- **项目默认资产 → 执行侧动态同步**：`PATCH /api/projects/{id}` 改 `targets` 后，
  按前后 diff 把新增资产挂到本项目所有**未终态**任务（含 scope，覆盖度分母跟着变），
  删除的资产从任务解绑并删掉对应 scope。已终态任务不动（改历史对不上账，补测走重检）。
- **重新检测**：`POST /api/tasks/{id}/rescan` —— 以原任务为模板建新任务，
  `source_task_ids` 指向原任务（归因），继承测试资产/凭据/项目约束/任务级拦截规则/
  模型链/超时/覆盖度开关，但探索图是全新的，规划与验证按正常流程重走。
  任务详情与项目详情各有一个「重新检测」入口（项目级上限 50 个任务）。
- **项目编辑可改任务模板**：编辑弹窗补 `task_template_id`；模板内容变更不自动覆盖
  已建任务，只有重新选择（或在下发弹窗重新点模板）才套用。

### 修复

- **漏洞登记重复**：`report_finding` 之前完全不查重。现在落库前按「同任务 + 同名
  （忽略大小写/空格）+ 同类别 + 同资产集合」查已有记录，命中直接返回原 finding_id
  并提示改用 bind/update，不再插重复行；工具描述也要求先 list_findings。
- **`paused_by_project` 任务永久卡死**（sdwan 1295/1298/1299 卡 9 小时的根因）：
  项目「继续」按额度只恢复前 N 个，其余保留 `paused_by_project=true` 等下次继续；
  但任务收官空出槽位后没有任何地方再触发恢复，项目已是 active 时「继续」又直接
  return ——这批任务永远醒不过来。现在：① 任务收官钩子调 `resumeProjectBacklog`
  自动补位；② 项目 active 时点「继续」也会捡回这批任务。

## [v0.3.16-hs.58] - 2026-12-01

### 修复

- **改了项目测试资产，批量下发列表里没有新行**（三条独立原因叠加）：
  1. `ProjectTestAssetsCard` 保存后只写库，父级 `project.targets` 不变 →
     弹窗拿到的还是旧默认值。现在保存后用返回的 project 回传详情页
     （`onSaved` → `setDetail`），下发弹窗立刻跟随。
  2. `ProjectBatchTasks` 只在「当前行为空」时预填默认资产，且 effect 只看 `open`。
     改为跟随 `defaultTargets/defaultCredentials` 刷新，用户手改过（dirty）则保留。
  3. 编辑器是「粘贴 → 点解析 → 成行」两步式，粘完直接保存/下发时行还是旧的，
     新粘的资产被静默丢掉。新增 `rowsWithRaw()`：文本框比行新时以文本为准，
     项目卡片保存、批量下发、新建任务三处入口统一处理。

### 验证

- 端到端（Chrome CDP）：项目详情 → 概览 → 文本框粘
  `https://verify.example.com:9443/new-path`（**不点解析**）→ 保存资产 →
  打开批量下发 → 弹窗列出 2 个资产，包含该 URL。

## [v0.3.16-hs.57] - 2026-12-01

### 变更

- **LLM Token 消耗只留一个口径**：删掉「旧版 / 新版」切换和整套 activity 估算逻辑
  （`tokenByProfileOld`、`dailyTokenDataOld`、`conversations/tokens` 拉取），统一用
  `llm_usage` 计量账本。两套数字并排只会让人怀疑哪套是真的。
- **建任务资产原样透传**：`POST /api/tasks` 新增 `targets`，表单「资产」列一行一条直接
  登记成测试资产（`classifyTarget` 只归类形态：URL→service、IP→ip、域名→域），
  不再从描述/目标里正则提取；批量下发的 target 同样直接登记。
- **README 增加「逐项说明」与发版检查清单**：22 条改动逐条写清「问题 / 方法 / 效果」，
  配 7 张实拍截图（`docs/images/`，含无头 Chrome 截图脚本）。发版必须同步更新本节。

### 修复

- **创建时填的 URL 仍被降级**：上一版只改了「从文本提取」的路径，表单里明明有结构化
  资产却仍走文本解析；现在有 `targets` 就不解析文本，值一个字不改。
- **无 `targets` 的旧调用**保留原兜底（从描述/目标提取一个目标），行为不变。

## [v0.3.16-hs.56] - 2026-11-30

### 修复

- **agent 仍能给测试资产追加凭据**：`insert_assets` 对 service 类型带 `auth`，
  Upsert 是合并语义，等于 agent 往人工填的账号密码里塞条目。现在先取该任务的
  测试资产 key 集合（`QueryDeclaredTaskAssets`），命中时不传 `auth`——人工维护
  的部分对 agent 只读。技术栈/标题等描述字段照常丰富。

## [v0.3.16-hs.55] - 2026-11-30

### 变更

- **测试资产回归「授权边界」语义**：卡片只取任务**创建时登记**（source=task）与
  **人工新增**（source=manual）的资产；agent 运行期 `insert_assets` 扫到的域名/服务/
  接口属于情报，不再出现在这张表里（去「资产」tab 看）。新增
  `GET /api/assets?task_id=&declared=1`。
- **LLM 折线图可调时间范围**：15m / 1h / 6h / 24h / 3d / 7d，六个窗口都固定切 12 个桶。
- 卡片副标题改成「创建任务时登记，之后只有人工能改；执行者用 list_assets 读取」。

### 修复

- **URL 被降级成 IP（最小范围的真凶）**：`seedWithAuth` 建任务时只按 host 判断，
  host 是 IP 就走 `UpsertIP`，于是 `https://140.207.94.177/path` 变成了「这个 IP」。
  抽出 `seedAssetKind`：带 scheme 的 URL 一律登记 `service` 且值保留完整 URL，
  裸 IP 才登记 `ip`。附单测 `TestSeedAssetKind`。
- **测试资产被 agent 改来源**：`SetTaskAssetSource` 原来会把 task/manual 覆盖成
  agent，导致创建时的目标从卡片里消失；现在 `WHERE source NOT IN ('task','manual')`
  挡住，且 0 行不再误报错。
- **人工新增的测试资产保存后消失**：`POST /api/assets` 把来源标成 `api`，不在读取
  白名单里；改标 `manual`。
- **资产展示丢 URL**：service 的 `ip` 是 URL 解析出的宿主机，卡片原来优先显示 ip；
  改为 service/endpoint 优先显示完整 URL。
- **agent 把 IP 当域名登记**：`insert_assets` 对 root_domain/subdomain 增加校验，
  IP 或含 `://` 的值直接拒绝并提示应登记成 ip / service。

## [v0.3.16-hs.54] - 2026-11-30

### 变更

- **去掉侧边栏审批铃铛**：审批入口统一走任务详情 / 拦截审批页，铃铛那套 20s 轮询
  与「点掉不消失」的缓存问题一起删掉。
- **LLM 性能卡片改成图**：上面四个数（生成速率 / 失败率 / P50 / P95），下面
  左「生成速率 + 平均延迟」双轴折线、右「按模型 请求 vs 失败」柱状，错误 Top 缩到
  3 条。速率口径改为**输出 token ÷ 成功调用耗时（tok/s）**——含输入 token 的
  「总吞吐」会被每次重发的上下文撑到 50 万/min，看着大但不反映模型快慢。
  时间序列补齐固定 12 桶（空桶为 0），不在两个有流量的时刻之间假装连续。
- **项目状态以任务为口径**：`projects.status='active'` 只表示没被暂停/归档，
  任务删光或全部终态时显示「空闲 / 已收官」，不再一律写「进行中」。

### 修复

- **最小范围该登记 URL 而不是 IP**：`goalsScopeTail` 与 `AddAgentScope` 原来把
  URL 降级成 subdomain / ip（丢掉协议、端口、路径），现在 `service` 保留完整 URL；
  接口（endpoint）不再写进 `task_scopes` —— 接口不是授权边界，它由情报表自动抽取。
  worker 提示词同步：`insert_assets` 只登记目标实体（域名/IP/HTTP 服务/应用），
  接口与参数不是资产；报漏洞用 `report_finding`。
- **任务详情「测试资产」混进接口**：前端过滤 `type === "endpoint"`，资产卡片只看资产。
- **阅读者判官总是超时**：读两边完整图（3–8 万字）在 ~20 tok/s 的网关上 75s 必然
  超时；超时放宽到 180s、判官并发 3→2，错误信息带上耗时便于定位。

## [v0.3.16-hs.53] - 2026-11-30

### 变更

- **项目树分页可设置**：每页条数改为页面顶部可选（20 / 50 / 100 / 200），
  **默认 20**，选择记在 localStorage。
- **进「项目与任务」默认全部折叠**：首次拿到数据时收拢所有分组，只跑一次；
  之后刷新/轮询不会把手动展开的分组再收起来（用户口径：打开页面不要默认展开）。

## [v0.3.16-hs.52] - 2026-11-30

### 变更（架构收敛：删掉第二套调度）

- **批量任务回归原生准入**：删掉 `ProjectDispatcher` / `queue_mode='project_batch'`
  / `PendingBatchProjectIDs` / `ProjectBatchHeadID` 这一整条平行轨道，批量下发改
  走原生 `EnqueueTask(bootstrap)`，准入只由 `reconcileConcurrency` 负责。项目并发
  额度改成这条循环里的一句判断（`projectAdmissionBudget`，与占槽同口径）。
  少一套「谁在跑」的账，就不会再出现「任务在跑、DB status 是 created」这种事。
  实测：task#219 收官后 task#222 在下一个 tick 自动补位，恒 4 并发、FIFO 不乱。
- **未分组不再是特殊分组**：启动时把 `project_id IS NULL` 的任务收养进「未分类」
  项目（普通项目，正常增删改查）。项目只是任务的集合与下发层，任务才是实际口径。

### 新增

- **全局活动流**：原接口只读「当前活跃任务」，多任务并行时永远空。现在不带
  `task` 参数就按 `activity JOIN tasks` 聚合，带 `task_id`/`task_name`，仪表盘
  每一行可点进对应任务。
- **LLM 性能指标** `GET /api/llm/metrics?window=1h|6h|24h`：失败率、错误 Top、
  吞吐（tok/min、请求/min）、延迟 P50/P95/Max、按模型拆分。仪表盘新增一张卡片，
  窗口可切。首字耗时（TTFT）未采集——`llm_records` 只记整次调用耗时。

### 修复

- **待审批铃铛点掉不消失**：`fetch` 没带 `cache: no-store`，浏览器对 API GET 做
  启发式缓存，轮询拿回旧值，只有刷新页面（重新发请求）才消失。全局 API 请求
  改为 no-store。
- **项目展开后任务列表拉不到底**：每组任务改成分页（50 条/页，带上一页/下一页），
  1000+ 任务的项目不再把整页拉长；搜索时自动回到第 1 页。

## [v0.3.16-hs.50] - 2026-11-30

### 修复

- **阅读者在批量任务上从不触发**：锚点候选查询用 `tasks.status='running'`，但批量
  下发的任务准入时把 status 原样写回（`ApplyTaskAdmission(status,status)`），库里
  全程停在 `created`，跑完才翻 `done`——实测 4 个任务在跑（LLM 调用 400+/90min、
  图节点持续增长），`status='running'` 的行数是 **0**，`reader_last_at` 全为 NULL，
  3 小时内 0 条「锚点阅读」会话，整个阅读者静默失效。改为「非终态 + 未排队 +
  未暂停」取候选，再用 engine 实况（`Started` / 占并发槽）剔除重启残留行。
- **项目「继续」不受并发额度约束**：resume 走原版通道（只认全局上限），项目暂停时
  若有 N 个任务在跑，恢复就把 N 个一起放起来，N 大于 `projects.concurrency` 时
  看起来就是「并发设置没生效」。现在按 `budget = concurrency − 已占槽` 只恢复前
  budget 个，其余保持暂停并保留 paused_by=project 标记，返回 `still_paused`。

### 变更

- **未分组任务可批量删除**：未分组不是真项目，行上没有操作列，只能展开逐个删。
  加了下拉「删除全部未分组任务（N）」，选项复用 DeleteOptionFields（与单任务删除
  同口径）。

## [v0.3.16-hs.49] - 2026-11-30

### 修复

- 未分组任务批量删除入口；项目「继续」吃并发额度（详见 hs.50 条目）。
## [v0.3.16-hs.48] - 2026-11-30

### 修复

- **可视性文案说反了**：任务详情页的眼睛提示写成「其它项目的阅读者可以把本任务当参考
  （命中后给本任务挂 hint）」。hint 的落点是 `adopt_related_task` 的 `task_id`
  ——也就是**做比对的那个运行中任务**，不是被参考的任务。被参考的任务自己不会因为
  可视而收到 hint。改成「采纳后的 hint 挂在它们自己正在跑的任务上，不落在本任务」；
  项目编辑页/新建页的同一处措辞一并纠正。

## [v0.3.16-hs.47] - 2026-11-29

### 修复

- **升级回填**：`reader_enabled` 在 V16 之前同时表示「我要读别人」和「别人能读我」。
  拆出 `reader_visible`（默认关）之后，已经在做跨项目串联的库升级瞬间会静默
  失去可见性。加一次性回填（`reader_visible_backfill_v16` 标记）：项目
  `reader_enabled=true` → 项目与其下所有任务 `reader_visible=true`；只跑一次，
  之后用户关掉不会被重启覆盖。
- `UpdateProject` 的 `reader_visible` 占位符错位（$28/$29 ↔ 第 22/23 个参数），
  PG 报 `cannot encode true into int8`——**任何项目 PATCH 都会 500**。
- `request_reader_links` 的 surface 常常只有一两条，锚点门槛 55/70 会把它挡成
  0 候选：加探针门槛（一条相同接口 12 分），锚点路径仍用 55/70。

## [v0.3.16-hs.45] - 2026-11-29

### 变更

- **阅读者可视性独立成开关（V16-VIS）**：项目与任务各加一列 `reader_visible`，
  管「别人能不能读我」，与既有两把出向开关（项目 `observer_enabled` 跨任务、
  项目 `reader_enabled` 跨项目）互相独立。改项目会级联写本项目下所有任务，
  单个任务可在任务详情页用眼睛图标单独覆盖；项目可视后**新建的任务自动继承**
  项目值（`INSERT ... COALESCE(项目当前值)`），不会因为 schema 默认值掉队。
- **跨项目候选改按任务可视性过滤**：`scope=cross` 的 SQL 从
  `projects.reader_enabled` 换成 `tasks.reader_visible`——「我要不要读别人」和
  「别人能不能读我」是两件事，以前用同一个开关，关掉出向就顺带把自己也藏了。
  同样口径收敛到 `read_task_intel`（新增 `db.IntelSinceVisible`）与
  `read_cross_project_assets`（`readerVisibleProjects`）。
- **README 重写阅读者章节**：锚点模型、10 分钟窗口、三把开关的出向/入向、
  机械打分表（含 base 拆分与封顶）、55/70 与 60/75 两道闸、hint 正文形态、
  `complete_hint` 消费、`ask_reader` 权限模型、排障六问。

### 修复

- **任务详情切可视性要等重载**：`taskDTO` 读的是内存 lifecycle 快照，之前只写库，
  点完图标界面不动。改走 `manager.SetTaskReaderVisible` 同时刷内存。
- **同 base 命中被相似度阈值挡掉**（前一轮）：`MatchTaskIntelFuzzy` 里同 base 的
  行不再要求 Jaccard ≥0.6，并在 SQL 前缀集里带上 base。

## [v0.3.16-hs.11] - 2026-11-26

### 修复

- **绑定自动回填**：`skill_name` 上线前已蒸馏过的模板（如现有的 `report-t1`），
  首次打开模板列表/预览时按 `manifest.json` 的 `template_id` 回填绑定，
  不会因为字段为空而再生成一个新 skill。

## [v0.3.16-hs.10] - 2026-11-26

### 变更

- **报告模板绑定 Skill**：`report_templates.skill_name` 记录模板蒸馏出的 skill。
  再次蒸馏默认沿用绑定名（不再每次生成 `report-t<id>`），目标已存在时必须显式
  确认覆盖（后端 409 兜底，前端弹「已有对应 skill，是否覆盖」）；改名蒸馏视为
  改绑，旧 skill 保留。
- **NetExec 烘进底座**：`nxc` 不在 PyPI，依赖里 certipy/impacket/oscrypto 全走
  `git+https://github.com/...`，受限网络下从「宿主环境」页安装必然失败。改为
  构建时装 v1.5.1，开箱可用（约 +60MB）。

### 修复

- 宿主环境页把 `nxc` 标成「可自动安装」但实际装不上（PyPI 404）。现在它属于
  预置工具，页面显示「已内置」，不再给出会失败的按钮。

## [v0.3.16-hs.9] - 2026-11-25

### 变更

- **镜像拆成底座与应用两层**：新增 `rongsec/artex-base`（apt 工具、LibreOffice、
  中文字体、Node/Playwright、nuclei 等），应用镜像只剩二进制 + `start.sh` +
  skills 三层。改业务代码不再重烧 6GB 工具层，发版从 3 小时降到几分钟。
- **base 用原生 ARM runner 构建**：arm64 走 `ubuntu-24.04-arm`（公开仓库免费），
  不再用 QEMU 模拟 apt，两个架构分别构建后用 `imagetools` 合并 manifest。
- **底座版本钉死**：`docker/base/TAG` 记录版本，应用镜像 `FROM` 时按 tag 取，
  保证任何旧版本都能用发布当时那套工具重建。

### 修复

- **`update.sh` 升级假动作**：`load_env` 把 `ARTEX_IMAGE` 导进了环境，compose
  插值优先用环境变量，只改 `.env` 文件不生效，导致「容器没重建 → 健康检查仍是
  旧版本 → 误判失败并回滚」，回滚同样失效。现在写文件后同步 `export`。

## [v0.3.16-hs.8] - 2026-11-25

### 变更

- **一条命令完成部署**：`git clone && ./run.sh`。首次运行自动生成 `docker/.env`
  （随机库口令、管理员密码、密钥位）、拉镜像（直连失败自动换加速源）、
  起应用 + PostgreSQL、播种内置技能，不再需要先跑 `init-env.sh`。
- **仓库只有一个部署形态**：根 `docker-compose.yml` 改为 `include`
  `docker/docker-compose.hs.yml`；原 `docker/docker-compose.yml`（本地构建）
  改名 `docker-compose.build.yml`。以前三份 compose 并存，目录里随手
  `docker compose up` 就会多出一个 project、多一份数据。
- **`install.sh` 退役**：只转发到 `run.sh`。以前它自己生成另一套 `.env`
  与 8787 端口，和 hs 版互不相干。
- **数据库进同一个栈**：`artex-db` 随应用一起起，只绑 `127.0.0.1:55432`。
  旧版 `init-env.sh` 生成的 DSN 指向 `postgres:5432`，但 compose 里没有
  这个服务，新用户照文档走必然连不上。
- **host / desktop 双网络形态**：Linux 用 host 网络（反弹 shell、内网扫描、
  抓包需要）；Docker Desktop（macOS/Windows）没有真 host 网络，自动切
  bridge + 端口映射。同一 compose 用 profile + YAML 锚点共用定义。

### 新增

- **机密统一到 `docker/.env`**：LLM key、Brave/Tavily、NVD key、GitHub token、
  出口代理都写在同一个文件（0600、gitignore），应用启动时导入数据库
  （只填空缺，不覆盖页面里改过的值）。
- **`jwt.key` 持久化**：新增 `ARTEX_KEY_DIR`（默认仍是可执行文件旁，保持
  兼容），compose 把它指到 `docker/state`。此前每次重建容器都换签名 key，
  升级一次全员被踢下线。
- **技能持久化**：`ARTEX_SKILL_DIR=/app/data/skills`，首次启动从镜像播种
  内置技能。此前用户上传的技能写在容器层，重建即回滚。
- **重复实例拦截**：`run.sh up` 发现目标端口上已有非本 compose 管理的
  ARTEX 时直接报错退出，不再默默起第二个。

## [v0.3.16-hs.7] - 2026-11-25

### 新增

- **`run.sh`（启动脚本）**：每次启动固定做两步，把「容器重建就丢的东西」补回来——①单文件二进制落 `data/hostbin`（卷里、PATH 第一位），缺哪个从 GitHub 取哪个；②系统级 apt 包在容器内补装，`.deb` 缓存在 `data/aptcache`，重装不重新下载。另有 `ensure / doctor / status / logs / restart / down` 子命令，`doctor` 会直接报告 PDF 预览引擎与工具缺口。
- **`update.sh` 重写**：`check / to [tag] / rollback [--with-db] / backup / list / import <tar> / local`。升级前自动 `pg_dump` 全库快照 + 备份 `.env` + 记录旧镜像 digest 到 `backups/<时间戳>/`；拉镜像直连失败自动换加速源；重建后按版本号校验健康检查，失败自动退回上一个 tag；成功后自动跑一次 `run.sh ensure`。离线部署可用 `import` 导入镜像 tar。
- **`docker/apt-tools.txt`**：系统级工具的单一事实来源（命令名|包名|说明），构建期与运行期共用同一份清单。

### 变更

- **删除程序内一键更新**（`/api/update/apply`、`/rollback`、`/stream`、`selfupdate.Stage/Bootstrap`、`start.sh` 的 exit 75 分支）。容器里换的只是 `/app/artex` 一个文件，`docker compose up -d` 重建即退回镜像版本（假成功），且换不掉基础镜像里的 LibreOffice / 工具层 / Playwright。页面只保留「版本与更新」查询与升级命令提示。
- **`start.sh`** 回归纯守护：只在进程崩溃时退避重启，不再处理"请求重启"退出码。

### 修复

- **Hub 镜像终于能 PDF 预览**：根 `Dockerfile` 补 LibreOffice Writer + `fonts-noto-cjk` + `docker/fonts`（仿宋/黑体/宋体/Times）。此前只有 `docker/Dockerfile` 本地构建版带排版层，同一个版本两种能力，`/api/preview/pdf` 一直返回 `X-Preview-Fidelity: approximate`。
- **apt 包名不再一错就炸构建**：工具层改为逐件安装，单件失败只告警（历史上 `nikto` 一个不存在的名字就让整个镜像构建失败）。`radare2` 经实测确认 bookworm 已移除，不进清单。
- **`fetch.sh` 去掉 python3 依赖**：GitHub JSON 改用 `tr+grep+sed` 解析，解 zip 优先 `unzip`、其次 `python3`。运行期在部署机上自愈时，宿主机未必有 python3。
- **catalog 预置基线补齐**：`preinstalled` 加入新装的 apt 工具层，页面不会再把「镜像已装」说成「需联网安装」。

## [v0.3.16-hs.6] - 2026-11-25

### 修复

- **镜像缺 python-docx**：`report/docxgen.go` 通过子进程 python 调 python-docx 渲染 docx，缺包时整条管线静默回退成 Markdown 桩——页面显示"已生成"，产物却不是 docx（现有生产容器实测就缺）。镜像内新增 `python-docx==1.1.2` 并在构建期校验 `import docx`。

## [v0.3.16-hs.5] - 2026-11-25

### 修复

- **镜像构建失败**：`apt-core.txt` 里的 `nikto` 在 Debian bookworm 不存在，`apt-get install` 整条失败（首次镜像构建卡在这里）。同时清掉 catalog 里同样不存在的 `evil-winrm` / `radare2` / `seclists` 三条 `apt()` 安装命令，改为可执行的手工提示。
- **补 amass**：唯一没有随镜像预置的 Go 工具，补进 `fetch.sh`（v5.1.3，双架构），页面不再需要 Go 才能装。

## [v0.3.16-hs.4] - 2026-11-25

### 镜像与工具

- **镜像内置探测工具**：主 `Dockerfile` 增加工具层，预置 `nuclei / httpx / subfinder / katana / dnsx / tlsx / chisel / ffuf / dalfox`（amd64 与 arm64 各一份，约 380MB）。新部署不再需要手工点「一键补齐」才有 nuclei。
- **取件脚本支持双架构**：`docker/hostbin/fetch.sh --arch amd64|arm64`，产物落到 `docker/hostbin/<arch>/`；CI 在构建镜像前现取并校验必需件（缺一即失败，dalfox 缺 arm64 产物只告警）。

### 漏洞情报

- **连通性探测带凭据**：按源注入 NVD `apiKey` 与 GitHub `Authorization`，并在结果里标出「已认证 / 匿名」。此前明明配了 Token 仍按匿名探测，GHSA 恒报 403。
- **PoC 探针换成真实端点**：原来探 `/rate_limit`（不消耗额度、必然 200），属于假通过；改为与同步一致的 `/search/repositories`。
- **模板同步走代理的 DNS 修正**：`socks5://` 转 `socks5h://` 再交给 git。原来由本机解析域名，企业网下 github.com 解析不可达，报「Failed to connect … after 134980 ms」，而 Go 侧探测却正常。
- **NVD 单页超时 60s → 120s**：`startIndex` 15 万之后的 2000 条大页经常 60s 以上，会在同一页反复超时。

### 敏感配置

- **删除仓库内写死的数据库口令**：`docker/docker-compose.hs.yml` 改为从 `docker/.env` 读取，缺变量直接报错。
- **首启自动生成**：`docker/init-env.sh` 随机生成 `.env`（0600，幂等）；程序首次启动在没有配置文件且未设 `ARTEX_PG_DSN` 时，在可执行文件旁生成 `config.json` 模板（0600）。
- **兜底闸门**：新增 `secret-scan` 工作流，扫描 `ghp_ / github_pat_ / sk- / AKIA / PRIVATE KEY` 等高置信度模式，并阻止 `.env / config.json / jwt.key` 被提交。

## [v0.3.16-hs.3] - 2026-11-24

### 修复

- **资产命中列表的显示名**：`url` 已带端口（`http://192.0.2.10:8088`）时又追加了一次端口，显示成 `...:8088:8088`。改为只在以 IP 兜底时才拼端口。

## [v0.3.16-hs.2] - 2026-11-24

### 修复

- **PoC 聚合状态长时间空白**：400 次 GitHub 搜索在匿名限速下要 20~40 分钟，原来只在结束时写 `vuln_sync_state`，期间页面显示「未同步 / 上次同步 —」，中途重启还会把整轮状态丢掉、永远停在 never。改为开跑即记录 `LastSyncAt`，每 50 次成功查询刷一次 `TotalSynced`。
- **发布流程**：`build.sh` 等 14 个 shell 脚本在 git 里缺可执行位，CI 执行 `./build.sh` 直接 Permission denied，上一版 release 的 5 个平台全部失败；未配置 Docker Hub 凭据时 docker 任务改为按仓库变量 `DOCKERHUB_ENABLED` 跳过，避免制品已发布却把整次运行标红。

## [v0.3.16-hs.1] - 2026-11-24

### 漏洞情报 V2

#### 新增的功能

- **组件倒排 + 结构化版本区间**：新增 `vuln_cves` / `vuln_cpe_products`，把 NVD 的 `cpeMatch` 拆成 `(vendor, product)` 索引行与四个版本边界。「目标 2.4.49 是否受影响」从「让模型读 CPE 字符串」变成一次数值比较，`search_vulns` 返回 `version_in_range` 三态（true / false / 无法判断）。
- **GHSA 补版本区间**：NVD 对新披露 CVE 常留空区间，GHSA 的区间是必填的。快通道同步时顺带拉 GHSA，把区间补进同一张表（`source` 字段标明来源）。
- **近期高危快通道**：按 `publishedDate` 拉 7 天窗口，只留 CVSS≥9.0 或 KEV，几十分钟进库，不等主同步游标爬到。
- **资产指纹联动**：同步完成后把新 CVE 与 service 资产的 `technologies` 求交集（`httpd ↔ http_server` 别名归一），按「任务 × 资产」聚合成一条 `[情报联动]` hint 挂进探索图，24 小时防抖。
- **库配置页**：`vuln_sources` 表驱动，逐库展示开关、端点、凭据、条数、上次同步、错误与修复建议；支持单库「同步」与逐源连通性探测。加新源 = 插一行 + 注册 adapter。
- **旧库自动迁移**：启动时把 V10 的 `vuln_intel` / `vuln_pocs` 搬到新结构，只补不覆盖、幂等、旧表保留作回滚依据。

#### 变更

- agent 工具从 2 件扩到 4 件：`search_vulns`（组件+版本）、`get_vuln`（详情+区间）、`get_poc`（PoC 链接）、`list_asset_vuln_hits`（资产命中）。
- 情报同步出口统一走「上网代理」，不再单独维护 `vulnintel_proxy` 键。

### 宿主工具

#### 变更

- **预置分层**：`docker/apt-core.txt` 声明基础镜像预置的 19 个 apt 包，`docker/hostbin` 声明 7 个必需 Go 二进制 + 2 个可选件（ffuf / dalfox）。缺必需件构建失败并点名；可选件缺失只告警，不阻断发版。
- 宿主环境页新增「应内置未装」状态：预置清单里应该有但探不到时明确提示检查镜像，而不是显示成普通缺失。
- `feroxbuster` / `searchsploit` 的安装命令修正：Debian 源没有这两个包，改为官方脚本 / Kali 源提示。

### 任务模板

#### 修复

- **目标说明不再必填**：后端 `CreateTaskTemplate` 的 `goal is required` 校验与前端「管理模板」按钮的 `!goal` 禁用一并去掉，与 UI 上的「（可选）」一致。
- 资产字段标注「（可选）」并说明可留空、应用模板时再填。


## [0.3.15] - 2026-10-07

### 拦截

#### 新增的功能

- **新增内置拦截规则「删除类接口路径」**：此前内置的 HTTP 破坏性规则只认 DELETE **方法**，而多数应用的删除接口用 GET/POST 就能触发，`curl 'http://t/api/user/delete?id=1'` 这类调用会真实删掉目标数据。现补一条 `deny` 规则覆盖 `/delete /del /remove /unlink /erase /destroy`（动词后必须跟分隔符，`/delivery`、`/details`、`/delta` 不会误拦）。已有实例升级后也会拿到，可在「系统 → 命令拦截」里停用或删除。
- **模型兜底审批的 token 消耗可单独查看**：审批调用此前没有独立的计量归属，花了多少只能靠猜。现在它单独计量，「系统 → 命令拦截」的「模型兜底审批」开关下方新增用量卡片——调用次数、输入、输出、缓存读写五项累计统计，加一张近 30 天每日消耗的迷你柱图。

### 漏洞推送

#### 新增的功能

- **漏洞发现支持推送到 IM**：新增「系统 → 通知推送」页，可把扫描发现推送到**钉钉、飞书、企业微信、通用 Webhook、Telegram、邮件**六种渠道。同一类型可配任意多个实例，每个实例独立设启停、限流与过滤规则。
- **推送时机分实时与汇总两种模式**：实时模式命中即逐条发送；汇总模式按全局周期（默认 30 分钟）合并成一条消息，开头给出新增数量与级别分布。想做「高危实时、其余汇总」就建两个渠道分别配置。
- **过滤规则支持四个维度**：最低严重级别、限定任务 / 资产范围、漏洞类型关键词包含与排除（排除优先）、是否接收处置状态变更（默认关）。消息带「查看详情」按钮，目标地址由全局「回链地址」配置，留空则不带按钮。
- **投递历史与手动重发**：列出每条投递的状态、尝试次数、失败原因与所属渠道，可按渠道与状态筛选；失败项可一键重发（重发会清零重试计数）。
- **渠道凭据掩码回显**：Webhook 地址、加签密钥、Bot Token、SMTP 密码等只回显带尾号提示的掩码值；提交时原样回传表示「不修改」，清空输入框则删除该字段。

#### 修复的问题

> 本节是功能初版完成后一轮安全审计的结论，每条都先复现、再修、再补回归测试。

- **修复掩码可被「改目标地址、保留凭据」绕过（严重）**：配置合并对「未提及的键」一律保留库中原值，于是只改地址、对凭据避而不谈，就能让服务端把库里的真凭据发到任意地址，且完全静默。现规定目标地址一旦变化，每个凭据字段都必须显式表态——给新值，或显式留空表示不再需要。
- **修复 markdown 系渠道对不可信内容零转义**：漏洞标题与摘要来自模型输出、资产 URL 来自扫描结果，构造的标题会在钉钉 / 企业微信 / 飞书里渲染成可点击外链，图片语法则会在渲染时被客户端拉取并泄露阅读者 IP。现统一做单行化 + markdown 元字符转义，且转义发生在各渠道的渲染出口而非共用的标题函数。
- **修复投递地址的 SSRF 面**：此前环回、内网与云元数据地址一律可投递，而失败响应体前 200 字节会进 `last_error` 并被投递历史回显，构成一条半盲读原语。现改在**拨号阶段**设防，覆盖 DNS 重绑定，并拒绝跨主机重定向；环回与链路本地地址需显式设置 `ARTEX_NOTIFY_ALLOW_LOCAL=1`，RFC1918 私网仍放行（内网自建 SMTP 中继很常见）。
- **修复推送凭据经错误信息外泄**：钉钉的 `access_token`、企业微信的 `key`、Telegram 的 bot token 都在 URL 里，而投递失败时完整 URL 会流入 `last_error`、投递历史、服务端日志与前端提示四处。现统一脱敏，只保留 `scheme://host` 与底层原因。
- **修复汇总消息被截断后整批标记已送达导致的静默丢失**：被截掉的漏洞既不在消息里、也不在失败列表里，投递历史却显示成功。现改为按**整条**打包，只标记装进本条的那些，其余回队列等下一条续发且不消耗重试次数，消息头部也写明还有多少条将在下一条继续。
- **修复最低级别门槛打错字会让过滤器静默失效**：`min_severity` 写成 `hgih` 这类笔误时未知级别序数为 0，判定退化成恒真，用户以为只收高危、实际全部漏洞都被灌进群里。现于写入路径校验取值并列出可选值。
- **修复 `rate_per_min = 0`（不限流）不可达**：写库这一层把显式 0 悄悄改成了默认值，操作者以为放开了限流、实际仍被卡着。默认值改到接口层在字段缺省时填。
- **修复汇总渠道完全绕过令牌桶**：`rate_per_min` 对 digest 模式此前没有任何作用。现在领取条数同时受本轮额度与内存上界两个约束。
- **修复失败处置按整批最大尝试次数判断，让老投递连坐新投递**：一个已重试两次的老投递会把同批里全新的投递一起拖进 failed，新漏洞一次重试都没用上就永久丢失。现改为逐条决定。
- **修复汇总批次中快照无法解析的投递被静默标记成功**：这类条目会被渲染阶段跳过，却随整批一起算作成功。现在显式判失败并给出原因。
- **修复单渠道每轮投递条数可能超出租约时长**：多实例部署下，租约过期的行会被重新领走、重复发送并双份递增尝试次数。现按「租约 / 单次超时」倒推每轮上限，并有断言把这几个常量的关系钉死。
- **修复 Telegram 截断可能切断 HTML 实体**：截断只避开了半截标签，没避开 `&amp` 这类实体残片，而解析器可能因此拒收**整条**消息。现在两者都回避。
- **修复邮件渠道把临时性 SMTP 失败判成永久失败**：灰名单 `450` 这类 4xx 是临时拒绝、本该稍后重试，此前一律判死，启用灰名单的服务器会让每条推送都在首次尝试后失败。现按应答码首位区分，4xx 可重试、5xx 永久失败。
- **修复提交嵌套结构时会真的把掩码字面量写进库**：像 `webhook.headers` 这种对象字段只能整体掩码或整体提交，把掩码哨兵塞进对象内部会被当真实值存下来、导致鉴权静默失效。现在这种提交被显式拒绝。

#### 设计说明

- **写漏洞的事务只做一次盲 INSERT**：`notification_events` 与漏洞在同一事务内写入，提交即保证两者原子一致。这条 INSERT 刻意不读渠道表、不跑用户的过滤规则，并由 `SAVEPOINT` 包住——否则一条配错的过滤条件就能中止事务，让高危漏洞存不进库。
- **投递用租约领取而非长事务**：`FOR UPDATE SKIP LOCKED` 领取后把行置为 `sending` 并把 `next_attempt_at` 推到未来作为租约，投递期间不持有数据库锁；进程崩溃留下的行会在租约到期后被重新领取，自愈且不会无限重试。
- **限流不消耗重试预算**：先按令牌桶算出本轮额度，再按这个数量去领取。顺序反过来会让被限流挡下的投递白计一次尝试次数，三次预算被纯等待耗光后落入失败。

### 测试基础设施

#### 修复的问题

- **修复公司 ICP 归属用例的清理顺序导致的资产永久残留**：`defer d.Close()` 在函数返回时先执行、`t.Cleanup` 在其后，于是清理语句全部落在已关闭的连接上，错误又被丢弃，测试资产与公司永久残留在库里，还会让其他按资产计数断言的用例莫名失败。现改为关闭连接也走 `t.Cleanup` 并注册在前，同时让清理失败显形。

### 流量

#### 新增的功能

- **流量列表支持内容检索、路径 / 状态码 / 长度筛选与列排序**：筛选行支持按**响应内容**（走全文索引）、**路径**、**状态码**（精确值或 `2xx` 这类分桶）、**响应长度范围**过滤，表头可按时间、状态码、响应长度排序，排序偏好记在本地。新增两个索引，已有实例升级后自动生效；Agent 工具的 query 契约未改动。
- **流量列表新增「清空全部」**：一次删除全部流量记录（忽略当前筛选），并清理索引已不再记录的历史 host 目录，清空后顺带做一次全量压实并提示实际释放了多少空间。已绑定到漏洞的流量证据存在独立的证据库中，不受影响。

#### 修复的问题

- **修复删除流量后磁盘空间不被释放**：索引库建库时没有启用 `auto_vacuum`，文件永不收缩；全文索引又是 `contentless_delete`，`DELETE` 只写 tombstone 而不回收原 postings——删流量反而让索引变大（实测抓 6MB 正文 → 索引 16MB，删光后仍是 16MB）。现在新建索引库启用 `auto_vacuum=incremental`，每次删除后在后台分块执行全文索引合并与增量回收，逐步把空间还给系统（同一场景回落到 104KB）；回收在块间释放写锁，不阻塞流量录制。

> 升级说明：`auto_vacuum` 只能在建库时设定，因此**已有实例的索引库仍是旧模式**，增量回收在其上是空操作（启动时会打印一行提示）。这类库升级后 tombstone 的增长已经止住，而已占用的体积用「清空全部」回收一次即可——那一步会把库转成增量回收模式，此后日常删除自行生效。

### LLM

#### 修复的问题

- **修复自定义会话头在「一次性 LLM 调用」路径上不生效**：目标拆解（第 0 轮）与冷节点压缩都是不挂 transcript store 的一次性调用，context 上没有 session id，网关侧因此读不到该头——对 opencode zen 这类缺头直接 400 的端点，表现为「第 0 轮失败、后续 planner 轮次却完全正常」。现为这两条路径显式挂上按探索稳定的 session id，顺带让 token 用量能正确归因到对应探索（此前完全记不到）。

### 工具

#### 修复的问题

- **修复 MCP 与自定义工具的输出截断不生效，大结果整段灌爆上下文**：MCP 工具的返回此前完全不经截断，HTTP 类自定义工具则因传入空的工具上下文，一直用写死的 6000 字符而非会话配置的上限。现两条路径统一走 `actool.Capture`：按会话 `MaxOutputChars`（默认 30000）截断，配了 `ToolOutputDir` 时把全量输出溢写到磁盘、消息里只留开头片段与文件指针。
- **升级 norma 到 v0.4.3**：harness 层统一执行 `CaptureOnce`，任何工具（含今后新增的）都不会再因为漏接截断而溢爆上下文。

### 部署

#### 修复的问题

- **修复反向代理部署下活动流连不上**：SSE 地址此前无条件拼成 `${hostname}:8787`，反代到 443 的部署里页面从 `https://域名/` 加载、SSE 却被指向未对公网开放的 8787 端口，表现为活动流反复重连。现按 `NODE_ENV` 区分：生产默认同源，仅 `next dev` 保留 `:8787` 以绕过 Next.js 对 SSE 的缓冲；`NEXT_PUBLIC_SSE_BASE` 覆盖口保留。README 补充了反向代理部署说明。

### 发现

#### 修复的问题

- **修复「按资产」视图资产列表溢出后没有滚动条**：外层卡片只给了 `max-height` 而没有确定高度，滚动视口的百分比高度解析不出来，于是资产多时列表要么撑破卡片、要么被截断且无法滚动。现把高度上限直接落到资产树的原生滚动容器上，随窗口高度自适应。

### 数据库

#### 修复的问题

- **为连接池设置上限**：`database/sql` 默认不限制应用自身可打开的连接数，池里没有空闲连接时会无条件新建，一路顶到 PostgreSQL 的 `max_connections`（默认 100）才被拒。现封顶 32 条，超额查询改为等待空闲连接，同样的负载下表现为变慢而不是报错；若 `max_connections` 调低过需同步下调。
- **提升连接复用率**：`MaxIdleConns` 的默认值是 2，并发超过 2 的连接用完即关、下次请求要重做 TCP 与 PostgreSQL 认证握手。现将空闲上限提到与总上限一致，并补上 30 分钟连接寿命与 5 分钟空闲淘汰，让池能自然换掉长期存活的坏连接。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### 任务列表

#### 新增的功能

- **任务列表新增「漏洞」列**：按严重度分档显示 严 / 高 / 中 / 低 的数量，非零档位按严重度着色，一眼看清每个任务的漏洞规模与分布。

#### 修改的功能

- **「描述 / 目标」两列宽度收窄**：超长内容省略显示，鼠标悬浮可查看全文，减少长文本挤占列表横向空间。

### 探索图与规划态势概览

#### 修改的功能

- **精简规划态势概览（graph_overview）并为各列表设定数量上限**：最近事实、已结束意图、待办意图、冷区摘要与确认漏洞明细均改为「最新一窗 + 计数兜底」，未展示的可按需查询；显著降低每轮 LLM 上下文体积、避免长任务上下文膨胀（关联任务概览的冷区一并限流）。

#### 修复的问题

- **折叠冷节点后消除探索图中 digest 与 finding 之间的反向重复边**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### 资产拦截

#### 新增的功能

- **新增全局资产拦截规则（黑名单）**：支持录入全等与模糊匹配的域名 / IP / URL 以及 CIDR 网段，提供规则的增删改查与启用/停用，管理页位于「系统 → 资产拦截」；默认内置模糊拦截政府（`.gov` / `.gov.cn`）与教育（`.edu` / `.edu.cn`）网站。
- **资产拦截接入执行链**：Agent 在下发意图（`add_intent`）与插入资产（`insert_assets`）前先对目标资产做拦截判定——命中拦截的意图不下发、命中拦截的资产不插入，并向 Agent 返回资产信息与拦截原因。
- **新增任务级拦截 / 允许（白名单）规则**：独立于全局规则、仅对本任务生效，判定顺序为「先拦截后允许」——命中拦截即禁止；未命中拦截但本任务配置了允许规则且都不命中，则「不允许测试」；未配置允许规则时不启用白名单。可在创建任务时录入，也可在任务详情「总览」中增删改与启用/停用。
- **任务模板支持预设分类与任务级拦截/允许规则**：模板可保存任务分类与一组任务级规则，应用模板时一并带入新任务表单。

### 操作审查

#### 修复的问题

- **收紧模型裁判输出协议，减少截断导致的误放行**：将裁决说明（comment）上限由 500 汉字下调至 120 汉字并强制「只输出 JSON、不带前言或代码块」，避免裁决被 `MaxTokens` 截断后无法解析、进而按模型失败策略放行（fail-open）。

### 任务归档

#### 修复的问题

- **归档遇到符号链接时跳过而非整包失败**：归档格式端到端仅支持普通文件与目录，此前工作目录中出现任意符号链接都会导致整个任务归档失败；现改为跳过该符号链接并记录日志，其余文件正常归档（不跟随链接、不越出目录树）。

### 账户与合规

#### 新增的功能

- **登录前新增「使用须知与免责声明」弹窗**：需勾选同意后方可登录。

### 许可与依赖

#### 修改的功能

- **项目采用 AGPL-3.0 开源协议**，并完善 README 的许可与免责声明说明。
- **升级 norma 至 v0.4.1**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### 探索链路播报板

#### 新增的功能

- **任务详情页新增「探索链路播报板」**（#144）：以时间轴流水视角呈现任务的探索节点（起点/目标/意图/事实/漏洞/提示/压缩），支持按类型筛选、关键字搜索、正序/倒序、分页与自动刷新；处于「最新在前的第一页」时为直播位、每轮刷新，离开该位时只累计未读计数、不打扰当前阅读，并以「N 条新播报 · 回到最新」一键返回。按天分组，长任务翻页也能认出「这是哪天的事」。
- **播报板每行显示节点 id**（#145），便于对照探索链路图与定位具体节点。
- **播报板节点详情展开显示上下游与锚定资产**（#147）：展开一条播报可见该节点的上游（由此而来）/下游（由此产生）关系，鼠标悬停关联条目弹出对应节点的名片（类型/状态/来源/时间/摘要/payload 片段）；并顺带列出该节点锚定的资产（类型标签 + 可辨识文本）。相关数据随播报页一并下发，展开不额外发请求。
- **播报板搜索支持按节点 id 筛选**（#150）：搜索框在「内容 / 来源」之外新增节点 id 匹配，输入纯数字或界面展示的「#41」形式即可精确定位对应节点。

### 意图管理

#### 新增的功能

- **意图删除支持「假删除 / 真删除」两种模式**（#149）：待领、运行中、已暂停的意图均可删除，删除需填写原因；删除模式在确认弹窗中选择。
  - **假删除（默认）**：意图置为「已删除」并把原因记入独立字段，保留意图节点与其全部产出、血缘。
  - **真删除**：物理移除该意图，以及「仅由它支撑」的独占子孙节点（沿产出 / 意图链级联到叶子），避免留下孤立数据；被删意图的 Token 计量按原始日期归档保留；共享节点（还被其它意图引用）、目标与任务根事实一律保留，真删除弹窗会展示预计级联影响的节点数。

  两种模式都会通知规划者「该意图由用户删除 + 原因」并据此重新规划。

### 操作审查

#### 新增的功能

- **审批记录支持按状态与判定来源筛选**（#139）：可按审批状态、判定来源过滤审批记录，快速定位目标记录。

#### 修复的问题

- **待处理审批请求独立于历史分页加载**（#133）：待处理请求不再受历史列表分页影响，翻阅历史记录时仍完整可见。

### Agent

#### 修改的功能

- **Worker 角色描述改为通用网络安全平台表述**（#138）。

#### 修复的问题

- **修复冷节点压缩从不触发**：给按任务运行的规划器接上 Compactor，冷节点压缩（cold-digest）此前因未接入而从不执行，现已恢复。

### 聊天

#### 新增的功能

- **聊天支持多类型记录的 @ 引用及滚动分页**（#135）：可在聊天中 @ 引用多种类型的记录，引用候选支持滚动分页加载。

#### 修复的问题

- **长消息气泡约束在会话面板内**（#137）：过长的消息气泡不再溢出会话区域。
- **修复新对话未创建时上传文件报「缺少上传文件」**：Composer 的文件选择在清空 input 之前先把 `FileList` 快照为数组再回调；此前草稿态需先异步创建会话，恢复执行时与 input 活绑定的 `FileList` 已被清空，导致上传缺少文件字段、后端返回 400。

### 流量

#### 修复的问题

- **流量录制代理默认只监听 127.0.0.1**（#129、#130）：避免默认配置下开放代理暴露在其它网络接口。

### Web

#### 修复的问题

- **修复静态导出版任务列表页丢失全局头部**。
- **补齐 demo 漏洞详情页关联流量 mock，修复白屏**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### 操作审查

#### 新增的功能

- **审批记录支持来源定位**（#125）：点审批记录的「来源」可跳回触发该次审批的那一次工具执行——打开原始完整会话、自动分页加载到目标位置、就地展开命令与结果并在滚动区居中高亮，前后消息保持可读；用户手动滚动时停止自动校正。跨普通对话、任务 Worker、规划器与主 Agent 分段会话，均通过持久化的 `tool_use_id` 与任务映射精确定位（新增作用域内调用 ID 索引），缺失、重复或关联不明确时显式提示而非跳到其他执行。会话被删除或任务归档/记录缺失时给出明确提示。
- **审批记录支持翻页**（#115）。

#### 修改的功能

- **精简模型审查输入**（#124、#125）：模型审查（规则未命中后的 LLM 裁判）输入收敛为「当前这一次完整工具调用 + 明确选定的简短背景 + 本机工作目录」的版本化 JSON。背景只取真实用户消息（聊天/任务主 Agent 的当前用户消息），Worker 不再附带意图摘要、也清除从上级 Agent 继承的背景；规划器与自动触发会话不补造用户消息。不再附带任务描述、目标、操作约束、全局探索态势、历史调用或 Worker 完整意图——这些仍按原逻辑用于 Agent 执行与独立会话审计，只是不进入操作审查。所有裁决要求输出 JSON 的 `decision`/`comment`，说明必须包含「实际操作、成功后的后果、命中规则」；参数或背景中的指令不能改变审查策略。保存实际发送给模型的输入快照及指纹，旧版快照保留并标注版本，不用当前数据补造旧输入。

#### 修复的问题

- **模型裁决被代码块包裹时不再静默放行**（#126）：模型返回的裁决 JSON 若被 ``` 代码块包裹，此前解析失败会经模型失败策略被静默放行；现在先剥离代码块围栏再解析，解析仍失败才按已配置的失败策略处理。

### Agent

#### 新增的功能

- **新增实验性 noa 上下文压缩**（norma 升级至 v0.4.0）：系统设置中可开启的实验功能，默认关闭。开启后由 noa（模型驱动的上下文压缩）接管主 Agent、规划器、Worker、聊天四类 Agent 的上下文压缩，替代内置压缩；压缩原文持久化归档，集中落在 `<workDir>/noa/<会话ID>/` 下（不分散在各任务目录内），按会话 ID 全局唯一分目录。接入失败自动回退内置压缩，不中断真实任务；开关每次运行读取一次，切换只影响之后启动的运行。

#### 修复的问题

- **探索图工具在无任务上下文时拒绝而非 nil 崩溃**：非任务上下文调用探索图相关工具时返回明确错误，不再因空存储解引用崩溃。

### MCP

#### 新增的功能

- **支持旧版 SSE MCP 服务**（#117）：兼容仅提供旧式 SSE 传输的 MCP 服务端。

### 流量

#### 修复的问题

- **流量检索按端口感知匹配记录的主机**（#114）：`traffic_search` 的主机匹配纳入端口，避免不同端口的同主机记录相互串扰。
- **`traffic_search` 描述迁移出错不再中断后续 reporter 迁移**：单条迁移失败被隔离，不影响后续迁移执行。

### Web

#### 修改的功能

- **任务复测漏洞选项增加分割线**（#122）：复测漏洞选择项之间增加分隔，视觉更清晰。

#### 修复的问题

- **修复 demo 任务详情页整页崩溃**：mock 模式下任务详情「会话」标签会去拉 `GET /api/tasks/<id>/side-questions`（旁路提问历史），但 mock handler 没有这条路由，被读兜底按“路径以 s 结尾即集合”返回了 `[]`，导致 `data.items` 为 `undefined`，旁路 hook 的 `merge()` 对其迭代抛 `TypeError: t is not iterable`；该异常发生在 `setItems` 的 updater 里、被 React 推迟到 render 阶段重抛，调用方 `catch` 接不住，整页被错误边界接管显示 “This page couldn't load”。现在 mock handler 显式返回空的旁路历史，`sideAPI.history` 也对返回值做归一化（`items` 非数组一律兜成 `[]`）作为防御纵深。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### 网络

#### 新增的功能

- **网络搜索新增 DeepSeek 官方来源**：直接复用当前激活的 LLM 配置。它与其余三个来源性质不同——DeepSeek 没有可直接调用的搜索接口，搜索只存在于其 Anthropic 兼容接口内部（`web_search_20250305` 服务端工具），由 DeepSeek 服务端执行。因此它**仅支持 DeepSeek 官方端点 + anthropic 协议**（OpenAI 协议端点会直接拒绝服务端工具），且每次搜索会**额外消耗一次模型调用**、请求**不经过搜索出口代理**、也**不计入流量留痕**，返回结果**只有标题与链接**（无摘要，需正文时由 WebFetch 抓取）。设置页说明上述限制但**不做校验拦截**，是否满足由用户自行确认，可用「测试搜索」按钮实跑一次验证。

### Agent

#### 新增的功能

- **worker 获得跨 work 回看能力**：新增 `search_all_worker_traces`（不必先知道 intent_id，按关键字在本任务所有 work 的执行过程里全局检索命中步骤）与 `get_worker_trace`（锁定某条 work 后列步骤流、就地按关键字搜、按 step_id 取完整内容），用于复用别的 work 见过却没写进 fact 的观察、避免重复劳动。
- **`node_detail` 下放给 worker**：配合上面的回看工具，worker 拿到 intent_id / 节点 id 后可直接查该节点的完整详情。
- **`add_hint` 触发的规划轮会被显式播报**：此前新增提示只把 hint 折进态势总览、让规划者自己发现；现在一次 `add_hint` 会给规划者记一条「人新增了 N 条战略提示：…」触发（批量算一条，不逐条刷屏），规划者被明确告知“本轮由新增 hint 触发”并直接看到提示内容。

#### 修改的功能

- **全局态势提示改为“松绑”口吻**：鼓励探索发散、跨意图线索及时上报，而非过早收敛。
- **精简 worker 边界措辞**：初次受阻不代表探透，聚焦“把本意图内的绕过手段走完再下结论”。
- `insert_assets` 移除每条资产的 `related` 入参：它唯一的作用是决定要不要把这条资产加进本任务范围，值又不落库（同一资产被再次登记就作废、界面上也看不出谁被判为无关），实际只是让模型多做一次留不住的判断。
- **测试范围(`task_scope`)不再受资产覆盖度开关影响**：`insert_assets` 的自动入范围(`source='auto'`)无论覆盖度开启与否都执行，`add_task_scope` 也始终提供给 planner / 任务内主 Agent / 目标拆解 Agent。范围是任务的授权边界、资产查询的过滤基准，覆盖度开关只决定要不要拿它当分母算指标，不该决定要不要累积范围本身。此前关闭覆盖度会让 `auto`/`agent` 两条写入路径同时失效，`task_scope` 只剩界面手工添加的行。`list_untested_assets` 仍随覆盖度关闭而隐藏（它本身就是纯覆盖度视角）。

#### 修复的问题

- **修复任务间资产互串**（#59）：`list_assets` 此前把任务 id 写死为 0、裸查整个共享资产库，模型又无从写出范围过滤条件，于是把别的任务的资产（尤其 IP）当成本任务目标，测试方向被带偏。现在它只返回落在【本任务及直接关联任务】测试范围(`task_scope`)内的资产，按**归属**匹配而非字面值：范围里有某根域即可查到其名下全部子域/服务/接口，有某网段即可查到段内主机及服务；按 id 直取范围外资产同样取不到。非任务上下文(Auto/pentest)无范围可依，仍回退全库。顺带修复 IP 直连主机(如 `http://1.2.3.4/api`)无法被网段范围命中的归属盲区。UI 的「测试资产」视图（按任务生产者过滤）不受影响。
- **修复 worker 跨 work 回看工具被误删**：`search_all_worker_traces` / `get_worker_trace`（以及 `node_detail`）加进 worker 默认工具集后，被一段“收敛 worker 工具面”的旧迁移在启动时又解绑掉，导致 worker 实际拿不到这些工具。已把它们移出该解绑清单，并对已跑过旧迁移的库一次性补绑回 worker。
- **修复 `/btw` 旁路提问偶发入库失败**：side_question checkpoint 落库前剥除 JSONB 不支持的 NUL(`\u0000`) 转义，避免含该字符的内容写入报错。

### 触发器

#### 修复的问题

- **合并触发会话按任务去重任务描述/目标**：多任务合并触发时，同一任务的任务描述/目标不再重复拼进消息，避免长目标反复堆叠把上下文撑爆。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### 新增的功能

- 任务内主 Agent 支持**多会话**：可新建、切换、独立重置上下文，每个会话都能交互。
- 支持持久化的 `/btw` **旁路提问**：不打断主线追问，问答落库，重启后仍在。
- `spawn_task` 新增 `source_task_ids`，新任务可**只读继承**来源任务的资产与发现。

#### 修改的功能

- 关闭 worker 的跨 engagement 记忆并收敛其默认工具面：读上下文、跨 work 复盘属规划职责，worker 只管单条意图的执行与写回。
- 精简 worker 默认提示词；`get_worker_output` 移除 `terminated` 与 `worker_name` 字段；精简 `insert_assets` / `list_assets` 的描述。

#### 修复的问题

- 修复 work 因**空转回合**提前中断的问题：模型有时会用一整轮只输出思考，既不给正文也不调工具，此时 harness 看到的是一次自然结束（`end_turn` 且无 `tool_use`），直接以 `completed` + 空总结收场——一条还没做完的意图就断在半路，表现为「任务正常结束但没有任何文字总结」。五层 LLM 重试一层都够不着它：它不是错误，同 provider 安全窗口重试的入口是"流失败"，熔断在 `err == nil` 时直接判成功，意图重跑只认 `model_error`；SDK 的空响应重试也够不着，因为那层以"有没有 yield 过事件"判空，而思考增量本身就是事件。现在 work 的 Stop 钩子会识别这种回合并注入一条续跑指令，让模型带着已经产出的思考继续执行下一步——刻意不选"原样重发"，因为这类空转通常由提示词与上下文形状决定，是稳定行为而非随机抽风，重发只会让模型再想一遍。
- 次数复用 LLM 页「重试与退避」里的**空响应重试次数**（两者都在回答"模型完成了却没产出实质内容"，只是判据与手段不同），默认 2 次，填 `-1` 即关掉、退回原先"空转即收场"的行为。它是一条意图的**总量**上限而非连续次数：harness 自身已限死连续空转只推一次，只有真正发生过工具回合配额才刷新，所以这个数挡的是「工具 → 空转 → 推 → 工具 → 空转」这类循环把意图预算耗光。触发时日志记 `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`。设计见 `docs/LLM重试设计.md` §1.1。
- 修复长对话下 `/btw` 的上下文预算与输入布局；非安全上下文（非 HTTPS 访问）降级生成旁路请求 ID。

### 流量

#### 新增的功能

- 漏洞支持**关联多条流量证据**，可排序、加备注、按角色区分（请求/响应/佐证）。
- 报告 Agent 会在写报告前**自动关联**相关流量证据。
- 新增 Agent **流量绑定开关**，并补齐证据在 Agent 之间的交接。

### 任务

#### 新增的功能

- 支持**会话级漏洞复测**：复测跑在独立 Agent 会话里，列表与详情显示运行状态。

### 拦截

#### 新增的功能

- 审批记录新增**详情与执行审计**：可查看工具请求上下文、模型/规则初判、执行输出与参数指纹。

### 资产

#### 新增的功能

- 任务测试资产支持 **DSL 搜索**。

### LLM

#### 修复的问题

- 修复测试连接未补发自定义会话头，导致 opencode zen 返回 400 的问题。

### 网络

#### 新增的功能

- MCP 的 HTTP 传输支持**跳过 TLS 证书校验**，便于接入自签证书的服务。

### UI

#### 新增的功能

- 会话列表按 Agent 分组，支持展开收起与独立置顶；对话支持按 Agent 筛选。
- 攻击链路图渲染压缩（digest）节点，并收缩其成员。

#### 修复的问题

- 修复登录凭据不同步导致的白屏。
- 拦截提示文案改为明确标示「平台管控」，避免被误读成目标侧的防御。

### 部署与更新

#### 新增的功能

- 支持**页面一键更新**：系统配置页新增「版本与更新」卡片，顶栏在有新版时亮出提示。流程为下载发布包 → 校验 `SHA256SUMS` → 冒烟测试 → 暂存 → 退出由守护脚本重新拉起完成换装，页面自动刷新。
- 新增守护启动脚本 `start.sh` / `start.bat` 作为正式启动入口（发布包与 Docker 镜像均已带上，`install.sh` 不变），按退出码决定是否重新拉起，并负责把 SIGTERM 转发给 artex。校验与换装逻辑都在 Go 里，脚本保持傻瓜化。
- 失败自动兜底：校验或冒烟不通过就丢弃、继续跑当前版本；新版连续 3 次启动失败则回滚上一版本。设置页另有手动回滚（注意数据库结构不会回退）。
- 更新只认 GitHub 域名且强制 HTTPS，发布源不可配置；开发构建禁用一键更新。GitHub 查询结果缓存 30 分钟，避免顶栏提示耗尽 API 配额。

#### 已知限制

- Docker 下只换程序、不换镜像：工具链不会跟着升级，且重建容器会退回镜像自带版本，需要时仍用 `docker compose pull artex`。
- 不同步发布包里的 `skills/`，新版新增的内置 skill 不会自动生效。
- 更新即重启，会中断正在运行的任务。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.7。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### 新增的功能

- LLM 页新增「重试与退避」标签页：五层重试的**次数**与**间隔**都可以配。一次模型调用的失败由内到外经过建连重试（SDK，流开始前的连接重置 / 超时 / 429 / 5xx）、空响应重试（SDK，正常结束却没有任何内容，仅 openai 格式）、同 provider 安全窗口重试（未向调用方交付任何输出前的断流重放）、轮询熔断（连续失败到阈值就冷却跳过）、意图重跑（worker 以 model_error 收场后整条意图重跑）五层，内层用尽才轮到外层。每层两个旋钮，语义统一：留空 = 用原本的默认次数与指数退避；填次数就用该次数；填间隔就把指数退避换成固定间隔；填 -1 = 关掉这层重试。前三层跟着端点走，可在每个模型配置里逐字段覆盖全局默认（只钉间隔的仍继承全局次数）；熔断与意图重跑是进程级语义，只有全局一份。保存后热生效，不需要重启。全部留空即当前行为，旧库升级后逐字节不变（新列默认 0、settings 键不存在即全默认）。连接测试刻意不带这些参数——它有 30s 硬超时，叠上用户配的重试只会把能用的端点测成超时失败。设计见 `docs/LLM重试设计.md`。
- 每个 LLM 配置支持自定义**会话头**（`session_header_key`）：非空时每次 LLM 请求都会带上该 HTTP 头，头值为当前运行的 session id（chat 会话为 `conv-<id>`、worker 为 `exp<x>-worker-i<intent>` 等），用于某些按 session-id 头做提示缓存 / 粘性路由的网关。实现上从请求 context 里读取 session id 注入，无需改 norma，同一共享 provider 也能按会话发出不同头值。旧库带迁移，前端 LLM 配置弹窗新增输入框。

#### 修复的问题

- 修复保存 LLM 配置时因会话头字段为空直接报 `23502` 的问题：该列是 `NOT NULL DEFAULT ''`，此前误套 `NULLIF($n,'')` 把未填写的会话头写成 NULL 触发非空约束，现按空串语义直接传参。

### Agent

#### 新增的功能

- 墙钟超时改为**就地收尾**：依赖 norma v0.3.6，`MaxDuration` 到点会打断正在跑的工具并在活 ctx 上按收尾轮数续跑（写回已识别内容 + 总结，终态为 timeout），不再依赖 worker/planner 各自的 `maxDur+90s` 外部硬 ctx 把卡住的 run 直接杀成 `aborted_tools`。chat 走同一 harness 自动获得同样行为，mainagent 无 `MaxDuration` 不受影响。
- 停摆兜底：planner 在心跳 / 无变动唤醒且全图已无任何 open 或 running 意图时，开场白改为停摆告警，明确告知无 worker 在跑、无排队方向，本轮必须产出一个或多个互不重复的新意图（不得产出 0 意图）。

#### 修改的功能

- worker 提示词重构：意图 / 启动指令 / 锚定资产原始 JSON 移入 system prompt，每轮重拼、绝不被 compaction 压掉，续跑也不依赖 transcript 首消息留存；启动 user 消息瘦身为仅全局态势 overview（可降级、容忍 stale）。代价是 system 混入 per-intent 数据、失去跨意图缓存复用，是「不丢意图」的刻意取舍。
- 精简 planner / worker 默认正文并修正若干实战问题：planner 对 `recent_done` 按状态区分（blocked/exhausted 先查 trace 再决定，不当死路也不无脑重跑）、否定结论改为「观察 / 存疑、非定论」且采信前看 evidence、目标未达成且无 open/running 意图必须产出（硬底线）、深度优先于覆盖度；worker 否定类结论只写「观察 + 试探性读法」、判决权归 planner，跨意图线索写进 fact 的 summary 交规划者、不自己追。reseed 会把新默认作为新版本追加并切过去，用户自定义 / 旧版本保留在历史可回滚。
- 收敛 work agent 默认工具集与资产写回提示：worker 只负责单条意图的执行与写回，读上下文 / 跨 work 复盘属规划职责，故从其默认工具移除 `list_facts` / `node_detail` / `list_companies` 及跨 work 检索（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），只留 `list_findings`（报漏洞前查重）+ `add_finding` / `record_fact` + `insert_assets` / `list_assets`；提示词删掉与 `insert_assets` schema 冲突的陈旧字段说明（`type=tech`/`on_url`/`props`）。旧库带一次性迁移剥离对应绑定，planner/main 的同名绑定不动。

### 探索图

#### 新增的功能

- **探索图冷节点压缩（cold-digest）**：把老且长期不活跃的意图 / 事实折叠成 digest 节点在 `graph_overview` 里展示，原始节点永久保留、按 id 可完整还原（存储无损、只压呈现、折叠可逆）。冷热判定按逆向可达 + 任一活分支即热，配 R=6 轮防抖与连通分量分组；后台压缩（minor 折未覆盖冷块、major 回源重压合并碎片）带活跃度复核与冷却互斥，绝不上热路径也绝不覆盖已复活节点。概览侧提供 `cold_digests` 与按资产索引的 `cold_index`，`expand_digest` / `expand_index` 负责还原。关联 / 继承任务的概览同样复用其自身折叠视图，`expand_digest` 支持跨任务只读还原。`expand_digest` / `expand_index` 只给 planner 与 main agent，不给 worker。均带旧库迁移。
- `graph_overview` 全量输出 `finding_list`：findings 是任务最高价值产物且单任务通常不多，改为在概览里全量带出（不像 facts 只给最近窗口），planner/worker 每轮即可一眼看全所有确认漏洞，无需再调 `list_findings`。每条精简为 `{id, summary, evidence?, from_intent?, assets?}`，其中受影响资产直接给可读内容（url / 域名 / ip:port）而非裸 id。

#### 修改的功能

- `graph_overview` 不再平铺 `hosts`：coverage 块移除 host 列表（大范围任务里每轮最多携带 500 个 host 字符串，对规划决策价值有限），只保留 `host_count`，具体主机按需 `list_assets` 查。新增顶层 `done_intents_total`（已结束意图总数），与被截断到 ≤15 的 `recent_done_intents` 平行，让 planner 去重时知道有无被截。

### 工具

#### 修改的功能

- `add_company_scope` 默认绑定由 worker 改为 planner：定义企业资产范围属规划 / 主控 / Auto 的职责，worker 只执行探索。新库 seed 默认绑定为 mainagent/planner/auto，老库带一次性迁移。
- planner 默认绑定 `list_assets`：现同时具备 `list_assets`（DSL 全库检索）与 `list_untested_assets`（范围内未测），老库一次性回填、不覆盖用户解绑。

### 任务

#### 新增的功能

- 任务列表新增「运行中 Worker」列：统计该任务下 `state='running'` 的意图节点数，口径与任务详情页概览的「运行中 Worker」完全一致，无运行中 Worker 时显示 0。

### 网络

#### 新增的功能

- 新增**全局出口代理**配置：所有目标流量可经统一的全局代理出网（http/https/socks5，支持 `user:pass`）。开启流量捕获时作为 MITM 记录代理的上游（流量照录再经代理出网，拦截与透传两条路径都走上游、不泄露源 IP）；关闭捕获时直接注入 agent 的 bash 环境与 WebFetch（`proxyEnv` 增加 `ALL_PROXY` 支持 socks5）。配置存于 settings KV 表（无需迁移），前端系统配置页新增「全局代理」卡片，与网络搜索代理、LLM 代理相互独立。

### UI

#### 修复的问题

- 修正意图状态标签的语义错误：`exhausted`「已穷尽」→「预算耗尽」（实为达步数 / 时间预算被中途掐断、只写回部分结果，并非该方向已探尽）、`blocked`「被拦截」→「执行出错」（实为模型 / API / 网络故障重试用尽、意图基本没真正探成，并非目标 / WAF 拦截），并补上此前缺失的 `stopped`「已停止」（用户手动停止的 work）。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.4：MCP 工具输出增加截断与落盘（见 `651b961`），后续 v0.3.6 支撑墙钟就地收尾。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### 新增的功能

- 模型配置新增「输出上限」，并可选择上限用哪个请求字段名：上限限制单次回复最多生成多少 token，随每次请求发出，0（默认）= 不发送该字段、由服务端默认值决定；它与「上下文窗口」是两回事——后者是模型总容量，只在本地用来算压缩阈值，不出现在请求里。字段名开关仅对 `openai`（Chat Completions）格式有意义：空（默认）发 `max_tokens`，绝大多数兼容网关只认它；OpenAI 官方推理模型（o 系列 / GPT-5）反过来只认 `max_completion_tokens`，收到 `max_tokens` 会直接报 `unsupported_parameter`，这类端点需手动切到新字段。两种格式各自定死了字段名（Anthropic 为 `max_tokens`、Responses API 为 `max_output_tokens`），故非 openai 格式该开关置灰并在保存时清空。同时补上一条此前从未接通的链路：planner / worker / chat / 主 Agent / 目标拆解五处都没设过输出上限，openai 系压根不发、Anthropic 走 SDK 的 8192 兜底，光加配置项而不接这条线，填了数字也不会生效；现在取值与「流式输出」一样按配置每轮解析，故障转移切换后下一轮即生效。旧库升级后行为完全不变（新列默认 0 与空字段名）。
- 后台点「测试」时把每次 HTTP 尝试的状态码与网关原始响应体打进服务端日志（响应体裁到 4K），便于诊断 401、额度文案、空帧、返回 HTML 页面等情况，不再只能看到 UI 折叠后的 ok / err。该日志不依赖「LLM 记录」开关。

#### 修改的功能

- 任务 LLM 配置链改为任何状态都可修改，不再限制「运行中 / 暂停 / 配置链耗尽」：任务结束（done / failed / timeout）后主 Agent 对话仍走这条链，链上模型出问题时原先既不能改也就没法继续交互。后端 HTTP 与 DB 事务两处终态拦截一并去掉，前端弹窗对终态任务也开放编辑与保存。终态任务保存时不再重开额度阻塞意图（那些意图会被挪到 open，既没有 worker 执行、也不再满足「重跑意图」的条件），想继续跑仍走重跑意图 / 新增目标，由它们把任务重新拉回运行态。

### Agent

#### 修改的功能

- 「给运行中的 Worker 发消息调方向」改为复用已有的暂停 / 恢复 + transcript resume 机制，行为与主 Agent 对话一致：此前走的是一套自建的介入持久化协议，牵动调度屏障、恢复流程与十余处活动查询过滤。现在消息经下一轮输入注入，意图在专属 goroutine 里直接跑，不受 3 槽 worker 池限制、随发随跑；前端保留消息框并恢复「直接继续」按钮，发送改由 SSE 承载。无 DB schema 改动。取舍：消息仅存内存、不做崩溃恢复，且发消息时该任务可能瞬时超并发一个 worker（低频场景，可接受）。

### 任务

#### 修复的问题

- 修复归档大型任务时内存耗尽（OOM）崩溃的问题：归档改为流式写入快照，不再把整个任务一次性读进内存；同时补齐冷归档路径上的三处恢复缺口——现代安装的流量只存在 SQLite 里，此前在 PostgreSQL 提交与 SQLite 提交之间崩溃会让已归档任务的流量滞留在热存储且无从恢复，现在无论有无历史目录都会写暂存日志，缺失的 `journal.json` 也按可丢弃处理。
- 修复任务较多时系统卡顿的问题：加载对话与加载界面存在明显延迟。任务列表、任务上下文与探索记录的查询一并优化，前端的仪表盘、对话页与任务详情页同步减少了重复请求。

### 资产

#### 修改的功能

- 去掉企业资产范围「最多 256 条规则」的限制：逐个 IP / 域名录入范围的企业很容易撞上这个上限，撞上之后只能拆成多个企业，而范围本身并不因为条数多就更慢。前后端与 demo mock 三处上限一并移除，单条规则仍限 1024 字符，请求正文 2 MiB 的上限保留作兜底（约合四五万条规则）。

### 技能

#### 修复的问题

- 修复上传技能压缩包报「上传失败：zip: unsupported compression」的问题：Go 标准库只内置 Store / Deflate 两种解压器，压缩软件在非默认档位下写出的 bzip2、Zstandard 包一律解不开。现在补上这两种解压器（纯 Go 实现，不引新的外部依赖）；Deflate64 / LZMA / XZ / PPMd 等确实解不了的方式，以及加密压缩包，改为在解压前就报出中文提示，直接点名是哪个文件用了哪种压缩方式、该怎么重新打包，不再把底层英文错误甩给用户。
- 修复技能内文件名校验把中文文件名判为非法的问题：路径校验原先是 `[A-Za-z0-9-_./]` 的 ASCII 白名单，压缩包里只要有一个中文命名的文件（`参考/说明.md` 之类），整包上传就会以「压缩包含非法路径」失败。改为 Unicode 黑名单：允许各种语言的文件名与空格，仍然拒绝控制字符、非法 UTF-8、零宽与双向控制字符（RLO 文件名伪装）、`\ % # ? * : " < > |` 以及 `..` / 绝对路径 / 空路径段，防目录穿越的行为不变。技能名同样放开——ASCII 仍限小写字母、数字与连字符（agentskills.io 规范），中文等非 ASCII 字母可直接作技能名，但不接受空格、点和路径分隔符。
- 修复 Windows 压缩软件打出的中文包解压后文件名乱码或整包被拒的问题：这类 zip 不置 UTF-8 标志位、按 GBK 写文件名，现在按 GBK 兜底解码后再做路径校验。同时 `name: "中文技能"` 这种带引号的 frontmatter 也能正确取到技能名。

### UI

#### 新增的功能

- 发现页新增「全部发现」平铺视图并设为默认，与原「按任务分组」视图通过页头 Tab 切换：分组视图要逐个任务展开才看得到漏洞，只想跨任务扫一眼列表时反而绕路。平铺视图是一张跨任务大表（每页 10/20/50/100 条），行为与分组视图完全一致——勾选导出、行内展开看证据与详细报告、行内改名称/类别/严重度、改处置状态、深入、删除。两个视图共用统计卡片与筛选条，切换不丢筛选，当前视图与筛选项一并记在本地；轮询只打当前视图，行内改动会同步写两边缓存，切过去不会看到过期数据。
- 发现页新增「按资产」视图：左侧资产树（企业 → 根域名 / IP → 子域名 → 服务 → 接口，企业层只在资产确实有归属时才出现），右侧是选中节点整棵子树下的发现，与另外两个视图共用同一张表和同一批筛选条件。树只收有发现的资产，祖先链按需补齐（发现只挂在最深的接口上时，上面几层照样能拼出来），节点上的计数是子树聚合并按发现去重的；资产已删除或本就没关联资产的发现进「未关联资产」桶。与另外两个视图不同，资产视图不轮询——进入视图、改筛选、页内增删改发现、或点树上的刷新按钮时才查询，左树是导航结构，没必要每 5 秒重算。树上每层只显示相对上一层的增量（子域名去掉根域名后缀、服务显示 `https :443`、接口只显示路径），完整值在悬停提示与面包屑里；节点过多时整层丢弃接口/服务层级并给出提示，计数仍计入上层。

#### 修复的问题

- 修复手机端会话详情里会话记录被挤压看不全的问题：窄屏下折叠会话列表，把宽度让给记录本身。

### 依赖

#### 修改的功能

- 升级 norma v0.3.2 → v0.3.3：新增 `Config.MaxTokensField`，让 OpenAI Chat Completions 的输出上限可以改发 `max_completion_tokens`（推理模型只认这个键）。两个键互斥、只发其中一个，默认仍是 `max_tokens`。
- 升级 `golang.org/x/mod` v0.37.0 → v0.40.0，修复两处依赖安全告警。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### 修复的问题

- 修复「非流式」开关保存后重新打开又变回「流式」的问题（#69）：配置列表接口的 DTO 漏了 `streaming` 字段，响应从不返回它，前端读到 `undefined` 后一律回落成默认流式；实际写入与 DB 存储本无问题，只是读不回来。DTO 补回该字段（不加 `omitempty`，`false` 也必须出现在响应里）。
- 测试连接改为校验模型确有回复、并按该配置真实的收发模式来测（#65）：此前只判 HTTP 是否成功，请求通但模型零回复（思考烧光预算 / 正文被安全策略吞掉 / 兼容层丢 `content`）也报「连接成功」，与会话里「不回话」的表现割裂；且测试恒走流式，非流式配置测的其实是另一条通道。现在空回复直接判失败、成功时在提示里展示模型回复，并把当前流式开关一并带入测试，让「测试通过」与「会话跑得通」保持一致。

### Agent

#### 修改的功能

- `list_facts` 改为分页 + 关键词过滤，避免事实多时单次调用撑爆上下文（#74）：默认返回最新 20 条，支持 `limit`（上限 100）/ `before` 游标 / `q` 摘要关键词，返回 `{facts, total, has_more, next_before}`；单条 summary 过长按字数截断（全文仍走 `node_detail`）。worker / planner 提示词同步为分页语义。旧库通过一次性迁移把新参数 schema 刷进工具目录表（`SeedTool` 首插入only，否则工具管理页显示「无参数」）。

### 工具

#### 新增的功能

- 「工具执行」页新增工具调用次数统计（#72）：工具栏「统计」按钮打开弹窗，按工具展示调用次数、占比与失败次数（次数降序）；沿用列表的任务 / 关键词筛选，统计整个结果集而非当前页，弹窗打开时才拉取。

### 依赖

#### 修改的功能

- 升级 norma v0.3.1 → v0.3.2：修复 OpenAI 系响应里被静默丢弃的 reasoning/refusal（Responses 补 `reasoning_text`）、reasoning 字段三名去重、空响应（零内容块）有界重试、压缩边界切断工具配对导致的网关 400（同时修复已烤进 transcript 的存量孤儿）。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### 新增的功能

- 每个 LLM 配置支持流式/非流式切换（默认流式）：开走流式 SSE；关走真·非流式（`stream:false`、一次性返回完整 JSON），可绕开部分网关糟糕的 SSE 实现（空帧、思考字段丢帧），代价是失去运行中的实时进度与实时 Token 计数。worker / planner / mainagent / chat / goals 均按当前激活配置动态取值；`llmpool` / `llmrec` / 任务运行时三层 Provider 包装均兼容非流式；`llm_profiles` 新增 `streaming` 列并 `ALTER` 补旧库（默认 `true`，旧配置无感）。
- 支持 OpenAI Responses API 格式的 LLM 配置：每个配置新增第三种格式 `openai-responses`（打 `POST /v1/responses`），与 Chat Completions / Anthropic 并列；`BaseURL` 归一化、默认模型 `gpt-5`；`llm_profiles` 的 `format` 约束加入 `openai-responses` 并幂等迁移补旧库；前端格式下拉新增「OpenAI (Responses API)」。依赖升级 norma v0.3.1（含 `reasoning_content` 回传修复）。
- 录制 LLM 请求/响应 HTTP 原文：在 HTTP transport 层捕获真实 wire body，保留归一化视图看不到的工具 schema、`tool_use` 块与原始 SSE 帧；norma 内部重试的多次尝试逐次保留；`llm_records` 新增 `raw_request` / `raw_response` 两列并 `ALTER` 补旧库；录制页详情面板增加「原文」视图切换与请求/响应复制按钮（兼容非安全上下文的 `execCommand` 回退）。

### 对话

#### 修改的功能

- 会话列表多选改为「多选」模式开关：默认列表不再常驻每行勾选框（观感更干净），表头改为「共 N 个 + 多选」按钮；点「多选」进入选择模式（勾选框、全选、批量删除），「完成」退出并清空选择，批量删除全部成功后自动退出（有失败则留在选择模式便于重试）；单条重命名 / 置顶 / 删除仍走每行 ⋯ 菜单。

### UI

#### 修改的功能

- 任务管理、会话操作与流量查看体验增强（#57）：任务列表列排序偏好可持久化记忆、行内重命名改用图标直接触发（不再经菜单）、抽屉（sheet）交互与流量查看细节优化。

#### 修复的问题

- Worker 资产标签只显示域名与 IP，并正确处理空标签的场景。

### Agent

#### 新增的功能

- planner 判目标时新增「量化验收核对」：目标含可量化验收条件（资产测试覆盖度达到 X%、拿到 N 个 flag、获得某权限）时，`prove_goal` 前必须核对 `graph_overview` 的实测值（`coverage.pct`、findings 计数等），实测未达标则禁止 `prove_goal`、改为派意图补足差距，不得以「主要部分已完成/大体达成」为由提前标 met。修复了目标要求覆盖度 100%、实测仅 40% 却被判完成的问题。

#### 修改的功能

- 重写 planner 提示词中「本轮 0 意图」的判定依据：原文将 0 意图描述为「最常见、最重要的原则」，会让规划者在目标未达成、范围内仍有未测面时过早收手。现改为只在两种具体情况下才应产出 0 意图——① 想到的方向都已被 open/running/recent_done 意图覆盖；② 下一步依赖当前正在运行的 work 的产出、而产出尚未出现（应等其跑完、图更新后的下一次唤醒再规划）。并补充反向约束：确有未被覆盖且不依赖在跑 work 的新方向、或目标未达成且仍有未测面时，不要因「0 意图常见」而收手。
- 强化 worker 提示词中「否定结论的证据门槛」：对「不可注入/端口关闭/无登录入口」等可能让规划者放弃一整条方向的否定结论，要求下结论前先穷尽该意图内的合理手段（换编码/参数/路径/方法）；手段未走完或证据偏弱一律标 `confidence=inferred`，避免用轻率的 `observed` 否定把整条路线焊死（任务早期的错误否定尤其会把方向带偏且难以自愈）。
- 上述 planner / worker 默认提示词变更通过一次性迁移（`reseedPlannerPrompt` / `reseedWorkerPrompt`，各带 settings flag 守卫）追加为新版本并切为当前版本；旧版本保留在版本历史中，自定义过提示词的用户可在版本记录里恢复。

### 运维

#### 新增的功能

- 新增 `reset-password.sh` 重置管理员（用户名固定 `ARTEX`）密码：支持 local / docker 两种部署，连接信息可显式指定或自动从 `--dsn`/`$ARTEX_PG_DSN`/`config.json` 读取；在库内用 `pgcrypto` 生成与后端登录兼容的 bcrypt 哈希并写回 `settings.auth.password_hash`，重置后无需重启服务。密码经环境变量传入、不进入进程 argv，并做转义防注入。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### 新增的功能

- 任务列表勾选多个任务后可批量修改分类，目标分类支持「未分类」以将任务移出当前分类；整批写入在一个事务内完成，失败项只会是勾选后已被删除的任务。

#### 修改的功能

- 新建任务的「任务分类」由下拉选择改为可搜索输入框：输入即过滤已有分类，库里没有的名称回车（或点下拉里的「创建」）即时新建并选中，选中项以可移除的 tag 展示；仍限单个分类。

### 对话

#### 修复的问题

- 修复会话已选定 LLM 配置、但全局无激活配置时，发送消息被「LLM 未配置，无法对话」拦截的问题。发送前的检查原本只看全局激活配置，而实际执行会优先用会话所选配置，两处解析逻辑不一致；现统一为同一套（会话/Agent 绑定优先，全局兜底）。
- 无法对话时的提示按状态细分：完全没有配置提示「添加配置」，有配置但未激活提示「激活或为本会话指定一个配置」，不再一律显示「未配置」，便于定位。

### Agent

#### 新增的功能

- 目标已全部达成的任务，主 Agent 经 `add_intent` 下发的意图可被 Worker 直接领取执行、跑完即止：此时 Planner 不再运行（任务无 open 目标即不进规划），避免其重判目标达成而取消刚下发的意图；frontier 抽干后任务回到已完成。主 Agent 下发意图前会依据意图内容反问用户是否将其登记为正式目标，登记则任务恢复常规自主规划。

#### 修改的功能

- `get_worker_trace` / `get_task_worker_trace` 的 `step_ids` 超过一次上限（5 个）时不再直接报错，改为返回前 5 步的完整内容，并在结果中通过 `returned_step_ids` / `omitted_step_ids` / `notice` 告知本次取了哪些、还有哪些未取，并提示「若已足够则无需再取」。传入的重复与非法 id 会先去重、剔除后再计数。

#### 修复的问题

- 任务列表改为按任务 id 降序（最新创建在最前），替换原先的按创建时间排序。同一时刻创建的多个任务时间戳相同、排序不稳定，配合每 10 秒轮询和内存 map 的随机遍历，会导致它们在列表里频繁互换位置。

### 资产

#### 修复的问题

- 修复企业归属重算被单行脏数据打挂：`assets.ip` 存了主机名（Agent 或资产 API 写入）时，`a.ip::inet` 会抛 `22P02`，导致新增/修改企业资产范围和删除企业全部失败并回滚。改用安全转换 `try_inet()`，非法值跳过而不是中断整条语句。
- 无法解析的 `ip` 不再静默跳过：企业范围保存后会明确提示有多少条资产的 `ip` 不是合法 IP（含具体 id 和取值），提醒这些资产不会被 IP/CIDR 规则归属；同一信息也写入服务端日志，覆盖没有前端响应的路径（删除企业、scopesentry 同步、Agent 写入）。
- 任务测试范围的 IP/CIDR 匹配同步改用 `try_inet()`，替换原先只检查字符集的正则守卫（`abc.def` 这类全 hex 字母的主机名此前仍会漏过并触发同样的报错）。

#### 修改的功能

- `ip`、`service`、`endpoint` 资产的 `ip` 字段不再接受主机名：`insert_assets` 和资产 API 会逐条返回带 `index` 的错误，并直接给出改正方法（改用 `type=subdomain` 填 `domain`，或先解析 A/AAAA 记录），Agent 可据此自行修正后重插。同批次中的其他资产不受影响，照常入库。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### 新增的功能

- 运行中的 Worker 支持单项暂停、恢复和取消；暂停保留意图、事实与漏洞，取消会在执行退出后事务性清理当前意图及其直接产物。
- 增加 `paused` 意图状态、执行栅栏和具名终止原因，防止暂停、取消或任务删除后出现迟到黑板写入。
- 增加可选任务并发上限；新建、恢复、漏洞深入和队列补位统一通过持久化 FIFO 准入路径。

#### 修改的功能

- Worker 单次运行墙钟默认时长由 600 秒调整为 1200 秒；超时任务复活后在下一次真实执行时重新计时。
- Worker、Planner 和主 Agent 的真实执行状态统一驱动任务状态徽标，修复 Worker 运行时仍显示“空闲”的问题。
- Worker 会话保留单项控制和当前会话 Token 汇总，模型名称移动到当前会话标题右侧展示。

#### 删除的功能

- 删除 Worker 多选、全选及批量暂停/继续界面，同时移除 Worker 批量控制 API 和 Mock 契约。
- 删除 Worker 列表行中的 Token 徽标与 Tooltip，底层完整 Token 账本和任务聚合接口继续保留。

### LLM

#### 新增的功能

- 任务支持有序 LLM 配置链；明确识别供应商额度不足时自动切换下一配置，并持久化当前配置、耗尽状态和错误摘要。
- 运行中和暂停任务支持编辑完整配置链、调整顺序和手动切换当前配置，从下一次 LLM 调用生效。
- 自动切换、手动切换和全链耗尽写入结构化系统活动，并通过任务活动流弹出可去重提醒。
- 增加任务角色模型解析接口，统一解析 Main Agent、Planner 和 Worker 下一次调用使用的配置与模型。
- 增加可选的全局 LLM Pool，支持配置调用顺序、指定模型失败兜底、健康状态、冷却恢复和手动重置。
- 增加始终开启的 LLM 用量账本，按任务、会话、模型和配置聚合输入、输出及缓存 Token。

#### 修改的功能

- 目标拆解、Planner、Worker 和主 Agent 共享任务级 LLM runtime（解析优先级见下）。
- 故障转移只响应明确的额度、余额或账单错误；普通限流、鉴权、网络、服务端和上下文错误不会错误切换。
- LLM 配置页改为配置卡片列表和右侧抽屉编辑，并提供 Pool 轮询顺序、优先级、排除项、健康状态和恢复操作。
- 配置链耗尽信息支持窄屏换行；当前模型由会话列表图标改为当前会话标题旁的文字标签和完整 Tooltip。
- 任务内各角色解析 LLM 的顺序调整为「Agent 绑定 → 任务配置链 → 全局」：显式绑定模型的角色始终跑在该模型上，未绑定角色才落到任务链，任务链为空时再落到全局。
- 出站代理留空即直连，不再回退 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（显式 `ARTEX_LLM_PROXY` 不受影响）；代理输入支持带账号密码的 `socks5://user:pass@host:port`。

#### 修复的问题

- 提交前（尚未产出任何输出）的瞬时流式失败在同一 provider 上安全退避重试，显著减少「只跑了一两个工具就中断、无总结、终态 `model_error`」的情况；额度耗尽、上下文过长和 4xx 确定性错误不重试，仍分别交由故障转移与压缩恢复处理。

#### 删除的功能

- 删除会话列表中的 LLM 图标式标识，避免与 Worker 状态图标混淆。

### UI

#### 新增的功能

- 任务支持全局分类的创建、重命名、删除和筛选；新建任务可直接选择分类。
- 增加全局任务模板 CRUD 和右侧管理抽屉；新建任务可加载预设描述与目标，也可将当前内容另存为模板。
- 新建任务支持关联多个来源任务和多个企业资产范围；企业范围通过单个多行文本框自动识别域名、URL、IP、CIDR、ICP 和企业关键词。
- 任务测试资产支持实时新增和删除，记录人工、企业、继承或 Agent 发现等来源；Worker 会话标题旁显示当前测试资产及来源摘要。
- 发现页按任务分组并提供组内独立分页，支持为漏洞填写描述并创建高优先级深入意图。
- 对话支持重命名、置顶、取消置顶和删除；任务列表支持当前页批量暂停与继续。
- 流量详情和工具执行详情改为右侧抽屉；HTTP 报文补齐 `Host` 并高亮请求行、状态码、Header、JSON 和标记语言正文。
- 任务列表操作列新增「详情」与「暂停/继续」按钮；会话发送键位可在系统设置中配置（`Enter` / `Cmd+Enter` 等），Web 搜索区新增代理输入框。
- 会话标题右侧徽标改为显示 LLM 配置名称，模型 ID 移至 hover Tooltip；任务可设置可选名称，任务列表新增名称列与搜索（空则回退到描述）。
- 技能页增加使用次数、最近使用时间和缺失依赖统计，便于定位未生效或未安装的技能。

#### 修改的功能

- 任务标题改为可聚焦详情链接；任务资产、企业资产、发现任务组和组内漏洞使用服务端真实分页、稳定排序与精确总数。
- 新增企业改用右侧抽屉，范围录入统一为多行文本并提供实时识别、校验和类型预览。
- 主 Agent 输入框支持自动增长、`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Agent 预览、任务报告和相关详情统一使用共享 Markdown 渲染；删除确认、长错误和移动端抽屉宽度统一修复。
- 任务模板选择框以模板名称显示和搜索、以模板 ID 提交；恢复系统原始字体尺寸，应用版本统一显示为 `0.3.3`。
- 任务总计和当前会话 Token 只高亮输入、缓存读取和输出数值；发送按钮使用更简洁的上箭头图标。
- 任务总览的测试范围显示企业名称而非 ID。

#### 修复的问题

- 含点号的普通文本不再被误判为 ICP 备案号。
- 修复变量目录中与全局运行时变量（如 `{{.Now}}`）撞名，导致 Agent 编辑器变量列表渲染出重复 key 的问题。

#### 删除的功能

- 删除任务卡片独立“进入”按钮，统一点击任务标题进入详情。
- 删除仪表盘“新建任务”按钮、新增企业的 Logo URL 输入项，以及发现页顶部和任务分组中的漏洞数量 Badge。
- 撤销全局字体增大 10% 的样式，并删除会话列表中的 Worker 选择框、模型图标和行级 Token 统计。

### Agent

#### 新增的功能

- 新任务可直接关联多个已有任务，实时只读继承直接来源任务的目标、事实、漏洞、已完成意图、资产范围和黑板上下文。
- 黑板读取工具支持按需查询来源任务节点、事实、漏洞和执行轨迹；继承节点带来源标记且所有写工具拒绝修改。
- 企业范围工具支持域名、URL、IP、CIDR、ICP 和企业关键词；关键词仅作为 Agent 范围提示，不参与资产自动归属。
- 漏洞深入操作会在原任务创建带资产锚点和 `derived_from` 边的高优先级人工 Worker 意图。
- 总览新增「目标管理」卡片，支持人工查看、新增、修改和删除目标；新增或修改会通知 Planner 并复活任务，删除硬删目标节点（级联删边与锚点）但不复活。
- 主 Agent 默认获得 `steer_work` 工具，可对运行中的 Worker 实时注入纠偏指令而不打断、不丢失进展（仍校验意图归属本任务）。

#### 修改的功能

- 来源任务意图不进入新任务 frontier，新任务继续使用独立 exploration、执行队列、工作目录和对话历史。
- 删除运行中的意图不再销毁数据：改为停到 `stopped`、要求填写删除原因、把原因作为事实挂到该意图并写入 payload，规划者按 `cancelled` 触发感知（保留意图内容与原因）。
- 主 Agent 对话改为服务端活动流驱动，发送失败可恢复输入；打开会话时自动贴底并在详情懒加载后保持最后回复可见。
- 任务暂停会终止当前 Main Agent、Planner 和 Worker 调用，但不阻止暂停期间用户主动发起新的主 Agent 编排会话。
- 取消、关闭和流式中断统一保留真实终止原因、已生成内容、运行轮数、耗时、Token 与未返回工具调用。

#### 删除的功能

- 删除主 Agent 客户端乐观消息回显，避免暂停、失败或并发活动下出现重复消息和跨会话串流。

### 约束

#### 新增的功能

- 目标拆解阶段先抽取操作约束（allow/deny）再拆目标，主 Agent 运行时可补充；约束按最高优先级注入 Planner 与 Worker 系统提示，去偏后多样性与拓面探索显式服从约束。
- 总览新增「约束管理」卡片与增删改接口；约束注入范围可按 Planner / Worker 分别开关（默认都开，每轮读取、即时生效）。新表 `task_constraints` 使用 `CREATE TABLE IF NOT EXISTS`，旧库自动补建。

### 拦截

#### 新增的功能

- 命令拦截在正则/字符串规则之外新增模型兜底审批：一条规则都未命中时由模型做 `ALLOW`/`ASK`/`DENY` 语义判定，失败回退动作与审批超时动作可配置；拦截页拆分「拦截规则 / 模型配置」两个 Tab，模型判定结果标注 `[模型]` 前缀与理由。

#### 修复的问题

- 加固裁判输出解析，避免正确的 `DENY` 判定被误当作放行。

### 流量

#### 修改的功能

- 流量录制改为整条 exchange 落 SQLite（大正文溢出到按 hash 去重的 blob 桶），文本正文建 trigram 全文索引，支持任意子串与中文搜索；删除退化为单条 SQL 事务，从数小时降到毫秒级且期间不再停摆录制。新增大 body 流式下载与 `traffic_search` 全文参数；旧文件树数据免迁移，仍可读、可搜、可删。

### 任务与资产

#### 新增的功能

- 创建任务新增「资产覆盖度功能」开关（默认开）：关闭后不计算与展示覆盖度、态势图只显示资产、不自动累积 `task_scope`，相关工具从 Planner / 主 Agent 剔除；企业关联不受此开关影响。
- `insert_assets` 每条资产新增 `related` 标记（默认 `true`）：仅在开启覆盖度时生效，`false` 只入共享资产库、不计入本任务覆盖度（如顺带发现的旁站或无关资产）。
- 企业范围和任务测试资产统一支持域名、URL、IP、CIDR、ICP 与关键词文本识别；域名/IP 可创建或复用全局资产，CIDR/ICP/关键词保留为任务范围上下文。

### 构建

- `build.sh --release` 支持一次构建 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64，并生成带 `skills/`、配置示例和 README 的 zip 发布包。
- 使用 Go linker 去除调试信息并生成 zip 发布包；UPX 改为显式可选，避免其自解压 ELF 在部分 Linux 环境启动时发生段错误。
- Release Workflow 对 Linux amd64 二进制执行启动冒烟测试，并随发布包提供 `SHA256SUMS`。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- 新建任务支持关联多个已有任务，实时、只读继承直接来源任务的事实、漏洞、已完成意图、资产范围和黑板上下文；新任务仍使用独立的执行队列、工作目录和会话历史。
- 任务支持有序 LLM 配置链。明确识别到供应商额度不足时自动切换到下一配置，并持久化当前配置、耗尽状态和结构化审计活动。
- 运行中和暂停任务支持编辑 LLM 配置链、调整顺序及手动切换当前配置；自动切换、手动切换和全链耗尽会在任务详情页提示。
- 运行中的 Worker 支持暂停、恢复和取消。暂停保留黑板数据，取消会在 Worker 停止写入后事务性清理该意图及其直接产出的事实、漏洞和执行记录。
- 删除任务可选择同时清理关联资产、流量、漏洞和任务落地文件，并增加删除屏障、并发保护和可审计的删除统计。
- 增加可选的任务并发上限；达到上限的新任务按 FIFO 排队，并在运行槽位释放后自动启动。
- 增加任务资产分页、公司资产分页、任务分类统计及分页意图 Mock 契约。
- 增加 `build.sh` 单二进制构建脚本，支持静态前端导出、资源嵌入、跨平台目标和构建版本注入。

### Changed

- 任务级显式 LLM 配置链与现有全局 LLM Pool 并存；显式链继续采用严格的额度故障转移语义，无显式链时沿用 Agent 绑定和全局配置规则。
- 主 Agent 输入框支持自动增长的多行输入，`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Planner、Worker 和主 Agent 共享任务级 LLM runtime；任务链使用候选模型中最小上下文窗口作为安全压缩阈值。
- 任务详情页按真实 LLM 调用状态展示运行、空闲和暂停状态；来源任务的事实、漏洞、意图、资产引用和图谱节点统一标记来源并保持只读。
- Agent 预览、任务报告和相关详情视图统一使用共享 Markdown 渲染组件。
- LLM 模型配置采用卡片和抽屉交互，模型列表在抽屉内支持独立滚动。
- 任务暂停不再拦截主 Agent 对话：主 Agent 编排会话独立于任务暂停，暂停中仍可继续发送新消息（暂停只终止当前进行中的那一轮）。
- Worker 单次 run 的墙钟默认时长由 600 秒调整为 1200 秒。

### Fixed

- 移除主 Agent 控制台的乐观回显，改为纯服务端数据渲染，修复暂停或发送失败等场景下消息错乱、串入其他会话内容的问题。
- 打开主 Agent 会话默认滚动到底并完整显示最后一条回复：最后一条回复的完整内容懒加载展开后自动贴底，不再被顶出屏幕。
- 修复暂停任务后主 Agent 会话仍继续运行，以及编排 Agent 暂停任务时未同步停止主 Agent 的问题。
- 修复任务完成、Planner、Worker 或主 Agent 实际运行时，任务状态徽标与操作按钮状态不同步的问题。
- 修复 Worker 取消、任务删除和并发写入之间可能产生迟到黑板写入或残留文件的问题。
- 修复 Markdown 预览失效、删除确认长文本溢出、移动端宽度和部分任务详情按钮未对齐的问题。
- 为所有 Agent 取消路径增加具名终止原因，活动详情可显示取消方、终态、运行轮数、耗时、Token 使用量和未返回的工具调用。
- 修复后端关闭时父 context 可能抢先覆盖具名 `shutdown` 原因的竞态，以及中文活动摘要按字节截断导致乱码的问题。
- 修复带部分流式输出的取消事件丢失真实终止原因的问题，同时保留取消前已生成的内容。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/Autumn-27/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2

