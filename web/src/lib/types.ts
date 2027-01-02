// ARTEX domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

// queued_departure = 待发车：仅创建不执行建出来的任务（从未跑过，FirstRunAt=0）
export type TaskStatus =
  | "created"
  | "queued"
  | "queued_departure"
  | "running"
  | "paused"
  | "done"
  | "failed"
  | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  id: string;
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  // 阅读者可视性：本任务是否允许被别的项目的阅读者读到（项目开关级联，任务可单独覆盖）
  reader_visible?: boolean;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  /** 优先队列位次（1 最优先）；缺省/0 表示不在优先队列。 */
  priority_rank?: number;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
  auto_report?: boolean; // R5: 完成后自动生成任务级报告（默认关）
  project_id?: number; // artex-hs 项目归属；缺省=无项目（原版任务零感知）
  // 蜜罐对抗模式与任务级硬预算（v0.4.48）。
  scope_enforce?: boolean; // 任务级范围硬边界开关（历史字段）
  /** 任务级范围扩张审批策略覆盖；空/缺省=继承所属项目，再继承系统全局策略。 */
  scope_auto_approve?: "" | "standard" | "strict" | string;
  honeypot_mode?: "off" | "standard" | "strict" | string;
  /** 任务级运行时沙箱/egress 开关（r37 起与 honeypot_mode 解耦，各管各的）。 */
  sandbox_enabled?: boolean;
  timeout_seconds?: number;
  max_total_tokens?: number;
  budget_exhausted_reason?: string;
  budget_exempt?: boolean;
  contained?: boolean;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  /** 模板预置资产清单（一行一个 URL/IP/域名/CIDR）。 */
  targets?: string;
  goal: string;
  /** 解析产物：目标全文（建任务时直接作为 task.goal，{target} 占位）。 */
  planner_goal?: string;
  /** 解析产物：目标条目列表（建任务时逐条种成 goal 节点）。 */
  goals?: { text: string; vulnclass?: string }[];
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  // 模板自带操作约束；应用模板时带进创建表单（可改后建任务）。
  constraints?: { kind: "allow" | "deny"; text: string }[];
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  // 沙箱销毁前归档的只读隔离快照目录（data/audit/sandbox/task-<id>/）。
  delete_sandbox_snapshots: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
  // 任务情报表 + 阅读者勾连/下钻记录（task_intel / task_intel_links / reader_drills）。
  delete_intel: boolean;
  // 项目图谱投影与图事件（project_index / project_graph_events）。
  delete_project_graph: boolean;
  // 报告记录与产物（reports 行 + data/reports 下的 docx/pdf）。
  delete_reports: boolean;
  // 证据截图目录（data/report_assets/evidence/<finding_id>/）。
  delete_evidence: boolean;
}

/** 删除项目：五个清理开关与任务删除同义；delete_tasks=true 时连旗下任务一起删。 */
export interface DeleteProjectOptions extends DeleteTaskOptions {
  delete_tasks: boolean;
}

// ---- 蜜罐对抗（v0.4.48） ----

export interface HoneypotBudgetConfig {
  timeout_seconds: number;
  max_total_tokens: number;
}

export interface HoneypotPolicy {
  enabled: boolean;
  wall_clock_enabled: boolean;
  budget: HoneypotBudgetConfig;
  target_retry: {
    enabled: boolean;
    max_retries: number;
    retry_after_cap_seconds: number;
    methods: string[];
    host_cooldown_seconds: number;
  };
  scope: {
    auto_approve: "standard" | "strict" | string;
    auto_approve_baseline?: boolean;
    max_violations: number;
    pause_on_max_violations: boolean;
  };
  circuit: {
    enabled: boolean;
    window_seconds: number;
    recovery_schedule_minutes: number[];
  };
  sandbox: {
    runtime_enabled: boolean;
    granularity: "task" | "intent" | string;
    destroy_on_terminal: boolean;
    retention_minutes: number;
        network_egress_allowlist: boolean;
  };
  /** egress 外网白名单（逗号/换行分隔；支持 host、host:port、*.domain；含包源与漏洞情报等工具站） */
  network_egress_extra_allowlist?: string;
  updated_at?: string;
}

/** 任务资产的双 DNS 解析记录（允许请求范围模块）。 */
export interface TaskEgressResolution {
  id: number;
  asset_id: number;
  task_id: number;
  host: string;
  port: number;
  ip: string;
  source: "local" | "public" | string;
  resolver: string;
  resolved_at: string;
  asset_type?: string;
  asset_value?: string;
  asset_label?: string;
}

export interface TaskEgressScope {
  task_id: number;
  items: TaskEgressResolution[];
  public_dns?: string[];
  extra_allowlist?: string;
  master_enabled?: boolean;
  egress_allowlist_enabled?: boolean;
}

export interface HoneypotBaselineItem {
  key: string;
  title: string;
  readonly: boolean;
  enabled: boolean;
  detail: string;
}

export interface HoneypotSandboxStep {
  phase: string;
  title: string;
  detail: string;
  status: string;
}

export interface HoneypotTaskUsage {
  intents: number;
  running_intents: number;
  input_tokens: number;
  cache_read_tokens: number;
  output_tokens: number;
  /** 总 Token = input_tokens + output_tokens（input_tokens 已含 cache_read/cache_write，不重复相加） */
  total_tokens: number;
  target_requests: number;
  findings: number;
  last_activity_unix: number;
}

export interface HoneypotTaskRow {
  id: string;
  exploration_id: number;
  name: string;
  description: string;
  project_id?: number;
  project_name?: string;
  status: string;
  paused: boolean;
  queued: boolean;
  contained?: boolean;
  budget_exempt?: boolean;
  scope_enforce: boolean;
  honeypot_mode: string;
  configured: HoneypotBudgetConfig;
  effective: HoneypotBudgetConfig;
  usage: HoneypotTaskUsage;
  budget_exhausted_reason?: string;
}

export interface HoneypotEvent {
  id: number;
  task_id?: number;
  kind: string;
  message: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface HoneypotOverview {
  policy: HoneypotPolicy;
  baseline: HoneypotBaselineItem[];
  sandbox_plan: HoneypotSandboxStep[];
  sandbox_runtime?: {
    runtime: string;
    available: boolean;
    binary?: string;
    detail?: string;
  };
  tasks: HoneypotTaskRow[];
  total: number;
  summary: {
    tasks_total: number;
    running: number;
    paused: number;
    contained?: number;
    honeypot_tasks: number;
    budget_exhausted: number;
    total_tokens: number;
    target_requests: number;
  };
  events: HoneypotEvent[];
}

export interface HoneypotEventPage {
  events: HoneypotEvent[];
  total: number;
  limit: number;
  offset: number;
}

export interface DashboardSummary {
  status_counts: Record<string, number>;
  task_total: number;
  recent_tasks: Task[];
  findings_total: number;
  findings_by_severity: { critical: number; high: number; medium: number; low: number };
  recent_findings: Finding[];
  generated_at?: string;
}

export interface DeleteProjectResult {
  deleted: number;
  tasks_deleted: number;
  tasks_kept: number;
  task_errors: string[];
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  intel_deleted: number;
  drills_deleted: number;
  graph_index_deleted: number;
  graph_events_deleted: number;
  snapshots_deleted: number;
  sandbox_snapshot_dirs_deleted?: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "service" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  /** 审批状态：只有 approved 进入 egress allowlist 与覆盖度分母。 */
  state?: "approved" | "pending" | "rejected" | string;
  reason?: string;
  /** 人工仅批准精确值时 true：不再按 standard 扩根域 /24。 */
  exact_only?: boolean;
}

/** AI 范围扩张审计的取证轨迹（主动读取工具后产出的证据/推理链）。 */
export interface ScopeAuditTrace {
  rounds?: number;
  tools_used?: string[];
  evidence?: { ref?: string; quote?: string }[];
  chain?: { step?: string; find?: string; ref?: string }[];
}

/** 范围扩张审批事件（审批/澄清 → 范围扩张）。 */
export interface ScopeExpansionRequest {
  id: number;
  task_id: number;
  scope_id: number;
  artifact_id?: number | null;
  artifact_name?: string;
  intent_id?: number | null;
  intent_summary?: string;
  kind: string;
  candidate: string;
  port: number;
  evidence?: string;
  reason?: string;
  policy: string;
  suggestion: string;
  state: "pending" | "approved" | "rejected" | string;
  approval_mode?: "" | "suggested" | "exact" | string;
  decision_note?: string;
  decided_at?: string | null;
  audit_state?: "" | "pending" | "running" | "done" | "failed" | "skipped" | string;
  audit_decision?: "" | "approve" | "approve_exact" | "reject" | "ask_human" | string;
  audit_reason?: string;
  audit_model?: string;
  audit_trace?: ScopeAuditTrace | null;
  audit_at?: string | null;
  created_at: string;
  updated_at: string;
  scope?: TaskScopeRow;
}

// 范围扩张 AI 审计配置（独立开关；standard/strict 的 pending 都先经模型审计）。
export interface ScopeAuditConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // GET 未自定义时后端回填内置模板 + 输出协议
  timeout_seconds: number; // 整体超时（秒）
  idle_timeout_seconds: number; // 无响应超时（秒）
  approval_timeout_seconds: number; // 审批等待超时（秒），超时后按 approval_timeout_action 自动裁决
  approval_timeout_action: "allow" | "deny"; // allow=自动批准建议范围，deny=自动拒绝
  is_default?: boolean;
  default_prompt?: string;
}

export interface ScopeExpansionList {
  items: ScopeExpansionRequest[];
  total: number;
  page: number;
  page_size: number;
  pending_count: number;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped" | "deleted";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers" | "retries";

// 派生：意图重试链（不落库，服务端按 retry_of/root/attempt + retries 边实时计算）。
export interface IntentChainMeta {
  retry_of?: number;
  root_intent_id?: number;
  attempt: number;
  attempt_limit: number;
  chain_state: "active" | "retryable" | "fused" | "resolved" | "superseded" | "retired" | string;
  superseded_by?: number;
  chain_intent_ids?: number[];
  chain_facts?: number[];
}

export interface TaskOverviewSummary {
  intents: {
    total: number;
    open: number;
    running: number;
    blocked: number;
    running_items: TaskNode[];
    blocked_items: TaskNode[];
  };
  findings: {
    total: number;
    recent: {
      id: number | string;
      name: string;
      vulnclass: string;
      severity: string;
      summary: string;
      created_at: string;
    }[];
  };
}

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
  chain?: IntentChainMeta; // 意图重试链派生信息
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted"
  | "retest_pending";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  // reproduction 是 T14 结构化复现过程;仅详情接口返回,agent 未填时键缺席
  // ('{}'列默认=未填)。有则详情页走分步呈现(入口点/前置/步骤卡片+证据图)。
  reproduction?: Reproduction;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是发现全表聚合(统计卡 + 漏洞类型下拉),服务端计算,不受分页影响。
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  project_id?: number | null; // 所属项目;空=无项目/任务已删除
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  project?: string; // 项目 id;"all"/空 = 不按项目筛选（经任务归属反查）
  query?: string;
  sort?: "severity" | "time";
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  /** 全局活动流（不限任务）才带：这条活动属于哪个任务，用于点击跳转。 */
  task_id?: number;
  task_name?: string;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system" | "reader_task" | "reader_project";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// ---- 任务视角的阅读者勾连审计（GET /api/tasks/{id}/reader-traces）----
// 跨任务阅读者 = 原 observer（同项目、observer_enabled）；跨项目阅读者 = 原 reader
// （reader_enabled）。内部 key 不变，只有展示名区分。
export interface ReaderTraceMatch {
  kind: string;
  key: string;
  value: string;
  // 该条命中对候选总分的贡献：精确接口 1.0 / 模糊 0.6 / 凭据 1.2 / 资产 0.8 / 组件 0.3
  score?: number;
  match?: "exact" | "fuzzy" | string;
}

// 阅读者判案时读到的利用链摘要（替代原始边暴露给规划者）。
export interface ReaderChain {
  entry: string;
  steps: string[];
  outcome: string;
  verified: boolean;
  node_ids: number[];
}

export interface ReaderTraceItem {
  related_task_id: number;
  related_task_name: string;
  related_project_id: number;
  related_project_name: string;
  decision: "adopted" | "dismissed" | "candidate" | string;
  reason: string;
  matched: ReaderTraceMatch[];
  // 两级评分：match_* 是 SQL 命中分（进候选），relevance_* 是阅读者读完整图后的
  // 相关性分（暴露）。candidate 只有 match_*；adopted/dismissed 两者都有。
  match_strength: string;
  match_score: number;
  match_hits: number;
  relevance_score: number;
  relevance_strength: string;
  chains: ReaderChain[];
  // 采纳带进发起方任务的外部资产 host（仅 adopted 有值，其余为空数组）。
  foreign_hosts: string[];
  // 决策者：reader=阅读者判定；''=旧流程（V9-READER 之前）。
  decided_by: string;
  created_at: string;
  updated_at: string;
  direction: "in" | "out" | string; // out=本任务借鉴了对方，in=对方借鉴了本任务
}

export interface ReaderTraceRun {
  id: number;
  worker: string;
  ts: string;
  summary: string;
}

// 一次 ask_reader 的审计记录：哪条意图、向哪个参考任务、下钻了哪些节点。
export interface ReaderDrill {
  id: number;
  project_id: number;
  task_id: number;
  related_task_id: number;
  intent_id: number;
  node_ids: number[];
  query: string;
  mode: string; // planner=要方法论 / detail=要执行细节 / index=只回可下钻索引
  item_count: number;
  created_at: string;
}

export interface ReaderTraces {
  task_id: number;
  cross_task: ReaderTraceItem[];
  cross_project: ReaderTraceItem[];
  runs: ReaderTraceRun[];
  drills: ReaderDrill[];
}

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// V12-RULES：短路规则的配置类型（ShortCircuitConfig / State / Rule / Tools /
// CustomRule）随配置文件与 /system/shortcircuit* 端点一起删除。规则只有
// intercept_rules 一套，见 InterceptRule。

// ---- App settings (runtime toggles) ----
export interface Settings {
  /** 2026-12-15 复测队列并发（1..20，默认 2）。 */
  finding_retest_concurrency?: number;
  traffic_capture: boolean;
  /** 白名单 host 逗号分隔（保留天数统一在存储管理 → storage_keep_days_traffic）。 */
  traffic_keep_hosts?: string;
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据，默认关闭；不影响人工绑定
  packet_shot_enabled?: boolean; // T22 漏洞报文自动截图，V9-SHOT 起默认开启；关闭后报告不带截图（手动生成不受此闸约束）
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek" | "searxng"
  // 自建 SearXNG 实例地址（backend=searxng 时使用）；空=后端默认 http://127.0.0.1:8088
  searxng_url?: string;
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 兼容字段：等同 outbound_proxy（老版本只认这个键）。
  web_search_proxy?: string;
  // 上网代理(http/https/socks5)：搜索引擎、漏洞情报同步、PoC 聚合、平台自更新等
  // 「访问外网检索资源」的流量走它；渗透测试流量不走（走 global_proxy）。空=回落全局/直连。
  outbound_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  /** noa 可调参数（2026-12-14 P7）；0/缺省 = 用 norma 默认。 */
  noa_context_limit?: number;
  noa_nudge_max_pct?: number;
  noa_preserve_recent_tokens?: number;
  noa_min_compress_range?: number;
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  // 仅 anthropic 格式生效：请求前剥离历史 thinking 块（省输入 Token，Pojun 0.4.142）。
  strip_history_thinking?: boolean;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPBreakerStatus {
  enabled: boolean;
  state: "disabled" | "closed" | "open" | "half_open";
  threshold: number;
  cooldown_seconds: number;
  failures: number;
  trips: number;
  open_until?: string;
  retry_after_seconds?: number;
  probing?: boolean;
  last_error?: string;
  last_failure_at?: string;
  last_success_at?: string;
}

export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  breaker_enabled?: boolean;
  breaker_threshold?: number;
  breaker_cooldown_seconds?: number;
  breaker?: MCPBreakerStatus;
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- 内置规则（代码内置，只读） ----
// 数据源 GET /api/intercept/builtin-rules：名称/说明来自 guard 包常量，
// 前端不写字面量；action 目前恒为 deny。
export interface BuiltinInterceptRule {
  key: string;
  name: string;
  description: string;
  action: InterceptAction;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "shortcircuit" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "clarifying" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 模型判定整体超时（单次判定总上限）
  idle_timeout_seconds: number; // 模型判定无响应超时（连续无输出多少秒中止）
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "shortcircuit" | "unknown";
  /** 澄清状态筛选（V13-CLARIFY）：allow/deny/ask_human/failed/none（未触发） */
  clarify?: "allow" | "deny" | "ask_human" | "failed" | "none";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
  /** 澄清状态列：allow=放行 deny=拒绝 ask_human=转人工 failed=失败 ""=未触发 */
  clarify_state?: "" | "allow" | "deny" | "ask_human" | "failed";
}

// ── 资产同步 (ScopeSentry 数据源) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  /** V13-CLARIFY：审批前「问规划者」的澄清问答（自动澄清分支写入）。 */
  clarification?: {
    answered?: boolean; // false = 问了但执行者没答上来（澄清失败/上下文不足）
    /** 结论式一句话（2026-12-06）：这个操作在做什么 + 会不会动目标原有数据 */
    summary?: string;
    /** 取证式澄清（2026-12-07）：轮次、用过的工具、置信度、逐轮过程 */
    rounds?: number;
    tools_used?: string[];
    confidence?: string;
    trace?: { round: number; kind: string; text: string }[];
    /** 溯源链：命令 → 疑点 → 取证 → 意图来源 → 判定 */
    chain?: { step: string; find: string; ref?: string }[];
    /** 结构化字段（2026-12-06 用户口径） */
    data_owner?: "none" | "ours" | "target" | "unknown";
    data_type?: "config" | "account" | "business" | "file" | "none";
    system_impact?: "none" | "low" | "high";
    endpoint_purpose?: string;
    /** 四问（2026-12-02 口径）：①在做什么 ②有无变动原有数据 ③负面影响 ④是否可恢复 */
    action?: string;
    data_change?: string;
    impact?: string;
    reversible?: string;
    /** 旧版四问字段（历史数据兼容显示） */
    what?: string;
    why?: string;
    changing?: string;
    in_scope?: boolean;
    evidence?: string;
    verdict: "allow" | "deny" | "ask_human";
  };
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果（只读）。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 走 update.sh 拉镜像；binary 走 update.sh local 重新编译。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 升级该执行的命令（后端下发，避免前后端各写一份）。 */
  update_cmd: string;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  has_update?: boolean;
  /** 当前版本是否高于 GitHub 最新发布版本（本地构建/未发布的更新版本）。 */
  ahead?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时不提示升级。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

export interface PriorityQueueItem {
  id: string;
  name: string;
  description: string;
  project_id?: number | null;
  status: string;
  priority_rank: number;
}

export interface UpdateStatus {
  supported: boolean;
  agent_alive: boolean;
  state: "idle" | "queued" | "running" | "done" | "failed" | "unsupported";
  target?: string;
  from?: string;
  request_id?: string;
  message?: string;
  started_at?: string;
  updated_at?: string;
  log_tail?: string;
  current: string;
  hint?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// ---- artex-hs 二开：项目-任务两级模型（T05/T08）----

// 与后端 db.Project / db.ProjectStats 逐字段对应。
export interface Project {
  id: number;
  name: string;
  description: string;
  status: "active" | "archived" | "paused";
  owner: string;
  concurrency: number; // 项目内批量任务并发数：1=严格串行
  observer_enabled: boolean; // V6-DUAL 跨任务（项目内）阅读开关：项目洞察写/触发/注入
  // T18 项目设置扩展三字段。report_template_id=null → 走默认模板链。
  report_template_id: number | null;
  auto_report: boolean; // 只出一个项目汇总报告（全部任务收官后）
  auto_report_tasks: boolean; // 子任务都出报告（与 auto_report 可同勾=叠加）
  reader_enabled: boolean; // V6-DUAL 跨项目阅读开关：跨项目聚合/来源校验/注入。与 observer_enabled 互相独立
  // 阅读者可视性：本项目的任务是否允许被别的项目读到（改它会级联改任务）
  reader_visible: boolean;
  /** 项目默认范围硬边界开关：新建/批量下发的任务默认继承，任务级可单独覆盖。 */
  scope_enforce?: boolean;
  /** 项目级范围扩张审批策略覆盖；空=继承系统全局策略；任务未设置时继承本值。 */
  scope_auto_approve?: "" | "standard" | "strict" | string;
  /** 项目默认运行时沙箱/egress 开关：新建/批量/同步新增任务默认继承，与蜜罐模式独立。 */
  sandbox_enabled?: boolean;
  /** 项目级蜜罐命令对抗开关（off/standard/strict），与沙箱独立；r44 起仅兼容保留。 */
  honeypot_mode?: "off" | "standard" | "strict" | string;
  /** 项目默认墙钟硬上限开关：新建/批量/同步新增任务默认继承，跟随蜜罐对抗全局预算。 */
  wall_clock_enabled?: boolean;
  /** 项目默认任务模板（task_templates.id）；null=未预设。批量下发时自动带出。 */
  task_template_id: number | null;
  /** 项目默认测试资产（一行一个的原始文本）；批量下发时作为默认值带出。 */
  targets: string;
  /** 解析产物：目标全文（下发/同步的任务直接作为 task.goal，{target} 占位）。 */
  planner_goal?: string;
  /** 解析产物：目标条目（逐条种成 goal 节点）。 */
  goals?: { text: string; vulnclass?: string }[];
  /** 项目默认凭据行（{target,type,username,password}）；批量下发时带出。 */
  credentials: Record<string, unknown>[];
  created_at: string;
  updated_at: string;
}

export interface ProjectStats {
  task_count: number;
  queued_tasks: number;
  findings: Record<string, number>; // severity -> 计数（critical/high/medium/low/其他）
}

export interface ProjectWithStats extends Project {
  stats: ProjectStats;
}

// GET /api/projects/{id} 的详情体：项目 + 任务聚合（taskDTO 口径）+ finding 汇总。
export interface ProjectDetail {
  project: Project;
  tasks: Task[];
  stats: ProjectStats;
}

// ---- 项目大图 tab（artex-hs T13：GET /api/projects/{id}/graph）----
// 节点=project_index 投影行（任务探索图节点摘要，投影常开与 observer_enabled 无关）。
export interface ProjectGraphNode {
  node_id: number;
  kind: "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest" | string; // 未知 kind 容错直显
  state: string;
  summary: string;
  severity: string; // 仅 finding 非空：critical/high/medium/low
  asset_keys: string[];
  updated_at: number; // unix 秒
}

// 按任务分组的一卡（组顺序=各任务最新节点新在前）。
export interface GraphTaskGroup {
  task_id: number; // 后端 int64（Go JSON 编为数字）
  task_name: string;
  task_desc: string;
  status: string; // 内存无 handle 时 ""
  projected: boolean; // false=任务已归档/删除、残留投影行（不可下钻）
  nodes: ProjectGraphNode[];
  counts_by_kind: Record<string, number>;
}

export interface ProjectGraphResp {
  groups: GraphTaskGroup[];
  hint?: string; // 空投影时的后端文案（单一出处）
}

// V12-CLEANUP：ProjectInsight 随 project_insights 表删除（洞察注入整体移除，
// 跨任务经验改走阅读者 judge → adopt → hint）。

// PlatformScope 是「平台自身地址」配置（GET /api/intercept/platform-scope）。
// 控制面 API 规则的 pattern 里写 {{PLATFORM_IPS}} / {{PLATFORM_PORTS}}，
// 编译时展开成这里的地址集合 —— 一台机器多网卡时不用改规则。
export interface PlatformScope {
  detected_ips: string[]; // 自动探测：回环 + 各网卡（只读）
  extra_ips: string[]; // 用户额外配置（含域名 / DNAT 地址）
  ports: string[]; // 空=用 default_ports
  default_ports: string[];
  effective_ips: string[];
  placeholder_ip: string;
  placeholder_port: string;
}

export interface BatchTasksResult {
  created: string[];
  skipped?: string[]; // 去重丢弃的重复行（原样回显）
  invalid?: string[]; // 非法目标（解析后不建任务）
  failed?: string[]; // 单行创建失败的目标行
  project_id: number;
  concurrency: number;
}

/** 建任务时录入的一条凭据；落库到目标资产的 auth（agent 用 list_assets 可读）。 */
export interface TaskCredentialPayload {
  /** 适用目标；空=整批/本条任务通用。允许只写 host。 */
  target?: string;
  type: "password" | "hash" | "token" | "cookie" | "key";
  username?: string;
  password?: string;
  token?: string;
  description?: string;
}

// =====================================================================
// 报告中心（artex-hs T15/T16，/api/report-templates|report-settings|report/*）
// =====================================================================

// ReportSectionKey 是章节骨架的章节标识（与后端 db.ReportSectionKey 枚举同步：
// cover|statement|targets|summary|vuln_detail|conclusion）。
export type ReportSectionKey = "cover" | "statement" | "targets" | "summary" | "vuln_detail" | "conclusion";

// ReportSection 是模板 skeleton 数组的一个元素（有序章节定义）。
export interface ReportSection {
  key: ReportSectionKey;
  title: string;
  enabled: boolean;
}

// ReportPerson 是模板人员表条目。
export interface ReportPerson {
  name: string;
  role: string;
  contact?: string;
}

// ReportTemplate 是 report_templates 行（GET /api/report-templates）。
export interface ReportTemplate {
  id: number;
  name: string;
  version: number; // 骨架版本号；结构变更时 +1（R1）
  is_default: boolean;
  output_lang: string;
  skeleton: ReportSection[];
  style: Record<string, unknown>;
  prompts: Record<string, string>;
  issuer: string;
  logo_path: string;
  personnel: ReportPerson[];
  cvss_enabled: boolean;
  remark: string;
  // 模板原件（用户上传的 docx，相对 dataDir；空=未上传）。渲染以它为底稿填充。
  docx_path: string;
  // 该模板蒸馏出的 skill 目录名；空=从未蒸馏。再次蒸馏默认覆盖同一个，
  // 避免每次生成新的 report-t<id>。
  skill_name: string;
  created_at: string;
  updated_at: string;
}

// ReportTemplateInput 是 POST 全量 / PATCH 局部门面的编辑态。
export interface ReportTemplateInput {
  name: string;
  output_lang?: string;
  skeleton?: ReportSection[];
  style?: Record<string, unknown>;
  prompts?: Record<string, string>;
  issuer?: string;
  logo_path?: string;
  personnel?: ReportPerson[];
  cvss_enabled?: boolean;
  remark?: string;
  docx_path?: string;
}

// ReportSettings 是全局单例设置（GET/PATCH /api/report-settings）。
export interface ReportSettings {
  template_id?: number | null; // null=回退 is_default 模板
  default_locale: string;
  // V9-NAME：报告名称占位符模板；空串=默认 {system}渗透测试报告-{YYYY-MM-DD}
  name_template: string;
}

// ReportJob 是 reports 行（job+历史一体）。status 状态机
// pending→running→done|failed；warning 含伪资产剔除提示。
export interface ReportJob {
  id: number;
  scope: "task" | "project";
  task_id?: number;
  project_id?: number;
  template_id?: number;
  locale: string;
  format: "docx" | "md";
  status: "pending" | "running" | "done" | "failed";
  file_path: string;
  error: string;
  warning: string;
  finding_ids: number[];
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

// ReportGenerateInput 是 POST /api/report/generate 的入参。
export interface ReportGenerateInput {
  scope: "task" | "project";
  task_id?: number;
  project_id?: number;
  finding_ids?: number[];
  template_id?: number;
  locale?: string;
  format?: "docx" | "md" | "html";
}

// ReportTree 是 R6 报告归档页的「项目→任务→报告」树（GET /api/reports/tree）。
export interface ReportStatusCounts {
  total: number;
  done: number;
  failed: number;
  pending: number;
  running: number;
}

export interface ReportTreeTask {
  id: number; // 0=未归档
  name: string;
  reports: ReportJob[];
  counts: ReportStatusCounts;
}

export interface ReportTreeProject {
  id: number;
  name: string;
  reports: ReportJob[]; // 项目级报告
  tasks: ReportTreeTask[];
  counts: ReportStatusCounts;
}

export interface ReportTree {
  projects: ReportTreeProject[];
  orphans: ReportTreeTask[];
}


// 批量删除/重新生成的逐条失败原因。
export interface ReportBatchFailure {
  id: number;
  error: string;
}

export interface ReportDeleteBatchResult {
  deleted: number;
  failed: ReportBatchFailure[];
}

export interface ReportRegenerateBatchResult {
  queued: number[]; // 新建 job id
  failed: ReportBatchFailure[];
}

// ReportDraftInput 是 POST /api/report/render-draft 的入参（同步小样，不落库）。
// T20 扩展：template=inline 草稿（优先于 template_id，未保存也能预览）；
// demo=true=内置样例数据旁路（跳过任务/项目取数与伪资产校验）。
export interface ReportDraftInput extends ReportGenerateInput {
  template?: ReportTemplateInput;
  demo?: boolean;
}

// TemplateChatMessage / TemplateChatRequest / TemplateChatResponse 是
// POST /api/report-templates/{id}/chat 的会话线格式（T20：对话调模板，
// 服务端不落库，template=合并补丁后的完整草稿回给前端进 draft）。
export interface TemplateChatMessage {
  role: "user" | "assistant";
  content: string;
}

export interface TemplateChatRequest {
  messages: TemplateChatMessage[];
  template?: ReportTemplateInput;
  llm_profile_id?: number;
  locale?: string;
  // R3：当前预览上下文（示例/任务/项目）；用户要求「按现有数据渲染」时服务端
  // 用它渲染 HTML 预览随回复返回。
  preview?: {
    demo?: boolean;
    scope?: "task" | "project";
    task_id?: number;
    project_id?: number;
    finding_ids?: number[];
    locale?: string;
  };
  want_render?: boolean;
}

export interface TemplateChatResponse {
  reply: string;
  patch: Record<string, unknown>;
  template: ReportTemplateInput;
  warnings?: string[];
  // R3：服务端本轮渲染的预览（HTML 整页；前端 iframe srcDoc 展示）。
  preview?: {
    html: string;
    label: string; // 示例数据 / 任务#N / 项目#N
    source: "demo" | "task" | "project";
    warning?: string;
  };
}

// ReportImportResult 是 POST /api/report-templates/import-docx 的响应
// （T20：docx/md 反推模板草稿，degraded=true=LLM 失败回退规则映射）。
export interface ReportImportOutlineHeading {
  text: string;
  level: number;
}

export interface ReportImportResult {
  draft: ReportTemplateInput & { id?: number };
  outline: {
    headings: ReportImportOutlineHeading[];
    table_heads?: string[][];
    text_sample?: string;
    total_bytes?: number;
  };
  degraded: boolean;
  warnings?: string[];
  // R1：文件名与现有模板归一匹配命中时返回；前端默认走「更新现有模板」。
  matched_template?: {
    id: number;
    name: string;
    version: number;
    updated_at: string;
  };
  // R1：新旧骨架差异（Major=章节 key 集合不同，仍默认更新但提示差异章节）。
  structure_diff?: {
    added: string[];
    removed: string[];
    retitled: string[];
    toggled: string[];
    major: boolean;
  };
}

// ReportSkillDraft 是 GET /api/report-templates/from-skill/{name} 的响应。
export interface ReportSkillDraft {
  draft: ReportTemplateInput;
  skill_name: string;
}

// T14 结构化复现过程（后端 report.Reproduction 的 JSON 形状；仅 finding 详情
// 接口透出，未填=键缺席）。steps[].exchange_id=自动关联的真实流量 id（可空）。
export interface ReproStep {
  request: string;
  response: string;
  expected?: string;
  proves?: string;
  exchange_id?: string;
}
export interface Reproduction {
  entry_point?: string;
  prerequisites?: string[];
  steps: ReproStep[];
  provenance?: string;
}

// T16(3/3) 发现证据截图（finding_evidence_images 行的线格式；url=同域可直接
// 给 <img> 的绝对 API 路径，cookie 过鉴权）。
export interface FindingEvidenceImage {
  id: number;
  step_index: number; // 复现步骤下标(从1计)；0=漏洞级
  caption: string;
  sort_order: number;
  // T22 来源：auto=报文自动截图（幂等覆盖、可删）；paste/upload=手工。
  source: "auto" | "paste" | "upload";
  url: string;
  created_at: string;
}

// ---- 事实台账（V4-A）----

// FactSource：来源三分法。worker=探索图机器写入；observer=跨任务阅读者（预留）；
// human=主控/人工新增或人工编辑过。
export type FactSource = "worker" | "observer" | "human";

// FactAnchor：事实锚定的资产 chip（后端预标签）。
export interface FactAnchor {
  id: string;
  type: string;
  label: string;
}

// FactTexts：正文对（machine_original 复用）。
export interface FactTexts {
  summary: string;
  description: string;
}

// Fact：台账叶子（一条事实节点）。description 是后端统一视图
// （payload.description ?? detail）。
export interface Fact extends FactTexts {
  id: string;
  task_id: string;
  evidence?: string;
  confidence?: string;
  // category 人工可选维度（枚举见后端 FactCategoryOptions）；缺省展示"其他"。
  category?: string;
  source: FactSource;
  edited: boolean;
  // origin_fact=true：任务起点种子（建任务时写入的 origin fact），渲染「任务起点」灰徽。
  origin_fact?: boolean;
  machine_original?: FactTexts;
  anchors: FactAnchor[];
  created_at: string;
  updated_at: string;
}

// FactTaskGroup：台账中间层（一个任务 + 其事实）。
export interface FactTaskGroup {
  id: string;
  name: string;
  status: string;
  facts: Fact[];
}

// FactProjectGroup：台账顶层。project=null=未挂项目组。
export interface FactProjectGroup {
  project: { id: string; name: string } | null;
  tasks: FactTaskGroup[];
}

// FactCategoryOptions 与后端 db.FactCategoryOptions 同步（编辑 select 选项）。
export const FACT_CATEGORY_OPTIONS = [
  "技术栈指纹",
  "凭据",
  "入口点",
  "漏洞面",
  "网络环境",
  "防护行为",
  "其他",
] as const;

// ---------------------------------------------------------------------------
// 任务小结（GET /api/tasks/{id}/intel）：头部摘要 + 五类结构化情报。
// 后端 groups 是固定键映射（空组为 []，不会是 null）；前端仍按缺失兜底。
// ---------------------------------------------------------------------------

// TaskIntelEvidence 是一条情报的来源指针：同一次命中可能同时来自 finding /
// fact / asset，单条来源时其余字段缺省。
export interface TaskIntelEvidence {
  finding_id?: number;
  fact_node_id?: number;
  asset_id?: number;
}

export interface TaskIntelEndpointParam {
  name: string;
  in?: string;
  type?: string;
  required?: boolean;
  description?: string;
  example?: string;
}

// TaskIntelEndpoint 是一条测过的接口（用途/参数/状态码/鉴权来自证据正文）。
export interface TaskIntelEndpoint {
  key: string;
  method: string;
  path: string;
  hosts: string[];
  purpose: string;
  params: string[];
  param_details?: TaskIntelEndpointParam[];
  request_example?: string;
  response_example?: string;
  auth_detail?: string;
  usage_notes?: string;
  source_evidence?: string;
  status_codes: number[];
  auth_required: boolean;
  hit_count: number;
  evidence: TaskIntelEvidence[];
}

// TaskIntelCredential 的 value 恒为脱敏描述，密文只在 secret_masked（前2后2）。
export interface TaskIntelCredential {
  key: string;
  credential_type: string;
  username: string;
  service: string;
  value: string;
  secret_masked: string;
  where_used: string[];
  source: string;
}

export interface TaskIntelComponent {
  key: string;
  product: string;
  version: string;
  value: string;
}

export interface TaskIntelAsset {
  key: string;
  host: string;
  port: number;
  value: string;
}

export interface TaskIntelVuln {
  key: string;
  title: string;
  severity: string;
  asset: string;
  finding_id: number;
}

export interface TaskIntelGroups {
  endpoint: TaskIntelEndpoint[];
  credential: TaskIntelCredential[];
  component: TaskIntelComponent[];
  asset: TaskIntelAsset[];
  vuln: TaskIntelVuln[];
}

// counts 键与后端 db.IntelKind* 一致：endpoint/credential/component/asset/
// vuln/finding/intent。
export interface TaskIntelSummary {
  name: string;
  goal: string;
  status: string;
  project_id?: number;
  project_name?: string;
  started_at?: string;
  ended_at?: string;
  duration_seconds?: number;
  counts?: Record<string, number>;
}

export interface TaskIntelResp {
  task_id: number;
  total?: number;
  summary: TaskIntelSummary | null;
  groups: TaskIntelGroups;
  hint?: string;
}

// ---------- 漏洞情报 V2（组件倒排 + 结构化版本区间） ----------

export interface VulnCVESummary {
  cve_id: string;
  title: string;
  severity: string;
  cvss_score?: number;
  kev: boolean;
  published?: string;
  source?: string;
  poc_count: number;
}

export interface VulnVersionRange {
  vendor: string;
  product: string;
  start_including?: string;
  start_excluding?: string;
  end_including?: string;
  end_excluding?: string;
  source?: string;
  raw?: string;
}

export interface VulnDetail {
  cve_id: string;
  severity: string;
  cvss_score?: number;
  cvss_vector?: string;
  kev: boolean;
  published?: string;
  modified?: string;
  title: string;
  description: string;
  cpe_criteria?: string[];
  references?: string[];
  source?: string;
  cwes?: string[];
  version_ranges?: VulnVersionRange[];
}

export interface VulnPocEntry {
  source: string;
  url: string;
  title: string;
  kind: string;
  stars: number;
}

/** 库配置一行：静态配置 + 运行时状态 */
export interface VulnSource {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  endpoint: string;
  credential_setting: string;
  credential_hint: string;
  credential_set: boolean;
  priority: number;
  sync_mode: string;
  interval_minutes: number;
  backfill_days: number;
  note: string;
  last_sync_at?: string;
  cursor?: string;
  total_synced: number;
  last_error?: string;
  error_hint?: string;
  count: number;
  status: "ok" | "error" | "never";
}

export interface VulnIntelConfig {
  nvd_api_key: string;
  nvd_key_set: boolean;
  github_token: string;
  github_token_set: boolean;
  proxy: string;
  poc_enabled: boolean;
  backfill_days: number;
  max_runtime_minutes: number;
  fast_lane_enabled: boolean;
  fast_lane_minutes: number;
  fast_lane_days: number;
}

export interface NucleiTemplatesStatus {
  dir: string;
  exists: boolean;
  is_git: boolean;
  templates: number;
  updated_at?: string;
  hint: string;
}

export interface VulnIntelStatus {
  enabled: boolean;
  sources: VulnSource[];
  counts: { cves: number; kev: number; pocs: number; ghsa: number; products: number };
  config: VulnIntelConfig;
  sync_running: boolean;
  sync_started_at: number;
  sync_phase: string;
  nuclei: NucleiTemplatesStatus;
  next_tick_hint: string;
}

export interface AssetVulnHit {
  asset_id: number;
  asset: string;
  cve_id: string;
  severity: string;
  cvss_score?: number;
  kev: boolean;
  product: string;
  matched_on: string;
}

// ---------- V10-HOSTENV 宿主环境体检 ----------

export interface HostTool {
  key: string;
  name: string;
  bin: string;
  category: string;
  kind?: string;
  hint?: string;
  note?: string;
  present: boolean;
  path?: string;
  version?: string;
  installable: boolean;
  /** 镜像/挂载卷已预置：断网也能用；缺失说明镜像构建没带上 */
  offline?: boolean;
}

export interface HostToolsResult {
  summary: { total: number; present: number; missing: number };
  groups: { name: string; tools: HostTool[] }[];
  checked_at: string;
  platform: string;
  /** 进程是否跑在容器里：容器内装的工具随镜像重建丢失 */
  container?: boolean;
  /** go install / pip 实际落地目录 */
  bin_dir?: string;
}

export interface HostInstallItem {
  key: string;
  name: string;
  state: "running" | "done" | "failed" | "skipped";
  output?: string;
}

export interface HostInstallJob {
  id: string;
  state: "running" | "done";
  items: HostInstallItem[];
  started_at: string;
  finished_at?: string;
  error?: string;
}


// ---- LLM 性能指标（仪表盘卡片）----
/** LLM 指标卡支持的时间窗口（服务端固定切 12 个桶画折线）。 */
export type LLMMetricsWindow = "15m" | "1h" | "6h" | "24h" | "3d" | "7d";

export interface LLMWindowMetrics {
  window_seconds: number;
  requests: number;
  errors: number;
  error_rate: number;
  tokens_per_min: number;
  requests_per_min: number;
  /** 成功调用在途墙钟区间的并集秒数（并发重叠只算一次，空闲不计）。 */
  active_seconds: number;
  /** 总生成速率（并发聚合）：成功 output token ÷ active_seconds，单位 tok/s。 */
  output_tokens_per_sec: number;
  /** 单路平均生成速率（旧口径，对照用）：output token ÷ Σ 单次耗时。 */
  per_call_output_tokens_per_sec: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  latency_avg_ms: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  latency_max_ms: number;
}

export interface LLMModelMetrics {
  model: string;
  requests: number;
  errors: number;
  error_rate: number;
  tokens: number;
  latency_p95_ms: number;
}

export interface LLMErrorBucket {
  message: string;
  count: number;
}

export interface LLMTimePoint {
  ts: string;
  requests: number;
  errors: number;
  tokens: number;
  output_tokens: number;
  tokens_per_min: number;
  /** 桶内成功调用在途墙钟并集秒数。 */
  active_seconds?: number;
  /** 桶内总生成速率（并发聚合）。 */
  output_tokens_per_sec: number;
  requests_per_min: number;
  avg_latency_ms: number;
}

export interface LLMMetrics {
  summary: LLMWindowMetrics;
  by_model: LLMModelMetrics[];
  top_errors: LLMErrorBucket[];
  series: LLMTimePoint[];
}

export interface PlatformSecurityConfig {
  enabled: boolean;
  entrance_path: string;
  fingerprint_protection?: boolean;
}
