// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import { auth } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import type {
  DeleteProjectResult,
  DashboardSummary,
  HoneypotEventPage,
  HoneypotOverview,
  HoneypotPolicy,
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetVulnHit,
  AssetInterceptRuleInput,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  BatchTasksResult,
  BuiltinInterceptRule,
  PlatformScope,
  TaskCredentialPayload,
  TaskConstraint,
  ChatAttachment,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  HostInstallJob,
  HostToolsResult,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Fact,
  FactProjectGroup,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LLMMetricsWindow,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  MCPServer,
  MCPBreakerStatus,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  Project,
  ProjectDetail,
  ProjectGraphResp,
    FindingEvidenceImage,
  ReportDraftInput,
  ReportDeleteBatchResult,
  ReportGenerateInput,
  ReportImportResult,
  ReportJob,
  ReportRegenerateBatchResult,
  ReportSettings,
  ReportSkillDraft,
  ReportTemplate,
  ReportTemplateInput,
  ReportTree,
  TemplateChatRequest,
  TemplateChatResponse,
  ProjectWithStats,
  PromptVar,
  PromptVersion,
  ReaderTraces,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  SSProject,
  SSTask,
  Stats,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskOverviewSummary,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskEgressScope,
  TaskCategory,
  TaskGoal,
  TaskLLMResolutions,
  TaskIntelResp,
  TaskNode,
  TaskScopeRow,
  ScopeAuditConfig,
  PlatformSecurityConfig,
  ScopeExpansionList,
  ScopeExpansionRequest,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UpdateCheck,
  UpdateStatus,
  PriorityQueueItem,
  UsageStats,
  VulnCVESummary,
  VulnDetail,
  VulnIntelStatus,
  VulnPocEntry,
  VulnSource,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("app_session");
}

// previewErrorDetail 汇总一次非 2xx 的服务端原因：优先 JSON body 的 error，
// 其次 X-Preview-Error 头（渲染端点专用的可定位摘要），最后退回状态文本。
// 所有消息都带 HTTP 状态码——端上排查时「502」和「哪一步 502」必须一起看到。
function previewErrorDetail(r: Response, bodyError?: unknown, prefix = "请求失败"): string {
  let detail = "";
  if (typeof bodyError === "string" && bodyError.trim()) detail = bodyError.trim();
  if (!detail) {
    const raw = r.headers.get("X-Preview-Error") ?? "";
    if (raw) {
      try {
        detail = decodeURIComponent(raw);
      } catch {
        detail = raw;
      }
    }
  }
  return `${prefix}（HTTP ${r.status}）${detail ? `：${detail}` : ""}`;
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    // 管理面全是实时数据：必须显式 no-store。否则浏览器对无 Cache-Control 的
    // 200 响应会启发式缓存，轮询拿回旧值——待审批铃铛点掉不消失、活动流不刷新
    // 都是这个原因（刷新页面才重新发请求）。
    cache: "no-store",
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    if (typeof window !== "undefined") {
      localStorage.removeItem("app_session");
      document.cookie = "app_session=; path=/; max-age=0";
      window.location.href = auth.loginPath();
    }
    throw new Error("未授权");
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new Error(message);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// downloadBlob 拉一个需要 JWT 的文件端点并触发浏览器保存。文件名优先解析
// Content-Disposition（RFC5987 filename*=UTF-8'' 优先、filename= 回退），拿
// 不到用 fallback。withWarning=true 时返回响应头 X-Report-Warning（解码后），
// 供报告中心展示伪资产剔除提示。
export async function downloadBlob(
  path: string,
  fallbackName: string,
  init?: RequestInit,
  withWarning = false,
): Promise<{ filename: string; warning: string }> {
  if (MOCK) {
    const blob = new Blob([`（demo）${fallbackName} 内容示例`], { type: "application/octet-stream" });
    saveBlob(blob, fallbackName);
    return { filename: fallbackName, warning: "" };
  }
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    let bodyError: unknown;
    try {
      const payload = (await r.json()) as { error?: unknown };
      bodyError = payload.error;
    } catch {
      /* 空/非 JSON 错误体交给状态码文案 */
    }
    throw new Error(previewErrorDetail(r, bodyError, `${init?.method ?? "GET"} ${path}`));
  }
  const disp = r.headers.get("Content-Disposition") ?? "";
  let filename = "";
  const mStar = disp.match(/filename\*=UTF-8''([^;]+)/i);
  const mPlain = disp.match(/filename="?([^";]+)"?/);
  if (mStar) {
    try {
      filename = decodeURIComponent(mStar[1]);
    } catch {
      filename = mStar[1];
    }
  } else if (mPlain) {
    filename = mPlain[1];
  }
  if (!filename) filename = fallbackName;
  const blob = await r.blob();
  saveBlob(blob, filename);
  const warnRaw = r.headers.get("X-Report-Warning") ?? "";
  let warning = "";
  try {
    warning = warnRaw ? decodeURIComponent(warnRaw) : "";
  } catch {
    warning = warnRaw;
  }
  return { filename, warning: withWarning ? warning : "" };
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// Token is appended as ?token= because SSE can't carry cookies cross-origin.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# 渗透测试报告 — 示例

## 概览
- 范围：acme.com（含 www / admin / api / shop / vpn 子域）
- 已确认发现：6 项（高危 3 · 中危 3 · 低危 2）
- 引擎模式：exploring

## 关键发现
1. **[高] 后台默认口令** admin.acme.com admin/admin123 → 可完全接管后台。
2. **[高] SQL 注入** www.acme.com/search?q= → 可读取 acme_prod 库。
3. **[高] IDOR** api.acme.com/v1/orders?id= → 可越权读取他人订单（含手机号/地址）。
4. **[中] 反射型 XSS**、**暴露 .git 源码**、**登录无速率限制**。

## 建议
- 后台强制改密 + 启用 MFA、封禁默认口令。
- search 接口参数化查询、输出编码。
- API 增加对象级授权校验（IDOR）、更换强 JWT 密钥。

> （demo）本报告由 mock 数据生成，仅用于界面演示。`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  const token = getToken();
  const sep = path.includes("?") ? "&" : "?";
  return token ? `${base}${path}${sep}token=${encodeURIComponent(token)}` : `${base}${path}`;
}

const get = <T>(p: string) => http<T>(p);

// interceptPending 的 3s 单飞缓存（见 api.interceptPending 注释）。
let pendingCache: { at: number; p: Promise<InterceptPending[]> } | null = null;
function interceptPendingCached(): Promise<InterceptPending[]> {
  const now = Date.now();
  if (pendingCache && now - pendingCache.at < 3000) return pendingCache.p;
  const p = get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending));
  pendingCache = { at: now, p };
  p.catch(() => {
    pendingCache = null;
  });
  return p;
}
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams 把发现页的筛选条件序列化成 query string。列表 / 分组 /
// 资产树 / 导出共用同一份,新增筛选项只改这里(后端也只解析这一份)。
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.project && q.project !== "all") p.set("project_id", q.project);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  // 澄清状态筛选（V13-CLARIFY 列）——漏传它筛选就是摆设（2026-12-03 用户反馈）。
  if (filter.clarify) query.set("clarify", filter.clarify);
  return query.toString();
}

export const api = {
  // 后端应用版本号（release 时由 ldflags 注入，默认 "dev"）。
  health: () => get<{ ok: boolean; status?: string; version?: string }>("/health"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  account: () => get<{ username: string }>("/auth/account"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string) => post<{ token: string }>("/auth/init", { password }),
  changeUsername: (currentPassword: string, newUsername: string) =>
    post<{ ok: boolean; username: string; token: string }>("/auth/change-username", {
      current_password: currentPassword,
      new_username: newUsername,
    }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean; token?: string }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  taskOverview: (id: string) => get<TaskOverviewSummary>(`/tasks/${encodeURIComponent(id)}/overview`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    projectId?: number;
    description: string;
    goal: string;
    /** 解析产物：目标全文（后端直接作为 task.goal，第 0 轮只登记范围）。 */
    planner_goal?: string;
    /** 解析产物：目标条目（逐条种成 goal 节点，origin=preseed）。 */
    goals?: { text: string; vulnclass?: string }[];
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    autoReport?: boolean;
    scopeEnforce?: boolean; // 任务级范围硬边界开关
    /** 任务级范围扩张审批策略（standard/strict）；留空继承项目/全局。 */
    scopeAutoApprove?: "" | "standard" | "strict";
    /** 创建表单「沙箱」「墙钟」开关：默认打开并跟随蜜罐对抗全局参数。 */
    sandboxEnabled?: boolean;
    /** 任务级蜜罐命令对抗模式（off/standard/strict），r37 起与沙箱独立。 */
    honeypotMode?: "off" | "standard" | "strict";
    wallClockEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
    /** 建任务时录入的凭据；落库到目标资产 auth。 */
    credentials?: TaskCredentialPayload[];
    /** 建任务时录入的操作约束（allow/deny）。 */
    constraints?: { kind: "allow" | "deny"; text: string }[];
    /** 建任务表单「资产」列，一行一条，后端按字面登记（URL 不会被解析成 IP）。 */
    targets?: string[];
    /** 仅创建不执行：只落库、置「待发车」，需在列表点「启动」才开跑 */
    no_launch?: boolean;
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      project_id: input.projectId ?? null, // null/缺省 = 后端落「未分类」项目
      description: input.description,
      goal: input.goal,
      planner_goal: input.planner_goal ?? "",
      goals: input.goals ?? [],
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = 后端归一到默认 600(10min)
      coverage_enabled: input.coverageEnabled ?? true, // 默认开;false=关闭资产覆盖度功能
      auto_report: input.autoReport ?? false, // R5:完成后自动生成任务级报告;默认关
      ...(input.sandboxEnabled === undefined ? {} : { sandbox_enabled: input.sandboxEnabled }),
      ...(input.honeypotMode === undefined ? {} : { honeypot_mode: input.honeypotMode }),
      ...(input.wallClockEnabled === undefined ? {} : { wall_clock_enabled: input.wallClockEnabled }),
      ...(input.scopeAutoApprove === undefined ? {} : { scope_auto_approve: input.scopeAutoApprove }),
      intercept_rules: input.interceptRules ?? [], // 任务级资产拦截规则
      credentials: input.credentials ?? [], // 建任务时录入的凭据（落目标资产 auth）
      constraints: input.constraints ?? [], // 建任务时录入的操作约束（落 task_constraints）
      targets: input.targets ?? [], // 表单里的资产原样透传（后端不做文本解析）
      no_launch: input.no_launch ?? false,
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean; reader_visible?: boolean }) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId 省略/undefined = 移出分类（后端收到 null）
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "targets" | "goal" | "category_id" | "intercept_rules" | "constraints"> &
      Partial<Pick<TaskTemplate, "planner_goal" | "goals">>,
  ) => post<TaskTemplate>("/task-templates", input),
  /** 解析模板描述：产出目标全文 + 目标列表（{target} 占位保留），可编辑后随模板保存。 */
  parseTaskTemplate: (description: string) =>
    post<{ planner_goal: string; goals: { text: string; vulnclass?: string }[] }>("/task-templates/parse", {
      description,
    }),
  updateTaskTemplate: (
    id: number,
    input: Partial<
      Pick<TaskTemplate, "name" | "description" | "targets" | "goal" | "category_id" | "intercept_rules" | "constraints"> &
        Pick<TaskTemplate, "planner_goal" | "goals">
    >,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume" | "force_start" | "priority_enqueue" | "priority_remove") =>
    post<{ id: string; paused: boolean; queued: boolean; priority_rank?: number; status: string }>(`/tasks/${id}/control`, { action }),
  priorityQueue: () => get<{ items: PriorityQueueItem[] }>("/tasks/priority-queue"),
  reorderPriorityQueue: (ids: string[]) =>
    post<{ items: PriorityQueueItem[] }>("/tasks/priority-queue/reorder", { ids }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel 专用:soft(默认,假删除,意图置 deleted + 记删除原因)| hard(真删除,级联移除独占子孙)。
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // 重跑一条没跑成功的意图(blocked/exhausted/stopped)：置回 open，worker 会重新认领、从头再跑。
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // 批量重跑本任务全部 blocked 意图（一次网络/LLM 断连导致多条 blocked 时一键全部重试）。
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // 仪表盘聚合：状态计数 + 最近 5 个任务 + 最近 8 条漏洞/分档，替代每 5s 拉全量任务与 findings。
  dashboardSummary: () => get<DashboardSummary>("/dashboard/summary"),
  // ---- 蜜罐对抗页面 ----
  honeypotOverview: (params?: {
    project_id?: number;
    status?: string;
    q?: string;
    exhausted?: boolean;
    limit?: number;
    offset?: number;
  }) => {
    const p = new URLSearchParams();
    if (params?.project_id) p.set("project_id", String(params.project_id));
    if (params?.status && params.status !== "all") p.set("status", params.status);
    if (params?.q?.trim()) p.set("q", params.q.trim());
    if (params?.exhausted) p.set("exhausted", "1");
    if (params?.limit) p.set("limit", String(params.limit));
    if (params?.offset) p.set("offset", String(params.offset));
    const qs = p.toString();
    return get<HoneypotOverview>(`/honeypot/overview${qs ? `?${qs}` : ""}`);
  },
  honeypotSavePolicy: (policy: HoneypotPolicy) => put<HoneypotPolicy>("/honeypot/policy", policy),
  honeypotPolicy: () => get<HoneypotPolicy>("/honeypot/policy"),
  honeypotTaskBudget: (
    id: string,
    body: {
      scope_enforce?: boolean;
      /** 任务级范围扩张审批策略覆盖；""=清除覆盖继承项目/全局。 */
      scope_auto_approve?: "" | "standard" | "strict";
      honeypot_mode?: "off" | "standard" | "strict";
      sandbox_enabled?: boolean;
      budget_exempt?: boolean;
      budget?: Partial<{
        timeout_seconds: number;
        max_total_tokens: number;
      }>;
    },
  ) => post<Task>(`/honeypot/tasks/${id}/budget`, body),
  honeypotEvents: (params?: { limit?: number; offset?: number }) => {
    const p = new URLSearchParams();
    if (params?.limit) p.set("limit", String(params.limit));
    if (params?.offset) p.set("offset", String(params.offset));
    const qs = p.toString();
    return get<HoneypotEventPage>(`/honeypot/events${qs ? `?${qs}` : ""}`);
  },
  honeypotBatch: (body: {
    task_ids?: string[];
    project_id?: number;
    all?: boolean;
    scope_enforce?: boolean;
    scope_auto_approve?: "" | "standard" | "strict";
    honeypot_mode?: "off" | "standard" | "strict";
    sandbox_enabled?: boolean;
    budget_exempt?: boolean;
    budget?: Partial<{
      timeout_seconds: number;
      max_total_tokens: number;
    }>;
    action?: "apply_budget" | "pause" | "resume" | "freeze" | "unfreeze";
  }) =>
    post<{ ok: boolean; action: string; count: number; items: { id: string; ok: boolean; error?: string; status?: string }[] }>(
      "/honeypot/tasks/batch",
      body,
    ),
  // 资产测试覆盖度(粗估，供参考)：范围内资产被 fact / finding / 已结束意图(done|blocked|exhausted)碰过的占比 + 按类型的 总数/已测。
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // 资产覆盖度功能是否开启；false 时其余字段为零值
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // 资产覆盖图：范围内全部资产 + 连接用的根域名/公司节点，含 tested/in_scope。
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // 任务视角的阅读者勾连审计：跨任务（同项目）与跨项目两组记录 + 阅读者运行记录。
  taskReaderTraces: (id: string) => get<ReaderTraces>(`/tasks/${id}/reader-traces`),
  // 任务小结：头部摘要 + 五类结构化情报（接口/凭据/组件/资产/漏洞）。
  taskIntel: (id: string) => get<TaskIntelResp>(`/tasks/${id}/intel`),
  // 全局 llm_usage 聚合（仪表盘新版 token 视图）：按 profile 总量 + 按天分桶。
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- 目标管理（总览）----
  // 本任务全部目标（text/vulnclass/state）。
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // 人工新增目标：写入图谱并通知 planner、复活任务。
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // 人工修改目标文本（及 vulnclass）：通知 planner「由 old 变为 new」、复活任务。
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // 人工删除目标（硬删除）：通知 planner，删除不复活任务。
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- 操作约束管理（总览）----
  // 本任务全部操作约束（allow/deny）。
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // 新增约束（不通知 planner，下一轮规划自然读到）。
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // 修改约束（文本 + allow/deny）。
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // 删除约束。
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- 任务级资产拦截/允许规则（总览）----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // 本任务测试范围列表（含继承自来源任务的范围）。
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // 手动新增一条测试范围（kind=company/root_domain/subdomain/ip/cidr）。
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // 人工审批超基线 pending 范围（approve 后才进入 egress allowlist 与覆盖度分母）。
  approveTaskScope: (id: string, scopeId: number) =>
    post<TaskScopeRow>(`/tasks/${id}/scope/${scopeId}/approve`, {}),
  rejectTaskScope: (id: string, scopeId: number) =>
    post<TaskScopeRow>(`/tasks/${id}/scope/${scopeId}/reject`, {}),
  // 删除本任务的一条测试范围。
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // 范围扩张审批路线：列表（可按任务/状态/分页）与人工裁决。
  scopeExpansions: (params?: { taskId?: string; state?: string; page?: number; pageSize?: number }) => {
    const q = new URLSearchParams();
    if (params?.taskId) q.set("task_id", params.taskId);
    if (params?.state && params.state !== "all") q.set("state", params.state);
    if (params?.page) q.set("page", String(params.page));
    if (params?.pageSize) q.set("page_size", String(params.pageSize));
    const qs = q.toString();
    return get<ScopeExpansionList>(`/scope-expansions${qs ? `?${qs}` : ""}`);
  },
  decideScopeExpansion: (id: number, decision: "approve" | "approve_exact" | "reject", note = "") =>
    post<{ request: ScopeExpansionRequest; scope: TaskScopeRow }>(`/scope-expansions/${id}/decide`, { decision, note }),
  // 某资产在本任务里关联的意图 / 事实 / 发现（覆盖图节点抽屉用）。
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`（demo）${path} 的下载内容示例。`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (!r.ok) throw new Error(`下载失败: ${r.status}`);
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`.
  // declared=true 只取「测试资产」：任务创建时登记 + 人工新增（source=task/manual），
  // agent 运行期扫到的情报不进来。
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0, declared = false) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}${declared ? "&declared=1" : ""}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  // setAssetAuth 整段替换某资产的凭据（改密码要顶掉旧条目，不能走 Upsert 合并）。
  setAssetAuth: (assetId: number, auth: Record<string, unknown>[]) =>
    put<{ ok: boolean }>(`/assets/${assetId}/auth`, { auth }),
  // createAssets 新建/更新资产（按 type 走 Upsert），task_id 非空时同时挂到任务。
  createAssets: (taskId: number, assets: Record<string, unknown>[]) =>
    post<{ ids?: number[]; created?: number }>("/assets", { task_id: taskId, assets }),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),
  taskEgressScope: (taskId: string) => get<TaskEgressScope>(`/tasks/${taskId}/egress-scope`),

  // ---- companies (企业 + 资产范围；归属唯一来源) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree 取「按资产」视图的左侧树:只含有发现的资产及其祖先,
  // 节点带子树聚合计数。不分页——树是导航结构,一次取完。
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  // ---- 事实台账（V4-A）----
  // listFacts 三层聚合（项目→任务→事实），project_id/task_id/q 可选过滤。
  listFacts: (q?: { project_id?: string; task_id?: string; q?: string }) => {
    const p = new URLSearchParams();
    if (q?.project_id) p.set("project_id", q.project_id);
    if (q?.task_id) p.set("task_id", q.task_id);
    if (q?.q) p.set("q", q.q);
    const s = p.toString();
    return get<FactProjectGroup[]>(`/facts${s ? `?${s}` : ""}`).then(arr);
  },
  // patchFact 人工编辑一条事实；后端首编固化机器原文。
  patchFact: (id: string, body: { summary?: string; description?: string; category?: string }) =>
    patch<Fact>(`/facts/${encodeURIComponent(id)}`, body),
  // exportFindings 触发发现页导出并下载文件。scope=selected 时传 ids(finding_id 列表);
  // scope=filtered 时传当前筛选(沿用 FindingQuery 的筛选字段);scope=all 忽略筛选。
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // 文件名优先取后端 Content-Disposition,取不到则用默认名。
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "下载失败" }));
      throw new Error(error.error ?? "下载失败");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // 漏洞链路:该漏洞节点回溯到任务初始节点的子图(节点 + 关系)。
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  // 批量改状态(T17):逐条走后端带通知的单条语义,部分失败不 4xx,
  // updated 为数字 id 数组、not_found 为字符串(含不存在的 id 与非法条目)。
  batchSetFindingStatus: (ids: string[], status: FindingStatus) =>
    post<{ updated: number[]; not_found: string[] }>("/exploration/findings/batch-status", { ids, status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // 一次保存漏洞的名称/类别/严重等级(发现列表行内编辑用),只传出现的字段。
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // 删除漏洞:移除 findings 记录 + 来源探索节点(从发现列表/任务发现 Tab/探索图一并消失)。
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  // 2026-12-15 复测队列：并发设置/进度条数据（发现页顶部轮询）。
  retestQueue: () =>
    get<{ concurrency: number; waiting: number; running: number; batch_total: number; batch_done: number }>(
      "/exploration/findings/retest-queue",
    ),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // 播报板:服务端按创建顺序分页的探索节点(默认最新在前)。
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // 仪表盘 LLM 指标：window = 1h | 6h | 24h
  // 窗口：15m 看排障现场，1h/6h 看当天，24h/3d/7d 看趋势（服务端固定切 12 个桶）。
  /** 凭据明文回显：按 username/service/kind 在任务测试资产的 auth 池里匹配。 */
  intelCredentialSecret: (taskId: number | string, username: string, service: string, kind: string) =>
    get<{ secret: string }>(
      `/tasks/${taskId}/intel/credential/secret?username=${encodeURIComponent(username)}&service=${encodeURIComponent(service)}&kind=${encodeURIComponent(kind)}`,
    ),
  llmMetrics: (window: LLMMetricsWindow, profile?: string) =>
    get<{ window: string; metrics: import("./types").LLMMetrics }>(
      `/llm/metrics?window=${window}${profile ? `&profile=${encodeURIComponent(profile)}` : ""}`,
    ),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),

  // ---- 服务端重启 ----
  // V12-RULES：短路规则文件与 /system/shortcircuit* 端点已删除（规则只有
  // /intercept/rules 一套）。重启端点保留，用于换二进制/改环境变量后生效。
  restartServer: () =>
    post<{ ok: boolean; scheduled: boolean; delay_seconds: number; log_file: string }>(`/system/restart`, {}),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // 代理连通性测试：用当前输入（未保存也可）的代理请求指定目标。
  proxyTest: (patch: { proxy: string; target: string }) =>
    post<{
      ok: boolean;
      target: string;
      proxy?: string;
      status?: number;
      elapsed_ms: number;
      snippet?: string;
      error?: string;
    }>(`/settings/proxy-test`, patch),

  // ---- 漏洞 IM 推送 ----
  // 渠道是多实例资源（同一类型可配多个机器人、各有过滤规则），因此独立成组，
  // 不塞进扁平的 settings 键值里。
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () =>
    get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH 语义：只提交要改的字段。config 里的掩码值原样回传即表示「保持原值」。
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // 同步发一条测试消息；失败时后端会把渠道的原始错误回传，供排查配置。
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await fetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // 方式1 文件上传:落到会话/任务工作目录 uploads/，返回可供 agent Read 的相对路径。
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // 用该配置真实的收发模式来测，别让"流式能通、非流式不通"漏到会话里
    session_header_key = "", // 非空=测试请求也带该自定义会话头（值为一次性 session id）
    strip_history_thinking = false, // 仅 anthropic 格式生效：测试请求同样剥离历史 thinking
  ) =>
    // reply = 模型实际回复(已截断);一个字都不回的配置后端直接判失败
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
      strip_history_thinking,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(不发送)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(不发送)|"low"|"medium"|"high"|"xhigh"|"max"
    strip_history_thinking?: boolean; // 仅 anthropic 格式生效：剥离历史 thinking 块
    priority?: number; // 轮询顺位，越大越先用
    pool_exclude?: boolean; // true=不作为故障转移目标
    streaming?: boolean; // true(默认)=流式 | false=非流式
    max_tokens?: number; // 单次回复输出上限；0=不发送，由服务端默认值决定
    max_tokens_field?: string; // ""=max_tokens(默认) | "max_completion_tokens"（仅 openai 格式）
    session_header_key?: string; // 非空=每次请求带该 HTTP 头，头值=当前会话 session id；""=不发送
    retry?: LLMRetryOverride; // 本配置的重试覆盖；各项留 0 = 跟随全局重试策略
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // 轮询链的实际顺序 + 各配置的熔断状态。
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // 清除熔断，让下一次调用立刻重试该配置；不传 id = 全部清除。
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // 全局重试策略（五层各自的次数+间隔）。全 0 = 全部走内置默认。
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // 收尾提示词(超时/步数耗尽的 settlement 提示);prompt 空串=清除覆盖、用内置默认;
  // max_turns 省略则不动、传 0=用内置默认轮数
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // 任务级超时收尾词(仅 worker/planner);prompt 空=清除、用内置默认
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (仅自定义 agent)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number=绑定；null=解绑(跟随任务/全局)；缺省=不动
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (内置工具目录) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (自定义工具)
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),
  resetMcpBreaker: (id: number) => post<{ ok: boolean; breaker: MCPBreakerStatus }>(`/mcp/${id}/breaker/reset`, {}),

  // ---- 资产同步 (ScopeSentry 数据源) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/scopesentry/sync", body),

  // ---- skills (文件系统) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. 已存在 / 缺少 SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `上传失败(${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill，按名称) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),
  // 仍由代码持有的判定项（只读）：目前只剩「外部任务资产范围」一条。
  interceptBuiltinRules: () =>
    get<{ rules: BuiltinInterceptRule[] }>("/intercept/builtin-rules").then((r) => arr(r.rules)),
  // 平台自身地址（V12-RULES）：控制面规则的 {{PLATFORM_IPS}} 占位符从这里取。
  interceptPlatformScope: () => get<PlatformScope>("/intercept/platform-scope"),
  setInterceptPlatformScope: (extra_ips: string[], ports: string[]) =>
    put<{ ok: boolean }>("/intercept/platform-scope", { extra_ips, ports }),

  // ---- asset intercept rules（资产拦截：全局黑名单） ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  // 2026-12-14 P2：侧边栏（nav-main）与仪表盘会同时请求同一接口，
  // 造成首屏重复一次。这里做 3s 单飞缓存——3s 足够合并同帧内的并发调用，
  // 又不会让「刚审批完」的界面等太久；审批动作后调 invalidateInterceptPending 立即失效。
  interceptPending: () => interceptPendingCached(),
  invalidateInterceptPending: () => {
    pendingCache = null;
  },
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (全局工具拦截范围) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (模型兜底审批,全局配置) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptScopeAuditGet: () => get<ScopeAuditConfig>("/intercept/scope-audit"),
  interceptScopeAuditSet: (cfg: Omit<ScopeAuditConfig, "is_default" | "default_prompt">) =>
    put<{ ok: boolean; config: ScopeAuditConfig }>("/intercept/scope-audit", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // 各工具调用次数；沿用列表的 task/q 筛选，统计的是整个结果集而非当前页。
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  /** LLM 录制占用统计：总量、近 24 小时新增、原始报文字节。 */
  // 存储管理（2026-12-07）：各表占用 + 磁盘水位 + 按类型清理
  storageStats: () =>
    get<{
      items: { key: string; name: string; size_bytes: number; rows: number; keep_days: number }[];
      disk?: { total_gb: number; free_gb: number; used_pct: number; alarm?: boolean };
      data_dir_bytes?: number;
    }>("/storage/stats"),
  storageConfig: () =>
    get<{ enabled: boolean; min_free_gb: number; days_auto_enabled: boolean; keep_days: Record<string, number> }>(
      "/storage/config",
    ),
  storageConfigSet: (body: {
    enabled?: boolean;
    min_free_gb?: number;
    days_auto_enabled?: boolean;
    keep_days?: Record<string, number>;
  }) => http<{ ok: boolean }>("/storage/config", { method: "PUT", body: JSON.stringify(body) }),
  storageCleanup: (kind: string, keepDays: number) =>
    http<{ ok: boolean; deleted: number }>("/storage/cleanup", {
      method: "POST",
      body: JSON.stringify({ kind, keep_days: keepDays }),
    }),
  storageBackups: () =>
    get<{
      dir_present: boolean;
      items: {
        name: string;
        created_at: string;
        kind: string;
        kind_label: string;
        from?: string;
        to?: string;
        dump_bytes: number;
        size_bytes: number;
        validated: boolean;
      }[];
    }>("/storage/backups"),
  storageBackupDelete: (name: string) =>
    http<{ ok: boolean; freed_bytes: number }>(`/storage/backups/${encodeURIComponent(name)}`, {
      method: "DELETE",
    }),

  // 澄清策略：总开关 / 澄清超时 / 超时处置（2026-12-06 单独一块配置）
  concurrencySettings: () =>
    get<{ judge_concurrency: number; clarify_concurrency: number }>("/intercept/concurrency"),
  concurrencySettingsSet: (body: { judge_concurrency?: number; clarify_concurrency?: number }) =>
    http<{ ok: boolean }>("/intercept/concurrency", { method: "PUT", body: JSON.stringify(body) }),
  clarifySettings: () =>
    get<{
      enabled: boolean;
      timeout_seconds: number;
      idle_timeout_seconds: number;
      timeout_action: "ask_human" | "allow" | "deny";
    }>("/intercept/clarify-settings"),
  clarifySettingsSet: (body: { enabled?: boolean; timeout_seconds?: number; idle_timeout_seconds?: number; timeout_action?: string }) =>
    http<{ ok: boolean }>("/intercept/clarify-settings", { method: "PUT", body: JSON.stringify(body) }),

  // 澄清提示词（在「审批提示词」旁并列展示/编辑；空=内置默认）
  clarifyPromptGet: () =>
    get<{ prompt: string; effective: string; default_prompt: string; iron_tail: string; is_default: boolean }>(
      "/intercept/clarify-prompt",
    ),
  clarifyPromptSet: (prompt: string) =>
    http<{ ok: boolean; is_default: boolean; effective: string }>("/intercept/clarify-prompt", {
      method: "PUT",
      body: JSON.stringify({ prompt }),
    }),
  llmRecordsStats: () =>
    get<{ count: number; total_bytes: number; last24h_bytes: number; raw_bytes: number }>("/llm/records/stats"),
  /** 自动清理设置（开关 + 保留天数）。 */
  llmRecordsRetention: () =>
    get<{ enabled: boolean; days: number; min_free_gb: number }>("/llm/records/retention"),
  llmRecordsSetRetention: (body: { enabled?: boolean; days?: number }) =>
    http<{ ok: boolean; enabled: boolean; days: number }>("/llm/records/retention", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  /** 磁盘水位（低于阈值会触发自动清理）。 */
  systemDisk: () =>
    get<{ path: string; total_gb: number; free_gb: number; used_pct: number; min_free_gb: number; alarm: boolean }>(
      "/system/disk",
    ),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // 按模型聚合本任务的 token 用量（来自常开的 llm_usage 计量账本，逐次调用精确，
  // per-agent 绑定 / 轮询 / 中断消耗都覆盖）。
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- 项目（artex-hs 二开 T05-T08：项目-任务两级模型）----
  // 后端 /api/projects*；列表带统计（任务数/排队数/finding 分档），详情带任务聚合。
  projects: (status?: "active" | "archived" | "paused") =>
    get<{ projects: ProjectWithStats[] }>(`/projects${status ? `?status=${status}` : ""}`).then((r) => ({
      projects: arr(r.projects),
    })),
  project: (id: number | string) => get<ProjectDetail>(`/projects/${id}`),
  // createProject 建项目。四开关字段（observer_enabled/report_template_id/
  // auto_report/reader_enabled）后端 create 已收齐（方案 A 对齐 PATCH 字段集）；
  // report_template_id 省略/null=走默认模板链。
  // V6-DUAL：observer_enabled（跨任务/项目内）与 reader_enabled（跨项目）是
  // 两个独立开关——各传各的值、后端各写各的列、各自回显，互不镜像。
  /** 编辑项目并同步：资产差异（增→建任务 / 减→删任务）+ 其余字段同步到旗下任务。 */
  syncProject: (
    id: number,
    input: {
      name: string;
      description: string;
      owner: string;
      concurrency: number;
      observer_enabled: boolean;
      reader_enabled: boolean;
      reader_visible: boolean;
      scope_enforce?: boolean;
      scope_auto_approve?: "" | "standard" | "strict";
      sandbox_enabled?: boolean;
      honeypot_mode?: "off" | "standard" | "strict";
      wall_clock_enabled?: boolean;
      auto_report: boolean;
      auto_report_tasks: boolean;
      report_template_id: number | null;
      task_template_id: number | null;
      targets: string;
      credentials: TaskCredentialPayload[];
      constraints: { kind: "allow" | "deny"; text: string }[];
      /** 解析产物：目标全文 + 目标条目（套用到未开跑任务）。 */
      planner_goal?: string;
      goals?: { text: string; vulnclass?: string }[];
    },
  ) =>
    post<{
      created?: number[];
      deleted?: number[];
      failed_deletes?: number[];
      synced_tasks?: number;
      honeypot_synced?: number;
      template_applied?: number;
    }>(`/projects/${id}/sync`, input),

  // 非 Web 目标材料（任务级：源码 / APP / 小程序 / 固件 / 工控工程文件）。
  taskArtifacts: (taskId: number | string) =>
    http<{ items: Array<Record<string, unknown>> }>(`/tasks/${taskId}/artifacts`),
  createTaskArtifact: (
    taskId: number | string,
    input: {
      kind: string;
      name: string;
      path?: string;
      origin?: string;
      size_bytes?: number;
      sha256?: string;
      consume_status?: string;
      obtain_hint?: string;
      meta?: Record<string, unknown>;
    },
  ) => post<{ id: number; kind: string; name: string; consume_status?: string; risk_status?: string; risk_reason?: string; quarantined?: boolean }>(`/tasks/${taskId}/artifacts`, input),
  // 上传是 multipart：不能走 http()（它会强制 Content-Type: application/json），
  // 这里直接 fetch，只补 Authorization。
  uploadTaskArtifact: async (
    taskId: number | string,
    file: File,
    kind?: string,
    note?: string,
    opts?: { consumeStatus?: string; obtainHint?: string },
  ) => {
    const fd = new FormData();
    fd.append("file", file);
    if (kind && kind !== "auto") fd.append("kind", kind);
    if (note) fd.append("note", note);
    if (opts?.consumeStatus) fd.append("consume_status", opts.consumeStatus);
    if (opts?.obtainHint) fd.append("obtain_hint", opts.obtainHint);
    const token = getToken();
    const r = await fetch(`/api/tasks/${taskId}/artifacts/upload`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    });
    if (!r.ok) throw new Error(`上传失败（HTTP ${r.status}）`);
    return (await r.json()) as {
      id: number;
      kind: string;
      name: string;
      path: string;
      size: number;
      consume_status?: string;
      risk_status?: string;
      risk_reason?: string;
      deduped?: boolean;
    };
  },
  patchTaskArtifact: (
    taskId: number | string,
    aid: number,
    input: { consume_status: string; obtain_hint?: string },
  ) => http<{ item: Record<string, unknown> }>(`/tasks/${taskId}/artifacts/${aid}`, { method: "PATCH", body: JSON.stringify(input) }),
  supplyTaskArtifact: async (
    taskId: number | string,
    aid: number,
    input: {
      file?: File | null;
      url?: string;
      text?: string;
      note?: string;
      obtainHint?: string;
      stillUnobtained?: boolean;
    },
  ) => {
    const fd = new FormData();
    if (input.file) fd.append("file", input.file);
    if (input.url?.trim()) fd.append("url", input.url.trim());
    if (input.text?.trim()) fd.append("text", input.text.trim());
    if (input.note?.trim()) fd.append("note", input.note.trim());
    if (input.obtainHint?.trim()) fd.append("obtain_hint", input.obtainHint.trim());
    if (input.stillUnobtained) fd.append("still_unobtained", "1");
    const token = getToken();
    const r = await fetch(`/api/tasks/${taskId}/artifacts/${aid}/supply`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    });
    if (!r.ok) throw new Error(`补充材料失败（HTTP ${r.status}）`);
    return (await r.json()) as { item: Record<string, unknown> };
  },
  deleteTaskArtifact: (taskId: number | string, aid: number) =>
    http<{ ok: boolean }>(`/tasks/${taskId}/artifacts/${aid}`, { method: "DELETE" }),

  createProject: (input: {
    name: string;
    description?: string;
    owner?: string;
    concurrency?: number;
    observer_enabled?: boolean;
    report_template_id?: number | null;
    auto_report?: boolean;
    auto_report_tasks?: boolean;
    reader_enabled?: boolean;
    reader_visible?: boolean;
    scope_enforce?: boolean;
    scope_auto_approve?: "" | "standard" | "strict";
    sandbox_enabled?: boolean;
    honeypot_mode?: "off" | "standard" | "strict";
    wall_clock_enabled?: boolean;
    task_template_id?: number | null;
    /** 项目默认测试资产文本与凭据行；批量下发时作为默认值带出。 */
    targets?: string;
    credentials?: Record<string, unknown>[];
    /** 解析产物：目标全文 + 目标条目（下发/同步直接复用）。 */
    planner_goal?: string;
    goals?: { text: string; vulnclass?: string }[];
  }) =>
    post<Project>("/projects", {
      name: input.name,
      description: input.description ?? "",
      owner: input.owner ?? "",
      concurrency: input.concurrency ?? 2,
      observer_enabled: input.observer_enabled ?? false,
      report_template_id: input.report_template_id ?? null,
      auto_report: input.auto_report ?? false,
      auto_report_tasks: input.auto_report_tasks ?? false,
      reader_enabled: input.reader_enabled ?? false,
      reader_visible: input.reader_visible ?? false,
      sandbox_enabled: input.sandbox_enabled ?? true,
      ...(input.honeypot_mode === undefined ? {} : { honeypot_mode: input.honeypot_mode }),
      ...(input.scope_auto_approve === undefined ? {} : { scope_auto_approve: input.scope_auto_approve }),
      wall_clock_enabled: input.wall_clock_enabled ?? true,
      task_template_id: input.task_template_id ?? null,
      targets: input.targets ?? "",
      credentials: input.credentials ?? [],
      planner_goal: input.planner_goal ?? "",
      goals: input.goals ?? [],
    }),
  updateProject: (
    id: number | string,
    patchBody: {
      name?: string;
      description?: string;
      owner?: string;
      status?: "active" | "archived" | "paused";
      concurrency?: number;
      observer_enabled?: boolean;
      // T18 三字段。report_template_id 三态：键缺席=不动、null=清绑定回默认链、
      // 数字=绑定（后端 *int64+Set 语义）。
      report_template_id?: number | null;
      auto_report?: boolean;
      auto_report_tasks?: boolean;
      reader_enabled?: boolean;
      reader_visible?: boolean;
      sandbox_enabled?: boolean;
      scope_auto_approve?: "" | "standard" | "strict";
      honeypot_mode?: "off" | "standard" | "strict";
      wall_clock_enabled?: boolean;
      /** 三态同 report_template_id：键缺席=不动、null=清除、数字=绑定。 */
      task_template_id?: number | null;
      /** 整段替换：空串=清空资产；credentials 同理。 */
      targets?: string;
      credentials?: Record<string, unknown>[];
    },
  ) => patch<Project>(`/projects/${id}`, patchBody),
  // 项目级暂停/继续：暂停会连带暂停项目内正在跑的任务并停止下发；继续只恢复
  // 由项目暂停的任务，排队中的批量任务回到 dispatcher 队列。
  pauseProject: (id: number | string) =>
    post<{ ok: boolean; status: string; paused: number }>(`/projects/${id}/pause`, {}),
  // still_paused：因超出项目并发额度没被恢复、仍保持「项目暂停」标记的任务数。
  resumeProject: (id: number | string) =>
    post<{ ok: boolean; status: string; resumed: number; still_paused?: number; concurrency?: number }>(
      `/projects/${id}/resume`,
      {},
    ),
  // deleteProject 删项目。带 options 时：五个清理开关作用于旗下任务，
  // delete_tasks=true 表示连任务一起删（否则任务保留、FK SET NULL 变未分组）。
  deleteProject: (id: number | string, options?: DeleteTaskOptions & { delete_tasks?: boolean }) =>
    del<DeleteProjectResult>(`/projects/${id}`, options),
  // 批量下发：一行一目标拆 N 任务，全部落 queued 不即跑（项目 dispatcher 按额度放行）。
  batchProjectTasks: (
    id: number | string,
    input: {
      targets: string;
      /** 仅创建不执行（待发车）：任务落库并置暂停，不自动入队。 */
      no_launch?: boolean;
      concurrency?: number;
      common?: {
        name_prefix?: string;
        desc_template?: string;
        /** 模板 id：已预拆解时任务直接用模板目标全文与 goal 节点，第 0 轮只登记范围。 */
        template_id?: number | null;
        category_id?: number | null;
        llm_profile_ids?: number[];
        timeout_seconds?: number;
        plan_heartbeat_seconds?: number;
        seed_first_intent?: boolean;
        coverage_enabled?: boolean;
        /** 本批凭据池；每条可带 target 指定适用目标，留空=全部目标。 */
        credentials?: TaskCredentialPayload[];
        /** 本批任务的操作约束；项目级约束后端另行自动复制。 */
        constraints?: { kind: "allow" | "deny"; text: string }[];
      };
    },
  ) => post<BatchTasksResult>(`/projects/${id}/batch-tasks`, input),
  // ---- V12-CREATE-UNIFY：约束（自然语言 → allow/deny；项目级默认边界）----
  parseConstraints: (input: { text: string; llm_profile_id?: number }) =>
    post<{ constraints: { kind: "allow" | "deny"; text: string }[] }>("/constraints/parse", input),
  projectConstraints: (id: number | string) =>
    get<{ constraints: TaskConstraint[] }>(`/projects/${id}/constraints`),
  setProjectConstraints: (
    id: number | string,
    constraints: { kind: "allow" | "deny"; text: string }[],
  ) => put<{ constraints: TaskConstraint[] }>(`/projects/${id}/constraints`, { constraints }),

  // ---- 漏洞情报 V2（组件倒排 + 库配置）----
  intelStatus: () => get<VulnIntelStatus>("/intel/status"),
  intelSearch: (p: { q?: string; kev?: boolean; minCvss?: number; severity?: string; since?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (p.q) qs.set("q", p.q);
    if (p.kev) qs.set("kev", "1");
    if (p.minCvss) qs.set("min_cvss", String(p.minCvss));
    if (p.severity) qs.set("severity", p.severity);
    if (p.since) qs.set("since", p.since);
    qs.set("limit", String(p.limit ?? 50));
    qs.set("offset", String(p.offset ?? 0));
    return get<{ items: VulnCVESummary[]; total: number }>(`/intel/search?${qs.toString()}`);
  },
  intelAssetHits: (p: { limit?: number; minCvss?: number; kevOnly?: boolean } = {}) => {
    const qs = new URLSearchParams();
    qs.set("limit", String(p.limit ?? 100));
    if (p.minCvss) qs.set("min_cvss", String(p.minCvss));
    if (p.kevOnly) qs.set("kev", "1");
    return get<{ items: AssetVulnHit[] }>(`/intel/asset-hits?${qs.toString()}`).then((r) => ({ items: arr(r.items) }));
  },
  intelSync: (mode: "all" | "kev" | "recent" | "full" | "poc" | "ghsa" | "templates", days?: number) =>
    post<{ accepted: boolean; mode: string }>("/intel/sync", { mode, days }),
  intelSyncCancel: () => post<{ cancelling: boolean }>("/intel/sync/cancel", {}),
  intelSources: () => get<{ items: VulnSource[] }>("/intel/sources").then((r) => ({ items: arr(r.items) })),
  intelSourceUpdate: (id: string, patch: Partial<Pick<VulnSource, "enabled" | "endpoint" | "priority" | "sync_mode" | "interval_minutes" | "backfill_days">>) =>
    http<{ ok: boolean; items: VulnSource[] }>(`/intel/sources/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
  intelConfigSave: (p: Partial<{ enabled: boolean; nvd_api_key: string; github_token: string; poc_enabled: boolean; backfill_days: number; max_runtime_minutes: number; fast_lane_enabled: boolean; fast_lane_minutes: number; fast_lane_days: number }>) =>
    post<{ ok: boolean }>("/intel/config", p),
  intelProbe: (proxy?: string) => post<{ proxy: string; effective: boolean; results: { source: string; target: string; ok: boolean; status: number; latency_ms: number; error?: string; hint?: string }[] }>("/intel/probe", proxy ? { proxy } : {}),
  intelVuln: (cve: string) => get<VulnDetail>(`/intel/vuln?cve=${encodeURIComponent(cve)}`),
  intelPocs: (cve: string) => get<{ cve_id: string; items: VulnPocEntry[] }>(`/intel/pocs?cve=${encodeURIComponent(cve)}`),

  // ---- V10-HOSTENV 宿主环境体检 ----
  hostTools: (refresh = false) =>
    get<HostToolsResult>(`/system/host-tools${refresh ? "?refresh=1" : ""}`),
  hostToolsInstall: (keys: string[]) => post<HostInstallJob>("/system/host-tools/install", { keys }),
  hostToolsInstallStatus: (id: string) => get<HostInstallJob>(`/system/host-tools/install/${id}`),
  platformSecurity: () => get<PlatformSecurityConfig>("/system/security"),
  platformSecuritySet: (body: { enabled: boolean; entrance_path: string }) =>
    put<{ ok: boolean; config: PlatformSecurityConfig }>("/system/security", body),

  // ---- 项目大图（artex-hs T13(0)：/projects/{id}/graph*）----
  // 数据源=project_index 投影（常开，与 observer_enabled 无关）；重建=全量清旧灌新。
  // V12-CLEANUP：洞察面板的 /insights* 端点已随 project_insights 表删除。
  projectGraph: (id: number | string) => get<ProjectGraphResp>(`/projects/${id}/graph`),
  projectGraphRebuild: (id: number | string) =>
    post<{ rebuilt: number }>(`/projects/${id}/graph/rebuild`, {}),
  // 任务挂/摘项目：纯标签迁移，不动任务生命周期。projectID=null 摘除。
  attachTaskProject: (taskId: string, projectId?: number | null) =>
    patch<Task>(`/tasks/${encodeURIComponent(taskId)}/project`, { project_id: projectId ?? null }),

  // ---- 版本检查（只读）----
  // 检查以后端为准：服务器在内网、代理只配在浏览器上时，前端能连 GitHub 而后端
  // 拉不动镜像，那还不如在检查这一步就如实报错。
  // 后端对 GitHub 的查询结果有 30 分钟缓存（未认证的 GitHub API 是 60 次/小时/IP，
  // 顶栏每次整页加载都会查一次，不缓存会很快耗光配额）。force=true 强制回源，
  // 留给用户显式点「检查更新」时用。
  //
  // 注意：程序内不再执行更新——下载/换装/回滚已删除，升级统一走 update.sh
  // （拉完整镜像 + 数据库备份 + 可回滚）。这里只有查询。
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  updateStatus: () => get<UpdateStatus>("/update/status"),
  applyUpdate: (target: string) => post<{ accepted: boolean; request_id: string; target: string; state: string }>("/update/apply", { target }),

  // ---- 发现证据截图（artex-hs T16(3/3)，/api/findings/{id}/evidence）----
  // {id}=findings 表 id（与 detail 页句柄/finding_traffic_* 兄弟路由同口径）。
  findingEvidence: (findingId: string | number) =>
    get<FindingEvidenceImage[]>(`/findings/${findingId}/evidence`).then((r) => arr(r)),
  uploadFindingEvidence: async (findingId: string | number, file: File, stepIndex: number, caption = ""): Promise<FindingEvidenceImage> => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("step_index", String(stepIndex));
    if (caption) fd.append("caption", caption);
    // FormData 必须让浏览器自设 multipart 边界，不能走 http()（其会给 body
    // 强设 application/json）。范式同 workspaceUpload。
    if (MOCK) return { id: Date.now(), step_index: stepIndex, caption, sort_order: 0, source: "upload", url: "", created_at: new Date().toISOString() };
    const token = getToken();
    const r = await fetch(`/api/findings/${findingId}/evidence`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    });
    if (!r.ok) {
      let message = `上传失败: ${r.status}`;
      try {
        const p = (await r.json()) as { error?: unknown };
        if (typeof p.error === "string" && p.error.trim()) message = p.error.trim();
      } catch { /* 非 JSON 错误体保留状态码 */ }
      throw new Error(message);
    }
    return r.json() as Promise<FindingEvidenceImage>;
  },
  deleteFindingEvidence: (findingId: string | number, evidenceId: number) =>
    del<{ ok: boolean }>(`/findings/${findingId}/evidence/${evidenceId}`),
  // T22 存量报文一键补渲（后端幂等：只覆盖 source=auto 行，手工行不动）。
  // stepIndex 省略=全部步骤；返回 {steps,rendered}。mock 模式不真渲，回占位。
  autoGenerateEvidence: (findingId: string | number, stepIndex?: number) =>
    MOCK
      ? Promise.resolve({ steps: stepIndex ? 1 : 2, rendered: stepIndex ? 1 : 2 })
      : post<{ steps: number; rendered: number }>(
          `/findings/${findingId}/evidence/auto-generate${stepIndex && stepIndex > 0 ? `?step_index=${stepIndex}` : ""}`,
          {},
        ),

  // ---- 报告中心（artex-hs T15/T16）----
  // 模板 CRUD + 默认模板 + 全局设置 + 生成 job + 历史 + 同步调试小样。
  reportTemplates: () => get<ReportTemplate[] | null>("/report-templates").then((r) => arr(r)),
  createReportTemplate: (input: ReportTemplateInput) => post<ReportTemplate>("/report-templates", input),
  updateReportTemplate: (id: number, input: Partial<ReportTemplateInput>) =>
    patch<ReportTemplate>(`/report-templates/${id}`, input),
  deleteReportTemplate: (id: number) => del<{ ok: boolean }>(`/report-templates/${id}`),
  setDefaultReportTemplate: (id: number) => post<{ ok: boolean }>(`/report-templates/${id}/set-default`, {}),
  reportSettings: () => get<ReportSettings>("/report-settings"),
  patchReportSettings: (input: {
    template_id?: number | null;
    default_locale?: string;
    name_template?: string;
  }) => patch<ReportSettings>("/report-settings", input),
  // 建 job 异步生成（202 返回 pending 行，前端轮询 reportJob）。
  reportGenerate: (input: ReportGenerateInput) => post<ReportJob>("/report/generate", input),
  reportJob: (id: number) => get<ReportJob>(`/report/jobs/${id}`),
  // 历史列表（分页；重下不重生成）。
  reports: (page = 1, pageSize = 20, status?: string) =>
    get<{ items: ReportJob[]; total: number }>(
      `/reports?page=${page}&page_size=${pageSize}${status ? `&status=${encodeURIComponent(status)}` : ""}`,
    ).then((r) => ({ items: arr(r.items), total: r.total })),
  deleteReport: (id: number) => del<{ ok: boolean }>(`/reports/${id}`),
  // 浏览器直接触发下载（<a href> 带不了 JWT 头，统一走 fetch blob 范式，同
  // exportFindings）；文件名优先取 Content-Disposition 的 RFC5987 filename*。
  reportDownloadURL: (id: number) => `/report/jobs/${id}/download`,
  downloadReportJob: (id: number) => downloadBlob(`/report/jobs/${id}/download`, `report-${id}.docx`),
  // R6 报告归档树（项目→任务→报告；status/q 过滤在服务端做）。
  reportsTree: (q?: { status?: string; q?: string }) => {
    const p = new URLSearchParams();
    if (q?.status) p.set("status", q.status);
    if (q?.q) p.set("q", q.q);
    const qs = p.toString();
    return get<ReportTree>(`/reports/tree${qs ? `?${qs}` : ""}`);
  },
  // R6 报告内嵌预览：后端用来源数据重建 HTML；这里拉 blob 供 iframe 用。
  reportPreviewBlob: async (id: number, signal?: AbortSignal): Promise<Blob> => {
    if (MOCK) {
      return new Blob([`<html><body><h1>（demo）报告 #${id} 预览</h1></body></html>`], { type: "text/html" });
    }
    const token = getToken();
    const r = await fetch(`/api/reports/${id}/preview`, {
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      signal,
    });
    if (!r.ok) {
      let message = `报告预览失败: ${r.status}`;
      try {
        const p = (await r.json()) as { error?: unknown };
        if (typeof p.error === "string" && p.error.trim()) message = p.error.trim();
      } catch {
        /* 非 JSON 错误体保留状态码文案 */
      }
      throw new Error(message);
    }
    return r.blob();
  },
  // R6 多选打包下载（后端 zip；同名文件自动加序号）。
  downloadReportsBatch: (ids: number[]) =>
    downloadBlob("/reports/download-batch", "reports.zip", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ report_ids: ids }),
    }),
  // V9-RPT2：批量删除（行 + docx 文件），逐条返回失败原因。
  deleteReportsBatch: (ids: number[]) =>
    post<ReportDeleteBatchResult>("/reports/delete-batch", { report_ids: ids }),
  // V9-RPT2：批量重新生成（复用生成管道；失败报告也允许）。
  regenerateReportsBatch: (ids: number[]) =>
    post<ReportRegenerateBatchResult>("/reports/regenerate-batch", { report_ids: ids }),
  /** 读模板专属渲染脚本（首次访问由服务端用内置渲染器初始化）。 */
  reportTemplateScript: (id: number) =>
    get<{ path: string; abs_path: string; content: string; bytes: number; updated_at?: string }>(
      `/report-templates/${id}/script`,
    ),
  /** 保存模板脚本（写入 skill 同目录，旧版自动备份）。 */
  reportTemplateSaveScript: (id: number, content: string) =>
    http<{ ok: boolean; path: string; backup?: string; bytes: number }>(`/report-templates/${id}/script`, {
      method: "PUT",
      body: JSON.stringify({ content }),
    }),
  /** 对话改脚本：LLM 只回替换片段，服务端应用后返回完整新脚本（不落盘）。 */
  reportTemplateChatScript: (id: number, message: string, current?: string) =>
    post<{ content: string; model?: string; note?: string }>(`/report-templates/${id}/script/chat`, {
      message,
      current,
    }),
  /** 用（未保存的）脚本试渲染 → docx blob（服务端临时目录，不保留文件；前端用 DocxCanvas 浏览器内渲染）。 */
  reportTemplatePreviewScript: async (id: number, body: { script?: string; task_id?: number }) => {
    if (MOCK) throw new Error("mock 模式不支持脚本预览");
    const token = getToken();
    const r = await fetch(`/api/report-templates/${id}/script/preview`, {
      method: "POST",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    });
    if (!r.ok) {
      let msg = `预览失败（HTTP ${r.status}）`;
      try {
        const p = (await r.json()) as { error?: string };
        if (p.error) msg = p.error;
      } catch {
        /* 非 JSON 响应：保留默认文案 */
      }
      throw new Error(msg);
    }
    return r.blob();
  },
  /** 按任务生成报告（无原报告行；归档页「无报告」任务条目勾选后重新生成）。 */
  /** 一键清理项目数据（危险操作；confirm 必须为「清理」）。 */
  resetProjectData: (confirm: string) =>
    post<{ ok: boolean; dirs: string[]; notice: string }>("/system/reset-project-data", { confirm }),
  generateTaskReports: (taskIds: number[]) =>
    post<ReportRegenerateBatchResult>("/reports/generate-task-batch", { task_ids: taskIds }),
  // 同步渲染模板调试小样（60s 超时；不落库不进队列）。X-Report-Warning 透传
  // 伪资产剔除提示，调用方解码展示。
  renderReportDraft: (input: ReportDraftInput) =>
    downloadBlob(
      `/report/render-draft`,
      "draft.docx",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input) },
      true,
    ),
  // V9-DOCXJS：浏览器内 docx 预览专用——同 render-draft 接口，但只取 blob
  // 不触发下载（docx-preview 在前端解析 OOXML → HTML）。
  renderReportDocxBlob: async (
    input: ReportDraftInput,
    signal?: AbortSignal,
  ): Promise<{ blob: Blob; warning: string }> => {
    if (MOCK) {
      return {
        blob: new Blob([`（demo）docx 预览占位`], { type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document" }),
        warning: "",
      };
    }
    const token = getToken();
    const r = await fetch(`/api/report/render-draft`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ ...input, format: "docx" }),
      signal,
    });
    if (!r.ok) {
      let bodyError: unknown;
      try {
        const p = (await r.json()) as { error?: unknown };
        bodyError = p.error;
      } catch {
        /* 非 JSON 错误体交给状态码文案 */
      }
      throw new Error(previewErrorDetail(r, bodyError, "docx 预览渲染失败"));
    }
    const warnRaw = r.headers.get("X-Report-Warning") ?? "";
    let warning = "";
    try {
      warning = warnRaw ? decodeURIComponent(warnRaw) : "";
    } catch {
      warning = warnRaw;
    }
    return { blob: await r.blob(), warning };
  },
  // V9-DOCXJS：报告中心归档预览回退通道——拉已落库 docx 原始字节交给
  // DocxCanvas（复用已有的 /report/jobs/{id}/download，不新增后端接口）。
  reportDocxBlob: async (id: number, signal?: AbortSignal): Promise<Blob> => {
    if (MOCK) {
      return new Blob([`（demo）报告 #${id} 的 docx 预览占位`], {
        type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      });
    }
    const token = getToken();
    const r = await fetch(`/api/report/jobs/${id}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      signal,
    });
    if (!r.ok) {
      let bodyError: unknown;
      try {
        const p = (await r.json()) as { error?: unknown };
        bodyError = p.error;
      } catch {
        /* 非 JSON 错误体交给状态码文案 */
      }
      throw new Error(previewErrorDetail(r, bodyError, "报告 docx 下载失败"));
    }
    return r.blob();
  },
  // T21 实时预览专用：render-draft(format=html) 拉 blob（**不触发浏览器下载**），
  // 调用方 URL.createObjectURL → iframe.src。signal 支持 AbortController 取消
  // in-flight（防抖连发时旧请求作废）。X-Report-Warning 同口径回传。
  renderReportPreview: async (
    input: ReportDraftInput,
    signal?: AbortSignal,
  ): Promise<{ blob: Blob; warning: string }> => {
    if (MOCK) {
      return {
        blob: new Blob([`<html><body><h1>（demo）预览占位</h1><p>${input.template?.name ?? "模板"}</p></body></html>`], { type: "text/html" }),
        warning: "",
      };
    }
    const token = getToken();
    const r = await fetch(`/api/report/render-draft`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ ...input, format: "html" }),
      signal,
    });
    if (!r.ok) {
      let message = `预览渲染失败: ${r.status}`;
      try {
        const p = (await r.json()) as { error?: unknown };
        if (typeof p.error === "string" && p.error.trim()) message = p.error.trim();
      } catch {
        /* 非 JSON 错误体保留状态码文案 */
      }
      throw new Error(message);
    }
    const warnRaw = r.headers.get("X-Report-Warning") ?? "";
    let warning = "";
    try {
      warning = warnRaw ? decodeURIComponent(warnRaw) : "";
    } catch {
      warning = warnRaw;
    }
    return { blob: await r.blob(), warning };
  },
  // T20 对话调模板（不落库；template=合并补丁后的完整草稿）。400=入参/模板
  // 非法，502=LLM 失败或输出不可解析。
  reportTemplateChat: (id: number, req: TemplateChatRequest) =>
    post<TemplateChatResponse>(`/report-templates/${id}/chat`, req),
  // T20 模板转 skill。同名目录已存在时必须显式 overwrite=true（后端 409
  // 兜底），前端拿到 skill-preview 的目标状态后先问用户。
  reportTemplateToSkill: (
    id: number,
    input?: { name?: string; display_name?: string; overwrite?: boolean },
  ) =>
    post<{
      skill_name: string;
      dir?: string;
      checks?: { skill_md: boolean; meta: boolean; size: number };
      overwritten?: boolean;
      previous_skill?: string;
      bound_skill?: string;
      bind_error?: string;
    }>(`/report-templates/${id}/to-skill`, input ?? {}),
  // V9-RULE：蒸馏前预览将要写入的 SKILL.md（前 2000 字符，不落盘）。
  reportTemplateSkillPreview: (
    id: number,
    input?: { name?: string; display_name?: string },
  ) => {
    const q = new URLSearchParams();
    if (input?.name) q.set("name", input.name);
    if (input?.display_name) q.set("display_name", input.display_name);
    const suffix = q.toString() ? `?${q.toString()}` : "";
    return get<{
      skill_name: string;
      display_name: string;
      content: string;
      truncated: boolean;
      // 本模板已绑定的 skill（空=从未蒸馏）。
      bound_skill?: string;
      // 目标目录现状：已存在、归属模板、是否可覆盖。
      target_exists?: boolean;
      target_owner_id?: number;
      target_owner_name?: string;
      target_overwritable?: boolean;
    }>(`/report-templates/${id}/skill-preview${suffix}`);
  },
  // T20 从 skill 读模板预填体（不建模板；前端填进新建表单）。
  reportTemplateFromSkill: (name: string) =>
    get<ReportSkillDraft>(`/report-templates/from-skill/${encodeURIComponent(name)}`),
  // T20 从 docx/md 导入模板草稿（multipart ≤20MB；degraded=true=LLM 失败
  // 回退规则映射。不建模板——用户确认后 POST /report-templates）。
  importTemplateDocx: async (file: File): Promise<ReportImportResult> => {
    const fd = new FormData();
    fd.append("file", file);
    if (MOCK) {
      return {
        draft: { name: file.name.replace(/\.(docx|md|markdown|txt)$/i, ""), output_lang: "zh-CN", skeleton: [], style: {}, prompts: {}, issuer: "", personnel: [], cvss_enabled: false, remark: "" },
        outline: { headings: [] },
        degraded: true,
        warnings: ["mock"],
      };
    }
    const token = getToken();
    const r = await fetch(`/api/report-templates/import-docx`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    });
    if (!r.ok) {
      let message = `导入失败: ${r.status}`;
      try {
        const p = (await r.json()) as { error?: unknown };
        if (typeof p.error === "string" && p.error.trim()) message = p.error.trim();
      } catch {
        /* 非 JSON 错误体保留状态码 */
      }
      throw new Error(message);
    }
    return r.json() as Promise<ReportImportResult>;
  },
};
