"use client";

import * as React from "react";

import {
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ClipboardListIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ScopeExpansionRequest } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(value?: string | null) {
  if (!value) return "—";
  return new Date(value).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function policyLabel(policy: string) {
  if (policy === "strict") return "严格（strict）";
  if (policy === "standard") return "标准（standard）";
  return policy || "—";
}

function stateBadge(req: ScopeExpansionRequest) {
  if (req.state === "pending") {
    return <Badge variant="secondary">待审批</Badge>;
  }
  if (req.state === "approved") {
    return req.approval_mode === "exact" ? (
      <Badge variant="default">已批准 · 仅精确值</Badge>
    ) : (
      <Badge variant="default">已批准 · 建议范围</Badge>
    );
  }
  if (req.state === "rejected") return <Badge variant="destructive">已拒绝</Badge>;
  return <Badge variant="outline">{req.state}</Badge>;
}

function auditBadge(req: ScopeExpansionRequest) {
  switch (req.audit_state) {
    case "running":
      return <Badge variant="secondary">AI 审计中…</Badge>;
    case "failed":
      return <Badge variant="destructive">AI 审计失败 · 待人工</Badge>;
    case "skipped":
      return <Badge variant="outline">AI 审计未生效</Badge>;
    case "done":
      switch (req.audit_decision) {
        case "approve":
          return <Badge variant="default">AI 批准建议范围</Badge>;
        case "approve_exact":
          return <Badge variant="default">AI 仅批准精确值</Badge>;
        case "reject":
          return <Badge variant="destructive">AI 拒绝</Badge>;
        case "ask_human":
          return <Badge variant="secondary">AI 建议转人工</Badge>;
        default:
          return <Badge variant="secondary">AI 已审计</Badge>;
      }
    default:
      return null;
  }
}

function auditConclusionText(req: ScopeExpansionRequest) {
  switch (req.audit_state) {
    case "running":
      return "模型审计中…";
    case "failed":
      return "模型审计失败，保留人工审批";
    case "skipped":
      return `模型结论未生效（人工已先处理${req.audit_decision ? `；模型原判：${req.audit_decision}` : ""}）`;
    case "done":
      switch (req.audit_decision) {
        case "approve":
          return "批准建议范围";
        case "approve_exact":
          return "仅批准精确值";
        case "reject":
          return "拒绝";
        case "ask_human":
          return "建议转人工";
        default:
          return req.audit_decision || "已审计";
      }
    default:
      return "";
  }
}

function candidateLabel(req: ScopeExpansionRequest) {
  const c = req.candidate || "—";
  if (!req.port) return c;
  // 带 scheme 的候选（如 http://host:8080/）可能已经包含端口，不能只看结尾字符串，
  // 否则会拼出 http://host:8080/:8080；用 URL 解析确认是否已有端口。
  try {
    const u = new URL(c);
    if (u.port) return c;
    u.port = String(req.port);
    return u.toString();
  } catch {
    // 裸 host / IP 等非 URL 候选，继续走字符串拼接。
  }
  if (c.endsWith(`:${req.port}`)) return c;
  return `${c}:${req.port}`;
}

function MetaLine({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="text-muted-foreground text-xs">{label}</span>
      <div className="min-w-0 break-words text-sm">{children}</div>
    </div>
  );
}

// ExpandableLine 默认只显示一行，实际发生溢出时才出现「展开更多」；用于意图、
// 原因、AI 审计理由等可能很长的文本，避免每条审批记录被长文本撑开。
function ExpandableLine({ text, empty = "—" }: { text?: string; empty?: string }) {
  const value = (text ?? "").trim();
  const [expanded, setExpanded] = React.useState(false);
  const [overflowing, setOverflowing] = React.useState(false);
  const ref = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    setExpanded(false);
  }, [value]);

  React.useEffect(() => {
    const el = ref.current;
    if (!el || expanded) return;
    const measure = () => setOverflowing(el.scrollHeight > el.clientHeight + 1);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    window.addEventListener("resize", measure);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [value, expanded]);

  if (!value) {
    return <span className="text-muted-foreground text-sm">{empty}</span>;
  }
  return (
    <div className="flex min-w-0 items-start gap-2">
      <div
        ref={ref}
        title={expanded ? undefined : value}
        className={cn(
          "min-w-0 flex-1 break-words text-sm [overflow-wrap:anywhere]",
          !expanded && "line-clamp-1",
        )}
      >
        {value}
      </div>
      {expanded || overflowing ? (
        <button
          type="button"
          className="text-primary shrink-0 text-xs underline-offset-4 hover:underline"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? "收起" : "展开更多"}
        </button>
      ) : null}
    </div>
  );
}

function EvidenceBlock({ text }: { text?: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="text-muted-foreground text-xs">证据（文件:行 / 命令输出）</span>
      <pre className="max-h-64 min-w-0 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-muted/60 p-3 font-mono text-xs leading-5 [overflow-wrap:anywhere]">
        {text?.trim() || "未提供证据"}
      </pre>
    </div>
  );
}

// AuditTraceBlock 展示范围审计模型主动取证得到的推理链与引用证据；旧记录没有该字段时不渲染。
function AuditTraceBlock({ trace }: { trace?: ScopeExpansionRequest["audit_trace"] }) {
  const chain = (trace?.chain ?? []).filter((s) => s.step || s.find || s.ref);
  const evidence = (trace?.evidence ?? []).filter((e) => e.ref || e.quote);
  if (!chain.length && !evidence.length) return null;
  const tools = (trace?.tools_used ?? []).filter(Boolean);
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-lg border border-dashed p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground text-xs">AI 取证记录</span>
        {tools.length ? (
          <span className="text-muted-foreground text-xs">
            第 {trace?.rounds ?? "—"} 轮 · 工具：{tools.join("、")}
          </span>
        ) : null}
      </div>
      {chain.length ? (
        <ol className="flex min-w-0 flex-col gap-1.5 text-xs">
          {chain.map((step, idx) => (
            <li key={idx} className="min-w-0 break-words [overflow-wrap:anywhere]">
              <span className="font-medium text-foreground">{idx + 1}. {step.step || "取证步骤"}</span>
              {step.find ? <span className="text-muted-foreground"> — {step.find}</span> : null}
              {step.ref ? <span className="text-muted-foreground">（{step.ref}）</span> : null}
            </li>
          ))}
        </ol>
      ) : null}
      {evidence.length ? (
        <div className="flex min-w-0 flex-col gap-1.5">
          <span className="text-muted-foreground text-xs">引用证据</span>
          <ul className="flex min-w-0 flex-col gap-1.5 text-xs">
            {evidence.map((item, idx) => (
              <li key={idx} className="min-w-0 rounded bg-muted/50 px-2 py-1 break-words [overflow-wrap:anywhere]">
                {item.ref ? <span className="font-mono text-muted-foreground">{item.ref}</span> : null}
                {item.quote ? <div className="mt-0.5 whitespace-pre-wrap font-mono">{item.quote}</div> : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function RequestFields({ req }: { req: ScopeExpansionRequest }) {
  const intentText = req.intent_id
    ? `#${req.intent_id}${req.intent_summary ? ` · ${req.intent_summary}` : ""}`
    : "";
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <MetaLine label="意图（intent_id）">
        {intentText ? <ExpandableLine text={intentText} /> : <span className="text-muted-foreground">未关联意图</span>}
      </MetaLine>
      <div className="grid min-w-0 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <MetaLine label="任务">
          <a className="text-primary underline-offset-4 hover:underline" href={`/function/tasks/detail?id=${req.task_id}`}>
            任务 #{req.task_id}
          </a>
        </MetaLine>
        <MetaLine label="材料（artifact_id）">
          {req.artifact_id ? (
            <span>
              #{req.artifact_id}
              {req.artifact_name ? ` · ${req.artifact_name}` : ""}
            </span>
          ) : (
            <span className="text-muted-foreground">未关联材料</span>
          )}
        </MetaLine>
        <MetaLine label="候选目标 / 端口">{candidateLabel(req)}</MetaLine>
        <MetaLine label="范围类型">{req.kind || "—"}</MetaLine>
        <MetaLine label="策略快照">{policyLabel(req.policy)}</MetaLine>
        <MetaLine label="建议扩张结果">
          <span className="font-medium text-foreground">{req.suggestion || "—"}</span>
        </MetaLine>
        <MetaLine label="原因">
          <ExpandableLine text={req.reason} />
        </MetaLine>
        <MetaLine label="提交时间">{fmtTime(req.created_at)}</MetaLine>
        {req.audit_state && req.audit_state !== "pending" ? (
          <>
            <MetaLine label="AI 审计结论">
              <span className="inline-flex flex-wrap items-center gap-1.5">
                {auditConclusionText(req)}
                {auditBadge(req)}
              </span>
            </MetaLine>
            <div className="min-w-0 sm:col-span-2 lg:col-span-3">
              <MetaLine label={req.audit_state === "failed" ? "AI 审计失败原因" : "AI 审计理由"}>
                <ExpandableLine text={req.audit_reason} />
              </MetaLine>
            </div>
            {req.audit_trace && (req.audit_trace.chain?.length || req.audit_trace.evidence?.length) ? (
              <div className="min-w-0 sm:col-span-2 lg:col-span-3">
                <AuditTraceBlock trace={req.audit_trace} />
              </div>
            ) : null}
            <MetaLine label="AI 审计模型 / 时间">
              {req.audit_model || "—"}
              {req.audit_at ? ` · ${fmtTime(req.audit_at)}` : ""}
            </MetaLine>
          </>
        ) : null}
        {req.decided_at ? (
          <>
            <MetaLine label="裁决时间">{fmtTime(req.decided_at)}</MetaLine>
            <div className="min-w-0 sm:col-span-2">
              <MetaLine label="裁决备注">
                <ExpandableLine text={req.decision_note} />
              </MetaLine>
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}

function PendingScopeCard({
  req,
  busy,
  onDecide,
}: {
  req: ScopeExpansionRequest;
  busy: boolean;
  onDecide: (req: ScopeExpansionRequest, decision: "approve" | "approve_exact" | "reject", note: string) => Promise<void>;
}) {
  const [note, setNote] = React.useState("");
  const [rejecting, setRejecting] = React.useState(false);
  return (
    <section className="flex min-w-0 flex-col gap-4 p-4" aria-label={`范围扩张申请 #${req.id}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium text-sm">申请 #{req.id}</span>
          {stateBadge(req)}
          {auditBadge(req)}
          <span className="text-muted-foreground text-xs">scope #{req.scope_id}</span>
        </div>
        <span className="text-muted-foreground text-xs">{fmtTime(req.created_at)}</span>
      </div>
      <RequestFields req={req} />
      <EvidenceBlock text={req.evidence} />
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={busy} onClick={() => void onDecide(req, "approve", note)}>
          <CheckIcon data-icon="inline-start" />
          批准建议范围
        </Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void onDecide(req, "approve_exact", note)}>
          仅批准精确值
        </Button>
        <Button size="sm" variant="destructive" disabled={busy} onClick={() => setRejecting((v) => !v)}>
          <XIcon data-icon="inline-start" />
          拒绝
        </Button>
        <span className="text-muted-foreground text-xs">
          批准后写入 task_scope 并刷新 egress；待审批期间访问候选目标会被拒绝并提示申请编号。
        </span>
      </div>
      {rejecting ? (
        <div className="flex min-w-0 flex-col gap-2 rounded-lg border border-dashed p-3">
          <FieldLabel htmlFor={`scope-expansion-note-${req.id}`}>拒绝理由（写入审批记录）</FieldLabel>
          <Textarea
            id={`scope-expansion-note-${req.id}`}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="说明为什么拒绝此次范围扩张，例如：超出授权资产范围"
            rows={2}
          />
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                void onDecide(req, "reject", note);
                setRejecting(false);
              }}
            >
              确认拒绝
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setRejecting(false)}>
              取消
            </Button>
          </div>
        </div>
      ) : null}
    </section>
  );
}

function HistoryTable({
  rows,
  busy,
  onDecide,
}: {
  rows: ScopeExpansionRequest[];
  busy: boolean;
  onDecide: (req: ScopeExpansionRequest, decision: "approve" | "approve_exact" | "reject", note: string) => Promise<void>;
}) {
  const [open, setOpen] = React.useState<Record<number, boolean>>({});
  const columns = 8;
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-8" />
          <TableHead>状态</TableHead>
          <TableHead>任务</TableHead>
          <TableHead>意图</TableHead>
          <TableHead>候选目标</TableHead>
          <TableHead>建议范围</TableHead>
          <TableHead>提交时间</TableHead>
          <TableHead>裁决时间</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((req) => {
          const expanded = Boolean(open[req.id]);
          const panelID = `scope-expansion-history-${req.id}`;
          return (
            <React.Fragment key={req.id}>
              <TableRow>
                <TableCell>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    aria-expanded={expanded}
                    aria-controls={panelID}
                    aria-label={expanded ? `收起申请 #${req.id}` : `展开申请 #${req.id}`}
                    onClick={() => setOpen((prev) => ({ ...prev, [req.id]: !prev[req.id] }))}
                  >
                    {expanded ? <ChevronDownIcon /> : <ChevronRightIcon />}
                  </Button>
                </TableCell>
                <TableCell>
                  <div className="flex flex-wrap items-center gap-1">
                    {stateBadge(req)}
                    {auditBadge(req)}
                  </div>
                </TableCell>
                <TableCell>
                  <a
                    className="text-primary underline-offset-4 hover:underline"
                    href={`/function/tasks/detail?id=${req.task_id}`}
                  >
                    #{req.task_id}
                  </a>
                </TableCell>
                <TableCell className="max-w-64 text-xs">
                  {req.intent_id ? (
                    <span
                      className="block truncate"
                      title={`#${req.intent_id}${req.intent_summary ? ` · ${req.intent_summary}` : ""}`}
                    >
                      #{req.intent_id}
                      {req.intent_summary ? ` · ${req.intent_summary}` : ""}
                    </span>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </TableCell>
                <TableCell className="max-w-64 break-words text-sm">{candidateLabel(req)}</TableCell>
                <TableCell className="max-w-72 break-words text-sm">{req.suggestion}</TableCell>
                <TableCell className="text-muted-foreground text-xs">{fmtTime(req.created_at)}</TableCell>
                <TableCell className="text-muted-foreground text-xs">{fmtTime(req.decided_at)}</TableCell>
              </TableRow>
              {expanded ? (
                <TableRow className="hover:bg-transparent">
                  <TableCell colSpan={columns} className="whitespace-normal p-0">
                    <section id={panelID} className="flex min-w-0 flex-col gap-4 bg-muted/20 p-4">
                      <RequestFields req={req} />
                      <EvidenceBlock text={req.evidence} />
                      {req.state === "pending" ? (
                        <div className="flex flex-wrap gap-2">
                          <Button size="sm" disabled={busy} onClick={() => void onDecide(req, "approve", "")}>
                            批准建议范围
                          </Button>
                          <Button size="sm" variant="outline" disabled={busy} onClick={() => void onDecide(req, "approve_exact", "")}>
                            仅批准精确值
                          </Button>
                          <Button size="sm" variant="destructive" disabled={busy} onClick={() => void onDecide(req, "reject", "")}>
                            拒绝
                          </Button>
                        </div>
                      ) : null}
                    </section>
                  </TableCell>
                </TableRow>
              ) : null}
            </React.Fragment>
          );
        })}
      </TableBody>
    </Table>
  );
}

export function ScopeExpansionApprovals({
  taskId,
  refreshTick = 0,
  onPendingCount,
}: {
  taskId?: string;
  refreshTick?: number;
  onPendingCount?: (count: number) => void;
}) {
  const [pendingItems, setPendingItems] = React.useState<ScopeExpansionRequest[]>([]);
  const [pendingCount, setPendingCount] = React.useState(0);
  const [rows, setRows] = React.useState<ScopeExpansionRequest[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [stateFilter, setStateFilter] = React.useState<string>("all");
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const requestSeq = React.useRef(0);
  const lock = React.useRef(false);

  React.useEffect(() => {
    setPage(1);
  }, [taskId, stateFilter]);

  const load = React.useCallback(
    async (manual = false) => {
      const seq = ++requestSeq.current;
      if (manual) setRefreshing(true);
      try {
        const [pendingRes, historyRes] = await Promise.all([
          api.scopeExpansions({ taskId, state: "pending", page: 1, pageSize: 50 }),
          api.scopeExpansions({ taskId, state: stateFilter, page, pageSize }),
        ]);
        if (seq !== requestSeq.current) return;
        setPendingItems(pendingRes.items);
        setPendingCount(pendingRes.pending_count ?? pendingRes.total);
        onPendingCount?.(pendingRes.pending_count ?? pendingRes.total);
        setRows(historyRes.items);
        setTotal(historyRes.total);
        setError("");
      } catch (e) {
        if (seq === requestSeq.current) setError((e as Error).message || "加载失败");
      } finally {
        if (seq === requestSeq.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [taskId, stateFilter, page, pageSize, onPendingCount],
  );
  const latestLoad = React.useRef(load);
  latestLoad.current = load;

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => {
      requestSeq.current++;
      clearInterval(timer);
    };
  }, [load]);

  React.useEffect(() => {
    if (refreshTick > 0) void latestLoad.current(true);
  }, [refreshTick]);

  const decide = async (req: ScopeExpansionRequest, decision: "approve" | "approve_exact" | "reject", note: string) => {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    try {
      await api.decideScopeExpansion(req.id, decision, note);
      requestSeq.current++;
      toast.success(
        decision === "reject"
          ? `已拒绝范围扩张申请 #${req.id}`
          : decision === "approve_exact"
            ? `已仅批准精确值：#${req.id}`
            : `已批准建议范围：#${req.id}`,
      );
      await latestLoad.current(true);
    } catch (e) {
      toast.error((e as Error).message || "审批失败");
      await latestLoad.current(true);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  };

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-muted-foreground text-sm">
          范围扩张事件独立于拦截规则/判官与澄清：默认人工批准后生效；开启「范围扩张 AI 审计」后，standard/strict 产生的 pending 会先由模型审计，模型可直接批准/拒绝，证据不足或失败时仍留人工。待审批期间 worker 访问候选目标会被拒绝并提示申请编号。
        </p>
        <Button variant="outline" size="sm" onClick={() => void load(true)} disabled={loading || refreshing}>
          <RefreshCwIcon data-icon="inline-start" className={cn(refreshing && "animate-spin")} />
          刷新范围扩张
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>范围扩张记录加载失败：{error}。请点击刷新重试。</AlertDescription>
        </Alert>
      ) : null}
      {pendingCount > 0 ? (
        <section className="overflow-hidden rounded-xl border">
          <div className="flex flex-wrap items-center gap-2 border-b bg-muted/40 px-4 py-3 font-medium text-sm">
            <ShieldAlertIcon className="size-4" />
            待审批范围扩张（{pendingCount}）
            <span className="text-muted-foreground text-xs">
              同一任务的同一候选值+端口在待审期间合并为一条；批准建议范围、仅批准精确值或拒绝
            </span>
          </div>
          <div className="divide-y">
            {pendingItems.map((req) => (
              <PendingScopeCard key={req.id} req={req} busy={busy} onDecide={decide} />
            ))}
          </div>
        </section>
      ) : null}
      <FieldGroup className="flex-row flex-wrap items-end gap-3" aria-label="范围扩张筛选">
        <Field className="w-full sm:w-44">
          <FieldLabel htmlFor="scope-expansion-state">审批状态</FieldLabel>
          <Select value={stateFilter} onValueChange={(v) => setStateFilter(v)}>
            <SelectTrigger id="scope-expansion-state">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="pending">待审批</SelectItem>
                <SelectItem value="approved">已批准</SelectItem>
                <SelectItem value="rejected">已拒绝</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
        </Field>
        {stateFilter !== "all" ? (
          <Button variant="ghost" size="sm" onClick={() => setStateFilter("all")}>
            清除筛选
          </Button>
        ) : null}
      </FieldGroup>
      <section className="overflow-hidden rounded-xl border">
        <div className="border-b px-4 py-3 font-medium text-sm">
          {stateFilter === "all" ? "全部范围扩张记录" : "筛选结果"}（{total}）
        </div>
        {loading ? (
          <div className="flex flex-col gap-3 p-4">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : null}
        {!loading && !rows.length && !error ? (
          <Empty>
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <ClipboardListIcon />
              </EmptyMedia>
              <EmptyTitle>暂无范围扩张审批记录</EmptyTitle>
              <EmptyDescription>
                当规划者申请超出基线的测试范围时，会在这里生成待审批事件，并附带材料、意图与证据。
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}
        {rows.length ? <HistoryTable rows={rows} busy={busy} onDecide={decide} /> : null}
        {!loading && !error ? (
          <TablePagination
            page={page}
            pageSize={pageSize}
            total={total}
            onPageChange={setPage}
            onPageSizeChange={(next) => {
              setPageSize(next);
              setPage(1);
            }}
            pageSizeOptions={[10, 20, 50]}
          />
        ) : null}
      </section>
    </div>
  );
}