"use client";

// 蜜罐对抗页面（v0.4.48）
// - 对抗策略区：固定标配（只读）+ 全局默认策略 + 运行时隔离沙箱（左）与 egress 出站强制代理（右）
// - 任务硬预算管理（统一入口，每页 10 个）：批量设置预算/模式、冻结/暂停/恢复
// - 最近审计事件（append-only，每页 10 条）
// 不提供目标侧自动重试与不可达熔断；硬预算不再只能进单个任务设置。

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";
import {
  AlertTriangleIcon,
  ClockIcon,
  CpuIcon,
  LockKeyholeIcon,
  PencilIcon,
  RefreshCwIcon,
  SaveIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  WalletIcon,
} from "lucide-react";

import { PagerBar } from "@/components/pager-bar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type {
  HoneypotBudgetConfig,
  HoneypotEvent,
  HoneypotOverview,
  HoneypotPolicy,
  HoneypotTaskRow,
  ProjectWithStats,
} from "@/lib/types";

const PAGE_SIZE = 10;
const EVENT_PAGE_SIZE = 10;

function fmtTokens(n: number): string {
  if (!Number.isFinite(n)) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function fmtWhen(unix?: number): string {
  if (!unix) return "—";
  const d = new Date(unix * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function pctOf(used: number, limit: number): number {
  if (!limit || limit <= 0) return 0;
  return Math.min(100, Math.round((used / limit) * 100));
}

function statusLabel(t: HoneypotTaskRow): string {
  if (t.contained || (t.status === "paused" && !!t.budget_exhausted_reason)) return "已遏制";
  if (t.status === "paused") return "已暂停";
  if (t.status === "running") return "运行中";
  if (t.status === "done") return "已完成";
  if (t.status === "failed") return "失败";
  if (t.status === "timeout") return "超时";
  if (t.status === "queued") return "排队";
  if (t.status === "queued_departure") return "待发车";
  return t.status || "—";
}

function statusBadgeClass(t: HoneypotTaskRow): string {
  if (t.contained || (t.status === "paused" && !!t.budget_exhausted_reason)) return "border-red-300 text-red-600 dark:text-red-400";
  if (t.status === "running") return "border-emerald-300 text-emerald-600 dark:text-emerald-400";
  if (t.status === "paused") return "border-amber-300 text-amber-600 dark:text-amber-400";
  if (t.status === "failed" || t.status === "timeout") return "border-red-300 text-red-600 dark:text-red-400";
  return "text-muted-foreground";
}

function modeLabel(mode: string): string {
  if (mode === "strict") return "严格";
  if (mode === "standard") return "标准";
  if (mode === "off") return "未启用";
  return mode || "未设置";
}

function splitEgressAllowlist(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const token of raw.split(/[\s,;]+/)) {
    const entry = token.trim();
    if (!entry) continue;
    const key = entry.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(entry);
  }
  return out;
}

const EGRESS_ALLOWLIST_PAGE_SIZE = 5;

function EgressAllowlistEditor({
  value,
  onChange,
}: {
  value: string;
  onChange: (next: string) => void;
}) {
  const entries = React.useMemo(() => splitEgressAllowlist(value), [value]);
  const [page, setPage] = React.useState(1);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [draft, setDraft] = React.useState("");
  const [focusIndex, setFocusIndex] = React.useState<number | null>(null);
  const textareaRef = React.useRef<HTMLTextAreaElement>(null);

  const pageCount = Math.max(1, Math.ceil(entries.length / EGRESS_ALLOWLIST_PAGE_SIZE));
  React.useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  const pageRows = entries.slice(
    (page - 1) * EGRESS_ALLOWLIST_PAGE_SIZE,
    page * EGRESS_ALLOWLIST_PAGE_SIZE,
  );

  function openEditor(index?: number) {
    setDraft(entries.join("\n"));
    setFocusIndex(typeof index === "number" ? index : null);
    setSheetOpen(true);
  }

  React.useEffect(() => {
    if (!sheetOpen) return;
    const timer = setTimeout(() => {
      const ta = textareaRef.current;
      if (!ta) return;
      if (focusIndex !== null && focusIndex < entries.length) {
        const lines = ta.value.split("\n");
        let start = 0;
        for (let i = 0; i < focusIndex; i += 1) start += lines[i].length + 1;
        ta.focus();
        ta.setSelectionRange(start, start + lines[focusIndex].length);
      } else {
        ta.focus();
      }
    }, 60);
    return () => clearTimeout(timer);
  }, [sheetOpen, focusIndex, entries]);

  function applyDraft() {
    onChange(splitEgressAllowlist(draft).join("\n"));
    setSheetOpen(false);
  }

  return (
    <>
      <div className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <Label htmlFor="hp-egress-extra" className="text-xs">
            egress 外网白名单（工具/包源与漏洞情报等外部访问）
          </Label>
          <Button type="button" size="sm" variant="outline" className="h-7 text-xs" onClick={() => openEditor()}>
            <PencilIcon className="mr-1 size-3" />
            批量编辑
          </Button>
        </div>
        <div
          id="hp-egress-extra"
          className="overflow-hidden rounded-md border bg-background"
          role="list"
          aria-label="egress 外网白名单"
        >
          {Array.from({ length: EGRESS_ALLOWLIST_PAGE_SIZE }).map((_, slot) => {
            const index = (page - 1) * EGRESS_ALLOWLIST_PAGE_SIZE + slot;
            const entry = pageRows[slot];
            if (!entry) {
              return (
                <div
                  key={`empty-${slot}`}
                  className="text-muted-foreground/40 flex h-9 items-center border-b px-3 text-xs last:border-b-0"
                  aria-hidden="true"
                >
                  —
                </div>
              );
            }
            return (
              <button
                key={`${entry}-${index}`}
                type="button"
                role="listitem"
                onClick={() => openEditor(index)}
                className="hover:bg-muted/50 flex h-9 w-full items-center justify-between gap-2 border-b px-3 text-left font-mono text-xs last:border-b-0"
                title="点击编辑整份白名单"
              >
                <span className="truncate">{entry}</span>
                <span className="text-muted-foreground flex shrink-0 items-center gap-1 text-[10px]">
                  <PencilIcon className="size-3" />
                  编辑
                </span>
              </button>
            );
          })}
        </div>
        <PagerBar
          page={page}
          pageCount={pageCount}
          total={entries.length}
          onPage={setPage}
          unit="条白名单"
        />
        <p className="text-muted-foreground text-[11px] leading-relaxed">
          每页 5 条、一行一条；点击任意行或“批量编辑”在右侧大文本框批量查看和修改。默认包含 GitHub / NVD / CVE / Exploit-DB 及 PyPI、npm、Go、Debian 包源；每项默认只放行 80/443，写 host:port 可指定端口，*.domain 允许子域名。解析会同时用当前环境 DNS 与公网 DNS（默认 223.5.5.5 等），结果记录在任务的「允许请求范围」模块并自动纳入 egress。egress 代理拒绝仅记网络审计（egress_blocked），不计入任务范围越界次数，也不会触发自动暂停。
        </p>
      </div>

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-2xl">
          <SheetHeader className="border-b p-4">
            <SheetTitle>编辑 egress 外网白名单</SheetTitle>
            <SheetDescription>
              一行一条；支持 host、host:port、URL 或 *.domain。点击“应用修改”后，请再点击页面右上角“保存策略”使其生效。
            </SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-2 p-4">
            <div className="text-muted-foreground flex items-center justify-between text-[11px]">
              <span>共 {splitEgressAllowlist(draft).length} 条</span>
              <span>默认放行 80/443 · 支持 *.domain</span>
            </div>
            <textarea
              ref={textareaRef}
              className="h-[58vh] min-h-[320px] w-full flex-1 resize-none rounded-md border bg-background px-3 py-2 font-mono text-xs leading-6 outline-none focus-visible:ring-2 focus-visible:ring-ring"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder={"github.com\npypi.org\nfiles.pythonhosted.org\napi.github.com:443\n*.example.com"}
              spellCheck={false}
            />
          </div>
          <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
            <Button type="button" variant="outline" onClick={() => setSheetOpen(false)}>
              取消
            </Button>
            <Button type="button" onClick={applyDraft}>
              应用修改
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </>
  );
}

function BudgetBar({
  label,
  used,
  limit,
  display,
}: {
  label: string;
  used: number;
  limit: number;
  display?: string;
}) {
  const pct = pctOf(used, limit);
  const warn = pct >= 90;
  return (
    <div className="min-w-[120px] space-y-1">
      <div className="flex items-center justify-between gap-2 text-[11px]">
        <span className="text-muted-foreground">{label}</span>
        <span className={`tabular-nums ${warn ? "font-semibold text-red-600 dark:text-red-400" : ""}`}>
          {display ?? `${fmtTokens(used)} / ${limit > 0 ? fmtTokens(limit) : "不限"}`}
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
        <div
          className={`h-full rounded-full ${warn ? "bg-red-500" : pct >= 70 ? "bg-amber-500" : "bg-emerald-500"}`}
          style={{ width: `${limit > 0 ? pct : 0}%` }}
        />
      </div>
    </div>
  );
}

const SECONDS_PER_MINUTE = 60;
const TOKENS_PER_M = 1_000_000;

function formatScaled(raw: number, scale: number): string {
  if (!raw || raw <= 0) return "";
  return String(Number((raw / scale).toFixed(6)));
}

function scaledOrUndefined(v: string, scale: number): number | undefined {
  const s = v.trim();
  if (s === "") return undefined;
  const n = Number(s);
  if (!Number.isFinite(n) || n < 0) return undefined;
  return Math.round(n * scale);
}

interface BudgetFormState {
  timeout_minutes: string;
  max_total_tokens_m: string;
  mode: "" | "off" | "standard" | "strict";
}

function budgetFormFromEffective(
  b: HoneypotBudgetConfig,
  mode: "" | "off" | "standard" | "strict" = "",
): BudgetFormState {
  return {
    timeout_minutes: formatScaled(b.timeout_seconds || 0, SECONDS_PER_MINUTE),
    max_total_tokens_m: formatScaled(b.max_total_tokens || 0, TOKENS_PER_M),
    mode,
  };
}

// 带单位的数值输入：界面展示分钟/M（百万 Token），后端仍以秒/token 存储。
function ScaledNumberInput({
  id,
  rawValue,
  scale,
  onRawChange,
  placeholder,
  disabled,
}: {
  id: string;
  rawValue: number;
  scale: number;
  onRawChange: (raw: number) => void;
  placeholder?: string;
  disabled?: boolean;
}) {
  const [draft, setDraft] = React.useState(() => formatScaled(rawValue, scale));
  const lastRawRef = React.useRef(rawValue);
  React.useEffect(() => {
    if (rawValue === lastRawRef.current) return;
    lastRawRef.current = rawValue;
    setDraft(formatScaled(rawValue, scale));
  }, [rawValue, scale]);
  return (
    <Input
      id={id}
      inputMode="decimal"
      disabled={disabled}
      placeholder={placeholder}
      value={draft}
      onChange={(e) => {
        const v = e.target.value;
        setDraft(v);
        const raw = v.trim() === "" ? 0 : scaledOrUndefined(v, scale);
        if (raw === undefined) return;
        lastRawRef.current = raw;
        onRawChange(raw);
      }}
    />
  );
}

function BudgetDialog({
  open,
  title,
  description,
  tasks,
  policyDefaults,
  initialMode,
  onOpenChange,
  onDone,
}: {
  open: boolean;
  title: string;
  description: string;
  tasks: HoneypotTaskRow[];
  policyDefaults: HoneypotBudgetConfig;
  initialMode?: "" | "off" | "standard" | "strict";
  onOpenChange: (open: boolean) => void;
  onDone: () => void;
}) {
  const [form, setForm] = React.useState<BudgetFormState>(() => budgetFormFromEffective(policyDefaults, ""));
  const [saving, setSaving] = React.useState(false);
  const [exempting, setExempting] = React.useState(false);
  const allExempt = tasks.length > 0 && tasks.every((t) => !!t.budget_exempt);

  React.useEffect(() => {
    if (!open) return;
    if (tasks.length === 1) {
      setForm(
        budgetFormFromEffective(
          tasks[0].configured.timeout_seconds > 0 ||
            tasks[0].configured.max_total_tokens > 0
            ? tasks[0].configured
            : tasks[0].effective,
          initialMode ?? (tasks[0].honeypot_mode as "" | "off" | "standard" | "strict") ?? "",
        ),
      );
    } else {
      setForm(budgetFormFromEffective(policyDefaults, initialMode ?? ""));
    }
  }, [open, tasks, policyDefaults, initialMode]);

  async function toggleExempt() {
    if (tasks.length === 0) return;
    const next = !allExempt;
    setExempting(true);
    try {
      const r = await api.honeypotBatch({
        task_ids: tasks.map((t) => t.id),
        action: "apply_budget",
        budget_exempt: next,
      });
      toast.success(`${next ? "已豁免" : "已取消豁免"} ${r.count} 个任务的预算`);
      onOpenChange(false);
      onDone();
    } catch (e) {
      toast.error((next ? "豁免预算" : "取消豁免") + "失败：" + (e as Error).message);
    } finally {
      setExempting(false);
    }
  }

  async function submit() {
    const budget: { timeout_seconds?: number; max_total_tokens?: number } = {};
    const timeoutSeconds = scaledOrUndefined(form.timeout_minutes, SECONDS_PER_MINUTE);
    const tokens = scaledOrUndefined(form.max_total_tokens_m, TOKENS_PER_M);
    if (timeoutSeconds !== undefined) budget.timeout_seconds = timeoutSeconds;
    if (tokens !== undefined) budget.max_total_tokens = tokens;
    const body: Parameters<typeof api.honeypotBatch>[0] = {
      task_ids: tasks.map((t) => t.id),
      action: "apply_budget",
    };
    if (Object.keys(budget).length > 0) body.budget = budget;
    if (form.mode) body.honeypot_mode = form.mode;
    if (Object.keys(budget).length === 0 && !body.honeypot_mode) {
      toast.error("请至少填写一个预算字段或选择模式");
      return;
    }
    setSaving(true);
    try {
      const r = await api.honeypotBatch(body);
      toast.success(`已更新 ${r.count} 个任务的预算/模式`);
      onOpenChange(false);
      onDone();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-1">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>蜜罐模式</Label>
              <NativeSelect
                value={form.mode}
                onChange={(e) => setForm((f) => ({ ...f, mode: e.target.value as BudgetFormState["mode"] }))}
              >
                <NativeSelectOption value="">保持原值不变</NativeSelectOption>
                <NativeSelectOption value="standard">标准</NativeSelectOption>
                <NativeSelectOption value="strict">严格</NativeSelectOption>
                <NativeSelectOption value="off">未启用（仅保留预算值）</NativeSelectOption>
              </NativeSelect>
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="hp-timeout">总任务时间 / 墙钟硬上限（分钟）</Label>
              <Input
                id="hp-timeout"
                inputMode="decimal"
                value={form.timeout_minutes}
                onChange={(e) => setForm((f) => ({ ...f, timeout_minutes: e.target.value }))}
                placeholder="60"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="hp-tokens">总 Token 上限（M，百万 Token）</Label>
              <Input
                id="hp-tokens"
                inputMode="decimal"
                value={form.max_total_tokens_m}
                onChange={(e) => setForm((f) => ({ ...f, max_total_tokens_m: e.target.value }))}
                placeholder="10"
              />
              <p className="text-muted-foreground text-[11px]">复用任务总计口径：输入 + 输出；输入已包含缓存读取/写入，不重复叠加。单位 M（百万 Token）。</p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setForm((f) => ({ ...budgetFormFromEffective(policyDefaults), mode: f.mode }))}
            >
              按策略默认值填充
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={toggleExempt}
              disabled={saving || exempting || tasks.length === 0}
            >
              {exempting ? "处理中…" : allExempt ? "取消预算豁免" : "豁免预算"}
            </Button>
          </div>
          <p className="text-muted-foreground text-xs">
            留空的字段保持原值。保存会清除这些任务的“预算耗尽”原因，但不会自动恢复已暂停任务；需要继续时在任务列表点“恢复”。
            “豁免预算”立即生效：豁免后该任务不再受总 Token / 墙钟硬预算自动暂停约束，可随时取消豁免。
          </p>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={saving || exempting}>
            取消
          </Button>
          <Button type="button" onClick={submit} disabled={saving || exempting}>
            {saving ? "保存中…" : "应用到选中任务"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function HoneypotPage() {
  const [overview, setOverview] = React.useState<HoneypotOverview | null>(null);
  const [policy, setPolicy] = React.useState<HoneypotPolicy | null>(null);
  const [projects, setProjects] = React.useState<ProjectWithStats[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [savingPolicy, setSavingPolicy] = React.useState(false);
  const [refreshTick, setRefreshTick] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [eventPage, setEventPage] = React.useState(1);
  const [events, setEvents] = React.useState<HoneypotEvent[]>([]);
  const [eventsTotal, setEventsTotal] = React.useState(0);
  const [projectFilter, setProjectFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [queryInput, setQueryInput] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [onlyExhausted, setOnlyExhausted] = React.useState(false);
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [budgetDialog, setBudgetDialog] = React.useState<{
    open: boolean;
    tasks: HoneypotTaskRow[];
    initialMode?: "" | "off" | "standard" | "strict";
  }>({ open: false, tasks: [] });
  const [busyAction, setBusyAction] = React.useState<string | null>(null);

  const refresh = React.useCallback(() => setRefreshTick((n) => n + 1), []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [ov, pr, ev] = await Promise.all([
        api.honeypotOverview({
          project_id: projectFilter ? Number(projectFilter) : undefined,
          status: statusFilter,
          q: query,
          exhausted: onlyExhausted,
          limit: PAGE_SIZE,
          offset: (page - 1) * PAGE_SIZE,
        }),
        projects.length ? Promise.resolve({ projects }) : api.projects().then((r) => r),
        api.honeypotEvents({ limit: EVENT_PAGE_SIZE, offset: (eventPage - 1) * EVENT_PAGE_SIZE }),
      ]);
      setOverview(ov);
      setEvents(ev.events ?? []);
      setEventsTotal(ev.total ?? 0);
      setPolicy((prev) => prev ?? ov.policy);
      if (!projects.length) setProjects(pr.projects ?? []);
    } catch (e) {
      toast.error("加载蜜罐对抗数据失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [projectFilter, statusFilter, query, onlyExhausted, page, projects, eventPage]);

  React.useEffect(() => {
    void load();
  }, [load, refreshTick]);

  React.useEffect(() => {
    const t = setTimeout(() => {
      setPage(1);
      setQuery(queryInput.trim());
    }, 350);
    return () => clearTimeout(t);
  }, [queryInput]);

  const tasks = overview?.tasks ?? [];
  const total = overview?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const eventsPageCount = Math.max(1, Math.ceil(eventsTotal / EVENT_PAGE_SIZE));
  React.useEffect(() => {
    if (eventPage > eventsPageCount) setEventPage(eventsPageCount);
  }, [eventPage, eventsPageCount]);
  const selectedVisible = tasks.filter((t) => selected.has(t.id));

  function toggleSelected(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAllVisible() {
    setSelected((prev) => {
      const next = new Set(prev);
      const allSelected = tasks.length > 0 && tasks.every((t) => next.has(t.id));
      for (const t of tasks) {
        if (allSelected) next.delete(t.id);
        else next.add(t.id);
      }
      return next;
    });
  }

  async function runBatch(
    action: "freeze" | "resume" | "unfreeze" | "pause",
    ids?: string[],
  ) {
    const targetIds = ids ?? Array.from(selected);
    if (targetIds.length === 0) {
      toast.error("请先勾选任务");
      return;
    }
    setBusyAction(action);
    try {
      const r = await api.honeypotBatch({ task_ids: targetIds, action });
      toast.success(`已${action === "freeze" ? "冻结/暂停" : action === "unfreeze" ? "解除耗尽原因并恢复" : action === "resume" ? "恢复" : "暂停"} ${r.count} 个任务`);
      refresh();
    } catch (e) {
      toast.error("批量操作失败：" + (e as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  async function pauseOne(t: HoneypotTaskRow) {
    await runBatch(t.status === "paused" ? "resume" : "pause", [t.id]);
  }

  const [exemptBusyId, setExemptBusyId] = React.useState<string | null>(null);
  async function toggleOneExempt(t: HoneypotTaskRow) {
    setExemptBusyId(t.id);
    try {
      await api.honeypotTaskBudget(t.id, { budget_exempt: !t.budget_exempt });
      toast.success(`${t.budget_exempt ? "已取消豁免" : "已豁免"}任务 #${t.id} 的预算`);
      refresh();
    } catch (e) {
      toast.error((t.budget_exempt ? "取消豁免" : "豁免预算") + "失败：" + (e as Error).message);
    } finally {
      setExemptBusyId(null);
    }
  }

  function updatePolicy(patch: Partial<HoneypotPolicy>) {
    setPolicy((prev) => (prev ? { ...prev, ...patch } : prev));
  }

  function updateBudget(patch: Partial<HoneypotBudgetConfig>) {
    setPolicy((prev) => (prev ? { ...prev, budget: { ...prev.budget, ...patch } } : prev));
  }

  async function savePolicy() {
    if (!policy) return;
    setSavingPolicy(true);
    try {
      const saved = await api.honeypotSavePolicy(policy);
      setPolicy(saved);
      toast.success("蜜罐对抗策略已保存");
      refresh();
    } catch (e) {
      toast.error("保存策略失败：" + (e as Error).message);
    } finally {
      setSavingPolicy(false);
    }
  }

  const summary = overview?.summary;

  return (
    <div className="space-y-5 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <ShieldCheckIcon className="size-5 text-emerald-600" />
            蜜罐对抗
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">
            基础防护是固定标配（不可关闭）；策略与任务级硬预算在本页统一设置和批量管理。任务详情页仅保留轻量覆盖入口。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
            <RefreshCwIcon className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
            刷新
          </Button>
          <Button size="sm" onClick={savePolicy} disabled={!policy || savingPolicy}>
            <SaveIcon className="mr-1.5 size-3.5" />
            {savingPolicy ? "保存中…" : "保存策略"}
          </Button>
        </div>
      </div>

      {/* 总开关（最高优先级）：关闭后所有蜜罐对抗运行时能力停用 */}
      {policy && (
        <Card className={policy.enabled ? "border-emerald-500/60" : "border-amber-500/70 bg-amber-50/40 dark:bg-amber-950/10"}>
          <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div className="min-w-0">
              <div className="text-sm font-medium">
                蜜罐对抗总开关：{policy.enabled ? "已开启" : "已关闭（当前命令层蜜罐对抗不启用）"}
              </div>
              <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
                只控制命令层蜜罐对抗（honeyguard）与硬预算暂停；r37 起运行时沙箱、egress 出站强制代理与任务/项目沙箱开关各自独立，不随本总开关关闭（关闭蜜罐也可以单独开沙箱）。修改后请点右上角“保存策略”。
              </p>
            </div>
            <Switch
              checked={policy.enabled}
              onCheckedChange={(v) => updatePolicy({ enabled: v })}
              aria-label="蜜罐对抗总开关"
            />
          </CardContent>
        </Card>
      )}

      {/* 顶部概览 */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>当前过滤任务数</CardDescription>
            <CardTitle className="text-2xl tabular-nums">{summary?.tasks_total ?? 0}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>运行中</CardDescription>
            <CardTitle className="text-2xl tabular-nums text-emerald-600">{summary?.running ?? 0}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>已暂停</CardDescription>
            <CardTitle className="text-2xl tabular-nums text-amber-600">{summary?.paused ?? 0}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>已遏制（硬预算耗尽）</CardDescription>
            <CardTitle className="text-2xl tabular-nums text-red-600">{summary?.budget_exhausted ?? 0}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>总 Token（输入+输出）</CardDescription>
            <CardTitle className="text-2xl tabular-nums">{fmtTokens(summary?.total_tokens ?? 0)}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>目标请求（近似）</CardDescription>
            <CardTitle className="text-2xl tabular-nums">{summary?.target_requests ?? 0}</CardTitle>
          </CardHeader>
        </Card>
      </div>

{/* 对抗策略：基础标配 + 全局默认 + 范围/沙箱生命周期 + 沙箱无遗漏清单 */}
      {policy && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SlidersHorizontalIcon className="size-4" />
              对抗策略
            </CardTitle>
            <CardDescription>
              固定标配只读不可关闭；全局默认策略按“任务 &gt; 项目 &gt; 全局”继承。运行时隔离沙箱与 egress 出站强制代理共同构成执行与网络边界（网络层按真实连接目标校验白名单并记审计）。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            {/* 固定基础防护 */}
            <section className="rounded-lg border bg-muted/20 p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h3 className="flex items-center gap-1.5 text-sm font-medium">
                  <LockKeyholeIcon className="size-4" />
                  基础防护（固定标配，只读不可关闭）
                </h3>
                <Badge variant="secondary" className="text-[10px]">{overview?.baseline?.length ?? 0} 项标配 · 只读</Badge>
              </div>
              <div className="grid gap-2.5 md:grid-cols-2 xl:grid-cols-3">
                {(overview?.baseline ?? []).map((b) => (
                  <div key={b.key} className="rounded-md border bg-background p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium">{b.title}</span>
                      <Badge variant="outline" className="text-[10px]">{b.enabled ? "生效中" : "未启用"}</Badge>
                    </div>
                    <p className="text-muted-foreground mt-1.5 text-xs leading-relaxed">{b.detail}</p>
                  </div>
                ))}
              </div>
            </section>

            {/* 墙钟策略（总任务时间） */}
            <section className="rounded-lg border p-4">
              <div className="mb-4">
                <h3 className="flex items-center gap-1.5 text-sm font-medium">
                  <ClockIcon className="size-4" />
                  墙钟策略
                </h3>
                <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
                  控制蜜罐任务的总任务时间（墙钟硬上限）是否生效；关闭时蜜罐任务不自动写入、也不执行墙钟超时，普通任务自身的 timeout_seconds 不受影响。修改后点右上角“保存策略”。
                </p>
              </div>
              <div className="flex flex-col gap-3 rounded-md border p-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center justify-between gap-3 sm:justify-start">
                  <div>
                    <Label>墙钟硬上限开关</Label>
                    <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
                      开启时按任务墙钟或全局默认上限执行超时收尾；关闭后保留上限数值但不生效
                    </p>
                  </div>
                  <Switch
                    aria-label="墙钟硬上限开关"
                    checked={policy.wall_clock_enabled}
                    onCheckedChange={(v) => updatePolicy({ wall_clock_enabled: v })}
                  />
                </div>
                <div className="space-y-1.5 sm:w-44 sm:shrink-0">
                  <Label htmlFor="pol-timeout">墙钟上限（分钟）</Label>
                  <ScaledNumberInput
                    id="pol-timeout"
                    disabled={!policy.wall_clock_enabled}
                    rawValue={policy.budget.timeout_seconds}
                    scale={SECONDS_PER_MINUTE}
                    placeholder="60"
                    onRawChange={(raw) => updateBudget({ timeout_seconds: raw })}
                  />
                </div>
              </div>
            </section>

            {/* 全局默认策略（总 Token） */}
            <section className="rounded-lg border p-4">
              <div className="mb-4">
                <h3 className="flex items-center gap-1.5 text-sm font-medium">
                  <SlidersHorizontalIcon className="size-4" />
                  全局默认策略
                </h3>
                <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
                  默认硬预算只限制总任务时间和总 Token 数；意图数、目标请求数、无进展时间属于正常任务活动，不做限制。总任务时间在上方「墙钟策略」中控制；任务级填写了值就覆盖这里，留空（0）跟随全局默认。修改后点右上角“保存策略”。
                </p>
              </div>
              <div className="max-w-md space-y-1.5">
                <h4 className="mb-2 flex items-center gap-1.5 text-sm font-medium">
                  <WalletIcon className="size-4" />
                  默认硬预算（任务未设置时生效）
                </h4>
                <Label htmlFor="pol-tokens">总 Token 上限（M，百万 Token）</Label>
                <ScaledNumberInput
                  id="pol-tokens"
                  rawValue={policy.budget.max_total_tokens}
                  scale={TOKENS_PER_M}
                  placeholder="10"
                  onRawChange={(raw) => updateBudget({ max_total_tokens: raw })}
                />
                <p className="text-muted-foreground text-[11px] leading-relaxed">
                  复用任务总计口径：输入 + 输出；输入已包含缓存读取/写入，不重复叠加。单位 M（百万 Token），0 表示不限。
                </p>
              </div>
            </section>

            {/* 范围审批策略（r37） */}
            <section className="rounded-lg border p-4">
              <div className="mb-3">
                <h3 className="flex items-center gap-1.5 text-sm font-medium">
                  <ShieldCheckIcon className="size-4" />
                  范围扩张审批策略（系统全局默认；off 严格 / covered 基线内自动 / all 合法申请自动）
                </h3>
                <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
                  此处是任务与项目都未单独设置时的系统全局默认策略；项目表单和任务详情（蜜罐对抗页）可分别设置项目级/任务级覆盖，优先级：任务 &gt; 项目 &gt; 全局。
                  基线 = 任务创建时输入和人工声明的范围：域名按同 root domain（eTLD+1，例如声明 a.example.com 则 *.example.com 都算基线内）；IP/CIDR 只按已显式声明的网段（单个 IP 即 /32，不会自动扩同 C 段 /24）。合法申请 = 通过防火墙校验的申请：完整域名/URL、拒绝裸公共后缀与公共基础设施域名、IPv4 不小于 /16、IPv6 不小于 /32；命中阅读者外部资产清单（foreign_hosts）的申请始终人工审批。pending 不进入 egress 白名单与覆盖度分母；自动或人工批准后目标资产会写入任务「测试资产」，并立即进入范围。
                </p>
              </div>
              <div className="max-w-xl space-y-1.5">
                <Label htmlFor="pol-scope-auto-approve">系统全局默认策略（任务/项目未覆盖时生效）</Label>
                <NativeSelect
                  id="pol-scope-auto-approve"
                  value={policy.scope.auto_approve || "all"}
                  onChange={(e) =>
                    updatePolicy({ scope: { ...policy.scope, auto_approve: e.target.value } })
                  }
                >
                  <NativeSelectOption value="off">off（严格）：只放行输入目标和人工批准的范围；不自动扩，也不自动审批</NativeSelectOption>
                  <NativeSelectOption value="covered">covered（基线内自动）：同根域/已声明网段内自动扩，超基线待人工审批</NativeSelectOption>
                  <NativeSelectOption value="all">all（全部合法申请自动）：合法申请直接批准，无需人工审批（默认）</NativeSelectOption>
                </NativeSelect>
                <p className="text-muted-foreground text-[11px] leading-relaxed">
                  off：worker 不再按同根域/网段自动登记资产，planner 的 add_task_scope 一律 pending 人工审批；URL 目标只放行该 URL 的 host 和端口（例如 https://a.example.com:8443 只允许 a.example.com:8443），其他端口和其他主机都不在范围。covered：worker 和 planner 落在基线内的范围自动批准，超出基线进入 pending。all：在 covered 基础上，所有合法超基线申请也自动批准。公共基础设施域名、裸公共后缀、过宽网段（IPv4 &lt; /16、IPv6 &lt; /32）在超基线扩张时始终拒绝。修改后点右上角“保存策略”。
                </p>
              </div>
            </section>

            {/* 运行时隔离沙箱（左） + egress 出站强制代理（右） */}
            <div className="grid items-stretch gap-4 xl:grid-cols-2">
              <section className="flex flex-col rounded-lg border p-4">
                <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 text-sm font-medium">
                    <CpuIcon className="size-4" />
                    运行时隔离沙箱（可调生命周期）
                  </h3>
                  <Badge
                    variant={overview?.sandbox_runtime?.available ? "default" : "destructive"}
                    className="text-[10px]"
                    title={overview?.sandbox_runtime?.detail}
                  >
                    {overview?.sandbox_runtime?.available ? "bubblewrap 已就绪" : "运行时不可用"}
                  </Badge>
                </div>
                <p className="text-muted-foreground mb-3 text-xs leading-relaxed">
                  只有一种沙箱：运行时隔离沙箱。任务/意图在 bubblewrap 中执行——只读根文件系统、独立 PID/挂载/UTS/IPC 命名空间、仅沙箱工作目录可写；落盘都在沙箱里，销毁前快照归档到宿主审计区（带 SHA-256 清单）。
                </p>
                {!overview?.sandbox_runtime?.available && overview?.sandbox_runtime?.detail && (
                  <p className="mb-3 rounded-md border border-red-300 bg-red-50 px-2.5 py-2 text-[11px] leading-relaxed text-red-700 dark:border-red-800 dark:bg-red-950/30 dark:text-red-300">
                    不可用原因：{overview.sandbox_runtime.detail}
                  </p>
                )}
                <div className="flex flex-1 flex-col space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <Label>启用运行时隔离（蜜罐任务）</Label>
                      <p className="text-muted-foreground text-[11px]">启用后缺少 bwrap 会 fail-closed 拒绝执行，不回退宿主直跑</p>
                    </div>
                    <Switch
                      checked={policy.sandbox.runtime_enabled !== false}
                      onCheckedChange={(v) =>
                        updatePolicy({ sandbox: { ...policy.sandbox, runtime_enabled: v } })
                      }
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-1">
                      <Label>生命周期粒度</Label>
                      <NativeSelect
                        value={policy.sandbox.granularity || "intent"}
                        onChange={(e) =>
                          updatePolicy({ sandbox: { ...policy.sandbox, granularity: e.target.value } })
                        }
                      >
                        <NativeSelectOption value="intent">按意图（推荐：意图结束即快照销毁）</NativeSelectOption>
                        <NativeSelectOption value="task">按任务（保留到任务终态统一销毁）</NativeSelectOption>
                      </NativeSelect>
                    </div>
                    <div className="space-y-1">
                      <Label>销毁前保留（分钟）</Label>
                      <Input
                        inputMode="numeric"
                        value={policy.sandbox.retention_minutes}
                        onChange={(e) =>
                          updatePolicy({
                            sandbox: { ...policy.sandbox, retention_minutes: Number(e.target.value) || 0 },
                          })
                        }
                      />
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <Label>任务终态后销毁沙箱</Label>
                      <p className="text-muted-foreground text-[11px]">先快照归档再删除；审计不随沙箱销毁</p>
                    </div>
                    <Switch
                      checked={policy.sandbox.destroy_on_terminal}
                      onCheckedChange={(v) =>
                        updatePolicy({ sandbox: { ...policy.sandbox, destroy_on_terminal: v } })
                      }
                    />
                  </div>
                  <div className="rounded-md bg-muted/40 px-2.5 py-2 text-[11px] leading-relaxed text-muted-foreground">
                    每个意图都会启动独立 bwrap 和独立工作目录（tasks/&lt;任务&gt;/i&lt;意图&gt;），<strong>不做跨任务或跨意图的工作区复用</strong>。按任务粒度只是把工作区保留到任务终态再统一快照销毁，并不节省 bwrap 启动开销，反而延长恶意文件驻留时间；防蜜罐建议默认「按意图」。
                  </div>
                  <p className="text-muted-foreground text-[11px] leading-relaxed">
                    性能说明：bwrap 启动与销毁为毫秒级；默认按意图分配，每个意图结束即快照销毁、不复用工作区；按任务粒度仅用于确需跨意图保留工作区的场景，会延长文件驻留时间，防蜜罐场景不建议。
                  </p>
                </div>
              </section>

              <section className="flex flex-col rounded-lg border p-4">
                <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 text-sm font-medium">
                    <ShieldCheckIcon className="size-4" />
                    出站强制代理（egress 白名单，fail-closed）
                  </h3>
                  <Switch
                    checked={policy.sandbox.network_egress_allowlist}
                    onCheckedChange={(v) =>
                      updatePolicy({
                        sandbox: { ...policy.sandbox, network_egress_allowlist: v },
                      })
                    }
                  />
                </div>
                <p className="text-muted-foreground mb-3 text-xs leading-relaxed">
                  沙箱使用独立空网络命名空间，仅 loopback 桥接到宿主 egress 代理；代理按任务已批准范围 + 双 DNS 解析 IP / 外网工具白名单校验真实连接目标 host:port 并精确计数。越界连接由网络层直接 403 并记 egress_blocked 审计，是任务网络的唯一出口边界。
                </p>
                <div className="flex flex-1 flex-col space-y-2.5">
                  <EgressAllowlistEditor
                    value={policy.network_egress_extra_allowlist ?? ""}
                    onChange={(next) => updatePolicy({ network_egress_extra_allowlist: next })}
                  />
                  <p className="text-muted-foreground text-[11px] leading-relaxed">
                    外网白名单只影响宿主侧 egress 代理放行判定（精确到 host / host:port），不会扩大任务目标资产 allowlist；未列出的目标连接一律拒绝。
                  </p>
                </div>
              </section>
            </div>

            <p className="text-muted-foreground text-xs">
              说明：目标返回 429/503/504 不做自动重试，只做请求计数与范围/预算控制；不可达目标由任务正常判定结束，不设置熔断重试。
            </p>
          </CardContent>
        </Card>
      )}

      {/* 任务级硬预算总览与批量管理 */}
      <Card>
        <CardHeader className="gap-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <CardTitle className="text-base">任务硬预算管理（统一入口）</CardTitle>
              <CardDescription>
                所有任务的硬预算都在这里集中查看、单条调整或批量设置（每页 10 个）；支持批量冻结/暂停、恢复、解除耗尽原因。
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => setBudgetDialog({ open: true, tasks: selectedVisible })}
                disabled={selectedVisible.length === 0}
              >
                批量设置预算（{selectedVisible.length}）
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => runBatch("freeze")}
                disabled={selectedVisible.length === 0 || busyAction !== null}
              >
                冻结/暂停
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => runBatch("unfreeze")}
                disabled={selectedVisible.length === 0 || busyAction !== null}
              >
                解除耗尽并恢复
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => runBatch("resume")}
                disabled={selectedVisible.length === 0 || busyAction !== null}
              >
                仅恢复
              </Button>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              className="w-36"
              value={statusFilter}
              onChange={(e) => {
                setPage(1);
                setStatusFilter(e.target.value);
              }}
              aria-label="状态筛选"
            >
              <NativeSelectOption value="all">全部状态</NativeSelectOption>
              <NativeSelectOption value="running">运行中</NativeSelectOption>
              <NativeSelectOption value="contained">已遏制</NativeSelectOption>
              <NativeSelectOption value="paused">已暂停</NativeSelectOption>
              <NativeSelectOption value="done">已完成</NativeSelectOption>
              <NativeSelectOption value="failed">失败</NativeSelectOption>
            </NativeSelect>
            <NativeSelect
              className="w-44"
              value={projectFilter}
              onChange={(e) => {
                setPage(1);
                setProjectFilter(e.target.value);
              }}
              aria-label="项目筛选"
            >
              <NativeSelectOption value="">全部项目</NativeSelectOption>
              {projects.map((p) => (
                <NativeSelectOption key={p.id} value={String(p.id)}>
                  #{p.id} {p.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Input
              className="h-9 w-56"
              placeholder="搜索任务 / #任务ID（如 #90）/ 预算原因…"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
            />
            <label className="flex items-center gap-1.5 text-xs">
              <Checkbox
                checked={onlyExhausted}
                onCheckedChange={(v) => {
                  setPage(1);
                  setOnlyExhausted(!!v);
                }}
              />
              只看硬预算耗尽
            </label>
            <span className="text-muted-foreground ml-auto text-xs">
              共 {total} 个任务 · 当前页已选 {selectedVisible.length} 个
              {selected.size > selectedVisible.length ? `（跨页已选 ${selected.size}）` : ""}
            </span>
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8">
                    <Checkbox
                      checked={tasks.length > 0 && tasks.every((t) => selected.has(t.id))}
                      onCheckedChange={toggleAllVisible}
                      aria-label="全选当前页"
                    />
                  </TableHead>
                  <TableHead>任务 / 项目</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>模式 / 范围</TableHead>
                  <TableHead>总任务时间 / 意图</TableHead>
                  <TableHead>总 Token（输入+输出）</TableHead>
                  <TableHead>请求 / 最近活动</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tasks.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={8} className="text-muted-foreground py-8 text-center text-sm">
                      {loading ? "加载中…" : "没有符合条件的任务"}
                    </TableCell>
                  </TableRow>
                ) : (
                  tasks.map((t) => {
                    const contained = !!t.contained || (t.status === "paused" && !!t.budget_exhausted_reason);
                    return (
                      <TableRow key={t.id} className={t.budget_exhausted_reason || contained ? "bg-red-50/40 dark:bg-red-950/10" : ""}>
                        <TableCell>
                          <Checkbox
                            checked={selected.has(t.id)}
                            onCheckedChange={() => toggleSelected(t.id)}
                            aria-label={`选择任务 ${t.id}`}
                          />
                        </TableCell>
                        <TableCell className="max-w-[280px]">
                          <div className="flex items-center gap-1.5">
                            <span className="text-muted-foreground text-xs tabular-nums">#{t.id}</span>
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                              className="truncate text-sm font-medium hover:underline"
                              title={t.name || t.description}
                            >
                              {t.name || t.description || "未命名任务"}
                            </Link>
                          </div>
                          <div className="text-muted-foreground mt-0.5 text-[11px]">
                            {t.project_id ? `#${t.project_id} ${t.project_name || "项目"}` : "未分组"}
                          </div>
                          {t.budget_exhausted_reason && (
                            <div className="mt-1 flex items-start gap-1 text-[11px] text-red-600 dark:text-red-400">
                              <AlertTriangleIcon className="mt-0.5 size-3 shrink-0" />
                              <span>{t.budget_exhausted_reason}</span>
                            </div>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col items-start gap-1">
                            <Badge variant="outline" className={`text-[11px] ${statusBadgeClass(t)}`}>
                              {statusLabel(t)}
                            </Badge>
                            {t.paused && t.status !== "paused" && (
                              <span className="text-[10px] text-amber-600">paused=true</span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col items-start gap-1">
                            <span className="text-xs">{modeLabel(t.honeypot_mode)}</span>
                            {t.budget_exempt && (
                              <Badge variant="outline" className="border-sky-300 text-[10px] text-sky-600 dark:text-sky-400">
                                预算豁免
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="space-y-1.5 text-[11px]">
                            <div>
                              墙钟上限：{t.budget_exempt ? "不限（预算豁免）" : t.effective.timeout_seconds > 0 ? `${Math.round(t.effective.timeout_seconds / 60)} 分钟` : "不限"}
                            </div>
                            <div className="text-muted-foreground">意图数：{t.usage.intents} 个</div>
                          </div>
                        </TableCell>
                        <TableCell>
                          <BudgetBar
                            label="总 Token（输入+输出）"
                            used={t.usage.total_tokens}
                            limit={t.budget_exempt ? 0 : t.effective.max_total_tokens}
                            display={`${fmtTokens(t.usage.total_tokens)}/${t.budget_exempt ? "不限（预算豁免）" : t.effective.max_total_tokens > 0 ? fmtTokens(t.effective.max_total_tokens) : "不限"}`}
                          />
                          <div className="text-muted-foreground mt-1 text-[10px]">
                            输入 {fmtTokens(t.usage.input_tokens)}（含缓存 {fmtTokens(t.usage.cache_read_tokens)}）+ 输出 {fmtTokens(t.usage.output_tokens)}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="text-xs">外联/HTTP 工具调用：{t.usage.target_requests} 次</div>
                          <div className="text-muted-foreground mt-1 text-[10px]">
                            最近活动：{fmtWhen(t.usage.last_activity_unix)} · 发现 {t.usage.findings}
                          </div>
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1.5">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => void toggleOneExempt(t)}
                              disabled={exemptBusyId === t.id || busyAction !== null}
                            >
                              {exemptBusyId === t.id ? "处理中…" : t.budget_exempt ? "取消豁免" : "豁免"}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() =>
                                setBudgetDialog({
                                  open: true,
                                  tasks: [t],
                                  initialMode: (t.honeypot_mode as "" | "off" | "standard" | "strict") || "",
                                })
                              }
                            >
                              设置预算
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => pauseOne(t)}
                              disabled={busyAction !== null}
                            >
                              {t.status === "paused" ? "恢复" : "暂停"}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </div>
          <PagerBar
            page={page}
            pageCount={pageCount}
            total={total}
            onPage={(p) => {
              setPage(p);
              setSelected(new Set());
            }}
            disabled={loading}
            unit="个任务"
          />
        </CardContent>
      </Card>

      {/* 审计事件 */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">最近审计事件（append-only）</CardTitle>
          <CardDescription>策略变更、批量预算操作、硬预算拦截与自动暂停都会留痕；销毁沙盒不销毁审计。每页 10 条。</CardDescription>
        </CardHeader>
        <CardContent>
          {events.length === 0 ? (
            <p className="text-muted-foreground text-sm">暂无事件</p>
          ) : (
            <div className="space-y-2">
              {events.map((ev) => (
                <div key={ev.id} className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-xs">
                  <Badge variant="outline" className="text-[10px]">{ev.kind}</Badge>
                  {ev.task_id && <span className="text-muted-foreground tabular-nums">#{ev.task_id}</span>}
                  <span className="flex-1">{ev.message}</span>
                  <span className="text-muted-foreground tabular-nums">
                    {new Date(ev.created_at).toLocaleString("zh-CN")}
                  </span>
                </div>
              ))}
            </div>
          )}
          <PagerBar
            page={eventPage}
            pageCount={eventsPageCount}
            total={eventsTotal}
            onPage={setEventPage}
            disabled={loading}
            unit="条事件"
          />
        </CardContent>
      </Card>

      {policy && (
        <BudgetDialog
          open={budgetDialog.open}
          title={
            budgetDialog.tasks.length > 1
              ? `批量设置硬预算（${budgetDialog.tasks.length} 个任务）`
              : `设置任务 #${budgetDialog.tasks[0]?.id ?? ""} 的硬预算`
          }
          description="任务级硬预算覆盖全局默认值；批量设置会保持未填写字段原值，并清除预算耗尽原因（不自动恢复任务）。"
          tasks={budgetDialog.tasks}
          policyDefaults={policy.budget}
          initialMode={budgetDialog.initialMode}
          onOpenChange={(open) => setBudgetDialog((prev) => ({ ...prev, open }))}
          onDone={() => {
            refresh();
          }}
        />
      )}
    </div>
  );
}