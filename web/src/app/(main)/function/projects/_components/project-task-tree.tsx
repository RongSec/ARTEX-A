"use client";

// 项目 + 任务树（V12-MERGE）：一个页面按「项目 → 任务」两级展示，替代原来的
// 项目列表 + 任务列表两个入口。
//
// 设计口径：
//   - 项目行 = 原来的项目列表元素（名称/状态/任务数/排队/漏洞分档/并发/负责人/操作）；
//   - 任务行 = 原任务列表的核心元素（名称或目的/状态/目标进度/漏洞/队列/最近活动/操作）；
//   - 顶部同时给「新建项目」「新建任务」，两边共用创建表单的四段口径；
//   - 未归属任务（project_id 为空）单独一组「未分组」兜底，不丢任务。

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  ChevronsDownIcon,
  ChevronsUpIcon,
  FolderKanbanIcon,
  FileTextIcon,
  InboxIcon,
  MoreHorizontalIcon,
  CheckIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  ArchiveIcon,
  ArchiveRestoreIcon,
  PauseIcon,
  PlayIcon,
  ExternalLinkIcon,
  ListOrderedIcon,
  Zap as ZapIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DeleteOptionFields, emptyDeleteOptions } from "@/components/delete-option-fields";
import { DeleteTaskDialog } from "@/app/(main)/function/tasks/page";
import { ConcurrencySettingsDialog } from "@/components/concurrency-settings-dialog";
import { PriorityQueueDialog } from "@/components/priority-queue-dialog";
import { api } from "@/lib/api";
import { deriveProjectState, projectStateOrder } from "@/lib/project-status";
import { departProjectTasks } from "@/lib/project-depart";
import { compareTasksByLifecycle, isTaskContained } from "@/lib/task-order";
import type { DeleteTaskOptions, ProjectWithStats, Task, TaskStatus } from "@/lib/types";

// 每组任务一页显示多少行——可由用户在页面顶部切换，默认 20（记住选择）。
// 1000+ 任务的项目展开后页面长度可控，不再一路滑不到底。
const TASK_PAGE_SIZE_OPTIONS = [20, 50, 100, 200] as const;
const TASK_PAGE_SIZE_DEFAULT = 20;
const TASK_PAGE_SIZE_KEY = "artex.taskTree.pageSize";

function pagedTasks(list: Task[], page: number, size: number): Task[] {
  if (list.length <= size) return list;
  const start = page * size;
  return list.slice(start, start + size);
}

const STATUS_LABEL: Record<string, string> = {
  pending: "待启动",
  running: "运行中",
  contained: "已遏制",
  paused: "已暂停",
  done: "已完成",
  failed: "失败",
  timeout: "超时",
  queued: "排队",
  queued_departure: "待发车",
};

function statusText(t: Task): string {
  if (isTaskContained(t)) return "已遏制";
  // 待发车：从未跑过（first_run_at=0）且被置停 —— 与「跑过再暂停」区分开。
  if (t.status === "queued_departure") return "待发车";
  // 终态优先于残留 paused 标记：任务可能在暂停期间到墙钟截止线而被收尾，状态就是超时/完成/失败。
  if (t.status === "done" || t.status === "failed" || t.status === "timeout") {
    return STATUS_LABEL[t.status] ?? t.status;
  }
  if (t.queued) return "排队";
  if (t.paused) return "已暂停";
  return STATUS_LABEL[t.status] ?? t.status;
}

// 共享派生逻辑见 lib/project-status.ts：手动暂停全部任务后不能继续显示「进行中」。
// projects.status 只表达显式生命周期（active/paused/archived），不自动回写。
function projectState(p: ProjectWithStats, list: Task[]): { label: string; cls: string } {
  const view = deriveProjectState(p.status, list);
  return { label: view.label, cls: view.cls };
}

// 项目内任务统一排序：运行中 → 已遏制 → 已暂停 → 排队/待发车 → 失败/超时 → 完成；
// 同档新任务在前（lib/task-order.ts 与任务列表页共用同一口径）。
function sortTasks(list: Task[]): Task[] {
  return [...list].sort(compareTasksByLifecycle);
}

function statusClass(t: Task): string {
  if (isTaskContained(t)) return "border-red-300 text-red-600 dark:text-red-400";
  if (t.status === "queued_departure") return "border-sky-300 text-sky-600 dark:text-sky-400";
  if (t.queued) return "border-amber-300 text-amber-600 dark:text-amber-400";
  switch (t.status) {
    case "running":
      return "border-emerald-300 text-emerald-600 dark:text-emerald-400";
    case "done":
      return "border-slate-300 text-slate-600 dark:text-slate-300";
    case "failed":
    case "timeout":
      return "border-red-300 text-red-600 dark:text-red-400";
    default:
      return "";
  }
}

// FindingCells 与项目/任务列表同一配色口径（严重/高/中/低）。
function FindingCells({ f }: { f?: Record<string, number> }) {
  const g = (k: string) => f?.[k] ?? 0;
  const total = g("critical") + g("high") + g("medium") + g("low");
  if (total === 0) return <span className="text-muted-foreground">0</span>;
  const seg = (n: number, cls: string) => <span className={n > 0 ? cls : "text-muted-foreground"}>{n}</span>;
  return (
    <span className="font-medium whitespace-nowrap" title="严重 / 高 / 中 / 低">
      {seg(g("critical"), "text-rose-600 dark:text-rose-400")}
      <span className="text-muted-foreground">/</span>
      {seg(g("high"), "text-red-600 dark:text-red-400")}
      <span className="text-muted-foreground">/</span>
      {seg(g("medium"), "text-amber-600 dark:text-amber-400")}
      <span className="text-muted-foreground">/</span>
      {seg(g("low"), "text-slate-600 dark:text-slate-400")}
    </span>
  );
}

function fmtWhen(unix?: number | string): string {
  if (!unix) return "—";
  const d = typeof unix === "number" ? new Date(unix * 1000) : new Date(unix);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

interface Props {
  projects: ProjectWithStats[];
  tasks: Task[];
  loading: boolean;
  onCreateProject: () => void;
  onCreateTask: () => void;
  onRefresh: () => void;
  /** 暂停/继续项目时先就地切换项目徽标，避免等接口+全量刷新才变色；失败由页面回滚刷新。 */
  onLocalProjectStatus?: (projectId: number, status: "active" | "paused" | "archived") => void;
  onDeleteProject: (p: ProjectWithStats) => void;
  /** 2026-12-14 P5：从其它页面 ?task=<id> 跳来时，自动展开/翻页/高亮该任务。 */
  focusTaskId?: string;
}

export function ProjectTaskTree({
  projects,
  tasks,
  loading,
  onCreateProject,
  onCreateTask,
  onRefresh,
  onLocalProjectStatus,
  onDeleteProject,
  focusTaskId,
}: Props) {
  const [query, setQuery] = React.useState("");
  // 折叠集合按「行 key」记：项目用 `p<id>`，未分组用 `orphans`。
  // 早先用 Set<number> 只装项目 id，导致未分组那一组没有可点的三角、永远展开。
  const [collapsed, setCollapsed] = React.useState<Set<string>>(() => new Set());
  // 每组任务分页：一个项目上千个任务时，全量渲染会把页面拉到滑不到底。
  // 页码按「组 key」记（p<id> / orphans），搜索时自动回到第 1 页。
  const [pages, setPages] = React.useState<Record<string, number>>({});
  // 每页条数：读 localStorage，非法值回落默认 20。
  const [pageSize, setPageSize] = React.useState<number>(() => {
    if (typeof window === "undefined") return TASK_PAGE_SIZE_DEFAULT;
    const v = Number(window.localStorage.getItem(TASK_PAGE_SIZE_KEY));
    return (TASK_PAGE_SIZE_OPTIONS as readonly number[]).includes(v) ? v : TASK_PAGE_SIZE_DEFAULT;
  });
  function changePageSize(n: number) {
    setPageSize(n);
    setPages({});
    try {
      window.localStorage.setItem(TASK_PAGE_SIZE_KEY, String(n));
    } catch {
      /* 隐私模式下写不进去，不影响本次会话 */
    }
  }
  const [archiving, setArchiving] = React.useState<number | null>(null);
  const [busyTask, setBusyTask] = React.useState<string | null>(null);

  const toggleCollapsed = React.useCallback((key: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const pageOf = React.useCallback((key: string) => pages[key] ?? 0, [pages]);
  const setPage = React.useCallback((key: string, page: number) => {
    setPages((prev) => ({ ...prev, [key]: Math.max(0, page) }));
  }, []);

  const q = query.trim().toLowerCase();
  const byProject = React.useMemo(() => {
    const m = new Map<number, Task[]>();
    for (const t of tasks) {
      const pid = t.project_id ?? 0; // 0 = 未分组兜底
      const list = m.get(pid) ?? [];
      list.push(t);
      m.set(pid, list);
    }
    return m;
  }, [tasks]);

  // 搜索条件一变，各组回到第 1 页：否则停在第 5 页会看到「空组」。
  React.useEffect(() => {
    setPages({});
  }, [q]);

  // 首次拿到数据时全部折叠（用户口径：进「项目与任务」不要默认展开项目）。
  // 只跑一次——之后用户手动展开的状态不能被刷数据冲掉。
  const collapsedInit = React.useRef(false);

  const rows = React.useMemo(() => {
    const out: { project: ProjectWithStats | null; tasks: Task[]; key: string }[] = [];
    // 任务 ID 搜索：允许「123」或「#123」，与名称/目的一起匹配。
    const idQuery = q.replace(/^#/, "");
    const matchTask = (t: Task) =>
      !q ||
      (t.name || t.description || "").toLowerCase().includes(q) ||
      (idQuery !== "" && String(t.id).includes(idQuery));
    const orderedProjects = [...projects].sort((a, b) => {
      const stateA = deriveProjectState(a.status, byProject.get(a.id) ?? []);
      const stateB = deriveProjectState(b.status, byProject.get(b.id) ?? []);
      return projectStateOrder(stateA.key) - projectStateOrder(stateB.key) || b.id - a.id;
    });
    for (const p of orderedProjects) {
      const list = sortTasks(byProject.get(p.id) ?? []);
      const matchProject = !q || p.name.toLowerCase().includes(q) || p.owner?.toLowerCase().includes(q);
      const matched = q ? list.filter(matchTask) : list;
      if (q && !matchProject && matched.length === 0) continue;
      out.push({ project: p, tasks: q && !matchProject ? matched : list, key: `p${p.id}` });
    }
    const orphans = sortTasks(byProject.get(0) ?? []);
    if (orphans.length > 0) {
      const matched = q ? orphans.filter(matchTask) : orphans;
      if (!q || matched.length > 0) out.push({ project: null, tasks: matched, key: "orphans" });
    }
    return out;
  }, [byProject, projects, q]);

  // 全展开/全收起：一次改完所有可见分组（含「未分组」）。
  // 首次：默认全收起（保持原行为）。focusTaskId 的展开交给下面独立 effect，
  // 因为它由父页面异步从 URL 读出，往往晚于 rows 第一次就绪。
  React.useEffect(() => {
    if (collapsedInit.current || rows.length === 0) return;
    collapsedInit.current = true;
    setCollapsed(new Set(rows.map((r) => r.key)));
  }, [rows]);

  // 2026-12-14 P5：?task= 定位。数据或参数任一后到都能触发；
  // 目标任务分组展开、翻到对应页，并清除该行的收起状态。
  const focusedOnce = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (!focusTaskId || rows.length === 0 || focusedOnce.current === focusTaskId) return;
    const hit = rows.find((r) => r.tasks.some((t) => String(t.id) === String(focusTaskId)));
    if (!hit) return; // 数据还没到，等下次 rows 变化
    focusedOnce.current = focusTaskId;
    setCollapsed((prev) => {
      const next = new Set(prev);
      next.delete(hit.key); // 展开目标分组
      return next;
    });
    const idx = hit.tasks.findIndex((t) => String(t.id) === String(focusTaskId));
    if (idx >= 0) setPages((prev) => ({ ...prev, [hit.key]: Math.floor(idx / pageSize) + 1 }));
  }, [rows, focusTaskId, pageSize]);

  const allCollapsed = rows.length > 0 && rows.every((r) => collapsed.has(r.key));

  async function toggleArchive(p: ProjectWithStats) {
    setArchiving(p.id);
    try {
      const next = p.status === "archived" ? "active" : "archived";
      await api.updateProject(p.id, { status: next });
      toast.success(next === "archived" ? `已归档「${p.name}」` : `已恢复「${p.name}」`);
      onRefresh();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setArchiving(null);
    }
  }

  // 并发数就地调整：项目行下拉直接改，不用进详情再点编辑。
  async function setProjectConcurrency(p: ProjectWithStats, n: number) {
    // 项目不设并发（全局统一控制）：保留函数签名兼容，直接返回。
    return;
    setArchiving(p.id);
    try {
      await api.updateProject(p.id, { concurrency: n });
      toast.success(`「${p.name}」并发数已改为 ${n}`);
      onRefresh();
    } catch (e) {
      toast.error("修改并发失败：" + (e as Error).message);
    } finally {
      setArchiving(null);
    }
  }

  async function toggleProjectPause(p: ProjectWithStats) {
    const targetStatus = p.status === "paused" ? "active" : "paused";
    // 乐观切换徽标：后端暂停大量任务/拉全量列表前，界面立即响应。
    onLocalProjectStatus?.(p.id, targetStatus);
    setArchiving(p.id);
    try {
      if (p.status === "paused") {
        const r = await api.resumeProject(p.id);
        const kept = r.still_paused ?? 0;
        toast.success(
          kept > 0
            ? `已继续「${p.name}」，恢复 ${r.resumed ?? 0} 个任务；其余任务按全局并发 FIFO 排队`
            : `已继续「${p.name}」，恢复 ${r.resumed ?? 0} 个任务`,
        );
      } else {
        const r = await api.pauseProject(p.id);
        toast.success(`已暂停「${p.name}」，连带暂停 ${r.paused ?? 0} 个任务`);
      }
      onRefresh();
    } catch (e) {
      onLocalProjectStatus?.(p.id, p.status as "active" | "paused" | "archived");
      onRefresh();
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setArchiving(null);
    }
  }

  async function departProject(p: ProjectWithStats, list: Task[]) {
    const ids = list.filter((t) => t.status === "queued_departure").map((t) => String(t.id));
    if (ids.length === 0) {
      toast.info("项目内没有待发车任务");
      return;
    }
    setArchiving(p.id);
    try {
      const r = await departProjectTasks(ids);
      if (r.ok > 0) {
        toast.success(
          `「${p.name}」已发车 ${r.ok} 个任务${r.queued > 0 ? `，其中 ${r.queued} 个进入全局并发队列` : ""}`,
        );
      }
      if (r.failed.length > 0) {
        const more = r.failed.length > 3 ? ` 等 ${r.failed.length} 个` : "";
        toast.warning(`发车失败：${r.failed.slice(0, 3).join("、")}${more}`);
      }
      onRefresh();
    } catch (e) {
      toast.error("发车失败：" + (e as Error).message);
    } finally {
      setArchiving(null);
    }
  }

  async function controlTask(t: Task, action: "pause" | "resume" | "force_start" | "priority_enqueue" | "priority_remove") {
    setBusyTask(t.id);
    try {
      const r = await api.controlTask(t.id, action);
      toast.success(
        action === "pause"
          ? `任务已暂停`
          : action === "force_start"
            ? `已强制启动（忽略并发上限）`
            : action === "priority_enqueue"
              ? `已加入优先队列${r.priority_rank ? `（第 ${r.priority_rank} 位）` : ""}`
              : action === "priority_remove"
                ? "已移出优先队列"
                : `任务已继续${r.queued ? "，已进入队列" : ""}`,
      );
      onRefresh();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setBusyTask(null);
    }
  }

  async function deleteTask(id: string, options: Parameters<typeof api.deleteTask>[1]) {
    try {
      const r = await api.deleteTask(id, options);
      const bits = ["任务已删除"];
      if (r.findings_deleted) bits.push(`漏洞 ${r.findings_deleted}`);
      if (r.intel_deleted) bits.push(`情报 ${r.intel_deleted}`);
      toast.success(bits.join("，"));
      onRefresh();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
      throw e;
    }
  }

  // 未分组任务批量删除：这一组不是真项目（project_id 为空），没有项目行可挂
  // 「删除」——单任务删除要展开分组逐个点，清理一次性残留（测试任务、被删项目
  // 遗留的任务）时太费劲。选项复用 DeleteOptionFields，与单任务删除同口径。
  const [orphanOpen, setOrphanOpen] = React.useState(false);
  const [orphanDeleting, setOrphanDeleting] = React.useState(false);
  const [orphanOptions, setOrphanOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);

  async function deleteOrphanTasks(ids: string[]) {
    setOrphanDeleting(true);
    let ok = 0;
    const failed: string[] = [];
    try {
      for (const id of ids) {
        try {
          await api.deleteTask(id, orphanOptions);
          ok++;
        } catch {
          failed.push(id);
        }
      }
      if (ok > 0) toast.success(`已删除 ${ok} 个未分组任务`);
      if (failed.length > 0) toast.error(`${failed.length} 个删除失败：${failed.join("、")}（可能在运行或已被删除）`);
      setOrphanOpen(false);
      onRefresh();
    } finally {
      setOrphanDeleting(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">项目与任务</h1>
          <p className="text-muted-foreground text-sm">按项目分组的任务树；展开项目看任务，操作与列表页一致。</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <PriorityQueueDialog onChanged={onRefresh} />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索项目 / 任务 / 任务ID"
            className="h-8 w-56"
            aria-label="搜索项目或任务"
          />
          <label className="text-muted-foreground flex items-center gap-1 text-[11px]">
            每页
            <select
              value={pageSize}
              onChange={(e) => changePageSize(Number(e.target.value))}
              className="border-input bg-background h-8 rounded-md border px-1.5 text-[11px]"
              aria-label="每组任务每页显示条数"
            >
              {TASK_PAGE_SIZE_OPTIONS.map((n) => (
                <option key={n} value={n}>
                  {n} 条
                </option>
              ))}
            </select>
          </label>
          <Button
            size="sm"
            variant="ghost"
            disabled={rows.length === 0}
            onClick={() => setCollapsed(allCollapsed ? new Set() : new Set(rows.map((r) => r.key)))}
            title={allCollapsed ? "展开全部分组" : "收起全部分组"}
          >
            {allCollapsed ? <ChevronsDownIcon /> : <ChevronsUpIcon />}
            {allCollapsed ? "全部展开" : "全部收起"}
          </Button>
          <Button size="sm" variant="outline" onClick={onRefresh} disabled={loading}>
            <RefreshCwIcon className={loading ? "animate-spin" : ""} /> 刷新
          </Button>
          <Button size="sm" variant="outline" asChild>
            <Link prefetch={false} href="/function/tasks?tab=summary">
              <FileTextIcon /> 任务小结
            </Link>
          </Button>
          <ConcurrencySettingsDialog />
          <Button size="sm" variant="outline" onClick={onCreateProject}>
            <FolderKanbanIcon /> 新建项目
          </Button>
          <Button size="sm" onClick={onCreateTask}>
            <PlusIcon /> 新建任务
          </Button>
        </div>
      </div>

      <div className="rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-8" />
              <TableHead className="min-w-64">名称</TableHead>
              <TableHead className="w-24">状态</TableHead>
              <TableHead className="w-28 text-center">资产 / 任务</TableHead>
              <TableHead className="w-28 text-center">漏洞（严/高/中/低）</TableHead>
              <TableHead className="w-24 text-center">队列</TableHead>
              <TableHead className="w-32">更新</TableHead>
              <TableHead className="w-28 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 && (
              <TableRow>
                <TableCell colSpan={8} className="text-muted-foreground py-10 text-center text-sm">
                  {loading ? "加载中…" : q ? "没有匹配的项目或任务" : "还没有项目。点「新建项目」贴资产批量下发，或先建一个任务。"}
                </TableCell>
              </TableRow>
            )}
            {rows.map(({ project, tasks: list, key }) => {
              const isCollapsed = collapsed.has(key);
              const waitingCount = project ? list.filter((t) => t.status === "queued_departure").length : 0;
              return (
                <React.Fragment key={key}>
                  <TableRow className={project ? "bg-muted/30" : ""}>
                    <TableCell className="pr-0">
                      <button
                        type="button"
                        aria-label={isCollapsed ? "展开分组" : "收起分组"}
                        aria-expanded={!isCollapsed}
                        className="text-muted-foreground hover:text-foreground p-1"
                        onClick={() => toggleCollapsed(key)}
                      >
                        {isCollapsed ? <ChevronRightIcon className="size-4" /> : <ChevronDownIcon className="size-4" />}
                      </button>
                    </TableCell>
                    <TableCell>
                      {project ? (
                        <div className="flex min-w-0 items-center gap-2">
                          <FolderKanbanIcon className="text-muted-foreground size-4 shrink-0" />
                          <Link
                            href={`/function/projects/detail?id=${project.id}`}
                            className="truncate font-medium hover:underline"
                          >
                            {project.name}
                          </Link>
                          {project.status === "archived" && <Badge variant="outline">已归档</Badge>}
                          <span
                            className="text-muted-foreground shrink-0 text-xs tabular-nums"
                            title="项目内同时运行的任务数（下拉菜单可改）"
                          >
                          </span>
                          {project.owner && (
                            <span className="text-muted-foreground shrink-0 text-xs">{project.owner}</span>
                          )}
                        </div>
                      ) : (
                        <span className="flex items-center gap-2 font-medium">
                          <InboxIcon className="text-muted-foreground size-4" /> 未分组任务
                        </span>
                      )}
                    </TableCell>
                    <TableCell>
                      {project ? (
                        <Badge variant="outline" className={projectState(project, list).cls}>
                          {projectState(project, list).label}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground text-xs">—</span>
                      )}
                    </TableCell>
                    <TableCell className="text-center text-xs tabular-nums">
                      {project ? `${list.length} 个任务` : `${list.length} 个`}
                    </TableCell>
                    <TableCell className="text-center text-xs">
                      <FindingCells f={project?.stats.findings} />
                    </TableCell>
                    <TableCell className="text-center text-xs tabular-nums">
                      {project && project.stats.queued_tasks > 0 ? (
                        <span className="font-medium text-amber-600">{project.stats.queued_tasks} 排队</span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs tabular-nums">
                      {project ? fmtWhen(project.created_at) : "—"}
                    </TableCell>
                    <TableCell className="text-right">
                      {project ? (
                        <div className="flex items-center justify-end gap-1">
                          <Button size="sm" variant="outline" asChild>
                            <Link href={`/function/projects/detail?id=${project.id}`}>详情</Link>
                          </Button>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button size="icon" variant="ghost" aria-label="项目操作" disabled={archiving === project.id}>
                                <MoreHorizontalIcon />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuSeparator />
                              {project.status === "active" && waitingCount > 0 && (
                                <DropdownMenuItem onSelect={() => void departProject(project, list)}>
                                  <PlayIcon /> 发车
                                </DropdownMenuItem>
                              )}
                              {project.status !== "archived" && (
                                <DropdownMenuItem onSelect={() => void toggleProjectPause(project)}>
                                  {project.status === "paused" ? (
                                    <>
                                      <PlayIcon /> 继续项目
                                    </>
                                  ) : (
                                    <>
                                      <PauseIcon /> 暂停项目
                                    </>
                                  )}
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuItem onSelect={() => void toggleArchive(project)}>
                                {project.status === "archived" ? (
                                  <>
                                    <ArchiveRestoreIcon /> 取消归档
                                  </>
                                ) : (
                                  <>
                                    <ArchiveIcon /> 归档
                                  </>
                                )}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem variant="destructive" onSelect={() => onDeleteProject(project)}>
                                <Trash2Icon /> 删除项目
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      ) : (
                        <div className="flex items-center justify-end gap-1">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                size="icon"
                                variant="ghost"
                                aria-label="未分组任务操作"
                                disabled={list.length === 0 || orphanDeleting}
                              >
                                <MoreHorizontalIcon />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem
                                variant="destructive"
                                disabled={list.length === 0}
                                onSelect={() => {
                                  setOrphanOptions(emptyDeleteOptions());
                                  setOrphanOpen(true);
                                }}
                              >
                                <Trash2Icon /> 删除全部未分组任务（{list.length}）
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                          <AlertDialog
                            open={orphanOpen}
                            onOpenChange={(next) => {
                              if (!orphanDeleting) setOrphanOpen(next);
                            }}
                          >
                            <AlertDialogContent>
                              <AlertDialogHeader>
                                <AlertDialogTitle>
                                  确认删除全部 {list.length} 个未分组任务？
                                </AlertDialogTitle>
                                <AlertDialogDescription>
                                  未分组任务是没有项目归属的任务（被删除/归档项目的遗留、临时任务等）。
                                  删除后执行记录与探索链路不可恢复，仍在运行的任务需要先暂停。
                                </AlertDialogDescription>
                              </AlertDialogHeader>
                              <DeleteOptionFields
                                idPrefix="orphans"
                                options={orphanOptions}
                                onOptionsChange={setOrphanOptions}
                                disabled={orphanDeleting}
                              />
                              <AlertDialogFooter>
                                <AlertDialogCancel disabled={orphanDeleting}>取消</AlertDialogCancel>
                                <AlertDialogAction
                                  variant="destructive"
                                  disabled={orphanDeleting}
                                  onClick={(event) => {
                                    event.preventDefault();
                                    void deleteOrphanTasks(list.map((t) => t.id));
                                  }}
                                >
                                  {orphanDeleting ? "删除中…" : `删除 ${list.length} 个任务`}
                                </AlertDialogAction>
                              </AlertDialogFooter>
                            </AlertDialogContent>
                          </AlertDialog>
                        </div>
                      )}
                    </TableCell>
                  </TableRow>
                  {!isCollapsed &&
                    pagedTasks(list, pageOf(key), pageSize).map((t) => (
                      <TableRow
                        key={`t${t.id}`}
                        ref={focusTaskId === t.id ? (el) => { if (el) setTimeout(() => el.scrollIntoView({ block: "center", behavior: "smooth" }), 120); } : undefined}
                        className={`hover:bg-muted/20${focusTaskId === t.id ? " bg-primary/10 ring-1 ring-primary/40" : ""}`}
                      >
                        <TableCell />
                        <TableCell>
                          <div className="flex min-w-0 items-center gap-2 pl-5">
                            <span className="bg-border h-4 w-px shrink-0" />
                            <Link
                              href={`/function/tasks/detail?id=${t.id}`}
                              className="min-w-0 truncate hover:underline"
                              title={t.description}
                            >
                              {t.name || t.description || `任务 #${t.id}`}
                            </Link>
                            <span className="text-muted-foreground shrink-0 font-mono text-[10px]">#{t.id}</span>
                            {t.in_flight ? (
                              <span className="text-muted-foreground shrink-0 text-xs">{t.in_flight} worker</span>
                            ) : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className={statusClass(t)}>
                            {statusText(t)}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-muted-foreground text-center text-xs tabular-nums">
                          {t.goals_total ? `${t.goals_met ?? 0}/${t.goals_total}` : "—"}
                        </TableCell>
                        <TableCell className="text-center text-xs">
                          <FindingCells f={t.findings} />
                        </TableCell>
                        <TableCell className="text-muted-foreground text-center text-xs tabular-nums">
                          {t.queued && t.priority_rank ? (
                            <span className="font-medium text-orange-600 dark:text-orange-400" title="优先队列位次">
                              优先 #{t.priority_rank}
                            </span>
                          ) : t.queued ? (
                            "排队"
                          ) : (t.in_flight ?? 0) > 0 ? (
                            `${t.in_flight} 运行`
                          ) : (
                            "—"
                          )}
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs tabular-nums">
                          {fmtWhen(t.last_activity || t.created_at)}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1">
                            <Button size="icon" variant="ghost" aria-label="打开任务" asChild>
                              <Link href={`/function/tasks/detail?id=${t.id}`}>
                                <ExternalLinkIcon className="size-4" />
                              </Link>
                            </Button>
                            {(t.status === "running" || t.queued || t.status === "timeout" || (t.paused && t.status !== "done" && t.status !== "failed")) && t.status !== "queued_departure" ? (
                              <Button
                                size="icon"
                                variant="ghost"
                                aria-label={t.status === "timeout" || t.paused ? "继续任务" : "暂停任务"}
                                disabled={busyTask === t.id}
                                onClick={() => void controlTask(t, t.status === "timeout" || t.paused ? "resume" : "pause")}
                              >
                                {t.status === "timeout" || t.paused ? <PlayIcon className="size-4" /> : <PauseIcon className="size-4" />}
                              </Button>
                            ) : null}
                            {t.queued || t.status === "queued_departure" ? (
                              <Button
                                size="icon"
                                variant="ghost"
                                aria-label={t.status === "queued_departure" ? "启动（待发车）" : "强制启动（忽略并发上限）"}
                                title="强制启动：立即运行，忽略全局并发限制"
                                disabled={busyTask === t.id}
                                onClick={() => void controlTask(t, "force_start")}
                              >
                                <ZapIcon className="size-4" />
                              </Button>
                            ) : null}
                            {t.queued ? (
                              <Button
                                size="icon"
                                variant={t.priority_rank ? "secondary" : "ghost"}
                                aria-label={t.priority_rank ? "移出优先队列" : "优先排队"}
                                title={t.priority_rank ? `已在优先队列第 ${t.priority_rank} 位，点击移出` : "优先排队：进入优先队列，有空位时先于普通排队任务启动"}
                                disabled={busyTask === t.id}
                                onClick={() => void controlTask(t, t.priority_rank ? "priority_remove" : "priority_enqueue")}
                              >
                                <ListOrderedIcon className="size-4" />
                              </Button>
                            ) : null}
                            <DeleteTaskDialog task={t} onDelete={deleteTask} />
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  {!isCollapsed && list.length > pageSize && (
                    <TableRow className="hover:bg-transparent">
                      <TableCell colSpan={8} className="py-1.5">
                        <GroupPager
                          page={pageOf(key)}
                          pageCount={Math.max(1, Math.ceil(list.length / pageSize))}
                          total={list.length}
                          pageSize={pageSize}
                          onPage={(p0) => setPage(key, p0)}
                        />
                      </TableCell>
                    </TableRow>
                  )}
                </React.Fragment>
              );
            })}
          </TableBody>
        </Table>
      </div>
      {tasks.length > 0 && (
        <p className="text-muted-foreground text-xs">
          共 {projects.length} 个项目、{tasks.length} 个任务。任务的创建/删除口径与任务详情页一致；项目删除可勾选是否连带任务。
        </p>
      )}
    </div>
  );
}

// GroupPager 项目树组内分页条：跳转输入框 + 上一页/下一页（页码 0-based 内部，
// 展示 1-based）。
function GroupPager({
  page,
  pageCount,
  total,
  pageSize,
  onPage,
}: {
  page: number;
  pageCount: number;
  total: number;
  pageSize: number;
  onPage: (p: number) => void;
}) {
  const [jump, setJump] = React.useState("");
  const commit = () => {
    const n = Math.floor(Number(jump));
    if (Number.isFinite(n) && n >= 1 && n <= pageCount) onPage(n - 1);
    setJump("");
  };
  return (
    <div className="text-muted-foreground flex items-center justify-end gap-2 text-[11px]">
      <span className="tabular-nums">
        第 {page * pageSize + 1}–{Math.min((page + 1) * pageSize, total)} 条 / 共 {total}
      </span>
      <Input
        aria-label="跳转页码"
        className="h-6 w-14 px-1.5 text-[11px] tabular-nums"
        placeholder="页码"
        inputMode="numeric"
        value={jump}
        onChange={(e) => setJump(e.target.value.replace(/\D/g, ""))}
        onKeyDown={(e) => {
          if (e.key === "Enter") commit();
        }}
      />
      <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={!jump} onClick={commit}>
        跳转
      </Button>
      <Button
        size="sm"
        variant="outline"
        className="h-6 px-2 text-[11px]"
        disabled={page === 0}
        onClick={() => onPage(page - 1)}
      >
        上一页
      </Button>
      <Button
        size="sm"
        variant="outline"
        className="h-6 px-2 text-[11px]"
        disabled={(page + 1) * pageSize >= total}
        onClick={() => onPage(page + 1)}
      >
        下一页
      </Button>
    </div>
  );
}
