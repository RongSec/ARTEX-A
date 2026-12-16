"use client";

// 项目详情页（artex-hs T08）：三 tab = 任务列表 / 批量下发 / 全项目大图（B3 占位）。
// 任务列表复用后端 /api/projects/{id} 的 taskDTO 聚合（状态/token/finding 分档
// 与任务列表页同源），行点击进任务详情页。风格照现有页（shadcn，不引新依赖）。

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  DatabaseIcon,
  PauseIcon,
  PencilIcon,
  PlayIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { PagerBar } from "@/components/pager-bar";
import { ProjectFormDialog } from "@/components/project-form-dialog";
import { ConstraintEditor, type ConstraintItem } from "@/components/constraint-editor";
import {
  TargetCredentialEditor,
  rowsFromTargetsAndCreds,
  rowsToCredentials,
  rowsToTargets,
  rowsWithRaw,
  type TargetCredRow,
} from "@/components/target-credential-editor";
import { ProjectGraphTab } from "./project-graph-tab";
import { StatusBadge } from "@/components/status-badge";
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
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { departProjectTasks } from "@/lib/project-depart";
import type { Project, ProjectDetail, ReportTemplate, Task } from "@/lib/types";

// 项目内任务排序：正在进行的置顶，其次排队/暂停，最后终态；同档按 id 倒序
// （新任务在上）。用户反馈原来按 id 倒序，跑到一半的任务沉在最下面要翻。
function taskOrderRank(t: Task): number {
  if (t.queued) return 1;
  if (t.status === "running") return 0;
  if (t.paused) return 2;
  if (t.status === "done" || t.status === "failed" || t.status === "timeout") return 4;
  return 3;
}

function fmtToken(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "—";
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1_000) return (n / 1_000).toFixed(1) + "k";
  return String(n);
}

function fmtDateTime(unix: number | undefined): string {
  if (!unix) return "—";
  return new Date(unix * 1000).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export default function ProjectDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <ProjectDetailInner />
    </React.Suspense>
  );
}

function ProjectDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [detail, setDetail] = React.useState<ProjectDetail | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [editOpen, setEditOpen] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  // 报告模板列表（编辑对话框下拉 + 概览展示模板名共用一次拉取）。
  const [templates, setTemplates] = React.useState<ReportTemplate[]>([]);
  // 项目级暂停/继续请求中（必须放在任何 early return 之前，否则 Hook 顺序错乱）。
  const [projectBusy, setProjectBusy] = React.useState(false);

  React.useEffect(() => {
    api
      .reportTemplates()
      .then(setTemplates)
      .catch(() => setTemplates([]));
  }, []);

  const load = React.useCallback(() => {
    if (!id) return;
    setLoading(true);
    api
      .project(id)
      .then(setDetail)
      .catch((e) => toast.error("加载项目失败：" + (e as Error).message))
      .finally(() => setLoading(false));
  }, [id]);
  React.useEffect(() => {
    load();
  }, [load]);

  if (!id) {
    return (
      <div className="p-6">
        <p className="text-muted-foreground text-sm">缺少项目 id 参数。</p>
      </div>
    );
  }
  if (loading && !detail) {
    return (
      <div className="text-muted-foreground p-6 text-sm">加载中…</div>
    );
  }
  if (!detail) {
    return (
      <div className="p-6">
        <p className="text-muted-foreground text-sm">项目不存在或已删除。</p>
        <Button variant="outline" size="sm" className="mt-3" asChild>
          <Link href="/function/projects">返回项目列表</Link>
        </Button>
      </div>
    );
  }

  const p = detail.project;
  const tasks = detail.tasks;

  // 状态以任务为口径：status='active' 只说明没被暂停/归档，没有活干就不该写「进行中」。
  // 仅有待发车任务（从未启动）时显示「待发车」，避免被当成已经开跑。
  const liveTaskList = tasks.filter((t) => t.status !== "done" && t.status !== "failed" && t.status !== "timeout");
  const liveTasks = liveTaskList.length;
  const waitingTasks = tasks.filter((t) => t.status === "queued_departure");
  const allWaiting = liveTasks > 0 && liveTaskList.every((t) => t.status === "queued_departure");
  const projState =
    p.status === "archived"
      ? ({ label: "已归档", variant: "secondary" } as const)
      : p.status === "paused"
        ? ({ label: "已暂停", variant: "secondary" } as const)
        : allWaiting
          ? ({ label: "待发车", variant: "outline" } as const)
          : liveTasks > 0
            ? ({ label: "进行中", variant: "default" } as const)
            : tasks.length === 0
              ? ({ label: "空闲", variant: "outline" } as const)
              : ({ label: "已收官", variant: "outline" } as const);

  async function archiveToggle() {
    try {
      const next = p.status === "archived" ? "active" : "archived";
      await api.updateProject(p.id, { status: next });
      toast.success(next === "archived" ? "项目已归档（其排队批量任务将停止放行）" : "项目已恢复");
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  // 项目级暂停/继续：暂停会连带暂停正在跑的任务并停止下发；继续只恢复
  // 由项目暂停的任务，排队中的批量任务回到 dispatcher 队列。
  async function pauseToggle() {
    setProjectBusy(true);
    try {
      if (p.status === "paused") {
        const r = await api.resumeProject(p.id);
        toast.success(`项目已继续，恢复 ${r.resumed ?? 0} 个任务`);
      } else {
        const r = await api.pauseProject(p.id);
        toast.success(`项目已暂停，连带暂停 ${r.paused ?? 0} 个任务`);
      }
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setProjectBusy(false);
    }
  }

  // 项目发车：把项目内全部待发车任务按全局并发规则启动（并发槽不足则排队）。
  async function departProject() {
    const ids = waitingTasks.map((t) => String(t.id));
    if (ids.length === 0) return;
    setProjectBusy(true);
    try {
      const r = await departProjectTasks(ids);
      if (r.ok > 0) {
        toast.success(
          `已发车 ${r.ok} 个任务${r.queued > 0 ? `，其中 ${r.queued} 个进入全局并发队列` : ""}`,
        );
      }
      if (r.failed.length > 0) {
        const more = r.failed.length > 3 ? ` 等 ${r.failed.length} 个` : "";
        toast.warning(`发车失败：${r.failed.slice(0, 3).join("、")}${more}`);
      }
      load();
    } catch (e) {
      toast.error("发车失败：" + (e as Error).message);
    } finally {
      setProjectBusy(false);
    }
  }

  async function doDelete() {
    try {
      await api.deleteProject(p.id);
      toast.success("项目已删除（任务保留，归属已摘除）");
      window.location.href = "/function/projects";
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="icon" asChild aria-label="返回列表">
              <Link href="/function/projects">
                <ArrowLeftIcon />
              </Link>
            </Button>
            <h1 className="truncate font-semibold text-xl">{p.name}</h1>
            <Badge
              variant={projState.variant}
              className={projState.label === "待发车" ? "text-sky-600 dark:text-sky-400" : undefined}
            >
              {projState.label}
            </Badge>
            {p.observer_enabled && (
              <Badge variant="outline" className="text-emerald-600 dark:text-emerald-400">
                跨任务阅读者开
              </Badge>
            )}
            {p.reader_enabled && (
              <Badge variant="outline" className="text-blue-600 dark:text-blue-400">
                跨项目阅读者开
              </Badge>
            )}
            {(p.auto_report || p.auto_report_tasks) && (
              <Badge variant="outline" className="text-purple-600 dark:text-purple-400">
                {p.auto_report && p.auto_report_tasks
                  ? "自动报告开（子任务 + 项目汇总）"
                  : p.auto_report_tasks
                    ? "自动报告开（每个任务）"
                    : "自动报告开（项目汇总）"}
              </Badge>
            )}
          </div>
          {p.description && <p className="text-muted-foreground mt-1 text-sm">{p.description}</p>}
          <p className="text-muted-foreground mt-1 text-xs">
            负责人 {p.owner || "—"} · 任务 {detail.stats.task_count}（排队 {detail.stats.queued_tasks}）
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {/* 用户口径：编辑项目 = 和新建项目一模一样的表单，底部按钮叫「同步」。
              批量下发、重新检测、铅笔编辑三个入口都收进这一个按钮里。 */}
          <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
            <PencilIcon data-icon="inline-start" /> 编辑项目
          </Button>
          {p.status === "active" && waitingTasks.length > 0 && (
            <Button
              variant="default"
              size="sm"
              onClick={() => void departProject()}
              disabled={projectBusy || loading}
              aria-label="项目发车"
              title="发车：按全局并发启动项目内全部待发车任务"
            >
              <PlayIcon data-icon="inline-start" /> 发车{waitingTasks.length > 1 ? `（${waitingTasks.length}）` : ""}
            </Button>
          )}
          <Button variant="outline" size="icon" onClick={load} aria-label="刷新" disabled={loading}>
            <RefreshCwIcon className={loading ? "animate-spin" : ""} />
          </Button>
          <Button
            variant="outline"
            size="icon"
            onClick={pauseToggle}
            disabled={projectBusy || p.status === "archived"}
            aria-label={p.status === "paused" ? "继续项目" : "暂停项目"}
            title={p.status === "paused" ? "继续项目（恢复由项目暂停的任务，继续下发）" : "暂停项目（暂停进行中的任务，停止下发新任务）"}
          >
            {p.status === "paused" ? <PlayIcon /> : <PauseIcon />}
          </Button>
          <Button variant="outline" size="icon" onClick={archiveToggle} aria-label={p.status === "archived" ? "恢复" : "归档"}>
            <ArchiveIcon />
          </Button>
          <Button variant="outline" size="icon" onClick={() => setDeleteOpen(true)} aria-label="删除项目">
            <Trash2Icon className="text-destructive" />
          </Button>
        </div>
      </div>

      <Tabs defaultValue="tasks">
        <TabsList>
          <TabsTrigger value="tasks">任务列表{tasks.length ? `（${tasks.length}）` : ""}</TabsTrigger>
          <TabsTrigger value="overview">项目概览</TabsTrigger>
          <TabsTrigger value="graph">全项目大图</TabsTrigger>
        </TabsList>
        <TabsContent value="tasks" className="mt-4">
          <TasksTab tasks={tasks} onChanged={load} />
        </TabsContent>
        <TabsContent value="overview" className="mt-4">
          <OverviewTab
            detail={detail}
            templates={templates}
            onProjectChanged={(next) => setDetail((d) => (d ? { ...d, project: next } : d))}
          />
        </TabsContent>
        <TabsContent value="graph" className="mt-4">
          <ProjectGraphTab project={p} onChanged={load} />
        </TabsContent>
      </Tabs>

      <ProjectFormDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        project={p}
        onSaved={() => {
          setEditOpen(false);
          load();
        }}
      />

      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除项目「{p.name}」？</AlertDialogTitle>
            <AlertDialogDescription>
              项目分组将被删除；其下 {tasks.length} 个任务全部保留（归属自动摘除，回到无项目状态）。
              排队中的批量任务将停止放行，需要时可手动继续。此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void doDelete();
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// TasksTab 任务列表：读详情聚合 API 的 task 行，口径与任务列表页一致。
// 每行「移出」= PATCH /tasks/{id}/project 摘归属（T05 挂/摘）；操作后 toast
// 提示投影更新时机（对齐 T12(0)：摘除后大图靠下次重建清旧行、任务重启重绑）。
// projectRowsFromCreds 把项目的资产文本与凭据行合成编辑器行。
function projectRowsFromCreds(p: Project): TargetCredRow[] {
  return rowsFromTargetsAndCreds(p.targets ?? "", p.credentials ?? []);
}

// ProjectTestAssetsCard：项目默认测试资产 + 凭据。批量下发时作为默认值带出，
// 任务里再改不回写这里（与项目约束同口径）。放在操作约束之前，先资产后边界。
function ProjectTestAssetsCard({
  project,
  onSaved,
}: {
  project: Project;
  /** 保存成功后把最新的 project 回传给详情页：批量下发弹窗读的是 p.targets，
   *  不回传就会一直用旧值——这正是「改了测试资产，下发列表里没有」的原因。 */
  onSaved: (next: Project) => void;
}) {
  const [rows, setRows] = React.useState<TargetCredRow[]>(() => projectRowsFromCreds(project));
  const [raw, setRaw] = React.useState(project.targets ?? "");
  const [invalid, setInvalid] = React.useState<string[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);
  // 文本框被改过但还没点「解析」：保存时以文本为准，否则新粘的资产会被丢掉。
  const [rawDirty, setRawDirty] = React.useState(false);

  React.useEffect(() => {
    setRows(projectRowsFromCreds(project));
    setRaw(project.targets ?? "");
    setDirty(false);
    // 只在切换项目时重置；同一项目保存后的本地状态不该被父级刷新覆盖。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project.id]);

  async function save() {
    setSaving(true);
    try {
      // 行是保存时的权威数据：只存文本框原文的话，删掉的行会在刷新后
      // 按 targets 重新长出来（凭据没了但资产还在）。
      // 例外：文本框改过却没点解析——这时文本才是用户最新的输入，以它为准。
      const effective = rawDirty ? rowsWithRaw(raw, rows) : rows;
      const updated = await api.updateProject(project.id, {
        targets: rowsToTargets(effective).join("\n"),
        credentials: rowsToCredentials(effective),
      });
      setDirty(false);
      onSaved(updated);
      toast.success("项目测试资产已保存，批量下发时作为默认值");
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="rounded-xl border p-4">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div>
          <p className="text-sm font-medium">测试资产（项目默认）</p>
          <p className="text-muted-foreground mt-1 text-xs">
            一行一个资产，行内填账号密码；同一资产多套口令点「＋」。凭据写入目标资产 auth，执行者用 list_assets 读取。
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void save()} disabled={saving || !dirty}>
          {saving ? "保存中…" : "保存资产"}
        </Button>
      </div>
      <TargetCredentialEditor
        rows={rows}
        onChange={(next) => {
          setRows(next);
          setDirty(true);
        }}
        raw={raw}
        onRawChange={(next) => {
          setRaw(next);
          setDirty(true);
          setRawDirty(true);
        }}
        onParsed={() => {
          setRawDirty(false);
          setDirty(true);
        }}
        invalid={invalid}
        onInvalidChange={setInvalid}
        disabled={saving}
        rawRows={4}
        hideLabel
      />
    </div>
  );
}

// ProjectConstraintsCard：项目级操作约束（批量下发时复制进每个新任务的
// task_constraints）。创建项目时录入过的会在这里显示，可继续增删改后保存。
function ProjectConstraintsCard({ projectID }: { projectID: number }) {
  const [items, setItems] = React.useState<ConstraintItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);

  React.useEffect(() => {
    let disposed = false;
    api
      .projectConstraints(projectID)
      .then((r) => {
        if (disposed) return;
        setItems((r.constraints ?? []).map((c) => ({ kind: c.kind as ConstraintItem["kind"], text: c.text })));
        setDirty(false);
      })
      .catch(() => {})
      .finally(() => {
        if (!disposed) setLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [projectID]);

  async function save() {
    setSaving(true);
    try {
      const r = await api.setProjectConstraints(projectID, items);
      setItems((r.constraints ?? []).map((c) => ({ kind: c.kind as ConstraintItem["kind"], text: c.text })));
      setDirty(false);
      toast.success("项目约束已保存，之后下发的任务会继承");
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="rounded-xl border p-4">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div>
          <p className="text-sm font-medium">操作约束（项目默认边界）</p>
          <p className="text-muted-foreground mt-1 text-xs">
            批量下发时逐条复制进每个新任务的约束表；任务内后续增删不回写这里。
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void save()} disabled={saving || loading || !dirty}>
          {saving ? "保存中…" : "保存约束"}
        </Button>
      </div>
      {loading ? (
        <p className="text-muted-foreground text-sm">加载中…</p>
      ) : (
        <ConstraintEditor
          items={items}
          onChange={(next) => {
            setItems(next);
            setDirty(true);
          }}
          disabled={saving}
          rawRows={3}
          hideLabel
        />
      )}
    </div>
  );
}

function TasksTab({ tasks, onChanged }: { tasks: Task[]; onChanged: () => void }) {
  const [detaching, setDetaching] = React.useState<string | null>(null);
  // 分页：一页 20 条（1020 个任务的项目里全量渲染会把页面拖死）。
  const TASK_PAGE_SIZE = 20;
  const [taskPage, setTaskPage] = React.useState(0);

  async function detach(taskId: string) {
    setDetaching(taskId);
    try {
      await api.attachTaskProject(taskId, null);
      toast.success("已移出项目", {
        description: "投影正在后台更新，稍后自动反映最新归属。",
        duration: 6000,
      });
      onChanged();
    } catch (e) {
      toast.error("移出失败：" + (e as Error).message);
    } finally {
      setDetaching(null);
    }
  }

  const orderedTasks = React.useMemo(
    () => [...tasks].sort((a, b) => taskOrderRank(a) - taskOrderRank(b) || Number(b.id) - Number(a.id)),
    [tasks],
  );
  const taskPageCount = Math.max(1, Math.ceil(orderedTasks.length / TASK_PAGE_SIZE));
  const safePage = Math.min(taskPage, taskPageCount - 1);
  const pagedTasks = orderedTasks.slice(safePage * TASK_PAGE_SIZE, safePage * TASK_PAGE_SIZE + TASK_PAGE_SIZE);
  React.useEffect(() => {
    setTaskPage(0); // 任务集合变化（批量下发/删除）后回第一页
  }, [tasks.length]);

  if (tasks.length === 0) {
    return (
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <DatabaseIcon />
          </EmptyMedia>
          <EmptyTitle>项目下还没有任务</EmptyTitle>
          <EmptyDescription>用右上角「批量下发」贴一行一个资产创建任务。</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }
  return (
    <div className="rounded-xl border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>任务</TableHead>
            <TableHead className="w-28">状态</TableHead>
            <TableHead className="w-24 text-center">目标 达成/总</TableHead>
            <TableHead className="w-28 text-center">漏洞 严/高/中/低</TableHead>
            <TableHead className="w-20 text-center">Token</TableHead>
            <TableHead className="w-28">创建时间</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedTasks.map((t) => {
            const f = t.findings;
            const ftotal = f ? f.critical + f.high + f.medium + f.low : 0;
            return (
              <TableRow key={t.id}>
                <TableCell className="max-w-80">
                  <Link
                    href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                    className="block truncate rounded-sm hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    title={t.description}
                  >
                    #{t.id} {t.description}
                  </Link>
                </TableCell>
                <TableCell>
                  <StatusBadge domain="task" value={t.status} dot />
                </TableCell>
                <TableCell className="text-muted-foreground text-center text-xs tabular-nums">
                  {typeof t.goals_total === "number" && t.goals_total > 0 ? `${t.goals_met}/${t.goals_total}` : "—"}
                </TableCell>
                <TableCell className="text-center text-xs tabular-nums">
                  {f && ftotal > 0 ? (
                    <span title="严重 / 高 / 中 / 低">
                      <span className="text-rose-600 dark:text-rose-400">{f.critical}</span>
                      <span className="text-muted-foreground">/</span>
                      <span className="text-red-600 dark:text-red-400">{f.high}</span>
                      <span className="text-muted-foreground">/</span>
                      <span className="text-amber-600 dark:text-amber-400">{f.medium}</span>
                      <span className="text-muted-foreground">/</span>
                      <span className="text-slate-600 dark:text-slate-400">{f.low}</span>
                    </span>
                  ) : (
                    <span className="text-muted-foreground">0</span>
                  )}
                </TableCell>
                <TableCell className="text-muted-foreground text-center text-xs tabular-nums">
                  {fmtToken((t.tokens?.input_tokens ?? 0) + (t.tokens?.output_tokens ?? 0))}
                </TableCell>
                <TableCell className="text-muted-foreground text-xs tabular-nums">{fmtDateTime(t.created_unix)}</TableCell>
                <TableCell className="w-16 text-right">
                  <Button
                    variant="ghost"
                    size="xs"
                    className="text-muted-foreground hover:text-destructive"
                    onClick={() => detach(t.id)}
                    disabled={detaching === t.id}
                    title="移出本项目（任务保留）"
                  >
                    {detaching === t.id ? "移出中…" : "移出"}
                  </Button>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      {taskPageCount > 1 && (
        <div className="border-t p-2">
          <PagerBar
            page={safePage + 1}
            pageCount={taskPageCount}
            total={orderedTasks.length}
            unit="个任务"
            onPage={(p) => setTaskPage(p - 1)}
          />
        </div>
      )}
    </div>
  );
}

// OverviewTab 项目 finding 汇总 + 基础信息 + 报告设置（T19）。
function OverviewTab({
  detail,
  templates,
  onProjectChanged,
}: {
  detail: ProjectDetail;
  templates: ReportTemplate[];
  onProjectChanged: (next: Project) => void;
}) {
  const f = detail.stats.findings;
  const g = (k: string) => f[k] ?? 0;
  const cards: { key: string; label: string; cls: string }[] = [
    { key: "critical", label: "严重", cls: "text-rose-600 dark:text-rose-400" },
    { key: "high", label: "高危", cls: "text-red-600 dark:text-red-400" },
    { key: "medium", label: "中危", cls: "text-amber-600 dark:text-amber-400" },
    { key: "low", label: "低危", cls: "text-slate-600 dark:text-slate-400" },
  ];
  const p = detail.project;
  const bound = p.report_template_id ? templates.find((t) => t.id === p.report_template_id) : null;
  return (
    <div className="grid gap-4">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {cards.map((c) => (
          <div key={c.key} className="rounded-xl border p-4">
            <p className="text-muted-foreground text-xs">{c.label}</p>
            <p className={`mt-1 font-semibold text-2xl tabular-nums ${c.cls}`}>{g(c.key)}</p>
          </div>
        ))}
      </div>
      <div className="rounded-xl border p-4 text-sm">
        <p className="text-muted-foreground">
          创建时间：{new Date(detail.project.created_at).toLocaleString("zh-CN")} · 更新时间：
          {new Date(detail.project.updated_at).toLocaleString("zh-CN")} · 并发由全局任务并发统一控制 ·
          跨任务阅读者：{detail.project.observer_enabled ? "开（项目内跨任务勾连 + hint）" : "关"} · 使用跨项目：
          {p.reader_enabled ? "开" : "关"} · 被其它项目可见：{p.reader_visible ? "开" : "关"}
        </p>
        <p className="text-muted-foreground mt-2">
          自动写报告：
          {p.auto_report && p.auto_report_tasks
            ? "开（每个任务各一份 + 全部收官后项目汇总）"
            : p.auto_report_tasks
              ? "开（每个任务各一份，有漏洞才生成）"
              : p.auto_report
                ? "开（全部任务收官后按下方模板生成）"
                : "关"}
        </p>
      </div>
      <ProjectTestAssetsCard project={p} onSaved={onProjectChanged} />
      <ProjectConstraintsCard projectID={p.id} />
      <div className="flex items-center justify-between gap-4 rounded-xl border p-4 text-sm">
        <div className="min-w-0">
          <p className="text-muted-foreground text-xs">项目报告模板</p>
          <p className="mt-1 truncate">
            {bound ? (
              <span title={bound.name}>{bound.name}</span>
            ) : p.report_template_id ? (
              <span className="text-muted-foreground">模板 #{p.report_template_id}（未在模板列表，可能已删除→按默认链）</span>
            ) : (
              <span className="text-muted-foreground">默认模板链（未绑定专属模板）</span>
            )}
          </p>
        </div>
        {p.report_template_id && (
          <Button
            variant="outline"
            size="sm"
            className="shrink-0"
            onClick={() => {
              // 报告中心 T21 会读取 query 预填；本棒只负责带上跳转参数。
              window.location.href = `/system/report?project_id=${p.id}&template_id=${p.report_template_id}`;
            }}
          >
            用此模板生成报告
          </Button>
        )}
      </div>
    </div>
  );
}
