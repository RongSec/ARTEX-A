"use client";

// 项目列表页（artex-hs T08）：名称/状态/任务数/finding 分档/并发数 + 建项目对话框。
// 风格照 system/mcp + function/commands 页（shadcn、既有表格/对话框模式，不引新依赖）。

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";
import { ArchiveIcon, ArchiveRestoreIcon, FolderKanbanIcon, InboxIcon, MoreHorizontalIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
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
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { DeleteOptionFields, emptyDeleteOptions } from "@/components/delete-option-fields";
import { ProjectTaskTree } from "./_components/project-task-tree";
import { ProjectFormDialog } from "@/components/project-form-dialog";
import { CreateTaskSheet } from "@/app/(main)/function/tasks/page";
import { TaskTemplateControls } from "@/components/task-template-controls";
import {
  TargetCredentialEditor,
  EMPTY_TARGET_ROW,
  rowsFromTargets,
  rowsToCredentials,
  rowsToTargets,
  type TargetCredRow,
} from "@/components/target-credential-editor";
import { ConstraintEditor, type ConstraintItem } from "@/components/constraint-editor";
import { api } from "@/lib/api";
import type { DeleteTaskOptions, ProjectWithStats, Task, TaskCategory } from "@/lib/types";

// FindingCells finding 分档着色（与任务列表页同一配色口径）。
function FindingCells({ f }: { f: Record<string, number> }) {
  const g = (k: string) => f[k] ?? 0;
  const total = g("critical") + g("high") + g("medium") + g("low");
  if (total === 0) return <span className="text-muted-foreground">0</span>;
  const seg = (n: number, cls: string) => (
    <span className={n > 0 ? cls : "text-muted-foreground"}>{n}</span>
  );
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

export default function ProjectsPage() {
  const [projects, setProjects] = React.useState<ProjectWithStats[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  // 2026-12-14 P5：?task=<id> 来自其它页面的跳转，定位到具体任务。
  const [focusTaskId, setFocusTaskId] = React.useState<string | undefined>(undefined);
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    setFocusTaskId(new URLSearchParams(window.location.search).get("task") ?? undefined);
  }, []);
  const [categories, setCategories] = React.useState<TaskCategory[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [taskCreateOpen, setTaskCreateOpen] = React.useState(false);
  const [deleteTarget, setDeleteTarget] = React.useState<ProjectWithStats | null>(null);

  // 一次拉齐：项目（含统计）+ 全部活任务 + 任务分类（建任务抽屉用）。
  const load = React.useCallback((silent = false) => {
    if (!silent) setLoading(true);
    Promise.all([api.projects(), api.tasks(), api.taskCategories().catch(() => [] as TaskCategory[])])
      .then(([pr, tr, cats]) => {
        setProjects(pr.projects ?? []);
        setTasks(tr.tasks ?? []);
        setCategories(cats);
      })
      .catch((e) => toast.error("加载失败：" + (e as Error).message))
      .finally(() => {
        if (!silent) setLoading(false);
      });
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="p-4 md:p-6">
      <ProjectTaskTree
        projects={projects}
        tasks={tasks}
        loading={loading}
        onCreateProject={() => setCreateOpen(true)}
        onCreateTask={() => setTaskCreateOpen(true)}
        onRefresh={() => load(true)}
        onLocalProjectStatus={(projectId, status) => {
          setProjects((prev) => prev.map((p) => (p.id === projectId ? { ...p, status } : p)));
        }}
        onDeleteProject={setDeleteTarget}
        focusTaskId={focusTaskId}
      />

      <ProjectFormDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onSaved={() => {
          setCreateOpen(false);
          load();
        }}
      />

      <CreateTaskSheet
        tasks={tasks}
        categories={categories}
        open={taskCreateOpen}
        onOpenChange={setTaskCreateOpen}
        hideTrigger
        onCreated={() => {
          setTaskCreateOpen(false);
          load();
        }}
        onCategoriesChanged={load}
      />

      <DeleteProjectDialog
        project={deleteTarget}
        onOpenChange={(o) => {
          if (!o) setDeleteTarget(null);
        }}
        onDeleted={() => {
          setDeleteTarget(null);
          load();
        }}
      />
    </div>
  );
}

// 新建项目表单已抽到 @/components/project-form-dialog（编辑项目复用同一张表单）。
// DeleteProjectDialog 项目删除：清理项与任务删除完全一致（同一个
// DeleteOptionFields），另外多一个「同时删除旗下任务」开关——关掉时任务保留，
// 只是失去项目归属（后端 FK SET NULL），与任务侧的处置动作保持同一套语义。
function DeleteProjectDialog({
  project,
  onOpenChange,
  onDeleted,
}: {
  project: ProjectWithStats | null;
  onOpenChange: (open: boolean) => void;
  onDeleted: () => void;
}) {
  const [options, setOptions] = React.useState<DeleteTaskOptions>(() => ({
    ...emptyDeleteOptions(),
    // 项目级派生数据（情报表、图谱投影）随项目必删，列表里锁定展示。
    delete_intel: true,
    delete_project_graph: true,
    // 项目级汇总报告默认一并清理（可取消）：项目行删掉后 reports.project_id
    // 就成了悬空引用，报告中心按项目分组会显示一个不存在的项目。
    delete_reports: true,
  }));
  const [deleteTasks, setDeleteTasks] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  const open = project !== null;
  const taskCount = project?.stats.task_count ?? 0;

  React.useEffect(() => {
    if (open) {
      setOptions({ ...emptyDeleteOptions(), delete_intel: true, delete_project_graph: true, delete_reports: true });
      setDeleteTasks(false);
    }
  }, [open]);

  const submit = async () => {
    if (!project) return;
    setDeleting(true);
    try {
      const r = await api.deleteProject(project.id, { ...options, delete_tasks: deleteTasks });
      const parts = [`已删除项目「${project.name}」`];
      if (r.tasks_deleted > 0) parts.push(`删除 ${r.tasks_deleted} 个任务`);
      if (r.tasks_kept > 0) parts.push(`${r.tasks_kept} 个任务保留为未分组`);
      toast.success(parts.join("，"));
      if (r.task_errors?.length) {
        toast.warning(`${r.task_errors.length} 个任务未能删除，已保留：${r.task_errors[0]}`);
      }
      onDeleted();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <AlertDialog open={open} onOpenChange={(o) => !deleting && onOpenChange(o)}>
      <AlertDialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
        <AlertDialogHeader>
          <AlertDialogTitle>永久删除项目「{project?.name}」？</AlertDialogTitle>
          <AlertDialogDescription className="break-words">
            该项目下有 {taskCount} 个任务。项目本身删除后不可恢复。
          </AlertDialogDescription>
        </AlertDialogHeader>

        <div className="max-h-[62vh] space-y-4 overflow-y-auto pr-1">
          <div className="flex items-start justify-between gap-3 rounded-lg border p-3">
            <div className="min-w-0">
              <p className="text-sm font-medium">同时删除旗下 {taskCount} 个任务</p>
              <p className="text-muted-foreground mt-1 text-xs">
                关闭时任务会保留，但会失去项目归属（变为未分组），可稍后重新挂到其他项目。
              </p>
            </div>
            <Switch
              checked={deleteTasks}
              onCheckedChange={setDeleteTasks}
              aria-label="同时删除旗下任务"
              disabled={deleting || taskCount === 0}
            />
          </div>

          <DeleteOptionFields
            idPrefix={`project-${project?.id ?? "x"}`}
            options={options}
            onOptionsChange={setOptions}
            disabled={deleting}
            disabledKeys={deleteTasks ? [] : ["delete_assets", "delete_traffic", "delete_files", "delete_sandbox_snapshots", "delete_findings", "delete_evidence", "delete_llm_records"]}
            lockedKeys={["delete_intel", "delete_project_graph"]}
          />
          {taskCount > 0 && !deleteTasks && (
            <p className="text-muted-foreground text-xs">
              任务保留时，资产/流量/文件/漏洞/LLM 记录没有删除对象，仅「情境与复用记录」「项目图谱投影」随项目清除。
            </p>
          )}
        </div>

        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={deleting}
            onClick={(event) => {
              event.preventDefault();
              void submit();
            }}
          >
            {deleting ? "删除中…" : "永久删除"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
