import type { Task } from "@/lib/types";
import { isTaskContained } from "@/lib/task-order";

export type ProjectStateKey =
  | "archived"
  | "paused"
  | "empty"
  | "running"
  | "contained"
  | "queued_departure"
  | "tasks_paused"
  | "failed"
  | "done"
  | "idle";

export interface ProjectStateView {
  key: ProjectStateKey;
  label: string;
  /** Tailwind text color for the task-tree row. */
  cls: string;
  /** Badge variant for the project detail page. */
  variant: "default" | "secondary" | "outline";
}

/** Terminal tasks never occupy concurrency and will not move on their own. */
export function isTerminalTask(t: Pick<Task, "status">): boolean {
  return t.status === "done" || t.status === "failed" || t.status === "timeout";
}

/**
 * Derive the *displayed* project state from `projects.status` and its tasks.
 *
 * `projects.status` is only an explicit lifecycle flag (active / paused /
 * archived). A manually paused task is not terminal, which previously made a
 * project whose tasks were ALL manually paused still show “进行中”. Keep the
 * persisted project status untouched and derive the label here, shared by the
 * projects list and project detail page.
 */
export function deriveProjectState(projectStatus: string, tasks: Task[]): ProjectStateView {
  if (projectStatus === "archived") {
    return { key: "archived", label: "已归档", cls: "text-muted-foreground", variant: "secondary" };
  }
  if (projectStatus === "paused") {
    return { key: "paused", label: "已暂停（项目）", cls: "text-amber-600", variant: "secondary" };
  }
  if (tasks.length === 0) {
    return { key: "empty", label: "空闲", cls: "text-muted-foreground", variant: "outline" };
  }
  const live = tasks.filter((t) => !isTerminalTask(t));
  if (live.length === 0) {
    const hasFailed = tasks.some((t) => t.status === "failed" || t.status === "timeout");
    const hasDone = tasks.some((t) => t.status === "done");
    if (hasFailed && !hasDone) {
      return { key: "failed", label: "失败 / 超时", cls: "text-red-600 dark:text-red-400", variant: "outline" };
    }
    return { key: "done", label: "已收官", cls: "text-slate-600 dark:text-slate-300", variant: "outline" };
  }
  const isWaiting = (t: Task) => t.status === "queued_departure";
  const isPausedTask = (t: Task) => t.paused || t.status === "paused";
  const isActive = (t: Task) =>
    !isWaiting(t) && !isPausedTask(t) && (t.status === "running" || t.status === "queued" || !!t.queued);
  if (live.some(isActive)) {
    return { key: "running", label: "进行中", cls: "text-emerald-600", variant: "default" };
  }
  if (live.some(isTaskContained)) {
    return { key: "contained", label: "已遏制", cls: "text-red-600 dark:text-red-400", variant: "outline" };
  }
  if (live.every(isWaiting)) {
    return { key: "queued_departure", label: "待发车", cls: "text-sky-600 dark:text-sky-400", variant: "outline" };
  }
  if (live.every(isPausedTask)) {
    return {
      key: "tasks_paused",
      label: "已暂停（任务全部暂停）",
      cls: "text-amber-600 dark:text-amber-400",
      variant: "secondary",
    };
  }
  if (live.some(isPausedTask)) {
    return {
      key: "tasks_paused",
      label: "已暂停（无运行中任务）",
      cls: "text-amber-600 dark:text-amber-400",
      variant: "secondary",
    };
  }
  if (live.some(isWaiting)) {
    return { key: "queued_departure", label: "待发车", cls: "text-sky-600 dark:text-sky-400", variant: "outline" };
  }
  return { key: "idle", label: "待启动", cls: "text-slate-600 dark:text-slate-300", variant: "outline" };
}

/** 项目列表统一展示顺序：运行中 → 已遏制 → 已暂停 → 排队/待发车 → 失败/超时 → 完成。 */
export function projectStateOrder(key: ProjectStateKey): number {
  switch (key) {
    case "running":
      return 0;
    case "contained":
      return 1;
    case "paused":
    case "tasks_paused":
      return 2;
    case "queued_departure":
    case "idle":
      return 3;
    case "failed":
      return 4;
    case "done":
      return 5;
    case "empty":
      return 6;
    case "archived":
      return 7;
  }
}