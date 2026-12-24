import type { Task } from "@/lib/types";

type TaskStatusShape = Pick<Task, "status" | "paused" | "queued" | "budget_exhausted_reason" | "contained">;

/**
 * 已遏制 = 因硬预算耗尽被系统暂停的任务。
 * 后端 DTO 已返回 contained；旧接口/缓存只带 status=paused + budget_exhausted_reason 时也能兜底识别。
 */
export function isTaskContained(task: TaskStatusShape): boolean {
  return (
    !!task.contained ||
    ((task.status === "paused" || !!task.paused) && !!task.budget_exhausted_reason?.trim())
  );
}

/** 展示用状态：把预算耗尽暂停的任务从「已暂停」里拆出来显示为「已遏制」。 */
export function taskDisplayStatus(task: TaskStatusShape): string {
  return isTaskContained(task) ? "contained" : task.status;
}

/**
 * 任务列表统一展示顺序：
 * 运行中 → 已遏制 → 已暂停 → 排队 / 待发车 → 失败 / 超时 → 完成。
 * created（尚未入队/待启动）归入「排队 / 待发车」档，避免掉到末尾。
 */
export function taskStatusOrder(task: TaskStatusShape): number {
  if (task.status === "running") return 0;
  if (isTaskContained(task)) return 1;
  if (task.status === "paused" || task.paused) return 2;
  if (task.status === "queued" || task.status === "queued_departure" || task.queued) return 3;
  if (task.status === "failed" || task.status === "timeout") return 4;
  if (task.status === "done") return 5;
  return 3;
}

/** 任务列表/项目任务树的统一比较器；同档按任务 ID 倒序（新任务在上）。 */
export function compareTasksByLifecycle(left: Task, right: Task): number {
  return taskStatusOrder(left) - taskStatusOrder(right) || Number(right.id) - Number(left.id);
}