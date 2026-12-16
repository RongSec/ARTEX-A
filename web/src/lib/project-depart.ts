import { api } from "@/lib/api";

export interface ProjectDepartResult {
  ok: number;
  queued: number;
  failed: string[];
}

/**
 * 项目发车：把项目内全部「待发车」任务按全局并发规则启动。
 * 走后端批量 resume 接口（每次最多 100 个），待发车首启由后端自动走 bootstrap；
 * 并发槽不足的任务会进入排队，而不是绕过并发上限。
 */
export async function departProjectTasks(taskIds: string[]): Promise<ProjectDepartResult> {
  const ids = Array.from(new Set(taskIds.map((id) => String(id)).filter(Boolean)));
  const out: ProjectDepartResult = { ok: 0, queued: 0, failed: [] };
  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);
    const r = await api.controlTasksBatch(chunk, "resume");
    for (const item of r.items ?? []) {
      if (item.ok) {
        out.ok += 1;
        if (item.queued) out.queued += 1;
      } else {
        out.failed.push(`#${item.id}${item.error ? `（${item.error}）` : ""}`);
      }
    }
  }
  return out;
}