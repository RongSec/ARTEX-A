"use client";

import * as React from "react";

import { EyeIcon, EyeOffIcon, PlusIcon, ShieldCheckIcon, TargetIcon, Trash2Icon } from "lucide-react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { Asset, TaskScopeRow } from "@/lib/types";

// 测试范围一条的显示值：域名 / 网段 / 公司。
function scopeValue(row: TaskScopeRow): string {
  if (row.value) return row.value;
  if (row.domain) return row.domain;
  if (row.net) return row.net;
  if (row.company_id) return row.company_name?.trim() ? row.company_name : `企业 #${row.company_id}`;
  return "—";
}

const SCOPE_KIND_LABELS: Record<TaskScopeRow["kind"], string> = {
  company: "公司",
  root_domain: "根域名",
  subdomain: "子域名",
  service: "URL",
  ip: "IP",
  cidr: "网段",
  icp: "ICP",
  keyword: "关键词",
};

const SCOPE_SOURCE_LABELS: Record<TaskScopeRow["source"], string> = {
  auto: "自动",
  agent: "Agent",
  manual: "手动",
};

const SCOPE_STATE_LABELS: Record<string, string> = {
  approved: "已批准",
  pending: "待审批",
  rejected: "已拒绝",
};

// ---- 测试范围（授权边界 + 覆盖度口径，不自动生成测试资产） ----

export function TaskScopeCard({ taskId, onChanged }: { taskId: string; onChanged?: () => void }) {
  const [scope, setScope] = React.useState<TaskScopeRow[]>([]);
  const [scopeKind, setScopeKind] = React.useState<TaskScopeRow["kind"]>("root_domain");
  const [scopeValueInput, setScopeValueInput] = React.useState("");
  const [scopeBusy, setScopeBusy] = React.useState(false);
  const [scopeErr, setScopeErr] = React.useState("");

  const loadScope = React.useCallback(async () => {
    try {
      const resp = await api.taskScope(taskId);
      setScope(resp.scope);
    } catch {
      // 忽略：无 asset store 时接口 503，范围卡片自然为空
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadScope();
    const timer = setInterval(() => {
      if (!document.hidden) void loadScope();
    }, 5000);
    return () => clearInterval(timer);
  }, [loadScope]);

  const addScope = async () => {
    const value = scopeValueInput.trim();
    if (!value) return;
    setScopeBusy(true);
    setScopeErr("");
    try {
      await api.addTaskScope(taskId, scopeKind, value);
      setScopeValueInput("");
      await loadScope();
      onChanged?.();
    } catch (e) {
      setScopeErr(e instanceof Error ? e.message : "添加失败");
    } finally {
      setScopeBusy(false);
    }
  };

  const removeScope = async (row: TaskScopeRow) => {
    setScope((prev) => prev.filter((s) => s.id !== row.id));
    try {
      await api.deleteTaskScope(taskId, row.id);
      onChanged?.();
    } catch {
      await loadScope(); // 删除失败：重新拉取还原
    }
  };

  // 人工审批超基线 pending 范围：approve/reject 后刷新列表（egress 30s 内自动生效）。
  const reviewScope = async (row: TaskScopeRow, state: "approved" | "rejected") => {
    setScopeBusy(true);
    setScopeErr("");
    try {
      if (state === "approved") await api.approveTaskScope(taskId, row.id);
      else await api.rejectTaskScope(taskId, row.id);
      await loadScope();
      onChanged?.();
    } catch (e) {
      setScopeErr(e instanceof Error ? e.message : "审批失败");
    } finally {
      setScopeBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-emerald-500" /> 测试范围
          <span className="text-muted-foreground text-xs font-normal">
            （授权边界 + 覆盖度分母，共 {scope.length} 条；不会自动生成测试资产）
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {/* 新增表单 */}
        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect
            size="sm"
            value={scopeKind}
            onChange={(e) => setScopeKind(e.target.value as TaskScopeRow["kind"])}
          >
            <NativeSelectOption value="root_domain">根域名</NativeSelectOption>
            <NativeSelectOption value="subdomain">子域名</NativeSelectOption>
            <NativeSelectOption value="service">URL</NativeSelectOption>
            <NativeSelectOption value="ip">IP</NativeSelectOption>
            <NativeSelectOption value="cidr">网段</NativeSelectOption>
            <NativeSelectOption value="icp">ICP</NativeSelectOption>
            <NativeSelectOption value="keyword">关键词</NativeSelectOption>
            <NativeSelectOption value="company">公司</NativeSelectOption>
          </NativeSelect>
          <Input
            className="h-7 w-56 text-sm"
            placeholder={
              scopeKind === "company"
                ? "公司名或 id"
                : scopeKind === "service"
                  ? "如 https://host:8443/path"
                  : scopeKind === "ip" || scopeKind === "cidr"
                    ? "如 10.0.0.1 或 10.0.0.0/24"
                    : scopeKind === "icp"
                      ? "如 京ICP备12345678号-1"
                      : scopeKind === "keyword"
                        ? "如 企业名称关键词"
                        : "如 example.com"
            }
            value={scopeValueInput}
            onChange={(e) => setScopeValueInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void addScope();
            }}
            disabled={scopeBusy}
          />
          <Button
            size="sm"
            variant="outline"
            disabled={scopeBusy || !scopeValueInput.trim()}
            onClick={() => void addScope()}
          >
            <PlusIcon className="size-3.5" /> 添加
          </Button>
          {scopeErr && <span className="text-xs text-red-500">{scopeErr}</span>}
        </div>
        {/* 范围列表 */}
        {scope.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            {scope.map((row) => (
              <div key={row.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                  {SCOPE_KIND_LABELS[row.kind]}
                </span>
                <span className="min-w-0 flex-1 truncate font-mono text-xs">{scopeValue(row)}</span>
                <span className="text-muted-foreground shrink-0 text-xs">{SCOPE_SOURCE_LABELS[row.source]}</span>
                <Badge
                  variant="outline"
                  className={
                    row.state === "pending"
                      ? "shrink-0 border-amber-300 text-amber-700"
                      : row.state === "rejected"
                        ? "shrink-0 border-red-300 text-red-600"
                        : "shrink-0 border-emerald-300 text-emerald-700"
                  }
                >
                  {SCOPE_STATE_LABELS[row.state ?? "approved"] ?? row.state}
                </Badge>
                {row.state === "pending" && row.task_id.toString() === taskId ? (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-6 shrink-0 px-1.5 text-xs"
                      disabled={scopeBusy}
                      onClick={() => void reviewScope(row, "approved")}
                    >
                      批准
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5 text-xs text-red-600"
                      disabled={scopeBusy}
                      onClick={() => void reviewScope(row, "rejected")}
                    >
                      拒绝
                    </Button>
                  </>
                ) : null}
                {row.task_id.toString() === taskId ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    onClick={() => void removeScope(row)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                ) : (
                  <span className="text-muted-foreground shrink-0 text-xs">继承</span>
                )}
              </div>
            ))}
          </div>
        ) : (
          <p className="text-muted-foreground text-sm">
            暂无测试范围。范围是授权边界与覆盖度口径：增删或审批变化会立即通知规划者，但不会自动生成测试资产。
          </p>
        )}
      </CardContent>
    </Card>
  );
}

// ---- 测试资产（创建时登记 / 人工维护） ----

let taskAssetRowSeq = 0;
let taskAssetGroupSeq = 0;

function newTaskAssetGroupId(): string {
  taskAssetGroupSeq += 1;
  return `task-asset-group-${taskAssetGroupSeq}`;
}

type TaskAssetRow = {
  key: string;
  /** 同一资产的多条凭据共享 groupId：左侧资产只在第一条显示，改目标同步整组。 */
  groupId: string;
  assetId?: number;
  /** 载入时的资产名；用来发现「目标被改成了另一个资产」。 */
  original?: string;
  target: string;
  username: string;
  password: string;
  /** 原 auth 条目，保存时保留 type/token/description 等未在卡片里展示的字段。 */
  raw?: Record<string, unknown>;
};

function blankTaskAssetRow(patch: Partial<TaskAssetRow> = {}): TaskAssetRow {
  taskAssetRowSeq += 1;
  return {
    key: `task-asset-${taskAssetRowSeq}`,
    groupId: patch.groupId ?? newTaskAssetGroupId(),
    target: "",
    username: "",
    password: "",
    ...patch,
  };
}

// authItemsFromRows 把同一资产的多条凭据行合成 assets.auth：
// 一行一条凭据，保留原条目里未展示的字段；账号密码都被清空且没有其它凭据内容的行丢弃。
function authItemsFromRows(rows: TaskAssetRow[]): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const row of rows) {
    const item: Record<string, unknown> = { ...(row.raw ?? {}) };
    const username = row.username.trim();
    const password = row.password.trim();
    if (username) item.username = username;
    else delete item.username;
    if (password) item.password = password;
    else delete item.password;
    if (!item.type) item.type = "password";
    const hasCredential = ["username", "password", "token", "cookie", "key"].some((k) => {
      const v = item[k];
      return typeof v === "string" ? v.trim() !== "" : v !== undefined && v !== null && v !== "";
    });
    if (!hasCredential) continue;
    out.push(item);
  }
  return out;
}

// assetTarget 取资产的展示值：IP 优先，其次 URL、域名。
function assetTarget(a: Asset): string {
  // service 的 ip 是 URL 解析出来的宿主机，填的是 IP 时优先显示 URL ——
  // 「https://140.207.94.177」被显示成「140.207.94.177」就是最小范围丢失的观感来源。
  if ((a.type === "service" || a.type === "endpoint") && a.url) return a.url;
  return a.ip || a.url || a.domain || a.root_domain || "";
}

// assetPayloadFor 按目标文本推断资产类型，供 POST /api/assets 的 Upsert 使用。
// 类型值必须与后端 insertAssets 的 switch 一致（HTTP 资产是 service 不是 http）。
function assetPayloadFor(target: string): Record<string, unknown> {
  if (/^https?:\/\//i.test(target)) return { type: "service", url: target };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) return { type: "ip", ip: target };
  return { type: "root_domain", domain: target };
}

// TaskTestAssetsCard 把该任务的资产与凭据做成一张可编辑卡片：
//   - 删掉某资产的全部行：从任务解绑（资产行本身保留，可能被别的任务引用）；
//   - 同一资产多套账号密码：多行共用同一个 assetId / target，保存时整段替换 auth；
//   - 已有资产：整段替换 auth（改密码要顶掉旧条目，Upsert 会合并）；
//   - 新行：按目标类型 Upsert 并挂到本任务。
// 增删都会通知规划者；测试资产不会被范围自动生成，范围也不会因加资产而改动。
export function TaskTestAssetsCard({ taskId, onChanged }: { taskId: string; onChanged?: () => void }) {
  const [rows, setRows] = React.useState<TaskAssetRow[]>([]);
  const [initialAssetIds, setInitialAssetIds] = React.useState<number[]>([]);
  const [revealed, setRevealed] = React.useState<Record<string, boolean>>({});
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      // declared=1：只包含创建时登记（task）与人工新增（manual）的测试资产。
      // 测试资产是显式目标来源，不是情报仓库；范围不再自动物化测试资产。
      const r = await api.taskAssets(taskId, "", 200, 0, true);
      const next: TaskAssetRow[] = [];
      const ids: number[] = [];
      for (const a of (r.assets ?? []).filter((asset) => asset.type !== "endpoint")) {
        const target = assetTarget(a);
        if (!target) continue;
        ids.push(a.id);
        const groupId = `asset-group-${a.id}`;
        const auths = a.auth ?? [];
        if (auths.length === 0) {
          next.push(blankTaskAssetRow({ groupId, assetId: a.id, original: target, target }));
          continue;
        }
        // 同一资产的 auth 是凭据池：每条凭据一行，不能只取第一条。
        for (const auth of auths) {
          next.push(
            blankTaskAssetRow({
              groupId,
              assetId: a.id,
              original: target,
              target,
              username: String(auth.username ?? ""),
              password: String(auth.password ?? ""),
              raw: auth,
            }),
          );
        }
      }
      setRows(next.length > 0 ? next : [blankTaskAssetRow()]);
      setInitialAssetIds(ids);
      setRevealed({});
    } catch {
      // 瞬时错误不打断页面
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  function updateRow(key: string, patch: Partial<TaskAssetRow>) {
    setRows((current) => current.map((row) => (row.key === key ? { ...row, ...patch } : row)));
  }

  function updateTarget(groupId: string, target: string) {
    // 同一资产的多条凭据共用目标：改目标同步到该资产所有凭据行。
    setRows((current) => current.map((r) => (r.groupId === groupId ? { ...r, target } : r)));
  }

  function addAsset() {
    setRows((current) => [...current, blankTaskAssetRow()]);
  }

  function addCredential(groupId: string) {
    setRows((current) => {
      const source = current.find((r) => r.groupId === groupId);
      if (!source) return current;
      let insertAt = current.length;
      for (let i = current.length - 1; i >= 0; i--) {
        if (current[i].groupId === groupId) {
          insertAt = i + 1;
          break;
        }
      }
      const next = [...current];
      next.splice(
        insertAt,
        0,
        blankTaskAssetRow({
          groupId,
          assetId: source.assetId,
          original: source.original,
          target: source.target,
        }),
      );
      return next;
    });
  }

  function removeRow(key: string) {
    setRows((current) => {
      const next = current.filter((row) => row.key !== key);
      return next.length > 0 ? next : [blankTaskAssetRow()];
    });
  }

  function toggleReveal(key: string) {
    setRevealed((current) => ({ ...current, [key]: !current[key] }));
  }

  const activeRows = rows.filter((row) => row.target.trim() !== "");
  const activeAssetIds = new Set(
    activeRows.map((row) => row.assetId).filter((id): id is number => typeof id === "number"),
  );
  const removedAssetCount = initialAssetIds.filter((id) => !activeAssetIds.has(id)).length;
  const dirty = removedAssetCount > 0 || activeRows.length > 0;

  const assetGroups: { groupId: string; rows: TaskAssetRow[] }[] = [];
  const groupIndex = new Map<string, number>();
  for (const row of rows) {
    let index = groupIndex.get(row.groupId);
    if (index === undefined) {
      index = assetGroups.length;
      groupIndex.set(row.groupId, index);
      assetGroups.push({ groupId: row.groupId, rows: [] });
    }
    assetGroups[index].rows.push(row);
  }

  async function save() {
    setSaving(true);
    setErr("");
    try {
      const validRows = rows.filter((row) => row.target.trim() !== "");
      const keptIds = new Set<number>();
      for (const row of validRows) {
        if (row.assetId) keptIds.add(row.assetId);
      }
      for (const id of initialAssetIds) {
        if (!keptIds.has(id)) await api.detachTaskAsset(taskId, id);
      }

      // 同一目标的新增行归并到已有资产；已有资产的同 assetId 多行归为一组。
      const idByTarget = new Map<string, number>();
      for (const row of validRows) {
        if (row.assetId) idByTarget.set(row.target.trim().toLowerCase(), row.assetId);
      }
      const groups = new Map<
        string,
        { assetId?: number; original?: string; target: string; rows: TaskAssetRow[] }
      >();
      for (const row of validRows) {
        const target = row.target.trim();
        const targetKey = target.toLowerCase();
        const assetId = row.assetId ?? idByTarget.get(targetKey);
        const key = assetId ? `id:${assetId}` : `target:${targetKey}`;
        const group = groups.get(key);
        if (group) {
          group.rows.push(row);
          if (group.original === undefined && row.original !== undefined) group.original = row.original;
        } else {
          groups.set(key, {
            assetId,
            original: row.original,
            target,
            rows: [row],
          });
        }
      }

      for (const group of groups.values()) {
        const target = group.rows[0].target.trim();
        const auth = authItemsFromRows(group.rows);
        if (group.assetId) {
          if (group.original && group.original !== target) {
            // 目标被改成另一个资产：旧资产解绑（行本身保留），新目标重新 Upsert 挂上来。
            await api.detachTaskAsset(taskId, group.assetId);
            await api.createAssets(Number(taskId), [{ ...assetPayloadFor(target), auth }]);
          } else {
            await api.setAssetAuth(group.assetId, auth);
          }
        } else {
          await api.createAssets(Number(taskId), [{ ...assetPayloadFor(target), auth }]);
        }
      }
      toast.success("测试资产已保存");
      await load();
      onChanged?.();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <TargetIcon className="size-4 text-emerald-500" /> 测试资产
          <span className="text-muted-foreground text-xs font-normal">
            （创建任务时登记、人工维护；用 list_assets 读取。测试范围不会自动生成测试资产）
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {loading ? (
          <p className="text-muted-foreground text-sm">加载中…</p>
        ) : (
          <>
            <div className="text-muted-foreground grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)_2rem] gap-2 text-xs">
              <span>资产</span>
              <span>用户名</span>
              <span>密码</span>
              <span />
            </div>
            {assetGroups.map((group, groupIdx) => {
              const first = group.rows[0];
              const isLastGroup = groupIdx === assetGroups.length - 1;
              return (
                <React.Fragment key={group.groupId}>
                  {group.rows.map((row, rowIndex) => (
                    <div
                      key={row.key}
                      className="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)_2rem] items-center gap-2"
                    >
                      {rowIndex === 0 ? (
                        <Input
                          value={row.target}
                          onChange={(e) => updateTarget(group.groupId, e.target.value)}
                          placeholder="10.0.0.5 / https://host:8443"
                          disabled={saving}
                        />
                      ) : (
                        <div className="relative h-8" aria-hidden="true">
                          <span className="border-border absolute -top-2 left-2 h-[calc(50%+0.5rem)] w-3 rounded-bl border-b border-l" />
                        </div>
                      )}
                      <Input
                        value={row.username}
                        onChange={(e) => updateRow(row.key, { username: e.target.value })}
                        placeholder="用户名"
                        disabled={saving}
                        autoComplete="off"
                      />
                      <div className="relative">
                        <Input
                          value={row.password}
                          onChange={(e) => updateRow(row.key, { password: e.target.value })}
                          placeholder="密码"
                          type={revealed[row.key] ? "text" : "password"}
                          disabled={saving}
                          autoComplete="new-password"
                          className="pr-8"
                        />
                        <Button
                          type="button"
                          size="icon-xs"
                          variant="ghost"
                          className="text-muted-foreground hover:text-foreground absolute top-1/2 right-1 -translate-y-1/2"
                          onClick={() => toggleReveal(row.key)}
                          disabled={saving}
                          aria-label={revealed[row.key] ? "隐藏密码" : "显示密码"}
                          title={revealed[row.key] ? "隐藏密码" : "显示密码"}
                        >
                          {revealed[row.key] ? <EyeOffIcon /> : <EyeIcon />}
                        </Button>
                      </div>
                      <Button
                        type="button"
                        size="icon-sm"
                        variant="ghost"
                        onClick={() => removeRow(row.key)}
                        disabled={saving}
                        aria-label="删除这条凭据"
                        title="删除这条凭据"
                      >
                        <Trash2Icon />
                      </Button>
                    </div>
                  ))}
                  <div className="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)_2rem] items-center gap-2">
                    {isLastGroup ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="text-muted-foreground hover:text-foreground h-7 justify-self-start px-2 text-xs"
                        onClick={addAsset}
                        disabled={saving}
                        aria-label="添加资产"
                      >
                        <PlusIcon data-icon="inline-start" /> 添加资产
                      </Button>
                    ) : (
                      <span />
                    )}
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="text-muted-foreground hover:text-foreground col-span-2 h-7 justify-self-start px-2 text-xs"
                      onClick={() => addCredential(group.groupId)}
                      disabled={saving || !first?.target.trim()}
                      aria-label="为当前资产添加凭据"
                    >
                      <PlusIcon data-icon="inline-start" /> 添加凭据
                    </Button>
                    <span />
                  </div>
                </React.Fragment>
              );
            })}
            <div className="flex items-center justify-end gap-2">
              {err && <span className="text-destructive text-xs">{err}</span>}
              <Button type="button" size="sm" variant="outline" onClick={() => void save()} disabled={saving || !dirty}>
                {saving ? "保存中…" : "保存资产"}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              左侧资产只在第一条凭据显示；同一资产多套账号密码点「添加凭据」，新增其他测试资产点下一行最左侧「添加资产」。测试资产增删会立即通知规划者；测试范围只影响授权边界与覆盖度，不会自动往本表写入。凭据写入目标资产
              auth，执行者用 list_assets 读取。
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}