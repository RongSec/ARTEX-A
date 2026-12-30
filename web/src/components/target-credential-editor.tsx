"use client";

// 目标 + 凭据行式编辑器（V12-CREATE-UNIFY）。
//
// 交互（按用户口径）：
//   1) 上方大文本框粘贴所有资产（可混 URL/IP/IP:port/CIDR/域名，一行或逗号分隔）；
//   2) 点「解析」按与后端同语义的 parseTargets 清洗 → 下方一行一个有效资产；
//   3) 每行默认跟「用户名 + 密码」两个输入位；同一资产有多套口令时点该行
//      删除按钮左侧的「添加凭据」加号（或列表下方中间的「添加凭据」）再追加
//      一行该资产（target 相同、凭据不同），从第二行起左侧不再重复显示资产
//      输入，呈横置树状（资产 → 多条凭据）；
//   4) 列表下方最左侧的「添加资产」追加一条全新资产行；行尾垃圾桶删除这一条凭据行。
//
// 提交时：资产列表 = 行内 target 去重；凭据 = 每行一条 {target,type:password,...}。
// 项目创建与任务创建共用，保证两边口径一致。

import * as React from "react";
import { PlusIcon, SearchIcon, Trash2Icon, WandSparklesIcon } from "lucide-react";

import { PagerBar } from "@/components/pager-bar";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { parseTargets } from "@/lib/target-parse";

export interface TargetCredRow {
  target: string;
  username: string;
  password: string;
}

export const EMPTY_TARGET_ROW: TargetCredRow = { target: "", username: "", password: "" };

/** rowsToTargets 返回去重后的资产列表（保持首次出现顺序）。 */
export function rowsToTargets(rows: TargetCredRow[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const r of rows) {
    const t = r.target.trim();
    if (!t || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
  }
  return out;
}

/** rowsFromTargets 把一段资产文本解析成行（模板预置资产带出用，无凭据）。 */
export function rowsFromTargets(text: string): TargetCredRow[] {
  return parseTargets(text).targets.map((t) => ({ ...EMPTY_TARGET_ROW, target: t }));
}

/**
 * rowsFromTargetsAndCreds 把「资产文本 + 凭据行」合成编辑器行（项目默认值带出用）。
 * 文本里出现的资产按原顺序在前；凭据按 target 挂到同名的空行上，同一资产多套
 * 口令就追加多行；只存在于凭据里、文本里没有的资产追加在末尾。
 */
export function rowsFromTargetsAndCreds(
  text: string,
  creds: Record<string, unknown>[] | undefined,
): TargetCredRow[] {
  const rows = rowsFromTargets(text);
  const indexesByTarget = new Map<string, number[]>();
  rows.forEach((r, i) => indexesByTarget.set(r.target, [...(indexesByTarget.get(r.target) ?? []), i]));
  for (const c of creds ?? []) {
    const target = String(c.target ?? "").trim();
    const username = String(c.username ?? "");
    const password = String(c.password ?? "");
    if (!target || (!username && !password)) continue;
    const indexes = indexesByTarget.get(target) ?? [];
    // 优先填该资产第一条还没凭据的行，避免把已有账号覆盖掉。
    const free = indexes.find((i) => !rows[i].username && !rows[i].password);
    if (free !== undefined) {
      rows[free] = { ...rows[free], username, password };
      continue;
    }
    rows.push({ target, username, password });
    indexesByTarget.set(target, [...indexes, rows.length - 1]);
  }
  return rows;
}

/**
 * rowsWithRaw：文本框比行新时，以文本为准重建行（同目标的凭据保留）。
 *
 * 编辑器是「先粘贴文本 → 点解析 → 成行」两步式。用户很可能粘完直接点保存/下发，
 * 没点解析——老逻辑只用 rows，新粘的资产就被静默丢掉（「改了测试资产但下发列表里
 * 没有新行」就是它）。保存/下发前统一调一次：raw 被改过就以 raw 为准。
 */
export function rowsWithRaw(raw: string, rows: TargetCredRow[]): TargetCredRow[] {
  if (!raw.trim()) return rows;
  return rowsFromTargetsAndCreds(raw, rowsToCredentials(rows));
}

/** rowsToCredentials 转成后端 credentials 入参（丢掉没填任何凭据的行）。 */
export function rowsToCredentials(rows: TargetCredRow[]) {
  return rows
    .filter((r) => r.target.trim() && (r.username.trim() || r.password.trim()))
    .map((r) => ({
      target: r.target.trim(),
      type: "password" as const,
      username: r.username.trim(),
      password: r.password.trim(),
    }));
}

interface Props {
  rows: TargetCredRow[];
  onChange: (rows: TargetCredRow[]) => void;
  /** 资产文本域的内容（受控，方便提交前再解析一次）。 */
  raw: string;
  onRawChange: (raw: string) => void;
  /** 解析后被剔除的行（展示给用户看，空数组不渲染）。 */
  invalid?: string[];
  onInvalidChange?: (invalid: string[]) => void;
  /** 解析成功后的提示（可选，父组件接 toast）。 */
  onParsed?: (info: { count: number; duplicate: number; invalid: number }) => void;
  disabled?: boolean;
  /** 文本框行数，默认 6。 */
  rawRows?: number;
  /** 行分页大小，默认 20；一页放不下上千行资产。 */
  pageSize?: number;
  /** 外层已有「资产」标题时置 true，避免标题重复（计数与解析按钮保留）。 */
  hideLabel?: boolean;
}

// TargetCredentialEditor 是受控组件：raw 文本与 rows 都归父组件，避免「解析后
// 再改文本」两边状态打架。解析动作本身也由父组件可复用的 runParse 完成——
// 这里只做 UI 与行操作，保持单一数据源。
export function TargetCredentialEditor({
  rows,
  onChange,
  raw,
  onRawChange,
  invalid = [],
  onInvalidChange,
  pageSize = 20,
  onParsed,
  disabled,
  rawRows = 6,
  hideLabel,
}: Props) {
  function runParse() {
    const r = parseTargets(raw);
    onInvalidChange?.(r.invalid);
    // 保留按 target 匹配到的旧凭据（多账号行也保留），其余按新资产重建。
    const byTarget = new Map<string, TargetCredRow[]>();
    for (const row of rows) {
      const t = row.target.trim();
      if (!t) continue;
      const list = byTarget.get(t) ?? [];
      list.push(row);
      byTarget.set(t, list);
    }
    const next: TargetCredRow[] = [];
    for (const t of r.targets) {
      const existing = byTarget.get(t);
      if (existing && existing.length > 0) next.push(...existing);
      else next.push({ ...EMPTY_TARGET_ROW, target: t });
    }
    onChange(next);
    setPage(0); // 解析后回第一页
    onParsed?.({ count: r.targets.length, duplicate: r.duplicate.length, invalid: r.invalid.length });
  }

  function patch(i: number, next: Partial<TargetCredRow>) {
    onChange(rows.map((row, idx) => (idx === i ? { ...row, ...next } : row)));
  }

  // 同一资产的多条凭据共用左侧资产：改其中一条的目标，同目标的行一起改，
  // 避免把同一资产拆成「旧目标的新凭据 + 新目标的旧凭据」。
  function patchTarget(i: number, nextTarget: string) {
    const oldTarget = rows[i]?.target.trim() ?? "";
    onChange(
      rows.map((row, idx) => {
        if (idx === i) return { ...row, target: nextTarget };
        if (oldTarget && row.target.trim() === oldTarget) return { ...row, target: nextTarget };
        return row;
      }),
    );
  }

  // 行分页：一页 20 条，避免上千行资产把表单撑爆。提交仍用完整 rows。
  // 搜索框按 资产/用户名/密码 过滤（不区分大小写），分页基于过滤结果；
  // 编辑仍按全局行号 patch 回完整 rows。
  const [filter, setFilter] = React.useState("");
  const f = filter.trim().toLowerCase();
  const indexed = rows.map((row, gi) => ({ row, gi }));
  const filtered = f
    ? indexed.filter(({ row }) =>
        [row.target, row.username, row.password].some((v) => (v ?? "").toLowerCase().includes(f)),
      )
    : indexed;
  const [page, setPage] = React.useState(0);
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const pageRows = filtered.slice(safePage * pageSize, safePage * pageSize + pageSize);
  const gotoPage = (p: number) => setPage(Math.max(0, Math.min(p, pageCount - 1)));

  // 当前页内同一资产只在第一条凭据显示左侧资产输入；后续行留树状连接线。
  const pageTargetSeen = new Set<string>();
  const visibleRows = pageRows.map(({ row, gi }) => {
    const target = row.target.trim();
    const showTarget = !target || !pageTargetSeen.has(target);
    if (target) pageTargetSeen.add(target);
    return { row, gi, showTarget };
  });

  // 列表下方最左侧「添加资产」：追加一条全新资产行（清空搜索，保证新行可见）。
  function addAsset() {
    setFilter("");
    const next = [...rows, { ...EMPTY_TARGET_ROW }];
    onChange(next);
    setPage(Math.floor(rows.length / pageSize));
  }

  // 给指定资产追加一条凭据行：插到该资产已有凭据行的末尾，避免把同一资产的
  // 凭据组拆开；清空搜索保证新行可见。
  function addCredentialFor(rowIndex: number) {
    const target = rows[rowIndex]?.target.trim() ?? "";
    if (!target) return;
    let lastIdx = rowIndex;
    for (let i = rows.length - 1; i >= 0; i -= 1) {
      if (rows[i]?.target.trim() === target) {
        lastIdx = i;
        break;
      }
    }
    setFilter("");
    const next = [...rows];
    next.splice(lastIdx + 1, 0, { ...EMPTY_TARGET_ROW, target });
    onChange(next);
    setPage(Math.floor((lastIdx + 1) / pageSize));
  }

  // 列表下方中间「添加凭据」：给最后一个已填写的资产追加一套账号密码。
  function addCredential() {
    let lastIdx = -1;
    for (let i = rows.length - 1; i >= 0; i -= 1) {
      if (rows[i]?.target.trim()) {
        lastIdx = i;
        break;
      }
    }
    if (lastIdx < 0) return;
    addCredentialFor(lastIdx);
  }

  function remove(i: number) {
    onChange(rows.filter((_, idx) => idx !== i));
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-3">
        {hideLabel ? (
          <span />
        ) : (
          <Label htmlFor="target-cred-raw">资产</Label>
        )}
        <div className="flex items-center gap-2">
          <span className="text-muted-foreground text-xs tabular-nums">
            {rowsToTargets(rows).length > 0 ? `${rowsToTargets(rows).length} 个资产` : "粘贴后点解析"}
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1 px-2 text-xs"
            onClick={runParse}
            disabled={disabled || !raw.trim()}
          >
            <WandSparklesIcon className="h-3 w-3" />
            解析
          </Button>
        </div>
      </div>
      <Textarea
        id="target-cred-raw"
        rows={rawRows}
        className="font-mono text-sm"
        placeholder={"粘贴所有资产，再点「解析」：\nhttp://target-a.example.com\n10.0.0.5\n10.0.0.6:8080\n10.0.0.0/24"}
        value={raw}
        onChange={(e) => onRawChange(e.target.value)}
        disabled={disabled}
      />

      {invalid.length > 0 && (
        <div className="border-destructive/30 bg-destructive/5 rounded-md border px-2 py-1.5">
          <p className="text-destructive text-xs">已剔除（不会建任务）：</p>
          <p className="text-muted-foreground mt-0.5 line-clamp-3 font-mono text-[11px] break-all">
            {invalid.join("  ·  ")}
          </p>
        </div>
      )}

      {rows.length === 0 ? (
        <div className="text-muted-foreground rounded-md border border-dashed px-3 py-4 text-center text-xs">
          解析后这里一行一个资产，每行填账号密码；同一资产多套口令点下方「添加凭据」，新增其他资产点下一行最左侧「添加资产」。
        </div>
      ) : (
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between gap-2">
            <div className="relative">
              <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2" />
              <Input
                aria-label="搜索资产"
                className="h-7 w-64 pl-7 text-xs"
                placeholder="搜索资产 / 用户名 / 密码"
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  setPage(0);
                }}
              />
            </div>
            <span className="text-muted-foreground text-xs tabular-nums">
              {f ? `匹配 ${filtered.length} / ${rows.length}` : ""}
            </span>
          </div>
          <div className="text-muted-foreground grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)_2rem_2rem] gap-1.5 px-0.5 text-[11px]">
            <span>资产</span>
            <span>用户名</span>
            <span>密码</span>
            <span />
            <span />
          </div>
          {visibleRows.map(({ row, gi, showTarget }) => {
            const i = gi;
            return (
            <div
              key={i}
              className="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)_2rem_2rem] items-center gap-1.5"
            >
              {showTarget ? (
                <Input
                  aria-label="资产"
                  className="h-8 font-mono text-xs"
                  placeholder="10.0.0.5 / https://a.example.com"
                  value={row.target}
                  onChange={(e) => patchTarget(i, e.target.value)}
                  disabled={disabled}
                />
              ) : (
                <div className="relative h-8" aria-hidden="true">
                  <span className="border-border absolute -top-1.5 left-2 h-[calc(50%+0.375rem)] w-3 rounded-bl border-b border-l" />
                </div>
              )}
              <Input
                aria-label="用户名"
                className="h-8 font-mono text-xs"
                placeholder="用户名"
                value={row.username}
                onChange={(e) => patch(i, { username: e.target.value })}
                disabled={disabled}
              />
              <Input
                aria-label="密码"
                className="h-8 font-mono text-xs"
                placeholder="密码"
                value={row.password}
                onChange={(e) => patch(i, { password: e.target.value })}
                disabled={disabled}
              />
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    aria-label="为该资产添加凭据"
                    className="text-muted-foreground hover:text-foreground h-8 w-8 p-0"
                    onClick={() => addCredentialFor(i)}
                    disabled={disabled || !row.target.trim()}
                  >
                    <PlusIcon className="h-3.5 w-3.5" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent side="top">
                  {row.target.trim() ? `为 ${row.target.trim()} 添加凭据` : "先填写资产，再添加凭据"}
                </TooltipContent>
              </Tooltip>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label="删除这条凭据"
                className="text-muted-foreground hover:text-destructive h-8 w-8 p-0"
                onClick={() => remove(i)}
                disabled={disabled}
              >
                <Trash2Icon className="h-3.5 w-3.5" />
              </Button>
            </div>
            );
          })}
          <div className="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)_2rem_2rem] items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="text-muted-foreground hover:text-foreground h-7 justify-self-start px-2 text-xs"
              onClick={addAsset}
              disabled={disabled}
              aria-label="添加资产"
            >
              <PlusIcon data-icon="inline-start" /> 添加资产
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="text-muted-foreground hover:text-foreground col-span-2 h-7 justify-self-start px-2 text-xs"
              onClick={addCredential}
              disabled={disabled || !rows.some((r) => r.target.trim())}
              aria-label="添加凭据"
            >
              <PlusIcon data-icon="inline-start" /> 添加凭据
            </Button>
            <span />
            <span />
          </div>
          {pageCount > 1 && (
            <PagerBar page={safePage + 1} pageCount={pageCount} total={filtered.length} onPage={gotoPage} disabled={disabled} />
          )}
        </div>
      )}
    </div>
  );
}
