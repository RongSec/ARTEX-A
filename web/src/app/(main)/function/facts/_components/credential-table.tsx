"use client";

// 第三段「账号与口令」：类型用色点区分，口令默认打码，逐行「显示」只在本地
// state 里切换（不请求明文、不写 localStorage）。

import * as React from "react";

import { CopyIcon, EyeIcon, EyeOffIcon, KeyRoundIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { api } from "@/lib/api";

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { TaskIntelCredential } from "@/lib/types";
import { cn } from "@/lib/utils";

import { EmptyHint, MiniBadge, SectionTitle } from "./shared";

const CRED_TYPES: Record<string, { label: string; dot: string }> = {
  password: { label: "口令", dot: "bg-amber-500" },
  hash: { label: "哈希", dot: "bg-violet-500" },
  token: { label: "令牌", dot: "bg-blue-500" },
  cookie: { label: "Cookie", dot: "bg-emerald-500" },
  key: { label: "密钥", dot: "bg-red-500" },
};

const SOURCE_LABEL: Record<string, string> = {
  finding: "发现",
  fact: "事实",
  asset: "资产",
  manual: "人工",
};

function credType(t: string) {
  return CRED_TYPES[t.toLowerCase()] ?? { label: "其他", dot: "bg-slate-400" };
}

function MaskedSecret({ row, taskId }: { row: TaskIntelCredential; taskId: number | string }) {
  const [shown, setShown] = React.useState(false);
  const [secret, setSecret] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [miss, setMiss] = React.useState(false);
  const hasSecret = Boolean(row.secret_masked);

  let display = "—";
  if (hasSecret) display = shown ? (secret ?? row.secret_masked) : "••••••••";

  async function reveal() {
    if (shown) {
      setShown(false);
      return;
    }
    if (secret === null && !loading && !miss && taskId) {
      setLoading(true);
      try {
        const r = await api.intelCredentialSecret(taskId, row.username || "", row.service || "", row.credential_type || "");
        if (r.secret) setSecret(r.secret);
        else setMiss(true); // 资产库中没有明文：退回掩码显示
      } catch {
        setMiss(true);
      } finally {
        setLoading(false);
      }
    }
    setShown(true);
  }

  return (
    <div className="space-y-0.5">
      <div className="flex items-center gap-1.5">
        <span className={cn("break-all font-mono text-xs", !hasSecret && "text-muted-foreground")}>{display}</span>
        {hasSecret && (
          <button
            type="button"
            onClick={() => void reveal()}
            className="text-muted-foreground hover:text-foreground inline-flex items-center gap-0.5 text-[11px]"
            aria-label={shown ? "隐藏口令" : "显示完整口令"}
            title={shown ? "隐藏" : miss ? "资产库中未找到明文" : "从测试资产凭据池匹配明文"}
          >
            {loading ? <Loader2Icon className="size-3 animate-spin" /> : shown ? <EyeOffIcon className="size-3" /> : <EyeIcon className="size-3" />}
            {shown ? "隐藏" : "显示完整"}
          </button>
        )}
        {shown && secret && (
          <button
            type="button"
            className="text-muted-foreground hover:text-foreground inline-flex items-center gap-0.5 text-[11px]"
            onClick={() => void navigator.clipboard.writeText(secret).then(() => toast.success("已复制明文"))}
            aria-label="复制明文"
          >
            <CopyIcon className="size-3" /> 复制
          </button>
        )}
      </div>
      {shown && !secret && !loading && !miss && (
        <p className="text-muted-foreground text-[11px]">（数据里只有掩码，明文不在凭据库）</p>
      )}
      {shown && miss && (
        <p className="text-muted-foreground text-[11px]" title="测试资产凭据池里没有与该账号匹配的明文">
          资产库中未找到明文
        </p>
      )}
      {row.value && (
        <p className="text-muted-foreground max-w-[220px] truncate text-[11px]" title={row.value}>
          {row.value}
        </p>
      )}
    </div>
  );
}

export function CredentialTable({
  rows,
  taskId,
}: {
  rows: TaskIntelCredential[];
  taskId: number | string;
}) {
  return (
    <section className="space-y-2">
      <SectionTitle icon={<KeyRoundIcon className="size-4" />} title="账号与口令" count={rows.length}>
        <span className="text-muted-foreground ml-auto text-[11px]">口令默认打码，点「显示」仅本地展开</span>
      </SectionTitle>

      <div className="overflow-hidden rounded-lg border">
        <Table className="min-w-[860px]">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="w-24">类型</TableHead>
              <TableHead className="w-44">用户名</TableHead>
              <TableHead className="w-36">服务</TableHead>
              <TableHead className="w-56">口令</TableHead>
              <TableHead>使用位置</TableHead>
              <TableHead className="w-20">来源</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={6}>
                  <EmptyHint>本任务暂无账号或口令</EmptyHint>
                </TableCell>
              </TableRow>
            ) : (
              rows.map((r) => {
                const t = credType(r.credential_type || "");
                const where = r.where_used || [];
                return (
                  <TableRow key={r.key}>
                    <TableCell>
                      <span className="inline-flex items-center gap-1.5 text-xs">
                        <span className={cn("size-2 shrink-0 rounded-full", t.dot)} />
                        {t.label}
                      </span>
                    </TableCell>
                    <TableCell>
                      <span className="block max-w-[190px] break-all font-mono text-xs" title={r.username || "—"}>
                        {r.username || "—"}
                      </span>
                    </TableCell>
                    <TableCell>
                      <span className="block max-w-[140px] truncate text-xs" title={r.service || "—"}>
                        {r.service || "—"}
                      </span>
                    </TableCell>
                    <TableCell>
                      <MaskedSecret row={r} taskId={taskId} />
                    </TableCell>
                    <TableCell>
                      {where.length === 0 ? (
                        <span className="text-muted-foreground text-xs">—</span>
                      ) : (
                        <div className="flex max-w-[380px] flex-wrap gap-1">
                          {where.slice(0, 4).map((w) => (
                            <MiniBadge
                              key={w}
                              className="bg-muted/60 max-w-[160px] border-transparent font-mono text-[11px]"
                              title={w}
                            >
                              <span className="truncate">{w}</span>
                            </MiniBadge>
                          ))}
                          {where.length > 4 && (
                            <MiniBadge className="bg-muted/60 border-transparent text-[11px]" title={where.join("\n")}>
                              +{where.length - 4}
                            </MiniBadge>
                          )}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <MiniBadge className="bg-muted text-muted-foreground border-transparent">
                        {SOURCE_LABEL[r.source] ?? (r.source || "—")}
                      </MiniBadge>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </div>
    </section>
  );
}
