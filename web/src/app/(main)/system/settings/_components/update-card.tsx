"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  RefreshCwIcon,
  TerminalIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { UpdateCheck, UpdateStatus } from "@/lib/types";

/**
 * 「版本与更新」：查询版本 + Docker 部署的「立即更新」。
 *
 * 页面不直接替换容器里的程序文件（那样重建容器就退回旧镜像）。点击「立即更新」
 * 只是把升级请求交给部署机上的 update.sh watch：由它在宿主机完成备份数据库、
 * 拉完整新镜像、重建容器、健康检查失败自动回滚。容器重启时页面会短暂失联，
 * 恢复后继续轮询更新状态并自动刷新。
 */
export function UpdateCard() {
  const [info, setInfo] = React.useState<UpdateCheck | null>(null);
  const [checking, setChecking] = React.useState(true);
  const [status, setStatus] = React.useState<UpdateStatus | null>(null);
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [applying, setApplying] = React.useState(false);
  const activeUpdateRef = React.useRef(false);
  const reloadedRef = React.useRef(false);

  // quiet 同时决定要不要绕过后端缓存：进页面时的自动检查用缓存（顶栏刚查过），
  // 用户手动点「检查更新」则强制回源，否则刚发布的版本要等缓存过期才看得到。
  // GitHub token：未认证 60 次/小时，配了 token 提到 5000 次/小时。
  // 与漏洞情报共用 settings.vulnintel_github_token（.env 的 ARTEX_GITHUB_TOKEN 同源）。
  const [ghToken, setGhToken] = React.useState("");
  const [ghTokenSaved, setGhTokenSaved] = React.useState(false);
  const saveGhToken = () => {
    void api
      .intelConfigSave({ github_token: ghToken.trim() })
      .then(() => {
        setGhTokenSaved(true);
        toast.success("GitHub token 已保存（检查更新与漏洞情报共用）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message));
  };

  const refreshStatus = React.useCallback(() => {
    return api
      .updateStatus()
      .then((r) => {
        setStatus(r);
        if (r.state === "queued" || r.state === "running") {
          activeUpdateRef.current = true;
        } else if (r.state === "done" && activeUpdateRef.current && !reloadedRef.current) {
          activeUpdateRef.current = false;
          reloadedRef.current = true;
          toast.success(`已更新到 ${r.target || "新版本"}，页面即将刷新`);
          window.setTimeout(() => window.location.reload(), 1500);
        } else if (r.state === "failed" && activeUpdateRef.current) {
          activeUpdateRef.current = false;
        }
      })
      .catch(() => {
        // 更新过程中容器会短暂重启，轮询失败属于正常现象，继续等待新容器恢复。
      });
  }, []);

  const check = React.useCallback((quiet = false) => {
    setChecking(true);
    api
      .checkUpdate(!quiet)
      .then((r) => {
        setInfo(r);
        if (!quiet) {
          if (r.error) toast.error("检查更新失败：" + r.error);
          else if (r.has_update) toast.success(`发现新版本 ${r.latest}`);
          else if (r.comparable && r.ahead) toast.success("当前版本高于 GitHub 最新发布版本，无需更新");
          else if (r.comparable) toast.success("当前已是最新版本");
        }
      })
      .catch((e) => {
        if (!quiet) toast.error("检查更新失败：" + (e as Error).message);
      })
      .finally(() => setChecking(false));
  }, []);

  React.useEffect(() => {
    check(true);
    void refreshStatus();
  }, [check, refreshStatus]);

  const updateActive = status?.state === "queued" || status?.state === "running";

  React.useEffect(() => {
    if (!updateActive) return;
    activeUpdateRef.current = true;
    const timer = window.setInterval(() => void refreshStatus(), 2000);
    return () => window.clearInterval(timer);
  }, [updateActive, refreshStatus]);

  const applyUpdate = async () => {
    if (!info?.latest) return;
    setApplying(true);
    try {
      const r = await api.applyUpdate(info.latest);
      activeUpdateRef.current = true;
      setStatus((prev) => ({
        supported: true,
        agent_alive: true,
        state: "queued",
        target: r.target,
        request_id: r.request_id,
        message: "已提交更新请求，等待更新助手处理…",
        current: prev?.current || info.current,
      }));
      setConfirmOpen(false);
      toast.success("已提交更新请求，正在更新…");
      void refreshStatus();
    } catch (e) {
      toast.error("立即更新失败：" + (e as Error).message);
      void refreshStatus();
    } finally {
      setApplying(false);
    }
  };

  const copy = (text: string) => {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => toast.success("已复制"))
      .catch(() => toast.error("复制失败，请手动选中"));
  };

  // 镜像部署与源码部署的升级路径不同：前者拉镜像，后者要重新编译。
  const cmds =
    info?.mode === "docker"
      ? [`${info.update_cmd}              # 拉新镜像并重建（更新前自动备份数据库）`,
         `${info.update_cmd} rollback       # 回到上一版本`]
      : [`${info?.update_cmd ?? "./update.sh"} local      # 重新编译并替换二进制`,
         `${info?.update_cmd ?? "./update.sh"} rollback   # 回到上一版本`];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <TerminalIcon className="size-4" />
          版本与更新
        </CardTitle>
        <CardDescription>
          查询 GitHub 上的最新版本。Docker 部署可直接点击「立即更新」，由部署机上的更新助手完成完整升级。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">当前版本</span>
          <Badge variant="secondary" className="font-mono">
            {info?.current ?? "…"}
          </Badge>
          {info && (
            <>
              <Badge variant="outline" className="font-mono">
                {info.os}/{info.arch}
              </Badge>
              <Badge variant="outline">{info.mode === "docker" ? "Docker" : "独立程序"}</Badge>
            </>
          )}
          {info?.latest && (
            <>
              <span className="text-muted-foreground">最新版本</span>
              <Badge variant={info.has_update ? "default" : "secondary"} className="font-mono">
                {info.latest}
              </Badge>
            </>
          )}
          {info?.html_url && (
            <a
              href={info.html_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-xs text-muted-foreground underline-offset-4 hover:underline"
            >
              更新日志 <ExternalLinkIcon className="size-3" />
            </a>
          )}
        </div>

        {info?.error && (
          <p className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            无法连接 GitHub：{info.error}
            {"　"}可在上方配置全局代理后重试。
          </p>
        )}

        {info && !info.comparable && info.reason && <p className="text-xs text-muted-foreground">{info.reason}</p>}

        {info && info.comparable && !info.has_update && !info.error && (
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <CheckCircle2Icon className="size-3.5 text-emerald-600" />
            {info.ahead
              ? `当前版本（${info.current}）高于 GitHub 最新发布版本（${info.latest}），无需更新。`
              : "当前已是最新版本。"}
          </p>
        )}

        {status && status.supported && !status.agent_alive && status.state !== "running" && status.state !== "queued" && (
          <p className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-400">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {status.hint || "更新助手未运行：请在部署机执行 ./run.sh（会自动启动），或执行 ./update.sh watch"}
          </p>
        )}

        {(status?.state === "queued" || status?.state === "running") && (
          <div className="space-y-2 rounded-md border border-blue-500/30 bg-blue-500/5 p-3 text-xs">
            <p className="flex items-center gap-2 font-medium">
              <RefreshCwIcon className="size-3.5 animate-spin" />
              {status.state === "queued" ? "已提交更新，等待更新助手处理…" : `正在更新到 ${status.target || "新版本"}…`}
            </p>
            {status.message && <p className="text-muted-foreground">{status.message}</p>}
            <p className="text-muted-foreground">
              更新期间容器会短暂重启，页面会自动重连并继续显示进度，请不要关闭当前页面。
            </p>
            {status.log_tail && (
              <pre className="max-h-36 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] leading-5 whitespace-pre-wrap">
                {status.log_tail}
              </pre>
            )}
          </div>
        )}

        {status?.state === "done" && (
          <div className="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-700 dark:text-emerald-400">
            <CheckCircle2Icon className="mt-0.5 size-3.5 shrink-0" />
            <div>
              <div className="font-medium">{status.message || `已更新到 ${status.target || "新版本"}`}</div>
              {status.log_tail && (
                <pre className="mt-1 max-h-24 overflow-auto rounded bg-background/70 p-2 font-mono text-[11px] leading-5 whitespace-pre-wrap">
                  {status.log_tail}
                </pre>
              )}
            </div>
          </div>
        )}

        {status?.state === "failed" && (
          <div className="space-y-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
            <p className="flex items-start gap-2">
              <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>
                <span className="font-medium">{status.message || "更新失败"}</span>
                <span className="block text-destructive/80">请查看下方日志；升级脚本会尝试自动回滚到原版本。</span>
              </span>
            </p>
            {status.log_tail && (
              <pre className="max-h-40 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] leading-5 whitespace-pre-wrap text-foreground">
                {status.log_tail}
              </pre>
            )}
          </div>
        )}

        {info?.has_update && (
          <div className="space-y-2">
            <p className="text-xs text-muted-foreground">
              立即更新会由部署机上的更新助手执行完整升级（先备份数据库，再拉完整镜像并重建容器，
              失败自动回滚）。正在运行的任务会被中断。
            </p>
            {info.mode === "docker" && (
              <AlertDialog open={confirmOpen} onOpenChange={(next) => { if (!applying && !updateActive) setConfirmOpen(next); }}>
                <AlertDialogContent>
                  <AlertDialogHeader>
                    <AlertDialogTitle>立即更新到 {info.latest}？</AlertDialogTitle>
                    <AlertDialogDescription className="[overflow-wrap:anywhere]">
                      更新助手会备份数据库、拉取完整新镜像并重建容器；正在运行的任务会中断，服务会短暂不可用。
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogCancel disabled={applying}>取消</AlertDialogCancel>
                    <AlertDialogAction
                      disabled={applying || updateActive}
                      onClick={(e) => {
                        e.preventDefault();
                        void applyUpdate();
                      }}
                    >
                      {applying ? <RefreshCwIcon className="size-4 animate-spin" /> : <DownloadIcon className="size-4" />}
                      确认更新
                    </AlertDialogAction>
                  </AlertDialogFooter>
                </AlertDialogContent>
              </AlertDialog>
            )}
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer select-none">也可以手工在部署机执行命令</summary>
              <div className="relative mt-2 rounded-md border bg-muted/40 p-3 pr-10 font-mono text-xs leading-6">
                {cmds.map((c) => (
                  <div key={c} className="whitespace-pre">
                    {c}
                  </div>
                ))}
                <Button
                  variant="ghost"
                  size="icon"
                  className="absolute top-1.5 right-1.5 size-7"
                  onClick={() => copy(cmds.map((c) => c.split("#")[0].trim()).join("\n"))}
                  title="复制命令"
                >
                  <CopyIcon className="size-3.5" />
                </Button>
              </div>
            </details>
          </div>
        )}

        <div className="space-y-1.5 rounded-md border p-2.5">
          <Label htmlFor="gh-token" className="text-xs font-normal text-muted-foreground">
            GitHub Token（可选，公开访问 60 次/小时，配了提到 5000 次/小时；漏洞情报的 GHSA 与 PoC 源共用）
          </Label>
          <div className="flex gap-2">
            <Input
              id="gh-token"
              type="password"
              className="h-8 font-mono text-xs"
              placeholder="github_pat_..."
              value={ghToken}
              onChange={(e) => {
                setGhToken(e.target.value);
                setGhTokenSaved(false);
              }}
            />
            <Button variant="outline" size="sm" className="h-8" onClick={saveGhToken}>
              {ghTokenSaved ? "已保存" : "保存"}
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onClick={() => check(false)} disabled={checking}>
            <RefreshCwIcon className={checking ? "size-4 animate-spin" : "size-4"} />
            检查更新
          </Button>
          {info?.has_update && info.mode === "docker" && (
            <Button size="sm" onClick={() => setConfirmOpen(true)} disabled={applying || updateActive || checking}>
              {applying || updateActive ? (
                <RefreshCwIcon className="size-4 animate-spin" />
              ) : (
                <DownloadIcon className="size-4" />
              )}
              {applying || updateActive ? "更新中…" : "立即更新"}
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}