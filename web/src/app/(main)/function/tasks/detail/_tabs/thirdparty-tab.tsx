"use client";

// 第三方资产（2026-12-10 用户要求）：任务级的 APP / 小程序 / 源码包等「材料」。
//
// 与「测试资产」的区别：测试资产是被测目标（进范围与覆盖度）；这里是材料——
// 接口与密钥从里面提取，材料本身不是攻击目标。
// 两个来源：agent 测试中发现（origin=discovered）、人工上传（origin=uploaded）。

import * as React from "react";

import {
  ArchiveIcon,
  FileCode2Icon,
  PackageIcon,
  SmartphoneIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { api } from "@/lib/api";

type Artifact = {
  id: number;
  task_id: number;
  kind: string;
  name: string;
  origin: string;
  path: string;
  size_bytes: number;
  sha256?: string;
  meta?: Record<string, unknown>;
  created_at: string;
};

const KIND_META: Record<string, { label: string; icon: React.ElementType }> = {
  app: { label: "APP", icon: SmartphoneIcon },
  miniprogram: { label: "小程序", icon: PackageIcon },
  source: { label: "源码", icon: FileCode2Icon },
  other: { label: "其他", icon: ArchiveIcon },
};

function humanSize(n: number) {
  if (!n) return "—";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}

export function ThirdPartyTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<Artifact[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [detail, setDetail] = React.useState<Artifact | null>(null);
  const fileRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.taskArtifacts(taskId);
      setItems((r?.items as Artifact[]) ?? []);
    } catch (e) {
      toast.error("加载失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function upload(files: FileList | null) {
    if (!files?.length) return;
    setUploading(true);
    try {
      for (const f of Array.from(files)) {
        await api.uploadTaskArtifact(taskId, f);
      }
      toast.success(`已上传 ${files.length} 个文件`);
      await load();
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  }

  async function remove(a: Artifact) {
    try {
      await api.deleteTaskArtifact(taskId, a.id);
      setItems((p) => p.filter((x) => x.id !== a.id));
      toast.success("已移除记录（落盘文件保留）");
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  const counts = items.reduce<Record<string, number>>((acc, a) => {
    acc[a.kind] = (acc[a.kind] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="space-y-3">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2 py-3">
          <div className="text-sm font-medium">第三方资产</div>
          <span className="text-xs text-muted-foreground">
            APP / 小程序 / 源码包等测试材料。测试中发现的会自动出现在这里；也可以手动上传，落盘在任务空间。
          </span>
          <div className="ml-auto flex items-center gap-2">
            {Object.entries(counts).map(([k, n]) => (
              <Badge key={k} variant="secondary" className="text-xs">
                {KIND_META[k]?.label ?? k} {n}
              </Badge>
            ))}
            <input
              ref={fileRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => void upload(e.target.files)}
            />
            <Button size="sm" variant="outline" onClick={() => fileRef.current?.click()} disabled={uploading}>
              <UploadIcon className="size-3.5" />
              {uploading ? "上传中…" : "上传材料"}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void load()} disabled={loading}>
              刷新
            </Button>
          </div>
        </CardContent>
      </Card>

      {items.length === 0 ? (
        <div className="rounded-md border border-dashed p-8 text-center text-sm text-muted-foreground">
          {loading ? "加载中…" : "还没有材料。上传 APK / wxapkg / 源码包，或在任务里让 agent 发现后登记。"}
        </div>
      ) : (
        <div className="overflow-hidden rounded-md border">
          <table className="w-full text-sm">
            <thead className="bg-muted/50 text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-2 text-left font-medium">类型</th>
                <th className="px-3 py-2 text-left font-medium">名称</th>
                <th className="px-3 py-2 text-left font-medium">来源</th>
                <th className="px-3 py-2 text-left font-medium">大小</th>
                <th className="px-3 py-2 text-left font-medium">落盘目录</th>
                <th className="px-3 py-2 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => {
                const km = KIND_META[a.kind] ?? KIND_META.other;
                const Icon = km.icon;
                return (
                  <tr key={a.id} className="border-t">
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-1.5">
                        <Icon className="size-3.5 text-muted-foreground" />
                        {km.label}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">{a.name}</td>
                    <td className="px-3 py-2">
                      <Badge variant={a.origin === "uploaded" ? "outline" : "secondary"} className="text-[11px]">
                        {a.origin === "uploaded" ? "人工上传" : "测试发现"}
                      </Badge>
                    </td>
                    <td className="px-3 py-2 text-xs text-muted-foreground">{humanSize(a.size_bytes)}</td>
                    <td className="max-w-[280px] truncate px-3 py-2 font-mono text-xs text-muted-foreground" title={a.path}>
                      {a.path || "—"}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <Button size="sm" variant="ghost" onClick={() => setDetail(a)}>
                        详情
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => void remove(a)} title="只删记录，不删文件">
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <Dialog open={!!detail} onOpenChange={(o) => !o && setDetail(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{detail?.name}</DialogTitle>
            <DialogDescription>
              {KIND_META[detail?.kind ?? "other"]?.label} · {detail?.origin === "uploaded" ? "人工上传" : "测试发现"}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 text-xs">
            <div>
              <span className="text-muted-foreground">落盘路径：</span>
              <code className="break-all">{detail?.path || "—"}</code>
            </div>
            <div>
              <span className="text-muted-foreground">SHA-256：</span>
              <code className="break-all">{detail?.sha256 || "—"}</code>
            </div>
            <div>
              <span className="text-muted-foreground">提取物（hosts / paths / appid / package）：</span>
            </div>
            <pre className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-2 text-[11px]">
              {JSON.stringify(detail?.meta ?? {}, null, 2)}
            </pre>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
