"use client";

// 非 Web 目标（原「第三方资产」）：任务级源码 / APP / 小程序 / 固件 / 工控工程文件等材料。
//
// 与「测试资产」的区别：测试资产是被测目标（进范围与覆盖度）；这里是材料——
// 接口与密钥从里面提取，材料本身不参与 Web 覆盖度。两个来源：测试中发现
// （origin=discovered）、人工上传/对话登记（origin=uploaded）。
// 每项有任务内 ID（#id）与消费状态：未消费 / 消费中 / 已消费 / 未获得；
// 未获得的材料可在详情中查看人工获取方式并直接补充材料（文件/地址/文本线索）。

import * as React from "react";

import {
  ArchiveIcon,
  CpuIcon,
  FactoryIcon,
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
  consume_status?: string;
  obtain_hint?: string;
  risk_status?: string;
  risk_reason?: string;
  risk_detail?: Record<string, unknown>;
  risk_checked_at?: string;
  consumed_at?: string;
  meta?: Record<string, unknown>;
  created_at: string;
  updated_at?: string;
};

const KIND_META: Record<string, { label: string; icon: React.ElementType }> = {
  source: { label: "源码", icon: FileCode2Icon },
  app: { label: "APP", icon: SmartphoneIcon },
  miniprogram: { label: "小程序", icon: PackageIcon },
  firmware: { label: "固件/IoT", icon: CpuIcon },
  ics: { label: "工控/ICS", icon: FactoryIcon },
  other: { label: "其他", icon: ArchiveIcon },
};

const KIND_OPTIONS = [
  { value: "auto", label: "自动识别" },
  { value: "source", label: "源码" },
  { value: "app", label: "APP（APK / IPA）" },
  { value: "miniprogram", label: "小程序" },
  { value: "firmware", label: "固件 / IoT" },
  { value: "ics", label: "工控 / ICS" },
  { value: "other", label: "其他" },
];

const CONSUME_META: Record<string, { label: string; cls: string; hint: string }> = {
  pending: { label: "未消费", cls: "bg-slate-500/10 text-slate-700", hint: "材料已登记，等待规划者派发专项意图" },
  consuming: { label: "消费中", cls: "bg-sky-500/10 text-sky-700", hint: "已有专项意图正在处理该材料" },
  consumed: { label: "已消费", cls: "bg-emerald-500/10 text-emerald-700", hint: "专项意图已完成并产出事实/漏洞/资产" },
  unobtained: { label: "未获得", cls: "bg-rose-500/10 text-rose-700", hint: "只拿到线索，当前环境无法取得材料，需人工补充" },
};

function consumeMeta(status?: string) {
  return CONSUME_META[status || "pending"] ?? CONSUME_META.pending;
}

const RISK_META: Record<string, { label: string; cls: string; hint: string }> = {
  risky: {
    label: "风险",
    cls: "bg-red-600 text-white border-red-600",
    hint: "安全预检判定为风险内容，材料已隔离，不进入后续消费流程",
  },
  clean: {
    label: "预检通过",
    cls: "bg-emerald-500/10 text-emerald-700",
    hint: "测试中主动获取的材料已通过静态安全预检，可正常进入消费流程",
  },
  skipped: {
    label: "免预检",
    cls: "bg-slate-500/10 text-slate-600",
    hint: "人工上传/人工提供材料或未取得本地文件，不适用自动安全预检",
  },
};

function riskMeta(status?: string) {
  return status ? RISK_META[status] ?? null : null;
}

function guessKind(name: string): string {
  const lower = name.toLowerCase().split("?")[0];
  if (/\.(apk|ipa|aab|hap)$/.test(lower)) return "app";
  if (lower.endsWith(".wxapkg")) return "miniprogram";
  if (/\.(bin|img|trx|chk|hex|fw|rom)$/.test(lower)) return "firmware";
  if (/\.(l5x|l5k|zap|zap16|zap17|ap16|eds|gsd)$/.test(lower)) return "ics";
  if (/\.(zip|tar|gz|tgz|bz2|xz|7z|rar|bundle)$/.test(lower)) return "source";
  return "other";
}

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

function completenessLabel(meta?: Record<string, unknown>) {
  const v = typeof meta?.completeness === "string" ? meta.completeness : "";
  if (v === "full") return { label: "完整", cls: "bg-emerald-500/10 text-emerald-700" };
  if (v === "partial") return { label: "部分", cls: "bg-amber-500/10 text-amber-700" };
  if (v === "pointer") return { label: "线索", cls: "bg-sky-500/10 text-sky-700" };
  return { label: "—", cls: "" };
}

function formatTime(v?: string) {
  if (!v) return "—";
  try {
    return new Date(v).toLocaleString("zh-CN", { hour12: false });
  } catch {
    return v;
  }
}

export function ThirdPartyTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<Artifact[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [detail, setDetail] = React.useState<Artifact | null>(null);
  const [addOpen, setAddOpen] = React.useState(false);
  const [addKind, setAddKind] = React.useState("auto");
  const [addSource, setAddSource] = React.useState<"file" | "url">("file");
  const [addFile, setAddFile] = React.useState<File | null>(null);
  const [addUrl, setAddUrl] = React.useState("");
  const [addNote, setAddNote] = React.useState("");
  const [addUnobtained, setAddUnobtained] = React.useState(false);
  const [addObtainHint, setAddObtainHint] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  // 详情内：人工补充 + 状态修正
  const [supplyFile, setSupplyFile] = React.useState<File | null>(null);
  const [supplyUrl, setSupplyUrl] = React.useState("");
  const [supplyText, setSupplyText] = React.useState("");
  const [supplyNote, setSupplyNote] = React.useState("");
  const [supplyStillUnobtained, setSupplyStillUnobtained] = React.useState(false);
  const [supplyHint, setSupplyHint] = React.useState("");
  const [patchStatus, setPatchStatus] = React.useState("pending");
  const [supplySaving, setSupplySaving] = React.useState(false);
  const supplyFileRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.taskArtifacts(taskId);
      const list = (r?.items as Artifact[]) ?? [];
      setItems(list);
      setDetail((prev) => (prev ? list.find((x) => x.id === prev.id) ?? null : null));
    } catch (e) {
      toast.error("加载失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!detail) return;
    setSupplyFile(null);
    setSupplyUrl("");
    setSupplyText("");
    setSupplyNote("");
    setSupplyStillUnobtained(detail.consume_status === "unobtained");
    setSupplyHint(detail.obtain_hint ?? "");
    setPatchStatus(detail.consume_status ?? "pending");
  }, [detail?.id]);

  function openAdd() {
    setAddKind("auto");
    setAddSource("file");
    setAddFile(null);
    setAddUrl("");
    setAddNote("");
    setAddUnobtained(false);
    setAddObtainHint("");
    setAddOpen(true);
  }

  async function directAdd() {
    if (addSource === "file" && !addFile) {
      toast.error("请选择文件");
      return;
    }
    if (addSource === "url" && !addUrl.trim()) {
      toast.error("请输入地址或线索");
      return;
    }
    if (addUnobtained && !addObtainHint.trim()) {
      toast.error("标记为未获得时，请填写人工获取方式");
      return;
    }
    setSaving(true);
    try {
      if (addSource === "file" && addFile) {
        const r = await api.uploadTaskArtifact(
          taskId,
          addFile,
          addKind,
          addNote.trim() || undefined,
          {
            consumeStatus: addUnobtained ? "unobtained" : undefined,
            obtainHint: addUnobtained ? addObtainHint.trim() : undefined,
          },
        );
        toast.success(r.deduped ? "相同文件已存在，已复用原记录" : "已登记到非 Web 目标");
      } else {
        const url = addUrl.trim();
        const kind = addKind === "auto" ? guessKind(url) : addKind;
        await api.createTaskArtifact(taskId, {
          kind,
          name: url,
          path: url,
          origin: "uploaded",
          consume_status: addUnobtained ? "unobtained" : "pending",
          obtain_hint: addUnobtained ? addObtainHint.trim() : undefined,
          meta: {
            url,
            completeness: addUnobtained ? "pointer" : "partial",
            note: addNote.trim() || undefined,
            obtain_hint: addUnobtained ? addObtainHint.trim() : undefined,
          },
        });
        toast.success("已登记到非 Web 目标");
      }
      setAddOpen(false);
      await load();
    } catch (e) {
      toast.error("登记失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function addViaAgent() {
    if (addSource === "file" && !addFile) {
      toast.error("请先选择要交给主代理的文件");
      return;
    }
    if (addSource === "url" && !addUrl.trim()) {
      toast.error("请先填写要交给主代理的地址或线索");
      return;
    }
    if (addUnobtained && !addObtainHint.trim()) {
      toast.error("标记为未获得时，请填写人工获取方式");
      return;
    }
    setSaving(true);
    try {
      let message = "";
      let attachments: Awaited<ReturnType<typeof api.chatUpload>>["attachments"] | undefined;
      if (addSource === "file" && addFile) {
        const up = await api.chatUpload("task", taskId, [addFile]);
        attachments = up.attachments;
        message =
          `我上传了一个非 Web 目标材料：${addFile.name}（${addFile.size} 字节）。` +
          `请先调用 list_artifacts 查看已有材料，判断类型后调用 register_artifact 登记` +
          `（kind=source/app/miniprogram/firmware/ics/other，meta.completeness=full/partial/pointer），` +
          `然后按类型加载对应专项技能处理；登记后用 add_hint 通知规划者。` +
          (addUnobtained
            ? `该材料目前只登记线索、先标记 consume_status=unobtained，人工获取方式：${addObtainHint.trim()}。`
            : "") +
          (addNote.trim() ? `补充说明：${addNote.trim()}` : "");
      } else {
        const url = addUrl.trim();
        message =
          `我提供一个非 Web 目标线索：${url}。请判断类型后调用 register_artifact 登记` +
          `（只有地址时 meta.completeness=partial/pointer，kind 按类型选），需要时先下载落盘；` +
          `登记后用 add_hint 通知规划者。` +
          (addUnobtained
            ? `如果当前环境无法取得材料，请标记 consume_status=unobtained 并填写人工获取方式：${addObtainHint.trim()}。`
            : "") +
          (addNote.trim() ? `补充说明：${addNote.trim()}` : "");
      }
      setAddOpen(false);
      toast.success("已交给任务主代理处理，可在「会话」查看进度");
      void api.chat(message, taskId, attachments).catch((e) => {
        toast.error("主代理处理失败：" + (e as Error).message);
      });
    } catch (e) {
      toast.error("发送失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(a: Artifact) {
    try {
      await api.deleteTaskArtifact(taskId, a.id);
      setItems((p) => p.filter((x) => x.id !== a.id));
      if (detail?.id === a.id) setDetail(null);
      toast.success("已移除记录（落盘文件保留）");
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  async function submitSupply() {
    if (!detail) return;
    if (!supplyFile && !supplyUrl.trim() && !supplyText.trim() && !supplyNote.trim() && !supplyStillUnobtained) {
      toast.error("请提供要补充的文件、地址或文本线索");
      return;
    }
    if (supplyStillUnobtained && !supplyHint.trim()) {
      toast.error("仍标记未获得时，请填写人工获取方式");
      return;
    }
    setSupplySaving(true);
    try {
      const r = await api.supplyTaskArtifact(taskId, detail.id, {
        file: supplyFile,
        url: supplyUrl,
        text: supplyText,
        note: supplyNote,
        obtainHint: supplyHint,
        stillUnobtained: supplyStillUnobtained,
      });
      const updated = r.item as unknown as Artifact;
      setDetail(updated);
      toast.success(supplyStillUnobtained ? "已更新人工获取方式" : "已补充材料并通知规划者");
      await load();
    } catch (e) {
      toast.error("补充失败：" + (e as Error).message);
    } finally {
      setSupplySaving(false);
    }
  }

  async function savePatchStatus() {
    if (!detail) return;
    if (patchStatus === "unobtained" && !supplyHint.trim()) {
      toast.error("标记为未获得时，请填写人工获取方式");
      return;
    }
    setSupplySaving(true);
    try {
      const r = await api.patchTaskArtifact(taskId, detail.id, {
        consume_status: patchStatus,
        obtain_hint: supplyHint.trim() || undefined,
      });
      setDetail(r.item as unknown as Artifact);
      toast.success("状态已更新");
      await load();
    } catch (e) {
      toast.error("更新失败：" + (e as Error).message);
    } finally {
      setSupplySaving(false);
    }
  }

  const counts = items.reduce<Record<string, number>>((acc, a) => {
    acc[a.kind] = (acc[a.kind] ?? 0) + 1;
    return acc;
  }, {});
  const consumeCounts = items.reduce<Record<string, number>>((acc, a) => {
    const s = a.consume_status || "pending";
    acc[s] = (acc[s] ?? 0) + 1;
    return acc;
  }, {});
  const riskyCount = items.filter((a) => a.risk_status === "risky").length;

  return (
    <div className="space-y-3">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2 py-3">
          <div className="text-sm font-medium">非 Web 目标</div>
          <span className="text-xs text-muted-foreground">
            源码、APP、小程序、固件、工控工程文件等材料。测试中发现或人工添加后自动登记并通知规划者；每项有任务内 ID，可在会话里让主代理按 ID 查看消化成果。
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {(["pending", "consuming", "consumed", "unobtained"] as const).map((s) => (
              <Badge key={s} variant="secondary" className={`text-xs ${consumeMeta(s).cls}`}>
                {consumeMeta(s).label} {consumeCounts[s] ?? 0}
              </Badge>
            ))}
            {riskyCount > 0 && (
              <Badge variant="secondary" className="border-red-600 bg-red-600 text-xs text-white" title="已通过安全预检判定为风险并隔离，不进入消费流程">
                风险 {riskyCount}
              </Badge>
            )}
            {Object.entries(counts).map(([k, n]) => (
              <Badge key={k} variant="outline" className="text-xs">
                {KIND_META[k]?.label ?? k} {n}
              </Badge>
            ))}
            <Button size="sm" variant="outline" onClick={openAdd}>
              <UploadIcon className="size-3.5" />
              添加非 Web 目标
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void load()} disabled={loading}>
              刷新
            </Button>
          </div>
        </CardContent>
      </Card>

      {items.length === 0 ? (
        <div className="rounded-md border border-dashed p-8 text-center text-sm text-muted-foreground">
          {loading
            ? "加载中…"
            : "还没有非 Web 目标。点击「添加非 Web 目标」上传源码/APP/固件/工控文件，或让主代理/worker 在发现后自动登记。"}
        </div>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full min-w-[820px] text-sm">
            <thead className="bg-muted/50 text-xs text-muted-foreground">
              <tr>
                <th className="w-20 px-3 py-2 text-left font-medium">任务内ID</th>
                <th className="px-3 py-2 text-left font-medium">类型</th>
                <th className="px-3 py-2 text-left font-medium">名称</th>
                <th className="px-3 py-2 text-left font-medium">消费状态</th>
                <th className="px-3 py-2 text-left font-medium">来源</th>
                <th className="px-3 py-2 text-left font-medium">完整度</th>
                <th className="px-3 py-2 text-left font-medium">大小</th>
                <th className="px-3 py-2 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => {
                const km = KIND_META[a.kind] ?? KIND_META.other;
                const Icon = km.icon;
                const comp = completenessLabel(a.meta);
                const cs = consumeMeta(a.consume_status);
                const rm = riskMeta(a.risk_status);
                return (
                  <tr key={a.id} className="border-t">
                    <td className="px-3 py-2 font-mono text-xs text-muted-foreground">#{a.id}</td>
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-1.5">
                        <Icon className="size-3.5 text-muted-foreground" />
                        {km.label}
                      </span>
                    </td>
                    <td className="max-w-[260px] truncate px-3 py-2 font-mono text-xs" title={a.name}>
                      {a.name}
                    </td>
                    <td className="px-3 py-2">
                      <span className="inline-flex flex-wrap items-center gap-1">
                        <span className={`inline-flex rounded px-1.5 py-0.5 text-[11px] ${cs.cls}`} title={cs.hint}>
                          {cs.label}
                        </span>
                        {a.risk_status === "risky" && rm && (
                          <span className="inline-flex rounded border border-red-600 bg-red-600 px-1.5 py-0.5 text-[11px] font-medium text-white" title={a.risk_reason || rm.hint}>
                            风险
                          </span>
                        )}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <Badge variant={a.origin === "uploaded" ? "outline" : "secondary"} className="text-[11px]">
                        {a.origin === "uploaded" ? "人工上传" : "测试发现"}
                      </Badge>
                    </td>
                    <td className="px-3 py-2">
                      <span className={`rounded px-1.5 py-0.5 text-[11px] ${comp.cls}`}>{comp.label}</span>
                    </td>
                    <td className="px-3 py-2 text-xs text-muted-foreground">{humanSize(a.size_bytes)}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-right">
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

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="sm:max-w-3xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>添加非 Web 目标</DialogTitle>
            <DialogDescription>
              可直接登记到任务，也可交给任务主代理做对话式确认、落盘和类型登记。文件上传本身不会触发蜜罐命令拦截。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-1 text-sm">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-muted-foreground">来源方式</div>
                <div className="flex h-10 items-center gap-5 rounded-md border px-3">
                  <label className="flex items-center gap-1.5">
                    <input type="radio" checked={addSource === "file"} onChange={() => setAddSource("file")} />
                    上传文件
                  </label>
                  <label className="flex items-center gap-1.5">
                    <input type="radio" checked={addSource === "url"} onChange={() => setAddSource("url")} />
                    地址 / 线索
                  </label>
                </div>
              </div>
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-muted-foreground">材料类型</div>
                <select
                  className="h-10 w-full rounded-md border bg-background px-3 text-sm"
                  value={addKind}
                  onChange={(e) => setAddKind(e.target.value)}
                >
                  {KIND_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {addSource === "file" ? (
              <div className="rounded-lg border border-dashed p-5">
                <input
                  ref={fileRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => setAddFile(e.target.files?.[0] ?? null)}
                />
                <div className="flex flex-col items-center justify-center gap-2 text-center">
                  <UploadIcon className="size-6 text-muted-foreground" />
                  <div className="text-sm">{addFile ? addFile.name : "选择要登记的材料文件"}</div>
                  <div className="text-xs text-muted-foreground">
                    {addFile
                      ? `大小 ${humanSize(addFile.size)}`
                      : "支持 zip / apk / ipa / wxapkg / 固件镜像 / 工控工程文件等（单文件上限 512MB）"}
                  </div>
                  <Button size="sm" variant="outline" className="mt-1" onClick={() => fileRef.current?.click()}>
                    {addFile ? "重新选择" : "选择文件"}
                  </Button>
                </div>
              </div>
            ) : (
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-muted-foreground">地址 / 线索</div>
                <input
                  className="h-10 w-full rounded-md border bg-background px-3 text-sm"
                  placeholder="https://... / 应用下载页 / 二维码线索 / git 仓库地址"
                  value={addUrl}
                  onChange={(e) => setAddUrl(e.target.value)}
                />
              </div>
            )}

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-muted-foreground">补充说明（可选）</div>
              <textarea
                className="min-h-24 w-full rounded-md border bg-background px-3 py-2 text-sm"
                placeholder="来源、版本、包名、想重点看什么…"
                value={addNote}
                onChange={(e) => setAddNote(e.target.value)}
              />
            </div>

            <div className="space-y-2 rounded-md border bg-muted/20 p-3">
              <label className="flex cursor-pointer items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={addUnobtained}
                  onChange={(e) => setAddUnobtained(e.target.checked)}
                />
                <span>
                  <span className="font-medium">先标记为「未获得」</span>
                  <span className="block text-xs text-muted-foreground">
                    只登记线索，当前无法/暂不处理（例如微信小程序二维码但没有微信环境）；之后可在详情里补充材料。
                  </span>
                </span>
              </label>
              {addUnobtained && (
                <div className="space-y-1.5 pl-6">
                  <div className="text-xs font-medium text-muted-foreground">人工获取方式（必填）</div>
                  <input
                    className="h-10 w-full rounded-md border bg-background px-3 text-sm"
                    placeholder="例如：提供微信环境并扫码；或上传导出的 wxapkg / AppID / APK 安装包"
                    value={addObtainHint}
                    onChange={(e) => setAddObtainHint(e.target.value)}
                  />
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
              <Button size="sm" variant="ghost" onClick={() => setAddOpen(false)} disabled={saving}>
                取消
              </Button>
              <Button size="sm" variant="outline" onClick={() => void directAdd()} disabled={saving}>
                直接登记
              </Button>
              <Button size="sm" onClick={() => void addViaAgent()} disabled={saving}>
                交给主代理处理
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={!!detail} onOpenChange={(o) => !o && setDetail(null)}>
        <DialogContent className="sm:max-w-4xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex flex-wrap items-center gap-2 pr-6">
              <span className="font-mono text-sm text-muted-foreground">#{detail?.id}</span>
              <span className="break-all">{detail?.name}</span>
              {detail && (
                <span className={`rounded px-1.5 py-0.5 text-[11px] font-normal ${consumeMeta(detail.consume_status).cls}`}>
                  {consumeMeta(detail.consume_status).label}
                </span>
              )}
              {detail?.risk_status && riskMeta(detail.risk_status) && (
                <span
                  className={`rounded px-1.5 py-0.5 text-[11px] font-normal ${riskMeta(detail.risk_status)!.cls}`}
                  title={detail.risk_reason || riskMeta(detail.risk_status)!.hint}
                >
                  {riskMeta(detail.risk_status)!.label}
                </span>
              )}
            </DialogTitle>
            <DialogDescription>
              {KIND_META[detail?.kind ?? "other"]?.label} · {detail?.origin === "uploaded" ? "人工上传" : "测试发现"} ·{" "}
              {consumeMeta(detail?.consume_status).hint}
              {detail?.risk_status === "risky" ? " · 安全预检判定风险并已隔离" : ""}
            </DialogDescription>
          </DialogHeader>

          {detail && (
            <div className="space-y-4 text-xs">
              {detail.consume_status === "unobtained" && (
                <div className="rounded-md border border-rose-300/70 bg-rose-50 p-3 text-rose-900">
                  <div className="mb-1 text-sm font-medium">未获得：等待人工补充材料</div>
                  <div className="text-xs leading-5">
                    人工获取方式：{detail.obtain_hint || "（未填写）"}
                  </div>
                </div>
              )}

              {detail.risk_status === "risky" && (
                <div className="rounded-md border border-red-500/60 bg-red-50 p-3 text-red-950">
                  <div className="mb-1 flex flex-wrap items-center gap-2 text-sm font-medium">
                    <span className="inline-flex rounded border border-red-600 bg-red-600 px-1.5 py-0.5 text-[11px] text-white">风险</span>
                    安全预检已隔离该材料，不进入后续消费流程
                  </div>
                  <div className="text-xs leading-5">{detail.risk_reason || "命中高风险规则"}</div>
                  <div className="mt-1 text-[11px] text-red-800/80">
                    规划者不会收到正常消费通知，add_intent 也会拒绝绑定该材料。若人工确认内容安全，可通过下方「人工补充材料」上传替换文件，按人工上传材料免自动预检。
                  </div>
                </div>
              )}

              {detail.risk_status && detail.risk_status !== "risky" && (
                <div className="rounded-md border p-3">
                  <div className="mb-1 flex flex-wrap items-center gap-2 text-xs font-semibold text-muted-foreground">
                    安全预检
                    {riskMeta(detail.risk_status) && (
                      <span className={`rounded px-1.5 py-0.5 text-[11px] font-normal ${riskMeta(detail.risk_status)!.cls}`}>
                        {riskMeta(detail.risk_status)!.label}
                      </span>
                    )}
                  </div>
                  <div className="text-xs leading-5">{detail.risk_reason || riskMeta(detail.risk_status)?.hint}</div>
                  {detail.risk_checked_at && (
                    <div className="mt-1 text-[11px] text-muted-foreground">预检时间：{formatTime(detail.risk_checked_at)}</div>
                  )}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-2 rounded-md border p-3">
                  <div className="text-xs font-semibold text-muted-foreground">基本信息</div>
                  <div className="grid grid-cols-[86px_1fr] gap-x-2 gap-y-1.5">
                    <span className="text-muted-foreground">任务内 ID</span>
                    <code>#{detail.id}</code>
                    <span className="text-muted-foreground">类型</span>
                    <span>{KIND_META[detail.kind]?.label ?? detail.kind}</span>
                    <span className="text-muted-foreground">来源</span>
                    <span>{detail.origin === "uploaded" ? "人工上传" : "测试发现"}</span>
                    <span className="text-muted-foreground">完整度</span>
                    <span>{completenessLabel(detail.meta).label}</span>
                    <span className="text-muted-foreground">大小</span>
                    <span>{humanSize(detail.size_bytes)}</span>
                    <span className="text-muted-foreground">创建时间</span>
                    <span>{formatTime(detail.created_at)}</span>
                    <span className="text-muted-foreground">消费时间</span>
                    <span>{formatTime(detail.consumed_at)}</span>
                  </div>
                </div>
                <div className="space-y-2 rounded-md border p-3">
                  <div className="text-xs font-semibold text-muted-foreground">落盘 / 标识</div>
                  <div>
                    <span className="text-muted-foreground">落盘路径：</span>
                    <code className="break-all">{detail.path || "—"}</code>
                  </div>
                  <div>
                    <span className="text-muted-foreground">SHA-256：</span>
                    <code className="break-all">{detail.sha256 || "—"}</code>
                  </div>
                  {detail.obtain_hint && (
                    <div>
                      <span className="text-muted-foreground">人工获取方式：</span>
                      <span className="break-words">{detail.obtain_hint}</span>
                    </div>
                  )}
                </div>
              </div>

              {detail.risk_status && detail.risk_detail && Object.keys(detail.risk_detail).length > 0 && (
                <div>
                  <div className="mb-1 text-xs font-semibold text-muted-foreground">
                    安全预检详情（risk_detail）
                  </div>
                  <pre className="max-h-56 overflow-auto rounded-md border bg-muted/40 p-3 text-[11px] leading-5">
                    {JSON.stringify(detail.risk_detail, null, 2)}
                  </pre>
                </div>
              )}

              <div>
                <div className="mb-1 text-xs font-semibold text-muted-foreground">
                  提取物（hosts / paths / appid / package / completeness / 人工补充记录）
                </div>
                <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-3 text-[11px] leading-5">
                  {JSON.stringify(detail.meta ?? {}, null, 2)}
                </pre>
              </div>

              <div className="rounded-md border p-3">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-medium">人工补充材料 / 修正状态</div>
                    <div className="text-xs text-muted-foreground">
                      补充后默认回到「未消费」并通知规划者；仍无法获得则保持「未获得」，仅更新人工获取方式。上传替换文件按人工材料免自动预检，可解除安全预检隔离。
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs text-muted-foreground">状态</span>
                    <select
                      className="h-8 rounded-md border bg-background px-2 text-xs"
                      value={patchStatus}
                      onChange={(e) => setPatchStatus(e.target.value)}
                      disabled={detail.risk_status === "risky"}
                    >
                      <option value="pending">未消费</option>
                      <option value="consuming">消费中</option>
                      <option value="consumed">已消费</option>
                      <option value="unobtained">未获得</option>
                    </select>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => void savePatchStatus()}
                      disabled={supplySaving || detail.risk_status === "risky"}
                    >
                      更新状态
                    </Button>
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <div className="text-[11px] font-medium text-muted-foreground">补充文件（可选）</div>
                    <input
                      ref={supplyFileRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => setSupplyFile(e.target.files?.[0] ?? null)}
                    />
                    <div className="flex items-center gap-2 rounded-md border border-dashed p-2">
                      <Button size="sm" variant="outline" onClick={() => supplyFileRef.current?.click()}>
                        选择文件
                      </Button>
                      <span className="truncate text-xs text-muted-foreground">
                        {supplyFile ? `${supplyFile.name}（${humanSize(supplyFile.size)}）` : "可上传 APK / wxapkg / 源码包 / 固件等"}
                      </span>
                    </div>
                  </div>
                  <div className="space-y-1">
                    <div className="text-[11px] font-medium text-muted-foreground">补充地址 / 下载链接（可选）</div>
                    <input
                      className="h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                      placeholder="https://..."
                      value={supplyUrl}
                      onChange={(e) => setSupplyUrl(e.target.value)}
                    />
                  </div>
                </div>

                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <div className="text-[11px] font-medium text-muted-foreground">粘贴文本线索 / 二维码内容 / AppID（可选）</div>
                    <textarea
                      className="min-h-24 w-full rounded-md border bg-background px-2.5 py-2 text-xs"
                      placeholder="例如：小程序二维码内容 / AppID / 安装包说明 / 可用的测试环境说明"
                      value={supplyText}
                      onChange={(e) => setSupplyText(e.target.value)}
                    />
                  </div>
                  <div className="space-y-3">
                    <div className="space-y-1">
                      <div className="text-[11px] font-medium text-muted-foreground">备注（可选）</div>
                      <input
                        className="h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                        placeholder="谁提供的、来源、版本等"
                        value={supplyNote}
                        onChange={(e) => setSupplyNote(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <div className="text-[11px] font-medium text-muted-foreground">人工获取方式</div>
                      <input
                        className="h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                        placeholder="例如：提供微信环境并扫码；上传导出的 wxapkg"
                        value={supplyHint}
                        onChange={(e) => setSupplyHint(e.target.value)}
                      />
                    </div>
                    <label className="flex cursor-pointer items-center gap-2 text-xs">
                      <input
                        type="checkbox"
                        checked={supplyStillUnobtained}
                        onChange={(e) => setSupplyStillUnobtained(e.target.checked)}
                      />
                      仍无法获得，保持「未获得」状态（只更新获取方式/线索）
                    </label>
                  </div>
                </div>

                <div className="mt-3 flex justify-end">
                  <Button size="sm" onClick={() => void submitSupply()} disabled={supplySaving}>
                    保存补充并通知规划者
                  </Button>
                </div>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}