"use client";

import * as React from "react";

import { CameraIcon, CpuIcon, FlaskConicalIcon, HardDriveIcon, KeyboardIcon, RadioTowerIcon, SearchIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { Settings } from "@/lib/types";

import { UpdateCard } from "./_components/update-card";

function formatBackupBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v.toFixed(0) : v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [packetShot, setPacketShot] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  // 自建 SearXNG 地址：单独一项，保存后立即生效（工具每次调用现读）。
  const [searxngUrlInput, setSearxngUrlInput] = React.useState("");
  const [savingSearxngUrl, setSavingSearxngUrl] = React.useState(false);
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [outboundProxyInput, setOutboundProxyInput] = React.useState("");
  const [savingOutboundProxy, setSavingOutboundProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  // 代理测试：目标可自定义，代理用输入框当前值（未保存也能测）。
  // 2026-12-09 用户口径：测试目标默认值用谷歌（可自行改，但默认必须是 google.com）。
  const [globalProxyTarget, setGlobalProxyTarget] = React.useState("https://www.google.com");
  const [outboundProxyTarget, setOutboundProxyTarget] = React.useState("https://www.google.com");
  const [testingGlobalProxy, setTestingGlobalProxy] = React.useState(false);
  const [testingOutboundProxy, setTestingOutboundProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // 2026-12-14 P7：noa 压缩参数（留空=默认）
  const [noaCtxLimit, setNoaCtxLimit] = React.useState("");
  const [noaNudgePct, setNoaNudgePct] = React.useState("");
  const [noaPreserveTok, setNoaPreserveTok] = React.useState("");
  const [noaMinRange, setNoaMinRange] = React.useState("");
  // 2026-12-15：流量保留天数已并入「存储管理 → 流量记录」，这里只留 host 白名单
  const [trafficKeep, setTrafficKeep] = React.useState("");
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setPacketShot(!!s.packet_shot_enabled);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setSearxngUrlInput(s.searxng_url || "");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setOutboundProxyInput(s.outbound_proxy ?? s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setNoaCtxLimit(s.noa_context_limit ? String(s.noa_context_limit) : "");
    setNoaNudgePct(s.noa_nudge_max_pct ? String(s.noa_nudge_max_pct) : "");
    setNoaPreserveTok(s.noa_preserve_recent_tokens ? String(s.noa_preserve_recent_tokens) : "");
    setNoaMinRange(s.noa_min_compress_range ? String(s.noa_min_compress_range) : "");
    setTrafficKeep(s.traffic_keep_hosts ?? "");
  }, []);

  // 存储管理（2026-12-07 用户要求放系统配置，不放拦截配置页）
  const [storageCfg, setStorageCfg] = React.useState<Awaited<ReturnType<typeof api.storageStats>> | null>(null);
  // 2027-01-01：数据备份列表（update.sh 写出的备份目录），用户确认升级正常后可逐个删除。
  const [storageBackups, setStorageBackups] = React.useState<Awaited<ReturnType<typeof api.storageBackups>> | null>(null);
  const [confirmDeleteBackup, setConfirmDeleteBackup] = React.useState<string | null>(null);
  const [backupDeleting, setBackupDeleting] = React.useState<string | null>(null);
  const loadStorage = React.useCallback(async () => {
    await Promise.all([
      api
        .storageStats()
        .then(setStorageCfg)
        .catch(() => {
          /* 忽略 */
        }),
      api
        .storageBackups()
        .then(setStorageBackups)
        .catch(() => {
          /* 忽略 */
        }),
    ]);
  }, []);
  React.useEffect(() => {
    void loadStorage();
  }, [loadStorage]);
  async function deleteStorageBackup(name: string) {
    setBackupDeleting(name);
    try {
      const r = await api.storageBackupDelete(name);
      toast.success(`已删除备份，释放 ${formatBackupBytes(r.freed_bytes)}`);
      setConfirmDeleteBackup(null);
      await loadStorage();
    } catch (e) {
      toast.error(`删除备份失败: ${(e as Error).message}`);
    } finally {
      setBackupDeleting(null);
    }
  }
  const [storageBusy, setStorageBusy] = React.useState(false);
  const [storagePolicy, setStoragePolicy] = React.useState<{
    enabled: boolean;
    min_free_gb: number;
    days_auto_enabled: boolean;
  } | null>(null);
  // 2026-12-09：和并发输入框同一个毛病——以前存 number，用户删末位时被 Number('')||0
  // 归一成 0，光标跟着跳，表现就是「最后一位改不了」。改成存原始字符串，失焦再归一。
  const [keepDraft, setKeepDraft] = React.useState<Record<string, string>>({});
  const loadStoragePolicy = React.useCallback(async () => {
    try {
      const c = await api.storageConfig();
      setStoragePolicy({ enabled: c.enabled, min_free_gb: c.min_free_gb, days_auto_enabled: !!c.days_auto_enabled });
      const kd: Record<string, string> = {};
      for (const [k, v] of Object.entries(c.keep_days ?? {})) kd[k] = String(v);
      setKeepDraft(kd);
    } catch {
      /* 忽略 */
    }
  }, []);
  React.useEffect(() => {
    void loadStoragePolicy();
  }, [loadStoragePolicy]);
  async function saveStoragePolicy(patch: {
    enabled?: boolean;
    min_free_gb?: number;
    days_auto_enabled?: boolean;
    keep_days?: Record<string, number>;
  }) {
    setStorageBusy(true);
    try {
      await api.storageConfigSet(patch);
      await loadStoragePolicy();
      await loadStorage();
      toast.success("存储策略已保存");
    } catch (e) {
      toast.error("保存失败: " + (e as Error).message);
    } finally {
      setStorageBusy(false);
    }
  }
  async function cleanupStorage(kind: string, keepDays: number) {
    setStorageBusy(true);
    try {
      const r = await api.storageCleanup(kind, keepDays);
      toast.success(`已清理 ${r.deleted} 行`);
      await loadStorage();
    } catch (e) {
      toast.error("清理失败: " + (e as Error).message);
    } finally {
      setStorageBusy(false);
    }
  }

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("已保存 Python 解释器配置");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [apply]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const togglePacketShot = (v: boolean) => {
    setPacketShot(v); // optimistic
    api
      .setSettings({ packet_shot_enabled: v })
      .then(apply)
      .catch(() => setPacketShot(!v)); // revert on failure
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  // 2026-12-14 P7：保存 noa 参数。空串→0（回落默认），非数字本地拦截。
  const saveNoaParams = () => {
    const vals: Record<string, number> = {
      noa_context_limit: Number(noaCtxLimit || 0),
      noa_nudge_max_pct: Number(noaNudgePct || 0),
      noa_preserve_recent_tokens: Number(noaPreserveTok || 0),
      noa_min_compress_range: Number(noaMinRange || 0),
    };
    if (Object.values(vals).some((n) => !Number.isFinite(n) || n < 0)) {
      toast.error("noa 参数必须是非负数，留空表示用默认值");
      return;
    }
    api
      .setSettings(vals)
      .then((s) => {
        apply(s);
        toast.success("noa 压缩参数已保存（对之后启动的运行生效）");
      })
      .catch((e) => toast.error(`保存失败：${e instanceof Error ? e.message : String(e)}`));
  };

  const saveTrafficKeep = () => {
    api
      .setSettings({ traffic_keep_hosts: trafficKeep.trim() })
      .then((s) => { apply(s); toast.success("流量白名单已保存（下次启动生效）"); })
      .catch((e) => toast.error(`保存失败：${e instanceof Error ? e.message : String(e)}`));
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 noa 上下文压缩（对之后启动的运行生效）" : "已关闭 noa 上下文压缩（恢复内置压缩）");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("已保存网络搜索配置");
      })
      .catch((e) => {
        toast.error("保存失败：" + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("已保存 Brave API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  // 保存 SearXNG 地址（空 = 清除，后端回落 127.0.0.1:8088）
  const saveSearxngUrl = () => {
    setSavingSearxngUrl(true);
    api
      .setSettings({ searxng_url: searxngUrlInput.trim() })
      .then((s) => {
        apply(s);
        toast.success("已保存 SearXNG 地址");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingSearxngUrl(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("已保存 Tavily API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveOutboundProxy = () => {
    setSavingOutboundProxy(true);
    api
      .setSettings({ outbound_proxy: outboundProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(
          outboundProxyInput.trim()
            ? "已保存上网代理（搜索 / 情报 / 自更新走它）"
            : "已清除上网代理（检索流量回落全局代理，未配则直连）",
        );
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingOutboundProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // testProxy 用输入框当前值（未保存也可）请求用户指定的目标，验证代理链路。
  // 没填代理时按「直连」测试，便于区分「代理不通」和「目标本身不可达」。
  const testProxy = (which: "global" | "outbound") => {
    const proxy = (which === "global" ? globalProxyInput : outboundProxyInput).trim();
    const target = which === "global" ? globalProxyTarget : outboundProxyTarget;
    const setBusy = which === "global" ? setTestingGlobalProxy : setTestingOutboundProxy;
    setBusy(true);
    api
      .proxyTest({ proxy, target: target.trim() })
      .then((r) => {
        if (!r.ok) {
          toast.error(`代理不可用：${r.error || "未知错误"}`);
          return;
        }
        const via = proxy ? "经代理" : "直连";
        toast.success(`${via}可用 · HTTP ${r.status} · ${r.elapsed_ms}ms`);
      })
      .catch((e) => toast.error("测试失败：" + (e as Error).message))
      .finally(() => setBusy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: outboundProxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error("搜索测试失败：" + (r.error || "未知错误"));
      })
      .catch((e) => toast.error("搜索测试失败：" + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">系统配置</h1>
        <p className="text-muted-foreground text-sm">全局运行时开关</p>
      </div>

      {/* 多列而非 grid：网络搜索卡片比其余高数倍，且高度随所选后端变化（brave/tavily
          的 key 输入是条件渲染）。grid 会按最高的一张撑满整行、在旁边留下大片空白，
          多列则自动按内容高度平衡填充。卡片间距靠 mb 而非 gap——多列布局下
          column-gap 只管列间距，行间距要由子元素自己给。 */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <UpdateCard />

        {/* 存储管理：磁盘水位 + 各数据集占用 + 按保留天数清理 */}
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <HardDriveIcon className="size-4" />
              存储管理
            </CardTitle>
            <CardDescription>
              审批、活动、LLM 录制、流量与沙箱快照都占磁盘；磁盘写满会影响数据库。这里看占用并按保留天数清理。可用空间低于阈值时：先按各类保留天数清理过期数据，仍不足则按当前占用从大到小依次对每个类型清理最旧约 50%，每清理一类复测水位，达标即停；当天活跃流量分片和仍被工作区软链引用的快照不会被删。流量记录按自然日分片存储，到期清理直接删除整天分片目录（不逐行删库，空间立即释放）；沙箱快照（data/audit/sandbox/task-&lt;id&gt;/）为运行时沙箱销毁前归档的只读隔离文件，保留 0 天时“清理过期”会清空全部任务快照。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-muted/20 px-3 py-2">
              <div className="flex items-center gap-2">
                <Switch
                  id="storage-auto"
                  checked={!!storagePolicy?.enabled}
                  disabled={storageBusy || !storagePolicy}
                  onCheckedChange={(v) => void saveStoragePolicy({ enabled: v })}
                />
                <label htmlFor="storage-auto" className="cursor-pointer text-xs">
                  可用空间低于阈值时自动清理
                </label>
              </div>
              <div className="flex items-center gap-1 text-xs">
                可用 &lt;
                <Input
                  type="number"
                  min={1}
                  max={500}
                  className="h-7 w-16"
                  value={storagePolicy?.min_free_gb ?? 12}
                  disabled={storageBusy || !storagePolicy || !storagePolicy.enabled}
                  onChange={(e) => setStoragePolicy((c) => (c ? { ...c, min_free_gb: Number(e.target.value) || 12 } : c))}
                  onBlur={(e) => void saveStoragePolicy({ min_free_gb: Number(e.target.value) || 12 })}
                />
                GB
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  id="storage-auto-days"
                  checked={!!storagePolicy?.days_auto_enabled}
                  disabled={storageBusy || !storagePolicy}
                  onCheckedChange={(v) => void saveStoragePolicy({ days_auto_enabled: v })}
                />
                <label htmlFor="storage-auto-days" className="cursor-pointer text-xs">
                  按保留天数每日自动清理
                </label>
              </div>
            </div>
            <div className="flex items-center justify-between">
              <div className="text-xs">
                {storageCfg?.disk ? (
                  <span className={storageCfg.disk.used_pct >= 90 ? "text-rose-600" : "text-muted-foreground"}>
                    磁盘：{storageCfg.disk.free_gb.toFixed(1)} GB 可用 / {storageCfg.disk.total_gb.toFixed(1)} GB（已用{" "}
                    {storageCfg.disk.used_pct.toFixed(1)}%）
                    {storageCfg.data_dir_bytes ? ` · 数据目录 ${(storageCfg.data_dir_bytes / 1024 / 1024).toFixed(0)} MB` : ""}
                  </span>
                ) : (
                  <span className="text-muted-foreground">加载中…</span>
                )}
              </div>
              <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => void loadStorage()} disabled={storageBusy}>
                刷新
              </Button>
            </div>
            <div className="overflow-hidden rounded-lg border">
              <table className="w-full text-xs">
                <thead className="bg-muted/40 text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2 text-left font-medium">数据集</th>
                    <th className="px-3 py-2 text-left font-medium">占用</th>
                    <th className="px-3 py-2 text-left font-medium">24h 新增</th>
                    <th className="px-3 py-2 text-left font-medium">行数/快照数</th>
                    <th className="px-3 py-2 text-left font-medium">保留</th>
                    <th className="px-3 py-2 text-right font-medium">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {(storageCfg?.items ?? []).map((it) => (
                    <tr key={it.key} className="border-t">
                      <td className="px-3 py-2">{it.name}</td>
                      <td className="px-3 py-2">{(it.size_bytes / 1024 / 1024).toFixed(1)} MB</td>
                      <td className="px-3 py-2">
                        {(() => {
                          const b = (it as { last24h_bytes?: number }).last24h_bytes ?? 0;
                          if (b <= 0) return <span className="text-muted-foreground">—</span>;
                          const mb = b / 1024 / 1024;
                          return (
                            <span className={mb >= 100 ? "text-amber-600" : "text-emerald-600"}>
                              +{mb >= 1024 ? `${(mb / 1024).toFixed(2)} GB` : `${mb.toFixed(1)} MB`}
                            </span>
                          );
                        })()}
                      </td>
                      <td className="px-3 py-2">{it.rows}</td>
                      <td className="px-3 py-2">
                        <Input
                          type="number"
                          min={0}
                          className="h-7 w-16"
                          value={keepDraft[it.key] ?? String(it.keep_days)}
                          disabled={storageBusy}
                          onChange={(e) => setKeepDraft((d) => ({ ...d, [it.key]: e.target.value }))}
                          onBlur={(e) => {
                            const n = Math.max(0, Number(e.target.value) || 0);
                            setKeepDraft((d) => {
                              const next = { ...d };
                              delete next[it.key];
                              return next;
                            });
                            void saveStoragePolicy({ keep_days: { [it.key]: n } });
                          }}
                        />
                        <span className="ml-1 text-muted-foreground">天</span>
                      </td>
                      <td className="px-3 py-2 text-right">
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-6 text-[11px]"
                          disabled={storageBusy}
                          onClick={() => void cleanupStorage(it.key, it.keep_days)}
                        >
                          清理过期
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-2 text-[11px] leading-relaxed text-muted-foreground">
              24h 新增按真实占用增量统计：当前占用 − 24 小时前基准采样 + 期间清理释放量（每分钟采样；快照按创建时间统计，并补回 24h 内创建后被清理掉的字节）。新部署首次启动后从空基准开始累计，24 小时后进入完整滚动窗口。
            </div>
            <div className="mt-4 space-y-2">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="text-xs font-medium">数据备份</div>
                <div className="text-[11px] text-muted-foreground">
                  在线更新前自动生成的数据库快照与手动备份；确认新版本运行正常后，可按需逐个删除。
                </div>
              </div>
              <div className="overflow-hidden rounded-lg border">
                <table className="w-full text-xs">
                  <thead className="bg-muted/40 text-muted-foreground">
                    <tr>
                      <th className="px-3 py-2 text-left font-medium">备份时间</th>
                      <th className="px-3 py-2 text-left font-medium">来源</th>
                      <th className="px-3 py-2 text-left font-medium">占用</th>
                      <th className="px-3 py-2 text-left font-medium">状态</th>
                      <th className="px-3 py-2 text-right font-medium">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(storageBackups?.items ?? []).length === 0 ? (
                      <tr className="border-t">
                        <td colSpan={5} className="px-3 py-3 text-center text-muted-foreground">
                          {storageBackups && !storageBackups.dir_present
                            ? "未检测到备份目录（升级脚本生成的备份会显示在这里）"
                            : "暂无数据备份"}
                        </td>
                      </tr>
                    ) : (
                      (storageBackups?.items ?? []).map((b) => (
                        <tr key={b.name} className="border-t">
                          <td className="px-3 py-2">
                            <div>{b.created_at}</div>
                            <div className="font-mono text-[10px] text-muted-foreground">{b.name}</div>
                          </td>
                          <td className="px-3 py-2">
                            <div>{b.kind_label}</div>
                            {b.from && b.to ? (
                              <div className="text-[10px] text-muted-foreground">
                                {b.from} → {b.to}
                              </div>
                            ) : null}
                          </td>
                          <td className="px-3 py-2" title={`数据库快照 ${formatBackupBytes(b.dump_bytes)}`}>
                            {formatBackupBytes(b.size_bytes)}
                          </td>
                          <td className="px-3 py-2">
                            {b.validated ? (
                              <span className="text-emerald-600">已校验</span>
                            ) : (
                              <span className="text-amber-600">未校验/历史备份</span>
                            )}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {confirmDeleteBackup === b.name ? (
                              <span className="inline-flex items-center gap-1">
                                <Button
                                  variant="destructive"
                                  size="sm"
                                  className="h-6 text-[11px]"
                                  disabled={backupDeleting === b.name}
                                  onClick={() => void deleteStorageBackup(b.name)}
                                >
                                  {backupDeleting === b.name ? "删除中…" : "确认删除"}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-6 text-[11px]"
                                  disabled={backupDeleting === b.name}
                                  onClick={() => setConfirmDeleteBackup(null)}
                                >
                                  取消
                                </Button>
                              </span>
                            ) : (
                              <Button
                                variant="ghost"
                                size="sm"
                                className="h-6 text-[11px] text-rose-600 hover:text-rose-700"
                                disabled={storageBusy || backupDeleting !== null}
                                onClick={() => setConfirmDeleteBackup(b.name)}
                              >
                                <Trash2Icon className="mr-1 size-3" />
                                删除
                              </Button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <div className="text-[11px] leading-relaxed text-muted-foreground">
                删除会移除整份备份目录（含数据库快照），不可恢复；在线更新成功后只会自动保留最近若干份在线备份，手动/历史备份不会自动轮转。
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              流量捕获
            </CardTitle>
            <CardDescription>
              开启后，所有 Agent 的 HTTP 流量经记录代理全量落库，并向 Agent 注入 traffic_search / traffic_get
              工具与代理配置（提示词含代理说明）。
              <br />
              关闭（默认）时不记录任何流量：Agent
              <b>不会</b>拿到代理配置与流量工具，提示词也<b>不含</b>代理相关内容。切换后会即时重建 Agent 生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
                {trafficCapture ? "已开启 · 正在记录流量并注入代理" : "已关闭 · 不记录、不注入代理"}
              </Label>
              <Switch
                id="traffic-capture"
                checked={trafficCapture}
                disabled={!loaded || saving}
                onCheckedChange={toggleTraffic}
              />
            </div>
            {/* 2026-12-15 用户口径：保留天数统一在「存储管理 → 流量记录」设置，这里不再重复。 */}
            <div className="grid gap-3 rounded-md border bg-muted/30 p-3">
              <div className="space-y-1">
                <Label htmlFor="traffic-keep" className="text-xs">永久保留的 host（逗号分隔）</Label>
                <Input id="traffic-keep" placeholder="例：app.example.com,sso.example.org"
                  value={trafficKeep} onChange={(e) => setTrafficKeep(e.target.value)} disabled={!loaded} />
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-muted-foreground">保留天数在「存储管理 → 流量记录」设置；白名单 host 永远保留证据</span>
                <Button size="sm" variant="outline" onClick={saveTrafficKeep} disabled={!loaded}>保存</Button>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent 自动绑定流量
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              默认关闭。开启后，漏洞入库时触发的报告 Agent 会核对已有 HTTP 请求/响应，关联对应流量后再编写报告。
              <b>查阅数据包及额外的工具调用会增加 Token 消耗。</b>
              <br />
              TCP、未抓包或没有匹配流量时仍可正常上报。此开关不影响流量捕获、人工绑定及已保存证据的查看。 对下一轮 Agent
              生效；关闭后会立即拒绝新的自动绑定。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "已开启 · 会增加 Token 消耗" : "已关闭 · 可继续人工绑定"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CameraIcon className="size-4" />
              漏洞报文自动截图
            </CardTitle>
            <CardDescription id="packet-shot-enabled-description">
              默认开启。开启后，新报告漏洞在复现步骤成功关联流量后，自动为每步 HTTP
              请求/响应生成**左请求、右响应**并排的报文截图（Burp 式 PNG，凭据类头值
              自动脱敏），进证据条与报告；报告渲染前若漏洞还没有截图，也会当场补渲。
              <b>关闭后报告不再带报文截图</b>。
              <br />
              <b>依赖流量捕获开启</b>：报文↔流量关联（exchange_id
              回填）只在流量捕获开着、库里有候选报文时产出；关闭捕获时自动通道零行为。
              漏洞详情页的「生成截图」按钮不受本闸约束（显式点击即显式渲染）。自动截图只覆盖
              自动生成行，手工粘贴/上传的截图永不被替换。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="packet-shot-enabled" className="text-sm font-normal text-muted-foreground">
              {packetShot ? "已开启 · 报告带左请求/右响应截图（需流量捕获在开）" : "已关闭 · 报告不再带报文截图"}
            </Label>
            <Switch
              id="packet-shot-enabled"
              aria-describedby="packet-shot-enabled-description"
              checked={packetShot}
              disabled={!loaded}
              onCheckedChange={togglePacketShot}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              全局代理
            </CardTitle>
            <CardDescription>
              所有 Agent 的<b>渗透测试 / 扫描目标流量</b>经此代理出网（隐藏源 IP / 走跳板）。支持{" "}
              <b>http / https / socks5</b>，可带 <code>user:pass</code> 认证。留空=直连。
              <br />
              与「上网代理」的分工：<b>打目标走这里，查资料走上网代理</b>；上网代理留空时检索流量也回落到这里。
              <br />
              开启<b>流量捕获</b>时，它作为记录代理的<b>上游</b>（流量仍全量落库，再经此代理出网）；关闭捕获时，直接注入
              Agent 的 bash / WebFetch 出网。与网络搜索代理、LLM 代理相互独立。
              <br />
              <b>提示</b>：socks5 在<b>关闭捕获</b>时依赖各命令行工具对 <code>ALL_PROXY</code> 的支持（curl
              可用，部分工具可能忽略）； 若主要用 socks5，建议开启流量捕获——此路径由 MITM
              亲自拨号，工具无感知、稳定生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              代理地址
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? "已配置 · 所有目标流量经此代理出网" : "未配置 · 目标流量直连出网"}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="h-8 min-w-48 flex-1"
                autoComplete="off"
                placeholder="测试目标，默认 https://www.baidu.com"
                value={globalProxyTarget}
                disabled={!loaded || testingGlobalProxy}
                onChange={(e) => setGlobalProxyTarget(e.target.value)}
                aria-label="全局代理测试目标"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => testProxy("global")}
                disabled={!loaded || testingGlobalProxy}
              >
                {testingGlobalProxy ? "测试中…" : "测试代理"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              上网代理
            </CardTitle>
            <CardDescription>
              用于<b>访问外网检索资源</b>：搜索引擎（web_search）、漏洞情报同步（NVD / CISA KEV）、
              PoC 线索聚合（GitHub）、平台自更新。
              <br />
              <b>渗透测试流量不走这里</b>——打目标始终走上面的「全局代理」，未配置则直连。
              需要访问 Google / GitHub / NVD 而内网只有特定出口时，填这里即可，不必把测试流量也绕出去。
              <br />
              支持 <b>http / https / socks5</b>，可带 <code>user:pass</code> 认证。留空=不单独配置：
              检索流量回落到全局代理，全局代理也为空则直连。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="outbound-proxy" className="text-sm font-normal text-muted-foreground">
              代理地址
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="outbound-proxy"
                autoComplete="off"
                placeholder="http://user:pass@host:port 或 socks5://host:1080（留空=回落全局/直连）"
                value={outboundProxyInput}
                disabled={!loaded || savingOutboundProxy}
                onChange={(e) => setOutboundProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveOutboundProxy} disabled={!loaded || savingOutboundProxy}>
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {outboundProxyInput.trim()
                ? "已配置 · 搜索 / 情报 / 自更新经此代理出网"
                : "未配置 · 检索流量回落全局代理，全局也为空则直连"}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="h-8 min-w-48 flex-1"
                autoComplete="off"
                placeholder="测试目标，默认 https://www.baidu.com"
                value={outboundProxyTarget}
                disabled={!loaded || testingOutboundProxy}
                onChange={(e) => setOutboundProxyTarget(e.target.value)}
                aria-label="上网代理测试目标"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => testProxy("outbound")}
                disabled={!loaded || testingOutboundProxy}
              >
                {testingOutboundProxy ? "测试中…" : "测试代理"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              操作约束注入
            </CardTitle>
            <CardDescription>
              开启后，把每个任务的<b>操作约束</b>（在任务总览「操作约束」里维护的 allow/deny 条目）拼进对应 Agent
              的系统提示，用来框定探索边界（如「仅测当前端口」「禁止爆破」）。
              <br />
              可分别控制注入到 <b>规划者（planner）</b>与 <b>执行者（worker）</b>
              ；默认都开。切换即时生效（下一轮读取），无需重建 Agent。关闭后该 Agent 不再看到约束。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                注入规划者（planner）{injectPlanner ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                注入执行者（worker）{injectWorker ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              实验功能
            </CardTitle>
            <CardDescription>
              尚在验证中的机制，默认关闭。可能改变 Agent 行为或影响稳定性，请在了解影响后启用。
              <br />
              <b>noa 上下文压缩</b>：由模型主动压缩长对话历史（norma v0.4.0）。开启后平台接入的四类 Agent（
              <b>规划者 / 执行者 / 主 Agent / 对话</b>）改用 noa 接管上下文，取代内置压缩，
              压缩原文会归档到任务工作目录下便于回溯。切换即时生效（对之后启动的运行生效），无需重建 Agent；
              关闭后立即恢复内置压缩。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
                noa 上下文压缩{noaCompaction ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="noa-compaction"
                checked={noaCompaction}
                disabled={!loaded}
                onCheckedChange={toggleNoaCompaction}
              />
            </div>
            {/* 2026-12-14 P7：压缩参数入口。留空=用 norma 默认值。 */}
            <div className="grid gap-3 rounded-md border bg-muted/30 p-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="noa-ctx-limit" className="text-xs">上下文窗口（token）</Label>
                <Input id="noa-ctx-limit" type="number" min={0} max={2000000} placeholder="默认 200000"
                  value={noaCtxLimit} onChange={(e) => setNoaCtxLimit(e.target.value)} disabled={!loaded} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="noa-nudge-pct" className="text-xs">催压阈值占比（0~1）</Label>
                <Input id="noa-nudge-pct" type="number" min={0} max={1} step={0.05} placeholder="默认 0.75"
                  value={noaNudgePct} onChange={(e) => setNoaNudgePct(e.target.value)} disabled={!loaded} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="noa-preserve-tok" className="text-xs">尾部保留 token</Label>
                <Input id="noa-preserve-tok" type="number" min={0} max={100000} placeholder="默认 5000"
                  value={noaPreserveTok} onChange={(e) => setNoaPreserveTok(e.target.value)} disabled={!loaded} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="noa-min-range" className="text-xs">最小压缩区间（字符）</Label>
                <Input id="noa-min-range" type="number" min={0} max={200000} placeholder="默认 5000"
                  value={noaMinRange} onChange={(e) => setNoaMinRange(e.target.value)} disabled={!loaded} />
              </div>
              <div className="sm:col-span-2 flex items-center justify-between gap-2">
                <span className="text-[11px] text-muted-foreground">留空即用 norma 内置默认值；保存后对之后启动的运行生效</span>
                <Button size="sm" variant="outline" onClick={saveNoaParams} disabled={!loaded}>保存参数</Button>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              网络搜索
            </CardTitle>
            <CardDescription>
              这是网络搜索的<b>总开关 + 来源配置</b>。开启后，才能在<b>每个 Agent 的配置</b>里单独选择是否启用
              <b>web_search</b>（仅返回标题/链接/摘要，不抓取正文；抓取由 WebFetch 负责）。网络搜索<b>不走</b>
              记录代理，独立于流量捕获。
              <br />
              来源可选 <b>DuckDuckGo（ddgs）</b>（无需 Key）、<b>Brave（免费版）</b>（需填写 Brave API Key）、{" "}
              <b>Tavily</b>（需填写 Tavily API Key）、<b>DeepSeek</b>（复用当前 LLM 配置）或{" "}
              <b>SearXNG</b>（自建实例，无 API 配额）。总开关关闭时，各 Agent 的网络搜索开关不可用。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "总开关已开启 · 可在各 Agent 配置里单独启用" : "已关闭 · 各 Agent 无法启用网络搜索"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">搜索来源</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="选择来源" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo（ddgs · 免费无 Key）</SelectItem>
                    <SelectItem value="brave-free">Brave（免费版 · 需 Key）</SelectItem>
                    <SelectItem value="tavily">Tavily（需 Key）</SelectItem>
                    <SelectItem value="deepseek">DeepSeek（官方）</SelectItem>
                    <SelectItem value="searxng">SearXNG（自建 · 无 API 配额）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
            {webSearch && backend === "searxng" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="searxng-url" className="text-sm font-normal text-muted-foreground">
                  SearXNG 地址
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="searxng-url"
                    autoComplete="off"
                    placeholder="http://127.0.0.1:8088（留空用默认）"
                    value={searxngUrlInput}
                    disabled={!loaded || savingSearxngUrl}
                    onChange={(e) => setSearxngUrlInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveSearxngUrl} disabled={!loaded || savingSearxngUrl}>
                    保存
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  SearXNG 需开启 <code className="bg-muted rounded px-1">format=json</code>（settings.yml 的 search.formats），
                  并关闭 <code className="bg-muted rounded px-1">limiter</code>；上游出口由 SearXNG 自己配代理，
                  本系统只连这个地址。工具名仍是 <b>web_search</b>，每个 Agent 仍需在 Agent 配置里打开「网络搜索」。
                </p>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek 官方联网搜索</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  该来源直接复用<b>当前激活的 LLM 配置</b>。因此它
                  <b>仅支持 DeepSeek 官方模型</b>，且该配置<b>必须使用 anthropic 协议</b>
                  ——DeepSeek 的 OpenAI 协议端点不支持服务端搜索。切换 LLM 配置后此来源可能失效。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  与其它来源不同，搜索由 <b>DeepSeek 服务端执行</b>：每次搜索会额外消耗一次模型调用（产生 Token
                  费用），搜索请求<b>不经过上面的出口代理</b>，也<b>不计入流量留痕</b>；返回结果<b>只有标题和链接</b>
                  （无摘要），需要正文时由 WebFetch 抓取。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  是否满足上述条件由你自行确认，系统不做拦截；可用下方「测试搜索」按钮实际跑一次来验证。
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "已配置（留空则不变）" : "输入 Brave API Key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    已选择 Brave 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  免费版额度约 2,000 次/月。前往 https://brave.com/search/api/ 获取 Key。
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "已配置（留空则不变）" : "输入 Tavily API Key（tvly-…）"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    已选择 Tavily 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">前往 https://tavily.com 注册并获取 API Key。</p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  用当前配置（来源 + 代理 + Key）实际搜索一次「test」，验证是否可用。
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "测试中…" : "测试搜索"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              自定义脚本 · Python 解释器
            </CardTitle>
            <CardDescription>
              自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
              特定版本的绝对路径，留空则运行时自动检测。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3（留空=自动检测）"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                重新检测
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              工作并发 · Work Agent 数
            </CardTitle>
            <CardDescription>
              每个任务并发运行的工作 agent 数量（默认 3）。数值越大并发探测越多、消耗也越高。修改后
              <b>对之后启动的任务生效</b>，正在运行的任务不受影响。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              会话输入框发送键位
            </CardTitle>
            <CardDescription>
              对话页与任务详情的主 Agent 会话输入框共用此设置，选择后立即生效、无需保存。
              <br />
              该偏好<b>只存在本浏览器</b>，不随账号同步，换浏览器或清理站点数据后需重新设置。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              发送方式
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>

        {/* 危险操作：一键清理项目数据（配置保留） */}
        <Card className="border-rose-300/60">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base text-rose-600">
              <ShieldAlertIcon className="size-4" /> 危险操作
            </CardTitle>
            <CardDescription>
              一键清理：删除除配置外的一切项目数据（项目 / 任务 / 发现 / 报告 / 资产 / 活动 / 会话 / 审批 /
              统计），保留系统配置、模型、agent、模板、拦截规则与漏洞情报库。清理后建议立即重启服务。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ResetProjectDataCard />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// ResetProjectDataCard 一键清理（二次确认：输入「清理」）。
function ResetProjectDataCard() {
  const [open, setOpen] = React.useState(false);
  const [confirm, setConfirm] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center gap-3">
        <Button variant="destructive" size="sm" onClick={() => setOpen(true)} disabled={busy}>
          <Trash2Icon className="size-4" /> 一键清理项目数据
        </Button>
        <span className="text-muted-foreground text-xs">清理不可恢复，配置类数据不会被动</span>
      </div>
      {open && (
        <div className="rounded-md border border-rose-300 bg-rose-50/50 p-3">
          <p className="mb-2 text-xs text-rose-700">
            这是不可恢复操作。请在下方输入「清理」以确认：
          </p>
          <div className="flex items-center gap-2">
            <Input value={confirm} onChange={(e) => setConfirm(e.target.value)} placeholder="输入：清理" className="h-8 w-40" />
            <Button
              variant="destructive"
              size="sm"
              disabled={busy || confirm !== "清理"}
              onClick={async () => {
                setBusy(true);
                try {
                  const r = await api.resetProjectData("清理");
                  toast.success(r.notice || "项目数据已清空");
                  setOpen(false);
                  setConfirm("");
                  // 清理后服务会自动重启（约 10 秒）：轮询健康检查，恢复后提示并刷新
                  void (async () => {
                    for (let i = 0; i < 40; i++) {
                      await new Promise((res) => setTimeout(res, 2000));
                      try {
                        const h = await api.health();
                        if (h?.ok) {
                          toast.success("服务已重启完成");
                          window.location.reload();
                          return;
                        }
                      } catch {
                        /* 重启中，继续等 */
                      }
                    }
                  })();
                } catch (e) {
                  toast.error("清理失败：" + (e as Error).message);
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? "清理中…" : "确认清理"}
            </Button>
            <Button variant="ghost" size="sm" onClick={() => { setOpen(false); setConfirm(""); }} disabled={busy}>
              取消
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
