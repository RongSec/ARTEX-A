"use client";

import * as React from "react";

import { ClockIcon, CoinsIcon, SaveIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { HoneypotPolicy, Task } from "@/lib/types";

const SECONDS_PER_MINUTE = 60;
const TOKENS_PER_M = 1_000_000;

type HoneypotMode = "off" | "standard" | "strict";
type ScopeAutoApprove = "" | "standard" | "strict";

function normalizeScopeAutoApprove(value?: string): ScopeAutoApprove {
  const v = (value ?? "").trim().toLowerCase();
  if (v === "standard" || v === "strict") return v;
  // 兼容尚未刷新到最新值的旧枚举：all/covered -> standard，off -> strict。
  if (v === "all" || v === "covered") return "standard";
  if (v === "off") return "strict";
  return "";
}

function normalizeMode(value?: string): HoneypotMode {
  const v = (value ?? "").trim().toLowerCase();
  if (v === "standard" || v === "strict") return v;
  return "off";
}

function formatScaled(raw: number, scale: number): string {
  if (!raw || raw <= 0) return "";
  return String(Number((raw / scale).toFixed(6)));
}

function parseScaled(text: string, scale: number): number | null {
  const s = text.trim();
  if (s === "") return 0;
  const n = Number(s);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.round(n * scale);
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + "M";
  if (n >= 1_000) return (n / 1_000).toFixed(1) + "k";
  return String(n);
}

export function HoneypotTab({ task, onUpdated }: { task: Task; onUpdated: () => void }) {
  const [mode, setMode] = React.useState<HoneypotMode>(() => normalizeMode(task.honeypot_mode));
  const [sandboxEnabled, setSandboxEnabled] = React.useState<boolean>(() => task.sandbox_enabled ?? normalizeMode(task.honeypot_mode) !== "off");
  const [scopeAutoApprove, setScopeAutoApprove] = React.useState<ScopeAutoApprove>(() =>
    normalizeScopeAutoApprove(task.scope_auto_approve),
  );
  const [timeoutMinutes, setTimeoutMinutes] = React.useState(() =>
    formatScaled(task.timeout_seconds ?? 0, SECONDS_PER_MINUTE),
  );
  const [maxTokensM, setMaxTokensM] = React.useState(() =>
    formatScaled(task.max_total_tokens ?? 0, TOKENS_PER_M),
  );
  const [policy, setPolicy] = React.useState<HoneypotPolicy | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [exempting, setExempting] = React.useState(false);
  const budgetExempt = !!task.budget_exempt;

  React.useEffect(() => {
    api
      .honeypotPolicy()
      .then(setPolicy)
      .catch(() => setPolicy(null));
  }, []);

  // 跟随任务最新数据回填（保存后 / 轮询刷新）；仅当已落库字段变化时重置草稿。
  React.useEffect(() => {
    setMode(normalizeMode(task.honeypot_mode));
    setSandboxEnabled(task.sandbox_enabled ?? normalizeMode(task.honeypot_mode) !== "off");
    setScopeAutoApprove(normalizeScopeAutoApprove(task.scope_auto_approve));
    setTimeoutMinutes(formatScaled(task.timeout_seconds ?? 0, SECONDS_PER_MINUTE));
    setMaxTokensM(formatScaled(task.max_total_tokens ?? 0, TOKENS_PER_M));
  }, [task.id, task.honeypot_mode, task.sandbox_enabled, task.scope_auto_approve, task.timeout_seconds, task.max_total_tokens]);

  const totalTokens = (task.tokens?.input_tokens ?? 0) + (task.tokens?.output_tokens ?? 0);
  const defaultTimeoutMin = policy?.budget?.timeout_seconds
    ? formatScaled(policy.budget.timeout_seconds, SECONDS_PER_MINUTE)
    : "";
  const defaultTokensM = policy?.budget?.max_total_tokens
    ? formatScaled(policy.budget.max_total_tokens, TOKENS_PER_M)
    : "";

  async function save() {
    const timeoutSeconds = parseScaled(timeoutMinutes, SECONDS_PER_MINUTE);
    const tokens = parseScaled(maxTokensM, TOKENS_PER_M);
    if (timeoutSeconds === null) {
      toast.error("墙钟上限格式无效：请输入不小于 0 的数字（单位分钟），留空表示跟随全局默认");
      return;
    }
    if (tokens === null) {
      toast.error("总 Token 上限格式无效：请输入不小于 0 的数字（单位 M），留空表示跟随全局默认");
      return;
    }
    setSaving(true);
    try {
      await api.honeypotTaskBudget(task.id, {
        honeypot_mode: mode,
        sandbox_enabled: sandboxEnabled,
        scope_auto_approve: scopeAutoApprove,
        budget: {
          timeout_seconds: timeoutSeconds,
          max_total_tokens: tokens,
        },
      });
      toast.success("已更新当前任务的蜜罐对抗设置");
      onUpdated();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function toggleExempt() {
    setExempting(true);
    try {
      await api.honeypotTaskBudget(task.id, { budget_exempt: !task.budget_exempt });
      toast.success(task.budget_exempt ? "已取消预算豁免" : "已豁免该任务的预算");
      onUpdated();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setExempting(false);
    }
  }

  return (
    <div className="flex max-w-4xl flex-col gap-4">
      {policy && !policy.enabled ? (
        <Alert>
          <ShieldAlertIcon />
          <AlertTitle>全局蜜罐对抗总开关当前关闭</AlertTitle>
          <AlertDescription>
            全局总开关只控制命令层蜜罐对抗/honeyguard（任务级蜜罐模式仍可保存但不生效）；运行时沙箱与 egress 出站代理由下方「运行时沙箱 + egress」开关独立控制，不随总开关关闭。
          </AlertDescription>
        </Alert>
      ) : null}
      {policy?.enabled && !policy.wall_clock_enabled ? (
        <Alert>
          <ClockIcon />
          <AlertTitle>全局墙钟策略已关闭</AlertTitle>
          <AlertDescription>当前任务即使配置了墙钟上限也不会触发硬预算暂停；如需生效请先在蜜罐对抗页开启墙钟策略。</AlertDescription>
        </Alert>
      ) : null}
      {task.budget_exhausted_reason ? (
        <Alert variant="destructive">
          <ShieldAlertIcon />
          <AlertTitle>该任务已触发硬预算保护</AlertTitle>
          <AlertDescription>
            原因：{task.budget_exhausted_reason}。保存下方设置会清除耗尽原因，但不会自动恢复任务；需要继续执行时请在页面顶部手动恢复。
          </AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-primary" /> 当前任务蜜罐对抗设置
          </CardTitle>
          <CardDescription>
            仅作用于任务 #{task.id}。任务级数值覆盖全局默认值；留空或填 0 表示跟随全局默认。保存后立即落库并对后续工具调用与预算检查生效。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label htmlFor="task-hp-mode">蜜罐对抗模式</Label>
              <NativeSelect
                id="task-hp-mode"
                value={mode}
                onChange={(e) => setMode(normalizeMode(e.target.value))}
                disabled={saving}
              >
                <NativeSelectOption value="off">关闭（不启用蜜罐命令对抗/honeyguard）</NativeSelectOption>
                <NativeSelectOption value="standard">标准（蜜罐 guard + 墙钟/Token 硬预算）</NativeSelectOption>
                <NativeSelectOption value="strict">严格（更严格的对抗约束）</NativeSelectOption>
              </NativeSelect>
              <p className="text-xs text-muted-foreground">只控制命令层蜜罐对抗/honeyguard 与硬预算；与下方运行时沙箱/egress 开关各自独立（r37 解耦，可关蜜罐但开沙箱）。关闭时保留预算配置值但不启用蜜罐对抗。</p>
            </div>
            <div className="flex flex-col gap-2 rounded-lg border p-3">
              <label className="flex items-center justify-between gap-3 text-sm">
                <span>运行时沙箱 + egress 强制代理</span>
                <Switch checked={sandboxEnabled} onCheckedChange={setSandboxEnabled} disabled={saving} />
              </label>
              <p className="text-xs text-muted-foreground">
                独立于蜜罐模式：开启后按全局沙箱配置启用 bwrap 隔离与 egress 白名单（只允许已批准范围：基线内自动扩 + 人工审批，以及全局外网白名单）；关闭后不启用沙箱/egress。
              </p>
            </div>
          </div>

          <div className="rounded-lg border p-3">
            <div className="grid gap-2">
              <Label htmlFor="task-scope-auto-approve">范围扩张审批策略</Label>
              <NativeSelect
                id="task-scope-auto-approve"
                value={scopeAutoApprove}
                onChange={(e) => setScopeAutoApprove(normalizeScopeAutoApprove(e.target.value))}
                disabled={saving}
              >
                <NativeSelectOption value="">跟随所属项目 / 系统全局策略（默认）</NativeSelectOption>
                <NativeSelectOption value="standard">standard · 标准（基线内自动扩张：域名到根域、IP 到 /24、CIDR 原样）</NativeSelectOption>
                <NativeSelectOption value="strict">strict · 严格（仅给定域名 / 当前 IP，不发散）</NativeSelectOption>
              </NativeSelect>
              <p className="text-xs text-muted-foreground">
                任务级覆盖：留空继承所属项目设置，项目未设置时跟随系统全局策略。两种策略下，输入显式端口只允许该 host:port；无端口时允许全端口。无论自动批准还是人工批准，纳入的新范围目标都会写入任务「测试资产」并参与覆盖度与收官门禁；超基线申请转人工审批。
              </p>
            </div>
          </div>

          <div className="rounded-lg border p-3">
            <div className="mb-3 flex items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium">预算豁免</div>
                <p className="text-xs text-muted-foreground">
                  开启后该任务不再受墙钟上限与总 Token 硬预算自动暂停约束（沙箱隔离与 egress 网络边界仍然生效）。点击右侧按钮立即生效，无需再点保存设置。
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Badge variant="outline" className={budgetExempt ? "border-sky-300 text-sky-600" : "text-muted-foreground"}>
                  {budgetExempt ? "已豁免" : "未豁免"}
                </Badge>
                <Button
                  size="sm"
                  variant={budgetExempt ? "outline" : "default"}
                  onClick={() => void toggleExempt()}
                  disabled={exempting || saving}
                >
                  {exempting ? "处理中…" : budgetExempt ? "取消预算豁免" : "豁免预算"}
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="flex flex-col gap-2">
                <Label htmlFor="task-hp-timeout" className="flex items-center gap-1.5">
                  <ClockIcon className="size-3.5" /> 墙钟硬上限（分钟）
                </Label>
                <Input
                  id="task-hp-timeout"
                  inputMode="decimal"
                  placeholder={defaultTimeoutMin ? `跟随全局默认（${defaultTimeoutMin} 分钟）` : "跟随全局默认"}
                  value={timeoutMinutes}
                  onChange={(e) => setTimeoutMinutes(e.target.value)}
                  disabled={saving || budgetExempt || exempting}
                />
                <p className="text-xs text-muted-foreground">单位：分钟。留空/0 = 跟随全局默认{defaultTimeoutMin ? `（${defaultTimeoutMin} 分钟）` : ""}。</p>
              </div>

              <div className="flex flex-col gap-2">
                <Label htmlFor="task-hp-tokens" className="flex items-center gap-1.5">
                  <CoinsIcon className="size-3.5" /> 总 Token 上限（M，百万 Token）
                </Label>
                <Input
                  id="task-hp-tokens"
                  inputMode="decimal"
                  placeholder={defaultTokensM ? `跟随全局默认（${defaultTokensM}M）` : "跟随全局默认"}
                  value={maxTokensM}
                  onChange={(e) => setMaxTokensM(e.target.value)}
                  disabled={saving || budgetExempt || exempting}
                />
                <p className="text-xs text-muted-foreground">
                  复用任务总计口径：输入 + 输出；输入已包含缓存读取/写入，不重复叠加。当前已用 {fmtTokens(totalTokens)}。
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-muted-foreground">
              当前模式：{mode === "off" ? "关闭" : mode === "strict" ? "严格" : "标准"}
              {" · "}
              已用总 Token：{fmtTokens(totalTokens)}
              {task.contained ? " · 已遏制（预算耗尽暂停）" : ""}
            </div>
            <Button size="sm" onClick={() => void save()} disabled={saving}>
              <SaveIcon className="size-3.5" /> {saving ? "保存中…" : "保存设置"}
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">全局策略参考（只读）</CardTitle>
          <CardDescription>修改全局总开关、沙箱运行时、egress 白名单与默认预算请前往「系统 → 蜜罐对抗」页面。</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">蜜罐对抗总开关</span>
            <span className={policy?.enabled ? "font-medium text-emerald-600" : "font-medium text-muted-foreground"}>
              {policy ? (policy.enabled ? "已开启" : "已关闭") : "加载中…"}
            </span>
          </div>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">全局墙钟策略</span>
            <span>{policy ? (policy.wall_clock_enabled ? "开启" : "关闭") : "加载中…"}</span>
          </div>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">默认墙钟上限</span>
            <span>{defaultTimeoutMin ? `${defaultTimeoutMin} 分钟` : policy ? "未设置" : "加载中…"}</span>
          </div>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">默认总 Token 上限</span>
            <span>{defaultTokensM ? `${defaultTokensM}M` : policy ? "未设置" : "加载中…"}</span>
          </div>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">运行时沙箱</span>
            <span>{policy ? (policy.sandbox.runtime_enabled ? `开启（按${policy.sandbox.granularity === "task" ? "任务" : "意图"}销毁）` : "关闭") : "加载中…"}</span>
          </div>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">全局默认范围扩张审批策略</span>
            <span>{policy ? (policy.scope?.auto_approve === "strict" ? "strict（严格）" : "standard（标准）") : "加载中…"}</span>
          </div>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <span className="text-muted-foreground">沙箱出站白名单（egress）</span>
            <span>{policy ? (policy.sandbox.network_egress_allowlist ? "开启" : "关闭") : "加载中…"}</span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}