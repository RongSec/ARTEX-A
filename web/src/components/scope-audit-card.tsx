"use client";

import * as React from "react";
import { toast } from "sonner";
import { ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api } from "@/lib/api";
import type { LLMProfile, ScopeAuditConfig } from "@/lib/types";

const FOLLOW_ACTIVE = "0"; // profile_id 0 = 跟随激活/默认配置

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      {children}
    </label>
  );
}

// ScopeAuditCard 配置「范围扩张 AI 审计」：独立开关，不改变 standard/strict 策略，
// 只接管两种策略已经生成的 pending 范围扩张事件；模型判不了/失败/超时仍留人工。
export function ScopeAuditCard() {
  const [cfg, setCfg] = React.useState<ScopeAuditConfig | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [c, ps] = await Promise.all([api.interceptScopeAuditGet(), api.llmProfiles()]);
      setCfg(c);
      setProfiles(ps);
    } catch (e) {
      toast.error("加载范围扩张 AI 审计配置失败: " + (e as Error).message);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  function patch(p: Partial<ScopeAuditConfig>) {
    setCfg((c) => (c ? { ...c, ...p } : c));
  }

  async function saveCfg(p: Partial<ScopeAuditConfig>, okMsg?: string, clearPrompt = false) {
    if (!cfg) return;
    const next = { ...cfg, ...p };
    setSaving(true);
    try {
      const r = await api.interceptScopeAuditSet({
        enabled: next.enabled,
        profile_id: next.profile_id,
        prompt: clearPrompt ? "" : next.prompt,
        timeout_seconds: next.timeout_seconds,
        idle_timeout_seconds: next.idle_timeout_seconds,
        approval_timeout_seconds: next.approval_timeout_seconds,
        approval_timeout_action: next.approval_timeout_action,
      });
      setCfg(r.config);
      toast.success(okMsg ?? "范围扩张 AI 审计设置已保存（即时生效）");
    } catch (e) {
      toast.error("保存失败: " + (e as Error).message);
      await load();
    } finally {
      setSaving(false);
    }
  }

  if (!cfg) {
    return (
      <div className="mt-4 rounded-lg border p-4 text-sm text-muted-foreground">
        范围扩张 AI 审计配置加载中…
      </div>
    );
  }

  return (
    <div className="mt-4 rounded-lg border bg-muted/20 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="flex items-center gap-1.5 text-sm font-medium">
          <ShieldAlertIcon className="size-4" />
          范围扩张 AI 审计
        </h3>
        <Badge variant={cfg.enabled ? "default" : "outline"}>{cfg.enabled ? "已开启" : "未开启"}</Badge>
        <Badge variant="secondary">{cfg.is_default ? "内置默认提示词" : "已自定义提示词"}</Badge>
        <span className="text-xs text-muted-foreground">修改即时生效，无需点右上角「保存策略」</span>
      </div>
      <p className="mt-1 text-muted-foreground text-xs leading-relaxed">
        独立开关，不是第三种范围策略：仅对 standard / strict 已按原流程生成的 <b>pending</b> 范围扩张事件做审计，不建议、也不接管基线内自动放行。
        模型可直接批准建议范围 / 仅批准精确值 / 拒绝；模型判不了（ask_human）、超时、出错或无法解析时保留人工审批。
        超过下方「审批等待超时」仍未处理的待审批事件，会按「超时后默认动作」自动裁决（默认自动拒绝）。
      </p>

      <div className="mt-4 grid gap-4 lg:grid-cols-5">
        <div className="flex min-w-0 flex-col gap-2 lg:col-span-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-medium">范围扩张审计提示词</p>
            <div className="flex items-center gap-2">
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-xs"
                disabled={saving}
                onClick={() => void saveCfg({}, "范围扩张审计提示词已保存")}
              >
                保存审计提示词
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-xs"
                disabled={saving}
                onClick={() => void saveCfg({}, "已恢复范围扩张审计默认模板", true)}
              >
                恢复默认模板
              </Button>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            模型据此判定 approve / approve_exact / reject / ask_human；末尾输出协议由应用强制追加，自定义提示词不能移除。
          </p>
          <Textarea
            className="min-h-[18rem] flex-1 resize-none font-mono text-xs leading-relaxed"
            value={cfg.prompt}
            onChange={(e) => patch({ prompt: e.target.value })}
            placeholder="留空使用内置模板"
            spellCheck={false}
          />
          <p className="text-right text-[11px] text-muted-foreground">
            {cfg.prompt.length} 字{cfg.is_default ? "（当前为内置默认）" : ""}
          </p>
        </div>

        <div className="flex min-w-0 flex-col gap-4 lg:col-span-2">
          <div className="flex items-start justify-between gap-3 rounded-lg border p-3">
            <div className="space-y-1">
              <p className="text-sm font-medium">启用范围扩张 AI 审计</p>
              <p className="text-xs text-muted-foreground">
                关闭时范围扩张事件保持纯人工审批；开启后后台队列即时审计待审批事件，并支持模型直接批准或拒绝。
              </p>
            </div>
            <Switch
              checked={cfg.enabled}
              disabled={saving}
              onCheckedChange={(v) => void saveCfg({ enabled: v }, v ? "已开启范围扩张 AI 审计" : "已关闭范围扩张 AI 审计")}
            />
          </div>

          <Field label="审计模型">
            <Select
              value={String(cfg.profile_id || 0)}
              disabled={saving}
              onValueChange={(v) => void saveCfg({ profile_id: Number(v) }, "审计模型已保存")}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={FOLLOW_ACTIVE}>跟随激活配置</SelectItem>
                {profiles.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name}（{p.model}）
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="无响应超时（秒）">
              <Input
                type="number"
                min={5}
                max={600}
                value={cfg.idle_timeout_seconds}
                disabled={saving}
                onChange={(e) => {
                  const n = parseInt(e.target.value, 10);
                  if (n > 0) patch({ idle_timeout_seconds: n });
                }}
                onBlur={(e) => {
                  const n = Math.min(600, Math.max(5, parseInt(e.target.value, 10) || 60));
                  if (n !== cfg.idle_timeout_seconds) patch({ idle_timeout_seconds: n });
                  void saveCfg({ idle_timeout_seconds: n }, "超时设置已保存");
                }}
              />
            </Field>
            <Field label="整体超时（秒）">
              <Input
                type="number"
                min={5}
                max={900}
                value={cfg.timeout_seconds}
                disabled={saving}
                onChange={(e) => {
                  const n = parseInt(e.target.value, 10);
                  if (n > 0) patch({ timeout_seconds: n });
                }}
                onBlur={(e) => {
                  const n = Math.min(900, Math.max(5, parseInt(e.target.value, 10) || 300));
                  if (n !== cfg.timeout_seconds) patch({ timeout_seconds: n });
                  void saveCfg({ timeout_seconds: n }, "超时设置已保存");
                }}
              />
            </Field>
          </div>
          <p className="text-xs text-muted-foreground">
            无响应超时：模型连续无任何流式输出达到该秒数即中止本次审计；整体超时：单次审计（含上下文构建）的总时长上限。
            排队等待并发槽位的时间不计入超时。
          </p>

          <div className="rounded-lg border p-3">
            <p className="text-xs font-semibold text-muted-foreground">人工审批 / 待审批事件超时</p>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field label="审批等待超时（秒）">
                <Input
                  type="number"
                  min={5}
                  max={86400}
                  value={cfg.approval_timeout_seconds}
                  disabled={saving}
                  onChange={(e) => {
                    const n = parseInt(e.target.value, 10);
                    if (n > 0) patch({ approval_timeout_seconds: n });
                  }}
                  onBlur={(e) => {
                    const n = Math.min(86400, Math.max(5, parseInt(e.target.value, 10) || 300));
                    if (n !== cfg.approval_timeout_seconds) patch({ approval_timeout_seconds: n });
                    void saveCfg({ approval_timeout_seconds: n }, "审批超时设置已保存");
                  }}
                />
              </Field>
              <Field label="超时后默认动作">
                <Select
                  value={cfg.approval_timeout_action}
                  disabled={saving}
                  onValueChange={(v) =>
                    void saveCfg(
                      { approval_timeout_action: v as ScopeAuditConfig["approval_timeout_action"] },
                      v === "allow" ? "已设置为超时自动允许" : "已设置为超时自动拒绝",
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="deny">拒绝（自动拒绝）</SelectItem>
                    <SelectItem value="allow">允许（自动批准建议范围）</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              范围扩张申请超过该时长仍为待审批（包括 AI 审计关闭、判转人工、审计失败或纯人工审批）时，
              系统按上方动作自动裁决并写入审批记录；默认 300 秒后自动拒绝。
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}