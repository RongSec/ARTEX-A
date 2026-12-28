"use client";

import * as React from "react";
import { toast } from "sonner";
import { CopyIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { PlatformSecurityConfig } from "@/lib/types";

function randomEntrancePath() {
  const letters = "abcdefghijkmnpqrstuvwxyz";
  const digits = "23456789";
  const all = letters + digits;
  const len = 12;
  const bytes = new Uint8Array(len);
  if (typeof window !== "undefined" && window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < len; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  const chars: string[] = [letters[bytes[0] % letters.length], digits[bytes[1] % digits.length]];
  for (let i = 2; i < len; i++) chars.push(all[bytes[i] % all.length]);
  // Shuffle so the letter/digit positions are not predictable
  for (let i = chars.length - 1; i > 0; i--) {
    const j = bytes[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return `/${chars.join("")}`;
}

/** 与后端 normalizePlatformEntrancePath 一致：单段、8-64 位字母数字且必须同时包含字母和数字。 */
function isValidEntrancePath(raw: string): boolean {
  const seg = raw.trim().replace(/^\/+/, "").replace(/\/+$/, "");
  return /^[A-Za-z0-9]{8,64}$/.test(seg) && /[A-Za-z]/.test(seg) && /\d/.test(seg);
}

export default function PlatformSecurityPage() {
  const [cfg, setCfg] = React.useState<PlatformSecurityConfig | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [path, setPath] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    void (async () => {
      try {
        const c = await api.platformSecurity();
        setCfg(c);
        setEnabled(!!c.enabled);
        setPath(c.entrance_path || "");
      } catch (e) {
        toast.error("加载平台安全配置失败：" + (e as Error).message);
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  const normalizedPath = path.trim();
  const pathValid = !normalizedPath || isValidEntrancePath(normalizedPath);
  const dirty = !!cfg && (enabled !== !!cfg.enabled || normalizedPath !== (cfg.entrance_path || ""));

  async function save() {
    const p = normalizedPath;
    if (enabled && !p) {
      toast.error("开启页面伪装前必须先设置安全入口");
      return;
    }
    if (p && !isValidEntrancePath(p)) {
      toast.error("安全入口需为 8-64 位字母与数字组合，且必须同时包含字母和数字（例如 8jh443ns）");
      return;
    }
    setSaving(true);
    try {
      const r = await api.platformSecuritySet({ enabled, entrance_path: p });
      setCfg(r.config);
      setEnabled(!!r.config.enabled);
      setPath(r.config.entrance_path || "");
      toast.success(r.config.enabled ? "页面伪装与安全入口已开启" : "页面伪装与安全入口已关闭");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  function fillRandom() {
    const p = randomEntrancePath();
    setPath(p);
    toast.success("已生成随机安全入口，保存后生效");
  }

  async function copyEntryUrl() {
    if (!normalizedPath) return;
    const url = `${window.location.origin}${normalizedPath}`;
    try {
      await navigator.clipboard.writeText(url);
      toast.success("安全入口地址已复制");
    } catch {
      toast.error("复制失败，请手动复制：" + url);
    }
  }

  return (
    <div className="mx-auto w-full max-w-4xl space-y-5 p-4 md:p-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold">
          <ShieldCheckIcon className="size-5" />
          平台安全
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          保护平台自身入口，避免被扫描器直接发现和识别。
        </p>
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <CardTitle className="text-base">页面伪装与安全入口</CardTitle>
              {cfg && (
                <Badge variant={cfg.enabled ? "default" : "secondary"}>
                  {cfg.enabled ? "已开启" : "未开启"}
                </Badge>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Label htmlFor="security-enable" className="text-sm font-normal text-muted-foreground">
                开启页面伪装
              </Label>
              <Switch
                id="security-enable"
                checked={enabled}
                disabled={loading || saving || (!normalizedPath && !enabled)}
                onCheckedChange={(v) => {
                  if (v && !normalizedPath) {
                    toast.error("请先设置安全入口路径，再开启页面伪装");
                    return;
                  }
                  if (v && !isValidEntrancePath(normalizedPath)) {
                    toast.error("安全入口需为 8-64 位字母与数字组合，且必须同时包含字母和数字");
                    return;
                  }
                  setEnabled(v);
                }}
              />
            </div>
          </div>
          <CardDescription className="leading-relaxed">
            开启后，直接访问平台端口（根地址或任意非入口路径）只显示一个 IIS 默认 404 页面，不跳转、不写入任何网关 Cookie；只有访问预先设置的随机安全入口路径（例如
            /8jh443ns），才会直接进入登录页面。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="space-y-2">
            <Label htmlFor="security-entrance">安全入口</Label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                id="security-entrance"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                placeholder="/8jh443ns"
                autoComplete="off"
                spellCheck={false}
                className="font-mono"
                disabled={loading || saving}
              />
              <Button type="button" variant="outline" onClick={fillRandom} disabled={loading || saving}>
                <RefreshCwIcon className="size-4" />
                随机生成
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={() => void copyEntryUrl()}
                disabled={!normalizedPath}
              >
                <CopyIcon className="size-4" />
                复制地址
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              必须是随机、不可猜测的字符串：8-64 位字母与数字组合，且同时包含字母和数字（例如 8jh443ns），仅支持单段路径。建议直接点「随机生成」（12
              位随机字母数字）。
              {enabled && normalizedPath ? " 开启后请使用「复制地址」中的完整地址进入登录页；直接访问根地址会显示 IIS 404 页面。" : ""}
            </p>
            {normalizedPath && !pathValid && (
              <p className="text-xs text-destructive">
                格式不符合要求：需要 8-64 位字母与数字且同时包含两者，不能包含 /、- 等符号。
              </p>
            )}
            {!normalizedPath && (
              <p className="text-xs text-amber-600">开启页面伪装前，请先填写或随机生成一个安全入口。</p>
            )}
          </div>

          <div className="rounded-md border bg-muted/40 p-3 text-xs leading-relaxed text-muted-foreground">
            <p>
              <span className="font-medium text-foreground">生效方式：</span>
              开启后，直接访问 8801 端口只会看到 IIS 默认 404 页面，不会跳转；只有访问安全入口地址才会直接显示登录页。登录成功后正常使用平台，退出或登录过期后需要重新通过安全入口进入。
            </p>
            <p className="mt-1">
              <span className="font-medium text-foreground">注意：</span>
              保存后立即生效。安全入口是进入平台的唯一隐藏路径，请妥善保存；若忘记安全入口，可在测试机本机通过命令行重置平台安全配置。
            </p>
          </div>

          <div className="flex items-center gap-3">
            <Button onClick={() => void save()} disabled={loading || saving || !dirty}>
              {saving ? "保存中..." : "保存"}
            </Button>
            {dirty && (
              <Button
                variant="ghost"
                onClick={() => {
                  if (!cfg) return;
                  setEnabled(!!cfg.enabled);
                  setPath(cfg.entrance_path || "");
                }}
                disabled={saving}
              >
                重置
              </Button>
            )}
            {!dirty && cfg && normalizedPath && (
              <span className="text-xs text-muted-foreground">当前配置已保存</span>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}