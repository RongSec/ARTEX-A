"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export function ChangePasswordDialog({
  open,
  onOpenChange,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
}) {
  const [username, setUsername] = React.useState("");
  const [savedUsername, setSavedUsername] = React.useState("");
  const [loadingName, setLoadingName] = React.useState(false);
  const [oldPassword, setOldPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [savingName, setSavingName] = React.useState(false);
  const [savingPassword, setSavingPassword] = React.useState(false);

  React.useEffect(() => {
    if (!open) {
      setOldPassword("");
      setNewPassword("");
      setConfirmPassword("");
      return;
    }
    setOldPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setLoadingName(true);
    api
      .account()
      .then((r) => {
        setUsername(r.username || "");
        setSavedUsername(r.username || "");
      })
      .catch((err) => toast.error(`加载登录账号失败：${(err as Error).message}`))
      .finally(() => setLoadingName(false));
  }, [open]);

  const nameChanged = username.trim() !== "" && username.trim() !== savedUsername;

  function submitUsername(e: React.FormEvent) {
    e.preventDefault();
    if (!oldPassword) {
      toast.error("修改登录账号前请先输入当前密码");
      return;
    }
    if (!nameChanged) {
      toast.error("请填写新的登录账号");
      return;
    }
    setSavingName(true);
    api
      .changeUsername(oldPassword, username.trim())
      .then((r) => {
        if (r.token) auth.setToken(r.token);
        setSavedUsername(r.username);
        setUsername(r.username);
        toast.success("登录账号已修改，下次请使用新账号登录");
        onOpenChange(false);
      })
      .catch((err) => toast.error(`修改账号失败：${(err as Error).message}`))
      .finally(() => setSavingName(false));
  }

  function submitPassword(e: React.FormEvent) {
    e.preventDefault();
    if (!oldPassword || !newPassword) {
      toast.error("请填写当前密码和新密码");
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.error("两次输入的新密码不一致");
      return;
    }
    setSavingPassword(true);
    api
      .changePassword(oldPassword, newPassword)
      .then((r) => {
        if (r.token) auth.setToken(r.token);
        toast.success("密码已修改，其他设备上的旧登录会话已失效");
        onOpenChange(false);
      })
      .catch((err) => toast.error(`修改密码失败：${(err as Error).message}`))
      .finally(() => setSavingPassword(false));
  }

  const busy = savingName || savingPassword;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>账号与密码</DialogTitle>
          <DialogDescription>登录账号与密码均可修改；修改前需先输入当前密码验证。</DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-1.5 py-3">
          <Label htmlFor="cp-current">当前密码（修改账号或密码都需要）</Label>
          <Input
            id="cp-current"
            type="password"
            autoComplete="current-password"
            value={oldPassword}
            disabled={busy}
            onChange={(e) => setOldPassword(e.target.value)}
          />
        </div>

        <form onSubmit={submitUsername} className="rounded-lg border p-3">
          <p className="text-sm font-medium">修改登录账号</p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            2-32 位，以字母或数字开头，可包含字母、数字、下划线、点和短横线。
          </p>
          <div className="mt-3 flex flex-col gap-1.5">
            <Label htmlFor="cp-username">登录账号</Label>
            <Input
              id="cp-username"
              value={username}
              autoComplete="username"
              placeholder={loadingName ? "加载中…" : "请输入新的登录账号"}
              disabled={busy || loadingName}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          <div className="mt-3 flex justify-end">
            <Button type="submit" variant="outline" disabled={busy || loadingName || !nameChanged || !oldPassword}>
              {savingName ? "保存中…" : "保存账号"}
            </Button>
          </div>
        </form>

        <form onSubmit={submitPassword} className="mt-3 rounded-lg border p-3">
          <p className="text-sm font-medium">修改登录密码</p>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cp-new">新密码</Label>
              <Input
                id="cp-new"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                disabled={busy}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cp-confirm">确认新密码</Label>
              <Input
                id="cp-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                disabled={busy}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
          </div>
          <div className="mt-3 flex justify-end">
            <Button type="submit" disabled={busy || !oldPassword || !newPassword || !confirmPassword}>
              {savingPassword ? "修改中…" : "修改密码"}
            </Button>
          </div>
        </form>

        <DialogFooter className="mt-2">
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}