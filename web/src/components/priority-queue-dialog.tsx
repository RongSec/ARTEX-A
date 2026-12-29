"use client";

import * as React from "react";
import { GripVerticalIcon, ListOrderedIcon, RefreshCwIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { api } from "@/lib/api";
import type { PriorityQueueItem } from "@/lib/types";

// 优先队列弹窗：查看当前优先排队任务，拖动调整顺序，或把某个任务移出优先队列。
// 父页面传入 onChanged，在移除/重排后刷新任务列表里的 priority_rank 标记。
export function PriorityQueueDialog({ onChanged }: { onChanged?: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [items, setItems] = React.useState<PriorityQueueItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [busyId, setBusyId] = React.useState<string | null>(null);
  const [dragId, setDragId] = React.useState<string | null>(null);
  const [overId, setOverId] = React.useState<string | null>(null);
  const dragIdRef = React.useRef<string | null>(null);
  const savingRef = React.useRef(false);
  const itemsRef = React.useRef<PriorityQueueItem[]>([]);
  itemsRef.current = items;

  const load = React.useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const r = await api.priorityQueue();
      if (!dragIdRef.current && !savingRef.current) setItems(r.items);
    } catch (e) {
      if (!silent) toast.error("加载优先队列失败：" + (e as Error).message);
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!open) return;
    void load();
    const timer = window.setInterval(() => {
      if (!dragIdRef.current && !savingRef.current) void load(true);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [open, load]);

  async function saveOrder(next: PriorityQueueItem[]) {
    savingRef.current = true;
    setSaving(true);
    try {
      const r = await api.reorderPriorityQueue(next.map((it) => it.id));
      setItems(r.items);
      toast.success("优先队列顺序已保存");
      onChanged?.();
    } catch (e) {
      toast.error("保存优先队列顺序失败：" + (e as Error).message);
      savingRef.current = false;
      setSaving(false);
      await load();
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  }

  function handleDrop(targetId: string, after: boolean) {
    const fromId = dragIdRef.current;
    dragIdRef.current = null;
    setDragId(null);
    setOverId(null);
    if (!fromId || fromId === targetId || savingRef.current) return;
    const prev = itemsRef.current;
    const next = [...prev];
    const from = next.findIndex((it) => it.id === fromId);
    if (from < 0) return;
    const [moved] = next.splice(from, 1);
    let at = next.findIndex((it) => it.id === targetId);
    if (at < 0) at = next.length;
    else if (after) at += 1;
    next.splice(at, 0, moved);
    const ranked = next.map((it, i) => ({ ...it, priority_rank: i + 1 }));
    itemsRef.current = ranked;
    setItems(ranked);
    void saveOrder(ranked);
  }

  async function removeItem(item: PriorityQueueItem) {
    setBusyId(item.id);
    try {
      await api.controlTask(item.id, "priority_remove");
      setItems(itemsRef.current.filter((it) => it.id !== item.id));
      toast.success("已移出优先队列");
      onChanged?.();
      await load(true);
    } catch (e) {
      toast.error("移出优先队列失败：" + (e as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!saving) setOpen(next); }}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline">
          <ListOrderedIcon /> 优先队列
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>优先队列</DialogTitle>
          <DialogDescription>
            队列里的任务会在空出并发名额时优先于普通排队任务启动，默认按进入顺序执行。拖动左侧手柄调整顺序，松开鼠标后保存。
          </DialogDescription>
        </DialogHeader>
        <div className="max-h-[55vh] min-h-[120px] overflow-y-auto rounded-md border">
          {loading && items.length === 0 ? (
            <div className="text-muted-foreground flex items-center justify-center gap-2 py-10 text-sm">
              <RefreshCwIcon className="size-4 animate-spin" /> 加载中…
            </div>
          ) : items.length === 0 ? (
            <div className="text-muted-foreground px-4 py-10 text-center text-sm">
              优先队列为空。在排队任务旁点击「优先排队」即可加入。
            </div>
          ) : (
            <ul className="divide-y" aria-label="优先队列任务列表">
              {items.map((item, index) => (
                <li
                  key={item.id}
                  draggable={!saving && !busyId}
                  onDragStart={(e) => {
                    dragIdRef.current = item.id;
                    setDragId(item.id);
                    e.dataTransfer.effectAllowed = "move";
                    e.dataTransfer.setData("text/plain", item.id);
                  }}
                  onDragOver={(e) => {
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                    if (overId !== item.id) setOverId(item.id);
                  }}
                  onDragLeave={() => {
                    if (overId === item.id) setOverId(null);
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    const rect = e.currentTarget.getBoundingClientRect();
                    handleDrop(item.id, e.clientY > rect.top + rect.height / 2);
                  }}
                  onDragEnd={() => {
                    dragIdRef.current = null;
                    setDragId(null);
                    setOverId(null);
                  }}
                  className={`group flex items-center gap-2 px-2 py-2 text-sm transition-colors ${
                    dragId === item.id
                      ? "bg-primary/5 opacity-60"
                      : overId === item.id
                        ? "bg-primary/10"
                        : "bg-background"
                  }`}
                >
                  <GripVerticalIcon
                    className="text-muted-foreground size-4 shrink-0 cursor-grab active:cursor-grabbing"
                    aria-hidden="true"
                  />
                  <span className="text-muted-foreground w-5 shrink-0 text-center font-mono text-xs tabular-nums">
                    {index + 1}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-medium" title={item.name || item.description}>
                      {item.name || item.description || `任务 #${item.id}`}
                    </div>
                    <div className="text-muted-foreground flex items-center gap-2 text-[11px]">
                      <span className="font-mono">#{item.id}</span>
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                        {item.status === "queued" ? "排队中" : item.status}
                      </Badge>
                    </div>
                  </div>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7 shrink-0"
                    aria-label={`将任务 #${item.id} 移出优先队列`}
                    title="移出优先队列"
                    disabled={saving || busyId === item.id}
                    onClick={() => void removeItem(item)}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </div>
        <DialogFooter className="sm:justify-between">
          <span className="text-muted-foreground text-xs">
            {saving ? "正在保存顺序…" : items.length > 0 ? "拖动调整顺序，松手后自动保存" : ""}
          </span>
          <Button size="sm" variant="outline" onClick={() => setOpen(false)} disabled={saving}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}