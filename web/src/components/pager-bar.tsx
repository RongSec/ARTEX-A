"use client";

// PagerBar —— 通用分页条：上一页/下一页 + 「跳至第 N 页」输入框。
// 资产编辑器、项目任务列表等长列表共用。
import * as React from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export function PagerBar({
  page, // 1-based
  pageCount,
  total,
  onPage,
  disabled = false,
  unit = "行",
}: {
  page: number;
  pageCount: number;
  total: number;
  onPage: (p: number) => void;
  disabled?: boolean;
  unit?: string;
}) {
  const [jump, setJump] = React.useState("");
  const commit = () => {
    const n = Math.floor(Number(jump));
    if (Number.isFinite(n) && n >= 1 && n <= pageCount) onPage(n);
    setJump("");
  };
  return (
    <div className="text-muted-foreground flex items-center justify-between pt-1 text-xs">
      <span className="tabular-nums">
        第 {page} / {pageCount} 页 · 共 {total} {unit}
      </span>
      <div className="flex items-center gap-1">
        <Input
          aria-label="跳转页码"
          className="h-7 w-16 text-xs tabular-nums"
          placeholder="页码"
          inputMode="numeric"
          value={jump}
          disabled={disabled}
          onChange={(e) => setJump(e.target.value.replace(/\D/g, ""))}
          onKeyDown={(e) => {
            if (e.key === "Enter") commit();
          }}
        />
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="h-7 px-2 text-xs"
          disabled={disabled || !jump}
          onClick={commit}
        >
          跳转
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="h-7 px-2 text-xs"
          disabled={disabled || page <= 1}
          onClick={() => onPage(page - 1)}
        >
          上一页
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="h-7 px-2 text-xs"
          disabled={disabled || page >= pageCount}
          onClick={() => onPage(page + 1)}
        >
          下一页
        </Button>
      </div>
    </div>
  );
}
