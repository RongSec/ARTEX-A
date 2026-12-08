"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, FileTextIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { ReportJob, ReportTemplate } from "@/lib/types";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  // 报告模板：任务页可直接切换模板并重新生成、预览（2026-12-08 用户要求）
  const [templates, setTemplates] = React.useState<ReportTemplate[]>([]);
  const [templateId, setTemplateId] = React.useState<string>("");
  const [job, setJob] = React.useState<ReportJob | null>(null);
  const [generating, setGenerating] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  React.useEffect(() => {
    api
      .reportTemplates()
      .then((ts) => {
        setTemplates(ts);
        if (ts.length && !templateId) {
          const def = ts.find((t) => t.is_default) ?? ts[0];
          setTemplateId(String(def.id));
        }
      })
      .catch(() => setTemplates([]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function regenerate() {
    if (!templateId) return;
    setGenerating(true);
    setJob(null);
    try {
      const created = await api.reportGenerate({
        scope: "task",
        task_id: Number(taskId),
        template_id: Number(templateId),
        locale: "zh-CN",
        format: "docx",
      });
      setJob(created);
      // 轮询到终态
      let cur = created;
      for (let i = 0; i < 60 && cur && cur.status !== "done" && cur.status !== "failed"; i++) {
        await new Promise((r) => setTimeout(r, 3000));
        cur = await api.reportJob(created.id);
        setJob(cur);
      }
      if (cur?.status === "done") {
        toast.success("报告已按所选模板重新生成");
        const text = await api.report(taskId).catch(() => "");
        if (text) setReport(text);
      } else if (cur?.status === "failed") {
        toast.error("生成失败：" + (cur.error || "未知错误"));
      }
    } catch (e) {
      toast.error("生成失败：" + (e as Error).message);
    } finally {
      setGenerating(false);
    }
  }

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success("已复制 Markdown");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        加载中…
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        暂无报告
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> 渗透测试报告（Markdown）
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          {/* 模板选择：同一任务可换模板重新生成（2026-12-08） */}
          <Select value={templateId} onValueChange={setTemplateId} disabled={generating || !templates.length}>
            <SelectTrigger className="h-8 w-44 text-xs">
              <SelectValue placeholder="选择报告模板" />
            </SelectTrigger>
            <SelectContent>
              {templates.map((t) => (
                <SelectItem key={t.id} value={String(t.id)} className="text-xs">
                  {t.name}
                  {t.is_default ? "（默认）" : ""}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button size="sm" variant="outline" onClick={() => void regenerate()} disabled={generating || !templateId}>
            <RefreshCwIcon className={generating ? "animate-spin" : ""} />
            {generating ? "生成中…" : "用此模板重新生成"}
          </Button>
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} 复制
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>
        {job ? (
          <div className="mb-3 rounded-md border bg-muted/30 px-3 py-2 text-xs">
            生成任务 #{job.id} · 状态 <b>{job.status}</b>
            {job.status === "done" && job.file_path ? ` · ${job.file_path.split("/").pop()}` : ""}
            {job.error ? ` · ${job.error}` : ""}
            {job.status === "done" ? "（文件已生成，可在「报告中心 → 生成历史」下载）" : ""}
          </div>
        ) : null}
        {content}
      </CardContent>
    </Card>
  );
}
