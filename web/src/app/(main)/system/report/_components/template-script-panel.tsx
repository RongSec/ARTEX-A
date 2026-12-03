"use client";

// 报告中心·对话改脚本面板（2026-12-03 用户口径：一模板一脚本）。
//
// 交互：
//   1. 载入当前模板的渲染脚本（GET /report-templates/{id}/script；
//      首次访问由服务端用内置渲染器初始化，落在 skills/<skill>/build_report.py）；
//   2. 对话：把「自然语言要求 + 当前脚本（含未保存编辑）」发给
//      POST .../script/chat → 服务端让 LLM 只回「替换片段」再应用 → 回新脚本；
//      拿到后**自动试渲染**，立刻能看到这次修改的效果；
//   3. 预览：POST .../script/preview 用当前（未保存）脚本渲染，服务端临时目录
//      渲染完即删——预览不保留任何文件；
//   4. 保存：PUT .../script 写入模板对应 skill 同目录（旧版自动备份
//      .bak.<时间戳>），之后该模板的报告生成都走这份脚本。

import * as React from "react";

import { EyeIcon, SaveIcon, SendIcon, SparklesIcon, Undo2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";

type ChatMsg = { role: "user" | "assistant"; text: string };

export function TemplateScriptPanel(props: {
  templateId: number | null;
  /** 试渲染优先用的任务（缺省由服务端挑最近有漏洞的任务）。 */
  taskId?: number;
  onSaved?: () => void;
}) {
  const { templateId, taskId, onSaved } = props;
  const [content, setContent] = React.useState("");
  const [diskContent, setDiskContent] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState<"" | "chat" | "preview" | "save">("");
  const [messages, setMessages] = React.useState<ChatMsg[]>([]);
  const [input, setInput] = React.useState("");
  const [previewUrl, setPreviewUrl] = React.useState("");
  const [showScript, setShowScript] = React.useState(false);
  const scrollRef = React.useRef<HTMLDivElement | null>(null);

  const dirty = content !== diskContent;

  const load = React.useCallback(async () => {
    if (!templateId) return;
    setLoading(true);
    try {
      const r = await api.reportTemplateScript(templateId);
      setContent(r.content);
      setDiskContent(r.content);
      setMessages([]);
      setPreviewUrl((u) => {
        if (u) URL.revokeObjectURL(u);
        return "";
      });
    } catch (e) {
      toast.error("加载脚本失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [templateId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages]);

  const runPreview = React.useCallback(
    async (script?: string) => {
      if (!templateId) return;
      setBusy("preview");
      try {
        const blob = await api.reportTemplatePreviewScript(templateId, {
          script: script ?? content,
          task_id: taskId,
        });
        const url = URL.createObjectURL(blob);
        setPreviewUrl((old) => {
          if (old) URL.revokeObjectURL(old);
          return url;
        });
      } catch (e) {
        toast.error("预览失败：" + (e as Error).message);
      } finally {
        setBusy("");
      }
    },
    [templateId, content, taskId],
  );

  const send = async () => {
    const text = input.trim();
    if (!text || !templateId || busy) return;
    setMessages((m) => [...m, { role: "user", text }]);
    setInput("");
    setBusy("chat");
    try {
      const r = await api.reportTemplateChatScript(templateId, text, content);
      setContent(r.content);
      setMessages((m) => [
        ...m,
        { role: "assistant", text: r.note?.trim() ? r.note.trim() : "脚本已更新（未保存），可先预览效果。" },
      ]);
      // 改完立即试渲染：直接看到这次修改的效果。
      setBusy("");
      await runPreview(r.content);
    } catch (e) {
      setMessages((m) => [...m, { role: "assistant", text: "修改失败：" + (e as Error).message }]);
    } finally {
      setBusy("");
    }
  };

  const save = async () => {
    if (!templateId || !dirty) return;
    setBusy("save");
    try {
      const r = await api.reportTemplateSaveScript(templateId, content);
      setDiskContent(content);
      toast.success(`脚本已保存（${r.bytes} 字节${r.backup ? "，旧版已备份" : ""}）`);
      onSaved?.();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setBusy("");
    }
  };

  if (!templateId) {
    return (
      <div className="text-muted-foreground flex h-full items-center justify-center p-6 text-center text-sm">
        先保存模板，再对话调脚本。
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm font-medium">对话改脚本</p>
          <p className="text-muted-foreground text-xs">
            用自然语言描述要改的版式，AI 只改脚本对应片段；预览不保留文件，保存后本模板的报告都用它
          </p>
        </div>
        <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => setShowScript((v) => !v)}>
          {showScript ? "隐藏脚本" : "查看脚本"}
        </Button>
      </div>

      {showScript && (
        <Textarea
          value={loading ? "加载中…" : content}
          onChange={(e) => setContent(e.target.value)}
          spellCheck={false}
          className="min-h-40 resize-y font-mono text-[11px] leading-relaxed"
          placeholder="渲染脚本（python）"
        />
      )}

      {/* 对话流 */}
      <div ref={scrollRef} className="min-h-32 flex-1 overflow-y-auto rounded-md border p-2">
        {messages.length === 0 ? (
          <div className="text-muted-foreground flex h-full flex-col items-center justify-center gap-1 text-center text-xs">
            <SparklesIcon className="size-4" />
            <p>例如：「报文框标题改成深灰底」「漏洞标题加序号前缀」</p>
            <p>「修复建议单独一节、不要出现在漏洞证明里」</p>
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            {messages.map((m, i) => (
              <div
                key={i}
                className={
                  m.role === "user"
                    ? "ml-8 self-end rounded-md bg-primary/10 px-2 py-1.5 text-xs whitespace-pre-wrap"
                    : "mr-4 self-start rounded-md bg-muted px-2 py-1.5 text-xs whitespace-pre-wrap"
                }
              >
                {m.text}
              </div>
            ))}
            {busy === "chat" && (
              <div className="text-muted-foreground flex items-center gap-1 text-xs">
                <Spinner className="size-3" /> 正在改脚本…
              </div>
            )}
          </div>
        )}
      </div>

      {/* 预览 */}
      <div className="h-56 shrink-0 overflow-hidden rounded-md border">
        {previewUrl ? (
          <iframe title="脚本预览" src={previewUrl} className="h-full w-full" />
        ) : (
          <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
            改完会自动预览，也可点「预览当前脚本」
          </div>
        )}
      </div>

      <div className="flex items-center gap-2">
        <Textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void send();
            }
          }}
          placeholder="描述要修改的地方（Enter 发送，Shift+Enter 换行）"
          className="min-h-9 flex-1 resize-none text-xs"
          rows={1}
        />
        <Button size="sm" onClick={() => void send()} disabled={busy !== "" || !input.trim()}>
          {busy === "chat" ? <Spinner /> : <SendIcon />} 发送
        </Button>
      </div>

      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" onClick={() => void runPreview()} disabled={busy !== ""}>
          {busy === "preview" ? <Spinner /> : <EyeIcon />} 预览当前脚本
        </Button>
        <Button size="sm" onClick={() => void save()} disabled={busy !== "" || !dirty}>
          {busy === "save" ? <Spinner /> : <SaveIcon />} 保存脚本
        </Button>
        {dirty && <span className="text-amber-600 text-xs">有未保存的修改</span>}
        <Button variant="ghost" size="sm" className="ml-auto" onClick={() => void load()} disabled={busy !== "" || loading}>
          <Undo2Icon /> 重新载入
        </Button>
      </div>
    </div>
  );
}
