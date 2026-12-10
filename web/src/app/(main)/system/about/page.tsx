"use client";

// 关于页（V18-ABOUT，2026-12-10 用户要求）。
//
// 为什么独立一页：README 是给仓库读者看的，部署实例的使用者点不到；
// 而「这个平台是什么、能干什么、边界在哪、出了事谁负责」应该在任何登录后的
// 实例里都能查到，不依赖有没有读 GitHub。
//
// 内容口径：只写事实（能力、架构、许可），不写营销词；版本号实时取 /api/health。

import * as React from "react";

import {
  ActivityIcon,
  BookOpenIcon,
  BrainCircuitIcon,
  BugIcon,
  FileTextIcon,
  GitBranchIcon,
  ListChecksIcon,
  RadioTowerIcon,
  RadarIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SparklesIcon,
  TerminalIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { api } from "@/lib/api";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";

const CAPABILITIES = [
  {
    icon: ListChecksIcon,
    title: "项目 · 任务两级推进",
    desc: "一次授权几十个目标：项目带并发闸门，一行一目标批量下发；「仅创建不执行」把任务停在待发车，点闪电才开跑。",
  },
  {
    icon: GitBranchIcon,
    title: "探索图驱动",
    desc: "每个任务是一张探索图：资产、事实、漏洞、意图四类节点，意图只锚在已确认的事实上，发现驱动而非凭空规划。",
  },
  {
    icon: RadioTowerIcon,
    title: "跨任务 / 跨项目阅读者",
    desc: "图变更触发，机械比对出候选（同接口 / 相似接口 / 凭据 / 资产 / 组件），再由裁判独立判分：同项目≥60、跨项目≥75 才采纳为方向提示。",
  },
  {
    icon: ShieldAlertIcon,
    title: "审批 · 澄清双闸",
    desc: "敏感操作先落待审；澄清者拿四问（做什么 / 改了什么数据 / 有什么负面影响 / 能否恢复）去问该任务的规划者，判明了直接放行，判不明才转人工。",
  },
  {
    icon: BugIcon,
    title: "证据链与报告",
    desc: "漏洞必须带可复现的请求/响应原文；报告以你自己的 docx 为底稿填充，保留页眉页脚与表格框线。",
  },
  {
    icon: BrainCircuitIcon,
    title: "上下文压缩",
    desc: "内置压缩之外可选 noa（模型驱动、分层 Tier、工具输出硬保护、原文归档可回溯），长任务不再靠丢历史续命。",
  },
  {
    icon: RadarIcon,
    title: "漏洞情报",
    desc: "NVD / GHSA / CISA KEV / GitHub PoC 四源同步，按组件+版本判定是否落在受影响区间；有 KEV 标记优先验证。",
  },
  {
    icon: TerminalIcon,
    title: "工具底座",
    desc: "镜像内置 50+ 项常用工具（nmap / ffuf / nuclei / sqlmap / NetExec / 内网穿透 / SecLists），宿主环境页可一键体检缺口。",
  },
  {
    icon: ActivityIcon,
    title: "流量与留痕",
    desc: "MITM 录制全部 HTTP 往来（索引 + 报文分片分存），漏洞可绑定真实流量；LLM 请求/响应同样全程留档可审计。",
  },
];

export default function AboutPage() {
  const [version, setVersion] = React.useState("");
  const [os, setOs] = React.useState("");

  React.useEffect(() => {
    // health 无需鉴权；update/check 需要 token，走 api 封装（内部带 Authorization），
    // 拿不到就干脆不显示平台徽标，不留一个「—」占位。
    void fetch("/api/health")
      .then((r) => r.json())
      .then((d: { version?: string }) => {
        if (d?.version) setVersion(d.version);
      })
      .catch(() => {});
    void api
      .checkUpdate(false)
      .then((d) => {
        if (d?.os) setOs(d.arch ? `${d.os}/${d.arch}` : d.os);
      })
      .catch(() => {});
  }, []);

  return (
    <div className="space-y-4 p-4 md:p-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="text-xl">ARTEX-A</CardTitle>
            {version && <Badge variant="secondary">{version}</Badge>}
            {os && <Badge variant="outline">{os}</Badge>}
            <Badge variant="outline">Docker 部署</Badge>
          </div>
          <CardDescription className="max-w-3xl leading-relaxed">
            一个面向<strong>授权场景</strong>的 AI 自主渗透测试平台：把一次授权拆成项目与任务，让多个 agent
            在探索图上自主推进——规划者出方向、执行者动手并写回证据、阅读者在并行任务之间搬运情报、
            裁判为每次情报关联打分、审批与澄清两道闸门守住红线。全程证据留痕，最终产出可交付的报告。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="rounded-md border bg-muted/40 p-3 text-sm leading-relaxed">
            <span className="font-medium">只在你被授权的范围内使用。</span>
            平台的所有护栏（资产范围、拦截规则、外域判定、审批）都是「防手滑」而不是「防越权」——
            真正的授权边界由你和你的委托方决定。未授权测试他人系统在多数司法辖区是刑事犯罪。
          </div>
          <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <GitBranchIcon className="size-3.5" /> 演进自 ARTEX / Pojun 系列
            </span>
            <span className="inline-flex items-center gap-1">
              <ShieldCheckIcon className="size-3.5" /> 仅供授权测试
            </span>
            <span className="inline-flex items-center gap-1">
              <BookOpenIcon className="size-3.5" /> 使用与发版说明见仓库 README
            </span>
          </div>
        </CardContent>
      </Card>

      <div>
        <h2 className="mb-3 flex items-center gap-1.5 text-sm font-medium">
          <SparklesIcon className="size-4" /> 它能做什么
        </h2>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {CAPABILITIES.map((c) => (
            <Card key={c.title} className="gap-2 py-4">
              <CardHeader className="px-4">
                <CardTitle className="flex items-center gap-2 text-sm font-medium">
                  <c.icon className="size-4 text-muted-foreground" />
                  {c.title}
                </CardTitle>
              </CardHeader>
              <CardContent className="px-4">
                <p className="text-xs leading-relaxed text-muted-foreground">{c.desc}</p>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" /> 架构一图
          </CardTitle>
          <CardDescription>从一句话目标到一份可交付报告，中间经过这些角色与闸门。</CardDescription>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-md border bg-muted/40 p-3 text-[11px] leading-relaxed text-muted-foreground">
{`目标 / 批量目标
   │
   ├─ 项目（并发闸门 · 资产范围 · 约束 · 阅读者可见性）
   │     └─ 任务 ×N（仅创建不执行 → 待发车 → 点闪电启动）
   │
   ├─ 规划者 ── 生成意图（只锚在已确认的事实/漏洞上）
   │     │
   │     └─ 执行者 ── 动手 → 写回资产 / 事实 / 漏洞（带请求响应原文）
   │            │
   │            ├─ 审批闸：敏感操作 → 待审 → 澄清者四问 → 放行 / 转人工
   │            └─ 图变更 ──→ 阅读者：机械比对 → 裁判判分 → 采纳为方向提示
   │
   └─ 报告中心：以你的 docx 为底稿填充 + 流量证据自动插图`}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">技术栈与许可</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs leading-relaxed text-muted-foreground">
          <div>
            <span className="font-medium text-foreground">后端</span>：Go 单二进制（前端静态资源 embed），
            PostgreSQL，Docker 部署（应用层 + 工具底座镜像分层）。
          </div>
          <div>
            <span className="font-medium text-foreground">前端</span>：Next.js（静态导出）+ Tailwind + shadcn/ui。
          </div>
          <div>
            <span className="font-medium text-foreground">Agent 运行时</span>：norma（vendored），
            支持多 LLM 通道轮询、上下文压缩（内置 / noa）、工具门控。
          </div>
          <Separator className="my-2" />
          <div>
            许可见仓库 LICENSE；本项目在其基础上做面向实战交付的工程化改造（项目-任务两级、
            阅读者与裁判、审批澄清、报告中心、工具底座分层等），差异清单见 README「与上游 ARTEX 的差异」。
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
