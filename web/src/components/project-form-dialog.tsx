"use client";

// 项目表单对话框（新建 / 编辑同步共用）——用户口径：编辑项目点开必须是和新建项目
// 一模一样的页面，唯一区别是底部按钮从「创建」变成「同步」。所以不另写精简表单，
// 直接把新建项目那张表单搬过来，用 project 参数切换模式。

import * as React from "react";
import { PlusIcon, Settings2Icon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { TaskTemplateControls } from "@/components/task-template-controls";
import {
  TargetCredentialEditor,
  EMPTY_TARGET_ROW,
  rowsFromTargets,
  rowsFromTargetsAndCreds,
  rowsToCredentials,
  rowsToTargets,
  type TargetCredRow,
} from "@/components/target-credential-editor";
import { ConstraintEditor, type ConstraintItem } from "@/components/constraint-editor";
import { api } from "@/lib/api";
import type { Project } from "@/lib/types";

export function ProjectFormDialog({
  open,
  onOpenChange,
  project,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  /** 传了 project 就是「编辑 + 同步」：表单预填项目当前值，提交走 /projects/{id}/sync。 */
  project?: Project;
  onSaved: () => void;
}) {
  const editing = !!project;
  const [name, setName] = React.useState("");
  // 目的 = 这次测试要达成什么；资产 = URL/IP 清单（行式，含凭据）；约束 = allow/deny。
  const [purpose, setPurpose] = React.useState("");
  const [targetRaw, setTargetRaw] = React.useState("");
  const [targetRows, setTargetRows] = React.useState<TargetCredRow[]>([]);
  const [targetInvalid, setTargetInvalid] = React.useState<string[]>([]);
  const [constraintItems, setConstraintItems] = React.useState<ConstraintItem[]>([]);
  const [owner, setOwner] = React.useState("");
  // 默认勾选（用户口径）：跨任务读者/跨项目读者/读者可视性/子任务都出报告。
  // 汇总报告（autoReport）仍默认关。编辑模式会被项目当前值回填覆盖。
  const [observer, setObserver] = React.useState(true);
  const [reader, setReader] = React.useState(true);
  const [visible, setVisible] = React.useState(true);
  const [autoReport, setAutoReport] = React.useState(false);
  const [autoReportTasks, setAutoReportTasks] = React.useState(true);
  // r44：范围扩张审批策略（任务级可覆盖）；项目值留空时继承系统全局策略。
  const [scopeAutoApprove, setScopeAutoApprove] = React.useState<"" | "all" | "covered" | "off">("");
  const [sandboxEnabled, setSandboxEnabled] = React.useState(true);
  const [wallClockEnabled, setWallClockEnabled] = React.useState(true);
  const [templateId, setTemplateId] = React.useState<string>(""); // "" = 默认链
  // 项目默认任务模板（task_templates.id）：只存引用，批量下发时带出。
  const [taskTemplateID, setTaskTemplateID] = React.useState<number | null>(null);
  const [templates, setTemplates] = React.useState<{ id: number; name: string; is_default: boolean }[]>([]);
  const [saving, setSaving] = React.useState(false);
  // 解析产物：目标全文 + 目标条目（保存到项目，下发/同步直接复用）。
  const [plannerGoal, setPlannerGoal] = React.useState("");
  const [goalRows, setGoalRows] = React.useState<{ text: string; vulnclass?: string }[]>([]);
  const [parsingGoals, setParsingGoals] = React.useState(false);
  // 模态弹窗会给 body 设 pointer-events:none，模板下拉默认 portal 到 body 就点不中
  // （表现为「选不中任务模板」）。把下拉 portal 到弹窗内容里，点击才落得到选项上。
  const dialogContentRef = React.useRef<HTMLDivElement>(null);

  const targetList = React.useMemo(() => rowsToTargets(targetRows), [targetRows]);

  React.useEffect(() => {
    if (open) {
      setName("");
      setPurpose("");
      setTargetRaw("");
      setTargetRows([]);
      setTargetInvalid([]);
      setConstraintItems([]);
      setOwner("");
      // 新建时重置为默认勾选；编辑模式的回填在下面覆盖这些值。
      setObserver(true);
      setReader(true);
      setVisible(true);
      setAutoReport(false);
      setAutoReportTasks(true);
      setScopeAutoApprove("");
      setSandboxEnabled(true);
      setWallClockEnabled(true);
      setTemplateId("");
      setTaskTemplateID(null);
      api
        .reportTemplates()
        .then(setTemplates)
        .catch(() => setTemplates([]));
    }
  }, [open]);

  // 编辑模式：每次打开都用项目当前值回填（和新建项目同一张表单，只是按钮叫同步）。
  React.useEffect(() => {
    if (!open || !project) return;
    setName(project.name);
    setPurpose(project.description ?? "");
    setOwner(project.owner ?? "");
    setObserver(project.observer_enabled);
    setReader(project.reader_enabled);
    setVisible(project.reader_visible);
    setAutoReport(project.auto_report);
    setAutoReportTasks(project.auto_report_tasks);
    setScopeAutoApprove((project.scope_auto_approve as "" | "all" | "covered" | "off") ?? "");
    setSandboxEnabled(project.sandbox_enabled ?? true);
    setWallClockEnabled(project.wall_clock_enabled ?? true);
    setTemplateId(project.report_template_id ? String(project.report_template_id) : "");
    setTaskTemplateID(project.task_template_id ?? null);
    setPlannerGoal(project.planner_goal ?? "");
    setGoalRows((project.goals ?? []).map((g) => ({ text: g.text, vulnclass: g.vulnclass ?? "" })));
    setTargetRaw(project.targets ?? "");
    setTargetRows(rowsFromTargetsAndCreds(project.targets ?? "", project.credentials ?? []));
    setTargetInvalid([]);
    api
      .projectConstraints(project.id)
      .then((r) =>
        setConstraintItems(
          (r.constraints ?? []).map((c) => ({ kind: c.kind as ConstraintItem["kind"], text: c.text })),
        ),
      )
      .catch(() => setConstraintItems([]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, project?.id]);

  async function parseGoals() {
    if (purpose.trim() === "") {
      toast.error("请先填写描述再解析");
      return;
    }
    setParsingGoals(true);
    try {
      const r = await api.parseTaskTemplate(purpose);
      setPlannerGoal(r.planner_goal);
      setGoalRows(r.goals.map((g) => ({ text: g.text, vulnclass: g.vulnclass ?? "" })));
      toast.success(`解析完成：目标全文 1 段，目标条目 ${r.goals.length} 条（可手工改）`);
    } catch (error) {
      toast.error(`解析失败：${(error as Error).message}`);
    } finally {
      setParsingGoals(false);
    }
  }

  const updateGoalRow = (index: number, patch: { text?: string; vulnclass?: string }) =>
    setGoalRows((rows) => rows.map((g, i) => (i === index ? { ...g, ...patch } : g)));
  const addGoalRow = () => setGoalRows((rows) => [...rows, { text: "", vulnclass: "" }]);
  const removeGoalRow = (index: number) => setGoalRows((rows) => rows.filter((_, i) => i !== index));

  async function submit(noLaunch = false) {
    if (!name.trim()) {
      toast.error("请填写项目名");
      return;
    }
    setSaving(true);
    try {
      if (editing && project) {
        const r = await api.syncProject(project.id, {
          name: name.trim(),
          description: purpose.trim(),
          owner: owner.trim(),
          concurrency: 2,

          observer_enabled: observer,
          reader_enabled: reader,
          reader_visible: visible,
          scope_auto_approve: scopeAutoApprove,
          sandbox_enabled: sandboxEnabled,
          wall_clock_enabled: wallClockEnabled,
          auto_report: autoReport,
          auto_report_tasks: autoReportTasks,
          report_template_id: templateId ? Number(templateId) : null,
          task_template_id: taskTemplateID,
          targets: targetList.join("\n"),
          credentials: rowsToCredentials(targetRows),
          constraints: constraintItems,
          planner_goal: plannerGoal.trim(),
          goals: goalRows
            .map((g) => ({ text: g.text.trim(), vulnclass: (g.vulnclass ?? "").trim() }))
            .filter((g) => g.text !== ""),
        });
        const bits = ["已同步"];
        if (r.created?.length) bits.push(`新增任务 ${r.created.length}`);
        if (r.deleted?.length) bits.push(`删除任务 ${r.deleted.length}`);
        if (r.synced_tasks) bits.push(`更新任务 ${r.synced_tasks} 个`);
        if (r.honeypot_synced) bits.push(`同步蜜罐设置 ${r.honeypot_synced} 个任务`);
        if (r.template_applied) bits.push(`套用模板 ${r.template_applied} 个任务`);
        if (r.failed_deletes?.length) bits.push(`${r.failed_deletes.length} 个任务删除失败`);
        toast.success(bits.join("，"));
        onSaved();
        return;
      }
      const p = await api.createProject({
        name: name.trim(),
        planner_goal: plannerGoal.trim(),
        goals: goalRows
          .map((g) => ({ text: g.text.trim(), vulnclass: (g.vulnclass ?? "").trim() }))
          .filter((g) => g.text !== ""),
        description: purpose.trim(),
        owner: owner.trim(),
        concurrency: 2,

        observer_enabled: observer,
        report_template_id: templateId ? Number(templateId) : null,
        auto_report: autoReport,
        auto_report_tasks: autoReportTasks,
        reader_enabled: reader,
        reader_visible: visible,
        scope_auto_approve: scopeAutoApprove,
        sandbox_enabled: sandboxEnabled,
        wall_clock_enabled: wallClockEnabled,
        task_template_id: taskTemplateID,
        // 项目默认测试资产：随项目保存，批量下发时作为默认值带出。
        targets: targetList.join("\n"),
        credentials: rowsToCredentials(targetRows),
      });
      // 约束先落项目：之后每次批量下发都会复制一份到新任务，作为项目默认边界。
      if (constraintItems.length > 0) {
        try {
          await api.setProjectConstraints(p.id, constraintItems);
        } catch (e) {
          toast.warning(`项目已创建，但约束保存失败：${(e as Error).message}`, { duration: 8000 });
        }
      }
      toast.success(`项目已创建：${p.name}`);
      // 有资产就顺手下发首轮批量：项目与任务一次成型，不用再进详情页贴一遍。
      // 批量失败不回滚项目——项目已经建好，用户可在详情页重新下发。
      const willCreate = targetList.length;
      if (willCreate > 0) {
        try {
          const r = await api.batchProjectTasks(p.id, {
            targets: targetList.join("\n"),
            no_launch: noLaunch,
              common: {
              category_id: null,
              credentials: rowsToCredentials(targetRows),
              constraints: constraintItems,
              desc_template: purpose.trim() ? `${purpose.trim()}\n资产：{target}` : undefined,
              // 选了任务模板就带上 id：模板已预拆解时，任务直接用模板的目标全文与
              // goal 节点，第 0 轮只登记范围。
              template_id: taskTemplateID ?? undefined,
            },
          });
          const createdN = r.created?.length ?? 0;
          const skippedN = r.skipped?.length ?? 0;
          const failedN = r.failed?.length ?? 0;
          const bits = [`已下发 ${createdN} 个任务`];
          if (skippedN) bits.push(`重复跳过 ${skippedN}`);
          if (failedN) bits.push(`失败 ${failedN}`);
          if (failedN) toast.warning(bits.join("，"), { duration: 8000 });
          else toast.success(bits.join("，"));
        } catch (e) {
          toast.warning(`项目已创建，但批量下发失败：${(e as Error).message}`, { duration: 10000 });
        }
      }
      onSaved();
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => !saving && onOpenChange(o)}>
      <DialogContent ref={dialogContentRef} className="max-h-[92vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{editing ? "编辑项目" : "新建项目"}</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-2">
            <Label htmlFor="p-name">名称 *</Label>
            <Input id="p-name" placeholder="如：2026 春招渗透测试" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="rounded-lg border p-3">
            <TaskTemplateControls
              description=""
              goal=""
              constraints={constraintItems}
              targets={targetRaw}
              selectedTemplateID={taskTemplateID}
              onSelectedTemplateIDChange={setTaskTemplateID}
              portalContainer={dialogContentRef}
              referenceOnly
              onApply={(t) => {
                // 模板内容整体带出：描述（= 项目描述，批量下发时作描述模板）、
                // 目标全文/目标条目（解析产物）、操作约束、资产。
                // 模板没定义资产时保留用户已粘的内容，不清空。
                if (t.description?.trim()) setPurpose(t.description);
                setPlannerGoal(t.planner_goal ?? "");
                setGoalRows((t.goals ?? []).map((g) => ({ text: g.text, vulnclass: g.vulnclass ?? "" })));
                if (t.constraints?.length) {
                  setConstraintItems(t.constraints.map((c) => ({ kind: c.kind, text: c.text })));
                }
                if (t.targets?.trim()) {
                  setTargetRaw(t.targets);
                  setTargetRows(rowsFromTargets(t.targets));
                  setTargetInvalid([]);
                }
              }}
              hint="选中即带出目的、操作约束与资产；作为本项目的默认任务模板，批量下发时自动带出。"
            />
          </div>
          <div className="grid gap-2">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor="p-purpose">描述</Label>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={parsingGoals || purpose.trim() === ""}
                onClick={() => void parseGoals()}
              >
                {parsingGoals ? <Spinner data-icon="inline-start" /> : <Settings2Icon data-icon="inline-start" />}
                {parsingGoals ? "解析中…" : "解析目标"}
              </Button>
            </div>
            <Textarea
              id="p-purpose"
              rows={3}
              placeholder="这次测试要达成什么、背景与范围说明。支持 {target} 占位符；点「解析目标」生成目标全文与目标条目。"
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
            />
          </div>

          <div className="grid gap-2 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor="p-planner-goal">目标全文（解析产物，可编辑）</Label>
              <Button type="button" size="sm" variant="outline" onClick={addGoalRow}>
                <PlusIcon data-icon="inline-start" /> 添加目标
              </Button>
            </div>
            <Textarea
              id="p-planner-goal"
              className="min-h-24"
              placeholder="点「解析目标」自动生成；下发/同步的任务直接用它当目标，第 0 轮只登记范围。"
              value={plannerGoal}
              onChange={(e) => setPlannerGoal(e.target.value)}
            />
            {goalRows.length > 0 && (
              <div className="grid gap-2">
                {goalRows.map((g, index) => (
                  <div key={index} className="flex items-start gap-2">
                    <Input
                      className="min-w-0 flex-1"
                      value={g.text}
                      placeholder="一条最终可核验的结果，支持 {target}"
                      onChange={(event) => updateGoalRow(index, { text: event.target.value })}
                    />
                    <Input
                      className="w-28 shrink-0"
                      value={g.vulnclass ?? ""}
                      placeholder="漏洞类（可选）"
                      onChange={(event) => updateGoalRow(index, { vulnclass: event.target.value })}
                    />
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      aria-label={`删除目标 ${index + 1}`}
                      onClick={() => removeGoalRow(index)}
                    >
                      <Trash2Icon className="text-destructive" />
                    </Button>
                  </div>
                ))}
              </div>
            )}
            <p className="text-muted-foreground text-xs">
              {"下发与同步新增的任务：goal=目标全文（{target} 替换）、逐条种 goal 节点；描述不再重复下发。"}
            </p>
          </div>

          {/* 资产 + 凭据：粘贴 → 解析 → 一行一个资产，每行带账号密码。 */}
          <div className="rounded-lg border p-3">
            <TargetCredentialEditor
              rows={targetRows}
              onChange={setTargetRows}
              raw={targetRaw}
              onRawChange={setTargetRaw}
              invalid={targetInvalid}
              onInvalidChange={setTargetInvalid}
              onParsed={({ count, duplicate, invalid }) => {
                const bits = [`有效 ${count} 条`];
                if (duplicate) bits.push(`去重 ${duplicate} 条`);
                if (invalid) bits.push(`剔除 ${invalid} 条非法`);
                toast.success(bits.join("，"));
              }}
              disabled={saving}
              rawRows={5}
            />
          </div>

          {/* 约束：自然语言 → LLM 编成 allow/deny；随项目保存并复制给每个任务。 */}
          <div className="rounded-lg border p-3">
            <ConstraintEditor
              items={constraintItems}
              onChange={setConstraintItems}
              disabled={saving}
              rawRows={3}
            />
          </div>

          <div className="grid grid-cols-2 items-start gap-4">
            <div className="grid gap-2">
              <Label htmlFor="p-owner">负责人</Label>
              <Input id="p-owner" placeholder="可留空" value={owner} onChange={(e) => setOwner(e.target.value)} />
            </div>
          </div>
          <p className="text-muted-foreground -mt-2 text-xs">
            任务并发由系统「全局任务并发」统一控制（项目树工具条可设置），项目不再单独设置。
          </p>
          <div className="grid gap-2">
            <Label htmlFor="p-template">报告模板</Label>
            <NativeSelect id="p-template" value={templateId} onChange={(e) => setTemplateId(e.target.value)}>
              <NativeSelectOption value="">默认模板（跟随全局默认链）</NativeSelectOption>
              {templates.map((t) => (
                <NativeSelectOption key={t.id} value={String(t.id)}>
                  {t.name}
                  {t.is_default ? "（默认）" : ""}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <p className="text-muted-foreground text-xs">整项目收官自动写报告时用的模板；留空则用全局默认模板链。</p>
          </div>
          {/* 初始资产 + 凭据已在上面按行式录入，这里不再重复。 */}
          <div className="grid gap-3 rounded-lg border p-3">
            <div className="grid gap-2">
              <Label htmlFor="p-scope-auto-approve">范围扩张审批策略</Label>
              <NativeSelect
                id="p-scope-auto-approve"
                value={scopeAutoApprove}
                onChange={(e) => setScopeAutoApprove(e.target.value as "" | "all" | "covered" | "off")}
              >
                <NativeSelectOption value="">跟随系统全局策略（默认）</NativeSelectOption>
                <NativeSelectOption value="all">all · 所有合法申请自动批准</NativeSelectOption>
                <NativeSelectOption value="covered">covered · 仅基线内自动批准，超基线转人工</NativeSelectOption>
                <NativeSelectOption value="off">off · 严格范围，仅显式目标与人工批准</NativeSelectOption>
              </NativeSelect>
              <p className="text-muted-foreground text-xs">
                项目默认：本项目新建/批量/同步新增任务未单独设置时继承本值；任务详情可单独覆盖。留空则跟随系统全局策略。公共基础设施域名、超宽网段与外部资产清单仍拒绝或转人工审批。
              </p>
            </div>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>默认开启运行时沙箱 + egress（任务级可覆盖）</span>
              <Switch checked={sandboxEnabled} onCheckedChange={setSandboxEnabled} />
            </label>
            <p className="text-muted-foreground text-xs">
              独立开关：作为本项目新建/批量/同步新增任务的默认值，并在保存同步时下发到项目下已有任务。开启后按全局沙箱配置启用运行时隔离沙箱与出站强制代理（egress 白名单，只允许已批准范围与全局外网白名单）；关闭后同步为不启用沙箱/egress。
            </p>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>默认开启墙钟硬上限（任务级可覆盖）</span>
              <Switch checked={wallClockEnabled} onCheckedChange={setWallClockEnabled} />
            </label>
            <p className="text-muted-foreground text-xs">
              作为本项目新建/批量/同步新增任务的默认值，并在保存同步时下发到项目下已有任务：开启后跟随蜜罐对抗全局墙钟预算（已有任务保留自定义分钟，原未设置的任务补全局默认）；关闭后同步为不设墙钟超时。已有任务同步后仍可在任务「蜜罐对抗」页单独覆盖。
            </p>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>跨任务阅读者（项目内）</span>
              <Switch checked={observer} onCheckedChange={setObserver} />
            </label>
            <p className="text-muted-foreground text-xs">
              本项目内任务之间共享经验：任务图变更触发跨任务阅读者，判定勾连后 adopt 并给规划者下发 hint。与跨项目无关。
            </p>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>跨项目阅读者</span>
              <Switch checked={reader} onCheckedChange={setReader} />
            </label>
            <p className="text-muted-foreground text-xs">
              本项目使用跨项目阅读：允许阅读者去别的项目找可复用打法。只控制「去读别人」，不代表别人能读你。
            </p>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>阅读者可视性（被其它项目读取）</span>
              <Switch checked={visible} onCheckedChange={setVisible} />
            </label>
            <p className="text-muted-foreground text-xs">
              开启后本项目的任务可以被其它项目的阅读者当参考（它们把可复用打法采纳到自己正在跑的任务上）。
              改这里会连带修改本项目下所有任务，单个任务可再单独关掉。
            </p>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>只出一个项目报告（汇总）</span>
              <Switch checked={autoReport} onCheckedChange={setAutoReport} />
            </label>
            <p className="text-muted-foreground text-xs">全部任务收官后生成一份项目汇总报告。</p>
            <label className="flex items-center justify-between gap-3 text-sm">
              <span>子任务都出报告</span>
              <Switch checked={autoReportTasks} onCheckedChange={setAutoReportTasks} />
            </label>
            <p className="text-muted-foreground text-xs">
              每个子任务终态各生成一份任务报告。两个勾选可同时开启（汇总 + 每个子任务各一份）；任务级勾选始终叠加生效。
            </p>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          {!editing && targetList.length > 0 && (
            <Button variant="outline" onClick={() => submit(true)} disabled={saving}>
              仅创建不执行
            </Button>
          )}
          <Button onClick={() => submit(false)} disabled={saving}>
            {editing
              ? saving
                ? "同步中…"
                : "同步"
              : saving
                ? "创建中…"
                : targetList.length > 0
                  ? `创建并下发 ${targetList.length} 个任务`
                  : "创建"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// DeleteProjectDialog 永久删除项目：清理项与任务删除完全一致（同一个

