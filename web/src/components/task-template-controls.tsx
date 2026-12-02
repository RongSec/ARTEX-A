"use client";

import * as React from "react";

import { LibraryIcon, PlusIcon, SaveIcon, Settings2Icon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { ConstraintEditor, type ConstraintItem } from "@/components/constraint-editor";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@/components/ui/combobox";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AssetInterceptRuleInput, TaskCategory, TaskTemplate } from "@/lib/types";
import { cn } from "@/lib/utils";

interface TemplateDraft {
  name: string;
  description: string;
  targets: string;
  /** 旧字段：不再手填，保留以兼容旧数据（保存时恒为空串）。 */
  goal: string;
  /** 解析产物：目标全文（建任务时作为 task.goal，{target} 占位）。 */
  plannerGoal: string;
  /** 解析产物：目标条目（建任务时逐条种成 goal 节点）。 */
  goals: { text: string; vulnclass?: string }[];
  categoryID: number | null;
  interceptRules: AssetInterceptRuleInput[];
  constraints: ConstraintItem[];
}

// TemplateSeed 是「另存为模板」时从创建表单带入的初值。
type TemplateSeed = Pick<TemplateDraft, "description" | "targets" | "goal" | "categoryID" | "interceptRules" | "constraints">;

interface TaskTemplateManagerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  templates: TaskTemplate[];
  seed: TemplateSeed | null;
  onCreated: (template: TaskTemplate) => void;
  onUpdated: (template: TaskTemplate) => void;
  onDeleted: (id: number) => void;
}

const emptyDraft = (): TemplateDraft => ({
  name: "",
  description: "",
  targets: "",
  goal: "",
  plannerGoal: "",
  goals: [],
  categoryID: null,
  interceptRules: [],
  constraints: [],
});

function templateDraft(template: TaskTemplate): TemplateDraft {
  return {
    name: template.name,
    description: template.description,
    targets: template.targets ?? "",
    goal: "",
    plannerGoal: template.planner_goal ?? "",
    goals: (template.goals ?? []).map((g) => ({ text: g.text, vulnclass: g.vulnclass ?? "" })),
    categoryID: template.category_id ?? null,
    interceptRules: template.intercept_rules ?? [],
    constraints: (template.constraints ?? []).map((c) => ({ kind: c.kind, text: c.text })),
  };
}

function TaskTemplateManager({
  open,
  onOpenChange,
  templates,
  seed,
  onCreated,
  onUpdated,
  onDeleted,
}: TaskTemplateManagerProps) {
  const [selectedID, setSelectedID] = React.useState<number | null>(null);
  const [draft, setDraft] = React.useState<TemplateDraft>(emptyDraft);
  const [saving, setSaving] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [categories, setCategories] = React.useState<TaskCategory[]>([]);
  const wasOpen = React.useRef(false);

  React.useEffect(() => {
    if (!open) return;
    api
      .taskCategories()
      .then(setCategories)
      .catch(() => setCategories([]));
  }, [open]);

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      if (seed) {
        setSelectedID(null);
        setDraft({
          name: "",
          description: seed.description,
          targets: seed.targets,
          goal: "",
          plannerGoal: "",
          goals: [],
          categoryID: seed.categoryID,
          interceptRules: seed.interceptRules,
          constraints: seed.constraints,
        });
      } else if (templates[0]) {
        setSelectedID(templates[0].id);
        setDraft(templateDraft(templates[0]));
      } else {
        setSelectedID(null);
        setDraft(emptyDraft());
      }
    }
    wasOpen.current = open;
  }, [open, seed, templates]);

  const selectTemplate = (template: TaskTemplate) => {
    setSelectedID(template.id);
    setDraft(templateDraft(template));
  };

  const startNew = () => {
    setSelectedID(null);
    setDraft(emptyDraft());
  };

  const updateDraft = (field: "name" | "description" | "targets" | "goal", value: string) => {
    setDraft((current) => ({ ...current, [field]: value }));
  };

  const patchDraft = (patch: Partial<TemplateDraft>) => {
    setDraft((current) => ({ ...current, ...patch }));
  };

  const [parsing, setParsing] = React.useState(false);

  // 解析描述 → 目标全文 + 目标条目。一次调用，模板里固化，之后所有任务复用。
  async function parseDescription() {
    const desc = draft.description.trim();
    if (!desc) {
      toast.error("请先填写描述再解析");
      return;
    }
    setParsing(true);
    try {
      const r = await api.parseTaskTemplate(desc);
      patchDraft({
        plannerGoal: r.planner_goal,
        goals: r.goals.length > 0 ? r.goals.map((g) => ({ text: g.text, vulnclass: g.vulnclass ?? "" })) : [],
      });
      toast.success(`解析完成：目标全文 1 段，目标条目 ${r.goals.length} 条（可手工改）`);
    } catch (error) {
      toast.error(`解析失败：${(error as Error).message}`);
    } finally {
      setParsing(false);
    }
  }

  const updateGoal = (index: number, patch: { text?: string; vulnclass?: string }) => {
    setDraft((current) => ({
      ...current,
      goals: current.goals.map((g, i) => (i === index ? { ...g, ...patch } : g)),
    }));
  };

  const addGoal = () => setDraft((c) => ({ ...c, goals: [...c.goals, { text: "", vulnclass: "" }] }));

  const removeGoal = (index: number) =>
    setDraft((c) => ({ ...c, goals: c.goals.filter((_, i) => i !== index) }));

  async function save() {
    const input = {
      name: draft.name.trim(),
      description: draft.description.trim(),
      targets: draft.targets.trim(),
      goal: "",
      planner_goal: draft.plannerGoal.trim(),
      goals: draft.goals
        .map((g) => ({ text: g.text.trim(), vulnclass: (g.vulnclass ?? "").trim() }))
        .filter((g) => g.text !== ""),
      category_id: draft.categoryID,
      intercept_rules: draft.interceptRules
        .map((r) => ({ ...r, pattern: r.pattern.trim() }))
        .filter((r) => r.pattern !== ""),
      constraints: draft.constraints,
    };
    if (!input.name || !input.description) {
      toast.error("请填写模板名称和目的");
      return;
    }
    setSaving(true);
    try {
      if (selectedID == null) {
        const created = await api.createTaskTemplate(input);
        onCreated(created);
        setSelectedID(created.id);
        setDraft(templateDraft(created));
        toast.success("模板已创建");
      } else {
        const updated = await api.updateTaskTemplate(selectedID, input);
        onUpdated(updated);
        setDraft(templateDraft(updated));
        toast.success("模板已更新");
      }
    } catch (error) {
      toast.error(`保存失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    if (selectedID == null) return;
    const deletedID = selectedID;
    setDeleting(true);
    try {
      await api.deleteTaskTemplate(deletedID);
      onDeleted(deletedID);
      const next = templates.find((template) => template.id !== deletedID);
      if (next) {
        setSelectedID(next.id);
        setDraft(templateDraft(next));
      } else {
        startNew();
      }
      setDeleteOpen(false);
      toast.success("模板已删除");
    } catch (error) {
      toast.error(`删除失败：${(error as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  let saveLabel = saving ? "保存中" : "保存修改";
  if (!saving && selectedID == null) saveLabel = "创建模板";

  return (
    <>
      <Sheet open={open} onOpenChange={onOpenChange}>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>任务模板管理</SheetTitle>
            <SheetDescription>模板保存目的、资产、目标说明、分类、操作约束与任务级拦截/允许规则；修改不会影响已经创建的任务。</SheetDescription>
          </SheetHeader>
          <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
            <div className="flex min-h-0 flex-col border-b p-3 lg:border-r lg:border-b-0">
              <Button type="button" variant="outline" className="w-full" onClick={startNew}>
                <PlusIcon data-icon="inline-start" />
                新建模板
              </Button>
              <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                <div className="flex flex-col gap-1 pr-2">
                  {templates.length === 0 && (
                    <p className="px-2 py-6 text-center text-muted-foreground text-sm">暂无模板</p>
                  )}
                  {templates.map((template) => (
                    <button
                      key={template.id}
                      type="button"
                      className={cn(
                        "min-w-0 rounded-md px-2.5 py-2 text-left transition-colors",
                        selectedID === template.id ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
                      )}
                      onClick={() => selectTemplate(template)}
                    >
                      <span className="block truncate font-medium text-sm">{template.name}</span>
                      <span className="block truncate text-muted-foreground text-xs">{template.description}</span>
                    </button>
                  ))}
                </div>
              </ScrollArea>
            </div>
            <ScrollArea className="min-h-0">
              <FieldGroup className="p-6">
                <Field>
                  <FieldLabel htmlFor="task-template-name">模板名称</FieldLabel>
                  <Input
                    id="task-template-name"
                    value={draft.name}
                    maxLength={120}
                    placeholder="例如：外部 Web 渗透"
                    onChange={(event) => updateDraft("name", event.target.value)}
                  />
                </Field>
                <Field>
                  <div className="flex items-center justify-between gap-2">
                    <FieldLabel htmlFor="task-template-description">描述</FieldLabel>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={parsing || draft.description.trim() === ""}
                      onClick={() => void parseDescription()}
                    >
                      {parsing ? <Spinner data-icon="inline-start" /> : <Settings2Icon data-icon="inline-start" />}
                      {parsing ? "解析中…" : "解析目标"}
                    </Button>
                  </div>
                  <Textarea
                    id="task-template-description"
                    className="min-h-24"
                    value={draft.description}
                    placeholder="这次测试要达成什么、为什么测、背景与范围（不是资产清单）。支持 {target} 占位符，建任务时替换成具体资产。"
                    onChange={(event) => updateDraft("description", event.target.value)}
                  />
                  <FieldDescription>
                    点「解析目标」由模型产出下面的目标全文与目标管理条目；解析结果可手工修改，保存后所有任务复用，不再逐任务重拆。
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-targets">资产（可选）</FieldLabel>
                  <Textarea
                    id="task-template-targets"
                    className="min-h-24 font-mono text-sm"
                    value={draft.targets}
                    placeholder={"一行一个 URL / IP / 域名 / CIDR：\nhttps://a.example.com\n10.0.0.5\n10.0.0.0/24"}
                    onChange={(event) => updateDraft("targets", event.target.value)}
                  />
                  <FieldDescription>
                    可留空：应用模板时再填。填了会预填进任务的资产框，仍可增删、解析。
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-planner-goal">目标全文（解析产物，可编辑）</FieldLabel>
                  <Textarea
                    id="task-template-planner-goal"
                    className="min-h-24"
                    value={draft.plannerGoal}
                    placeholder="点「解析目标」自动生成；建任务时直接作为任务目标，规划者每轮读它。"
                    onChange={(event) => patchDraft({ plannerGoal: event.target.value })}
                  />
                </Field>
                <Field>
                  <div className="flex items-center justify-between gap-2">
                    <FieldLabel>目标管理（解析产物，可增删改）</FieldLabel>
                    <Button type="button" size="sm" variant="outline" onClick={addGoal}>
                      <PlusIcon data-icon="inline-start" /> 添加目标
                    </Button>
                  </div>
                  {draft.goals.length === 0 && (
                    <FieldDescription>暂无目标条目；点「解析目标」或手工添加。</FieldDescription>
                  )}
                  <div className="grid gap-2">
                    {draft.goals.map((g, index) => (
                      <div key={index} className="flex items-start gap-2">
                        <Input
                          className="min-w-0 flex-1"
                          value={g.text}
                          placeholder="一条最终可核验的结果，支持 {target}"
                          onChange={(event) => updateGoal(index, { text: event.target.value })}
                        />
                        <Input
                          className="w-28 shrink-0"
                          value={g.vulnclass ?? ""}
                          placeholder="漏洞类（可选）"
                          onChange={(event) => updateGoal(index, { vulnclass: event.target.value })}
                        />
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          aria-label={`删除目标 ${index + 1}`}
                          onClick={() => removeGoal(index)}
                        >
                          <Trash2Icon className="text-destructive" />
                        </Button>
                      </div>
                    ))}
                  </div>
                  <FieldDescription>
                    建任务时逐条种成 goal 节点；第 0 轮只登记范围，不再重拆目标。
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-category">任务分类</FieldLabel>
                  <NativeSelect
                    id="task-template-category"
                    className="w-full"
                    value={draft.categoryID == null ? "" : String(draft.categoryID)}
                    onChange={(event) =>
                      patchDraft({ categoryID: event.target.value === "" ? null : Number(event.target.value) })
                    }
                  >
                    <NativeSelectOption value="">未分类</NativeSelectOption>
                    {categories.map((c) => (
                      <NativeSelectOption key={c.id} value={String(c.id)}>
                        {c.name}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <FieldDescription>应用模板时预填此分类（可再改）。</FieldDescription>
                </Field>
                <Field>
                  <FieldLabel>操作约束</FieldLabel>
                  <ConstraintEditor
                    items={draft.constraints}
                    onChange={(next) => patchDraft({ constraints: next })}
                    hideLabel
                  />
                  <FieldDescription>
                    应用模板时预填这些 allow/deny 约束；任务创建时已有约束，目标拆解器就不再重复抽取。
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel>任务级拦截 / 允许规则</FieldLabel>
                  <AssetInterceptRulesEditor
                    value={draft.interceptRules}
                    onChange={(rules) => patchDraft({ interceptRules: rules })}
                  />
                  <FieldDescription>
                    应用模板时预填这些任务级规则（拦截/允许，仅对新任务生效，不进全局）。
                  </FieldDescription>
                </Field>
              </FieldGroup>
            </ScrollArea>
          </div>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedID != null && (
              <Button type="button" variant="destructive" className="sm:mr-auto" onClick={() => setDeleteOpen(true)}>
                <Trash2Icon data-icon="inline-start" />
                删除模板
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              关闭
            </Button>
            <Button type="button" disabled={saving} onClick={() => void save()}>
              {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
              {saveLabel}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除模板「{draft.name || "未命名模板"}」？</AlertDialogTitle>
            <AlertDialogDescription>已由该模板创建的任务不会受到影响。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void remove();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {deleting ? "删除中" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

interface TaskTemplateControlsProps {
  description: string;
  goal: string;
  categoryID?: number;
  /** 当前创建表单里的资产文本；「另存为模板」时一并存进去。 */
  targets?: string;
  interceptRules?: AssetInterceptRuleInput[];
  /** 当前创建表单里的操作约束；「另存为模板」时一并存进去。 */
  constraints?: ConstraintItem[];
  selectedTemplateID: number | null;
  onSelectedTemplateIDChange: (id: number | null) => void;
  onApply: (template: TaskTemplate) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
  /** 覆盖选择器下方的说明文字（项目创建等「只存引用、不复制内容」的场景用）。 */
  hint?: string;
  /**
   * referenceOnly：选择模板只建立引用，不弹「将覆盖已填内容」的确认，直接把
   * 模板内容带进表单。项目创建用 true——那里的目的是项目描述，模板只做默认
   * 引用，不该因为字段有内容就拦一道确认。
   */
  referenceOnly?: boolean;
}

export function TaskTemplateControls({
  description,
  goal,
  categoryID,
  targets,
  interceptRules,
  constraints,
  selectedTemplateID,
  onSelectedTemplateIDChange,
  onApply,
  portalContainer,
  hint,
  referenceOnly = false,
}: TaskTemplateControlsProps) {
  const [templates, setTemplates] = React.useState<TaskTemplate[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [templateInputValue, setTemplateInputValue] = React.useState("");
  const [pendingTemplate, setPendingTemplate] = React.useState<TaskTemplate | null>(null);
  const [managerOpen, setManagerOpen] = React.useState(false);
  const [managerSeed, setManagerSeed] = React.useState<TemplateSeed | null>(null);

  const loadTemplates = React.useCallback(async () => {
    setLoading(true);
    try {
      setTemplates(await api.taskTemplates());
    } catch (error) {
      setTemplates([]);
      toast.error(`加载模板失败：${(error as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadTemplates();
  }, [loadTemplates]);

  const selectedTemplate = React.useMemo(
    () => templates.find((template) => template.id === selectedTemplateID) ?? null,
    [selectedTemplateID, templates],
  );

  React.useEffect(() => {
    setTemplateInputValue(selectedTemplate?.name ?? "");
  }, [selectedTemplate]);

  const applyTemplate = (template: TaskTemplate) => {
    onApply(template);
    onSelectedTemplateIDChange(template.id);
    setPendingTemplate(null);
  };

  const chooseTemplate = (template: TaskTemplate | null) => {
    if (!template) {
      setTemplateInputValue("");
      onSelectedTemplateIDChange(null);
      return;
    }
    setTemplateInputValue(template.name);
    if (referenceOnly) {
      // 直接套用内容：项目创建页要的就是「选模板 → 目的/约束/资产一起带出来」。
      // 下拉点不中的问题已由 portalContainer 修掉，这里不再需要绕开确认弹窗。
      applyTemplate(template);
      return;
    }
    const hasContent = description.trim() !== "" || goal.trim() !== "";
    const changesContent = description !== template.description || goal !== template.goal;
    if (hasContent && changesContent) {
      setPendingTemplate(template);
      return;
    }
    applyTemplate(template);
  };

  const openManager = (seed: TemplateSeed | null) => {
    setManagerSeed(seed);
    setManagerOpen(true);
  };

  const upsertTemplate = (template: TaskTemplate) => {
    setTemplates((current) => [template, ...current.filter((item) => item.id !== template.id)]);
  };

  const deleteTemplate = (id: number) => {
    setTemplates((current) => current.filter((template) => template.id !== id));
    if (selectedTemplateID === id) onSelectedTemplateIDChange(null);
  };

  let pickerPlaceholder = loading ? "正在加载模板" : "暂无任务模板";
  if (!loading && templates.length > 0) pickerPlaceholder = "搜索并选择任务模板";

  return (
    <>
      <Field>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <FieldLabel htmlFor="task-template-picker">任务模板</FieldLabel>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={() => openManager(null)}>
              <Settings2Icon data-icon="inline-start" />
              管理模板
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={!description.trim()}
              onClick={() =>
                openManager({
                  description,
                  targets: targets ?? "",
                  goal,
                  categoryID: categoryID ?? null,
                  interceptRules: interceptRules ?? [],
                  constraints: constraints ?? [],
                })
              }
            >
              <SaveIcon data-icon="inline-start" />
              另存为模板
            </Button>
          </div>
        </div>
        <Combobox
          items={templates}
          itemToStringLabel={(template) => template.name}
          itemToStringValue={(template) => String(template.id)}
          inputValue={templateInputValue}
          onInputValueChange={(value) => setTemplateInputValue(value)}
          value={selectedTemplate}
          onValueChange={chooseTemplate}
        >
          <ComboboxInput
            id="task-template-picker"
            className="w-full"
            placeholder={pickerPlaceholder}
            disabled={loading || templates.length === 0}
            showClear
          />
          <ComboboxContent portalContainer={portalContainer}>
            <ComboboxEmpty>没有匹配的模板</ComboboxEmpty>
            <ComboboxList>
              {(template) => (
                <ComboboxItem key={template.id} value={template}>
                  <LibraryIcon />
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium text-sm">{template.name}</p>
                    {template.description && (
                      <p className="truncate text-muted-foreground text-xs">{template.description}</p>
                    )}
                  </div>
                </ComboboxItem>
              )}
            </ComboboxList>
          </ComboboxContent>
        </Combobox>
        <FieldDescription>
          {hint ?? "选择后会复制模板的目的、资产、目标说明、分类、操作约束与任务级规则，不与模板保持关联。"}
        </FieldDescription>
      </Field>

      <AlertDialog
        open={pendingTemplate != null}
        onOpenChange={(open) => {
          if (open) return;
          setPendingTemplate(null);
          setTemplateInputValue(selectedTemplate?.name ?? "");
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>使用模板「{pendingTemplate?.name}」？</AlertDialogTitle>
            <AlertDialogDescription>当前已填写的目的、资产和目标说明将被模板内容覆盖。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => pendingTemplate && applyTemplate(pendingTemplate)}>
              覆盖并使用
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <TaskTemplateManager
        open={managerOpen}
        onOpenChange={setManagerOpen}
        templates={templates}
        seed={managerSeed}
        onCreated={upsertTemplate}
        onUpdated={upsertTemplate}
        onDeleted={deleteTemplate}
      />
    </>
  );
}
