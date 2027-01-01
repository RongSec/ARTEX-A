"use client";

import * as React from "react";

import {
  ChevronRightIcon,
  Loader2Icon,
  PaperclipIcon,
  PlusIcon,
  Settings2Icon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { ConstraintEditor, type ConstraintItem } from "@/components/constraint-editor";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { TaskTemplateControls } from "@/components/task-template-controls";
import {
  TargetCredentialEditor,
  rowsFromTargets,
  rowsToCredentials,
  rowsToTargets,
  rowsWithRaw,
  type TargetCredRow,
} from "@/components/target-credential-editor";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxItem,
  ComboboxList,
  ComboboxValue,
} from "@/components/ui/combobox";
import {
  Field,
  FieldDescription,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { taskDisplayStatus } from "@/lib/task-order";
import type {
  AssetInterceptRuleInput,
  ChatAttachment,
  Company,
  LLMProfile,
  Project,
  Task,
  TaskCategory,
  TaskTemplate,
} from "@/lib/types";

const MAX_SOURCE_TASKS = 8;
// 建任务时的「未分类」占位值：真实项目 id 从 1 起，字符串占位不会与之冲突。
const UNCATEGORIZED_PROJECT_VALUE = "__uncategorized__";
const UNCATEGORIZED_PROJECT_NAME = "未分类";

// fmtBytes renders a human file size for the upload manifest.
function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
const UPLOAD_MARKER = "【上传文件（绝对路径）】";

// appendUploads folds newly-uploaded files' ABSOLUTE paths into the description as a
// Read/Bash-friendly manifest — the worker opens them by path. Keeps one marked block:
// first upload adds the header, later uploads append bullets under it.
function appendUploads(desc: string, atts: ChatAttachment[]): string {
  const bullets = atts.map((a) => `- ${a.abs ?? a.path}（${fmtBytes(a.size)}）`).join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} worker 可用 Read/Bash 按路径打开：\n${bullets}\n`;
}

// CreateTaskSheet is the 新建任务 drawer. Its form state lives HERE, not in TasksPage: with
// 描述/目标 held by the page component every keystroke re-rendered the whole task table
// behind the drawer (plus its sticky column and 20 AlertDialog trees), which showed up as
// input lag. Now typing only re-renders the drawer.
function SourceTaskPicker({
  tasks,
  value,
  onValueChange,
  portalContainer,
}: {
  tasks: Task[];
  value: string[];
  onValueChange: (value: string[]) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const tasksByID = React.useMemo(() => new Map(tasks.map((task) => [task.id, task])), [tasks]);
  const taskIDs = React.useMemo(() => tasks.map((task) => task.id), [tasks]);
  const atLimit = value.length >= MAX_SOURCE_TASKS;

  const handleValueChange = (next: string[]) => {
    onValueChange(next.slice(0, MAX_SOURCE_TASKS));
  };

  return (
    <Combobox
      items={taskIDs}
      itemToStringValue={(taskID) => {
        const task = tasksByID.get(taskID);
        return task ? `${task.id} ${task.description} ${task.goal}` : taskID;
      }}
      multiple
      value={value}
      onValueChange={handleValueChange}
    >
      <ComboboxChips>
        <ComboboxValue>
          {value.map((taskID) => (
            <ComboboxChip key={taskID}>#{taskID}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput
          id="source-tasks"
          placeholder={atLimit ? `最多关联 ${MAX_SOURCE_TASKS} 个任务` : "搜索任务 ID、目的或目标"}
          disabled={atLimit}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>没有匹配的任务</ComboboxEmpty>
        <ComboboxList>
          {(taskID) => {
            const task = tasksByID.get(taskID);
            return (
              <ComboboxItem key={taskID} value={taskID} disabled={atLimit && !value.includes(taskID)}>
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">
                      #{taskID} · {task?.description ?? "未知任务"}
                    </p>
                    {task?.goal && <p className="text-muted-foreground truncate text-xs">{task.goal}</p>}
                  </div>
                  {task && <StatusBadge domain="task" value={taskDisplayStatus(task)} />}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

// CategoryPicker 是新建任务里的单选分类选择器：可搜索已有分类；输入库里没有的名称后
// 回车（或点下拉里的「创建」）即时新建分类并选中，选中项以可移除的 tag 展示。分类是
// 全局资源，这里即时创建与「分类管理」里手动新建等价。只允许一个分类。
function CategoryPicker({
  categories,
  value,
  onValueChange,
  onCategoryCreated,
  portalContainer,
}: {
  categories: TaskCategory[];
  value?: number;
  onValueChange: (categoryID?: number) => void;
  onCategoryCreated: () => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const [inputValue, setInputValue] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  // 新建的分类要等父层重新拉取才回流到 categories，先本地留一份，避免选中的 chip 和
  // 下拉在这段窗口里显示成「未知分类」。
  const [localExtra, setLocalExtra] = React.useState<TaskCategory[]>([]);

  const allCategories = React.useMemo(() => {
    const byID = new Map<number, TaskCategory>();
    for (const category of categories) byID.set(category.id, category);
    for (const category of localExtra) if (!byID.has(category.id)) byID.set(category.id, category);
    return [...byID.values()];
  }, [categories, localExtra]);

  const byID = React.useMemo(() => new Map(allCategories.map((c) => [String(c.id), c])), [allCategories]);
  const categoryIDs = React.useMemo(() => allCategories.map((c) => String(c.id)), [allCategories]);
  const selectedIDs = value != null ? [String(value)] : [];

  const trimmed = inputValue.trim();
  const lower = trimmed.toLowerCase();
  // 与 base-ui 默认子串过滤保持一致，用来判断「有没有相关分类」。
  const matchCount = trimmed
    ? allCategories.filter((c) => c.name.toLowerCase().includes(lower)).length
    : allCategories.length;

  const createAndSelect = async () => {
    if (!trimmed || creating) return;
    // 精确同名已存在则直接选中，不重复创建。
    const existing = allCategories.find((c) => c.name.toLowerCase() === lower);
    if (existing) {
      onValueChange(existing.id);
      setInputValue("");
      return;
    }
    setCreating(true);
    try {
      const created = await api.createTaskCategory(trimmed);
      setLocalExtra((prev) => [...prev, created]);
      onValueChange(created.id);
      setInputValue("");
      onCategoryCreated();
      toast.success(`已创建分类「${created.name}」`);
    } catch (e) {
      toast.error(`创建分类失败：${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  };

  return (
    <Combobox
      items={categoryIDs}
      itemToStringValue={(id) => byID.get(id)?.name ?? id}
      multiple
      value={selectedIDs}
      onValueChange={(next: string[]) => {
        // 单选：取最新选中的一个；移除 chip（清空）则回到未分类。
        const last = next[next.length - 1];
        onValueChange(last ? Number(last) : undefined);
        setInputValue("");
      }}
      inputValue={inputValue}
      onInputValueChange={setInputValue}
    >
      <ComboboxChips>
        <ComboboxValue>
          {selectedIDs.map((id) => (
            <ComboboxChip key={id}>{byID.get(id)?.name ?? "未知分类"}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput
          id="task-category"
          placeholder={selectedIDs.length ? "" : "搜索分类，或输入新名称后回车创建"}
          onKeyDown={(e) => {
            // 完全无匹配时回车 = 创建；有匹配项时保留 base-ui 的「回车选中高亮项」。
            if (e.key === "Enter" && matchCount === 0 && trimmed) {
              e.preventDefault();
              void createAndSelect();
            }
          }}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxList>
          {(id: string) => (
            <ComboboxItem key={id} value={id}>
              {byID.get(id)?.name ?? id}
            </ComboboxItem>
          )}
        </ComboboxList>
        {matchCount === 0 &&
          (trimmed ? (
            <button
              type="button"
              disabled={creating}
              onClick={() => void createAndSelect()}
              className="flex w-full items-center gap-2 px-2 py-2 text-left text-sm hover:bg-accent hover:text-accent-foreground disabled:opacity-50"
            >
              {creating ? <Spinner className="size-4" /> : <PlusIcon className="size-4" />}
              创建分类「{trimmed}」
            </button>
          ) : (
            <div className="px-2 py-2 text-sm text-muted-foreground">输入名称以搜索或创建分类</div>
          ))}
      </ComboboxContent>
    </Combobox>
  );
}

const COMPANY_SCOPE_LABELS: Record<string, string> = {
  domain: "域名",
  ip: "IP",
  cidr: "CIDR",
  icp: "ICP",
  keyword: "关键词",
};

function companyScopeSummary(company: Company): string {
  const rows = company.scope ?? [];
  if (rows.length === 0) return "未配置资产范围";
  const preview = rows.slice(0, 3).map((row) => {
    const value = row.raw || row.value || row.domain || row.net || "";
    return `${COMPANY_SCOPE_LABELS[row.kind] ?? row.kind}：${value}`;
  });
  return `${preview.join(" · ")}${rows.length > preview.length ? ` · 另 ${rows.length - preview.length} 条` : ""}`;
}

function CompanyPicker({
  companies,
  value,
  onValueChange,
  portalContainer,
}: {
  companies: Company[];
  value: number[];
  onValueChange: (value: number[]) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const companiesByID = React.useMemo(
    () => new Map(companies.map((company) => [String(company.id), company])),
    [companies],
  );
  const companyIDs = React.useMemo(() => companies.map((company) => String(company.id)), [companies]);
  const selectedIDs = React.useMemo(() => value.map(String), [value]);

  return (
    <Combobox
      items={companyIDs}
      itemToStringValue={(companyID) => {
        const company = companiesByID.get(companyID);
        return company ? `${company.name} ${companyScopeSummary(company)}` : companyID;
      }}
      multiple
      value={selectedIDs}
      onValueChange={(next) => onValueChange(next.map(Number).filter(Number.isFinite))}
    >
      <ComboboxChips>
        <ComboboxValue>
          {selectedIDs.map((companyID) => (
            <ComboboxChip key={companyID}>{companiesByID.get(companyID)?.name ?? `企业 #${companyID}`}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput id="task-companies" placeholder="搜索企业名称或资产范围" />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>没有匹配的企业</ComboboxEmpty>
        <ComboboxList>
          {(companyID) => {
            const company = companiesByID.get(companyID);
            return (
              <ComboboxItem key={companyID} value={companyID}>
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 flex-1 truncate font-medium">{company?.name ?? `企业 #${companyID}`}</span>
                    <span className="text-muted-foreground shrink-0 text-xs tabular-nums">
                      {company?.asset_count ?? 0} 个资产
                    </span>
                  </div>
                  {company && (
                    <span className="text-muted-foreground truncate text-xs" title={companyScopeSummary(company)}>
                      {companyScopeSummary(company)}
                    </span>
                  )}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

export function CreateTaskSheet({
  tasks,
  categories,
  onCreated,
  onCategoriesChanged,
  open: openProp,
  onOpenChange,
  hideTrigger,
}: {
  tasks: Task[];
  categories: TaskCategory[];
  onCreated: () => void;
  onCategoriesChanged: () => void;
  /** 受控模式：外部「新建任务」按钮把抽屉拉起来。 */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  hideTrigger?: boolean;
}) {
  const [internalOpen, setInternalOpen] = React.useState(false);
  const controlled = openProp !== undefined;
  const open = controlled ? openProp : internalOpen;
  const setOpen = React.useCallback(
    (next: boolean) => {
      if (controlled) onOpenChange?.(next);
      else setInternalOpen(next);
    },
    [controlled, onOpenChange],
  );
  const [name, setName] = React.useState("");
  const [categoryID, setCategoryID] = React.useState<number | undefined>(undefined);
  // 归属项目：undefined = 未选择 → 后端落「未分类」项目。任务必须挂在项目下，
  // 不再产生无项目的孤儿任务。
  const [projectID, setProjectID] = React.useState<number | undefined>(undefined);
  const [projects, setProjects] = React.useState<Project[]>([]);
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  // 解析产物：目标条目（建任务时逐条种成 goal 节点，第 0 轮只登记范围）。
  const [goalRows, setGoalRows] = React.useState<{ text: string; vulnclass?: string }[]>([]);
  const [parsingGoals, setParsingGoals] = React.useState(false);
  const [selectedTemplateID, setSelectedTemplateID] = React.useState<number | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [sourceTaskIDs, setSourceTaskIDs] = React.useState<string[]>([]);
  const [companyIDs, setCompanyIDs] = React.useState<number[]>([]);
  const [llmProfileIDs, setLLMProfileIDs] = React.useState<string[]>([]);
  const [creating, setCreating] = React.useState(false);
  const [timeoutMin, setTimeoutMin] = React.useState(""); // 任务级超时(分钟);空/0 = 不限时
  const [heartbeatMin, setHeartbeatMin] = React.useState("10"); // planner 心跳(分钟);默认10,下限10(与后端一致)
  const [seedFirstIntent, setSeedFirstIntent] = React.useState(false); // 创建时下发种子意图,worker 免等首轮 planner 直接开跑;默认关闭,走标准先规划再执行
  const [coverageEnabled, setCoverageEnabled] = React.useState(true); // 资产覆盖度功能;默认开。关闭=不计算/展示覆盖度、不累积范围、隐藏范围类工具(company 关联不受影响)
  const [autoReport, setAutoReport] = React.useState(false); // R5: 完成后自动生成任务级报告;默认关
  // r44：任务级范围扩张审批策略覆盖；留空继承所属项目/系统全局策略。
  const [scopeAutoApprove, setScopeAutoApprove] = React.useState<"" | "standard" | "strict">("");
  // r37：运行时沙箱/egress 与墙钟开关；默认值与项目继承。
  const [sandboxEnabled, setSandboxEnabled] = React.useState(true);
  const [wallClockEnabled, setWallClockEnabled] = React.useState(true);
  const [interceptRules, setInterceptRules] = React.useState<AssetInterceptRuleInput[]>([]); // 任务级资产拦截规则(仅本任务生效,不进全局表)
  // 目标资产（行式，每行带凭据）。凭据落库到目标资产 auth，执行者用 list_assets 读取。
  const [targetRaw, setTargetRaw] = React.useState("");
  // 文本框改过但没点「解析」→ 提交时以文本为准
  const [rawDirty, setRawDirty] = React.useState(false);
  const [targetRows, setTargetRows] = React.useState<TargetCredRow[]>([]);
  const [targetInvalid, setTargetInvalid] = React.useState<string[]>([]);
  // 操作约束：自然语言经 LLM 编成 allow/deny，建任务时直接落 task_constraints。
  const [constraintItems, setConstraintItems] = React.useState<ConstraintItem[]>([]);
  // 方式1 文件上传:建任务前把文件暂存到 drafts/<draftId>/uploads/,拿回绝对路径追加进描述。
  const [uploading, setUploading] = React.useState(false);
  const [uploadCount, setUploadCount] = React.useState(0);
  const draftIdRef = React.useRef<string>("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  // 2026-12-14 P2：抽屉没打开就不拉这三个列表。
  // 原实现在组件挂载时无条件请求，而 projects 页 import 了 CreateTaskSheet，
  // 导致「项目与任务」页凭空多出 llmProfiles/companies/projects?status=active 三次请求。
  // 改成打开时按需拉一次（loadedRef 防重复）。
  const sheetOpen = openProp ?? internalOpen;
  const sheetOptionsLoaded = React.useRef(false);
  React.useEffect(() => {
    if (!sheetOpen || sheetOptionsLoaded.current) return;
    sheetOptionsLoaded.current = true;
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => {
        sheetOptionsLoaded.current = false;
        setProfiles([]);
      });
    api
      .companies()
      .then(setCompanies)
      .catch(() => {
        sheetOptionsLoaded.current = false;
        setCompanies([]);
      });
    // 项目列表建任务时要选；失败按空列表降级（只能选「未分类」，仍能建出任务）。
    api
      .projects("active")
      .then((r) => setProjects(r.projects))
      .catch(() => {
        sheetOptionsLoaded.current = false;
        setProjects([]);
      });
  }, [sheetOpen]);

  // pickFiles uploads the chosen files into this draft's staging dir and appends their
  // absolute paths to the description; the task's agents open them by path via Read/Bash.
  async function pickFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    // crypto.randomUUID 仅在安全上下文可用(https/localhost);经 IP+http 访问时降级。
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, Array.from(files));
      setDescription((prev) => appendUploads(prev, r.attachments));
      setUploadCount((n) => n + r.attachments.length);
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = ""; // allow re-picking the same file
    }
  }

  // applyTaskTemplate 把模板内容灌进创建表单。手动选模板与「选项目自动带出
  // 项目默认模板」共用，避免两处逻辑漂移。
  function applyTaskTemplate(template: TaskTemplate) {
    setDescription(template.description);
    // 模板里的资产原样送进解析：保留用户多行/逗号混贴的写法，
    // 解析后每行一个资产，凭据行由用户再补。
    setTargetRaw(template.targets ?? "");
    setTargetRows(rowsFromTargets(template.targets ?? ""));
    setTargetInvalid([]);
    setGoal(template.planner_goal?.trim() || template.goal || "");
    setGoalRows((template.goals ?? []).map((g) => ({ text: g.text, vulnclass: g.vulnclass ?? "" })));
    setCategoryID(template.category_id ?? undefined);
    setInterceptRules(template.intercept_rules ?? []);
    setConstraintItems((template.constraints ?? []).map((c) => ({ kind: c.kind, text: c.text })));
    setUploadCount(0);
  }

  // 选归属项目时自动选中项目默认模板；表单还空着就顺手把内容带出来，
  // 已经填了东西则只选中（避免冲掉用户输入）。项目约束由后端在建任务时
  // 从 project_constraints 复制，不依赖这里是否点过模板。
  const appliedProjectTemplate = React.useRef<number | null>(null);
  async function selectProject(raw: string) {
    const id = raw === UNCATEGORIZED_PROJECT_VALUE ? undefined : Number(raw);
    setProjectID(id);
    if (id === undefined) {
      setScopeAutoApprove("");
      setSandboxEnabled(true);
      setWallClockEnabled(true);
      return;
    }
    const p = projects.find((x) => x.id === id);
    setScopeAutoApprove("");
    setSandboxEnabled(p?.sandbox_enabled ?? true);
    setWallClockEnabled(p?.wall_clock_enabled ?? true);
    const tmplID = p?.task_template_id ?? null;
    if (!tmplID) return;
    setSelectedTemplateID(tmplID);
    if (appliedProjectTemplate.current === tmplID) return;
    const untouched = !description.trim() && !goal.trim() && constraintItems.length === 0;
    if (!untouched) {
      toast.info("已选中项目默认模板；需要套用内容时点一下模板下拉");
      return;
    }
    try {
      const list = await api.taskTemplates();
      const template = list.find((x) => x.id === tmplID);
      if (!template) return;
      appliedProjectTemplate.current = tmplID;
      applyTaskTemplate(template);
      toast.success(`已带出项目默认模板「${template.name}」`);
    } catch (e) {
      toast.error("读取项目模板失败：" + (e as Error).message);
    }
  }

  // 解析描述 → 目标全文 + 目标条目。一次调用，任务创建后第 0 轮只登记范围。
  async function parseGoals() {
    if (description.trim() === "") {
      toast.error("请先填写描述再解析");
      return;
    }
    setParsingGoals(true);
    try {
      const r = await api.parseTaskTemplate(description);
      setGoal(r.planner_goal);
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

  async function createTask(noLaunch = false) {
    // 文本框改过但没点「解析」时以文本为准（粘贴完直接建的常见路径）。
    const effectiveRows = rawDirty && targetRaw.trim() ? rowsWithRaw(targetRaw, targetRows) : targetRows;
    const targets = rowsToTargets(effectiveRows);
    const goalText = goal.trim() || (targets.length > 0 ? `对以下资产完成安全测试：\n${targets.join("\n")}` : "");
    if (!description.trim() || !goalText) {
      toast.error("请填写目的与资产");
      return;
    }
    if (sourceTaskIDs.length > MAX_SOURCE_TASKS) {
      toast.error(`最多关联 ${MAX_SOURCE_TASKS} 个来源任务`);
      return;
    }
    setCreating(true);
    try {
      const timeoutSec = wallClockEnabled ? Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60 : 0;
      const heartbeatSec = Math.max(10, Math.floor(Number(heartbeatMin) || 10)) * 60; // 下限 10min，与后端归一一致
      await api.createTask({
        name: name.trim(),
        categoryId: categoryID,
        projectId: projectID,
        description: description.trim(),
        goal: goalText,
        planner_goal: goal,
        goals: goalRows
          .map((g) => ({ text: g.text.trim(), vulnclass: (g.vulnclass ?? "").trim() }))
          .filter((g) => g.text !== ""),
        llmProfileIds: llmProfileIDs.map(Number),
        sourceTaskIds: sourceTaskIDs,
        companyIds: companyIDs,
        timeoutSeconds: timeoutSec,
        seedFirstIntent,
        planHeartbeatSeconds: heartbeatSec,
        coverageEnabled,
        autoReport,
        // 蜜罐对抗模式设置已整体移除；新任务固定 off，不再在任务详情或表单中修改。
        honeypotMode: "off",
        scopeAutoApprove,
        sandboxEnabled,
        wallClockEnabled,
        interceptRules: interceptRules
          .map((r) => ({ ...r, pattern: r.pattern.trim() }))
          .filter((r) => r.pattern !== ""),
        credentials: rowsToCredentials(effectiveRows),
        constraints: constraintItems,
        // 资产列原样透传：后端不再从 goal 文本里解析目标，避免 URL 被降级成 IP。
        targets,
        no_launch: noLaunch,
      });
      toast.success(noLaunch ? "任务已创建（待发车，需手动启动）" : "任务已创建");
      setName("");
      setCategoryID(undefined);
      setProjectID(undefined);
      setDescription("");
      setGoal("");
      setTargetRaw("");
      setTargetRows([]);
      setTargetInvalid([]);
      setConstraintItems([]);
      setSelectedTemplateID(null);
      appliedProjectTemplate.current = null;
      setSourceTaskIDs([]);
      setCompanyIDs([]);
      setLLMProfileIDs([]);
      setTimeoutMin("");
      setHeartbeatMin("10");
      setSeedFirstIntent(false);
      setCoverageEnabled(true);
      setAutoReport(false);
      setScopeAutoApprove("");
      setSandboxEnabled(true);
      setWallClockEnabled(true);
      setInterceptRules([]);
      setUploadCount(0);
      draftIdRef.current = "";
      setOpen(false);
      onCreated();
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setCreating(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      {!hideTrigger && (
        <SheetTrigger asChild>
          <Button size="sm">
            <PlusIcon /> 新建任务
          </Button>
        </SheetTrigger>
      )}
      {/* 45vw 宽的右侧抽屉:整屏高度可滚动,长表单不再受弹窗高度限制。窄屏退化为全宽。
            内容为 flex 列:头/脚固定,中间字段区 flex-1 独立滚动。 */}
      <SheetContent
        ref={sheetContentRef}
        side="right"
        className="w-full! max-w-none! gap-0 p-0 sm:w-[45vw]! sm:max-w-[45vw]!"
      >
        <SheetHeader className="border-b p-6">
          <SheetTitle>新建任务</SheetTitle>
          <SheetDescription>填写目的与资产，高级参数可按需展开。</SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            <TaskTemplateControls
              description={description}
              goal={goal}
              categoryID={categoryID}
              interceptRules={interceptRules}
              constraints={constraintItems}
              selectedTemplateID={selectedTemplateID}
              onSelectedTemplateIDChange={setSelectedTemplateID}
              onApply={applyTaskTemplate}
              portalContainer={sheetContentRef}
            />
            <div className="grid gap-2">
              <Label htmlFor="name">名称（可选）</Label>
              <Input
                id="name"
                placeholder="给任务起个便于识别的名字，例如：Acme 官网渗透"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <Field>
              <FieldLabel htmlFor="task-project">归属项目</FieldLabel>
              <Select
                value={projectID === undefined ? UNCATEGORIZED_PROJECT_VALUE : String(projectID)}
                onValueChange={(v) => void selectProject(v)}
              >
                <SelectTrigger id="task-project" className="w-full">
                  <SelectValue placeholder="未分类" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value={UNCATEGORIZED_PROJECT_VALUE}>未分类（默认）</SelectItem>
                    {projects
                      .filter((p) => p.name !== UNCATEGORIZED_PROJECT_NAME)
                      .map((p) => (
                        <SelectItem key={p.id} value={String(p.id)}>
                          {p.name}
                        </SelectItem>
                      ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <FieldDescription>
                任务必须归属项目。不选就进「未分类」，之后可在项目页重新归类；项目的并发数决定批量下发的节奏。
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-category">任务分类</FieldLabel>
              <CategoryPicker
                categories={categories}
                value={categoryID}
                onValueChange={setCategoryID}
                onCategoryCreated={onCategoriesChanged}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>可选，单个分类；用于任务列表筛选和归档，不影响 Agent 执行。</FieldDescription>
            </Field>
            <div className="grid gap-2">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="description">描述</Label>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={parsingGoals || description.trim() === ""}
                  onClick={() => void parseGoals()}
                >
                  {parsingGoals ? <Spinner data-icon="inline-start" /> : <Settings2Icon data-icon="inline-start" />}
                  {parsingGoals ? "解析中…" : "解析目标"}
                </Button>
              </div>
              <Textarea
                id="description"
                className="min-h-32"
                placeholder="这次测试要达成什么、背景与范围说明，例如：测试 example.com 这个站点"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
              <div className="flex items-center justify-between gap-2 pt-1">
                <Label htmlFor="goal">目标全文（解析产物，可编辑）</Label>
                <Button type="button" size="sm" variant="outline" onClick={addGoalRow}>
                  <PlusIcon data-icon="inline-start" /> 添加目标
                </Button>
              </div>
              <Textarea
                id="goal"
                className="min-h-24"
                placeholder="点「解析目标」自动生成；建任务后规划者每轮读它，不再重拆。"
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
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
              {/* 上传文件(可多选):暂存到 drafts/,把绝对路径追加进上方描述,worker 据此 Read/Bash 打开。 */}
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => void pickFiles(e.target.files)}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={uploading}
                >
                  {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
                  上传文件
                </Button>
                <span className="text-muted-foreground text-xs">
                  {uploadCount > 0
                    ? `已上传 ${uploadCount} 个文件，绝对路径已追加到目的末尾（可编辑）`
                    : "可多选；上传后把文件的绝对路径追加到目的，供 worker 用 Read/Bash 打开"}
                </span>
              </div>
            </div>
            <Field>
              <FieldLabel>资产与凭据</FieldLabel>
              <TargetCredentialEditor
                rows={targetRows}
                onChange={(next) => {
                  setTargetRows(next);
                  setRawDirty(false);
                }}
                raw={targetRaw}
                onRawChange={(next) => {
                  setTargetRaw(next);
                  setRawDirty(true);
                }}
                invalid={targetInvalid}
                onInvalidChange={setTargetInvalid}
                onParsed={({ count, duplicate, invalid }) => {
                  setRawDirty(false);
                  const bits = [`有效 ${count} 条`];
                  if (duplicate) bits.push(`去重 ${duplicate} 条`);
                  if (invalid) bits.push(`剔除 ${invalid} 条非法`);
                  toast.success(bits.join("，"));
                }}
                disabled={creating}
                rawRows={4}
                hideLabel
              />
              <FieldDescription>
                同一资产的多条凭据只在第一条显示左侧资产与连接线；同一资产多套口令点行尾「＋」。凭据写入目标资产 auth，执行者用 list_assets 读取。
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel>操作约束</FieldLabel>
              <ConstraintEditor
                items={constraintItems}
                onChange={setConstraintItems}
                disabled={creating}
                hideLabel
                rawRows={3}
              />
              <FieldDescription>
                用自然语言写边界，点「解析」由模型编成 allow/deny；建任务时直接写入约束表。
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="source-tasks">关联任务</FieldLabel>
              <SourceTaskPicker
                tasks={tasks}
                value={sourceTaskIDs}
                onValueChange={setSourceTaskIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                最多关联 {MAX_SOURCE_TASKS}{" "}
                个任务。实时只读继承所选任务的持久化黑板、资产范围及相关流量；新任务写入独立黑板。
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-companies">关联企业资产范围</FieldLabel>
              <CompanyPicker
                companies={companies}
                value={companyIDs}
                onValueChange={setCompanyIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                创建任务时会将所选企业当前已有资产加入“测试资产”，并将域名、IP、CIDR、ICP 和企业关键词提供给 Agent
                作为范围上下文；不会自动生成意图或强制改变执行目标。
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-intercept-rules">任务级资产拦截 / 允许规则（可选）</FieldLabel>
              <AssetInterceptRulesEditor value={interceptRules} onChange={setInterceptRules} />
              <FieldDescription>
                仅对本任务生效，不写入全局规则。判定顺序：先按「拦截」规则（含全局）匹配，命中即禁止测试；未命中且本任务配置了「允许」规则时，须命中某条允许规则才放行，否则同样不允许测试；未配置任何允许规则则不启用白名单。
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="llm-profiles">LLM 配置链</FieldLabel>
              <TaskLLMProfileChain
                profiles={profiles}
                value={llmProfileIDs}
                onValueChange={setLLMProfileIDs}
                inputId="llm-profiles"
                portalContainer={sheetContentRef}
              />
              <FieldDescription>按列表顺序故障转移；第一项为当前配置，仅在明确额度不足时切换下一项。</FieldDescription>
            </Field>

            <div className="grid gap-3 rounded-lg border p-3">
              <div className="grid gap-2">
                <Label className="text-sm">范围扩张审批策略</Label>
                <Select
                  value={scopeAutoApprove || "__inherit__"}
                  onValueChange={(v) => setScopeAutoApprove(v === "__inherit__" ? "" : (v as "standard" | "strict"))}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__inherit__">跟随所属项目 / 系统全局策略（默认）</SelectItem>
                    <SelectItem value="standard">standard · 标准（基线内自动扩张：域名到根域、IP 到 /24、CIDR 原样）</SelectItem>
                    <SelectItem value="strict">strict · 严格（仅给定域名 / 当前 IP，不发散）</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-muted-foreground text-xs">
                  任务级覆盖：留空继承所属项目，项目未设置时跟随系统全局策略。两种策略下，输入显式端口只允许该 host:port；无端口时允许全端口。批准的范围只影响授权边界与覆盖度，不会自动生成测试资产；需要固定目标可在任务「测试资产」中人工维护。
                </p>
              </div>
              <label className="flex items-center justify-between gap-3 text-sm">
                <span>运行时沙箱 + egress</span>
                <Switch checked={sandboxEnabled} onCheckedChange={setSandboxEnabled} />
              </label>
              <p className="text-muted-foreground text-xs">
                独立开关：按全局沙箱配置启用运行时隔离沙箱与出站强制代理（egress 白名单）。开启后只允许已批准范围（基线内自动扩 + 人工审批）与全局外网白名单；关闭后本任务不启用沙箱/egress。
              </p>
              <label className="flex items-center justify-between gap-3 text-sm">
                <span>墙钟硬上限</span>
                <Switch checked={wallClockEnabled} onCheckedChange={setWallClockEnabled} />
              </label>
              <p className="text-muted-foreground text-xs">
                默认开启：跟随蜜罐对抗全局墙钟预算；可在「高级设置」里填写自定义分钟覆盖。关闭后本任务不设墙钟超时。
              </p>
            </div>

            {/* 高级参数默认折叠:超时/心跳/首个意图,展开才占空间,常用路径保持清爽。 */}
            <Collapsible>
              <CollapsibleTrigger className="group flex w-full items-center gap-2 border-t pt-4 text-sm font-medium">
                <ChevronRightIcon className="text-muted-foreground size-4 transition-transform group-data-[state=open]:rotate-90" />
                高级设置
                <span className="text-muted-foreground ml-auto text-xs font-normal">超时 · 心跳 · 首个意图</span>
              </CollapsibleTrigger>
              <CollapsibleContent className="grid gap-5 pt-5">
                <div className="grid gap-2">
                  <Label htmlFor="timeout-min">自定义墙钟（分钟，可选）</Label>
                  <Input
                    id="timeout-min"
                    type="number"
                    min={0}
                    className="w-40"
                    placeholder={wallClockEnabled ? "留空 = 跟随蜜罐对抗预算" : "墙钟已关闭"}
                    value={timeoutMin}
                    onChange={(e) => setTimeoutMin(e.target.value)}
                    disabled={!wallClockEnabled}
                  />
                  <p className="text-muted-foreground text-xs">
                    {wallClockEnabled
                      ? "留空跟随蜜罐对抗全局墙钟预算（分钟）；填写后按自定义时长生效。到点后触发优雅收尾，任务进入 timeout 终态。"
                      : "墙钟开关已关闭，本任务不设墙钟硬上限；重新打开后跟随蜜罐对抗全局预算。"}
                  </p>
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="heartbeat-min">planner 心跳（分钟）</Label>
                  <Input
                    id="heartbeat-min"
                    type="number"
                    min={10}
                    className="w-40"
                    placeholder="默认 10"
                    value={heartbeatMin}
                    onChange={(e) => setHeartbeatMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    距上轮规划结束/任务开始满该时长且期间无触发，自动触发一轮规划（兜底卡死 + 唤醒去监督在跑的
                    worker）。下限 10 分钟。
                  </p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="seed-first-intent" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="seed-first-intent"
                      checked={seedFirstIntent}
                      onCheckedChange={(v) => setSeedFirstIntent(!!v)}
                    />
                    直接下发首个意图（目的+目标）
                  </label>
                  <p className="text-muted-foreground text-xs">
                    开启后创建即把「目的+目标说明」作为一条意图下发，worker 免等首轮规划直接开跑，跑完再由 planner
                    接手判定/补充。CTF 等常一个 work 直接解决的场景推荐开启；关闭则走标准的先规划再执行。
                  </p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="coverage-enabled" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="coverage-enabled"
                      checked={coverageEnabled}
                      onCheckedChange={(v) => setCoverageEnabled(!!v)}
                    />
                    资产覆盖度功能
                  </label>
                  <p className="text-muted-foreground text-xs">
                    默认开启：计算并展示测试覆盖度、态势图显示测试进度、自动累积测试范围。关闭后不再计算/展示覆盖度，
                    态势图仅展示资产不显示进度，agent 也不再获得范围类工具。关闭不影响「关联企业资产范围」。
                  </p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="auto-report" className="flex items-center gap-2 text-sm">
                    <Checkbox id="auto-report" checked={autoReport} onCheckedChange={(v) => setAutoReport(!!v)} />
                    完成后自动生成报告
                  </label>
                  <p className="text-muted-foreground text-xs">
                    任务进入终态后用默认模板生成本任务的 Word 报告（与报告中心手动生成同一管道）。勾选即一定出该任务报告，与项目级设置叠加生效；无漏洞发现时跳过。
                  </p>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </div>
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button variant="outline">取消</Button>
          </SheetClose>
          <Button
            variant="outline"
            onClick={() => void createTask(true)}
            disabled={creating || uploading}
            title="只落库、不启动；任务进入「待发车」，在列表点「启动」才开跑"
          >
            {creating && <Spinner data-icon="inline-start" />}
            {creating ? "创建中" : "仅创建不执行"}
          </Button>
          <Button onClick={() => void createTask(false)} disabled={creating || uploading}>
            {creating && <Spinner data-icon="inline-start" />}
            {creating ? "创建中" : "创建并启动"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
