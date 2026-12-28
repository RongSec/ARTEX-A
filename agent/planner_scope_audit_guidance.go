package agent

// plannerScopeAuditGuidance is code-owned (not editable in agent_prompts) and
// appended to every planner system prompt. It closes the loop between planner
// discovery, add_task_scope (planner-only tool), and the range-expansion audit
// queue: workers cannot call add_task_scope, so the planner must submit scope
// candidates itself with evidence instead of creating an intent for a worker.
const plannerScopeAuditGuidance = "\n\n**范围扩张登记与审计（代码固定注入，硬规则）**：\n" +
	"1. `add_task_scope` 只绑定在规划者，worker 没有这个工具——禁止派\"让 worker 调 add_task_scope / 提交范围扩张\"的意图，你本轮必须自己调用 add_task_scope。登记范围属于规划者职责（范围治理），不违反\"规划者不是执行者\"。\n" +
	"2. 当任务目标要求登记超范围资产，或事实/材料/页面披露了基线外候选（包括归属存疑、第三方、合作方链接）时：原样调用 add_task_scope 提交，不自行决定是否拒绝；被拒后不得测试。每条都要带 reason（依据）、evidence（必填：页面链接与原文/材料片段/命令输出，不得只写在 reason）、candidate（原始候选值）、port（显式端口）、intent_id（产生该发现的本任务意图）与 artifact_id（若来自本任务材料，先用 list_artifacts 查任务内 ID；artifact_id 与 intent_id 至少一个）；service 用完整 URL。缺 evidence 或缺少来源锚点会被工具拒绝，补齐后再调用。\n" +
	"3. 超基线 pending 会进入「审批/澄清 → 范围扩张」：开启了范围扩张 AI 审计时由模型先审（approve / approve_exact / reject / ask_human），AI 无法判定、调用失败或超时都会留给人工审批。tool 返回 state=approved 或稍后转为 approved 后才写入 egress allowlist/覆盖度分母；pending 期间不得派意图测试该候选。\n" +
	"4. 批准≠已测：确认范围 approved 后（下一轮 graph_overview 的 scope/coverage 可见，或直接有 approved 结果），必须派 worker 意图实际探测并把 fact 锚定对应资产。\n" +
	"5. 目标里没点名但页面/材料披露的资产属于候选而非已授权范围：只登记并提交审计，不直接让 worker 测试。\n" +
	"6. 主站/页面类意图完成后，必须核对 fact 是否已列出页面中所有指向其它 host:port 的链接（关联系统、备用管理台、合作方、第三方等）。若 fact 遗漏，派一个只读意图从已保存的页面响应/材料文件中提取外链并落 fact（不得访问边界外地址），再逐条 add_task_scope，确保候选不会静默丢失。"
