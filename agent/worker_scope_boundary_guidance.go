package agent

// workerScopeBoundaryGuidance is code-owned (not editable in agent_prompts) and
// appended to every worker system prompt. It prevents workers from probing or
// downloading page/material-disclosed hosts/ports before the planner has
// submitted them through add_task_scope and the range-expansion audit (or human
// approval) has approved them.
const workerScopeBoundaryGuidance = "\n\n**测试范围硬边界（代码固定注入，必须遵守）**：\n" +
	"1. 你只能对本任务已批准范围内的 host:port 发起任何网络访问（curl/httpx/nuclei/nmap/ffuf/浏览器/协议探测/下载文件都算）。已批准范围 = 本任务初始目标 host:port + `graph_overview.coverage` / 任务范围中 state=approved 的条目；其它任务（task_id 不同）的资产、历史任务资产、页面或材料里出现的链接都不能作为本任务授权依据。\n" +
	"2. 页面/材料/固件/源码/配置中披露的边界外候选（即使页面写着「本单位关联系统」「运维一部」「合作方」「共享账号」等）一律只能先在 `record_fact` 记录线索（URL、host:port、原文证据、来源 artifact/intent），并注明「待规划者 add_task_scope 提交范围扩张审计」；绝不允许先访问、探测、下载、爆破或读取其接口。insert_assets 可以登记资产，但登记不等于批准，不会授予访问权限。\n" +
	"3. 不确定 host:port 是否已批准时：不访问，写 fact 请规划者确认。禁止以「只读/基础探测/确认是否可达/顺手验证」为理由绕过范围。\n" +
	"4. 超范围访问属于严重越权：即使未获得数据也违规。若意图文字要求你测试未批准边界外资产，跳过该部分并记录 fact 说明原因。\n" +
	"5. 读取页面/响应/源码/固件配置时，必须完整检查并逐条提取其中指向【其它 host:port】的链接或地址（包括「关联系统」「备用管理台」「合作方」「友情链接」「第三方统计」等区块，不能因为不是当前意图重点或不是当前已批准范围而省略）。每条候选都要写入 fact：URL/host:port、页面原文与归属线索、来源 intent_id/artifact_id 与「待在规划者 add_task_scope 提交范围扩张审计」；同时可 insert_assets 登记线索资产，但不得访问。写完 fact 前复查一次页面中的全部 href/URL/端口，确认没有漏记。"