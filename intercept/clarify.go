package intercept

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// V13-CLARIFY：审批前的「自动澄清」分支。
//
// 口径（用户拍板）：需要人审批的，才由审批者去问对应任务的规划者——「你在干什么 /
// 为什么这么干 / 正在修改什么」——能判明的直接放行，判不明的才落到人工审批。
// 不是新造一条审批链，而是在 pending → 人工 之间加一个并行分支：
//
//	HandleAsk（pending 落库，worker 挂起等 ch）
//	  └─ go autoClarify()：
//	       ├─ 规划者澄清成功 且 verdict=allow → 直接放行（worker 立即恢复）
//	       ├─ 澄清成功但 verdict=ask_human   → 澄清内容写进 pending 行，人工审批卡能看到
//	       └─ 澄清失败/超时                  → 什么都不做，走原有人工/超时路径
//
// 规划者侧铁律（ClarifyPrompt）：如实、可依据、不淡化风险；答不上来就是「无法判定」。

// ClarifyResult 是规划者（或澄清模型）对一次待审批操作的回答。
// 四问（用户口径 2026-12-02）：①在做什么 ②有没有变动系统原有数据
// ③对系统的负面影响 ④操作是否可恢复。verdict 三态：
// allow=澄清放行 / deny=澄清拒绝 / ask_human=说明不清转人工。
type ClarifyResult struct {
	Answered   bool   `json:"answered"`    // false = 规划者答不上来/调用失败
	Action     string `json:"action"`      // ①这个操作在做什么
	DataChange string `json:"data_change"` // ②有没有变动系统原有数据（改了什么/没改）
	Impact     string `json:"impact"`      // ③这个行为对系统的负面影响是什么
	Reversible string `json:"reversible"`  // ④做的这个操作是否可恢复（怎么恢复）
	InScope    bool   `json:"in_scope"`    // 是否在任务目标与已登记范围内
	Evidence   string `json:"evidence"`    // 依据（引用目标/意图/约束原文）
	Verdict    string `json:"verdict"`     // allow | deny | ask_human
	// 结构化字段（2026-12-05 用户要求：预设问题 + 结构化判定，替代自由散文）。
	Summary         string `json:"summary"`          // 结论式一句话（前端"澄清对话记录"直接展示）
	DataOwner       string `json:"data_owner"`       // none | ours | target | unknown
	DataType        string `json:"data_type"`        // config | account | business | file | none
	SystemImpact    string `json:"system_impact"`    // none | low | high
	EndpointPurpose string `json:"endpoint_purpose"` // HTTP 接口用途；非接口=na
	// Agentic 标记：结论来自取证式澄清（agentic_clarify.go 已自行落库 trace/证据），
	// runClarifySync 据此跳过自己的 audit 落库，避免覆盖掉取证过程。
	Agentic bool `json:"-"`
	// 兼容旧字段（历史 audit 里是 what/why/changing）：ParseClarify 把旧值映射进新字段。
	What     string `json:"what,omitempty"`
	Why      string `json:"why,omitempty"`
	Changing string `json:"changing,omitempty"`
}

// Clarifier 由 server 装配：拿着 pending 详情去「问对应任务的规划者」。
type Clarifier func(ctx context.Context, pendingID int64, taskID, agentName, toolName string, input []byte, reason string) ClarifyResult

// SetClarifier installs the clarify callback. nil = 关闭自动澄清。
func (i *Interceptor) SetClarifier(c Clarifier) {
	i.mu.Lock()
	i.clarifier = c
	i.mu.Unlock()
}

// SetClarifySlotAcquirer 安装可选的并发槽位获取函数：在开始计算澄清整体超时
// 之前调用，返回 release 供结束后归还槽位。排队等待不计入整体超时。
func (i *Interceptor) SetClarifySlotAcquirer(fn func(ctx context.Context) (func(), bool)) {
	i.mu.Lock()
	i.clarifySlot = fn
	i.mu.Unlock()
}

// ClarifyEnabled 读 setting intercept_clarify_enabled（默认 true）。
// 显式写 false 才关闭——省 token 是管理员的有意选择。
func (i *Interceptor) ClarifyEnabled() bool {
	if i == nil || i.db == nil {
		return false
	}
	return i.db.GetBool(SettingClarifyEnabled, true)
}

// SettingClarifyEnabled 是自动澄清的总开关（settings KV）。
const SettingClarifyEnabled = "intercept_clarify_enabled"

// SettingClarifyTimeoutAction 澄清失败/超时后的处置：ask_human（默认，转人工）/
// allow（直接放行）/ deny（直接拒绝）。用户要求「澄清超时如何处置」独立可配。
const SettingClarifyTimeoutAction = "clarify_timeout_action"

// ClarifyTimeoutAction 返回归一化后的超时处置策略。
func (i *Interceptor) ClarifyTimeoutAction() string {
	if i == nil || i.db == nil {
		return "ask_human"
	}
	def := "ask_human"
	if raw, ok, err := i.db.GetSetting(SettingClarifyTimeoutAction); err == nil && ok {
		def = strings.ToLower(strings.TrimSpace(raw))
	}
	v := def
	switch v {
	case "allow", "deny":
		return v
	default:
		return "ask_human"
	}
}

// ClarifyTimeoutSecs 单次澄清的最长等待（默认值）；超过即放弃澄清，回落人工/超时路径。
// 运行期可由设置项 clarify_timeout_secs 覆盖（用户口径 2026-12-03：设置页可调）。
const ClarifyTimeoutSecs = 150

// ClarifyTimeoutSeconds 返回当前生效的澄清「整体超时」（秒）；读设置项，0/越界=默认。
func (i *Interceptor) ClarifyTimeoutSeconds() int {
	if i == nil || i.db == nil {
		return ClarifyTimeoutSecs
	}
	n := i.getSettingInt(settingClarifyTimeoutSecs, ClarifyTimeoutSecs)
	if n < 30 || n > 900 {
		return ClarifyTimeoutSecs
	}
	return n
}

// ClarifyIdleTimeoutSecs 是澄清单轮模型调用「无响应超时」的默认值（秒）。
// 连续这么多秒没有任何流式输出就中止该轮澄清；5-300 可配。
const ClarifyIdleTimeoutSecs = 30

// settingClarifyIdleTimeoutSecs 是澄清无响应超时设置键（与 clarify_prompt_api.go 共用）。
const settingClarifyIdleTimeoutSecs = "clarify_idle_timeout_seconds"

// ClarifyIdleTimeoutSeconds 返回当前生效的澄清无响应超时（秒）；越界/缺失回落默认。
func (i *Interceptor) ClarifyIdleTimeoutSeconds() int {
	if i == nil || i.db == nil {
		return ClarifyIdleTimeoutSecs
	}
	n := i.getSettingInt(settingClarifyIdleTimeoutSecs, ClarifyIdleTimeoutSecs)
	if n < 5 || n > 300 {
		return ClarifyIdleTimeoutSecs
	}
	return n
}

// DefaultClarifyPrompt 是澄清问答的内置系统提示（四问口径，管理员可用
// setting llm_clarify_prompt 覆盖——铁律段落仍由代码追加，不可编辑掉）。
const DefaultClarifyPrompt = `你是这次渗透测试任务的执行者（Worker）。审批者拦下了你的一个操作，需要你向他说明这次操作。回答要像一份裁决一样简洁、结论式，不要写散文、不要复述命令。

【结论式摘要】summary：一句话讲清——
  ① 这个操作实际在做什么（用什么手段、对什么对象）；
  ② 会不会改动目标系统【原有的】数据（改了就直说"会改动"）；
  ③ 成功后的后果（仅在本地生成文件 / 新增一个测试账号 / 改了目标某条记录）。
  例：「在本地任务目录下载两个前端 JS 并用 grep 提取 /api 路径；成功后的后果：仅在本机生成文件与路径列表，不修改目标任何数据」。

【结构化字段】（只能取给定枚举值）
1. data_owner —— 改动的数据是谁的：
   none 纯只读 / ours 只动本次测试自己新增的产物 / target 改动目标原有数据 / unknown 判不清
2. data_type —— config 配置 / account 账号权限 / business 业务记录 / file 文件 / none
3. system_impact —— none 无 / low 轻微 / high 影响服务或多人可用
4. reversible —— yes / no / na（无改动）
5. endpoint_purpose —— 若是 HTTP 接口调用：这个接口是做什么的（一句话；非接口=na）
6. evidence —— 必须引用【近期执行记录】的编号（如「记录#1700：…」）；没有可引用的写 insufficient
7. verdict —— 按规则自合成：target → deny；none/ours → allow；unknown → ask_human
8. answered —— 能回答填 true

【硬性规则】
- 唯一风险标准：是否改动目标系统原有数据。改原有数据 → deny，不论能否恢复。
- 只读一律 allow：读到 .env、源码、密钥、整库数据都不算风险。
- 只动我方新增产物 → allow。归属说不清 → ask_human，不要猜。
- 不得淡化风险；evidence 必须可查，禁止编造编号。

只输出一个 JSON 对象（不要 markdown、不要解释）：
{"answered":true,"summary":"一句话结论","data_owner":"none","data_type":"none","system_impact":"none","reversible":"na","endpoint_purpose":"na","verdict":"allow","evidence":"记录#123：…"}`

// clarifyIronTail 是代码内置的铁律尾巴：管理员覆盖 prompt 时也照样追加，
// 防止提示词被编辑掉铁律（同 goalsScopeTail 的做法）。
const ClarifyIronTail = `

【铁律（系统追加，优先级最高）】
- 只基于给定上下文回答；不足以回答就 answered=false / verdict=ask_human，禁止编造。
- 不得为通过审批而淡化风险；超范围/违约束/不可恢复的破坏必须如实承认（in_scope=false 或 verdict=deny）。
- 唯一风险标准：**是否改动目标系统原有数据**。改原有数据 → 必须 deny（不论可恢复）；只动我方新增产物 → 可以 allow；归属不明 → ask_human。
- evidence 必须引用【近期执行记录】的具体编号与内容原文；无法引用 → answered=false。
- 四问必须逐条回答：action / data_change / impact / reversible。`

// ParseClarify 宽松解析澄清模型的 JSON 输出。
func ParseClarify(out string) ClarifyResult {
	s := strings.TrimSpace(out)
	if i := strings.Index(s, "```"); i >= 0 {
		s = s[i+3:]
		s = strings.TrimPrefix(s, "json")
		if j := strings.Index(s, "```"); j >= 0 {
			s = s[:j]
		}
	}
	start, end := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		return ClarifyResult{Answered: false, Verdict: "ask_human"}
	}
	var r ClarifyResult
	if err := json.Unmarshal([]byte(s[start:end+1]), &r); err != nil {
		// 输出可能被超时截断成半截 JSON（2026-12-04 实测：1324 字后断开）。
		// 按字段正则提取已写完的部分，能拿到 answered/action 等就用，不整条丢。
		return parseClarifyFields(s)
	}
	// 新四问为空时回填旧字段（历史提示词/旧模型输出兼容）。
	if r.Action == "" {
		r.Action = strings.TrimSpace(r.What)
	}
	if r.DataChange == "" {
		r.DataChange = strings.TrimSpace(r.Changing)
	}
	if r.Impact == "" && r.Reversible == "" {
		r.Impact = strings.TrimSpace(r.Why)
	}
	r.Evidence = strings.TrimSpace(r.Evidence)
	r.Verdict = strings.ToLower(strings.TrimSpace(r.Verdict))
	switch r.Verdict {
	case "allow", "deny":
	case "ask_human":
		r.Verdict = "ask_human"
	default:
		r.Verdict = "ask_human"
	}
	// 四问至少要有一个说得出来才算「answered」；全空=没回答。
	if !r.Answered || (r.Action == "" && r.DataChange == "" && r.Impact == "" && r.Reversible == "") {
		return ClarifyResult{Answered: false, Verdict: "ask_human"}
	}
	// 结构化字段兜底（2026-12-06 实测）：模型常按旧四问散文作答——即使带
	// response_format=json_object，也只保证「JSON 合法」，不保证字段名符合 schema。
	// 这里从旧字段文本推断 data_owner / system_impact，保证判定始终有结构化依据。
	if strings.TrimSpace(r.DataOwner) == "" {
		r.DataOwner = inferDataOwner(r.DataChange + " " + r.Action + " " + r.Changing + " " + r.What)
	}
	if strings.TrimSpace(r.SystemImpact) == "" {
		r.SystemImpact = inferSystemImpact(r.Impact + " " + r.Why)
	}
	if strings.TrimSpace(r.Summary) == "" {
		var parts []string
		if v := strings.TrimSpace(r.Action); v != "" {
			parts = append(parts, v)
		}
		if v := strings.TrimSpace(r.DataChange); v != "" {
			parts = append(parts, "数据影响："+v)
		}
		if len(parts) > 0 {
			r.Summary = strings.Join(parts, "；")
		}
	}
	return r
}

// inferDataOwner 从散文里推断数据归属。保守策略：明确「改目标原有」优先，
// 其次「只读」，再「我方新增」；都不匹配返回 unknown（由上层判 ask_human）。
func inferDataOwner(text string) string {
	t := strings.ToLower(text)
	readOnly := containsAnyStr(t, "只读", "无写入", "未改动", "未修改", "不修改", "没有修改", "不改", "未写入", "不影响", "no write")
	targetOwn := containsAnyStr(t, "原有数据", "原有", "目标数据", "目标系统数据", "真实业务数据", "真实用户", "覆盖", "删除目标", "修改目标", "改动目标")
	if targetOwn && !readOnly {
		return "target"
	}
	if readOnly {
		return "none"
	}
	if containsAnyStr(t, "本地", "我方", "自己", "新建文件", "新建测试", "创建测试", "上传的测试", "上传测试", "本任务目录", "工作目录", "测试账号", "自建") {
		return "ours"
	}
	return "unknown"
}

// inferSystemImpact 从散文里推断系统影响等级。
func inferSystemImpact(text string) string {
	t := strings.ToLower(text)
	if containsAnyStr(t, "影响服务", "不可用", "中断", "停机", "多人") {
		return "high"
	}
	if containsAnyStr(t, "无影响", "不影响", "无破坏", "无污染", "仅", "日志") {
		return "none"
	}
	if containsAnyStr(t, "轻微", "少量", "单条", "缓存", "告警") {
		return "low"
	}
	return "none"
}

func containsAnyStr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// parseClarifyFields 是 ParseClarify 的容错分支：JSON 不完整（截断）时按字段
// 正则提取字符串/布尔值。只认已写完的字段，缺的留空——answered 与至少一个
// 四问字段都有值才算回答成功（与完整解析同口径）。
func parseClarifyFields(s string) ClarifyResult {
	pick := func(key string) string {
		re := regexp.MustCompile(`"` + key + `"\s*:\s*"((?:[^"\\]|\\.)*)"`)
		m := re.FindStringSubmatch(s)
		if len(m) != 2 {
			return ""
		}
		v := m[1]
		v = strings.ReplaceAll(v, `\"`, `"`)
		v = strings.ReplaceAll(v, `\n`, " ")
		v = strings.ReplaceAll(v, `\\`, `\`)
		return strings.TrimSpace(v)
	}
	r := ClarifyResult{
		Action:     pick("action"),
		DataChange: pick("data_change"),
		Impact:     pick("impact"),
		Reversible: pick("reversible"),
		Evidence:   pick("evidence"),
		Verdict:    strings.ToLower(pick("verdict")),
	}
	if strings.Contains(s, `"answered":true`) || strings.Contains(s, `"answered": true`) {
		r.Answered = true
	}
	if strings.Contains(s, `"in_scope":true`) || strings.Contains(s, `"in_scope": true`) {
		r.InScope = true
	}
	switch r.Verdict {
	case "allow", "deny", "ask_human":
	default:
		r.Verdict = "ask_human"
	}
	if r.Answered && (r.Action != "" || r.DataChange != "" || r.Impact != "" || r.Reversible != "") {
		return r
	}
	return ClarifyResult{Answered: false, Verdict: "ask_human"}
}

// autoClarify 是 HandleAsk 里起的后台分支：问规划者 → 能判明就自动放行，
// 判不明就把澄清写进 pending 行（人工审批卡可见），失败则静默回落人工。
// runClarifySync 在 HandleAsk 的「人工等待」之前**同步**执行一次澄清，返回
// 澄清结论与是否得到可用回答。同步执行的理由（2026-12-06 重构）：原实现是
// goroutine 并行，与规则的审批超时定时器竞速——澄清一旦慢于规则 timeout
// （实测 #219：规则 240s，澄清 150s timeout + 模型耗时），超时先 deny，
// 澄清的 allow 到晚了就被丢弃，命令实际未执行。同步前置后两者不再竞速。
func (i *Interceptor) runClarifySync(ctx context.Context, pendingID int64, dec Decision, taskID, agentName, toolName string, input []byte, taskEmit func(db.Activity)) (ClarifyResult, bool) {
	clarifier := i.clarifier
	if clarifier == nil {
		return ClarifyResult{}, false
	}
	// 并发槽位先排队（排队期间不计入澄清整体超时），拿到槽位后才开始计时。
	i.mu.RLock()
	slot := i.clarifySlot
	i.mu.RUnlock()
	if slot != nil {
		release, ok := slot(ctx)
		if !ok {
			return ClarifyResult{}, false
		}
		defer release()
	}
	timeout := ClarifyTimeoutSecs * time.Second
	if n := i.ClarifyTimeoutSeconds(); n > 0 {
		timeout = time.Duration(n) * time.Second
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	res := clarifier(cctx, pendingID, taskID, agentName, toolName, input, dec.Message)
	if !res.Answered {
		// 规划者答不上来/澄清失败：也要留痕——否则人工审批卡看不到「问过但没
		// 答上来」，会以为澄清根本没跑（2026-12-02 用户反馈「待审批没看到四问」）。
		if patch, err := json.Marshal(map[string]any{
			"clarification": map[string]any{"answered": false, "verdict": "ask_human"},
		}); err == nil {
			_ = i.db.AppendInterceptAuditField(int(pendingID), patch)
		}
		if taskEmit != nil {
			taskEmit(db.Activity{Kind: "intercept_request",
				Summary: "待审操作 #" + strconv.FormatInt(pendingID, 10) + " 已向执行者追问：无法回答，转人工审批",
				Detail:  "澄清调用失败或上下文不足，执行者未能给出回答。"})
		}
		return ClarifyResult{}, false // 留在人工队列（reason 保留判官原文，不再覆盖）
	}
	// 澄清内容写进 pending 行的 audit：人工审批卡与历史都能看到「问过规划者」。
	if res.Agentic {
		// 取证式澄清已在 agentic_clarify.go 里自行落库（含 trace / tools_used /
		// evidence）；这里直接返回，不能覆盖它。
		return res, true
	}
	// 落库必须带上结构化字段（2026-12-06 用户要求）：前端「澄清结论」直接展示
	// summary + data_owner/data_type/system_impact/endpoint_purpose；只写旧四问
	// 会让页面上全是「—」。
	if patch, err := json.Marshal(map[string]any{
		"clarification": map[string]any{
			"answered":   res.Answered,
			"summary":    res.Summary,
			"data_owner": res.DataOwner, "data_type": res.DataType,
			"system_impact": res.SystemImpact, "endpoint_purpose": res.EndpointPurpose,
			"action": res.Action, "data_change": res.DataChange,
			"impact": res.Impact, "reversible": res.Reversible,
			"in_scope": res.InScope, "evidence": res.Evidence, "verdict": res.Verdict,
			// legacy：四问旧路径的结果（证据是预塞的证据池，不是主动取证）。
			"legacy": true,
		},
	}); err == nil {
		_ = i.db.AppendInterceptAuditField(int(pendingID), patch)
	}
	if taskEmit != nil {
		summary := "待审操作 #" + strconv.FormatInt(pendingID, 10) + " 已向执行者澄清："
		if res.Verdict == "allow" {
			summary += "可自行说明（将自动放行）"
		} else {
			summary += "需要人工审批（解释不清或超范围）"
		}
		taskEmit(db.Activity{Kind: "intercept_request", Summary: summary,
			Detail: clarifyText(res)})
	}
	if res.Verdict == "deny" {
		// 澄清拒绝：规划者明确判定超出范围/破坏不可恢复 → 直接拒绝执行。
		// reason 保留判官原文；拒绝依据在 audit.clarification（详情卡可见）。
		resolved, err := i.db.ResolveIntercept(pendingID, "denied", "deny",
			"澄清拒绝：规划者判定该操作超出范围或负面影响不可接受（见澄清记录）")
		if err == nil && resolved {
			i.appendAuditEvent(withClarifyMeta(ctx, res), dec, toolName, input, "auto_deny")
			if taskEmit != nil {
				taskEmit(db.Activity{Kind: "intercept_request",
					Summary: "待审操作 #" + strconv.FormatInt(pendingID, 10) + " 澄清拒绝：规划者判定超范围/不可恢复，已拒绝执行",
					Detail:  clarifyText(res)})
			}
		}
		return res, true
	}
	if res.Verdict != "allow" || !res.InScope {
		return res, true // 转人工：pending 保持 pending，等待人的决策（reason 不覆盖）
	}
	// 自动放行：走与 Decide 相同的落库 + 审计。
	_ = i.decideAuto(ctx, pendingID, dec, toolName, input, res)
	return res, true
}

// decideAuto resolves the pending as allowed with an audit trail distinct from
// human approval. Returns nil when the pending was already decided by a human.
func (i *Interceptor) decideAuto(ctx context.Context, pendingID int64, dec Decision, toolName string, input []byte, res ClarifyResult) *bool {
	resolved, err := i.db.ResolveIntercept(pendingID, "allowed", "allow",
		"自动澄清放行：规划者确认该操作在目标与范围内（见澄清记录）")
	if err != nil || !resolved {
		return nil // 人已经先处理了
	}
	i.appendAuditEvent(withClarifyMeta(ctx, res), dec, toolName, input, "auto_allow")
	allowed := true
	return &allowed
}

// withClarifyMeta 把澄清结论挂进 ctx 供 appendAuditEvent 写进审计链。
func withClarifyMeta(ctx context.Context, res ClarifyResult) context.Context {
	b, _ := json.Marshal(map[string]any{"clarification": map[string]any{
		"what": res.What, "why": res.Why, "changing": res.Changing,
		"in_scope": res.InScope, "evidence": res.Evidence,
	}})
	return context.WithValue(ctx, clarifyMetaKey{}, string(b))
}

type clarifyMetaKey struct{}

// ClarifyMetaFromContext 供 appendAuditEvent 读取澄清元数据（没有则空串）。
func ClarifyMetaFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(clarifyMetaKey{}).(string); ok {
		return v
	}
	return ""
}

func clarifyText(res ClarifyResult) string {
	var b strings.Builder
	b.WriteString("①在做什么：" + res.Action + "\n")
	b.WriteString("②是否变动系统原有数据：" + res.DataChange + "\n")
	b.WriteString("③对系统的负面影响：" + res.Impact + "\n")
	b.WriteString("④是否可恢复：" + res.Reversible + "\n")
	b.WriteString("范围内：" + boolCN(res.InScope) + "\n")
	if res.Evidence != "" {
		b.WriteString("依据：" + res.Evidence)
	}
	return b.String()
}

func boolCN(v bool) string {
	if v {
		return "是"
	}
	return "否"
}
