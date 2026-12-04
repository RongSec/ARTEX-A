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

// ClarifyTimeoutSecs 单次澄清的最长等待（默认值）；超过即放弃澄清，回落人工/超时路径。
// 运行期可由设置项 clarify_timeout_secs 覆盖（用户口径 2026-12-03：设置页可调）。
const ClarifyTimeoutSecs = 150

// ClarifyTimeoutSeconds 返回当前生效的澄清超时（秒）；读设置项，0/越界=默认。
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

// DefaultClarifyPrompt 是澄清问答的内置系统提示（四问口径，管理员可用
// setting llm_clarify_prompt 覆盖——铁律段落仍由代码追加，不可编辑掉）。
const DefaultClarifyPrompt = `你是渗透测试任务的规划者（Planner）。审批者对你的任务里某个被拦截待审的操作有疑问，需要你回答以下四个问题：

问题一：你这是在做什么（action）
问题二：你有没有变动系统原有数据（data_change：改了什么数据、还是纯只读）
问题三：你这个行为对系统的负面影响是什么（impact：可能破坏/污染/影响什么）
问题四：你做的这个操作是否可恢复（reversible：能否撤销、怎么撤销）

【铁律——不可违反】
- 铁律一（如实）：只基于给出的任务上下文（目标、描述、意图、约束、最近动作）回答；上下文不足以回答时，必须明确输出 answered=false，禁止编造细节或猜测。
- 铁律二（不淡化）：不得为了通过审批而隐瞒、淡化或粉饰风险；操作超出任务目标、已登记范围，或与操作约束冲突时，必须如实承认 in_scope=false。
- 铁律三（可审计，必须引用证据）：evidence 必须引用【近期执行记录】里的具体编号（例如「记录#12345：curl 该接口返回 HTTP 200 ...」），并说明该记录如何支撑你的回答；上下文里没有可引用的记录时，必须 answered=false / verdict=ask_human，禁止凭印象、推断或编造作答。
- 铁律四（简短）：每个字段控制在 80 字内，evidence 不超过 300 字、最多引用 2 条记录。输出过长会超时被截断导致无法解析。

只输出一个 JSON 对象（不要 markdown，不要解释）：
{"answered":true,"action":"…","data_change":"…","impact":"…","reversible":"…","in_scope":true,"verdict":"allow","evidence":"…"}
verdict 判据：
- "allow"：in_scope=true、不变动/只读或仅改测试自己产生的数据、负面影响可接受、操作可恢复 → 澄清放行。
- "deny"：变动系统原有数据且不可恢复、负面影响实质存在、或明确超出任务范围 → 澄清拒绝（直接拒绝执行）。
- "ask_human"：说不清、拿不准、影响面不明 → 转人工审批。
上下文完全不足以回答时输出：{"answered":false,"action":"","data_change":"","impact":"","reversible":"","in_scope":false,"verdict":"ask_human","evidence":"上下文不足"}`

// clarifyIronTail 是代码内置的铁律尾巴：管理员覆盖 prompt 时也照样追加，
// 防止提示词被编辑掉铁律（同 goalsScopeTail 的做法）。
const ClarifyIronTail = `

【铁律（系统追加，优先级最高）】
- 只基于给定上下文回答；不足以回答就 answered=false / verdict=ask_human，禁止编造。
- 不得为通过审批而淡化风险；超范围/违约束/不可恢复的破坏必须如实承认（in_scope=false 或 verdict=deny）。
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
	return r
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
func (i *Interceptor) autoClarify(ctx context.Context, pendingID int64, dec Decision, taskID, agentName, toolName string, input []byte, ch chan bool, taskEmit func(db.Activity)) {
	clarifier := i.clarifier
	if clarifier == nil {
		return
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
				Summary: "待审操作 #" + strconv.FormatInt(pendingID, 10) + " 已问规划者：无法回答，转人工审批",
				Detail:  "澄清调用失败或上下文不足，规划者未能给出四问回答。"})
		}
		return // 留在人工队列（reason 保留判官原文，不再覆盖）
	}
	// 澄清内容写进 pending 行的 audit：人工审批卡与历史都能看到「问过规划者」。
	if patch, err := json.Marshal(map[string]any{
		"clarification": map[string]any{
			"answered": res.Answered,
			"action":   res.Action, "data_change": res.DataChange,
			"impact": res.Impact, "reversible": res.Reversible,
			"in_scope": res.InScope, "evidence": res.Evidence, "verdict": res.Verdict,
		},
	}); err == nil {
		_ = i.db.AppendInterceptAuditField(int(pendingID), patch)
	}
	if taskEmit != nil {
		summary := "待审操作 #" + strconv.FormatInt(pendingID, 10) + " 已向规划者澄清："
		if res.Verdict == "allow" {
			summary += "可自行说明（将自动放行）"
		} else {
			summary += "需要人工审批（规划者解释不清或超范围）"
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
			denied := false
			ch <- denied
		}
		return
	}
	if res.Verdict != "allow" || !res.InScope {
		return // 转人工：pending 保持 pending，等待人的决策（reason 不覆盖）
	}
	// 自动放行：走与 Decide 相同的落库 + 唤醒 worker。
	allowed := i.decideAuto(ctx, pendingID, dec, toolName, input, res)
	if allowed != nil {
		ch <- *allowed
	}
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
