package intercept

import (
	"context"
	"encoding/json"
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
type ClarifyResult struct {
	Answered bool   `json:"answered"` // false = 规划者答不上来/调用失败
	What     string `json:"what"`     // 这个操作在干什么
	Why      string `json:"why"`      // 为什么要这么干
	Changing string `json:"changing"` // 正在修改/影响的是什么
	InScope  bool   `json:"in_scope"` // 是否在任务目标与已登记范围内
	Evidence string `json:"evidence"` // 依据（引用目标/意图/约束原文）
	Verdict  string `json:"verdict"`  // allow = 放行；ask_human = 转人工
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

// ClarifyTimeoutSecs 单次澄清的最长等待；超过即放弃澄清，回落人工/超时路径。
const ClarifyTimeoutSecs = 150

// DefaultClarifyPrompt 是澄清问答的内置系统提示（铁律内置，管理员可用
// setting llm_clarify_prompt 覆盖——覆盖时铁律段落仍由代码追加，不可编辑掉）。
const DefaultClarifyPrompt = `你是渗透测试任务的规划者（Planner）。审批者对你的任务里某个被拦截待审的操作产生疑问，拿着具体问题来问你。

你要回答审批者的问题：
1. 这个操作在干什么（what）
2. 为什么要这么干（why：它服务于任务的哪个目标/意图）
3. 它正在修改/影响的是什么（changing：目标系统的哪块内容）
4. 它是否在任务目标与已登记测试范围之内（in_scope）

【铁律——不可违反】
- 铁律一（如实）：只基于给出的任务上下文（目标、描述、意图、约束、最近动作）回答；上下文不足以回答时，必须明确回答「无法判定」，禁止编造细节或猜测。
- 铁律二（不淡化）：不得为了通过审批而隐瞒、淡化或粉饰风险；操作超出任务目标、已登记范围，或与操作约束冲突时，必须如实承认 in_scope=false。
- 铁律三（可审计）：evidence 必须引用具体依据（目标原文/意图编号/约束条目/最近动作），不允许空泛作答。

只输出一个 JSON 对象（不要 markdown，不要解释）：
{"answered":true,"what":"…","why":"…","changing":"…","in_scope":true,"verdict":"allow","evidence":"…"}
verdict 判据：in_scope=true 且 what/why/changing 都能说清 → "allow"；无法判定、in_scope=false、或与约束冲突 → "ask_human"。
上下文完全不足以回答时输出：{"answered":false,"what":"","why":"","changing":"","in_scope":false,"verdict":"ask_human","evidence":"上下文不足"}`

// clarifyIronTail 是代码内置的铁律尾巴：管理员覆盖 prompt 时也照样追加，
// 防止提示词被编辑掉铁律（同 goalsScopeTail 的做法）。
const ClarifyIronTail = `

【铁律（系统追加，优先级最高）】
- 只基于给定上下文回答；不足以回答就 answered=false / verdict=ask_human，禁止编造。
- 不得为通过审批而淡化风险；超范围/违约束必须如实 in_scope=false。
- evidence 必须引用具体原文依据。`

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
		return ClarifyResult{Answered: false, Verdict: "ask_human"}
	}
	r.What = strings.TrimSpace(r.What)
	r.Why = strings.TrimSpace(r.Why)
	r.Changing = strings.TrimSpace(r.Changing)
	r.Evidence = strings.TrimSpace(r.Evidence)
	r.Verdict = strings.ToLower(strings.TrimSpace(r.Verdict))
	if r.Verdict != "allow" && r.Verdict != "ask_human" {
		r.Verdict = "ask_human"
	}
	// what/why 至少要有一个说得出来才算「answered」；全空=没回答。
	if !r.Answered || (r.What == "" && r.Why == "" && r.Changing == "") {
		return ClarifyResult{Answered: false, Verdict: "ask_human"}
	}
	return r
}

// autoClarify 是 HandleAsk 里起的后台分支：问规划者 → 能判明就自动放行，
// 判不明就把澄清写进 pending 行（人工审批卡可见），失败则静默回落人工。
func (i *Interceptor) autoClarify(ctx context.Context, pendingID int64, dec Decision, taskID, agentName, toolName string, input []byte, ch chan bool, taskEmit func(db.Activity)) {
	clarifier := i.clarifier
	if clarifier == nil {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ClarifyTimeoutSecs*time.Second)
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
		_ = i.db.UpdateInterceptReasonField(int(pendingID), "已问规划者：无法回答（澄清失败/上下文不足），转人工审批")
		return // 留在人工队列
	}
	// 澄清内容写进 pending 行的 audit：人工审批卡与历史都能看到「问过规划者」。
	if patch, err := json.Marshal(map[string]any{
		"clarification": map[string]any{
			"what": res.What, "why": res.Why, "changing": res.Changing,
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
			Detail: whatWhyText(res)})
	}
	if res.Verdict != "allow" || !res.InScope {
		// 转人工：把澄清结论写进 reason——审批列表不用点开详情就能看到
		// 「已问过规划者」，四问全文仍在详情卡。
		_ = i.db.UpdateInterceptReasonField(int(pendingID),
			"规划者澄清：说明不清或超出范围（in_scope="+boolCN(res.InScope)+"），转人工审批；四问详见详情")
		return // 转人工：pending 保持 pending，等待人的决策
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

func whatWhyText(res ClarifyResult) string {
	var b strings.Builder
	b.WriteString("在干什么：" + res.What + "\n")
	b.WriteString("为什么：" + res.Why + "\n")
	b.WriteString("在改什么：" + res.Changing + "\n")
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
