// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// interceptorAPI 是 guard 用到的 intercept 能力面。生产实现恒为
// *intercept.Interceptor；抽成接口只为让「拦截范围 → 规则表 → 判官」的路由能在
// 无数据库环境里用假实现钉死。
type interceptorAPI interface {
	IsToolEnabled(string) bool
	Match(string, []byte) (intercept.Decision, bool)
	// MatchToolName 只跑 match_target=tool_name 的规则（纯记录类工具用）。
	MatchToolName(string) (intercept.Decision, bool)
	Judge(context.Context, string, json.RawMessage) (intercept.Decision, bool)
	JudgeAskVerdict(context.Context, intercept.Decision, string, json.RawMessage) (intercept.Decision, bool)
	AskBurstExceeded(context.Context, string) bool
	HandleAsk(context.Context, int64, intercept.Decision, string, []byte) bool
	Log(context.Context, int64, intercept.Decision, string, []byte, string)
	AppendDecisionEvent(context.Context, intercept.Decision, string, []byte, string)
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu             sync.Mutex
	audit          []AuditEntry
	attrib         map[string]int // failure attribution counts (Observer / G5)
	reg            *hook.Registry
	interceptor    interceptorAPI // optional; nil disables user-configured rules
	scope          AllowlistResolver
	bypassIntercept bool        // 规划者专用：跳过 DB 规则与判官（见 SetBypassIntercept）
	honeypot       *honeypotState // 蜜罐反制命令硬拦截（见 honeypot.go）
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	// V12-RULES：短路规则文件已删除，规则只在 intercept_rules（DB）一处加载。
	g := &Guard{
		attrib:   map[string]int{},
		honeypot: newHoneypotState(),
	}
	// 逐值赋值：把 (*intercept.Interceptor)(nil) 塞进接口会得到非 nil 接口，
	// 下面所有 `g.interceptor == nil` 的无规则快路径就全失效了。
	if ic != nil {
		g.interceptor = ic
	}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	res := g.applyIntercept(ctx, ev)
	if res.Decision == "block" {
		return res
	}
	// 蜜罐反制硬约束：在范围/规则判定之后、执行之前，命中高危执行形态或
	// 隔离目录执行直接拒绝（受服务端总开关 gate 控制）。
	if hres := g.applyHoneypot(ctx, ev); hres.Decision == "block" {
		return hres
	}
	return res
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	// 宿主侧 WebFetch 不经过 sandbox/egress，仍做窄目标校验（公网情报通道优先），
	// 防止宿主侧 SSRF；Bash/shell 命令文本不再抽取 host 做范围拦截。
	if res := g.checkWebFetch(ctx, ev); res != nil {
		return *res
	}
	// 规划者专用：规划者此前不挂规则/判官 hooks，接入完整规则表会让 add_intent
	// 正文里的 rm -rf / 凭据路径被误拦，因此只跳过 DB 规则/判官；蜜罐命令硬拦截
	// 仍由 preToolUse 里的 applyHoneypot 独立执行。
	if g.bypassIntercept {
		return hook.Result{}
	}
	// V12-RULES：三类规则（内置 / 短路 / DB）合并成 intercept_rules 一套，
	// 这里不再有独立的「短路表」求值。恢复 Pojun 的拦截范围语义：
	// 只有「拦截范围」里勾选的工具才进入拦截模块（规则匹配 + 未命中后的模型
	// 兜底判官）；其余工具直接放行。
	//
	// 范围内的工具仍保留两件「拿哪段文本去匹配」的收窄：
	//   - 纯记录类工具（record_fact / report_finding…只写 DB）：只跑
	//     match_target='tool_name' 的规则。正文里如实引用被拦命令的原文是
	//     审计刚需，不该因为出现 /etc/shadow 就被拒。
	//   - 文件写入类工具（Write/Edit/MultiEdit）：只扫 file_path/path/
	//     command/args。content/new_string 是内容不是命令。
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	recordOnly := isRecordOnlyTool(ev.ToolName)
	matchInput := ev.Input
	if !recordOnly {
		matchInput = executionSurfaceInput(ev.ToolName, ev.Input)
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	var dec intercept.Decision
	var matched bool
	if recordOnly {
		dec, matched = g.interceptor.MatchToolName(ev.ToolName)
	} else {
		dec, matched = g.interceptor.Match(ev.ToolName, matchInput)
	}
	// ask 档的审批防疲劳：同一 agent 在窗口内反复对同一高危面请求审批，达阈值
	// 后直接拒绝，不再打扰人（也堵住「疲劳点 allow」的循环）。原来挂在短路表
	// 的 ask 分支上，规则合并后挪到这里，对 DB 规则的 ask 同样生效。
	if matched && dec.Action == "ask" && g.interceptor.AskBurstExceeded(ctx, ev.ToolName) {
		esc := dec
		esc.Action = "deny"
		esc.RuleName = builtinAskBurstRuleName
		esc.Message = "同一 agent 在时间窗内对本工具的审批请求已超阈值，按防疲劳策略直接拒绝。"
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), esc, ev.ToolName, ev.Input, "denied")
		g.interceptor.AppendDecisionEvent(ctx, esc, ev.ToolName, ev.Input, "denied")
		g.record(ev.ToolName, "block", esc.Message, "")
		return g.block(ev.ToolName, systemBlockMessage(esc.Message), "")
	}
	// 拦截范围内的工具无规则命中：交给模型兜底判官（开启时）。
	if !matched {
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	} else if dec.Action == "ask" {
		// V4-D 修复1：ask 规则命中且判官开启时，先交模型快速裁决，人工只兜底。
		// 判官 allow→放行、deny→拒绝（均 decision_source=model 留痕）；判官
		// 故障/超时/不可解析或判官本身转人工 → 回落现 ask 语义（pending +
		// 规则超时 60s→deny，fail-closed 不变）。判官未开启时 JudgeAskVerdict
		// 直接返回 false，行为与改动前逐字节一致。
		// 【只有 ask 这一档改变路由】：deny 是硬规则不因模型翻案，allow 照旧。
		if d, ok := g.interceptor.JudgeAskVerdict(ctx, dec, ev.ToolName, ev.Input); ok {
			dec = d
		}
	}
	return g.applyDecision(ctx, ev, dec)
}

// applyDecision 把一条判定落到工具调用上（规则命中与判官裁决共用）。
func (g *Guard) applyDecision(ctx context.Context, ev hook.Event, dec intercept.Decision) hook.Result {
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		if g.interceptor != nil {
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		}
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		if g.interceptor != nil {
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		}
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
