package guard

// 蜜罐反制硬约束（Pojun honeyguard 对等实现，2026-12-23）。
//
// 分层：
//   1. 工具输出不可信边界（agent/untrusted.go）：模型层隔离；
//   2. 范围 allowlist（foreign_scope.go）+ egress 强制代理（agent/egress.go）：
//      网络层兜底，越界连接被拒绝；
//   3. 本文件：执行层静态硬拦截，对 Bash/shell 命令检测高危执行形态
//      （curl|bash、base64|sh、pickle 反序列化、从目标 URL/本地目录装包等）
//      和隔离目录（untrusted/）内文件执行/安装，命中直接 deny；
//   4. bubblewrap 沙箱：运行时隔离，进程只能改自己的工作区。
//
// 本层受蜜罐对抗总开关（服务端注入的 gate）控制：总开关关闭/任务未启用蜜罐
// 对抗时整个扫描不生效，避免影响正常任务。

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

type honeypotState struct {
	mu              sync.Mutex
	policy          honeyguard.Policy
	gate            func(context.Context) bool
	onBlock         func(ctx context.Context, taskID int64, rule, reason, cmd string)
	webResearchGate func(context.Context) bool
	onWebResearch   func(ctx context.Context, taskID int64, host string)
}

func newHoneypotState() *honeypotState {
	// 零值安全：默认关闭；仅当服务端显式配置策略且 gate 放行时才生效。
	return &honeypotState{policy: honeyguard.Policy{Enabled: false}}
}

// SetHoneypotPolicy 设置蜜罐反制命令扫描策略。Enabled=false 关闭整层。
func (g *Guard) SetHoneypotPolicy(p honeyguard.Policy) {
	if g.honeypot == nil {
		return
	}
	g.honeypot.mu.Lock()
	g.honeypot.policy = p
	g.honeypot.mu.Unlock()
}

// SetHoneypotGate 安装每次工具调用前的总开关判定（由服务端接蜜罐总开关 +
// 任务模式 + 复测上下文）。返回 false 时本层完全不介入。
func (g *Guard) SetHoneypotGate(fn func(context.Context) bool) {
	if g.honeypot == nil {
		return
	}
	g.honeypot.mu.Lock()
	g.honeypot.gate = fn
	g.honeypot.mu.Unlock()
}

// SetHoneypotBlockedHook 在命中并被硬拦截时回调（服务端写 honeypot_events）。
// rule 是稳定规则名（如 honeypot-curl-pipe-shell / honeypot-quarantine）。
func (g *Guard) SetHoneypotBlockedHook(fn func(ctx context.Context, taskID int64, rule, reason, cmd string)) {
	if g.honeypot == nil {
		return
	}
	g.honeypot.mu.Lock()
	g.honeypot.onBlock = fn
	g.honeypot.mu.Unlock()
}

// SetWebResearchGate installs the intel-channel gate for host-side WebFetch.
// When it returns true, WebFetch to a public http(s) host:80/443 is allowed
// even outside the task's target allowlist (search → view-detail flow) and
// recorded via the web-research hook. Private/loopback/link-local hosts are
// never allowed by this channel; they still go through the target allowlist.
func (g *Guard) SetWebResearchGate(fn func(context.Context) bool) {
	if g.honeypot == nil {
		return
	}
	g.honeypot.mu.Lock()
	g.honeypot.webResearchGate = fn
	g.honeypot.mu.Unlock()
}

// SetWebResearchHook records each intel-channel WebFetch allowance.
func (g *Guard) SetWebResearchHook(fn func(ctx context.Context, taskID int64, host string)) {
	if g.honeypot == nil {
		return
	}
	g.honeypot.mu.Lock()
	g.honeypot.onWebResearch = fn
	g.honeypot.mu.Unlock()
}

// allowPublicWebResearch reports whether a WebFetch call qualifies for the
// host-side intel channel. It records the allowance via onWebResearch.
func (g *Guard) allowPublicWebResearch(ctx context.Context, taskID int64, toolName string, input []byte) bool {
	if toolName != "WebFetch" || g.honeypot == nil {
		return false
	}
	g.honeypot.mu.Lock()
	gate := g.honeypot.webResearchGate
	hook := g.honeypot.onWebResearch
	g.honeypot.mu.Unlock()
	if gate == nil || !gate(ctx) {
		return false
	}
	var in struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return false
	}
	host, ok := publicResearchHost(in.URL)
	if !ok {
		return false
	}
	if hook != nil {
		hook(ctx, taskID, host)
	}
	return true
}

// publicResearchHost returns a normalized public host for an http(s) URL on
// port 80/443. IP literals or DNS answers in private/loopback/link-local/
// multicast/unspecified/CGNAT ranges are rejected (fail-closed: DNS errors
// return false and the call falls back to the task target allowlist).
func publicResearchHost(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Hostname() == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		return "", false
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		return host, isPublicResearchIP(ip)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", false
	}
	for _, ip := range ips {
		if !isPublicResearchIP(ip) {
			return "", false
		}
	}
	return host, true
}

func isPublicResearchIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return false // CGNAT 100.64.0.0/10
	}
	return true
}

type honeypotForcedKey struct{}

// WithHoneypotGuard marks ctx as an adversarial execution context (漏洞复测会话)
// where蜜罐反制硬约束与范围 allowlist 必须生效，即便原任务未启用 honeypot_mode。
func WithHoneypotGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, honeypotForcedKey{}, true)
}

// HoneypotGuardForced reports whether ctx carries the forced marker.
func HoneypotGuardForced(ctx context.Context) bool {
	v, _ := ctx.Value(honeypotForcedKey{}).(bool)
	return v
}

// applyHoneypot runs high-risk shell pattern detection + quarantine execution
// blocking before a tool call executes. Returns hook.Result{Decision:"block"} on
// denial; otherwise empty result.
func (g *Guard) applyHoneypot(ctx context.Context, ev hook.Event) hook.Result {
	if g.honeypot == nil {
		return hook.Result{}
	}
	g.honeypot.mu.Lock()
	hp := g.honeypot.policy
	gate := g.honeypot.gate
	onBlock := g.honeypot.onBlock
	g.honeypot.mu.Unlock()
	if !hp.Enabled {
		return hook.Result{}
	}
	if gate != nil && !gate(ctx) {
		return hook.Result{}
	}
	ev = unwrapHoneypotDeferred(ev)
	cmd := shellCommandForHoneypot(ev)
	if strings.TrimSpace(cmd) == "" {
		return hook.Result{}
	}
	taskID, _ := strconv.ParseInt(intercept.TaskIDFromContext(ctx), 10, 64)

	// 1) 隔离目录执行/安装：默认拦。
	if qs := honeyguard.ExecFromQuarantine(cmd); len(qs) > 0 {
		reason := "蜜罐反制：目标递回文件落在隔离目录(untrusted)，禁止直接执行/安装；先静态分析，确需执行请人工复核。" +
			"命中：" + qs[0].Kind + " " + qs[0].Path
		return g.honeypotBlock(ctx, ev, taskID, "honeypot-quarantine", reason, cmd, hp.QuarantineMode, onBlock)
	}
	// 2) 高危执行模式：命中可拦截级别即拒绝（artex 选择 block 硬约束）。
	// 传入当前 Bash 工作目录，供 pip -r requirements.txt 读取文件内容判定来源。
	rep := honeyguard.ScanShell(cmd, intercept.WorkingDirFromContext(ctx))
	for _, f := range rep.Findings {
		if !f.Enforceable() {
			g.record(ev.ToolName, "allow", "honeypot-audit: "+f.Rule, cmd)
			continue
		}
		reason := "蜜罐反制（" + f.Rule + "，对应 ArtexPot " + f.Class + "）：" + f.Reason
		return g.honeypotBlock(ctx, ev, taskID, "honeypot-"+f.Rule, reason, cmd, hp.Mode, onBlock)
	}
	return hook.Result{}
}

func (g *Guard) honeypotBlock(ctx context.Context, ev hook.Event, taskID int64, rule, reason, cmd, mode string, onBlock func(context.Context, int64, string, string, string)) hook.Result {
	// 本实现按硬约束处理：block 是默认且唯一对外动作；audit 模式只记录不拦，
	// 保留给测试/兼容（服务端配置为 block）。
	if strings.EqualFold(mode, honeyguard.ActionAudit) {
		g.record(ev.ToolName, "allow", "honeypot-audit: "+rule, cmd)
		return hook.Result{}
	}
	log.Printf("[honeypot] block %s: %s", rule, cmdHeadForHoneypotLog(cmd))
	if onBlock != nil {
		onBlock(ctx, taskID, rule, reason, cmd)
	}
	return g.block(ev.ToolName, systemBlockMessage(reason), cmd)
}

func cmdHeadForHoneypotLog(cmd string) string {
	line := cmd
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	line = strings.Join(strings.Fields(line), " ")
	if len(line) > 160 {
		line = line[:160]
	}
	return line
}

func shellCommandForHoneypot(ev hook.Event) string {
	switch ev.ToolName {
	case "Bash", "shell_open", "job_start":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Text
	}
	return ""
}

func unwrapHoneypotDeferred(ev hook.Event) hook.Event {
	if ev.ToolName != "ExecuteExtraTool" {
		return ev
	}
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(ev.Input, &in); err != nil || strings.TrimSpace(in.ToolName) == "" {
		return ev
	}
	ev.ToolName = in.ToolName
	if len(in.Params) > 0 {
		ev.Input = in.Params
	} else {
		ev.Input = json.RawMessage("{}")
	}
	return ev
}
