package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func taskCtx(id string) context.Context {
	return intercept.WithTaskContext(context.Background(), id, "worker", nil)
}

type webFetchStub struct {
	allow    ScopeAllowlist
	err      error
	enforced bool
	gateErr  error
}

func (s webFetchStub) AllowedScope(context.Context, int64) (ScopeAllowlist, error) {
	return s.allow, s.err
}
func (s webFetchStub) ScopeEnforced(context.Context, int64) (bool, error) {
	return s.enforced, s.gateErr
}

// 范围硬边界移除：Bash/shell 命令文本不再抽取 host 做拦截；即使任务范围白名单只
// 含一个目标，命令里访问其它 host 也直接放行（由沙箱 egress 网络层兜底）。
func TestCommandTextScopeGuardRemoved(t *testing.T) {
	g := New()
	g.SetScopeResolver(webFetchStub{allow: ScopeAllowlist{Hosts: []string{"10.0.0.1"}}, enforced: true})
	if blocked, msg, _ := g.Hooks().PreToolUse(taskCtx("100"), "Bash",
		json.RawMessage(`{"command":"curl http://203.0.113.9/x"}`)); blocked {
		t.Fatalf("Bash 命令文本不应再被范围硬边界拦截: %s", msg)
	}
}

// 规划者 bypass 模式：跳过 DB 规则/判官，但蜜罐硬拦截仍保留；WebFetch 窄校验仍生效。
func TestPlannerBypassIntercept(t *testing.T) {
	f := &fakeEngine{
		enabled:  map[string]bool{"Bash": true},
		rules:    []fakeRule{{name: "[内置] 任意命令", target: "tool_input", pattern: ".", action: "deny"}},
		judgeDec: intercept.Decision{Action: "deny"}, judgeOK: true,
	}
	g := New()
	g.interceptor = f
	g.SetBypassIntercept(true)
	if blocked, msg, _ := g.Hooks().PreToolUse(taskCtx("100"), "Bash",
		json.RawMessage(`{"command":"ls -la"}`)); blocked {
		t.Fatalf("bypassIntercept 不应触发 DB 规则: %s", msg)
	}
}

// WebFetch 宿主侧窄校验：蜜罐任务/复测启用时，不在 allowlist 的私网目标被拒；
// 目标在 allowlist 内放行；不写 scope_violations（无回调、不暂停）。
func TestWebFetchAllowlistNarrowCheck(t *testing.T) {
	allow := ScopeAllowlist{
		Hosts:     []string{"192.168.225.28"},
		HostPorts: map[string][]int{"192.168.225.28": {8080}},
	}
	g := New()
	g.SetScopeResolver(webFetchStub{allow: allow, enforced: true})
	blocked, msg, _ := g.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"http://192.168.225.28:8080/x"}`))
	if blocked {
		t.Fatalf("approved WebFetch target must pass: %s", msg)
	}
	blocked, msg, _ = g.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"http://192.168.225.28:8443/admin"}`))
	if !blocked || !strings.Contains(msg, "端口") {
		t.Fatalf("same-host unapproved port must be denied, got %v %v", blocked, msg)
	}
	blocked, msg, _ = g.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"http://203.0.113.9/x"}`))
	if !blocked || !strings.Contains(msg, "WebFetch") {
		t.Fatalf("non-allowlisted WebFetch target must be denied, got %v %v", blocked, msg)
	}
	// resolver error -> fail closed
	g2 := New()
	g2.SetScopeResolver(webFetchStub{allow: allow, enforced: true, err: context.DeadlineExceeded})
	if blocked, _, _ := g2.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"http://192.168.225.28:8080/x"}`)); !blocked {
		t.Fatal("resolver error must fail closed")
	}
	// gate=false -> skip allowlist (普通任务保持原行为)
	g3 := New()
	g3.SetScopeResolver(webFetchStub{allow: allow, enforced: false})
	if blocked, msg, _ := g3.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"http://127.0.0.1:8080/x"}`)); blocked {
		t.Fatalf("gate=false must skip WebFetch allowlist enforcement: %s", msg)
	}
}

// 公网情报通道优先放行 WebFetch，即使目标不在 allowlist 内，并记录审计回调。
func TestWebFetchPublicResearchChannel(t *testing.T) {
	g := New()
	g.SetScopeResolver(webFetchStub{allow: ScopeAllowlist{Hosts: []string{"10.0.0.1"}}, enforced: true})
	recorded := ""
	g.SetWebResearchGate(func(context.Context) bool { return true })
	g.SetWebResearchHook(func(_ context.Context, _ int64, host string) { recorded = host })
	if blocked, msg, _ := g.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"https://example.com/detail"}`)); blocked {
		t.Fatalf("public WebFetch research channel should pass: %s", msg)
	}
	if recorded != "example.com" {
		t.Fatalf("web research hook not recorded: %q", recorded)
	}
	g.SetWebResearchGate(func(context.Context) bool { return false })
	if blocked, _, _ := g.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"https://example.com/detail"}`)); !blocked {
		t.Fatal("WebFetch outside allowlist without research channel must be denied")
	}
}
