package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type pendingWebFetchStub struct {
	allow ScopeAllowlist
}

func (s pendingWebFetchStub) AllowedScope(context.Context, int64) (ScopeAllowlist, error) {
	return s.allow, nil
}
func (s pendingWebFetchStub) ScopeEnforced(context.Context, int64) (bool, error) { return true, nil }
func (s pendingWebFetchStub) PendingScopeForTarget(_ context.Context, _ int64, host string, port int) (int64, string, bool, error) {
	if host == "198.51.100.23" && port == 8899 {
		return 77, "198.51.100.0/24（全端口）", true, nil
	}
	return 0, "", false, nil
}

func TestWebFetchPendingScopeMessage(t *testing.T) {
	g := New()
	g.SetScopeResolver(pendingWebFetchStub{allow: ScopeAllowlist{HostPorts: map[string][]int{"192.168.225.28": {8802}}}})
	blocked, msg, _ := g.Hooks().PreToolUse(taskCtx("1"), "WebFetch",
		json.RawMessage(`{"url":"http://198.51.100.23:8899/down"}`))
	if !blocked {
		t.Fatal("WebFetch to pending-expansion target must be blocked")
	}
	for _, want := range []string{"范围扩张待审批 #77", "已记录事件，请勿重试", "198.51.100.0/24"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("msg %q missing %q", msg, want)
		}
	}
	// Unrelated target keeps the generic out-of-scope denial.
	blocked, msg, _ = g.Hooks().PreToolUse(taskCtx("1"), "WebFetch", json.RawMessage(`{"url":"http://203.0.113.9/x"}`))
	if !blocked || strings.Contains(msg, "待审批") {
		t.Fatalf("unrelated target should be generic deny, blocked=%v msg=%q", blocked, msg)
	}
}