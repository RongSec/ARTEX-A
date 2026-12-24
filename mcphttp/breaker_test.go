package mcphttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newBreakerTestServer(t *testing.T, fail *atomic.Bool, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + jsonID(req.ID) + `,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			calls.Add(1)
			if fail.Load() {
				http.Error(w, "upstream down", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + jsonID(req.ID) + `,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + jsonID(req.ID) + `,"result":{}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClientBreakerOpensAfterConsecutiveTransportFailures(t *testing.T) {
	const name = "breaker-test-open"
	ConfigureBreaker(name, BreakerConfig{Enabled: true, Threshold: 2, CooldownSeconds: 300})

	var calls atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	srv := newBreakerTestServer(t, &fail, &calls)

	c, err := New(context.Background(), name, srv.URL, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	for i := 0; i < 2; i++ {
		if _, err := c.call(context.Background(), "tools/call", map[string]any{"name": "bash", "arguments": map[string]any{}}); err == nil {
			t.Fatalf("call %d: want failure", i+1)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("server calls=%d, want 2", got)
	}

	st := BreakerStatusFor(name)
	if st.State != "open" || st.Failures != 2 || st.Trips != 1 || st.RetryAfterSeconds <= 0 || st.LastError == "" {
		t.Fatalf("unexpected open status: %+v", st)
	}

	// 第三次调用必须被熔断快速拒绝，不得到达 HTTP 层。
	start := time.Now()
	_, err = c.call(context.Background(), "tools/call", map[string]any{"name": "bash", "arguments": map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "已熔断") {
		t.Fatalf("third call err=%v, want breaker open", err)
	}
	if time.Since(start) > 30*time.Millisecond {
		t.Fatalf("breaker rejection not fast: %v", time.Since(start))
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("breaker open still reached server: calls=%d", got)
	}

	// 冷却到期后进入半开状态并放行一个探测；成功则恢复。
	b := breakerFor(name)
	b.mu.Lock()
	b.openUntil = time.Now().Add(-time.Second)
	b.mu.Unlock()
	if st := BreakerStatusFor(name); st.State != "half_open" {
		t.Fatalf("state=%s, want half_open", st.State)
	}
	fail.Store(false)
	if _, err := c.call(context.Background(), "tools/call", map[string]any{"name": "bash", "arguments": map[string]any{}}); err != nil {
		t.Fatalf("half-open probe failed: %v", err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("server calls=%d, want 3", got)
	}
	st = BreakerStatusFor(name)
	if st.State != "closed" || st.Failures != 0 || st.Probing || st.Trips != 1 {
		t.Fatalf("unexpected status after success: %+v", st)
	}
}

func TestBreakerConfigCanBeDisabledAndReset(t *testing.T) {
	const name = "breaker-test-config"
	ConfigureBreaker(name, BreakerConfig{Enabled: true, Threshold: 1, CooldownSeconds: 60})

	var calls atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	srv := newBreakerTestServer(t, &fail, &calls)
	c, err := New(context.Background(), name, srv.URL, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if _, err := c.call(context.Background(), "tools/call", map[string]any{}); err == nil {
		t.Fatal("want failure")
	}
	if st := BreakerStatusFor(name); st.State != "open" {
		t.Fatalf("state=%s, want open", st.State)
	}

	// 修改冷却时间应重置运行态并应用新策略。
	ConfigureBreaker(name, BreakerConfig{Enabled: true, Threshold: 3, CooldownSeconds: 120})
	st := BreakerStatusFor(name)
	if st.State != "closed" || st.Threshold != 3 || st.CooldownSeconds != 120 || st.Failures != 0 {
		t.Fatalf("config not applied: %+v", st)
	}

	// 关闭熔断后即使上游失败也每次都真实调用，不快速失败。
	ConfigureBreaker(name, BreakerConfig{Enabled: false, Threshold: 1, CooldownSeconds: 60})
	for i := 0; i < 2; i++ {
		if _, err := c.call(context.Background(), "tools/call", map[string]any{}); err == nil {
			t.Fatal("want upstream failure")
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("server calls=%d, want 3 while disabled", got)
	}
	if st := BreakerStatusFor(name); st.State != "disabled" || st.Enabled {
		t.Fatalf("unexpected disabled status: %+v", st)
	}

	// 手动恢复接口（ResetBreaker）清空失败与熔断状态。
	ConfigureBreaker(name, BreakerConfig{Enabled: true, Threshold: 1, CooldownSeconds: 60})
	fail.Store(false)
	ResetBreaker(name)
	if st := BreakerStatusFor(name); st.State != "closed" || st.Failures != 0 || st.OpenUntil != nil {
		t.Fatalf("reset failed: %+v", st)
	}
	if _, err := c.call(context.Background(), "tools/call", map[string]any{}); err != nil {
		t.Fatalf("call after reset failed: %v", err)
	}
}

func jsonID(id int) string {
	b, _ := json.Marshal(id)
	return string(b)
}
