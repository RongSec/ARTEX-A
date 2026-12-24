package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

type webSearchScopeStub struct {
	allow guard.ScopeAllowlist
}

func (s webSearchScopeStub) ForeignHosts(context.Context, int64) ([]string, error) { return nil, nil }
func (s webSearchScopeStub) OwnHosts(context.Context, int64) ([]string, error)     { return nil, nil }
func (s webSearchScopeStub) AllowedScope(context.Context, int64) (guard.ScopeAllowlist, error) {
	return s.allow, nil
}
func (s webSearchScopeStub) ScopeEnforced(context.Context, int64) (bool, error) { return true, nil }

// 实验（r15 复核）：在蜜罐任务范围 allowlist 只允许目标 10.0.0.1 时：
//  1. web_search 工具调用经 guard 允许（查询词不含 host），并在宿主进程直接请求
//     搜索后端（这里用 127.0.0.1 mock SearXNG，不在 allowlist 内）成功返回结果；
//  2. WebFetch 访问同一个未授权 127.0.0.1 被 guard 的 allowlist 拦下。
//
// 结论：web_search 属于宿主侧工具，不受 bwrap netns/egress 代理约束；其搜索后端
// 是"豁免"的固定外联通道，但搜索结果里的 URL 再用 WebFetch/curl 访问仍会被范围校验。
func TestWebSearchHostSideExemptFromEgressAllowlist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"results":[{"title":"CVE-2024-0001 detail","url":"%s/detail","content":"proof"}]}`, "https://example.com")
	}))
	defer srv.Close()

	g := guard.New()
	g.SetScopeResolver(webSearchScopeStub{allow: guard.ScopeAllowlist{
		Hosts:     []string{"10.0.0.1"},
		HostPorts: map[string][]int{"10.0.0.1": {80, 443}},
	}})
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", nil)

	// 1) web_search 工具调用在 guard 层放行（输入里没有 URL/host）。
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, "web_search", json.RawMessage(`{"query":"CVE-2024-0001 exploit"}`))
	if blocked {
		t.Fatalf("web_search should not be blocked by host allowlist: %s", msg)
	}

	// 2) 宿主侧直接调用 web_search 后端（SearXNG 在 127.0.0.1，不在任务 allowlist 内），仍返回结果。
	tool, err := actool.NewWebSearch(actool.WebSearchConfig{Backend: "searxng", SearxngURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(ctx, json.RawMessage(`{"query":"CVE-2024-0001 exploit"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "CVE-2024-0001 detail") {
		t.Fatalf("web_search did not return results through host-side backend: %s", res.Flatten())
	}

	// 3) 同样的 127.0.0.1 地址通过 WebFetch（URL 出现在工具入参）会被 guard 拦下。
	blocked, msg, _ = g.Hooks().PreToolUse(ctx, "WebFetch", json.RawMessage(`{"url":"`+srv.URL+`/detail"}`))
	if !blocked || !strings.Contains(msg, "WebFetch") {
		t.Fatalf("WebFetch to non-allowlisted host should be blocked, blocked=%v msg=%s", blocked, msg)
	}
}
