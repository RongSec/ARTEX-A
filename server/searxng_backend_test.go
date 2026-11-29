package server

// 守住「SearXNG 是 norma 原生后端」这件事：third_party/norma 里打了补丁，
// 一旦有人把 replace 去掉、或升级 norma 时冲掉补丁，这里会立刻红。

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestSearxngIsNormaBackend(t *testing.T) {
	ws, err := actool.NewWebSearch(actool.WebSearchConfig{
		Backend: "searxng", SearxngURL: "http://127.0.0.1:18080",
	})
	if err != nil {
		t.Fatalf("norma 不认识 searxng 后端（third_party 补丁丢了？replace 失效？）: %v", err)
	}
	if got := ws.Name(); got != "web_search" {
		t.Fatalf("工具名应为 web_search（与其它后端一致），得到 %q", got)
	}
	// 缺地址必须构造失败：静默降级成别的后端会让「设置里选了 SearXNG，
	// 实际在查 DuckDuckGo」，这比报错难查得多。
	if _, err := actool.NewWebSearch(actool.WebSearchConfig{Backend: "searxng"}); err == nil {
		t.Fatal("SearxngURL 为空时必须报错，不能静默换后端")
	}
}
