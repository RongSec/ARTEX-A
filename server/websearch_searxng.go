package server

// 自建 SearXNG 作为 web_search 的第五个来源（ddgs / brave-free / tavily /
// deepseek / searxng）。
//
// 为什么不另起一个 searxng_search 工具：用户要的是「在系统→设置→网络搜索
// 的来源下拉里多一个选项」，工具名、每-Agent 开关、测试按钮都沿用原有的
// web_search。norma 的 NewWebSearch 不认识 searxng，因此：
//   - webSearchFor() 在 backend=searxng 时禁用 norma 的 web_search；
//   - hostTools() 在 backend=searxng 时注入本文件的 web_search；
//   - wireAgentAugment() 再按 agents.web_search 开关做 per-agent 过滤。
//
// 这样设置页只多一个选项，工具仍是 web_search，行为与其它来源一致。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type searxngResult struct {
	Title         string `json:"title"`
	URL           string `json:"url"`
	Content       string `json:"content"`
	Engine        string `json:"engine"`
	PublishedDate string `json:"publishedDate"`
}

type searxngResponse struct {
	Results             []searxngResult `json:"results"`
	UnresponsiveEngines [][]string      `json:"unresponsive_engines"`
}

// settingSearxngURL 是 SearXNG 实例地址（设置 → 网络搜索 → 来源选 SearXNG 后可改）。
const settingSearxngURL = "searxng_url"

// defaultSearxngURL 是本机默认值：宿主用 host 网络部署时，SearXNG 常监听
// 127.0.0.1:18080；改成远程实例只改设置里这一项。
const defaultSearxngURL = "http://127.0.0.1:18080"

// searxngBaseURL 读设置里的 SearXNG 地址；默认本机 18080（host 网络部署）。
func (s *Server) searxngBaseURL() string {
	base := strings.TrimSpace(settingString(s.m.pg, settingSearxngURL))
	if base == "" {
		base = defaultSearxngURL
	}
	return strings.TrimRight(base, "/")
}

// searxngQuery 调 SearXNG JSON API。limit 最大 20；只连本机，不走环境代理
// （SearXNG 自己配置了上游出口代理）。
func (s *Server) searxngQuery(ctx context.Context, query string, limit int) ([]searxngResult, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("query 不能为空")
	}
	if limit <= 0 || limit > 20 {
		limit = 5
	}
	base := s.searxngBaseURL()
	u := base + "/search?" + url.Values{
		"q": {query}, "format": {"json"}, "language": {"zh-CN"}, "safesearch": {"0"},
	}.Encode()
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("构造搜索请求失败: %w", err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("SearXNG 请求失败（%s）: %w", base, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SearXNG 返回 HTTP %d: %s", resp.StatusCode, clipText(string(body), 200))
	}
	var sr searxngResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, fmt.Errorf("SearXNG 返回不是 JSON: %w", err)
	}
	out := sr.Results
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// searxngProbe 给设置页「测试搜索」用：与真实工具同一条链路。
func (s *Server) searxngProbe(ctx context.Context, query string, limit int) ([]searxngResult, error) {
	return s.searxngQuery(ctx, query, limit)
}

// toolWebSearchSearxng 构造与 norma web_search 同名的工具：参数、返回形态、
// 默认条数、**只读/并发/人工确认**四项语义全部对齐，模型与权限层都不需要
// 区分来源。
//
// 注意这里不能偷懒用 wrTool：它的 Permissions 恒 Allowed 且不声明 ReadOnly/
// Concurrent。换成本文件后 web_search 会从「每次搜索要人确认」变成静默执行、
// 从「可并发」变成串行——那是换了来源却换了安全语义，比多一个工具更难查。
func (s *Server) toolWebSearchSearxng() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "web_search",
		// 与 norma 同一句文案：能力没变，只是背后换成了自建 SearXNG。
		Description: "Search the web and return a ranked list of results (title, URL, description) — metadata only, up to 5 by default. Use WebFetch to read the full content of a specific URL. This makes an external network request.",
		Schema: objSchema(map[string]any{
			"query": strParam("The search query."),
			"limit": map[string]any{
				"type": "integer", "description": "Maximum number of results (1-20). Default 5.",
				"minimum": 1, "maximum": 20,
			},
		}, "query"),
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var in struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(input, &in)
			return permission.AskUser("web search: " + in.Query)
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			if a.Limit <= 0 || a.Limit > 20 {
				a.Limit = 5
			}
			results, err := s.searxngQuery(ctx, a.Query, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(results) == 0 {
				return actool.Text("No results (upstream engines may be rate-limited; try another query)"), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Search results for %q (%d):\n", a.Query, len(results))
			for i, r := range results {
				fmt.Fprintf(&b, "\n%d. %s\n   %s\n", i+1, clipText(r.Title, 160), r.URL)
				if c := clipText(r.Content, 320); c != "" {
					fmt.Fprintf(&b, "   %s\n", c)
				}
				if r.Engine != "" {
					fmt.Fprintf(&b, "   [%s]\n", r.Engine)
				}
			}
			return actool.Text(b.String()), nil
		},
	})
}
