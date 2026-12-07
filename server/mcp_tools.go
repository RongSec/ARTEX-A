package server

// mcp_tools.go —— 把已启用的 MCP 工具真正注入 worker 的工具集（2026-12-07）。
//
// 此前 MCP 只做了「发现 + 缓存到 mcp_tools_cache 供 UI 展示」，工具本身从未进入
// agent 的工具列表，worker 只能看到它不存在（任务 52 的 fact #519 明确写了
// 「本会话工具清单里没有 mcp__artex-demo-mcp__http_post」）。
// 这里在启动时把每个启用 MCP 连上、收集 actool，并注入到 worker 的 extraTools。

import (
	"context"
	"log"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

type mcpToolRegistry struct {
	mu      sync.RWMutex
	clients []mcpClient
	tools   []actool.CoreTool
}

// loadMCPTools 连接所有启用的 MCP 并收集它们的工具。失败只记日志（不影响启动）。
func (s *Server) loadMCPTools(ctx context.Context) {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] 加载工具失败: %v", err)
		return
	}
	var clients []mcpClient
	var tools []actool.CoreTool
	for _, m := range servers {
		if !m.Enabled {
			continue
		}
		cl, err := connectMCP(ctx, m)
		if err != nil {
			log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
			continue
		}
		ts, err := cl.Tools(ctx)
		if err != nil {
			log.Printf("[mcp] %s 取工具失败: %v", m.Name, err)
			_ = cl.Close()
			continue
		}
		clients = append(clients, cl)
		tools = append(tools, ts...)
		log.Printf("[mcp] %s 已注入 %d 个工具到 worker 工具集", m.Name, len(ts))
	}
	s.mcpReg.mu.Lock()
	for _, cl := range s.mcpReg.clients {
		_ = cl.Close()
	}
	s.mcpReg.clients = clients
	s.mcpReg.tools = tools
	s.mcpReg.mu.Unlock()
}

// mcpTools 返回当前可用的 MCP 工具（副本，供 worker 创建时传入）。
func (s *Server) mcpTools() []actool.CoreTool {
	s.mcpReg.mu.RLock()
	defer s.mcpReg.mu.RUnlock()
	out := make([]actool.CoreTool, len(s.mcpReg.tools))
	copy(out, s.mcpReg.tools)
	return out
}

// reloadMCPTools 在 MCP 增删改（通过任何入口）后重新加载，保证策略即时生效。
func (s *Server) reloadMCPTools() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*1e9)
	defer cancel()
	s.loadMCPTools(ctx)
}
