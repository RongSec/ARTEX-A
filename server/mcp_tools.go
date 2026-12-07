package server

// mcp_tools.go —— 把 MCP 工具按 **agent 可见性**注入 worker 工具集。
//
// 平台本来就有原生可见性机制（agent_visibility 表 + AgentVisible(id,"mcp")），
// assembly.go 已在对话型 agent 上用它装配。任务型 worker 走 agentsForTask →
// agent.NewWorker（硬编码），没经过 assembly，所以 MCP 工具在库里有、UI 看得到，
// worker 却拿不到。这里不另造开关，只复用同一张可见性表。

import (
	"context"
	"log"

	actool "github.com/Autumn-27/norma/tool"
)

type mcpToolCacheEntry struct {
	clients []mcpClient
	tools   []actool.CoreTool
}

// mcpToolsForAgent 返回某 agent（按 key）可见的 MCP 工具，复用原生可见性表。
func (s *Server) mcpToolsForAgent(ctx context.Context, agentKey string) []actool.CoreTool {
	s.mcpReg.mu.RLock()
	if e, ok := s.mcpReg.byAgent[agentKey]; ok {
		out := make([]actool.CoreTool, len(e.tools))
		copy(out, e.tools)
		s.mcpReg.mu.RUnlock()
		return out
	}
	s.mcpReg.mu.RUnlock()

	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return nil
	}
	mcpIDs, err := s.m.pg.AgentVisible(a.ID, "mcp")
	if err != nil || len(mcpIDs) == 0 {
		return nil
	}
	want := make(map[int64]bool, len(mcpIDs))
	for _, id := range mcpIDs {
		want[id] = true
	}
	all, _ := s.m.pg.ListMCP()
	var clients []mcpClient
	var tools []actool.CoreTool
	for _, m := range all {
		if !m.Enabled || !want[m.ID] {
			continue
		}
		cl, err := connectMCP(ctx, m)
		if err != nil {
			log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
			continue
		}
		ts, err := cl.Tools(ctx)
		if err != nil {
			log.Printf("[mcp] %s tools/list 失败: %v", m.Name, err)
			_ = cl.Close()
			continue
		}
		clients = append(clients, cl)
		tools = append(tools, ts...)
		log.Printf("[mcp] %s → agent %s 注入 %d 个工具", m.Name, agentKey, len(ts))
	}
	s.mcpReg.mu.Lock()
	s.mcpReg.byAgent[agentKey] = &mcpToolCacheEntry{clients: clients, tools: tools}
	s.mcpReg.mu.Unlock()
	return tools
}

// resetMCPToolCache 在可见性/MCP 列表变化后清缓存。
func (s *Server) resetMCPToolCache() {
	s.mcpReg.mu.Lock()
	for _, e := range s.mcpReg.byAgent {
		for _, cl := range e.clients {
			_ = cl.Close()
		}
	}
	s.mcpReg.byAgent = map[string]*mcpToolCacheEntry{}
	s.mcpReg.mu.Unlock()
}
