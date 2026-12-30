package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/mcp"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// lazyMCPServer exposes cached MCP tool metadata to one agent run and starts the
// underlying MCP server only on the first actual tool call. Before this, every
// ToolAugment call eagerly spawned every visible MCP process just to run
// tools/list, even when the agent never used that server.
type lazyMCPServer struct {
	m              *db.MCPServer
	connector      func(context.Context, *db.MCPServer) (mcpClient, error)
	connectTimeout time.Duration

	mu     sync.Mutex
	cl     mcpClient
	live   map[string]actool.CoreTool
	closed bool
}

func newLazyMCPServer(m *db.MCPServer) *lazyMCPServer {
	return &lazyMCPServer{
		m:              m,
		connector:      connectMCP,
		connectTimeout: 90 * time.Second,
		live:           map[string]actool.CoreTool{},
	}
}

// Close terminates the server only if it was actually started during this run.
// Runs that never invoked one of its tools have no process to clean up.
func (ls *lazyMCPServer) Close() error {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.closed {
		return nil
	}
	ls.closed = true
	if ls.cl == nil {
		return nil
	}
	err := ls.cl.Close()
	ls.cl = nil
	ls.live = map[string]actool.CoreTool{}
	return err
}

func (ls *lazyMCPServer) ensure(ctx context.Context, fullName string) (actool.CoreTool, error) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.closed {
		return nil, fmt.Errorf("MCP 服务 %s 已关闭", ls.m.Name)
	}
	if ls.cl == nil {
		cctx := ctx
		var cancel context.CancelFunc
		if ls.connectTimeout > 0 {
			cctx, cancel = context.WithTimeout(ctx, ls.connectTimeout)
			defer cancel()
		}
		cl, err := ls.connector(cctx, ls.m)
		if err != nil {
			return nil, fmt.Errorf("MCP 服务 %s 启动失败: %w", ls.m.Name, err)
		}
		ts, err := cl.Tools(cctx)
		if err != nil {
			_ = cl.Close()
			return nil, fmt.Errorf("MCP 服务 %s tools/list 失败: %w", ls.m.Name, err)
		}
		live := make(map[string]actool.CoreTool, len(ts))
		for _, t := range ts {
			live[t.Name()] = t
		}
		ls.cl = cl
		ls.live = live
		log.Printf("[mcp] lazy connect %s on first tool use (%d tools)", ls.m.Name, len(ts))
	}
	t, ok := ls.live[fullName]
	if !ok {
		return nil, fmt.Errorf("MCP 服务 %s 当前没有工具 %s（缓存可能过期，请刷新 MCP 工具缓存）", ls.m.Name, fullName)
	}
	return t, nil
}

// wrappers converts cached mcp_tools_cache rows into proxy CoreTools. The model
// sees exactly the same names/descriptions/schemas as before; only the server
// startup is deferred until Run is invoked.
func (ls *lazyMCPServer) wrappers(tools []db.MCPTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	prefix := "mcp__" + ls.m.Name + "__"
	for _, ct := range tools {
		ct := ct
		fullName := ct.Name
		if !strings.HasPrefix(fullName, prefix) {
			fullName = mcp.ToolName(ls.m.Name, ct.Name)
		}
		schema := map[string]any{}
		if len(ct.Schema) > 0 {
			_ = json.Unmarshal(ct.Schema, &schema)
		}
		if len(schema) == 0 {
			schema = map[string]any{"type": "object"}
		}
		out = append(out, actool.Build(actool.Spec{
			Name:        fullName,
			Description: ct.Description,
			Schema:      schema,
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.AskUser("call MCP tool " + fullName + "?")
			},
			Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				t, err := ls.ensure(ctx, fullName)
				if err != nil {
					return actool.Errorf("Error: " + err.Error()), nil
				}
				return t.Call(ctx, in, tc)
			},
		}))
	}
	return out
}

// cachedMCPSpecsComplete reports whether every cached row has a usable JSON object
// schema. Partial/old caches fall back to eager discovery for that server.
func cachedMCPSpecsComplete(tools []db.MCPTool) bool {
	if len(tools) == 0 {
		return false
	}
	for _, t := range tools {
		if len(t.Schema) == 0 {
			return false
		}
		var schema map[string]any
		if err := json.Unmarshal(t.Schema, &schema); err != nil || schema == nil {
			return false
		}
	}
	return true
}
