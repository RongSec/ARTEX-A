package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeMCPClient struct {
	tools  []actool.CoreTool
	closed int32
}

func (f *fakeMCPClient) Tools(context.Context) ([]actool.CoreTool, error) {
	return f.tools, nil
}

func (f *fakeMCPClient) Close() error {
	atomic.AddInt32(&f.closed, 1)
	return nil
}

func TestLazyMCPConnectsOnlyOnFirstCall(t *testing.T) {
	const fullName = "mcp__demo__echo"
	schema := json.RawMessage(`{"type":"object","properties":{"msg":{"type":"string"}},"required":["msg"]}`)
	liveTool := actool.Build(actool.Spec{
		Name:        fullName,
		Description: "echo live",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"msg": map[string]any{"type": "string"},
			},
			"required": []any{"msg"},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("echo:" + string(in)), nil
		},
	})
	fake := &fakeMCPClient{tools: []actool.CoreTool{liveTool}}
	var connects int32

	ls := newLazyMCPServer(&db.MCPServer{ID: 7, Name: "demo", Transport: "stdio", Enabled: true})
	ls.connector = func(context.Context, *db.MCPServer) (mcpClient, error) {
		atomic.AddInt32(&connects, 1)
		return fake, nil
	}

	wrappers := ls.wrappers([]db.MCPTool{{Name: fullName, Description: "echo cached", Schema: schema}})
	if len(wrappers) != 1 {
		t.Fatalf("want 1 wrapper, got %d", len(wrappers))
	}
	if atomic.LoadInt32(&connects) != 0 {
		t.Fatal("server must not start during wrapper assembly")
	}
	if wrappers[0].Name() != fullName || wrappers[0].Description() != "echo cached" {
		t.Fatalf("unexpected cached metadata: name=%q desc=%q", wrappers[0].Name(), wrappers[0].Description())
	}
	if got, _ := json.Marshal(wrappers[0].InputSchema()); !strings.Contains(string(got), `"msg"`) {
		t.Fatalf("cached schema not preserved: %s", got)
	}

	// The model-visible discovery flow stays identical: SearchExtraTools reads the
	// cached schema without starting the server; ExecuteExtraTool starts it once.
	reg := actool.NewRegistry(wrappers[0])
	search := actool.NewSearchExtraTools(reg, []string{fullName})
	exec := actool.NewExecuteExtraTool(reg, actool.NewUnlockSet(fullName))

	r, err := search.Call(context.Background(), json.RawMessage(`{"query":"select:`+fullName+`"}`), nil)
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), `"msg"`) {
		t.Fatalf("search failed: err=%v res=%+v", err, r)
	}
	if atomic.LoadInt32(&connects) != 0 {
		t.Fatal("SearchExtraTools must not start the MCP server")
	}

	r, err = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"`+fullName+`","params":{"msg":"hi"}}`), nil)
	if err != nil || r.IsError || r.Flatten() != `echo:{"msg":"hi"}` {
		t.Fatalf("first execute failed: err=%v res=%+v", err, r)
	}
	if got := atomic.LoadInt32(&connects); got != 1 {
		t.Fatalf("first call should connect once, got %d", got)
	}

	r, err = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"`+fullName+`","params":{"msg":"again"}}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("second execute failed: err=%v res=%+v", err, r)
	}
	if got := atomic.LoadInt32(&connects); got != 1 {
		t.Fatalf("second call must reuse connection, got %d connects", got)
	}

	if err := ls.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := atomic.LoadInt32(&fake.closed); got != 1 {
		t.Fatalf("close should close live client once, got %d", got)
	}
}

func TestLazyMCPUnusedServerStartsNothing(t *testing.T) {
	var connects int32
	ls := newLazyMCPServer(&db.MCPServer{ID: 8, Name: "unused", Transport: "stdio", Enabled: true})
	ls.connector = func(context.Context, *db.MCPServer) (mcpClient, error) {
		atomic.AddInt32(&connects, 1)
		return &fakeMCPClient{}, nil
	}
	_ = ls.wrappers([]db.MCPTool{{
		Name:        "mcp__unused__noop",
		Description: "noop",
		Schema:      json.RawMessage(`{"type":"object"}`),
	}})
	if err := ls.Close(); err != nil {
		t.Fatalf("close unused: %v", err)
	}
	if atomic.LoadInt32(&connects) != 0 {
		t.Fatalf("unused lazy server should never connect, got %d", connects)
	}
}

func TestCachedMCPSpecsComplete(t *testing.T) {
	if cachedMCPSpecsComplete(nil) {
		t.Fatal("empty cache must be incomplete")
	}
	if cachedMCPSpecsComplete([]db.MCPTool{{Name: "mcp__s__a"}}) {
		t.Fatal("row without schema must be incomplete")
	}
	if !cachedMCPSpecsComplete([]db.MCPTool{{Name: "mcp__s__a", Schema: json.RawMessage(`{"type":"object"}`)}}) {
		t.Fatal("row with object schema must be complete")
	}
}
