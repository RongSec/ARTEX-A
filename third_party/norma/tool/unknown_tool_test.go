package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestExecuteExtraToolUnknownListsAvailable(t *testing.T) {
	reg := NewRegistry(
		Build(Spec{Name: "alpha", Run: func(context.Context, json.RawMessage, *ToolContext) (Result, error) { return Text("a"), nil }}),
		Build(Spec{Name: "beta", Run: func(context.Context, json.RawMessage, *ToolContext) (Result, error) { return Text("b"), nil }}),
	)
	tool := NewExecuteExtraTool(reg, nil)
	res, err := tool.Call(context.Background(), json.RawMessage(`{"tool_name":"list_facts"}`), &ToolContext{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	got := res.Flatten()
	if !res.IsError || !strings.Contains(got, `unknown tool "list_facts"`) && !strings.Contains(got, "unknown tool list_facts") {
		t.Fatalf("unexpected error result: %q isError=%v", got, res.IsError)
	}
	if !strings.Contains(got, "available tools:") || !strings.Contains(got, "alpha") || !strings.Contains(got, "beta") {
		t.Fatalf("unknown-tool error should list available tools: %q", got)
	}
}
