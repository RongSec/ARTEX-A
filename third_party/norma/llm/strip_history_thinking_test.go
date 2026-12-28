package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// StripHistoryThinking 只影响 anthropic 格式的请求体：即使 thinking 开启，也剥掉历史
// thinking 块；当前轮的 thinking 参数照常发送。
func TestAnthropicStripHistoryThinking(t *testing.T) {
	stub := sse(`data: {"type":"message_stop"}`, ``)
	req := CompletionRequest{
		Messages: []Message{
			UserText("hi"),
			{Role: RoleAssistant, Content: []ContentBlock{
				{Type: BlockThinking, Thinking: "OLD_THOUGHT", Signature: "sig"},
				TextBlock("answer"),
			}},
		},
	}
	raw, m := captureReq(t, Config{Format: FormatAnthropic, ThinkingType: "enabled", StripHistoryThinking: true}, req, stub)
	if thinkingType(m) != "enabled" {
		t.Fatalf("current turn should still request thinking, got %q", thinkingType(m))
	}
	if strings.Contains(raw, "OLD_THOUGHT") || strings.Contains(raw, "sig") {
		t.Fatalf("historical thinking block must be stripped, body=%s", raw)
	}
	if !strings.Contains(raw, "answer") {
		t.Fatal("sibling text block should survive")
	}
}

func TestAnthropicStripHistoryThinkingDefaultKeeps(t *testing.T) {
	stub := sse(`data: {"type":"message_stop"}`, ``)
	req := CompletionRequest{
		Messages: []Message{
			{Role: RoleAssistant, Content: []ContentBlock{
				{Type: BlockThinking, Thinking: "KEPT_THOUGHT"},
				TextBlock("a"),
			}},
		},
	}
	raw, _ := captureReq(t, Config{Format: FormatAnthropic, ThinkingType: "enabled"}, req, stub)
	if !strings.Contains(raw, "KEPT_THOUGHT") {
		t.Fatal("default false must keep historical thinking")
	}
}

// 纯 thinking 的旧 assistant 轮被剥空后该轮被丢弃，相邻同角色消息合并。
func TestAnthropicStripHistoryThinkingDropsEmptyTurn(t *testing.T) {
	stub := sse(`data: {"type":"message_stop"}`, ``)
	req := CompletionRequest{
		Messages: []Message{
			UserText("first"),
			{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "ONLY_THOUGHT"}}},
			UserText("second"),
		},
	}
	raw, m := captureReq(t, Config{Format: FormatAnthropic, StripHistoryThinking: true}, req, stub)
	if strings.Contains(raw, "ONLY_THOUGHT") {
		t.Fatalf("thinking-only turn should be dropped, body=%s", raw)
	}
	msgs, _ := m["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("adjacent user turns should merge after dropping empty assistant turn, got %d messages, body=%s", len(msgs), raw)
	}
	first, _ := msgs[0].(map[string]any)
	if first["role"] != "user" {
		t.Fatalf("expected merged user message, got %v", first["role"])
	}
}

// 过滤不能原地修改调用方传入的消息切片。
func TestFilterThinkingBlocksWithOptionsDoesNotMutateInput(t *testing.T) {
	msgs := []Message{
		{Role: RoleAssistant, Content: []ContentBlock{
			{Type: BlockThinking, Thinking: "T"},
			TextBlock("x"),
		}},
	}
	got := filterThinkingBlocksWithOptions(msgs, true, true)
	if len(got) != 1 || len(got[0].Content) != 1 || got[0].Content[0].Type != BlockText {
		t.Fatalf("unexpected filtered result: %+v", got)
	}
	if len(msgs[0].Content) != 2 || msgs[0].Content[0].Type != BlockThinking {
		t.Fatalf("input slice was mutated: %+v", msgs[0].Content)
	}
	// 原包装函数在 thinking 开启时保持旧行为（保留 thinking）。
	legacy := filterThinkingBlocks(msgs, true)
	if len(legacy[0].Content) != 2 {
		t.Fatalf("legacy wrapper should keep thinking when enabled: %+v", legacy)
	}
}

// 非 anthropic 格式（openai）不消费该开关：请求体仍正常生成。
func TestOpenAIStripHistoryThinkingNoEffect(t *testing.T) {
	stub := sse(`data: {"choices":[{"index":0,"delta":{"content":"ok"}}]}`, ``, `data: [DONE]`, ``)
	req := CompletionRequest{Messages: []Message{UserText("hi")}}
	raw, _ := captureReq(t, Config{Format: FormatOpenAI, StripHistoryThinking: true}, req, stub)
	if !strings.Contains(raw, "hi") {
		t.Fatalf("openai request should be intact, body=%s", raw)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
}