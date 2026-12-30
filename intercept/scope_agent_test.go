package intercept

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestParseScopeAuditOutcomeEvidenceChain(t *testing.T) {
	text := "```json\n" + `{"decision":"deny","reason":"材料与候选无关","evidence":[{"ref":"记录#42","quote":"该命令只访问了内部测试站"},{"ref":"","quote":""}],"chain":[{"step":"查活动记录","find":"候选来自一条提示注入链接","ref":"记录#42"}]}` + "\n```"
	out, err := ParseScopeAuditOutcome(text)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Decision != "reject" || out.Reason != "材料与候选无关" {
		t.Fatalf("unexpected decision/reason: %+v", out)
	}
	if len(out.Evidence) != 1 || out.Evidence[0].Ref != "记录#42" || !strings.Contains(out.Evidence[0].Quote, "内部测试站") {
		t.Fatalf("evidence not parsed/filtered: %+v", out.Evidence)
	}
	if len(out.Chain) != 1 || out.Chain[0].Ref != "记录#42" {
		t.Fatalf("chain not parsed: %+v", out.Chain)
	}
}

func TestScopeAuditToolSchemasCoverEvidenceTools(t *testing.T) {
	schemas := ScopeAuditToolSchemas()
	got := map[string]string{}
	for _, s := range schemas {
		got[s.Name] = s.Description
	}
	for _, name := range []string{"read_file", "read_transcript", "read_artifact", "read_intent", "search_activity"} {
		if _, ok := got[name]; !ok {
			t.Fatalf("missing tool schema %q", name)
		}
	}
	if !strings.Contains(got["read_artifact"], "artifact_id") {
		t.Fatalf("read_artifact description should mention artifact_id, got %q", got["read_artifact"])
	}
}

type scopeAuditScriptProvider struct {
	turn  int
	reqs  []llm.CompletionRequest
}

func (p *scopeAuditScriptProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.reqs = append(p.reqs, req)
		p.turn++
		if p.turn == 1 {
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "call_1", ToolName: "read_artifact"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"task_id":"7","artifact_id":"12"}`}, nil)
			return
		}
		text := `{"decision":"approve_exact","reason":"材料中明确记录该候选属于测试目标","evidence":[{"ref":"材料#12","quote":"候选主机 192.168.225.28"}],"chain":[{"step":"读取材料","find":"材料配置写明候选属于本次测试环境","ref":"材料#12"}]}`
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil)
	}
}

func (p *scopeAuditScriptProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

type scopeAuditFakeExecutor struct {
	calls []string
}

func (e *scopeAuditFakeExecutor) Execute(ctx context.Context, name string, input json.RawMessage) (string, error) {
	e.calls = append(e.calls, name+" "+string(input))
	return "[材料 #12] 候选主机 192.168.225.28 属于本次测试环境", nil
}

func TestAgenticScopeAuditorUsesEvidenceToolThenDecides(t *testing.T) {
	prov := &scopeAuditScriptProvider{}
	exec := &scopeAuditFakeExecutor{}
	a := &AgenticScopeAuditor{Provider: prov, Executor: exec, MaxRounds: 4}
	out, hist, err := a.Run(context.Background(), "sys", `{"candidate":"192.168.225.28:8807"}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Decision != "approve_exact" || out.Rounds != 2 {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if len(exec.calls) != 1 || !strings.HasPrefix(exec.calls[0], "read_artifact ") {
		t.Fatalf("expected one read_artifact call, got %v", exec.calls)
	}
	if len(out.ToolsUsed) != 1 || out.ToolsUsed[0] != "read_artifact" {
		t.Fatalf("tools_used = %v", out.ToolsUsed)
	}
	if len(out.Evidence) != 1 || out.Evidence[0].Ref != "材料#12" {
		t.Fatalf("evidence = %+v", out.Evidence)
	}
	if len(prov.reqs) != 2 || len(prov.reqs[0].Tools) == 0 {
		t.Fatalf("first round should expose evidence tools, reqs=%d", len(prov.reqs))
	}
	if len(prov.reqs[1].Tools) == 0 {
		t.Fatalf("second round (not final) should still expose evidence tools")
	}
	if len(hist) == 0 {
		t.Fatalf("history missing")
	}
}
