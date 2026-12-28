package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestParseScopeAuditVerdict(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		decision string
		reason   string
		wantErr  bool
	}{
		{name: "approve", text: `{"decision":"approve","reason":"目标根域下的主机"}`, decision: "approve", reason: "目标根域下的主机"},
		{name: "exact fenced", text: "```json\n{\"decision\":\"approve_exact\",\"reason\":\"仅能证明该 IP\"}\n```", decision: "approve_exact", reason: "仅能证明该 IP"},
		{name: "deny alias", text: `{"decision":"deny","reason":"第三方公共 DNS"}`, decision: "reject", reason: "第三方公共 DNS"},
		{name: "ask alias", text: `{"decision":"ask","reason":"证据不足"}`, decision: "ask_human", reason: "证据不足"},
		{name: "empty reason", text: `{"decision":"reject","reason":""}`, decision: "reject", reason: "模型未提供理由"},
		{name: "invalid decision", text: `{"decision":"allow","reason":"x"}`, wantErr: true},
		{name: "invalid json", text: `not json`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, r, err := parseScopeAuditVerdict(tc.text)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got decision=%q reason=%q", d, r)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if d != tc.decision || r != tc.reason {
				t.Fatalf("got %q/%q want %q/%q", d, r, tc.decision, tc.reason)
			}
		})
	}
}

func TestScopeAuditPromptContract(t *testing.T) {
	def := intercept.EffectiveScopeAuditPrompt("")
	if !strings.Contains(def, "approve_exact") || !strings.Contains(def, "ask_human") {
		t.Fatalf("default prompt missing decision semantics")
	}
	if strings.Count(def, intercept.ScopeAuditOutputContract) != 1 {
		t.Fatalf("default prompt must include output contract exactly once")
	}
	custom := intercept.EffectiveScopeAuditPrompt("自定义审计规则")
	if strings.Contains(custom, "# 判定原则") {
		t.Fatalf("custom prompt should not silently re-include default body")
	}
	if !strings.Contains(custom, "自定义审计规则") || !strings.Contains(custom, intercept.ScopeAuditOutputContract) {
		t.Fatalf("custom prompt missing body or contract")
	}
	already := intercept.EffectiveScopeAuditPrompt("规则\n\n" + intercept.ScopeAuditOutputContract)
	if strings.Count(already, intercept.ScopeAuditOutputContract) != 1 {
		t.Fatalf("contract should not be duplicated")
	}
}