package server

// 内置规则只读接口：范围硬边界移除后目录可为空，但接口形态与字段契约保持稳定。

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestInterceptBuiltinRulesEndpoint(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest("GET", "/api/intercept/builtin-rules", nil)
	rec := httptest.NewRecorder()
	s.interceptBuiltinRules(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Rules []guard.BuiltinRule `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	for _, r := range resp.Rules {
		if r.Key == "" || r.Name == "" || r.Description == "" || r.Action != "deny" {
			t.Fatalf("规则字段不完整: %+v", r)
		}
	}
}
