package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

func TestMCPBreakerRequestDefaultsAndOverrides(t *testing.T) {
	var m db.MCPServer
	if err := json.Unmarshal([]byte(`{"name":"x","transport":"http","url":"http://example"}`), &m); err != nil {
		t.Fatal(err)
	}
	if !m.BreakerEnabled || m.BreakerThreshold != 2 || m.BreakerCooldownSeconds != 300 {
		t.Fatalf("defaults not applied: %+v", m)
	}
	var off db.MCPServer
	if err := json.Unmarshal([]byte(`{"name":"x","transport":"http","breaker_enabled":false,"breaker_threshold":5,"breaker_cooldown_seconds":60}`), &off); err != nil {
		t.Fatal(err)
	}
	if off.BreakerEnabled || off.BreakerThreshold != 5 || off.BreakerCooldownSeconds != 60 {
		t.Fatalf("explicit values not respected: %+v", off)
	}
}

func TestMCPViewJSONIncludesBreakerStatus(t *testing.T) {
	mcphttp.ConfigureBreaker("view-json-test", mcphttp.BreakerConfig{Enabled: true, Threshold: 3, CooldownSeconds: 120})
	m := &db.MCPServer{
		ID: 7, Name: "view-json-test", Transport: "http", URL: "http://example",
		Enabled: true, BreakerEnabled: true, BreakerThreshold: 3, BreakerCooldownSeconds: 120,
	}
	view := mcpServerView{MCPServer: m, Breaker: mcphttp.BreakerStatusFor(m.Name)}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["name"] != "view-json-test" || got["breaker_threshold"].(float64) != 3 {
		t.Fatalf("server fields missing: %s", raw)
	}
	br, ok := got["breaker"].(map[string]any)
	if !ok || br["state"] != "closed" || br["threshold"].(float64) != 3 || br["cooldown_seconds"].(float64) != 120 {
		t.Fatalf("breaker status missing: %s", raw)
	}
}

func TestNormalizeMCPBreaker(t *testing.T) {
	m := &db.MCPServer{Name: "n"}
	if err := normalizeMCPBreaker(m); err != nil || m.BreakerThreshold != 2 || m.BreakerCooldownSeconds != 300 {
		t.Fatalf("normalize defaults: %+v err=%v", m, err)
	}
	m = &db.MCPServer{BreakerThreshold: 101, BreakerCooldownSeconds: 300}
	if err := normalizeMCPBreaker(m); err == nil {
		t.Fatal("threshold > 100 should fail")
	}
	m = &db.MCPServer{BreakerThreshold: 2, BreakerCooldownSeconds: 86401}
	if err := normalizeMCPBreaker(m); err == nil {
		t.Fatal("cooldown > 86400 should fail")
	}
}
