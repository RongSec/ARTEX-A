package db

import "testing"

func TestNormalizeInterfacePathDocsAndMalformed(t *testing.T) {
	rejected := []string{
		"/openapi.json", "/swagger.json", "/swagger-ui/index.html", "/v3/api-docs",
		"/api-docs", "/redoc", "/api/orders/{id", "/api/orders/id}", "/", "/static/app.js",
		"/api/%2e%2e/secret", "",
	}
	for _, raw := range rejected {
		if p, _, ok := NormalizeInterfacePath(raw); ok {
			t.Fatalf("expected reject %q, got %q", raw, p)
		}
	}
	cases := map[string]string{
		"/api/orders":            "/api/orders",
		"/api/orders/{id}":       "/api/orders/{id}",
		"/api/orders/123":        "/api/orders/{id}",
		"/api/orders/123/":       "/api/orders/{id}",
		"/api/orders/123?x=1&y":  "/api/orders/{id}",
		"/api/orders#frag":       "/api/orders",
		"https://host:19080/api/orders/7": "/api/orders/{id}",
	}
	for raw, want := range cases {
		got, _, ok := NormalizeInterfacePath(raw)
		if !ok || got != want {
			t.Fatalf("NormalizeInterfacePath(%q) = %q ok=%v, want %q", raw, got, ok, want)
		}
	}
	if _, params, ok := NormalizeInterfacePath("/api/orders?status=1&page=2"); !ok || len(params) != 2 {
		t.Fatalf("query params should be collected, got %v ok=%v", params, ok)
	}
}

func TestValidateTaskInterfaceRichUsageFields(t *testing.T) {
	rec, err := ValidateTaskInterface(TaskInterface{
		Host: "192.168.1.10:8080", Method: "POST", Path: "/api/orders/123",
		Purpose: "提交订单", Evidence: "OpenAPI 清单 + curl 实测",
		ParamDetails: []TaskInterfaceParam{
			{Name: "id", In: "path", Type: "integer", Required: true, Description: "订单 ID", Example: "123"},
			{Name: "remark", In: "body", Type: "string", Description: "订单备注", Example: "加急"},
			{Name: "bad", In: "weird"}, // 位置非法但没有其它有效信息 → 丢弃
		},
		RequestExample:  "curl -X POST http://192.168.1.10:8080/api/orders/123 -H 'Content-Type: application/json' -d '{\"remark\":\"加急\"}'",
		ResponseExample: "HTTP 200 {\"ok\":true,\"order_id\":123}",
		AuthDetail:      "Header: X-Auth-Token: <token>",
		UsageNotes:      "需要先登录；备注最长 200 字",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Path != "/api/orders/{id}" {
		t.Fatalf("path not normalized: %q", rec.Path)
	}
	if len(rec.ParamDetails) != 2 || rec.ParamDetails[0].Name != "id" || rec.ParamDetails[1].Name != "remark" {
		t.Fatalf("param details not normalized/sorted: %+v", rec.ParamDetails)
	}
	if len(rec.Params) != 2 || rec.Params[0] != "id" || rec.Params[1] != "remark" {
		t.Fatalf("param names should derive from details: %+v", rec.Params)
	}
	if rec.RequestExample == "" || rec.ResponseExample == "" || rec.AuthDetail == "" || rec.UsageNotes == "" {
		t.Fatalf("rich usage fields lost: %+v", rec)
	}
}
