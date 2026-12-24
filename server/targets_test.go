package server

import "testing"

// 建任务表单里的资产是「原样透传」：只归类形态，绝不改写值。
// 反例（修之前）：https://140.207.94.177/path → ip 140.207.94.177。
func TestClassifyTarget(t *testing.T) {
	cases := []struct {
		in       string
		wantKind string
		wantVal  string
	}{
		{"https://140.207.94.177", "service", "https://140.207.94.177"},
		{"https://140.207.94.177/api/platform", "service", "https://140.207.94.177/api/platform"},
		{"HTTP://Example.COM:8443/Portal", "service", "HTTP://Example.COM:8443/Portal"},
		{"140.207.94.177", "ip", "140.207.94.177"},
		{" 10.0.0.5 ", "ip", "10.0.0.5"},
		{"app.example.com", "subdomain", "app.example.com"},
		{"example.com", "root_domain", "example.com"},
		{"www.sino.com:8801", "service", "http://www.sino.com:8801"},
		{"www.sino.com:443", "service", "https://www.sino.com:443"},
		{"10.0.0.0/24", "", ""}, // 资产表没有网段类型，跳过而不是硬塞成 ip
		{"", "", ""},
	}
	for _, c := range cases {
		kind, val := classifyTarget(c.in)
		if kind != c.wantKind || val != c.wantVal {
			t.Fatalf("classifyTarget(%q) = (%q,%q)，期望 (%q,%q)", c.in, kind, val, c.wantKind, c.wantVal)
		}
	}
}

func TestCleanTargetsKeepsOrderAndDedupes(t *testing.T) {
	in := []string{" https://a.example.com/x ", "", "https://a.example.com/x", "10.0.0.5", "  "}
	got := cleanTargets(in)
	if len(got) != 2 || got[0] != "https://a.example.com/x" || got[1] != "10.0.0.5" {
		t.Fatalf("cleanTargets = %#v", got)
	}
}
