package guard

import "testing"

func TestAllowlistPermitsHostPort(t *testing.T) {
	allow := ScopeAllowlist{
		Hosts:       []string{"api.example.com", "192.168.225.28"},
		RootDomains: []string{"corp.test"},
		CIDRs:       []string{"10.10.0.0/16"},
		ResolvedIPs: []string{"192.0.2.23"},
		HostPorts:   map[string][]int{"192.168.225.28": {8080}, "198.51.100.20": {8080}},
	}
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"api.example.com", 443, true},
		{"a.b.corp.test", 443, true},
		{"10.10.3.4", 8080, true},
		{"192.168.225.28", 8080, true},
		// 无端口限制规则（Hosts）与 HostPorts 并集：无限制优先。
		{"192.168.225.28", 8443, true},
		{"198.51.100.20", 8080, true},
		{"198.51.100.20", 8443, false},
		{"192.0.2.23", 8080, true},
		{"evil.example.org", 443, false},
	}
	for _, c := range cases {
		if got := allow.PermitsHostPort(c.host, c.port); got != c.want {
			t.Fatalf("PermitsHostPort(%s:%d)=%v want %v", c.host, c.port, got, c.want)
		}
	}
}
