package db

import (
	"net"
	"testing"
)

func TestNormalizeScopeAutoApprove(t *testing.T) {
	cases := map[string]string{
		"":          ScopeAutoApproveStandard,
		"all":       ScopeAutoApproveStandard,
		" covered ": ScopeAutoApproveStandard,
		"standard":  ScopeAutoApproveStandard,
		"OFF":       ScopeAutoApproveStrict,
		"strict":    ScopeAutoApproveStrict,
		"bogus":     ScopeAutoApproveStandard,
	}
	for in, want := range cases {
		if got := NormalizeScopeAutoApprove(in); got != want {
			t.Fatalf("NormalizeScopeAutoApprove(%q)=%q want %q", in, got, want)
		}
	}
	for _, raw := range []string{"standard", " STRICT ", ""} {
		if _, ok := NormalizeScopeAutoApproveOverride(raw); !ok {
			t.Fatalf("override %q should be accepted", raw)
		}
	}
	for _, raw := range []string{"all", "covered", "off"} {
		if _, ok := NormalizeScopeAutoApproveOverride(raw); ok {
			t.Fatalf("legacy override %q should be rejected", raw)
		}
	}
}

func TestScopeWorkerAutoExpandEnabled(t *testing.T) {
	// r45：standard/strict 都允许基线内自动登记资产，区别只在基线扩张宽度。
	for _, policy := range []string{"standard", "strict", "all", "covered", "off", ""} {
		if !ScopeWorkerAutoExpandEnabled(policy) {
			t.Fatalf("ScopeWorkerAutoExpandEnabled(%q)=false want true", policy)
		}
	}
}

func TestScopeBaselineDomainAndIP(t *testing.T) {
	rs := &ScopeRuleSet{HostPorts: map[string][]int{}}
	rs.AddAsset(ScopeAutoApproveStandard, "service", "api.example.com", "http://api.example.com/", "")
	rs.AddScope(ScopeAutoApproveStandard, "ip", "", "10.0.0.5", "")
	// 数据库 buildAgentScope 把单个 IP 存成 /32（kind=ip），standard 仍应扩张到 /24。
	rs.AddScope(ScopeAutoApproveStandard, "ip", "", "10.2.0.5/32", "")
	rs.AddScope(ScopeAutoApproveStandard, "cidr", "", "10.1.0.0/24", "")
	b := newScopeBaselineFromRules(ScopeAutoApproveStandard, *rs, nil)

	if !b.AllowsDomain("example.com") || !b.AllowsDomain("new.example.com") || !b.AllowsDomain("deep.new.example.com") {
		t.Fatal("standard same root domain should be covered")
	}
	if !b.AllowsHostPort("api.example.com", 12345) {
		t.Fatal("no explicit port should allow all ports")
	}
	if b.AllowsDomain("example.org") || b.AllowsDomain("notexample.com") {
		t.Fatal("unrelated domain must not be covered")
	}
	if !b.AllowsIP("10.0.0.5") || !b.AllowsIP("10.0.0.6") {
		t.Fatal("standard single IPv4 should expand to /24")
	}
	if b.AllowsIP("10.0.1.5") {
		t.Fatal("standard single IP must not expand beyond /24")
	}
	if !b.AllowsCIDR("10.1.0.0/25") {
		t.Fatal("subnet inside declared CIDR should be covered")
	}
	if b.AllowsCIDR("10.1.0.0/16") {
		t.Fatal("wider CIDR must not be covered")
	}
	if !b.AllowsCIDR("10.0.0.0/24") || !b.AllowsIP("10.2.0.9") {
		t.Fatal("expanded /24 should cover the whole C segment (also from /32 ip rows)")
	}
}

func TestScopeBaselineStrictAndExplicitPort(t *testing.T) {
	// standard：域名扩根域；显式端口只允许该 host:port。
	rs := &ScopeRuleSet{HostPorts: map[string][]int{}}
	rs.AddAsset(ScopeAutoApproveStandard, "service", "", "http://222.www1.com:8884", "")
	rs.AddScope(ScopeAutoApproveStandard, "ip", "", "1.1.1.1", "")
	std := newScopeBaselineFromRules(ScopeAutoApproveStandard, *rs, nil)
	if !std.AllowsHostPort("222.www1.com", 8884) || std.AllowsHostPort("222.www1.com", 80) {
		t.Fatal("standard explicit port should only allow exact host:port")
	}
	if std.AllowsDomain("www1.com") {
		t.Fatal("explicit-port host must not expand to root domain")
	}
	if !std.AllowsIP("1.1.1.2") || !std.AllowsHostPort("1.1.1.1", 443) {
		t.Fatal("standard IP 1.1.1.1 should cover /24 all ports")
	}

	// strict：域名/当前 IP 不发散；显式端口只允许该 host:port。
	rs2 := &ScopeRuleSet{HostPorts: map[string][]int{}}
	rs2.AddAsset(ScopeAutoApproveStrict, "service", "", "http://222.www1.com:8884", "")
	rs2.AddScope(ScopeAutoApproveStrict, "ip", "", "1.1.1.1", "")
	str := newScopeBaselineFromRules(ScopeAutoApproveStrict, *rs2, nil)
	if !str.AllowsHostPort("222.www1.com", 8884) || str.AllowsHostPort("222.www1.com", 80) {
		t.Fatal("strict explicit port should only allow exact host:port")
	}
	if str.AllowsDomain("www1.com") || str.AllowsDomain("www.www1.com") {
		t.Fatal("strict must not expand to root domain")
	}
	if !str.AllowsHostPort("1.1.1.1", 8080) || str.AllowsIP("1.1.1.2") {
		t.Fatal("strict single IP should only allow current IP all ports")
	}
	// 显式 CIDR 在任何策略下都原样保留（/32 不扩 /24）。
	rs3 := &ScopeRuleSet{HostPorts: map[string][]int{}}
	rs3.AddScope(ScopeAutoApproveStandard, "cidr", "", "203.0.113.7/32", "")
	stdCIDR := newScopeBaselineFromRules(ScopeAutoApproveStandard, *rs3, nil)
	if !stdCIDR.AllowsIP("203.0.113.7") || stdCIDR.AllowsIP("203.0.113.8") {
		t.Fatal("explicit CIDR /32 must be kept as-is")
	}
}

func TestScopeBaselineCoversScope(t *testing.T) {
	rs := &ScopeRuleSet{HostPorts: map[string][]int{}}
	rs.AddAsset(ScopeAutoApproveStandard, "service", "www.target.test", "http://www.target.test", "")
	rs.AddScope(ScopeAutoApproveStandard, "ip", "", "192.168.10.20", "")
	b := newScopeBaselineFromRules(ScopeAutoApproveStandard, *rs, nil)
	cid := int64(7)
	cases := []struct {
		name string
		ts   TaskScope
		want bool
	}{
		{"root", TaskScope{Kind: "root_domain", Domain: "target.test"}, true},
		{"sub", TaskScope{Kind: "subdomain", Domain: "api.target.test"}, true},
		{"service", TaskScope{Kind: "service", Domain: "api.target.test", Value: "https://api.target.test:8443/x"}, true},
		{"other service", TaskScope{Kind: "service", Domain: "evil.test", Value: "https://evil.test/"}, false},
		{"exact ip", TaskScope{Kind: "ip", Net: "192.168.10.20/32"}, true},
		{"neighbor ip in /24", TaskScope{Kind: "ip", Net: "192.168.10.21/32"}, true},
		{"other c segment", TaskScope{Kind: "ip", Net: "192.168.11.21/32"}, false},
		{"same company", TaskScope{Kind: "company", CompanyID: &cid}, false},
		{"icp policy", TaskScope{Kind: "icp", Value: "京ICP备1号"}, false},
		{"keyword policy", TaskScope{Kind: "keyword", Value: "foo"}, false},
	}
	for _, tc := range cases {
		if got := b.CoversScope(&tc.ts); got != tc.want {
			t.Errorf("%s: CoversScope=%v want %v", tc.name, got, tc.want)
		}
	}
}

func TestScopeForeignConflict(t *testing.T) {
	foreign := []string{"api.example.com", "10.0.0.9", "192.168.5.0/24"}
	cases := []struct {
		name string
		ts   TaskScope
		want bool
	}{
		{"exact sub", TaskScope{Kind: "subdomain", Domain: "api.example.com"}, true},
		{"sibling under foreign", TaskScope{Kind: "root_domain", Domain: "example.com"}, true},
		{"child of foreign", TaskScope{Kind: "subdomain", Domain: "v2.api.example.com"}, true},
		{"service host", TaskScope{Kind: "service", Domain: "api.example.com", Value: "https://api.example.com:8443/x"}, true},
		{"other root", TaskScope{Kind: "root_domain", Domain: "example.org"}, false},
		{"lookalike suffix", TaskScope{Kind: "subdomain", Domain: "notexample.com"}, false},
		{"exact ip", TaskScope{Kind: "ip", Net: "10.0.0.9/32"}, true},
		{"neighbor ip", TaskScope{Kind: "ip", Net: "10.0.0.10/32"}, false},
		{"cidr contains foreign ip", TaskScope{Kind: "cidr", Net: "10.0.0.0/24"}, true},
		{"cidr inside foreign net", TaskScope{Kind: "cidr", Net: "192.168.5.0/25"}, true},
		{"unrelated cidr", TaskScope{Kind: "cidr", Net: "172.16.0.0/24"}, false},
		{"icp ignored", TaskScope{Kind: "icp", Value: "京ICP备1号"}, false},
	}
	for _, tc := range cases {
		got := scopeForeignConflict(&tc.ts, foreign) != ""
		if got != tc.want {
			t.Errorf("%s: conflict=%v want %v", tc.name, got, tc.want)
		}
	}
}

func TestValidateAgentScope(t *testing.T) {
	bad := []TaskScope{
		{Kind: "root_domain", Domain: "com"},
		{Kind: "subdomain", Domain: "co.uk"},
		{Kind: "cidr", Net: "10.0.0.0/8"},
		{Kind: "cidr", Net: "not-a-cidr"},
		{Kind: "service", Value: "https://"},
	}
	for _, ts := range bad {
		if err := validateAgentScope(&ts); err == nil {
			t.Errorf("expected rejection for %+v", ts)
		}
	}
	// 单个 IP 的 /32 合法；显式 /24 不超 IPv4 >= /16 上限。
	for _, ts := range []TaskScope{
		{Kind: "ip", Net: "10.0.0.1/32"},
		{Kind: "cidr", Net: "10.0.0.0/24"},
		{Kind: "service", Value: "https://app.example.com:8443/path"},
	} {
		if err := validateAgentScope(&ts); err != nil {
			t.Errorf("unexpected rejection for %+v: %v", ts, err)
		}
	}
	if !scopeInfraHost("github.com") || !scopeInfraHost("raw.githubusercontent.com") {
		t.Fatal("public infra domains should be detected")
	}
	if scopeInfraHost("example.com") {
		t.Fatal("normal target domain flagged as infra")
	}
	if _, n, _ := net.ParseCIDR("10.0.0.1/32"); n == nil {
		t.Fatal("sanity")
	}
}
