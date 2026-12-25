package db

import (
	"net"
	"testing"
)

func TestNormalizeScopeAutoApprove(t *testing.T) {
	cases := map[string]string{
		"":          ScopeAutoApproveAll,
		"all":       ScopeAutoApproveAll,
		" covered ": ScopeAutoApproveCovered,
		"OFF":       ScopeAutoApproveOff,
		"bogus":     ScopeAutoApproveAll,
	}
	for in, want := range cases {
		if got := NormalizeScopeAutoApprove(in); got != want {
			t.Fatalf("NormalizeScopeAutoApprove(%q)=%q want %q", in, got, want)
		}
	}
}

func TestScopeWorkerAutoExpandEnabledOff(t *testing.T) {
	cases := map[string]bool{
		"all":     true,
		"covered": true,
		"off":     false,
		"OFF":     false,
		"off ":    false,
		"":        true,
	}
	for policy, want := range cases {
		if got := ScopeWorkerAutoExpandEnabled(policy); got != want {
			t.Fatalf("ScopeWorkerAutoExpandEnabled(%q)=%v want %v", policy, got, want)
		}
	}
}

func TestScopeBaselineDomainAndIP(t *testing.T) {
	b := &ScopeBaseline{Domains: map[string]struct{}{}, Companies: map[int64]struct{}{}}
	b.addHost("api.example.com")
	b.addNet("10.0.0.5")
	b.addNet("10.1.0.0/24")

	if !b.AllowsDomain("example.com") || !b.AllowsDomain("new.example.com") || !b.AllowsDomain("deep.new.example.com") {
		t.Fatal("same root domain should be covered")
	}
	if b.AllowsDomain("example.org") || b.AllowsDomain("notexample.com") {
		t.Fatal("unrelated domain must not be covered")
	}
	if !b.AllowsIP("10.0.0.5") {
		t.Fatal("declared single IP should be covered")
	}
	if b.AllowsIP("10.0.0.6") {
		t.Fatal("single IP must not auto-expand to same /24")
	}
	if !b.AllowsCIDR("10.1.0.0/25") {
		t.Fatal("subnet inside declared CIDR should be covered")
	}
	if b.AllowsCIDR("10.1.0.0/16") || b.AllowsCIDR("10.0.0.0/24") {
		t.Fatal("wider CIDR must not be covered")
	}
}

func TestScopeBaselineCoversScope(t *testing.T) {
	b := &ScopeBaseline{Domains: map[string]struct{}{}, Companies: map[int64]struct{}{}}
	b.addHost("www.target.test")
	b.addNet("192.168.10.20/32")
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
		{"neighbor ip", TaskScope{Kind: "ip", Net: "192.168.10.21/32"}, false},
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
