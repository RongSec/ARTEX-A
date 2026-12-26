package server

import (
	"context"
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestParseExtraAllowlistEntry(t *testing.T) {
	cases := []struct {
		raw  string
		want parsedAllowEntry
		ok   bool
	}{
		{"github.com", parsedAllowEntry{Root: "github.com"}, true},
		{"*.github.com", parsedAllowEntry{Root: "github.com"}, true},
		{"api.github.com:8443", parsedAllowEntry{Host: "api.github.com", Ports: []int{8443}}, true},
		{"https://objects.githubusercontent.com/a/b", parsedAllowEntry{Root: "objects.githubusercontent.com"}, true},
		{"https://api.github.com:8443/x", parsedAllowEntry{Host: "api.github.com", Ports: []int{8443}}, true},
		{"1.2.3.4", parsedAllowEntry{Host: "1.2.3.4"}, true},
		{"1.2.3.4:8080", parsedAllowEntry{Host: "1.2.3.4", Ports: []int{8080}}, true},
		{"http://1.2.3.4:8080", parsedAllowEntry{Host: "1.2.3.4", Ports: []int{8080}}, true},
		{"10.0.0.0/24", parsedAllowEntry{CIDR: "10.0.0.0/24"}, true},
		{"", parsedAllowEntry{}, false},
		{"localhost", parsedAllowEntry{}, false},
		{"api.github.com:99999", parsedAllowEntry{}, false},
	}
	for _, c := range cases {
		got, ok := parseExtraAllowlistEntry(c.raw)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Fatalf("parseExtraAllowlistEntry(%q) = (%+v,%v), want (%+v,%v)", c.raw, got, ok, c.want, c.ok)
		}
	}
}

func TestDefaultEgressAllowlistPermitsPackageRegistries(t *testing.T) {
	out := guard.ScopeAllowlist{HostPorts: map[string][]int{}}
	applyExtraEgressAllowlist(&out, defaultEgressExtraAllowlist())
	for _, host := range []string{"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "proxy.golang.org", "deb.debian.org", "cdn.pypi.org"} {
		if !out.PermitsHostPort(host, 443) {
			t.Fatalf("%s:443 应被默认外网白名单放行", host)
		}
		// Pojun base-domain 语义：裸域名/后缀无端口限制，全端口放行。
		if !out.PermitsHostPort(host, 22) {
			t.Fatalf("%s:22 应被默认外网白名单全端口放行", host)
		}
	}
	if out.PermitsHostPort("evil.example.com", 443) || out.PermitsHostPort("pypi.org.evil.com", 443) {
		t.Fatal("非白名单域名不应被放行")
	}
}

func TestApplyExtraEgressAllowlistTwoSources(t *testing.T) {
	out := guard.ScopeAllowlist{HostPorts: map[string][]int{}}
	applyExtraEgressAllowlist(&out, "github.com, api.foo.test:8443, *.example.org, 10.0.0.0/24, 1.2.3.4:8080")
	if !reflect.DeepEqual(out.RootDomains, []string{"github.com", "example.org"}) {
		t.Fatalf("roots = %v", out.RootDomains)
	}
	if !reflect.DeepEqual(out.CIDRs, []string{"10.0.0.0/24"}) {
		t.Fatalf("cidrs = %v", out.CIDRs)
	}
	if !reflect.DeepEqual(out.HostPorts["api.foo.test"], []int{8443}) || !reflect.DeepEqual(out.HostPorts["1.2.3.4"], []int{8080}) {
		t.Fatalf("host ports = %v", out.HostPorts)
	}
	if !out.PermitsHostPort("github.com", 22) || !out.PermitsHostPort("api.github.com", 443) {
		t.Fatal("bare domain root should permit all ports and suffix")
	}
	if !out.PermitsHostPort("api.foo.test", 8443) || out.PermitsHostPort("api.foo.test", 80) {
		t.Fatal("explicit host:port entry should pin port")
	}
	if !out.PermitsHostPort("10.0.0.9", 22) || !out.PermitsHostPort("10.0.0.9", 80) {
		t.Fatal("CIDR should allow any port inside range")
	}
	if out.PermitsHostPort("10.0.1.9", 80) {
		t.Fatal("IP outside CIDR must be denied")
	}
	if !out.PermitsHostPort("1.2.3.4", 8080) || out.PermitsHostPort("1.2.3.4", 80) {
		t.Fatal("explicit IP:port entry should pin port")
	}
}

func TestApplyExtraAllowlistUnrestrictedWinsOverPortPin(t *testing.T) {
	out := guard.ScopeAllowlist{HostPorts: map[string][]int{}}
	applyExtraEgressAllowlist(&out, "github.com, api.github.com:8443")
	if !out.PermitsHostPort("api.github.com", 22) {
		t.Fatal("unrestricted root should win over explicit port pin")
	}
	if _, restricted := out.HostPorts["api.github.com"]; restricted {
		t.Fatalf("port pin should be dropped under unrestricted root: %v", out.HostPorts)
	}
}

func TestApplyRecordedScopeResolutions(t *testing.T) {
	// host is in unrestricted root -> recorded IP must be unrestricted regardless of
	// the historical port stored on the old service URL.
	out := guard.ScopeAllowlist{RootDomains: []string{"example.com"}, HostPorts: map[string][]int{}}
	applyRecordedScopeResolutions(&out, []db.TaskNetworkResolutionRecord{
		{Host: "app.example.com", Port: 9000, IP: "203.0.113.9"},
	})
	if !out.PermitsHostPort("203.0.113.9", 9999) {
		t.Fatal("recorded IP for unrestricted host should allow any port")
	}
	if _, restricted := out.HostPorts["203.0.113.9"]; restricted {
		t.Fatalf("unrestricted recorded IP must not carry port pin: %v", out.HostPorts)
	}

	// restricted host:port -> IP inherits only that port; historical record port is ignored.
	out2 := guard.ScopeAllowlist{HostPorts: map[string][]int{"api.pinned.test": {8443}}}
	applyRecordedScopeResolutions(&out2, []db.TaskNetworkResolutionRecord{
		{Host: "api.pinned.test", Port: 9000, IP: "203.0.113.10"},
	})
	if !out2.PermitsHostPort("203.0.113.10", 8443) || out2.PermitsHostPort("203.0.113.10", 9000) {
		t.Fatalf("restricted host IP ports = %v", out2.HostPorts["203.0.113.10"])
	}

	// IP literal requires no DNS; recorded literal should not be duplicated.
	out3 := guard.ScopeAllowlist{HostPorts: map[string][]int{"198.51.100.7": {8080}}}
	applyRecordedScopeResolutions(&out3, []db.TaskNetworkResolutionRecord{
		{Host: "198.51.100.7", Port: 0, IP: "198.51.100.7"},
	})
	if !out3.PermitsHostPort("198.51.100.7", 8080) || out3.PermitsHostPort("198.51.100.7", 80) {
		t.Fatalf("ip literal restricted ports = %v", out3.HostPorts["198.51.100.7"])
	}
}

func TestFinalizeAllowedScopeIPLiterals(t *testing.T) {
	out := guard.ScopeAllowlist{
		Hosts:       []string{"192.0.2.99"},
		CIDRs:       []string{"10.9.0.0/24"},
		ResolvedIPs: []string{"114.47.67.98"},
		HostPorts: map[string][]int{
			"192.0.2.99": {8801}, // covered by unrestricted Host -> pin dropped
			"192.0.2.88": {8801}, // restricted IP stays pinned
			"10.9.0.5":   {9000}, // covered by CIDR -> pin dropped
		},
	}
	finalizeAllowedScope(context.Background(), &out)
	if !out.PermitsHostPort("192.0.2.99", 8443) {
		t.Fatal("unrestricted literal host should allow all ports")
	}
	if _, restricted := out.HostPorts["192.0.2.99"]; restricted {
		t.Fatalf("unrestricted host pin should be dropped: %v", out.HostPorts)
	}
	if !out.PermitsHostPort("192.0.2.88", 8801) || out.PermitsHostPort("192.0.2.88", 8443) {
		t.Fatalf("restricted IP ports = %v", out.HostPorts["192.0.2.88"])
	}
	if !out.PermitsHostPort("10.9.0.5", 12345) {
		t.Fatal("CIDR should allow any port")
	}
	if _, restricted := out.HostPorts["10.9.0.5"]; restricted {
		t.Fatalf("CIDR-covered pin should be dropped: %v", out.HostPorts)
	}
	if !out.PermitsHostPort("114.47.67.98", 9999) {
		t.Fatal("unrestricted resolved IP should allow any port")
	}
}
