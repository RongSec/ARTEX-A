package server

import (
	"context"
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestParseExtraAllowlistEntry(t *testing.T) {
	cases := []struct {
		raw    string
		host   string
		root   string
		ports  []int
		wantOK bool
	}{
		{"github.com", "github.com", "", []int{80, 443}, true},
		{"api.github.com:8443", "api.github.com", "", []int{8443}, true},
		{"https://objects.githubusercontent.com/a/b", "objects.githubusercontent.com", "", []int{443}, true},
		{"*.github.com", "", "github.com", nil, true},
		{"1.2.3.4", "1.2.3.4", "", nil, true},
		{"", "", "", nil, false},
	}
	for _, c := range cases {
		host, root, ports, ok := parseExtraAllowlistEntry(c.raw)
		if ok != c.wantOK || host != c.host || root != c.root || !reflect.DeepEqual(ports, c.ports) {
			t.Fatalf("parseExtraAllowlistEntry(%q) = (%q,%q,%v,%v), want (%q,%q,%v,%v)",
				c.raw, host, root, ports, ok, c.host, c.root, c.ports, c.wantOK)
		}
	}
}

func TestDefaultEgressAllowlistPermitsPackageRegistries(t *testing.T) {
	out := guard.ScopeAllowlist{HostPorts: map[string][]int{}}
	applyExtraEgressAllowlist(&out, defaultEgressExtraAllowlist())
	for _, host := range []string{"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "proxy.golang.org", "deb.debian.org"} {
		if !out.PermitsHostPort(host, 443) {
			t.Fatalf("%s:443 应被默认外网白名单放行", host)
		}
		if out.PermitsHostPort(host, 22) {
			t.Fatalf("%s:22 不应被默认外网白名单放行", host)
		}
	}
	if out.PermitsHostPort("evil.example.com", 443) {
		t.Fatal("非白名单域名不应被放行")
	}
}

func TestApplyExtraEgressAllowlistAndFinalizePorts(t *testing.T) {
	out := guard.ScopeAllowlist{HostPorts: map[string][]int{"www.sino.com": {8801}}}
	// no DNS hosts: only recorded resolutions + extra allowlist, avoid network in unit test
	applyExtraEgressAllowlist(&out, "github.com, api.github.com:8443, *.github.com")
	foundGH := false
	for _, h := range out.Hosts {
		if h == "github.com" {
			foundGH = true
		}
	}
	if !foundGH {
		t.Fatalf("github.com missing from hosts: %v", out.Hosts)
	}
	if !reflect.DeepEqual(out.HostPorts["github.com"], []int{80, 443}) {
		t.Fatalf("github.com ports = %v", out.HostPorts["github.com"])
	}
	if !reflect.DeepEqual(out.HostPorts["api.github.com"], []int{8443}) {
		t.Fatalf("api.github.com ports = %v", out.HostPorts["api.github.com"])
	}
	// Keep only recorded IPs for finalize by clearing hosts/roots so no DNS happens.
	out.Hosts = nil
	out.RootDomains = nil
	out.HostPorts = map[string][]int{}
	recorded := map[string][]int{
		"192.0.2.99": {8801},
		"114.47.67.98": {0},
	}
	finalizeAllowedScope(context.Background(), recorded, &out)
	if !out.PermitsHostPort("192.0.2.99", 8801) {
		t.Fatalf("192.0.2.99:8801 should be allowed")
	}
	if out.PermitsHostPort("192.0.2.99", 8443) {
		t.Fatalf("192.0.2.99:8443 should be blocked by port pin")
	}
	if !out.PermitsHostPort("114.47.67.98", 9999) {
		t.Fatalf("unrestricted recorded IP should allow any port")
	}
	if _, restricted := out.HostPorts["114.47.67.98"]; restricted {
		t.Fatalf("unrestricted IP must not have a port restriction")
	}
}
