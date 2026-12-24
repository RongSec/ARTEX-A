package agent

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

// TestEgressProxyAllowBlock verifies the host-side Unix-socket egress proxy:
// approved host:port passes through, non-allowlisted host gets 403, and a
// non-approved port on an otherwise allowed host is also rejected.
func TestEgressProxyAllowBlock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-socket egress proxy is Linux-only")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	sock := filepath.Join(t.TempDir(), "egress.sock")
	allow := guard.ScopeAllowlist{
		Hosts:     []string{host},
		HostPorts: map[string][]int{host: {port}},
	}
	p, err := StartEgressProxy(1, 1, sock, "", allow)
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer p.Close()

	rawReq := func(target, hostHeader string) (*http.Response, string, error) {
		c, err := net.Dial("unix", sock)
		if err != nil {
			return nil, "", err
		}
		defer c.Close()
		if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, hostHeader); err != nil {
			return nil, "", err
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		var sb strings.Builder
		buf := make([]byte, 512)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				sb.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
		return resp, sb.String(), nil
	}

	resp, body, err := rawReq(srv.URL+"/ok", u.Host)
	if err != nil {
		t.Fatalf("allowed request: %v", err)
	}
	if resp.StatusCode != 200 || body != "ok" {
		t.Fatalf("allowed request = %d %q, want 200 ok", resp.StatusCode, body)
	}

	resp, body, err = rawReq("http://example.com/", "example.com")
	if err != nil {
		t.Fatalf("blocked request: %v", err)
	}
	if resp.StatusCode != 403 || !strings.Contains(body, "egress blocked") {
		t.Fatalf("blocked host = %d %q, want 403 egress blocked", resp.StatusCode, body)
	}

	resp, _, err = rawReq("http://"+net.JoinHostPort(host, "1")+"/", net.JoinHostPort(host, "1"))
	if err != nil {
		t.Fatalf("blocked port request: %v", err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("blocked port = %d, want 403", resp.StatusCode)
	}
}
