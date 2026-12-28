package agent

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestEgressPendingScopeMessage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-socket egress proxy is Linux-only")
	}
	oldHook := EgressPendingScopeHook
	oldAudit := EgressAuditHook
	t.Cleanup(func() {
		EgressPendingScopeHook = oldHook
		EgressAuditHook = oldAudit
	})
	EgressPendingScopeHook = func(taskID, intentID int64, host string, port int) (int64, string, bool) {
		if host == "198.51.100.23" && port == 8899 {
			return 42, "198.51.100.0/24（全端口）", true
		}
		return 0, "", false
	}
	EgressAuditHook = func(taskID, intentID int64, kind string, meta map[string]any) {}

	sock := filepath.Join(t.TempDir(), "egress.sock")
	p, err := StartEgressProxy(9, 10, sock, "", guard.ScopeAllowlist{HostPorts: map[string][]int{}})
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer p.Close()

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer c.Close()
	if _, err := fmt.Fprintf(c, "GET http://198.51.100.23:8899/ HTTP/1.1\r\nHost: 198.51.100.23:8899\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 1024)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d body=%q, want 403", resp.StatusCode, body)
	}
	for _, want := range []string{"范围扩张待审批 #42", "已记录事件，请勿重试", "198.51.100.0/24"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body %q missing %q", body, want)
		}
	}
	// The blocked attempt must be attributed to the pending request in audit reason.
	p.auditMu.Lock()
	foundReason := false
	for k := range p.auditAgg {
		if strings.Contains(k.reason, "pending_scope_expansion#42") {
			foundReason = true
		}
	}
	p.auditMu.Unlock()
	if !foundReason {
		t.Fatalf("audit bucket missing pending_scope_expansion#42 reason")
	}
}