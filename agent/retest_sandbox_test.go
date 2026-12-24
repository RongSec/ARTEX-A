package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

func saveRetestSandboxHooks(t *testing.T) {
	t.Helper()
	oldCfg, oldEgress, oldBridge, oldAudit := RetestSandboxConfig, RetestEgressPolicy, EgressBridgeBinary, SandboxAuditEvent
	t.Cleanup(func() {
		RetestSandboxConfig, RetestEgressPolicy, EgressBridgeBinary, SandboxAuditEvent = oldCfg, oldEgress, oldBridge, oldAudit
	})
}

func TestRetestSandboxDisabledByPolicy(t *testing.T) {
	saveRetestSandboxHooks(t)
	RetestSandboxConfig = nil
	if sb, _, err := newRetestSandbox(1, 2, 3, t.TempDir(), t.TempDir(), nil); err != nil || sb != nil {
		t.Fatalf("nil hook should disable sandbox: sb=%v err=%v", sb, err)
	}
	RetestSandboxConfig = func() SandboxRuntimeConfig { return SandboxRuntimeConfig{Enabled: false} }
	if sb, _, err := newRetestSandbox(1, 2, 3, t.TempDir(), t.TempDir(), nil); err != nil || sb != nil {
		t.Fatalf("disabled config should not build sandbox: sb=%v err=%v", sb, err)
	}
}

func TestRetestSandboxActiveWithEgress(t *testing.T) {
	if runtime.GOOS != "linux" || !actool.SandboxRuntimeAvailable() {
		t.Skip("bwrap sandbox runtime only testable on linux with bubblewrap")
	}
	saveRetestSandboxHooks(t)
	bridge := "/usr/local/lib/artex/egress-bridge"
	if st, err := os.Stat(bridge); err != nil || st.Size() == 0 {
		t.Skip("egress bridge binary not present on this host")
	}
	EgressBridgeBinary = bridge
	RetestSandboxConfig = func() SandboxRuntimeConfig {
		return SandboxRuntimeConfig{Enabled: true, Granularity: "session"}
	}
	RetestEgressPolicy = func(taskID, findingID int64) (guard.ScopeAllowlist, bool, error) {
		return guard.ScopeAllowlist{Hosts: []string{"127.0.0.1"}}, true, nil
	}
	var events []string
	SandboxAuditEvent = func(taskID, intentID int64, kind, message string, meta map[string]any) {
		events = append(events, kind)
	}
	dataDir := t.TempDir()
	runDir := filepath.Join(dataDir, "sessions", "conv-1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sb, cfg, err := newRetestSandbox(0, 9, 1, dataDir, runDir, nil)
	if err != nil {
		t.Fatalf("newRetestSandbox: %v", err)
	}
	if sb == nil || !sb.Active() {
		t.Fatalf("expected active bwrap sandbox, got %+v (cfg=%+v)", sb, cfg)
	}
	if !sb.EgressEnabled() {
		t.Fatal("expected egress enforcement enabled")
	}
	sock := filepath.Join(runDir, ".egress.sock")
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("egress socket missing: %v", err)
	}
	sb.Close()
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("egress socket should be removed after Close")
	}
	if len(events) < 2 {
		t.Fatalf("expected sandbox_created + egress_enforced audit events, got %v", events)
	}
}
