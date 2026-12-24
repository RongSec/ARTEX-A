package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTestEvent struct {
	kind string
	meta map[string]any
}

func TestPlannerRoundCommitRollbackAndRecovery(t *testing.T) {
	oldAudit := SandboxAuditEvent
	defer func() { SandboxAuditEvent = oldAudit }()
	var events []roundTestEvent
	SandboxAuditEvent = func(_ int64, _ int64, kind, _ string, meta map[string]any) {
		events = append(events, roundTestEvent{kind: kind, meta: meta})
	}
	hasEvent := func(kind string) bool {
		for _, e := range events {
			if e.kind == kind {
				return true
			}
		}
		return false
	}
	dataDir := t.TempDir()
	latestManifest := func() SandboxSnapshotManifest {
		t.Helper()
		base := filepath.Join(dataDir, "audit", "sandbox", "task-7")
		entries, err := os.ReadDir(base)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		if len(names) == 0 {
			t.Fatal("no snapshot dirs")
		}
		latest := names[0]
		for _, n := range names[1:] {
			if n > latest {
				latest = n
			}
		}
		raw, err := os.ReadFile(filepath.Join(base, latest, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m SandboxSnapshotManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	taskDir := filepath.Join(dataDir, "tasks", "7")
	if err := os.MkdirAll(filepath.Join(taskDir, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "notes", "a.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Active worker intent tree that must never be copied/restored/archived by
	// planner round bookkeeping.
	workerDir := filepath.Join(taskDir, "i42")
	if err := os.MkdirAll(workerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerDir, "worker.txt"), []byte("worker"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, ".sandbox-ca.pem"), []byte("ca"), 0o444); err != nil {
		t.Fatal(err)
	}

	// Clean round: writes are committed and snapshot is promoted.
	_, taint := WithRoundTaint(context.Background())
	round, err := beginPlannerRound(dataDir, 7, "planner", taskDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "notes", "a.txt"), []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "clean.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerDir, "worker.txt"), []byte("worker-2"), 0o644); err != nil {
		t.Fatal(err)
	}
	finishPlannerRound(dataDir, 7, "planner", taskDir, round, nil, SandboxRuntimeConfig{Enabled: true, Granularity: "intent"}, taint)
	if b, _ := os.ReadFile(filepath.Join(taskDir, "notes", "a.txt")); string(b) != "v2" {
		t.Fatalf("clean round should commit: got %q", b)
	}
	if _, err := os.Stat(filepath.Join(taskDir, "clean.txt")); err != nil {
		t.Fatalf("clean round new file missing: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(workerDir, "worker.txt")); string(b) != "worker-2" {
		t.Fatalf("worker dir must be untouched: got %q", b)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "runtime", "rounds", "task-7", "planner.json")); !os.IsNotExist(err) {
		t.Fatalf("marker should be removed after finish: %v", err)
	}
	if !hasEvent("planner_round_committed") {
		t.Fatal("missing planner_round_committed event")
	}
	m := latestManifest()
	if m.Purpose != "planner" || m.Tainted || !m.Promoted {
		t.Fatalf("clean manifest flags wrong: %+v", m)
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "i42/") {
			t.Fatalf("worker file leaked into planner round snapshot: %s", f.Path)
		}
		if f.Path == ".sandbox-ca.pem" {
			t.Fatalf("sandbox runtime artifact leaked into planner round snapshot")
		}
	}

	// Tainted round: dirty writes rolled back to last checkpoint; snapshot kept
	// as quarantined evidence.
	time.Sleep(3 * time.Millisecond)
	ctx2, taint2 := WithRoundTaint(context.Background())
	round2, err := beginPlannerRound(dataDir, 7, "planner", taskDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "notes", "a.txt"), []byte("dirty"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "malware.sh"), []byte("bad"), 0o755); err != nil {
		t.Fatal(err)
	}
	MarkRoundTaint(ctx2, "untrusted_output_flagged")
	finishPlannerRound(dataDir, 7, "planner", taskDir, round2, nil, SandboxRuntimeConfig{Enabled: true, Granularity: "intent"}, taint2)
	if b, _ := os.ReadFile(filepath.Join(taskDir, "notes", "a.txt")); string(b) != "v2" {
		t.Fatalf("tainted round should roll back a.txt to v2: got %q", b)
	}
	if _, err := os.Stat(filepath.Join(taskDir, "malware.sh")); !os.IsNotExist(err) {
		t.Fatalf("tainted round new file should be removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(taskDir, "clean.txt")); err != nil {
		t.Fatalf("clean checkpoint file should be restored: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(workerDir, "worker.txt")); string(b) != "worker-2" {
		t.Fatalf("worker dir must survive rollback: got %q", b)
	}
	if !hasEvent("planner_round_quarantined") {
		t.Fatal("missing planner_round_quarantined event")
	}
	time.Sleep(3 * time.Millisecond)
	m2 := latestManifest()
	if m2.Purpose != "planner" || !m2.Tainted || m2.Promoted || len(m2.TaintReasons) == 0 {
		t.Fatalf("tainted manifest flags wrong: %+v", m2)
	}
	foundDirty := false
	for _, f := range m2.Files {
		if f.Path == "malware.sh" {
			foundDirty = true
		}
	}
	if !foundDirty {
		t.Fatal("quarantine snapshot should preserve dirty file evidence")
	}

	// Crash recovery: marker remains, next recovery restores backup.
	time.Sleep(3 * time.Millisecond)
	round3, err := beginPlannerRound(dataDir, 7, "planner", taskDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "notes", "a.txt"), []byte("crashed-dirty"), 0o644); err != nil {
		t.Fatal(err)
	}
	unlockTaskRound(round3.lockKey) // simulate process crash (lock released with process)
	if err := RecoverPlannerRounds(dataDir, 7); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(taskDir, "notes", "a.txt")); string(b) != "v2" {
		t.Fatalf("crash recovery should restore v2: got %q", b)
	}
	if !hasEvent("planner_round_recovered") {
		t.Fatal("missing planner_round_recovered event")
	}

	// mainagent round uses its own marker and same exclusion/rollback rules.
	time.Sleep(3 * time.Millisecond)
	ctx4, taint4 := WithRoundTaint(context.Background())
	round4, err := beginPlannerRound(dataDir, 7, "mainagent", taskDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "main.txt"), []byte("dirty-main"), 0o644); err != nil {
		t.Fatal(err)
	}
	MarkRoundTaint(ctx4, "honeypot_guard_blocked")
	finishPlannerRound(dataDir, 7, "mainagent", taskDir, round4, nil, SandboxRuntimeConfig{Enabled: true, Granularity: "intent"}, taint4)
	if _, err := os.Stat(filepath.Join(taskDir, "main.txt")); !os.IsNotExist(err) {
		t.Fatalf("mainagent tainted round should be rolled back: %v", err)
	}
}
