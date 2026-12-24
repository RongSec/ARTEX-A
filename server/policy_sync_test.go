package server

import (
	"context"
	"strings"
	"testing"
)

func TestBroadcastTaskPolicySyncQueuesOnlyTaskWorkersAndKeepsLatest(t *testing.T) {
	e := NewEngine(nil)
	_, c1 := context.WithCancelCause(context.Background())
	_, c2 := context.WithCancelCause(context.Background())
	e.registerWork(11, "task-a", c1)
	e.registerWork(22, "task-b", c2)
	defer e.detachWork(11)
	defer e.detachWork(22)

	if n := e.BroadcastTaskPolicySync("task-a", "snapshot-v1"); n != 1 {
		t.Fatalf("BroadcastTaskPolicySync(task-a)=%d, want 1", n)
	}
	if n := e.BroadcastTaskPolicySync("task-a", "snapshot-v2"); n != 1 {
		t.Fatalf("BroadcastTaskPolicySync(task-a) second=%d, want 1", n)
	}
	if n := e.BroadcastTaskPolicySync("missing", "x"); n != 0 {
		t.Fatalf("BroadcastTaskPolicySync(missing)=%d, want 0", n)
	}
	if msg, ok := e.drainPolicySync(11); !ok || msg != "snapshot-v2" {
		t.Fatalf("drainPolicySync(11)=%q,%v want latest snapshot-v2", msg, ok)
	}
	if _, ok := e.drainPolicySync(11); ok {
		t.Fatal("drainPolicySync(11) should be empty after delivery")
	}
	if _, ok := e.drainPolicySync(22); ok {
		t.Fatal("task-b worker must not receive task-a snapshot")
	}
}

func TestSteerHooksPolicySyncWaitsForNonWritebackTool(t *testing.T) {
	e := NewEngine(nil)
	_, cancel := context.WithCancelCause(context.Background())
	e.registerWork(7, "task-x", cancel)
	defer e.detachWork(7)
	e.BroadcastTaskPolicySync("task-x", "最新目标与约束")

	h := steerHooks{
		drain:     func() (string, bool) { return e.drainSteer(7) },
		syncDrain: func() (string, bool) { return e.drainPolicySync(7) },
		label:     "worker-1 · #7",
	}

	ctx := context.Background()
	if block, _, _ := h.PreToolUse(ctx, "record_fact", nil); block {
		t.Fatal("writeback tool record_fact must not be interrupted by policy sync")
	}
	if block, _, _ := h.PreToolUse(ctx, "report_finding", nil); block {
		t.Fatal("writeback tool report_finding must not be interrupted by policy sync")
	}
	block, reason, _ := h.PreToolUse(ctx, "Bash", []byte(`{"command":"id"}`))
	if !block {
		t.Fatal("next non-writeback tool Bash must be blocked to deliver policy sync")
	}
	if !strings.Contains(reason, "最新目标与约束") || !strings.Contains(reason, "实时同步") {
		t.Fatalf("policy sync reason = %q", reason)
	}
	if _, ok := e.drainPolicySync(7); ok {
		t.Fatal("policy sync snapshot should be consumed after delivery")
	}
}
