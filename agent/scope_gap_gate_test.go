package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestApprovedScopeGapBlocksClosure pins the planner-side hard gate for #1066:
// an approved service scope with no fact anchor must be visible in graph_overview
// as scope_gaps and must reject prove_goal on the last goal and goal_met until a
// fact anchors the materialized service asset.
func TestApprovedScopeGapBlocksClosure(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("r43 scope gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ('203.0.113.204') OR ip IN ('203.0.113.204')`)
		_ = d.DeleteTask(task.ID)
	})
	exp := d.Exploration(task.ExplorationID)
	goalID, err := exp.AddGoal(map[string]any{"text": "完成 9090 端口测试"}, "goal")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := d.Assets().AddAgentScopeWithPolicy(task.ID, "service", "http://203.0.113.204:9090", "test", "agent", db.ScopeAutoApproveAll)
	if err != nil {
		t.Fatal(err)
	}
	if scope.State != db.ScopeStateApproved {
		t.Fatalf("scope state=%q want approved", scope.State)
	}
	var assetID int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE url='http://203.0.113.204:9090'`).Scan(&assetID); err != nil {
		t.Fatalf("materialized service asset missing: %v", err)
	}

	ts := NewToolSet(exp, "planner")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	ts.SetCoverageEnabled(true)

	// graph_overview exposes the gap.
	ov := ts.graphOverviewData()
	cov, ok := ov["coverage"].(map[string]any)
	if !ok {
		t.Fatalf("graph_overview missing coverage: %+v", ov)
	}
	if n, _ := cov["scope_gap_count"].(int); n < 1 {
		t.Fatalf("coverage.scope_gap_count=%v, want >=1", cov["scope_gap_count"])
	}
	if gaps, _ := cov["scope_gaps"].([]db.ScopeGap); len(gaps) == 0 {
		t.Fatalf("coverage.scope_gaps missing: %+v", cov)
	}

	// Evidence not anchored to the service asset: gap remains and closure is refused.
	evID, err := exp.AddNode(db.KindFact, map[string]any{"summary": "unrelated evidence"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	proveRaw, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": evID, "reason": "seems done"})
	res, err := ts.proveGoal().Call(context.Background(), proveRaw, nil)
	if err != nil {
		t.Fatalf("prove_goal call: %v", err)
	}
	if text := res.Flatten(); !strings.Contains(text, "scope_gaps") && !strings.Contains(text, "不能收官") {
		t.Fatalf("prove_goal should be blocked by scope gap, got: %s", text)
	}
	if ts.GoalMet {
		t.Fatal("GoalMet must stay false when closure is blocked")
	}
	if g, _ := exp.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("goal state=%v, want open after blocked prove_goal", g)
	}

	goalMetRaw, _ := json.Marshal(map[string]any{"reason": "done"})
	res, err = ts.goalMet().Call(context.Background(), goalMetRaw, nil)
	if err != nil {
		t.Fatalf("goal_met call: %v", err)
	}
	if text := res.Flatten(); !strings.Contains(text, "scope_gaps") && !strings.Contains(text, "不能收官") {
		t.Fatalf("goal_met should be blocked by scope gap, got: %s", text)
	}
	if ts.GoalMet {
		t.Fatal("GoalMet must stay false after blocked goal_met")
	}

	// Fact anchored to the service asset clears the gap, then closure succeeds.
	if _, err := exp.AddNode(db.KindFact, map[string]any{"summary": "9090 probed closed"}, 0, "confirmed", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	if _, total, err := d.Assets().ListApprovedScopeGaps(task.ID, 20); err != nil || total != 0 {
		t.Fatalf("gaps after anchored fact total=%d err=%v, want 0", total, err)
	}
	res, err = ts.proveGoal().Call(context.Background(), proveRaw, nil)
	if err != nil {
		t.Fatalf("prove_goal after gap cleared: %v", err)
	}
	if text := res.Flatten(); !strings.Contains(text, "marked met") {
		t.Fatalf("prove_goal after gap cleared text=%s", text)
	}
	if !ts.GoalMet {
		t.Fatal("GoalMet should be true once all goals met and scope gaps cleared")
	}
}