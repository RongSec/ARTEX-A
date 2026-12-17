package db

import (
	"testing"
)

func TestEndpointEvidenceCoverageDistinguishesAttributionFromEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("coverage gate fixture", "test goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	assets := d.Assets()
	domain := "coverage-gate-test.invalid"
	domainID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "root_domain", domain, "test", "agent"); err != nil {
		t.Fatal(err)
	}
	ep1, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "https://" + domain + "/a", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ep2, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "https://" + domain + "/b", Method: "POST", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = assets.DeleteByIDs([]int64{domainID, ep1, ep2})
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, domain)
	})
	store := d.Exploration(task.ExplorationID)
	// 意图锚定两个端点：旧口径会算 2/2，但这里应算 0/2 证据。
	intentID, err := store.AddIntent(map[string]any{"summary": "recon"}, 1, []int64{ep1, ep2}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	total, tested, missing, err := assets.EndpointEvidenceCoverage(task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || tested != 0 || len(missing) != 2 {
		t.Fatalf("intent anchors must not count as evidence: total=%d tested=%d missing=%+v", total, tested, missing)
	}

	// fact 绑定一个端点 → 1/2。
	factID, err := store.AddNode(KindFact, map[string]any{"summary": "ep1 tested", "detail": "ep1 auth check"}, 1, "confirmed", "worker", []int64{ep1})
	if err != nil {
		t.Fatal(err)
	}
	_ = factID
	total, tested, missing, err = assets.EndpointEvidenceCoverage(task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || tested != 1 || len(missing) != 1 || missing[0].ID != ep2 {
		t.Fatalf("fact anchor should count only for ep1: total=%d tested=%d missing=%+v", total, tested, missing)
	}

	// finding 绑定另一个端点 → 2/2。
	if _, err := store.AddNode(KindFinding, map[string]any{"summary": "ep2 finding"}, 1, "confirmed", "worker", []int64{ep2}); err != nil {
		t.Fatal(err)
	}
	total, tested, missing, err = assets.EndpointEvidenceCoverage(task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || tested != 2 || len(missing) != 0 {
		t.Fatalf("finding anchor should complete evidence coverage: total=%d tested=%d missing=%+v", total, tested, missing)
	}
}
