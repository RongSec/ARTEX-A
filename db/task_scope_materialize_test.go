package db

import (
	"testing"
)

// TestServiceScopeMaterializationAndCoverage pins the r43 contract: a service
// (URL/port) scope row must become a real asset on approval, enter coverage and
// untested-assets views, show up as a scope gap until a fact anchors it, and
// disappear from gaps once tested. Mirrors Pojun's RegisterTaskAssetScopes.
func TestServiceScopeMaterializationAndCoverage(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("r43 scope materialization", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ('203.0.113.201','203.0.113.202') OR ip IN ('203.0.113.201','203.0.113.202')`)
		_ = d.DeleteTask(task.ID)
	})

	// Pending (policy off) must NOT materialize an asset yet.
	sc, err := assets.AddAgentScopeWithPolicy(task.ID, "service", "http://203.0.113.201:8080", "test", "agent", ScopeAutoApproveOff)
	if err != nil {
		t.Fatalf("add pending service scope: %v", err)
	}
	if sc.State != ScopeStatePending {
		t.Fatalf("state=%q want pending", sc.State)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url='http://203.0.113.201:8080'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("pending scope should not create asset, got %d", n)
	}

	// Human approval materializes the service asset.
	approved, ok, err := assets.SetTaskScopeState(task.ID, sc.ID, ScopeStateApproved)
	if err != nil || !ok {
		t.Fatalf("approve scope ok=%v err=%v", ok, err)
	}
	if approved.State != ScopeStateApproved {
		t.Fatalf("approved state=%q", approved.State)
	}
	var assetID int64
	var assetType, svcType string
	var port int
	if err := d.QueryRow(`SELECT id, type, COALESCE(service_type,''), COALESCE(port,0)
		FROM assets WHERE url='http://203.0.113.201:8080'`).Scan(&assetID, &assetType, &svcType, &port); err != nil {
		t.Fatalf("approved service scope did not materialize asset: %v", err)
	}
	if assetType != "service" || svcType != "http" || port != 8080 {
		t.Fatalf("materialized asset type=%s service_type=%s port=%d", assetType, svcType, port)
	}

	// It must enter the task's coverage denominator and untested backlog.
	cov, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator < 1 {
		t.Fatalf("coverage denominator=%d, want >=1", cov.Denominator)
	}
	_, totalUntested, err := assets.ListUntestedAssets(task.ID, task.ExplorationID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if totalUntested < 1 {
		t.Fatalf("untested assets=%d, want >=1", totalUntested)
	}
	gaps, total, err := assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(gaps) != 1 || gaps[0].Total < 1 || gaps[0].Tested != 0 {
		t.Fatalf("scope gaps=%+v total=%d, want one gap with total>=1 tested=0", gaps, total)
	}

	// Fact anchored to the service asset marks it tested and clears the gap.
	exp := d.Exploration(task.ExplorationID)
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "8080 probed closed"}, 0, "confirmed", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	gaps, total, err = assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(gaps) != 0 {
		t.Fatalf("scope gaps after fact=%+v total=%d, want empty", gaps, total)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Tested < 1 {
		t.Fatalf("coverage tested=%d, want >=1", cov.Tested)
	}

	// list_assets membership (scopeTargetCTE) must also see the service asset.
	scoped, err := assets.QueryDSLInScope("203.0.113.201", "", task.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundScoped := false
	for _, a := range scoped {
		if a.ID == assetID {
			foundScoped = true
		}
	}
	if !foundScoped {
		t.Fatalf("QueryDSLInScope(task) missing materialized service asset %d", assetID)
	}

	// A URL scope with a path matches endpoints under that prefix.
	pathScope, err := assets.AddAgentScopeWithPolicy(task.ID, "service", "http://203.0.113.201:8080/app", "path scope", "agent", ScopeAutoApproveAll)
	if err != nil {
		t.Fatalf("add path scope: %v", err)
	}
	var epID int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, port, url, root_domain, task_ids, last_seen)
		VALUES ('endpoint','203.0.113.201',8080,'http://203.0.113.201:8080/app/login','203.0.113.201','{}'::bigint[],now())
		RETURNING id`).Scan(&epID); err != nil {
		t.Fatalf("insert endpoint: %v", err)
	}
	scoped, err = assets.QueryDSLInScope("app/login", "", task.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundScoped = false
	for _, a := range scoped {
		if a.ID == epID {
			foundScoped = true
		}
	}
	if !foundScoped {
		t.Fatalf("path scope http://203.0.113.201:8080/app did not match endpoint %d", epID)
	}
	// The path scope is still a gap until a fact anchors an asset under /app.
	gaps, total, err = assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(gaps) != 1 || gaps[0].ScopeID != pathScope.ID || gaps[0].Total < 1 {
		t.Fatalf("path scope gaps=%+v total=%d, want only scope %d", gaps, total, pathScope.ID)
	}
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "/app/login tested"}, 0, "confirmed", "worker", []int64{epID}); err != nil {
		t.Fatal(err)
	}
	if _, total, err := assets.ListApprovedScopeGaps(task.ID, 20); err != nil || total != 0 {
		t.Fatalf("gaps after path fact total=%d err=%v, want 0", total, err)
	}

	// Non-HTTP service scope under auto-approve policy materializes as 'other'
	// service with its URL preserved and is independently gated.
	tcpScope, err := assets.AddAgentScopeWithPolicy(task.ID, "service", "tcp://203.0.113.202:2375", "docker", "agent", ScopeAutoApproveAll)
	if err != nil {
		t.Fatalf("add tcp scope: %v", err)
	}
	if tcpScope.State != ScopeStateApproved {
		t.Fatalf("tcp scope state=%q want approved", tcpScope.State)
	}
	var tcpID int64
	var tcpSvcName, tcpURL string
	var tcpPort int
	if err := d.QueryRow(`SELECT id, COALESCE(service_name,''), COALESCE(url,''), COALESCE(port,0)
		FROM assets WHERE type='service' AND url='tcp://203.0.113.202:2375'`).Scan(&tcpID, &tcpSvcName, &tcpURL, &tcpPort); err != nil {
		t.Fatalf("tcp scope did not materialize asset: %v", err)
	}
	if tcpSvcName != "tcp" || tcpPort != 2375 {
		t.Fatalf("tcp materialized asset service_name=%s port=%d url=%s", tcpSvcName, tcpPort, tcpURL)
	}
	if _, total, err := assets.ListApprovedScopeGaps(task.ID, 20); err != nil || total != 1 {
		t.Fatalf("after tcp scope gaps total=%d err=%v, want 1", total, err)
	}
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "2375 probed"}, 0, "confirmed", "worker", []int64{tcpID}); err != nil {
		t.Fatal(err)
	}
	if _, total, err := assets.ListApprovedScopeGaps(task.ID, 20); err != nil || total != 0 {
		t.Fatalf("after tcp fact gaps total=%d err=%v, want 0", total, err)
	}
}

// TestEnsureApprovedScopeAssetsBackfill pins startup backfill for legacy
// scope-only rows (the #1066 shape: approved service scope, no asset row).
func TestEnsureApprovedScopeAssetsBackfill(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("r43 scope backfill", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain = '203.0.113.203' OR ip = '203.0.113.203'`)
		_ = d.DeleteTask(task.ID)
	})

	// Insert an approved explicit service scope directly, bypassing materialization.
	legacy := TaskScope{
		TaskID: task.ID, Kind: "service", Domain: "203.0.113.203",
		Value: "tcp://203.0.113.203:6379", State: ScopeStateApproved, Source: "agent",
	}
	stored, err := assets.upsertTaskScopeState(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url='tcp://203.0.113.203:6379'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatalf("precondition failed: asset already exists")
	}

	created, err := assets.EnsureApprovedScopeAssets()
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if created < 1 {
		t.Fatalf("backfill created=%d, want >=1", created)
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE URL='tcp://203.0.113.203:6379'`).Scan(&id); err != nil {
		t.Fatalf("backfill did not create asset: %v", err)
	}
	gaps, total, err := assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(gaps) != 1 || gaps[0].ScopeID != stored.ID || gaps[0].Total < 1 {
		t.Fatalf("gaps after backfill=%+v total=%d", gaps, total)
	}
	// Idempotent second run creates nothing.
	if created2, err := assets.EnsureApprovedScopeAssets(); err != nil {
		t.Fatal(err)
	} else if created2 != 0 {
		t.Fatalf("second backfill created=%d, want 0", created2)
	}
}