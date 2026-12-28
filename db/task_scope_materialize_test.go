package db

import (
	"testing"
)

// TestApprovedScopeDoesNotMaterializeAsset pins the r66 contract: approving a
// scope never creates or attaches a test asset, but the scope still drives
// coverage membership, list_assets scope filtering and scope gaps.
func TestApprovedScopeDoesNotMaterializeAsset(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("r66 scope no materialization", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE url IN ('http://203.0.113.201:8080','http://203.0.113.201:8080/app/login') OR domain = '203.0.113.201' OR ip = '203.0.113.201'`)
		_ = d.DeleteTask(task.ID)
	})

	// Pending scope does not create an asset or authorize anything.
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

	// Human approval must NOT materialize a test asset either.
	approved, ok, err := assets.SetTaskScopeState(task.ID, sc.ID, ScopeStateApproved)
	if err != nil || !ok || approved.State != ScopeStateApproved {
		t.Fatalf("approve scope ok=%v err=%v state=%v", ok, err, approved.State)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url='http://203.0.113.201:8080'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("approved scope should not materialize asset, got %d", n)
	}
	declared, total, err := assets.QueryDeclaredTaskAssets(task.ID, "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(declared) != 0 {
		t.Fatalf("approved scope leaked into test assets: total=%d %+v", total, declared)
	}
	cov, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 0 || cov.Tested != 0 {
		t.Fatalf("coverage without matching asset denominator=%d tested=%d, want 0/0", cov.Denominator, cov.Tested)
	}
	gaps, gapTotal, err := assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if gapTotal != 1 || len(gaps) != 1 || gaps[0].ScopeID != sc.ID || gaps[0].Total != 0 {
		t.Fatalf("scope gaps=%+v total=%d, want one total=0 gap for scope %d", gaps, gapTotal, sc.ID)
	}

	// A discovered/matching service asset enters coverage via scope membership
	// without any task link; list_assets scope query also sees it.
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, service_type, port, url, root_domain, task_ids, last_seen)
		VALUES ('service','203.0.113.201','http',8080,'http://203.0.113.201:8080','203.0.113.201','{}'::bigint[],now())
		RETURNING id`).Scan(&assetID); err != nil {
		t.Fatalf("insert matching service asset: %v", err)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator < 1 || cov.Tested != 0 {
		t.Fatalf("coverage with matching asset denominator=%d tested=%d, want >=1/0", cov.Denominator, cov.Tested)
	}
	gaps, gapTotal, err = assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if gapTotal != 1 || gaps[0].Total < 1 || gaps[0].Tested != 0 {
		t.Fatalf("scope gaps after asset=%+v, want total>=1 tested=0", gaps)
	}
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
		t.Fatalf("QueryDSLInScope(task) missing scope-matched service asset %d", assetID)
	}

	// Fact anchored to the service asset marks it tested and clears the gap.
	exp := d.Exploration(task.ExplorationID)
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "8080 probed"}, 0, "confirmed", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	gaps, gapTotal, err = assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil || gapTotal != 0 || len(gaps) != 0 {
		t.Fatalf("scope gaps after fact=%+v total=%d err=%v, want empty", gaps, gapTotal, err)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Tested < 1 {
		t.Fatalf("coverage tested=%d, want >=1", cov.Tested)
	}

	// Path scope matches endpoint under the prefix; still a gap until anchored.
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
	gaps, gapTotal, err = assets.ListApprovedScopeGaps(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if gapTotal != 1 || len(gaps) != 1 || gaps[0].ScopeID != pathScope.ID || gaps[0].Total < 1 {
		t.Fatalf("path scope gaps=%+v total=%d, want only scope %d", gaps, gapTotal, pathScope.ID)
	}
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "/app/login tested"}, 0, "confirmed", "worker", []int64{epID}); err != nil {
		t.Fatal(err)
	}
	if _, total, err := assets.ListApprovedScopeGaps(task.ID, 20); err != nil || total != 0 {
		t.Fatalf("gaps after path fact total=%d err=%v, want 0", total, err)
	}
}

// TestCoverageFiltersAnchorsByCurrentScope pins Pojun-style anchor filtering:
// deleting an approved scope keeps the historical anchors in the database but
// drops them from coverage, even when it was the only scope row. A legacy task
// that never had any scope rows still counts its anchors.
func TestCoverageFiltersAnchorsByCurrentScope(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("r66 anchor filter", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ('in.scope.test','out.other.test')`)
		_ = d.DeleteTask(task.ID)
	})

	var inID, outID int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, root_domain, task_ids, last_seen)
		VALUES ('subdomain','in.scope.test','scope.test','{}'::bigint[],now()) RETURNING id`).Scan(&inID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type, domain, root_domain, task_ids, last_seen)
		VALUES ('subdomain','out.other.test','other.test','{}'::bigint[],now()) RETURNING id`).Scan(&outID); err != nil {
		t.Fatal(err)
	}
	exp := d.Exploration(task.ExplorationID)
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "in scope tested"}, 0, "confirmed", "worker", []int64{inID}); err != nil {
		t.Fatal(err)
	}
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "out of scope tested"}, 0, "confirmed", "worker", []int64{outID}); err != nil {
		t.Fatal(err)
	}

	// No scope row yet, but task now has scope_ever_set=false -> legacy
	// compatibility keeps anchors until a scope row is ever added.
	cov, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 2 || cov.Tested != 2 {
		t.Fatalf("legacy task no-scope coverage=%d/%d, want 2/2", cov.Tested, cov.Denominator)
	}

	sc, err := assets.AddAgentScopeWithPolicy(task.ID, "root_domain", "scope.test", "scope", "manual", ScopeAutoApproveAll)
	if err != nil {
		t.Fatal(err)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 1 || cov.Tested != 1 {
		t.Fatalf("with root scope coverage=%d/%d, want 1/1 (out-of-scope anchor filtered)", cov.Tested, cov.Denominator)
	}

	// Deleting the only scope keeps anchors in DB but removes them from coverage.
	deleted, err := assets.DeleteTaskScope(task.ID, sc.ID)
	if err != nil || !deleted {
		t.Fatalf("delete scope deleted=%v err=%v", deleted, err)
	}
	var anchors int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors ea JOIN exploration_nodes en ON en.id=ea.node_id WHERE en.exploration_id=$1`, task.ExplorationID).Scan(&anchors); err != nil {
		t.Fatal(err)
	}
	if anchors < 2 {
		t.Fatalf("historical anchors deleted, anchors=%d want >=2", anchors)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 0 || cov.Tested != 0 {
		t.Fatalf("after deleting last scope coverage=%d/%d, want 0/0", cov.Tested, cov.Denominator)
	}
}

// TestManualTaskAssetEntersCoverage pins that a manually added test asset is an
// explicit target in coverage even without any scope row, and detaching removes
// it from coverage but keeps the global asset.
func TestManualTaskAssetEntersCoverage(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("r66 manual asset coverage", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE ip = '203.0.113.230'`)
		_ = d.DeleteTask(task.ID)
	})

	assetID, err := assets.UpsertIP(UpsertIPReq{IP: "203.0.113.230"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AttachAssetsToTask(task.ID, []int64{assetID}, "manual test asset"); err != nil {
		t.Fatal(err)
	}
	declared, total, err := assets.QueryDeclaredTaskAssets(task.ID, "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(declared) != 1 || declared[0].ID != assetID || declared[0].TaskSource != "manual" {
		t.Fatalf("declared assets=%+v total=%d, want manual asset %d", declared, total, assetID)
	}
	cov, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 1 || cov.Tested != 0 {
		t.Fatalf("manual asset coverage=%d/%d, want 0/1", cov.Tested, cov.Denominator)
	}
	scoped, err := assets.QueryDSLInScope("203.0.113.230", "", task.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped) != 1 || scoped[0].ID != assetID {
		t.Fatalf("QueryDSLInScope missing manual asset: %+v", scoped)
	}
	detached, err := assets.DetachAssetFromTask(task.ID, assetID)
	if err != nil || !detached {
		t.Fatalf("detach detached=%v err=%v", detached, err)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 0 || cov.Tested != 0 {
		t.Fatalf("after detach coverage=%d/%d, want 0/0", cov.Tested, cov.Denominator)
	}
	var stillExists int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&stillExists); err != nil {
		t.Fatal(err)
	}
	if stillExists != 1 {
		t.Fatalf("global asset removed on detach, count=%d", stillExists)
	}
}

// TestScopeAutoApproveOverridePersistence pins task/project override storage,
// empty-means-inherit semantics and invalid value rejection.
func TestScopeAutoApproveOverridePersistence(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	if v, ok := NormalizeScopeAutoApproveOverride(""); !ok || v != "" {
		t.Fatalf("empty override should mean inherit, got %q ok=%v", v, ok)
	}
	for _, raw := range []string{"standard", "strict", " STRICT "} {
		if v, ok := NormalizeScopeAutoApproveOverride(raw); !ok || v != NormalizeScopeAutoApprove(raw) {
			t.Fatalf("normalize override %q => %q ok=%v", raw, v, ok)
		}
	}
	for _, raw := range []string{"all", "covered", "off", "everything"} {
		if _, ok := NormalizeScopeAutoApproveOverride(raw); ok {
			t.Fatalf("invalid/legacy override %q accepted", raw)
		}
	}

	p, err := d.CreateProject(CreateProjectInput{Name: "r45 scope policy project", ScopeAutoApprove: "standard"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProject(p.ID) })
	if p.ScopeAutoApprove != "standard" {
		t.Fatalf("project override=%q want standard", p.ScopeAutoApprove)
	}

	task, err := d.CreateTaskWithOptions("r45 scope policy task", "goal", TaskCreateOptions{ProjectID: &p.ID, ScopeAutoApprove: "strict"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ScopeAutoApprove != "strict" {
		t.Fatalf("task override=%q want strict", got.ScopeAutoApprove)
	}

	// Inherit-from-project task has empty override; invalid creation value rejected.
	inherit, err := d.CreateTaskWithOptions("r45 scope inherit", "goal", TaskCreateOptions{ProjectID: &p.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(inherit.ID) })
	if inherit.ScopeAutoApprove != "" {
		t.Fatalf("inherit override=%q want empty", inherit.ScopeAutoApprove)
	}
	if _, err := d.CreateTaskWithOptions("r45 scope bad", "goal", TaskCreateOptions{ProjectID: &p.ID, ScopeAutoApprove: "bogus"}); err == nil {
		t.Fatal("invalid task override accepted")
	}
	if _, err := d.CreateTaskWithOptions("r45 scope legacy", "goal", TaskCreateOptions{ProjectID: &p.ID, ScopeAutoApprove: "all"}); err == nil {
		t.Fatal("legacy all override accepted")
	}

	// Project update can set and clear the override.
	clear := ""
	if _, err := d.UpdateProject(p.ID, UpdateProjectPatch{ScopeAutoApprove: &clear}); err != nil {
		t.Fatal(err)
	}
	pp, err := d.GetProject(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pp.ScopeAutoApprove != "" {
		t.Fatalf("project override not cleared: %q", pp.ScopeAutoApprove)
	}

	// Task budget patch: nil leaves value alone; empty string clears; enum sets.
	strict := "strict"
	if _, err := d.UpdateTasksBudget([]int64{task.ID}, TaskBudgetPatch{ScopeAutoApprove: &strict}); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.GetTask(task.ID); g.ScopeAutoApprove != "strict" {
		t.Fatalf("budget patch set=%q want strict", g.ScopeAutoApprove)
	}
	if _, err := d.UpdateTasksBudget([]int64{task.ID}, TaskBudgetPatch{}); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.GetTask(task.ID); g.ScopeAutoApprove != "strict" {
		t.Fatalf("nil patch changed override: %q", g.ScopeAutoApprove)
	}
	if _, err := d.UpdateTasksBudget([]int64{task.ID}, TaskBudgetPatch{ScopeAutoApprove: &clear}); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.GetTask(task.ID); g.ScopeAutoApprove != "" {
		t.Fatalf("empty patch did not clear: %q", g.ScopeAutoApprove)
	}
}
