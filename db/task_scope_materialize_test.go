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

	// Non-HTTP service scope under an approved baseline (standard /24 from task
	// input 203.0.113.202) auto-approves and materializes as 'other' service with
	// its URL preserved, independently gated.
	baseIP, err := assets.UpsertIP(UpsertIPReq{IP: "203.0.113.202", TaskID: task.ID})
	if err != nil {
		t.Fatalf("seed baseline ip: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
VALUES ($1,$2,'task','task input') ON CONFLICT (task_id, asset_id) DO UPDATE SET source='task'`, task.ID, baseIP); err != nil {
		t.Fatalf("attach baseline ip as task input: %v", err)
	}
	tcpScope, err := assets.AddAgentScopeWithPolicy(task.ID, "service", "tcp://203.0.113.202:2375", "docker", "agent", ScopeAutoApproveStandard)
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

// TestApprovedScopeTargetAppearsInDeclaredAssets pins the r44 contract: both
// manually approved and auto-approved scope targets materialize into the task's
// 测试资产 card (source='scope'), an existing global asset is attached instead of
// duplicated, and agent/system provenance writes cannot hide it again.
func TestApprovedScopeTargetAppearsInDeclaredAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("r44 declared scope assets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE url IN ('http://203.0.113.210:8080','tcp://203.0.113.211:2375') OR ip IN ('203.0.113.212')`)
		_ = d.DeleteTask(task.ID)
	})

	// 1) Pending service scope stays out of the card until human approval.
	sc, err := assets.AddAgentScopeWithPolicy(task.ID, "service", "http://203.0.113.210:8080", "manual approval", "agent", ScopeAutoApproveOff)
	if err != nil {
		t.Fatal(err)
	}
	if sc.State != ScopeStatePending {
		t.Fatalf("state=%q want pending", sc.State)
	}
	declared, total, err := assets.QueryDeclaredTaskAssets(task.ID, "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(declared) != 0 {
		t.Fatalf("pending scope leaked into declared assets: %+v", declared)
	}
	if _, ok, err := assets.SetTaskScopeState(task.ID, sc.ID, ScopeStateApproved); err != nil || !ok {
		t.Fatalf("approve ok=%v err=%v", ok, err)
	}
	declared, total, err = assets.QueryDeclaredTaskAssets(task.ID, "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(declared) != 1 || declared[0].ID <= 0 {
		t.Fatalf("approved manual scope not in declared assets: total=%d %+v", total, declared)
	}
	assetID := declared[0].ID
	if declared[0].TaskSource != "scope" {
		t.Fatalf("declared source=%q want scope", declared[0].TaskSource)
	}
	// Agent provenance writes must not downgrade scope.
	if err := assets.SetTaskAssetSource(task.ID, assetID, "agent", "scanned", nil); err != nil {
		t.Fatalf("set source: %v", err)
	}
	declared, _, err = assets.QueryDeclaredTaskAssets(task.ID, "", 200, 0)
	if err != nil || len(declared) != 1 || declared[0].TaskSource != "scope" {
		t.Fatalf("scope source downgraded: %+v err=%v", declared, err)
	}

	// 2) Seed a task-input IP 203.0.113.211 (standard → /24 baseline), then an
	// auto-approved tcp service scope in that /24 shows up immediately.
	baselineIP, err := assets.UpsertIP(UpsertIPReq{IP: "203.0.113.211", TaskID: task.ID})
	if err != nil {
		t.Fatalf("seed baseline ip: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
VALUES ($1,$2,'task','task input') ON CONFLICT (task_id, asset_id) DO UPDATE SET source='task'`, task.ID, baselineIP); err != nil {
		t.Fatalf("attach baseline ip as task input: %v", err)
	}
	tcp, err := assets.AddAgentScopeWithPolicy(task.ID, "service", "tcp://203.0.113.211:2375", "auto approval", "agent", ScopeAutoApproveStandard)
	if err != nil || tcp.State != ScopeStateApproved {
		t.Fatalf("auto scope state=%v err=%v", tcp, err)
	}
	declared, total, err = assets.QueryDeclaredTaskAssets(task.ID, "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundTCP := false
	for _, a := range declared {
		if a.URL == "tcp://203.0.113.211:2375" && a.TaskSource == "scope" {
			foundTCP = true
		}
	}
	if total != 3 || !foundTCP {
		t.Fatalf("auto-approved scope missing from declared assets: total=%d %+v", total, declared)
	}

	// 3) Existing global asset is attached to the task instead of duplicated.
	existing, err := assets.UpsertIP(UpsertIPReq{IP: "203.0.113.212"})
	if err != nil {
		t.Fatalf("seed global asset: %v", err)
	}
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE ip='203.0.113.212'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScopeWithPolicy(task.ID, "ip", "203.0.113.212", "existing ip", "agent", ScopeAutoApproveStandard); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE ip='203.0.113.212'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("existing global IP duplicated: before=%d after=%d", before, after)
	}
	var src string
	if err := d.QueryRow(`SELECT COALESCE(l.source,'') FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=$2`, task.ID, existing).Scan(&src); err != nil {
		t.Fatalf("existing asset not attached: %v", err)
	}
	if src != "scope" {
		t.Fatalf("existing asset link source=%q want scope", src)
	}
	// Re-running materialization stays idempotent (no upsert/side effects counted).
	again := &TaskScope{ID: sc.ID, TaskID: task.ID, Kind: "service", Domain: "203.0.113.210", Value: "http://203.0.113.210:8080", State: ScopeStateApproved}
	if changed, err := assets.EnsureScopeTargetAsset(task.ID, again); err != nil || changed != 0 {
		t.Fatalf("repeat materialization changed=%d err=%v", changed, err)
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
