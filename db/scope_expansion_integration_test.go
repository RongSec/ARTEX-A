package db

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestScopeExpansionApprovalFlow is an opt-in integration test against a real
// PostgreSQL database (specified by ARTEX_PG_DSN) with a disposable task id in
// ARTEX_SCOPE_TEST_TASK_ID. It verifies pending event creation/dedupe, evidence
// fields, exact-only approval isolation, suggested approval and rejection reuse.
func TestScopeExpansionApprovalFlow(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil || strings.TrimSpace(dsn) == "" {
		t.Skip("no PG DSN configured")
	}
	taskID, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("ARTEX_SCOPE_TEST_TASK_ID")), 10, 64)
	if taskID <= 0 {
		t.Skip("ARTEX_SCOPE_TEST_TASK_ID not set")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	as := d.Assets()

	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND source='agent'`, taskID)
	}
	cleanup()
	t.Cleanup(cleanup)

	// Explicit manual baseline outside the candidate TEST-NET ranges.
	if _, err := as.AddAgentScopeWithPolicyMeta(taskID, "service", "http://192.168.225.28:8802/", "test baseline", "manual", ScopeAutoApproveStandard, ScopeExpansionMeta{}); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatalf("task exploration: %v", err)
	}
	intentID, err := d.Exploration(expID).AddIntent(map[string]any{"summary": "范围扩张审批测试意图"}, 0, nil, "test")
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE exploration_nodes SET state='deleted' WHERE id=$1 AND kind='intent'`, intentID)
	})
	artID, err := d.SaveTaskArtifact(context.Background(), SaveTaskArtifactReq{
		TaskID: taskID, Kind: "source", Name: "scope-expansion-test.zip", Origin: "uploaded",
		Path: "/tmp/scope-expansion-test.zip", SizeBytes: 12, SHA256: "scope-expansion-test-sha", Meta: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("save artifact: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_artifacts WHERE id=$1`, artID) })

	// 1) Out-of-baseline IP with standard policy -> pending /24 suggestion.
	meta1 := ScopeExpansionMeta{
		ArtifactID: artID, IntentID: intentID,
		Evidence: "src/config/app.yml:42\nupstream: 198.51.100.23", Candidate: "198.51.100.23",
	}
	ts1, err := as.AddAgentScopeWithPolicyMeta(taskID, "ip", "198.51.100.23", "源码中发现外部 API 主机", "agent", ScopeAutoApproveStandard, meta1)
	if err != nil {
		t.Fatalf("add pending IP: %v", err)
	}
	if ts1.State != ScopeStatePending || ts1.ID <= 0 {
		t.Fatalf("IP scope state=%q id=%d, want pending", ts1.State, ts1.ID)
	}
	// Duplicate pending request must merge (same scope/request id, updated evidence).
	meta2 := ScopeExpansionMeta{ArtifactID: artID, IntentID: intentID, Evidence: "src/config/app.yml:42\nupdated evidence"}
	ts1b, err := as.AddAgentScopeWithPolicyMeta(taskID, "ip", "198.51.100.23", "重复申请", "agent", ScopeAutoApproveStandard, meta2)
	if err != nil {
		t.Fatalf("dedupe pending IP: %v", err)
	}
	if ts1b.ID != ts1.ID || ts1b.State != ScopeStatePending {
		t.Fatalf("dedupe changed scope: id=%d state=%q, want id=%d pending", ts1b.ID, ts1b.State, ts1.ID)
	}
	items, total, pendingCount, err := as.ListScopeExpansionRequests(taskID, ScopeStatePending, 1, 50)
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	var req1 *ScopeExpansionRequest
	for i := range items {
		if items[i].ScopeID == ts1.ID {
			if req1 != nil {
				t.Fatalf("duplicate pending requests for scope %d (total=%d)", ts1.ID, total)
			}
			req1 = &items[i]
		}
	}
	if req1 == nil {
		t.Fatalf("pending request for scope %d not found (total=%d pending=%d items=%+v)", ts1.ID, total, pendingCount, items)
	}
	if req1.Policy != ScopeAutoApproveStandard || !strings.Contains(req1.Suggestion, "198.51.100.0/24") {
		t.Fatalf("policy/suggestion=%q %q, want standard and /24", req1.Policy, req1.Suggestion)
	}
	if req1.ArtifactID == nil || *req1.ArtifactID != artID || req1.ArtifactName != "scope-expansion-test.zip" {
		t.Fatalf("artifact fields=%v/%q want %d / name", req1.ArtifactID, req1.ArtifactName, artID)
	}
	if req1.IntentID == nil || *req1.IntentID != intentID || !strings.Contains(req1.IntentSummary, "范围扩张审批测试意图") {
		t.Fatalf("intent fields=%v/%q want %d / summary", req1.IntentID, req1.IntentSummary, intentID)
	}
	if !strings.Contains(req1.Evidence, "updated evidence") || req1.Candidate != "198.51.100.23" {
		t.Fatalf("evidence/candidate=%q/%q", req1.Evidence, req1.Candidate)
	}
	// Pending target lookup matches and pending target is NOT allowed yet.
	if id, sug, ok, err := as.PendingScopeExpansionForTarget(taskID, "198.51.100.23", 80); err != nil || !ok || id != req1.ID || !strings.Contains(sug, "/24") {
		t.Fatalf("pending lookup = id:%d sug:%q ok:%v err:%v", id, sug, ok, err)
	}
	rsPending, _, err := as.LoadTaskScopeRuleSet(taskID, ScopeAutoApproveStandard, false)
	if err != nil {
		t.Fatalf("load rules pending: %v", err)
	}
	if rsPending.AllowsTarget("198.51.100.23", 80) {
		t.Fatal("pending scope must not enter allowlist before approval")
	}

	// 1b) AI audit queue semantics: new pending is queued; claim is exclusive;
	// recording a verdict does not decide the request; identical merge keeps the
	// audit result, changed evidence re-queues and clears old result.
	if req1.AuditState != "pending" {
		t.Fatalf("new pending audit_state=%q want pending", req1.AuditState)
	}
	if ok, err := as.ClaimScopeExpansionAudit(req1.ID); err != nil || !ok {
		t.Fatalf("first claim: ok=%v err=%v", ok, err)
	}
	if ok, err := as.ClaimScopeExpansionAudit(req1.ID); err != nil || ok {
		t.Fatalf("second claim must fail: ok=%v err=%v", ok, err)
	}
	if err := as.RecordScopeExpansionAudit(req1.ID, "done", "ask_human", "证据不足", "test-model"); err != nil {
		t.Fatalf("record audit: %v", err)
	}
	got1, err := as.GetScopeExpansionRequest(req1.ID)
	if err != nil || got1 == nil {
		t.Fatalf("reload audit request: %v", err)
	}
	if got1.State != ScopeStatePending || got1.AuditState != "done" || got1.AuditDecision != "ask_human" || got1.AuditReason != "证据不足" || got1.AuditModel != "test-model" {
		t.Fatalf("audit fields state=%q audit=%q/%q/%q/%q", got1.State, got1.AuditState, got1.AuditDecision, got1.AuditReason, got1.AuditModel)
	}
	// Same content merged again must not reset the finished audit.
	if _, err := as.AddAgentScopeWithPolicyMeta(taskID, "ip", "198.51.100.23", "重复申请", "agent", ScopeAutoApproveStandard, meta2); err != nil {
		t.Fatalf("re-merge identical: %v", err)
	}
	got1, _ = as.GetScopeExpansionRequest(req1.ID)
	if got1 == nil || got1.AuditState != "done" || got1.AuditDecision != "ask_human" {
		t.Fatalf("identical merge reset audit: %+v", got1)
	}
	// Changed evidence re-queues and clears the stale result.
	meta3 := ScopeExpansionMeta{ArtifactID: artID, IntentID: intentID, Evidence: "src/config/app.yml:43\nnew evidence"}
	if _, err := as.AddAgentScopeWithPolicyMeta(taskID, "ip", "198.51.100.23", "重复申请", "agent", ScopeAutoApproveStandard, meta3); err != nil {
		t.Fatalf("merge changed evidence: %v", err)
	}
	got1, _ = as.GetScopeExpansionRequest(req1.ID)
	if got1 == nil || got1.AuditState != "pending" || got1.AuditDecision != "" || got1.AuditReason != "" || got1.Evidence != meta3.Evidence {
		t.Fatalf("changed evidence audit reset wrong: %+v", got1)
	}
	if ok, err := as.ClaimScopeExpansionAudit(req1.ID); err != nil || !ok {
		t.Fatalf("claim after requeue: ok=%v err=%v", ok, err)
	}
	if _, err := as.ResetStaleScopeExpansionAudits(); err != nil {
		t.Fatalf("reset stale: %v", err)
	}
	got1, _ = as.GetScopeExpansionRequest(req1.ID)
	if got1 == nil || got1.AuditState != "pending" {
		t.Fatalf("stale running audit not requeued: %+v", got1)
	}

	// 2) Approve exact only -> .23 allowed, .24 NOT allowed.
	reqDec, scopeDec, ok, err := as.DecideScopeExpansion(req1.ID, "approve_exact", "仅精确 IP")
	if err != nil || !ok {
		t.Fatalf("approve_exact: ok=%v err=%v", ok, err)
	}
	if reqDec.State != ScopeStateApproved || reqDec.ApprovalMode != "exact" || !scopeDec.ExactOnly {
		t.Fatalf("approve_exact result req=%q/%q scope.exact=%v", reqDec.State, reqDec.ApprovalMode, scopeDec.ExactOnly)
	}
	if _, _, ok2, _ := as.DecideScopeExpansion(req1.ID, "approve", ""); ok2 {
		t.Fatal("deciding an already decided request must fail")
	}
	rsExact, _, err := as.LoadTaskScopeRuleSet(taskID, ScopeAutoApproveStandard, false)
	if err != nil {
		t.Fatalf("load rules exact: %v", err)
	}
	if !rsExact.AllowsTarget("198.51.100.23", 80) {
		t.Fatal("exact-approved IP must be allowed on all ports")
	}
	if rsExact.AllowsTarget("198.51.100.24", 80) {
		t.Fatal("exact-only approval must not expand to /24")
	}

	// 3) Service URL with port -> suggestion is exact host:port; approve suggested.
	ts3, err := as.AddAgentScopeWithPolicyMeta(taskID, "service", "http://203.0.113.55:8899/", "发现新管理端口", "agent", ScopeAutoApproveStandard,
		ScopeExpansionMeta{Evidence: "nmap: 203.0.113.55:8899 open"})
	if err != nil {
		t.Fatalf("add pending service: %v", err)
	}
	if ts3.State != ScopeStatePending {
		t.Fatalf("service state=%q want pending", ts3.State)
	}
	items, _, _, err = as.ListScopeExpansionRequests(taskID, ScopeStatePending, 1, 50)
	if err != nil {
		t.Fatalf("list pending service: %v", err)
	}
	var req3 *ScopeExpansionRequest
	for i := range items {
		if items[i].ScopeID == ts3.ID {
			req3 = &items[i]
		}
	}
	if req3 == nil {
		t.Fatalf("pending service request not found")
	}
	if req3.Candidate != "http://203.0.113.55:8899" || req3.Port != 8899 || req3.Suggestion != "203.0.113.55:8899" {
		t.Fatalf("service request candidate=%q port=%d suggestion=%q", req3.Candidate, req3.Port, req3.Suggestion)
	}
	if id, _, ok, err := as.PendingScopeExpansionForTarget(taskID, "203.0.113.55", 8899); err != nil || !ok || id != req3.ID {
		t.Fatalf("pending lookup port: id=%d ok=%v err=%v", id, ok, err)
	}
	if _, _, ok, err := as.PendingScopeExpansionForTarget(taskID, "203.0.113.55", 8898); err != nil || ok {
		t.Fatalf("pending lookup wrong port should miss: ok=%v err=%v", ok, err)
	}
	req3Dec, scope3Dec, ok, err := as.DecideScopeExpansion(req3.ID, "approve", "")
	if err != nil || !ok || req3Dec.State != ScopeStateApproved || req3Dec.ApprovalMode != "suggested" || scope3Dec.ExactOnly {
		t.Fatalf("approve suggested: ok=%v err=%v req=%+v", ok, err, req3Dec)
	}
	rsSvc, _, err := as.LoadTaskScopeRuleSet(taskID, ScopeAutoApproveStandard, false)
	if err != nil {
		t.Fatalf("load rules service: %v", err)
	}
	if !rsSvc.AllowsTarget("203.0.113.55", 8899) || rsSvc.AllowsTarget("203.0.113.55", 8898) {
		t.Fatalf("service port scope allowance wrong: 8899=%v 8898=%v", rsSvc.AllowsTarget("203.0.113.55", 8899), rsSvc.AllowsTarget("203.0.113.55", 8898))
	}

	// 4) Reject -> same candidate stays rejected and never creates another pending card.
	ts4, err := as.AddAgentScopeWithPolicyMeta(taskID, "service", "http://203.0.113.77:8898/admin", "候选管理端", "agent", ScopeAutoApproveStandard,
		ScopeExpansionMeta{Evidence: "curl -I output"})
	if err != nil || ts4.State != ScopeStatePending {
		t.Fatalf("add reject candidate: state=%q err=%v", ts4.State, err)
	}
	var req4ID int64
	items, _, _, _ = as.ListScopeExpansionRequests(taskID, ScopeStatePending, 1, 50)
	for _, it := range items {
		if it.ScopeID == ts4.ID {
			req4ID = it.ID
		}
	}
	if req4ID == 0 {
		t.Fatal("pending request for reject candidate not found")
	}
	req4Dec, _, ok, err := as.DecideScopeExpansion(req4ID, "reject", "超出授权")
	if err != nil || !ok || req4Dec.State != ScopeStateRejected || req4Dec.DecisionNote != "超出授权" {
		t.Fatalf("reject: ok=%v err=%v req=%+v", ok, err, req4Dec)
	}
	ts4b, err := as.AddAgentScopeWithPolicyMeta(taskID, "service", "http://203.0.113.77:8898/admin", "再次申请", "agent", ScopeAutoApproveStandard,
		ScopeExpansionMeta{Evidence: "again"})
	if err != nil {
		t.Fatalf("re-add rejected: %v", err)
	}
	if ts4b.State != ScopeStateRejected {
		t.Fatalf("re-add rejected candidate state=%q, want rejected", ts4b.State)
	}
	var reqCount int
	if err := d.QueryRow(`SELECT count(*) FROM scope_expansion_requests WHERE task_id=$1 AND scope_id=$2`, taskID, ts4.ID).Scan(&reqCount); err != nil {
		t.Fatalf("count reject requests: %v", err)
	}
	if reqCount != 1 {
		t.Fatalf("reject requests=%d want 1", reqCount)
	}
}