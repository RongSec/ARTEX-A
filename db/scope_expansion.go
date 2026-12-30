package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ScopeExpansionMeta carries the evidence attached to an agent scope request.
// Zero values mean "not provided" and stay NULL/empty in the request table.
type ScopeExpansionMeta struct {
	ArtifactID int64
	IntentID   int64
	Evidence   string
	Candidate  string
	Port       int
}

// ScopeExpansionRequest is one pending/approved/rejected scope expansion event.
type ScopeExpansionRequest struct {
	ID             int64      `json:"id"`
	TaskID         int64      `json:"task_id"`
	ScopeID        int64      `json:"scope_id"`
	ArtifactID     *int64     `json:"artifact_id,omitempty"`
	ArtifactName   string     `json:"artifact_name,omitempty"`
	IntentID       *int64     `json:"intent_id,omitempty"`
	IntentSummary  string     `json:"intent_summary,omitempty"`
	Kind           string     `json:"kind"`
	Candidate      string     `json:"candidate"`
	Port           int        `json:"port"`
	Evidence       string     `json:"evidence,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Policy         string     `json:"policy"`
	Suggestion     string     `json:"suggestion"`
	State          string     `json:"state"`
	ApprovalMode   string     `json:"approval_mode,omitempty"`
	DecisionNote   string     `json:"decision_note,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	AuditState     string     `json:"audit_state,omitempty"`
	AuditDecision  string     `json:"audit_decision,omitempty"`
	AuditReason    string     `json:"audit_reason,omitempty"`
	AuditModel     string     `json:"audit_model,omitempty"`
	AuditTrace     json.RawMessage `json:"audit_trace,omitempty"`
	AuditAt        *time.Time `json:"audit_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	Scope          *TaskScope `json:"scope,omitempty"`
}

// BuildScopeExpansionSuggestion renders the range an agent request will cover
// under the task policy snapshot (e.g. 1.1.1.1 → 1.1.1.0/24).
func BuildScopeExpansionSuggestion(policy string, ts TaskScope) string {
	rs := ScopeRuleSet{HostPorts: map[string][]int{}}
	rs.AddScope(NormalizeScopeAutoApprove(policy), ts.Kind, ts.Domain, ts.Net, ts.Value)
	return FormatScopeRuleSet(rs)
}

// FormatScopeRuleSet renders a normalized rule set for the approval UI.
func FormatScopeRuleSet(rs ScopeRuleSet) string {
	norm := rs.Normalize()
	var parts []string
	for _, h := range norm.Hosts {
		parts = append(parts, h+"（全端口）")
	}
	for _, r := range norm.RootDomains {
		parts = append(parts, "*."+r+"（全端口，含根域）")
	}
	for _, c := range norm.CIDRs {
		parts = append(parts, c+"（全端口）")
	}
	hosts := make([]string, 0, len(norm.HostPorts))
	for h := range norm.HostPorts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		for _, p := range norm.HostPorts[h] {
			parts = append(parts, net.JoinHostPort(h, strconv.Itoa(p)))
		}
	}
	if len(parts) == 0 {
		return "无有效范围"
	}
	return strings.Join(parts, "、")
}

func truncateScopeRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func nullablePositiveID(id int64) any {
	if id > 0 {
		return id
	}
	return nil
}

func expansionCandidateAndPort(ts TaskScope, meta ScopeExpansionMeta) (string, int) {
	candidate := strings.TrimSpace(meta.Candidate)
	port := meta.Port
	if port < 0 || port > 65535 {
		port = 0
	}
	switch ts.Kind {
	case "service", "url":
		if host, p, hasPort := parseScopeTarget(ts.Value, ts.Domain); host != "" {
			if candidate == "" {
				candidate = ts.Value
			}
			if port == 0 && hasPort {
				port = p
			}
		}
	case "subdomain", "root_domain", "domain":
		if candidate == "" {
			candidate = ts.Domain
		}
		if port == 0 {
			if host, p, hasPort := parseScopeTarget(ts.Value, ts.Domain); host != "" && hasPort {
				port = p
			}
		}
	case "ip", "cidr":
		if candidate == "" {
			candidate = ts.Net
			// 单 IP 在 task_scope 中归一化为 /32；展示与事件合并时还原为 IP 字面量，
			// 避免重复申请（未带 candidate）把原始候选覆盖成 "x.x.x.x/32"。
			if ts.Kind == "ip" {
				if ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(ts.Net)); err == nil && ipNet != nil {
					if ones, bits := ipNet.Mask.Size(); ones == bits {
						candidate = ip.String()
					}
				}
			}
		}
	}
	if candidate == "" {
		switch {
		case ts.Value != "":
			candidate = ts.Value
		case ts.Domain != "":
			candidate = ts.Domain
		default:
			candidate = ts.Net
		}
	}
	return truncateScopeRunes(candidate, 512), port
}

// upsertScopeExpansionRequest creates (or merges into) the pending approval event
// for one pending task_scope row. The partial unique index guarantees at most one
// pending event per task/scope, so duplicate add_task_scope calls do not spam cards.
func (s *AssetStore) upsertScopeExpansionRequest(ts TaskScope, meta ScopeExpansionMeta, policy string) error {
	if ts.ID <= 0 || ts.TaskID <= 0 {
		return nil
	}
	pol := NormalizeScopeAutoApprove(policy)
	candidate, port := expansionCandidateAndPort(ts, meta)
	suggestion := BuildScopeExpansionSuggestion(pol, ts)
	evidence := truncateScopeRunes(meta.Evidence, 8000)
	reason := truncateScopeRunes(ts.Reason, 2000)

	// 合并到已存在的 pending 事件时，仅当对判定有意义的内容发生变化才重新触发 AI 审计；
	// 重复调用 add_task_scope 传入相同内容不重复消耗模型调用。
	resetAudit := true
	var oldArtifact, oldIntent sql.NullInt64
	var oldCandidate, oldEvidence, oldReason, oldPolicy, oldSuggestion string
	var oldPort int
	err := s.db.QueryRow(`
SELECT artifact_id, intent_id, candidate, port, evidence, reason, policy, suggestion
FROM scope_expansion_requests
WHERE task_id=$1 AND scope_id=$2 AND state='pending'`, ts.TaskID, ts.ID).Scan(
		&oldArtifact, &oldIntent, &oldCandidate, &oldPort, &oldEvidence, &oldReason, &oldPolicy, &oldSuggestion)
	switch {
	case err == sql.ErrNoRows:
		resetAudit = true
	case err != nil:
		return err
	default:
		changed := false
		if meta.ArtifactID > 0 && (!oldArtifact.Valid || oldArtifact.Int64 != meta.ArtifactID) {
			changed = true
		}
		if meta.IntentID > 0 && (!oldIntent.Valid || oldIntent.Int64 != meta.IntentID) {
			changed = true
		}
		if candidate != "" && candidate != oldCandidate {
			changed = true
		}
		if port > 0 && port != oldPort {
			changed = true
		}
		if evidence != "" && evidence != oldEvidence {
			changed = true
		}
		if reason != "" && reason != oldReason {
			changed = true
		}
		if pol != oldPolicy || suggestion != oldSuggestion {
			changed = true
		}
		resetAudit = changed
	}

	_, err = s.db.Exec(`
INSERT INTO scope_expansion_requests
  (task_id, scope_id, artifact_id, intent_id, kind, candidate, port, evidence, reason, policy, suggestion, state, audit_state)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending','pending')
ON CONFLICT (task_id, scope_id) WHERE state = 'pending'
DO UPDATE SET
  artifact_id = COALESCE(EXCLUDED.artifact_id, scope_expansion_requests.artifact_id),
  intent_id = COALESCE(EXCLUDED.intent_id, scope_expansion_requests.intent_id),
  candidate = CASE WHEN EXCLUDED.candidate <> '' THEN EXCLUDED.candidate ELSE scope_expansion_requests.candidate END,
  port = CASE WHEN EXCLUDED.port > 0 THEN EXCLUDED.port ELSE scope_expansion_requests.port END,
  evidence = CASE WHEN EXCLUDED.evidence <> '' THEN EXCLUDED.evidence ELSE scope_expansion_requests.evidence END,
  reason = CASE WHEN EXCLUDED.reason <> '' THEN EXCLUDED.reason ELSE scope_expansion_requests.reason END,
  policy = EXCLUDED.policy,
  suggestion = EXCLUDED.suggestion,
  audit_state = CASE WHEN $12 THEN 'pending' ELSE scope_expansion_requests.audit_state END,
  audit_decision = CASE WHEN $12 THEN '' ELSE scope_expansion_requests.audit_decision END,
  audit_reason = CASE WHEN $12 THEN '' ELSE scope_expansion_requests.audit_reason END,
  audit_model = CASE WHEN $12 THEN '' ELSE scope_expansion_requests.audit_model END,
  audit_trace = CASE WHEN $12 THEN '{}'::jsonb ELSE scope_expansion_requests.audit_trace END,
  audit_at = CASE WHEN $12 THEN NULL ELSE scope_expansion_requests.audit_at END,
  updated_at = now()`,
		ts.TaskID, ts.ID, nullablePositiveID(meta.ArtifactID), nullablePositiveID(meta.IntentID),
		ts.Kind, candidate, port, evidence, reason, pol, suggestion, resetAudit)
	return err
}

// TaskArtifactExists validates an artifact_id supplied by an agent scope request.
func (s *AssetStore) TaskArtifactExists(taskID, artifactID int64) (bool, error) {
	if taskID <= 0 || artifactID <= 0 {
		return false, nil
	}
	var ok bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_artifacts WHERE task_id=$1 AND id=$2)`, taskID, artifactID).Scan(&ok)
	return ok, err
}

const scopeExpansionSelect = `
SELECT r.id, r.task_id, r.scope_id, r.artifact_id, COALESCE(ta.name,''),
       r.intent_id, COALESCE(en.payload->>'summary',''), r.kind, r.candidate, r.port,
       r.evidence, r.reason, r.policy, r.suggestion, r.state, r.approval_mode, r.decision_note,
       r.decided_at, r.audit_state, r.audit_decision, r.audit_reason, r.audit_model, r.audit_trace, r.audit_at,
       r.created_at, r.updated_at,
       ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.value,''),
       COALESCE(ts.source,''), COALESCE(ts.state,'approved'), COALESCE(ts.reason,''), COALESCE(ts.exact_only,false)
FROM scope_expansion_requests r
JOIN task_scope ts ON ts.id = r.scope_id
LEFT JOIN task_artifacts ta ON ta.id = r.artifact_id
LEFT JOIN exploration_nodes en ON en.id = r.intent_id AND en.kind = 'intent'`

type scopeExpansionScanner interface {
	Scan(dest ...any) error
}

func scanScopeExpansionRequest(sc scopeExpansionScanner) (*ScopeExpansionRequest, error) {
	var out ScopeExpansionRequest
	var artifactID, intentID sql.NullInt64
	var decidedAt, auditAt sql.NullTime
	var auditTrace []byte
	var scope TaskScope
	var exactOnly bool
	if err := sc.Scan(
		&out.ID, &out.TaskID, &out.ScopeID, &artifactID, &out.ArtifactName,
		&intentID, &out.IntentSummary, &out.Kind, &out.Candidate, &out.Port,
		&out.Evidence, &out.Reason, &out.Policy, &out.Suggestion, &out.State, &out.ApprovalMode, &out.DecisionNote,
		&decidedAt, &out.AuditState, &out.AuditDecision, &out.AuditReason, &out.AuditModel, &auditTrace, &auditAt,
		&out.CreatedAt, &out.UpdatedAt,
		&scope.Kind, &scope.Domain, &scope.Net, &scope.Value,
		&scope.Source, &scope.State, &scope.Reason, &exactOnly,
	); err != nil {
		return nil, err
	}
	if artifactID.Valid && artifactID.Int64 > 0 {
		v := artifactID.Int64
		out.ArtifactID = &v
	}
	if intentID.Valid && intentID.Int64 > 0 {
		v := intentID.Int64
		out.IntentID = &v
	}
	if decidedAt.Valid {
		t := decidedAt.Time
		out.DecidedAt = &t
	}
	if auditAt.Valid {
		t := auditAt.Time
		out.AuditAt = &t
	}
	if len(auditTrace) > 0 {
		out.AuditTrace = append(json.RawMessage(nil), auditTrace...)
	}
	scope.ID = out.ScopeID
	scope.TaskID = out.TaskID
	scope.ExactOnly = exactOnly
	out.Scope = &scope
	return &out, nil
}

// ListScopeExpansionRequests returns approval events, newest pending first.
// taskID<=0 lists all tasks. state empty/"all" lists all states.
func (s *AssetStore) ListScopeExpansionRequests(taskID int64, state string, page, pageSize int) ([]ScopeExpansionRequest, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	state = strings.ToLower(strings.TrimSpace(state))
	if state == "all" {
		state = ""
	}
	args := []any{}
	where := []string{"1=1"}
	if taskID > 0 {
		args = append(args, taskID)
		where = append(where, fmt.Sprintf("r.task_id = $%d", len(args)))
	}
	if state != "" {
		args = append(args, state)
		where = append(where, fmt.Sprintf("r.state = $%d", len(args)))
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM scope_expansion_requests r WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, 0, err
	}
	pendingArgs := []any{}
	pendingWhere := "r.state = 'pending'"
	if taskID > 0 {
		pendingArgs = append(pendingArgs, taskID)
		pendingWhere += " AND r.task_id = $1"
	}
	var pending int
	if err := s.db.QueryRow(`SELECT count(*) FROM scope_expansion_requests r WHERE `+pendingWhere, pendingArgs...).Scan(&pending); err != nil {
		return nil, 0, 0, err
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(scopeExpansionSelect+` WHERE `+whereSQL+
		fmt.Sprintf(` ORDER BY CASE WHEN r.state = 'pending' THEN 0 ELSE 1 END, r.created_at DESC, r.id DESC LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2), pageArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	out := []ScopeExpansionRequest{}
	for rows.Next() {
		req, err := scanScopeExpansionRequest(rows)
		if err != nil {
			return nil, 0, 0, err
		}
		out = append(out, *req)
	}
	return out, total, pending, rows.Err()
}

// GetScopeExpansionRequest loads one event by id.
func (s *AssetStore) GetScopeExpansionRequest(id int64) (*ScopeExpansionRequest, error) {
	row := s.db.QueryRow(scopeExpansionSelect+` WHERE r.id = $1`, id)
	req, err := scanScopeExpansionRequest(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return req, err
}

// DecideScopeExpansion approves/rejects a pending expansion event atomically.
// decision: approve (建议范围) | approve_exact (仅精确值) | reject.
// The task_scope row is updated in the same transaction; scope exact_only=true
// makes subsequent baseline/egress expansion treat that row as strict.
func (s *AssetStore) DecideScopeExpansion(requestID int64, decision, note string) (ScopeExpansionRequest, TaskScope, bool, error) {
	decision = strings.ToLower(strings.TrimSpace(decision))
	var nextScopeState, approvalMode string
	var exactOnly bool
	switch decision {
	case "approve", "suggested":
		nextScopeState, approvalMode = ScopeStateApproved, "suggested"
	case "approve_exact", "exact":
		nextScopeState, approvalMode, exactOnly = ScopeStateApproved, "exact", true
	case "reject", "rejected":
		nextScopeState, approvalMode = ScopeStateRejected, ""
	default:
		return ScopeExpansionRequest{}, TaskScope{}, false, fmt.Errorf("decision 仅支持 approve / approve_exact / reject")
	}
	note = truncateScopeRunes(note, 2000)
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ScopeExpansionRequest{}, TaskScope{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var taskID, scopeID int64
	var curState string
	err = tx.QueryRowContext(ctx, `SELECT task_id, scope_id, state FROM scope_expansion_requests WHERE id=$1 FOR UPDATE`, requestID).Scan(&taskID, &scopeID, &curState)
	if err == sql.ErrNoRows {
		return ScopeExpansionRequest{}, TaskScope{}, false, nil
	}
	if err != nil {
		return ScopeExpansionRequest{}, TaskScope{}, false, err
	}
	if curState != ScopeStatePending {
		return ScopeExpansionRequest{}, TaskScope{}, false, nil
	}
	var ts TaskScope
	var companyID int64
	err = tx.QueryRowContext(ctx, `
SELECT id, task_id, kind, COALESCE(company_id,0), COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''),
       COALESCE(source,''), COALESCE(state,'approved'), COALESCE(reason,''), COALESCE(exact_only,false)
FROM task_scope WHERE id=$1 FOR UPDATE`, scopeID).Scan(
		&ts.ID, &ts.TaskID, &ts.Kind, &companyID, &ts.Domain, &ts.Net, &ts.Value,
		&ts.Source, &ts.State, &ts.Reason, &ts.ExactOnly)
	if err == sql.ErrNoRows {
		return ScopeExpansionRequest{}, TaskScope{}, false, nil
	}
	if err != nil {
		return ScopeExpansionRequest{}, TaskScope{}, false, err
	}
	if companyID > 0 {
		ts.CompanyID = &companyID
	}
	if ts.State != ScopeStatePending {
		return ScopeExpansionRequest{}, TaskScope{}, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_scope SET state=$2, exact_only=$3 WHERE id=$1`, scopeID, nextScopeState, exactOnly); err != nil {
		return ScopeExpansionRequest{}, TaskScope{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE scope_expansion_requests
SET state=$2, approval_mode=$3, decision_note=$4, decided_at=now(), updated_at=now()
WHERE id=$1`, requestID, nextScopeState, approvalMode, note); err != nil {
		return ScopeExpansionRequest{}, TaskScope{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return ScopeExpansionRequest{}, TaskScope{}, false, err
	}
	ts.State = nextScopeState
	ts.ExactOnly = exactOnly
	req, err := s.GetScopeExpansionRequest(requestID)
	if err != nil || req == nil {
		return ScopeExpansionRequest{ID: requestID, TaskID: taskID, ScopeID: scopeID, State: nextScopeState}, ts, true, err
	}
	return *req, ts, true, nil
}

// PendingScopeExpansionForTarget finds the pending approval event whose candidate
// (or policy-expanded suggestion) covers an attempted host:port. Used by egress
// to return "范围扩张待审批 #id" instead of a generic out-of-scope block.
func (s *AssetStore) PendingScopeExpansionForTarget(taskID int64, host string, port int) (int64, string, bool, error) {
	host = canonicalScopeHost(host)
	if taskID <= 0 || host == "" {
		return 0, "", false, nil
	}
	rows, err := s.db.Query(`
SELECT r.id, r.policy, r.suggestion, ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.value,'')
FROM scope_expansion_requests r
JOIN task_scope ts ON ts.id = r.scope_id
WHERE r.task_id=$1 AND r.state='pending' AND COALESCE(ts.state,'')='pending'
ORDER BY r.id`, taskID)
	if err != nil {
		return 0, "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var policy, suggestion, kind, domain, netStr, value string
		if err := rows.Scan(&id, &policy, &suggestion, &kind, &domain, &netStr, &value); err != nil {
			return 0, "", false, err
		}
		for _, pol := range []string{NormalizeScopeAutoApprove(policy), ScopeAutoApproveStrict} {
			rs := ScopeRuleSet{HostPorts: map[string][]int{}}
			rs.AddScope(pol, kind, domain, netStr, value)
			if rs.AllowsTarget(host, port) {
				return id, suggestion, true, nil
			}
		}
	}
	return 0, "", false, rows.Err()
}

// AllowsTarget reports whether a normalized rule set permits host:port.
func (rs ScopeRuleSet) AllowsTarget(host string, port int) bool {
	norm := rs.Normalize()
	host = canonicalScopeHost(host)
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range norm.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
				return true
			}
		}
	}
	for _, h := range norm.Hosts {
		if canonicalScopeHost(h) == host {
			return true
		}
	}
	for _, r := range norm.RootDomains {
		r = canonicalScopeHost(r)
		if r != "" && (host == r || strings.HasSuffix(host, "."+r)) {
			return true
		}
	}
	if ports, ok := norm.HostPorts[host]; ok {
		for _, p := range ports {
			if p == port {
				return true
			}
		}
	}
	return false
}

// ResetStaleScopeExpansionAudits re-queues claims left in 'running' by a previous
// server process. Called once at startup before the audit worker loop starts.
func (s *AssetStore) ResetStaleScopeExpansionAudits() (int64, error) {
	res, err := s.db.Exec(`
UPDATE scope_expansion_requests
SET audit_state='pending', audit_decision='', audit_reason='', audit_model='', audit_trace='{}'::jsonb, audit_at=NULL, updated_at=now()
WHERE state='pending' AND audit_state='running'`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ListPendingScopeExpansionAuditIDs returns queued pending events in FIFO order.
func (s *AssetStore) ListPendingScopeExpansionAuditIDs(limit int) ([]int64, error) {
	if limit <= 0 || limit > 50 {
		limit = 8
	}
	rows, err := s.db.Query(`
SELECT id FROM scope_expansion_requests
WHERE state='pending' AND audit_state='pending'
ORDER BY created_at ASC, id ASC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListExpiredPendingScopeExpansionIDs returns still-pending events created at or
// before cutoff, oldest first. Used by the approval-timeout sweeper.
func (s *AssetStore) ListExpiredPendingScopeExpansionIDs(cutoff time.Time, limit int) ([]int64, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.Query(`
SELECT id FROM scope_expansion_requests
WHERE state='pending' AND created_at <= $1
ORDER BY created_at ASC, id ASC
LIMIT $2`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ClaimScopeExpansionAudit atomically moves one event from pending→running so
// multiple workers/ticks never audit the same pending request twice.
func (s *AssetStore) ClaimScopeExpansionAudit(id int64) (bool, error) {
	res, err := s.db.Exec(`
UPDATE scope_expansion_requests
SET audit_state='running', audit_at=now(), updated_at=now()
WHERE id=$1 AND state='pending' AND audit_state='pending'`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecordScopeExpansionAudit stores the model audit outcome without changing the
// human approval state. decision empty for failed/skipped runs. Optional trace
// is the evidence/chain JSON produced by the agentic auditor.
func (s *AssetStore) RecordScopeExpansionAudit(id int64, state, decision, reason, model string, trace ...json.RawMessage) error {
	state = strings.ToLower(strings.TrimSpace(state))
	switch state {
	case "pending", "running", "done", "failed", "skipped":
	default:
		state = "failed"
	}
	decision = strings.ToLower(strings.TrimSpace(decision))
	reason = truncateScopeRunes(reason, 2000)
	model = truncateScopeRunes(model, 200)
	traceText := "{}"
	if len(trace) > 0 && len(bytes.TrimSpace(trace[0])) > 0 && json.Valid(trace[0]) {
		traceText = string(trace[0])
	}
	_, err := s.db.Exec(`
UPDATE scope_expansion_requests
SET audit_state=$2, audit_decision=$3, audit_reason=$4, audit_model=$5, audit_trace=$6::jsonb, audit_at=now(), updated_at=now()
WHERE id=$1`, id, state, decision, reason, model, traceText)
	return err
}

// backfillScopeExpansionRequests creates minimal events for pending task_scope
// rows that predate this table (idempotent on every startup).
func (d *DB) backfillScopeExpansionRequests() error {
	rows, err := d.Query(`
SELECT ts.task_id, ts.id, ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.value,''),
       COALESCE(ts.reason,''),
       COALESCE(NULLIF(t.scope_auto_approve,''), NULLIF(p.scope_auto_approve,''), 'standard')
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id
LEFT JOIN projects p ON p.id = t.project_id
WHERE COALESCE(ts.state,'') = 'pending'
  AND NOT EXISTS (
    SELECT 1 FROM scope_expansion_requests r
    WHERE r.task_id = ts.task_id AND r.scope_id = ts.id AND r.state = 'pending'
  )`)
	if err != nil {
		return err
	}
	type pendingRow struct {
		ts     TaskScope
		policy string
	}
	var pending []pendingRow
	for rows.Next() {
		var pr pendingRow
		if err := rows.Scan(&pr.ts.TaskID, &pr.ts.ID, &pr.ts.Kind, &pr.ts.Domain, &pr.ts.Net, &pr.ts.Value, &pr.ts.Reason, &pr.policy); err != nil {
			rows.Close()
			return err
		}
		pr.ts.State = ScopeStatePending
		pending = append(pending, pr)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	as := d.Assets()
	for _, pr := range pending {
		if err := as.upsertScopeExpansionRequest(pr.ts, ScopeExpansionMeta{}, pr.policy); err != nil {
			log.Printf("[scope-expansion] backfill task=%d scope=%d: %v", pr.ts.TaskID, pr.ts.ID, err)
		}
	}
	return nil
}