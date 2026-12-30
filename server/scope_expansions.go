package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// scopeExpansionList lists scope expansion approval events.
// GET /api/scope-expansions?task_id=&state=&page=&page_size=
func (s *Server) scopeExpansionList(w http.ResponseWriter, r *http.Request) {
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	q := r.URL.Query()
	var taskID int64
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, 400, "invalid task_id")
			return
		}
		taskID = id
	}
	state := strings.TrimSpace(q.Get("state"))
	if state == "" {
		state = "all"
	}
	page := atoiDefault(q.Get("page"), 1)
	pageSize := atoiDefault(q.Get("page_size"), 20)
	items, total, pending, err := as.ListScopeExpansionRequests(taskID, state, page, pageSize)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"items":         items,
		"total":         total,
		"page":          page,
		"page_size":     pageSize,
		"pending_count": pending,
	})
}

// scopeExpansionDecide approves/rejects one scope expansion event.
// POST /api/scope-expansions/{id}/decide  {"decision":"approve|approve_exact|reject","note":"..."}
func (s *Server) scopeExpansionDecide(w http.ResponseWriter, r *http.Request) {
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	reqID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || reqID <= 0 {
		writeErr(w, 400, "invalid request id")
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	switch decision {
	case "approve", "approve_exact", "reject":
	default:
		writeErr(w, 400, "decision 仅支持 approve / approve_exact / reject")
		return
	}
	req, ts, ok, err := as.DecideScopeExpansion(reqID, decision, body.Note)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "范围扩张申请不存在或已处理")
		return
	}
	s.recordScopeExpansionOutcome(req, ts, decision, "human")
	writeJSON(w, 200, map[string]any{"request": req, "scope": ts})
}

// recordScopeExpansionOutcome writes the audit event and wakes the planner after
// a human or AI decision has been committed by DecideScopeExpansion.
func (s *Server) recordScopeExpansionOutcome(req db.ScopeExpansionRequest, ts db.TaskScope, decision, actor string) {
	eventKind := "scope_expansion_" + req.State
	meta := map[string]any{
		"request_id": req.ID, "scope_id": req.ScopeID, "kind": req.Kind, "candidate": req.Candidate,
		"port": req.Port, "policy": req.Policy, "suggestion": req.Suggestion, "state": req.State,
		"approval_mode": req.ApprovalMode, "decision_note": req.DecisionNote,
		"artifact_id": req.ArtifactID, "intent_id": req.IntentID,
		"scope_kind": ts.Kind, "scope_domain": ts.Domain, "scope_net": ts.Net, "scope_value": ts.Value,
		"exact_only": ts.ExactOnly, "actor": actor,
	}
	prefix := "范围扩张审批"
	if actor == "ai" {
		prefix = "范围扩张 AI 审计"
	}
	if actor == "timeout" {
		prefix = "范围扩张审批超时"
	}
	msg := fmt.Sprintf("%s #%d：%s → %s（策略 %s）", prefix, req.ID, req.Candidate, req.State, req.Policy)
	switch decision {
	case "approve":
		msg += "，批准建议范围：" + req.Suggestion
	case "approve_exact":
		msg += "，仅批准精确值"
	}
	if strings.TrimSpace(req.DecisionNote) != "" {
		msg += "；备注：" + req.DecisionNote
	}
	if s.m.PG() != nil {
		_ = s.m.PG().RecordHoneypotEvent(req.TaskID, eventKind, msg, meta)
	}
	if req.State == db.ScopeStateApproved {
		if t, found := s.m.Task(strconv.FormatInt(req.TaskID, 10)); found && t != nil {
			modeLabel := "建议范围"
			if req.ApprovalMode == "exact" {
				modeLabel = "仅精确值"
			}
			by := ""
			if actor == "ai" {
				by = "AI 审计"
			}
			if actor == "timeout" {
				by = "审批超时"
			}
			t.NotifyScopeChange("scope_approved", fmt.Sprintf("范围扩张申请 #%d 已批准（%s%s）：%s [scope #%d]", req.ID, by, modeLabel, req.Suggestion, req.ScopeID))
		}
	} else if req.State == db.ScopeStateRejected {
		if t, found := s.m.Task(strconv.FormatInt(req.TaskID, 10)); found && t != nil {
			by := ""
			if actor == "ai" {
				by = "AI 审计"
			}
			if actor == "timeout" {
				by = "审批超时"
			}
			t.NotifyScopeChange("scope_rejected", fmt.Sprintf("范围扩张申请 #%d 已拒绝（%s）：%s [scope #%d]", req.ID, by, req.Candidate, req.ScopeID))
		}
	}
}