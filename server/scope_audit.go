package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// scopeAuditSem bounds concurrent model calls for scope-expansion AI audits.
var scopeAuditSem = make(chan struct{}, 2)

const scopeAuditWorkerLane = "scope-audit"

// --- settings API ---

func (s *Server) interceptGetScopeAuditConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetScopeAuditConfig())
}

func (s *Server) interceptSetScopeAuditConfig(w http.ResponseWriter, r *http.Request) {
	var req intercept.ScopeAuditConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 || req.IdleTimeoutSeconds < 0 || req.ApprovalTimeoutSeconds < 0 {
		writeErr(w, 400, "超时时间不能为负数")
		return
	}
	if err := s.m.interceptor.SetScopeAuditConfig(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "config": s.m.interceptor.GetScopeAuditConfig()})
}

// startScopeAuditWorker re-queues stale claims and starts the queue loop. Safe to
// call when the asset store / PG is unavailable (loop just exits).
func (s *Server) startScopeAuditWorker() {
	if s.m == nil || s.m.pg == nil || s.m.interceptor == nil || s.m.Assets() == nil {
		return
	}
	if n, err := s.m.Assets().ResetStaleScopeExpansionAudits(); err != nil {
		log.Printf("[scope-audit] reset stale claims: %v", err)
	} else if n > 0 {
		log.Printf("[scope-audit] requeued %d stale running audit(s)", n)
	}
	go s.scopeAuditLoop(s.ctx)
}

func (s *Server) scopeAuditLoop(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// 审批等待超时自动裁决先于 AI 审计开关判断：即使 AI 审计关闭、判 ask_human、
		// 审计失败或纯人工审批，超过时限的 pending 也要按配置自动拒绝/允许。
		s.expireOverdueScopeExpansions(ctx)
		cfg := s.m.interceptor.GetScopeAuditConfig()
		if !cfg.Enabled {
			continue
		}
		as := s.m.Assets()
		if as == nil {
			continue
		}
		ids, err := as.ListPendingScopeExpansionAuditIDs(8)
		if err != nil {
			log.Printf("[scope-audit] list queue: %v", err)
			continue
		}
		idsLoop:
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			// 不能用 return 退出整个巡检循环（否则并发槽满一次后，队列永远不再消费）。
			// 拿不到槽位就本轮到此为止，剩下的 id 留在 pending，等下个 tick 再取。
			select {
			case scopeAuditSem <- struct{}{}:
			default:
				break idsLoop
			}
			claimed, err := as.ClaimScopeExpansionAudit(id)
			if err != nil {
				<-scopeAuditSem
				log.Printf("[scope-audit] claim #%d: %v", id, err)
				continue
			}
			if !claimed {
				<-scopeAuditSem
				continue
			}
			go func(reqID int64) {
				defer func() { <-scopeAuditSem }()
				s.runScopeAudit(ctx, reqID)
			}(id)
		}
	}
}

// expireOverdueScopeExpansions finalizes pending scope-expansion requests older
// than the configured approval timeout using the configured action (deny default).
// This is independent of whether AI audit is enabled and also covers requests
// left pending by ask_human / audit failures / pure manual approval.
func (s *Server) expireOverdueScopeExpansions(ctx context.Context) {
	if s.m == nil || s.m.interceptor == nil {
		return
	}
	as := s.m.Assets()
	if as == nil {
		return
	}
	cfg := s.m.interceptor.GetScopeAuditConfig()
	timeout := time.Duration(cfg.ApprovalTimeoutSeconds) * time.Second
	if timeout <= 0 {
		return
	}
	ids, err := as.ListExpiredPendingScopeExpansionIDs(time.Now().Add(-timeout), 20)
	if err != nil {
		log.Printf("[scope-audit] list expired pending: %v", err)
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		decision := "reject"
		note := fmt.Sprintf("审批超时自动拒绝（超过 %d 秒未处理）", cfg.ApprovalTimeoutSeconds)
		if cfg.ApprovalTimeoutAction == "allow" {
			decision = "approve"
			note = fmt.Sprintf("审批超时自动批准建议范围（超过 %d 秒未处理）", cfg.ApprovalTimeoutSeconds)
		}
		req, ts, ok, err := as.DecideScopeExpansion(id, decision, note)
		if err != nil {
			log.Printf("[scope-audit] auto-expire request #%d: %v", id, err)
			continue
		}
		if !ok {
			continue
		}
		s.recordScopeExpansionOutcome(req, ts, decision, "timeout")
		log.Printf("[scope-audit] request #%d task=%d %s (approval timeout %ds)", id, req.TaskID, decision, cfg.ApprovalTimeoutSeconds)
	}
}

func (s *Server) runScopeAudit(ctx context.Context, requestID int64) {
	as := s.m.Assets()
	if as == nil {
		return
	}
	cfg := s.m.interceptor.GetScopeAuditConfig()
	if !cfg.Enabled {
		// Switched off after claim: requeue for when it is turned on again.
		_ = as.RecordScopeExpansionAudit(requestID, "pending", "", "", "")
		return
	}
	req, err := as.GetScopeExpansionRequest(requestID)
	if err != nil {
		log.Printf("[scope-audit] load #%d: %v", requestID, err)
		_ = as.RecordScopeExpansionAudit(requestID, "failed", "", "读取审批事件失败："+err.Error(), "")
		return
	}
	if req == nil || req.State != db.ScopeStatePending {
		_ = as.RecordScopeExpansionAudit(requestID, "skipped", "", "", "")
		return
	}

	input := s.buildScopeAuditInput(*req)
	payload, err := json.Marshal(input)
	if err != nil {
		_ = as.RecordScopeExpansionAudit(requestID, "failed", "", "构造审计输入失败："+err.Error(), "")
		return
	}

	prov, modelLabel, maxTokens, err := s.resolveScopeAuditProvider(cfg.ProfileID)
	if err != nil {
		msg := "未配置可用的范围扩张审计模型：" + err.Error()
		_ = as.RecordScopeExpansionAudit(requestID, "failed", "", msg, "")
		log.Printf("[scope-audit] request #%d task=%d: %s", requestID, req.TaskID, msg)
		return
	}

	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	auditCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	auditCtx = llmrec.WithWorker(auditCtx, scopeAuditWorkerLane)
	exec := &clarifyToolExecutor{
		s:       s,
		taskID:  strconv.FormatInt(req.TaskID, 10),
		dataDir: s.m.dir,
	}
	auditor := &intercept.AgenticScopeAuditor{
		Provider:    prov,
		Executor:    exec,
		MaxRounds:   4,
		MaxTokens:   maxTokens,
		IdleTimeout: time.Duration(cfg.IdleTimeoutSeconds) * time.Second,
		Trace: func(round int, kind, text string) {
			if kind == "tool_call" || kind == "tool_result" {
				log.Printf("[scope-audit] request #%d task=%d round=%d %s %.240s", requestID, req.TaskID, round, kind, text)
			}
		},
	}
	outcome, _, err := auditor.Run(auditCtx, intercept.EffectiveScopeAuditPrompt(cfg.Prompt), string(payload))
	if err != nil {
		msg := strings.TrimSpace(err.Error())
		if auditCtx.Err() == context.DeadlineExceeded && !strings.Contains(msg, "无响应超时") {
			msg = fmt.Sprintf("整体超时（%d 秒）", cfg.TimeoutSeconds)
		}
		if msg == "" {
			msg = "模型调用失败"
		}
		_ = as.RecordScopeExpansionAudit(requestID, "failed", "", "模型审计失败："+msg, modelLabel, scopeAuditTraceJSON(outcome))
		log.Printf("[scope-audit] request #%d task=%d failed: %.160s", requestID, req.TaskID, msg)
		return
	}

	decision := outcome.Decision
	reason := truncateAuditRunes(outcome.Reason, 1000)
	if decision == "" {
		decision = "ask_human"
		reason = "模型未给出可用裁决"
	}
	traceJSON := scopeAuditTraceJSON(outcome)
	log.Printf("[scope-audit] request #%d task=%d decision=%s rounds=%d tools=%v",
		requestID, req.TaskID, decision, outcome.Rounds, outcome.ToolsUsed)

	if decision == "ask_human" {
		_ = as.RecordScopeExpansionAudit(requestID, "done", decision, reason, modelLabel, traceJSON)
		log.Printf("[scope-audit] request #%d task=%d decision=ask_human", requestID, req.TaskID)
		return
	}

	note := scopeAuditDecisionNote(decision, reason)
	updated, ts, ok, err := as.DecideScopeExpansion(requestID, decision, note)
	if err != nil {
		_ = as.RecordScopeExpansionAudit(requestID, "failed", "", "应用模型裁决失败："+err.Error(), modelLabel, traceJSON)
		log.Printf("[scope-audit] request #%d task=%d apply %s: %v", requestID, req.TaskID, decision, err)
		return
	}
	if !ok {
		// A human decided while the model was running; keep the AI result as record only.
		_ = as.RecordScopeExpansionAudit(requestID, "skipped", decision, reason, modelLabel, traceJSON)
		log.Printf("[scope-audit] request #%d task=%d skipped (already decided), model=%s", requestID, req.TaskID, decision)
		return
	}
	_ = as.RecordScopeExpansionAudit(requestID, "done", decision, reason, modelLabel, traceJSON)
	s.recordScopeExpansionOutcome(updated, ts, decision, "ai")
	log.Printf("[scope-audit] request #%d task=%d auto-%s", requestID, req.TaskID, decision)
}

// scopeAuditTraceJSON 把取证轮次、工具调用、证据与推理链序列化成审批记录。
func scopeAuditTraceJSON(outcome intercept.ScopeAuditOutcome) []byte {
	trace := struct {
		Rounds    int                       `json:"rounds"`
		ToolsUsed []string                  `json:"tools_used,omitempty"`
		Evidence  []intercept.ClarifyEvidence `json:"evidence,omitempty"`
		Chain     []intercept.ClarifyStep     `json:"chain,omitempty"`
	}{
		Rounds:    outcome.Rounds,
		ToolsUsed: outcome.ToolsUsed,
		Evidence:  outcome.Evidence,
		Chain:     outcome.Chain,
	}
	b, err := json.Marshal(trace)
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return []byte("{}")
	}
	return b
}

func (s *Server) resolveScopeAuditProvider(profileID int64) (llm.Provider, string, int, error) {
	if profileID <= 0 {
		p, err := s.m.PG().ActiveProfile()
		if err != nil {
			return nil, "", 0, err
		}
		if p == nil {
			return nil, "", 0, fmt.Errorf("没有激活的 LLM 配置")
		}
		profileID = p.ID
	}
	prov, cfg, ok := s.providerForProfile(profileID)
	if !ok {
		return nil, "", 0, fmt.Errorf("LLM 配置 #%d 不可用", profileID)
	}
	label := strings.TrimSpace(cfg.Model)
	if p, _ := s.m.PG().ProfileByID(profileID); p != nil && p.Name != "" {
		if label != "" {
			label = p.Name + " / " + label
		} else {
			label = p.Name
		}
	}
	if label == "" {
		label = fmt.Sprintf("profile #%d", profileID)
	}
	return prov, label, cfg.MaxTokens, nil
}

func scopeAuditDecisionNote(decision, reason string) string {
	label := decision
	switch decision {
	case "approve":
		label = "批准建议范围"
	case "approve_exact":
		label = "仅批准精确值"
	case "reject":
		label = "拒绝"
	}
	return "AI 审计" + label + "：" + strings.TrimSpace(reason)
}

// parseScopeAuditVerdict parses the strict JSON verdict from the audit model.
func parseScopeAuditVerdict(text string) (string, string, error) {
	raw := strings.TrimSpace(text)
	if strings.HasPrefix(raw, "```") {
		raw = strings.TrimPrefix(raw, "```json")
		raw = strings.TrimPrefix(raw, "```")
		raw = strings.TrimSuffix(raw, "```")
		raw = strings.TrimSpace(raw)
	}
	if i := strings.Index(raw, "{"); i >= 0 {
		if j := strings.LastIndex(raw, "}"); j > i {
			raw = raw[i : j+1]
		}
	}
	var v struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return "", "", err
	}
	d := strings.ToLower(strings.TrimSpace(v.Decision))
	d = strings.ReplaceAll(d, "-", "_")
	d = strings.ReplaceAll(d, " ", "_")
	switch d {
	case "approve", "approved", "approve_suggested", "approve_scope", "suggested":
		d = "approve"
	case "approve_exact", "exact":
		d = "approve_exact"
	case "reject", "rejected", "deny", "denied":
		d = "reject"
	case "ask_human", "ask", "human", "pending", "manual":
		d = "ask_human"
	default:
		return "", "", fmt.Errorf("decision 非法：%q", v.Decision)
	}
	reason := strings.TrimSpace(v.Reason)
	if reason == "" {
		reason = "模型未提供理由"
	}
	return d, truncateAuditRunes(reason, 1000), nil
}

func truncateAuditRunes(s string, max int) string {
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

// --- audit input contract ---

type scopeAuditArtifact struct {
	ID             int64  `json:"id"`
	Kind           string `json:"kind,omitempty"`
	Name           string `json:"name,omitempty"`
	Origin         string `json:"origin,omitempty"`
	SizeBytes      int64  `json:"size_bytes,omitempty"`
	Meta           string `json:"meta,omitempty"`
	ObtainHint     string `json:"obtain_hint,omitempty"`
	RiskStatus     string `json:"risk_status,omitempty"`
	RiskReason     string `json:"risk_reason,omitempty"`
	ContentExcerpt string `json:"content_excerpt,omitempty"`
}

type scopeAuditIntent struct {
	ID      int64  `json:"id"`
	State   string `json:"state,omitempty"`
	Origin  string `json:"origin,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Summary string `json:"summary,omitempty"`
	Payload string `json:"payload,omitempty"`
}

type scopeAuditActivity struct {
	ID      int64  `json:"id"`
	NodeID  int64  `json:"node_id,omitempty"`
	Worker  string `json:"worker,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Tool    string `json:"tool,omitempty"`
	IsError bool   `json:"is_error,omitempty"`
	Summary string `json:"summary,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type scopeAuditInput struct {
	TaskID          int64               `json:"task_id"`
	TaskName        string              `json:"task_name,omitempty"`
	TaskGoal        string              `json:"task_goal"`
	TaskDescription string              `json:"task_description,omitempty"`
	TaskAssets      []string            `json:"task_assets,omitempty"`
	TaskConstraints []string            `json:"task_constraints,omitempty"`
	Policy          string              `json:"policy"`
	PolicyMeaning   string              `json:"policy_meaning"`
	Candidate       string              `json:"candidate"`
	Port            int                 `json:"port,omitempty"`
	Kind            string              `json:"kind"`
	Suggestion      string              `json:"suggestion"`
	ExactSuggestion string              `json:"exact_suggestion"`
	Reason          string              `json:"reason,omitempty"`
	Evidence        string              `json:"evidence,omitempty"`
	Artifact        *scopeAuditArtifact `json:"artifact,omitempty"`
	Intent          *scopeAuditIntent   `json:"intent,omitempty"`
	IntentActivity  []scopeAuditActivity `json:"intent_activity,omitempty"`
	RecentActivity  []scopeAuditActivity `json:"recent_activity,omitempty"`
	CurrentScope    []string             `json:"current_scope"`
}

// buildScopeAuditInput assembles the evidence the model needs to decide whether
// an expansion is authorized: task goal/description, current scope rows, policy
// snapshot, the event fields, source artifact metadata and intent payload.
func (s *Server) buildScopeAuditInput(req db.ScopeExpansionRequest) scopeAuditInput {
	in := scopeAuditInput{
		TaskID:          req.TaskID,
		Policy:          db.NormalizeScopeAutoApprove(req.Policy),
		Candidate:       req.Candidate,
		Port:            req.Port,
		Kind:            req.Kind,
		Suggestion:      req.Suggestion,
		Reason:          truncateAuditRunes(req.Reason, 2000),
		Evidence:        truncateAuditRunes(req.Evidence, 8000),
		CurrentScope:    []string{},
	}
	switch in.Policy {
	case db.ScopeAutoApproveStrict:
		in.PolicyMeaning = "strict：仅允许给定域名/当前 IP/CIDR（显式端口仅 host:port），不自动扩大到根域或 /24"
	default:
		in.Policy = db.ScopeAutoApproveStandard
		in.PolicyMeaning = "standard：域名扩到根域，单 IP 扩到 /24，CIDR 原样；显式端口时仅 host:port"
	}
	if req.Scope != nil {
		in.ExactSuggestion = db.BuildScopeExpansionSuggestion(db.ScopeAutoApproveStrict, *req.Scope)
	}

	if pg := s.m.PG(); pg != nil {
		if task, err := pg.GetTask(req.TaskID); err == nil && task != nil {
			in.TaskName = strings.TrimSpace(task.Name)
			in.TaskGoal = truncateAuditRunes(task.Goal, 6000)
			in.TaskDescription = truncateAuditRunes(task.Description, 4000)
			if task.ExplorationID > 0 {
				if cs, err := pg.Exploration(task.ExplorationID).ListConstraints(); err == nil {
					for i, c := range cs {
						if i >= 60 {
							in.TaskConstraints = append(in.TaskConstraints, fmt.Sprintf("… 其余 %d 条约束省略", len(cs)-60))
							break
						}
						in.TaskConstraints = append(in.TaskConstraints, fmt.Sprintf("%s: %s", c.Kind, truncateAuditRunes(c.Text, 500)))
					}
				}
				if req.IntentID != nil && *req.IntentID > 0 {
					if node, err := pg.Exploration(task.ExplorationID).GetNode(*req.IntentID); err == nil && node != nil {
						payload := ""
						if len(node.Payload) > 0 {
							payload = truncateAuditRunes(string(node.Payload), 4000)
						}
						in.Intent = &scopeAuditIntent{
							ID: node.ID, State: node.State, Origin: node.Origin, Owner: node.Owner,
							Summary: truncateAuditRunes(req.IntentSummary, 600), Payload: payload,
						}
					}
					in.RecentActivity = s.loadScopeAuditActivities(pg, task.ExplorationID, 0, 12)
					in.IntentActivity = s.loadScopeAuditActivities(pg, task.ExplorationID, *req.IntentID, 25)
				} else {
					in.RecentActivity = s.loadScopeAuditActivities(pg, task.ExplorationID, 0, 30)
				}
			}
		}
		if req.ArtifactID != nil && *req.ArtifactID > 0 {
			if a, err := pg.GetTaskArtifact(context.Background(), req.TaskID, *req.ArtifactID); err == nil && a != nil {
				meta := ""
				if len(a.Meta) > 0 {
					meta = truncateAuditRunes(string(a.Meta), 3000)
				}
				in.Artifact = &scopeAuditArtifact{
					ID: a.ID, Kind: a.Kind, Name: a.Name, Origin: a.Origin,
					SizeBytes: a.SizeBytes, Meta: meta, ObtainHint: truncateAuditRunes(a.ObtainHint, 1000),
					RiskStatus: a.RiskStatus, RiskReason: truncateAuditRunes(a.RiskReason, 500),
					ContentExcerpt: s.scopeAuditArtifactExcerpt(req.TaskID, a),
				}
			}
		}
	}

	if as := s.m.Assets(); as != nil {
		// 操作员创建任务/人工明确登记的测试资产（task/manual）是比证据里的自由文本
		// 更可靠的授权依据；必须随审计输入一起交给模型，避免模型只凭端口描述推断。
		if assets, _, err := as.QueryDeclaredTaskAssets(req.TaskID, "", 50, 0); err == nil {
			for _, a := range assets {
				if line := formatScopeAuditAsset(a); line != "" {
					in.TaskAssets = append(in.TaskAssets, line)
				}
			}
			if len(assets) >= 50 {
				in.TaskAssets = append(in.TaskAssets, "… 其余测试资产已省略")
			}
		}
		if rows, err := as.ListTaskScope(req.TaskID); err == nil {
			const maxRows = 80
			for i, row := range rows {
				if i >= maxRows {
					in.CurrentScope = append(in.CurrentScope, fmt.Sprintf("… 其余 %d 条省略", len(rows)-maxRows))
					break
				}
				in.CurrentScope = append(in.CurrentScope, formatScopeAuditRow(row))
			}
		}
	}
	return in
}

// loadScopeAuditActivities loads recent task activity (or one intent's activity
// when nodeID>0) in chronological order, with bounded summary/detail so enriched
// static context stays compact. On-demand tool reads still provide full text.
func (s *Server) loadScopeAuditActivities(pg *db.DB, explorationID, nodeID int64, limit int) []scopeAuditActivity {
	if pg == nil || explorationID <= 0 {
		return nil
	}
	if limit <= 0 {
		limit = 20
	}
	q := `SELECT id, COALESCE(node_id,0), COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error,
	             COALESCE(summary,''), COALESCE(detail,'')
	      FROM activity
	      WHERE exploration_id=$1 AND kind NOT IN ('thinking','usage')
	        AND (COALESCE(summary,'') <> '' OR COALESCE(detail,'') <> '')`
	args := []any{explorationID}
	if nodeID > 0 {
		q += ` AND node_id=$2`
		args = append(args, nodeID)
	}
	q += fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)+1)
	args = append(args, limit)
	rows, err := pg.Query(q, args...)
	if err != nil {
		log.Printf("[scope-audit] load activities expl=%d node=%d: %v", explorationID, nodeID, err)
		return nil
	}
	defer rows.Close()
	out := make([]scopeAuditActivity, 0, limit)
	for rows.Next() {
		var a scopeAuditActivity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary, &a.Detail); err != nil {
			log.Printf("[scope-audit] scan activity: %v", err)
			return nil
		}
		a.Summary = truncateAuditRunes(a.Summary, 500)
		a.Detail = truncateAuditRunes(a.Detail, 700)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// scopeAuditArtifactExcerpt returns a bounded text excerpt of the artifact file
// for the static audit input. Risky/quarantined artifacts, URLs and files outside
// the task workspace are never read. On-demand read_artifact remains available.
func (s *Server) scopeAuditArtifactExcerpt(taskID int64, a *db.TaskArtifact) string {
	if a == nil || a.RiskStatus == db.TaskArtifactRiskRisky || taskID <= 0 {
		return ""
	}
	raw := strings.TrimSpace(a.Path)
	if raw == "" {
		return ""
	}
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return ""
	}
	root, err := filepath.Abs(filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10)))
	if err != nil {
		return ""
	}
	abs := filepath.Clean(raw)
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, abs)
	}
	within := func(p string) bool {
		rel, err := filepath.Rel(root, p)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	if !within(abs) {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && !within(resolved) {
		return ""
	}
	st, err := os.Stat(abs)
	if err != nil {
		return ""
	}
	if st.IsDir() {
		entries, err := os.ReadDir(abs)
		if err != nil {
			return ""
		}
		var parts []string
		for i, ent := range entries {
			if i >= 40 {
				parts = append(parts, fmt.Sprintf("…（共 %d 项）", len(entries)))
				break
			}
			name := ent.Name()
			if ent.IsDir() {
				name += "/"
			}
			parts = append(parts, name)
		}
		return truncateAuditRunes("目录内容: "+strings.Join(parts, ", "), 1000)
	}
	f, err := os.Open(abs)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) == 0 {
		return ""
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Sprintf("（二进制文件，大小 %d 字节，静态输入不展示正文）", st.Size())
	}
	truncated := false
	if len(data) > 4000 {
		data = data[:4000]
		truncated = true
	}
	out := string(data)
	if truncated {
		out += "\n…（截断，完整内容请调用 read_artifact）"
	}
	return truncateAuditRunes(out, 2400)
}

func formatScopeAuditAsset(a *db.Asset) string {
	if a == nil {
		return ""
	}
	val := strings.TrimSpace(a.URL)
	if val == "" {
		val = strings.TrimSpace(a.IP)
	}
	if val == "" {
		val = strings.TrimSpace(a.Domain)
	}
	if val == "" {
		return ""
	}
	s := fmt.Sprintf("%s %s [source=%s", a.Type, val, a.TaskSource)
	if a.Port != nil && *a.Port > 0 && !strings.Contains(val, fmt.Sprintf(":%d", *a.Port)) {
		s += fmt.Sprintf(" port=%d", *a.Port)
	}
	return s + "]"
}

func formatScopeAuditRow(row db.TaskScope) string {
	val := strings.TrimSpace(row.Domain)
	if val == "" {
		val = strings.TrimSpace(row.Net)
	}
	if val == "" {
		val = strings.TrimSpace(row.Value)
	}
	if val == "" && row.CompanyID != nil {
		val = fmt.Sprintf("company #%d", *row.CompanyID)
	}
	state := row.State
	if state == "" {
		state = db.ScopeStateApproved
	}
	s := fmt.Sprintf("%s %s [source=%s state=%s", row.Kind, val, row.Source, state)
	if row.ExactOnly {
		s += " exact_only=true"
	}
	if r := strings.TrimSpace(row.Reason); r != "" {
		s += " reason=" + truncateAuditRunes(r, 120)
	}
	return s + "]"
}