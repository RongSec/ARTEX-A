package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TaskBudgetLimits is the task-level hard budget for honeypot / adversarial runs.
// Only total wall-clock time and total tokens are hard limits; intent count,
// target request count and no-progress time are normal task activity and are
// reported for visibility but never used to pause a task.
// MaxTotalTokens is persisted in the legacy tasks.max_input_tokens column.
type TaskBudgetLimits struct {
	TimeoutSeconds int   `json:"timeout_seconds"`
	MaxTotalTokens int64 `json:"max_total_tokens"`
}

// TaskBudgetPatch is a partial update applied to one or more tasks. Nil fields
// are left untouched.
type TaskBudgetPatch struct {
	ScopeEnforce     *bool
	HoneypotMode     *string
	ScopeAutoApprove *string
	SandboxEnabled   *bool
	TimeoutSeconds   *int
	MaxTotalTokens   *int64
	BudgetExempt     *bool
	ClearExhausted   bool
}

// TaskBudgetUsage is the current measured consumption for one task.
type TaskBudgetUsage struct {
	Intents          int   `json:"intents"`
	OpenIntents      int   `json:"open_intents"`
	RunningIntents   int   `json:"running_intents"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	// TotalTokens reuses the existing task-total token metric: input + output.
	// Canonical input_tokens already includes cache read/write tokens, so adding
	// cache_read again would double-count those tokens.
	TotalTokens    int64 `json:"total_tokens"`
	TargetRequests int   `json:"target_requests"`
	Findings       int   `json:"findings"`
	LastActivity   int64 `json:"last_activity_unix"`
}

// BudgetCheck is the result of evaluating a task's hard budget.
type BudgetCheck struct {
	TaskID       int64            `json:"task_id"`
	Mode         string           `json:"honeypot_mode"`
	Limits       TaskBudgetLimits `json:"limits"`
	Usage        TaskBudgetUsage  `json:"usage"`
	BudgetExempt bool             `json:"budget_exempt,omitempty"`
	Exhausted    bool             `json:"exhausted"`
	Reason       string           `json:"reason,omitempty"`
}

// HoneypotEvent is an append-only audit row for honeypot/budget actions.
type HoneypotEvent struct {
	ID        int64           `json:"id"`
	TaskID    *int64          `json:"task_id,omitempty"`
	Kind      string          `json:"kind"`
	Message   string          `json:"message"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// UpdateTasksBudget applies the same partial budget patch to all given task ids.
func (d *DB) UpdateTasksBudget(ids []int64, patch TaskBudgetPatch) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	res, err := d.Exec(`
UPDATE tasks SET
  scope_enforce = COALESCE($6, scope_enforce),
  honeypot_mode = COALESCE($2, honeypot_mode),
  sandbox_enabled = COALESCE($8, sandbox_enabled),
  timeout_seconds = COALESCE($3, timeout_seconds),
  max_input_tokens = COALESCE($4, max_input_tokens),
  budget_exempt = COALESCE($7, budget_exempt),
  scope_auto_approve = COALESCE($9, scope_auto_approve),
  budget_exhausted_reason = CASE WHEN $5 THEN '' ELSE budget_exhausted_reason END
WHERE deleted_at IS NULL AND id = ANY($1::bigint[])`,
		ids, patch.HoneypotMode, patch.TimeoutSeconds, patch.MaxTotalTokens, patch.ClearExhausted, patch.ScopeEnforce, patch.BudgetExempt, patch.SandboxEnabled, patch.ScopeAutoApprove)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// UpdateTaskBudget applies a patch to a single task.
func (d *DB) UpdateTaskBudget(id int64, patch TaskBudgetPatch) (int64, error) {
	return d.UpdateTasksBudget([]int64{id}, patch)
}

// RecordScopeViolation inserts a scope allowlist violation row.
func (d *DB) RecordScopeViolation(taskID int64, host, reason string) error {
	if taskID <= 0 {
		return nil
	}
	_, err := d.Exec(`INSERT INTO scope_violations(task_id, host, reason) VALUES ($1,$2,$3)`, taskID, host, reason)
	return err
}

// CountRecentScopeViolations returns the violation count in the last window.
func (d *DB) CountRecentScopeViolations(taskID int64, window time.Duration) (int, error) {
	var n int
	err := d.QueryRow(`SELECT COUNT(*) FROM scope_violations WHERE task_id=$1 AND created_at > now() - ($2::float8 * interval '1 second')`,
		taskID, window.Seconds()).Scan(&n)
	return n, err
}

// ClearTaskBudgetExhausted clears the persisted hard-budget stop reason and
// paused flag is left alone (resume is an explicit operator action).
func (d *DB) ClearTaskBudgetExhausted(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET budget_exhausted_reason='' WHERE id=$1`, id)
	return err
}

// TaskBudgetCheck evaluates one task's configured hard limits against measured
// usage. Only total tokens (input + output) and persisted stop reasons are
// evaluated here; wall-clock timeout is owned by the deadline coordinator.
func (d *DB) TaskBudgetCheck(taskID int64) (*BudgetCheck, error) {
	var (
		out          BudgetCheck
		expID        int64
		paused       bool
		budgetExempt bool
		storedReason string
		lastActivity sql.NullFloat64
		egressReqs   int
	)
	err := d.QueryRow(`
SELECT id, exploration_id, honeypot_mode, timeout_seconds, max_input_tokens, paused,
       COALESCE(budget_exhausted_reason,''), COALESCE(budget_exempt,false)
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(
		&out.TaskID, &expID, &out.Mode, &out.Limits.TimeoutSeconds, &out.Limits.MaxTotalTokens,
		&paused, &storedReason, &budgetExempt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	err = d.QueryRow(`
SELECT
  COALESCE((SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'),0),
  COALESCE((SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')),0),
  COALESCE((SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='running'),0),
  COALESCE((SELECT SUM(input_tokens)::bigint FROM activity WHERE exploration_id=$1 AND kind='result'),0),
  COALESCE((SELECT SUM(output_tokens)::bigint FROM activity WHERE exploration_id=$1 AND kind='result'),0),
  COALESCE((SELECT SUM(cache_read_tokens)::bigint FROM activity WHERE exploration_id=$1 AND kind='result'),0),
  COALESCE((SELECT SUM(cache_write_tokens)::bigint FROM activity WHERE exploration_id=$1 AND kind='result'),0),
  COALESCE((SELECT COUNT(*) FROM activity WHERE exploration_id=$1 AND kind='tool_use'
            AND tool IN ('Bash','http_probe','http_request','http_request_raw','nuclei','curl')),0),
  COALESCE((SELECT COUNT(*) FROM findings WHERE task_id=$2),0),
  COALESCE((SELECT EXTRACT(EPOCH FROM max(created_at))::float8 FROM activity WHERE exploration_id=$1),0),
  COALESCE((SELECT COUNT(*) FROM honeypot_events WHERE task_id=$2 AND kind='egress_request'),0)`,
		expID, taskID).Scan(
		&out.Usage.Intents, &out.Usage.OpenIntents, &out.Usage.RunningIntents,
		&out.Usage.InputTokens, &out.Usage.OutputTokens, &out.Usage.CacheReadTokens,
		&out.Usage.CacheWriteTokens, &out.Usage.TargetRequests, &out.Usage.Findings, &lastActivity, &egressReqs)
	if err != nil {
		return nil, err
	}
	out.Usage.TotalTokens = out.Usage.InputTokens + out.Usage.OutputTokens
	if egressReqs > 0 {
		// Network-layer egress proxy is the authoritative target-request counter.
		out.Usage.TargetRequests = egressReqs
	}
	if lastActivity.Valid {
		out.Usage.LastActivity = int64(lastActivity.Float64)
	}
	out.BudgetExempt = budgetExempt
	if out.BudgetExempt {
		return &out, nil
	}
	// A persisted budget reason means the watchdog already hard-stopped this task.
	if strings.TrimSpace(storedReason) != "" && paused {
		out.Exhausted = true
		out.Reason = storedReason
		return &out, nil
	}
	if out.Limits.MaxTotalTokens > 0 && out.Usage.TotalTokens >= out.Limits.MaxTotalTokens {
		out.Exhausted, out.Reason = true, fmt.Sprintf("总 Token 达到硬上限（输入+输出：%d/%d）", out.Usage.TotalTokens, out.Limits.MaxTotalTokens)
		return &out, nil
	}
	return &out, nil
}

// CheckTaskBudget is the ExplorationStore-facing helper used by agent tools.
func (s *ExplorationStore) CheckTaskBudget(taskID int64) (*BudgetCheck, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	return s.db.TaskBudgetCheck(taskID)
}

// RecordBudgetBlocked appends a deduplicated-ish audit event when the tool layer
// rejects a new intent because the task hard budget is exhausted.
func (s *ExplorationStore) RecordBudgetBlocked(taskID int64, check *BudgetCheck) {
	if s == nil || s.db == nil || taskID <= 0 || check == nil {
		return
	}
	_ = s.db.RecordHoneypotEvent(taskID, "budget_blocked", "add_intent 被硬预算拦截："+check.Reason, map[string]any{
		"limits": check.Limits, "usage": check.Usage, "honeypot_mode": check.Mode,
	})
}

// RecordHoneypotEvent appends an audit event. taskID may be 0 for global events.
func (d *DB) RecordHoneypotEvent(taskID int64, kind, message string, metadata map[string]any) error {
	var tid any
	if taskID > 0 {
		tid = taskID
	}
	raw := []byte("{}")
	if len(metadata) > 0 {
		if b, err := json.Marshal(metadata); err == nil {
			raw = b
		}
	}
	_, err := d.Exec(`INSERT INTO honeypot_events(task_id, kind, message, metadata) VALUES ($1,$2,$3,$4)`, tid, kind, message, string(raw))
	return err
}

// ListHoneypotEvents returns newest audit events first.
func (d *DB) ListHoneypotEvents(limit int) ([]HoneypotEvent, error) {
	events, _, err := d.ListHoneypotEventsPage(limit, 0)
	return events, err
}

// ListHoneypotEventsPage returns one page of audit events newest-first plus total count.
func (d *DB) ListHoneypotEventsPage(limit, offset int) ([]HoneypotEvent, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM honeypot_events`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.Query(`SELECT id, task_id, kind, message, COALESCE(metadata,'{}'::jsonb), created_at
FROM honeypot_events ORDER BY id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]HoneypotEvent, 0, limit)
	for rows.Next() {
		var ev HoneypotEvent
		var meta string
		if err := rows.Scan(&ev.ID, &ev.TaskID, &ev.Kind, &ev.Message, &meta, &ev.CreatedAt); err != nil {
			return nil, 0, err
		}
		ev.Metadata = json.RawMessage(meta)
		out = append(out, ev)
	}
	return out, total, rows.Err()
}
