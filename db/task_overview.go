package db

import (
	"context"
	"database/sql"
	"time"
)

// TaskOverviewIntentCounts is the small aggregate delivered to the task
// overview tab instead of the legacy full intents list (which was ~1 MB for
// long-running tasks).
type TaskOverviewIntentCounts struct {
	Total   int `json:"total"`
	Open    int `json:"open"`
	Running int `json:"running"`
	Blocked int `json:"blocked"`
}

type TaskOverviewIntents struct {
	Counts  TaskOverviewIntentCounts `json:"counts"`
	Running []*Node                  `json:"running_items"`
	Blocked []*Node                  `json:"blocked_items"`
}

type TaskOverviewFinding struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	VulnClass string `json:"vulnclass"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	CreatedAt string `json:"created_at"`
}

type TaskOverviewFindings struct {
	Total  int                   `json:"total"`
	Recent []TaskOverviewFinding `json:"recent"`
}

// TaskOverviewIntents returns counts plus only the small slices the overview
// tab renders: up to 6 running and 20 blocked intents (latest first).
func (d *DB) TaskOverviewIntents(ctx context.Context, expID int64) (*TaskOverviewIntents, error) {
	out := &TaskOverviewIntents{Running: []*Node{}, Blocked: []*Node{}}
	if d == nil {
		return out, nil
	}
	row := d.QueryRowContext(ctx, `
SELECT COUNT(*),
       COALESCE(SUM(CASE WHEN state='open' THEN 1 ELSE 0 END),0),
       COALESCE(SUM(CASE WHEN state='running' THEN 1 ELSE 0 END),0),
       COALESCE(SUM(CASE WHEN state='blocked' AND NOT EXISTS (
           SELECT 1 FROM exploration_edges e
           WHERE e.exploration_id=exploration_nodes.exploration_id
             AND e.src_id=exploration_nodes.id AND e.rel='retries'
       ) THEN 1 ELSE 0 END),0)
FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, expID)
	if err := row.Scan(&out.Counts.Total, &out.Counts.Open, &out.Counts.Running, &out.Counts.Blocked); err != nil {
		return nil, err
	}
	load := func(state string, limit int, onlyChainEnd bool) ([]*Node, error) {
		endFilter := ""
		if onlyChainEnd {
			endFilter = ` AND NOT EXISTS (
SELECT 1 FROM exploration_edges e
WHERE e.exploration_id=exploration_nodes.exploration_id
  AND e.src_id=exploration_nodes.id AND e.rel='retries')`
		}
		rows, err := d.QueryContext(ctx, `
SELECT id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(blocked_reason,''), created_at
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state=$2`+endFilter+`
ORDER BY id DESC LIMIT $3`, expID, state, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var nodes []*Node
		for rows.Next() {
			n := &Node{}
			var blocked sql.NullString
			if err := rows.Scan(&n.ID, &n.Kind, &n.Payload, &n.Priority, &n.State, &n.Origin, &blocked, &n.CreatedAt); err != nil {
				return nil, err
			}
			n.BlockedReason = blocked.String
			nodes = append(nodes, n)
		}
		return nodes, rows.Err()
	}
	var err error
	if out.Running, err = load("running", 6, false); err != nil {
		return nil, err
	}
	if out.Blocked, err = load("blocked", 20, true); err != nil {
		return nil, err
	}
	// Payload carries retry_of/root/attempt/limit; no edges are loaded in this
	// aggregate, so chain_intent_ids may only contain root→self for overview cards.
	AnnotateIntentChains(out.Running, nil)
	AnnotateIntentChains(out.Blocked, nil)
	return out, nil
}

// TaskOverviewFindings returns total count and latest 6 findings for the
// overview card (replaces fetching the full 680 KB findings list).
func (d *DB) TaskOverviewFindings(ctx context.Context, taskID int64) (*TaskOverviewFindings, error) {
	out := &TaskOverviewFindings{Recent: []TaskOverviewFinding{}}
	if d == nil {
		return out, nil
	}
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE task_id=$1`, taskID).Scan(&out.Total); err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(summary,''), created_at
FROM findings WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT 6`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f TaskOverviewFinding
		var created time.Time
		if err := rows.Scan(&f.ID, &f.Name, &f.VulnClass, &f.Severity, &f.Summary, &created); err != nil {
			return nil, err
		}
		f.CreatedAt = created.Format(time.RFC3339)
		out.Recent = append(out.Recent, f)
	}
	return out, rows.Err()
}
