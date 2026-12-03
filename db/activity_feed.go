package db

// activity_feed.go —— 全局活动流（仪表盘用）。
//
// 原版的活动流是「当前活跃任务」的：`ResolveTask("")` 拿 active task，再读它
// 的 activity 表。多任务并行（批量下发 4 个在跑）时这个口径直接空掉——没有
// 唯一「活跃任务」，仪表盘就只剩「暂无活动记录」。
//
// 这里给一条跨任务的读法：activity JOIN tasks（exploration_id 对得上），
// 最新的 N 条，带 task_id/task_name 供前端点进去。

import (
	"context"
	"time"
)

// ActivityFeedRow 是全局活动流的一行：活动本体 + 它属于哪个任务。
type ActivityFeedRow struct {
	ID            int64     `json:"seq"`
	TaskID        int64     `json:"task_id,omitempty"`
	TaskName      string    `json:"task_name,omitempty"`
	Worker        string    `json:"worker"`
	Kind          string    `json:"kind"`
	Tool          string    `json:"tool,omitempty"`
	Summary       string    `json:"summary"`
	IsError       bool      `json:"is_error"`
	CreatedAt     time.Time `json:"created_at"`
	InputTokens   int       `json:"input_tokens"`
	OutputTokens  int       `json:"output_tokens"`
	CacheReadTok  int       `json:"cache_read_tokens"`
	CacheWriteTok int       `json:"cache_write_tokens"`
}

// RecentActivityGlobal 取全局最近活动（id 倒序 → 按时间正序返回，前端倒着显）。
//
// since>0 时只取 id>since 的增量（轮询用）；tasks 用 LEFT JOIN：任务被删后
// 活动行可能还在（历史），这时 task_id=0，前端只是不给跳转。
func (d *DB) RecentActivityGlobal(ctx context.Context, limit int, since int64) ([]ActivityFeedRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `
SELECT a.id, COALESCE(t.id,0), COALESCE(t.name,''),
       COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''),
       COALESCE(a.summary,''), a.is_error, a.created_at,
       COALESCE(a.input_tokens,0), COALESCE(a.output_tokens,0),
       COALESCE(a.cache_read_tokens,0), COALESCE(a.cache_write_tokens,0)
FROM activity a
LEFT JOIN tasks t ON t.exploration_id = a.exploration_id AND t.deleted_at IS NULL
WHERE a.id > $1
ORDER BY a.id DESC
LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ActivityFeedRow, 0, limit)
	for rows.Next() {
		var r ActivityFeedRow
		if err := rows.Scan(&r.ID, &r.TaskID, &r.TaskName, &r.Worker, &r.Kind, &r.Tool,
			&r.Summary, &r.IsError, &r.CreatedAt,
			&r.InputTokens, &r.OutputTokens, &r.CacheReadTok, &r.CacheWriteTok); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListRecentActivitySummary 取某任务最近 N 条动作的 摘要（worker + summary），
// 给审批前自动澄清（V13-CLARIFY）当「规划者的近期上下文」。
// exploration_id 为空或无记录时返回空切片。
func (d *DB) ListRecentActivitySummary(explorationID int64, limit int) ([]dbActivitySummary, error) {
	if explorationID <= 0 {
		return []dbActivitySummary{}, nil
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.Query(`
SELECT COALESCE(worker,''), COALESCE(summary,'')
FROM activity
WHERE exploration_id=$1 AND COALESCE(summary,'') <> ''
ORDER BY id DESC
LIMIT $2`, explorationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]dbActivitySummary, 0, limit)
	for rows.Next() {
		var r dbActivitySummary
		if err := rows.Scan(&r.Worker, &r.Summary); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// dbActivitySummary 是 ListRecentActivitySummary 的行。
type dbActivitySummary struct {
	Worker  string
	Summary string
}

// ActivityEvidence 是澄清证据池的一行：工具调用 + 输入/输出片段（带 id 供规划者引用）。
type ActivityEvidence struct {
	ID      int64  `json:"id"`
	Worker  string `json:"worker"`
	Tool    string `json:"tool"`
	Input   string `json:"input"`
	Output  string `json:"output"`
	IsError bool   `json:"is_error"`
}

// ListRecentToolEvidence 取某任务最近 N 条工具调用（tool_result + 对应 tool_use），
// 供澄清四问的证据引用（用户口径 2026-12-03：规划者回答必须引用真实执行记录，
// 不允许凭空断言）。输入/输出各截断到 400 字——给证据不给全文，避免上下文爆炸。
func (d *DB) ListRecentToolEvidence(explorationID int64, limit int) ([]ActivityEvidence, error) {
	if explorationID <= 0 {
		return []ActivityEvidence{}, nil
	}
	if limit <= 0 {
		limit = 12
	}
	rows, err := d.Query(`
SELECT r.id, COALESCE(r.worker,''), COALESCE(r.tool,''),
       COALESCE(left(u.detail, 400), ''), COALESCE(left(r.detail, 400), ''), COALESCE(r.is_error,false)
FROM activity r
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind='tool_use'
WHERE r.exploration_id=$1 AND r.kind='tool_result' AND COALESCE(r.tool,'') <> ''
ORDER BY r.id DESC LIMIT $2`, explorationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ActivityEvidence, 0, limit)
	for rows.Next() {
		var e ActivityEvidence
		if err := rows.Scan(&e.ID, &e.Worker, &e.Tool, &e.Input, &e.Output, &e.IsError); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
