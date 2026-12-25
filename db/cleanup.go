package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 删除任务/项目时的外部清理作业（对齐 Pojun cleanup_jobs）。
// PostgreSQL 事务只删除任务/图谱等轻量行并把流量、LLM 记录、文件清理作业
// 写入本表；大表删除和磁盘清理由后台单通道 worker 分批执行，接口立即返回。
const (
	CleanupKindTraffic = "traffic"
	CleanupKindLLM     = "llm"
	CleanupKindFiles   = "files"

	CleanupStatePending = "pending"
	CleanupStateRunning = "running"
	CleanupStateDone    = "done"
	CleanupStateFailed  = "failed"
)

const cleanupMaxAttempts = 3
const defaultCleanupLLMBatch = 1000

// CleanupJob 是 cleanup_jobs 的一行快照。
type CleanupJob struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Kind      string    `json:"kind"`
	State     string    `json:"state"`
	Payload   string    `json:"payload"`
	Attempts  int       `json:"attempts"`
	Total     int64     `json:"total"`
	Done      int64     `json:"done"`
	LastError string    `json:"last_error"`
	RunAfter  time.Time `json:"run_after"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// EnqueueCleanupJobTx 在调用方事务内写入一条清理作业，作业与任务删除同生共死。
func EnqueueCleanupJobTx(tx *sql.Tx, taskID int64, kind string, payload any) (int64, error) {
	if tx == nil {
		return 0, errors.New("cleanup enqueue requires transaction")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case CleanupKindTraffic, CleanupKindLLM, CleanupKindFiles:
	default:
		return 0, fmt.Errorf("unsupported cleanup kind %q", kind)
	}
	raw := []byte("{}")
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, err
		}
		if len(b) > 0 {
			raw = b
		}
	}
	var id int64
	err := tx.QueryRow(`
INSERT INTO cleanup_jobs(task_id, kind, payload)
VALUES ($1, $2, $3::jsonb)
RETURNING id`, taskID, kind, string(raw)).Scan(&id)
	return id, err
}

// ClaimCleanupJob 领取最早可运行的 pending 作业并标记为 running。使用
// FOR UPDATE SKIP LOCKED，单通道 worker 之外的调用也不会互相抢同一条。
func (d *DB) ClaimCleanupJob(ctx context.Context) (*CleanupJob, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var job CleanupJob
	err := d.QueryRowContext(ctx, `
WITH next AS (
  SELECT id FROM cleanup_jobs
  WHERE state = 'pending' AND run_after <= now()
  ORDER BY id
  LIMIT 1
  FOR UPDATE SKIP LOCKED
)
UPDATE cleanup_jobs j
SET state = 'running', attempts = j.attempts + 1, updated_at = now()
FROM next
WHERE j.id = next.id
RETURNING j.id, j.task_id, j.kind, j.state, j.payload::text, j.attempts,
          j.total, j.done, j.last_error, j.run_after, j.created_at, j.updated_at`).
		Scan(&job.ID, &job.TaskID, &job.Kind, &job.State, &job.Payload, &job.Attempts,
			&job.Total, &job.Done, &job.LastError, &job.RunAfter, &job.CreatedAt, &job.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &job, nil
}

// RequeueStaleCleanupJobs 在进程启动时把上次退出时停在 running 的作业放回
// pending；崩溃不算失败重试，attempts 回退一次避免重启三次后直接 failed。
func (d *DB) RequeueStaleCleanupJobs() (int64, error) {
	res, err := d.Exec(`
UPDATE cleanup_jobs
SET state='pending', run_after=now(), attempts=GREATEST(attempts-1, 0), updated_at=now()
WHERE state='running'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// UpdateCleanupJobProgress 更新进度与总数（不改变 state）。
func (d *DB) UpdateCleanupJobProgress(id, done, total int64) error {
	_, err := d.Exec(`
UPDATE cleanup_jobs
SET done=$2, total=GREATEST(total, $3), updated_at=now()
WHERE id=$1`, id, done, total)
	return err
}

// FinishCleanupJob 将作业标记为 done 并记录最终计数。
func (d *DB) FinishCleanupJob(id, done, total int64) error {
	_, err := d.Exec(`
UPDATE cleanup_jobs
SET state='done', done=$2, total=GREATEST(total, $3), last_error='', updated_at=now()
WHERE id=$1`, id, done, total)
	return err
}

// FailCleanupJob 记录失败：未到 3 次时回到 pending 并指数退避；达到上限转 failed
// 等人工 retry。
func (d *DB) FailCleanupJob(id int64, cause error) error {
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	_, err := d.Exec(`
UPDATE cleanup_jobs
SET state = CASE WHEN attempts >= $2 THEN 'failed' ELSE 'pending' END,
    last_error = $3,
    run_after = CASE WHEN attempts >= $2 THEN run_after
                     ELSE now() + make_interval(secs => 5 * attempts) END,
    updated_at = now()
WHERE id=$1`, id, cleanupMaxAttempts, msg)
	return err
}

// RetryCleanupJob 把 failed 作业重新置为 pending（仅 failed 可重试）。
func (d *DB) RetryCleanupJob(id int64) (bool, error) {
	res, err := d.Exec(`
UPDATE cleanup_jobs
SET state='pending', attempts=0, last_error='', run_after=now(), updated_at=now()
WHERE id=$1 AND state='failed'`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListCleanupJobs 返回最近作业；activeOnly 时只返回 pending/running。
func (d *DB) ListCleanupJobs(activeOnly bool, limit int) ([]CleanupJob, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `
SELECT id, task_id, kind, state, payload::text, attempts, total, done, last_error,
       run_after, created_at, updated_at
FROM cleanup_jobs`
	if activeOnly {
		q += ` WHERE state IN ('pending','running')`
	}
	q += ` ORDER BY id DESC LIMIT $1`
	rows, err := d.Query(q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CleanupJob
	for rows.Next() {
		var j CleanupJob
		if err := rows.Scan(&j.ID, &j.TaskID, &j.Kind, &j.State, &j.Payload, &j.Attempts,
			&j.Total, &j.Done, &j.LastError, &j.RunAfter, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// CountLLMRecordsForTask 用 task_id 索引统计待删 LLM 记录数。
func (d *DB) CountLLMRecordsForTask(taskID string) (int64, error) {
	var n int64
	err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE task_id=$1`, taskID).Scan(&n)
	return n, err
}

// DeleteLLMRecordsBatch 按 task_id 索引小批删除 LLM 记录，避免长事务和全分区扫描。
func (d *DB) DeleteLLMRecordsBatch(taskID string, limit int) (int64, error) {
	if limit <= 0 {
		limit = defaultCleanupLLMBatch
	}
	res, err := d.Exec(`
DELETE FROM llm_records
WHERE id IN (
  SELECT id FROM llm_records WHERE task_id=$1 LIMIT $2
)`, taskID, limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
