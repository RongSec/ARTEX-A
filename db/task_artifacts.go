package db

// 第三方资产（2026-12-10 用户要求）：测试过程中发现的 / 人工上传的
// APP、小程序包、源码包等「测试材料」。
//
// 与 assets 的区别：assets 是【被测目标】（有漏洞面、进覆盖度分母）；
// 这里的是【材料】——接口与密钥从里面提取出来，材料本身不是攻击目标。
// 混进 assets 会污染范围统计与覆盖度，所以独立成表。

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type TaskArtifact struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Kind      string          `json:"kind"`
	Name      string          `json:"name"`
	Origin    string          `json:"origin"`
	Path      string          `json:"path"`
	SizeBytes int64           `json:"size_bytes"`
	SHA256    string          `json:"sha256,omitempty"`
	Meta      json.RawMessage `json:"meta"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type SaveTaskArtifactReq struct {
	TaskID    int64           `json:"task_id"`
	Kind      string          `json:"kind"`
	Name      string          `json:"name"`
	Origin    string          `json:"origin"`
	Path      string          `json:"path"`
	SizeBytes int64           `json:"size_bytes"`
	SHA256    string          `json:"sha256"`
	Meta      json.RawMessage `json:"meta"`
}

// SaveTaskArtifact 登记一条材料。同任务同 kind 同名视为同一条（更新，不重复插入），
// 这样 agent 多次扫同一个包不会刷出一堆重复行。
func (d *DB) SaveTaskArtifact(ctx context.Context, r SaveTaskArtifactReq) (int64, error) {
	if r.Origin == "" {
		r.Origin = "discovered"
	}
	meta := r.Meta
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO task_artifacts (task_id, kind, name, origin, path, size_bytes, sha256, meta)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT DO NOTHING
RETURNING id`, r.TaskID, r.Kind, r.Name, r.Origin, r.Path, r.SizeBytes, r.SHA256, meta).Scan(&id)
	if err == sql.ErrNoRows {
		// 已存在同一条：更新路径/大小/提取物，返回原 id。
		err = d.QueryRowContext(ctx, `
UPDATE task_artifacts SET origin=$4, path=$5, size_bytes=$6, sha256=$7, meta=$8, updated_at=now()
WHERE task_id=$1 AND kind=$2 AND name=$3
RETURNING id`, r.TaskID, r.Kind, r.Name, r.Origin, r.Path, r.SizeBytes, r.SHA256, meta).Scan(&id)
	}
	return id, err
}

func (d *DB) ListTaskArtifacts(ctx context.Context, taskID int64) ([]TaskArtifact, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, kind, name, origin, path, size_bytes, sha256, meta, created_at, updated_at
FROM task_artifacts WHERE task_id=$1 ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskArtifact{}
	for rows.Next() {
		var a TaskArtifact
		var sha sql.NullString
		if err := rows.Scan(&a.ID, &a.TaskID, &a.Kind, &a.Name, &a.Origin, &a.Path,
			&a.SizeBytes, &sha, &a.Meta, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.SHA256 = sha.String
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) DeleteTaskArtifact(ctx context.Context, taskID, id int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM task_artifacts WHERE id=$1 AND task_id=$2`, id, taskID)
	return err
}

// SaveArtifact 供探索 store 侧调用（agent 工具通过它登记材料）。
func (s *ExplorationStore) SaveArtifact(ctx context.Context, r SaveTaskArtifactReq) (int64, error) {
	return s.db.SaveTaskArtifact(ctx, r)
}

// TaskIDOf 暴露 store 的 taskID 给工具层（工具需要它填 task_artifacts.task_id）。
func (s *ExplorationStore) TaskIDOf() int64 {
	tid, _ := s.TaskID()
	return tid
}
