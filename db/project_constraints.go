package db

// 项目级操作约束：建项目时录入（或经 LLM 从自然语言解析）的 allow/deny 条目。
// 批量下发任务时逐条复制进 task_constraints，作为任务启动时的初始边界；任务
// 之后仍可在总览「操作约束」里单独增删，不回写项目。

import (
	"fmt"
	"strings"
)

// ConstraintInput 是项目约束的写入形状（与 task_constraints 的 kind/text 同构）。
type ConstraintInput struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// ListProjectConstraints 返回项目约束（allow 在前、同组按 id）。
func (d *DB) ListProjectConstraints(projectID int64) ([]Constraint, error) {
	rows, err := d.Query(`
SELECT id, kind, text, COALESCE(origin,''), created_at
FROM project_constraints WHERE project_id=$1
ORDER BY (kind='deny'), id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Constraint{}
	for rows.Next() {
		var c Constraint
		if err := rows.Scan(&c.ID, &c.Kind, &c.Text, &c.Origin, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ReplaceProjectConstraints 全量替换项目约束，并在同一事务里把变更同步到项目下
// 所有任务的 origin='project' 约束：删除旧副本、写入新清单，保留任务自己的
// origin='human' 约束。此前只在建任务/批量下发时复制一次，项目里改约束对已建
// 任务不生效，用户看到的「项目约束」和 agent 实际拿到的不一致。
// 返回同步到任务的约束行数（用于接口回执）。
func (d *DB) ReplaceProjectConstraints(projectID int64, items []ConstraintInput) (int, error) {
	clean := make([]ConstraintInput, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		kind := strings.TrimSpace(strings.ToLower(it.Kind))
		text := strings.TrimSpace(it.Text)
		if kind != "allow" && kind != "deny" {
			return 0, fmt.Errorf("约束类型必须是 allow 或 deny")
		}
		if text == "" {
			return 0, fmt.Errorf("约束内容不能为空")
		}
		key := kind + "\x00" + text
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, ConstraintInput{Kind: kind, Text: text})
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// 先记下旧的项目约束：稍后清理任务里与旧项目约束同文的 template 副本，
	// 否则项目改了约束后，旧模板副本会作为「叠加项」永久留在任务里。
	oldRows, err := tx.Query(`SELECT kind, text FROM project_constraints WHERE project_id=$1`, projectID)
	if err != nil {
		return 0, err
	}
	var oldKinds, oldTexts []string
	for oldRows.Next() {
		var k, t string
		if err := oldRows.Scan(&k, &t); err != nil {
			oldRows.Close()
			return 0, err
		}
		oldKinds = append(oldKinds, k)
		oldTexts = append(oldTexts, t)
	}
	oldRows.Close()
	if err := oldRows.Err(); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM project_constraints WHERE project_id=$1`, projectID); err != nil {
		return 0, err
	}
	for _, it := range clean {
		if _, err := tx.Exec(`INSERT INTO project_constraints(project_id, kind, text, origin)
VALUES ($1,$2,$3,'human')`, projectID, it.Kind, it.Text); err != nil {
			return 0, err
		}
	}

	// 同步到项目下所有任务（含已完成任务：重测/补测时仍应遵守项目红线）。
	rows, err := tx.Query(`SELECT exploration_id FROM tasks
WHERE project_id=$1 AND deleted_at IS NULL`, projectID)
	if err != nil {
		return 0, err
	}
	var exps []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		exps = append(exps, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	synced := 0
	for _, eid := range exps {
		// 删旧副本：origin='project' 全部清掉；另外把「与旧项目约束同文的
		// origin='template' 副本」也清掉（历史版本模板复制未去重，且项目改约束后
		// 这些模板副本会变成陈旧叠加项）。任务自己/拆解器抽的 human/goals 不动。
		if len(oldKinds) > 0 {
			if _, err := tx.Exec(`
DELETE FROM task_constraints c
WHERE c.exploration_id=$1
  AND (
    c.origin='project'
    OR (
      c.origin='template'
      AND EXISTS (
        SELECT 1 FROM unnest($2::text[], $3::text[]) AS o(kind, text)
        WHERE o.kind=c.kind AND o.text=c.text
      )
    )
  )`, eid, oldKinds, oldTexts); err != nil {
				return 0, err
			}
		} else {
			if _, err := tx.Exec(`DELETE FROM task_constraints
WHERE exploration_id=$1 AND origin='project'`, eid); err != nil {
				return 0, err
			}
		}
		res, err := tx.Exec(`
INSERT INTO task_constraints(exploration_id, kind, text, origin)
SELECT $1, p.kind, p.text, 'project'
FROM project_constraints p
WHERE p.project_id=$2
ORDER BY (p.kind='deny'), p.id
ON CONFLICT (exploration_id, kind, text) DO NOTHING`, eid, projectID)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		synced += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return synced, nil
}

// CopyProjectConstraintsToTask 把项目约束复制进任务的 task_constraints
// （origin=project）。批量下发每个任务调一次；去重按 (kind,text)，避免重复下发
// 同一批目标时同一任务出现两遍（任务本身是新建的，实际不会重复，防御性保留）。
func (d *DB) CopyProjectConstraintsToTask(projectID, explorationID int64) (int, error) {
	res, err := d.Exec(`
INSERT INTO task_constraints(exploration_id, kind, text, origin)
SELECT $2, p.kind, p.text, 'project'
FROM project_constraints p
WHERE p.project_id=$1
ORDER BY (p.kind='deny'), p.id
ON CONFLICT (exploration_id, kind, text) DO NOTHING`, projectID, explorationID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// InsertTaskConstraints 写入任务创建时手工/LLM 解析的约束（origin=human）。
// 与 goals 拆解器随后抽取的约束并存（去重同 CopyProjectConstraintsToTask）。
func (d *DB) InsertTaskConstraints(explorationID int64, items []ConstraintInput) (int, error) {
	n := 0
	for _, it := range items {
		kind := strings.TrimSpace(strings.ToLower(it.Kind))
		text := strings.TrimSpace(it.Text)
		if kind != "allow" && kind != "deny" {
			return n, fmt.Errorf("约束类型必须是 allow 或 deny")
		}
		if text == "" {
			continue
		}
		res, err := d.Exec(`
INSERT INTO task_constraints(exploration_id, kind, text, origin)
VALUES ($1,$2,$3,'human')
ON CONFLICT (exploration_id, kind, text) DO NOTHING`, explorationID, kind, text)
		if err != nil {
			return n, err
		}
		if rows, _ := res.RowsAffected(); rows > 0 {
			n++
		}
	}
	return n, nil
}
