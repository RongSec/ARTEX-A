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
	"fmt"
	"strings"
	"time"
)

// 非 Web 目标的材料类型。task_artifacts 存的是「材料」不是被测目标，
// 不进 assets 与 Web 覆盖度分母；从材料里提取出的接口/域名再进 assets。
var taskArtifactKinds = map[string]bool{
	"source":      true,
	"app":         true,
	"miniprogram": true,
	"firmware":    true,
	"ics":         true,
	"other":       true,
}

// 非 Web 目标材料的消费状态。
// pending(未消费) → consuming(消费中) → consumed(已消费)；unobtained(未获得)
// 表示只拿到了线索（二维码/AppID/无运行环境），原样登记等待人工补充材料。
var taskArtifactConsumeStatuses = map[string]bool{
	"pending":    true,
	"consuming":  true,
	"consumed":   true,
	"unobtained": true,
}

// NormalizeTaskArtifactKind 规范化并兼容常见别名；未知类型返回原值（空串表示自动识别）。
func NormalizeTaskArtifactKind(kind string) string {
	k := strings.ToLower(strings.TrimSpace(kind))
	switch k {
	case "":
		return ""
	case "code", "src", "source":
		return "source"
	case "apk", "ipa", "aab", "hap", "app", "android", "ios":
		return "app"
	case "mini-program", "mini_program", "mini program", "wxapkg", "miniprogram":
		return "miniprogram"
	case "firmware", "iot", "fw":
		return "firmware"
	case "ics", "ot", "scada", "工控":
		return "ics"
	case "other", "其他":
		return "other"
	}
	return k
}

func ValidTaskArtifactKind(kind string) bool {
	return taskArtifactKinds[NormalizeTaskArtifactKind(kind)]
}

// NormalizeTaskArtifactConsumeStatus 规范化消费状态；空串返回空串（由调用方决定默认值/是否保留原值）。
func NormalizeTaskArtifactConsumeStatus(status string) string {
	s := strings.ToLower(strings.TrimSpace(status))
	switch s {
	case "", "pending", "未消费":
		if s == "" {
			return ""
		}
		return "pending"
	case "consuming", "in_progress", "消费中":
		return "consuming"
	case "consumed", "done", "已消费":
		return "consumed"
	case "unobtained", "missing", "未获得":
		return "unobtained"
	}
	return s
}

func ValidTaskArtifactConsumeStatus(status string) bool {
	return taskArtifactConsumeStatuses[NormalizeTaskArtifactConsumeStatus(status)]
}

// 非 Web 材料的安全预检状态。
//   - clean：主动获取的材料通过静态安全预检，可进入正常消费流程；
//   - risky：主动获取的材料命中高风险内容，标记为风险并隔离，禁止进入消费流程；
//   - skipped：人工上传/人工补充材料，或还没有本地文件（URL/线索/未获得），不适用自动预检；
//   - 空串：升级前遗留记录，UI 不显示风险标签，也不按风险拦截（兼容旧数据）。
const (
	TaskArtifactRiskClean   = "clean"
	TaskArtifactRiskRisky   = "risky"
	TaskArtifactRiskSkipped = "skipped"
)

var taskArtifactRiskStatuses = map[string]bool{
	TaskArtifactRiskClean:   true,
	TaskArtifactRiskRisky:   true,
	TaskArtifactRiskSkipped: true,
}

// NormalizeTaskArtifactRiskStatus 规范化风险预检状态；未知值原样返回交给校验拒绝。
func NormalizeTaskArtifactRiskStatus(status string) string {
	s := strings.ToLower(strings.TrimSpace(status))
	switch s {
	case "", "safe", "ok", "pass", "passed", "通过", "安全":
		if s == "" {
			return ""
		}
		return TaskArtifactRiskClean
	case "risk", "danger", "dangerous", "malicious", "unsafe", "blocked", "风险", "危险":
		return TaskArtifactRiskRisky
	case "skip", "skipped", "manual", "uploaded", "免检", "跳过":
		return TaskArtifactRiskSkipped
	}
	return s
}

func ValidTaskArtifactRiskStatus(status string) bool {
	s := NormalizeTaskArtifactRiskStatus(status)
	return s == "" || taskArtifactRiskStatuses[s]
}

type TaskArtifact struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	Kind          string          `json:"kind"`
	Name          string          `json:"name"`
	Origin        string          `json:"origin"`
	Path          string          `json:"path"`
	SizeBytes     int64           `json:"size_bytes"`
	SHA256        string          `json:"sha256,omitempty"`
	Meta          json.RawMessage `json:"meta"`
	ConsumeStatus string          `json:"consume_status"`
	ObtainHint    string          `json:"obtain_hint,omitempty"`
	RiskStatus    string          `json:"risk_status,omitempty"`
	RiskReason    string          `json:"risk_reason,omitempty"`
	RiskDetail    json.RawMessage `json:"risk_detail,omitempty"`
	RiskCheckedAt *time.Time      `json:"risk_checked_at,omitempty"`
	ConsumedAt    *time.Time      `json:"consumed_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type SaveTaskArtifactReq struct {
	TaskID        int64           `json:"task_id"`
	Kind          string          `json:"kind"`
	Name          string          `json:"name"`
	Origin        string          `json:"origin"`
	Path          string          `json:"path"`
	SizeBytes     int64           `json:"size_bytes"`
	SHA256        string          `json:"sha256"`
	Meta          json.RawMessage `json:"meta"`
	ConsumeStatus string          `json:"consume_status"`
	ObtainHint    string          `json:"obtain_hint"`
	RiskStatus    string          `json:"risk_status"`
	RiskReason    string          `json:"risk_reason"`
	RiskDetail    json.RawMessage `json:"risk_detail"`
	RiskCheckedAt *time.Time      `json:"risk_checked_at"`
}

const taskArtifactSelectCols = `id, task_id, kind, name, origin, path, size_bytes, sha256, meta,
	consume_status, obtain_hint, risk_status, risk_reason, risk_detail, risk_checked_at,
	consumed_at, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTaskArtifact(sc rowScanner) (*TaskArtifact, error) {
	var a TaskArtifact
	var sha sql.NullString
	var riskDetail json.RawMessage
	var riskCheckedAt sql.NullTime
	var consumedAt sql.NullTime
	if err := sc.Scan(&a.ID, &a.TaskID, &a.Kind, &a.Name, &a.Origin, &a.Path,
		&a.SizeBytes, &sha, &a.Meta, &a.ConsumeStatus, &a.ObtainHint,
		&a.RiskStatus, &a.RiskReason, &riskDetail, &riskCheckedAt,
		&consumedAt, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.SHA256 = sha.String
	if len(riskDetail) > 0 {
		a.RiskDetail = riskDetail
	}
	if riskCheckedAt.Valid {
		t := riskCheckedAt.Time
		a.RiskCheckedAt = &t
	}
	if consumedAt.Valid {
		t := consumedAt.Time
		a.ConsumedAt = &t
	}
	if a.ConsumeStatus == "" {
		a.ConsumeStatus = "pending"
	}
	return &a, nil
}

// SaveTaskArtifact 登记一条材料。同任务同 kind 同名视为同一条（更新，不重复插入），
// 这样 agent 多次扫同一个包不会刷出一堆重复行。
// 更新已有记录时，未显式传入 consume_status / obtain_hint / risk_status 不会覆盖原值。
func (d *DB) SaveTaskArtifact(ctx context.Context, r SaveTaskArtifactReq) (int64, error) {
	if r.Origin == "" {
		r.Origin = "discovered"
	}
	meta := r.Meta
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	status := NormalizeTaskArtifactConsumeStatus(r.ConsumeStatus)
	if status != "" && !ValidTaskArtifactConsumeStatus(status) {
		return 0, fmt.Errorf("consume_status 只能是 pending / consuming / consumed / unobtained")
	}
	riskStatus := NormalizeTaskArtifactRiskStatus(r.RiskStatus)
	if !ValidTaskArtifactRiskStatus(riskStatus) {
		return 0, fmt.Errorf("risk_status 只能是 clean / risky / skipped")
	}
	riskReason := strings.TrimSpace(r.RiskReason)
	riskDetail := r.RiskDetail
	if len(riskDetail) == 0 {
		riskDetail = json.RawMessage(`{}`)
	}
	insertStatus := status
	if insertStatus == "" {
		insertStatus = "pending"
	}
	obtainHint := strings.TrimSpace(r.ObtainHint)
	var riskCheckedAt any
	if r.RiskCheckedAt != nil {
		riskCheckedAt = *r.RiskCheckedAt
	} else if riskStatus != "" {
		riskCheckedAt = time.Now()
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO task_artifacts (task_id, kind, name, origin, path, size_bytes, sha256, meta, consume_status, obtain_hint, risk_status, risk_reason, risk_detail, risk_checked_at, consumed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
  CASE WHEN $11<>'' THEN COALESCE($14::timestamptz, now()) ELSE NULL END,
  CASE WHEN $9='consumed' THEN now() ELSE NULL END)
ON CONFLICT DO NOTHING
RETURNING id`, r.TaskID, r.Kind, r.Name, r.Origin, r.Path, r.SizeBytes, r.SHA256, meta, insertStatus, obtainHint,
		riskStatus, riskReason, riskDetail, riskCheckedAt).Scan(&id)
	if err == sql.ErrNoRows {
		// 已存在同一条：更新路径/大小/提取物，返回原 id。
		err = d.QueryRowContext(ctx, `
UPDATE task_artifacts SET origin=$4, path=$5, size_bytes=$6, sha256=$7, meta=$8,
  consume_status = CASE WHEN $9 <> '' THEN $9 ELSE consume_status END,
  obtain_hint = CASE WHEN $10 <> '' THEN $10 ELSE obtain_hint END,
  risk_status = CASE WHEN $11 <> '' THEN $11 ELSE risk_status END,
  risk_reason = CASE WHEN $11 <> '' THEN $12 ELSE risk_reason END,
  risk_detail = CASE WHEN $11 <> '' THEN $13 ELSE risk_detail END,
  risk_checked_at = CASE WHEN $11 <> '' THEN COALESCE($14::timestamptz, now()) ELSE risk_checked_at END,
  consumed_at = CASE WHEN $9 = 'consumed' THEN now() WHEN $9 IN ('pending','consuming','unobtained') THEN NULL ELSE consumed_at END,
  updated_at=now()
WHERE task_id=$1 AND kind=$2 AND name=$3
RETURNING id`, r.TaskID, r.Kind, r.Name, r.Origin, r.Path, r.SizeBytes, r.SHA256, meta, status, obtainHint,
			riskStatus, riskReason, riskDetail, riskCheckedAt).Scan(&id)
	}
	return id, err
}

func (d *DB) ListTaskArtifacts(ctx context.Context, taskID int64) ([]TaskArtifact, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+taskArtifactSelectCols+`
FROM task_artifacts WHERE task_id=$1 ORDER BY created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskArtifact{}
	for rows.Next() {
		a, err := scanTaskArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (d *DB) GetTaskArtifact(ctx context.Context, taskID, id int64) (*TaskArtifact, error) {
	a, err := scanTaskArtifact(d.QueryRowContext(ctx, `SELECT `+taskArtifactSelectCols+`
FROM task_artifacts WHERE task_id=$1 AND id=$2`, taskID, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

// UpdateTaskArtifactPath 更新材料落盘路径（风险材料移入隔离目录后同步 DB）。
func (d *DB) UpdateTaskArtifactPath(ctx context.Context, taskID, id int64, path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	_, err := d.ExecContext(ctx, `
UPDATE task_artifacts SET path=$1, updated_at=now()
WHERE task_id=$2 AND id=$3`, strings.TrimSpace(path), taskID, id)
	return err
}

// UpdateTaskArtifactConsume 更新单条材料的消费状态与人工获取说明。
func (d *DB) UpdateTaskArtifactConsume(ctx context.Context, taskID, id int64, status, obtainHint string) error {
	st := NormalizeTaskArtifactConsumeStatus(status)
	if !ValidTaskArtifactConsumeStatus(st) {
		return fmt.Errorf("consume_status 只能是 pending / consuming / consumed / unobtained")
	}
	_, err := d.ExecContext(ctx, `
UPDATE task_artifacts SET
  consume_status=$1,
  obtain_hint=CASE WHEN $2 <> '' THEN $2 ELSE obtain_hint END,
  consumed_at=CASE WHEN $1='consumed' THEN now() ELSE NULL END,
  updated_at=now()
WHERE task_id=$3 AND id=$4`, st, strings.TrimSpace(obtainHint), taskID, id)
	return err
}

func (d *DB) DeleteTaskArtifact(ctx context.Context, taskID, id int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM task_artifacts WHERE id=$1 AND task_id=$2`, id, taskID)
	return err
}

// FindTaskArtifactBySHA 在同一任务内按 SHA-256 查重（上传去重）。
func (d *DB) FindTaskArtifactBySHA(ctx context.Context, taskID int64, sha string) (*TaskArtifact, error) {
	if strings.TrimSpace(sha) == "" {
		return nil, nil
	}
	a, err := scanTaskArtifact(d.QueryRowContext(ctx, `SELECT `+taskArtifactSelectCols+`
FROM task_artifacts WHERE task_id=$1 AND sha256=$2 ORDER BY id LIMIT 1`, taskID, sha))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

// SaveArtifact 供探索 store 侧调用（agent 工具通过它登记材料）。
// 同一任务内先按 SHA-256、再按落盘路径后缀查重：人工 supply 后规划者/worker
// 再次登记同一实物时复用原条目，避免同一文件出现两条重复材料。
func (s *ExplorationStore) SaveArtifact(ctx context.Context, r SaveTaskArtifactReq) (int64, error) {
	// 同 SHA 复用必须同来源或已预检通过：避免“人工上传的同一文件已 skipped，agent 主动下载
	// 同字节文件时直接复用跳过安全预检”。跨来源时继续走 SaveTaskArtifact 重新判定/更新。
	reusable := func(a *TaskArtifact) bool {
		if a == nil {
			return false
		}
		if a.Origin == r.Origin || a.RiskStatus == TaskArtifactRiskClean {
			return true
		}
		return a.Origin == "uploaded" && r.Origin == "uploaded"
	}
	if sha := strings.TrimSpace(r.SHA256); sha != "" {
		if a, err := s.db.FindTaskArtifactBySHA(ctx, r.TaskID, sha); err == nil && reusable(a) {
			return a.ID, nil
		}
	}
	if p := strings.TrimPrefix(strings.TrimSpace(r.Path), "/"); p != "" {
		var id int64
		var origin, riskStatus string
		err := s.db.QueryRowContext(ctx, `SELECT id, origin, risk_status FROM task_artifacts
WHERE task_id=$1 AND path<>'' AND (path=$2 OR right(path, length($2)+1) = '/' || $2)
ORDER BY id LIMIT 1`, r.TaskID, p).Scan(&id, &origin, &riskStatus)
		if err == nil && id > 0 {
			a := &TaskArtifact{ID: id, Origin: origin, RiskStatus: riskStatus}
			if reusable(a) {
				return id, nil
			}
		}
	}
	return s.db.SaveTaskArtifact(ctx, r)
}

// UpdateArtifactPath 更新当前任务内单条材料的路径（隔离移动后同步）。
func (s *ExplorationStore) UpdateArtifactPath(ctx context.Context, id int64, path string) error {
	tid, err := s.TaskID()
	if err != nil {
		return err
	}
	return s.db.UpdateTaskArtifactPath(ctx, tid, id, path)
}

// ListArtifacts 供探索 store 侧调用（agent 工具 list_artifacts）。
func (s *ExplorationStore) ListArtifacts(ctx context.Context) ([]TaskArtifact, error) {
	tid, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	return s.db.ListTaskArtifacts(ctx, tid)
}

// TaskIDOf 暴露 store 的 taskID 给工具层（工具需要它填 task_artifacts.task_id）。
func (s *ExplorationStore) TaskIDOf() int64 {
	tid, _ := s.TaskID()
	return tid
}

// TaskArtifactIDsInPayload 从意图 payload 里读取 artifact_ids（兼容 JSON 数字/字符串）。
func TaskArtifactIDsInPayload(payload json.RawMessage) []int64 {
	if len(payload) == 0 {
		return nil
	}
	var p struct {
		ArtifactIDs []json.RawMessage `json:"artifact_ids"`
	}
	if json.Unmarshal(payload, &p) != nil || len(p.ArtifactIDs) == 0 {
		return nil
	}
	seen := map[int64]bool{}
	out := make([]int64, 0, len(p.ArtifactIDs))
	for _, raw := range p.ArtifactIDs {
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			var s string
			if json.Unmarshal(raw, &s) != nil {
				continue
			}
			if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n); err != nil {
				continue
			}
		}
		if n > 0 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// ListTaskArtifacts 列出本任务全部非 Web 材料（用于 add_intent 缺省时按 summary 推断 artifact_ids）。
func (s *ExplorationStore) ListTaskArtifacts() ([]TaskArtifact, error) {
	tid, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(context.Background(), `SELECT `+taskArtifactSelectCols+`
FROM task_artifacts WHERE task_id=$1 ORDER BY id`, tid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskArtifact{}
	for rows.Next() {
		a, err := scanTaskArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// ArtifactsByIDs 取本任务内指定 ID 的材料（用于 add_intent 校验 artifact_ids）。
func (s *ExplorationStore) ArtifactsByIDs(ids []int64) ([]TaskArtifact, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	tid, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(context.Background(), `SELECT `+taskArtifactSelectCols+`
FROM task_artifacts WHERE task_id=$1 AND id = ANY($2::bigint[])`, tid, marshalInt64Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskArtifact{}
	for rows.Next() {
		a, err := scanTaskArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// SetArtifactsStatusForIntent 把某条意图 payload.artifact_ids 关联的材料批量置状态。
func (s *ExplorationStore) SetArtifactsStatusForIntent(intentID int64, status, obtainHint string) error {
	node, err := s.GetNode(intentID)
	if err != nil || node == nil {
		return err
	}
	ids := TaskArtifactIDsInPayload(node.Payload)
	if len(ids) == 0 {
		return nil
	}
	st := NormalizeTaskArtifactConsumeStatus(status)
	if !ValidTaskArtifactConsumeStatus(st) {
		return fmt.Errorf("consume_status 只能是 pending / consuming / consumed / unobtained")
	}
	tid, err := s.TaskID()
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(context.Background(), `
UPDATE task_artifacts SET
  consume_status=$1,
  obtain_hint=CASE WHEN $2 <> '' THEN $2 ELSE obtain_hint END,
  consumed_at=CASE WHEN $1='consumed' THEN now() ELSE NULL END,
  updated_at=now()
WHERE task_id=$3 AND id = ANY($4::bigint[])`, st, strings.TrimSpace(obtainHint), tid, marshalInt64Array(ids))
	return err
}