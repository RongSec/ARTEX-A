package server

// clarify_tools.go —— 取证式澄清的工具执行器（server 侧实现）。
//
// 原则：证据是模型**主动去取**的（读脚本、读历史、读产物），而不是预先把
// 上下文塞满。每条工具结果都带「来源标识」（文件路径 / 记录编号 / 产物 id），
// 让模型的 evidence 有据可查、可审计。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
)

// clarifyToolExecutor 把取证工具映射到具体数据源。
type clarifyToolExecutor struct {
	s         *Server
	taskID    string
	pendingID int64
	dataDir   string
}

// Execute 实现 intercept.ClarifyExecutor。
func (e *clarifyToolExecutor) Execute(ctx context.Context, name string, input json.RawMessage) (string, error) {
	var args struct {
		Path       string `json:"path"`
		TaskID     string `json:"task_id"`
		ArtifactID string `json:"artifact_id"`
		Keyword    string `json:"keyword"`
		Kind       string `json:"kind"`
		Limit      int    `json:"limit"`
	}
	_ = json.Unmarshal(input, &args)
	if args.TaskID == "" {
		args.TaskID = e.taskID
	}
	switch name {
	case "read_file":
		return e.readFile(args.Path)
	case "read_transcript":
		return e.readTranscript(args.Limit)
	case "read_artifact":
		// 产物=任务目录里的文件（脚本输出、响应原文）
		return e.readFile(args.ArtifactID)
	case "search_activity":
		return e.searchActivity(args.Keyword, args.Limit)
	case "read_intent":
		return e.readIntent(args.Keyword, args.Kind, args.Limit)
	default:
		return "", fmt.Errorf("未知工具: %s", name)
	}
}

// taskWorkDir 返回任务工作目录（取证只允许读这里）。
func (e *clarifyToolExecutor) taskWorkDir() string {
	return filepath.Join(e.dataDir, "tasks", e.taskID)
}

// readFile 读任务目录内的文件（脚本、配置、响应原文）。截断 12KB。
func (e *clarifyToolExecutor) readFile(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("缺少 path")
	}
	root := e.taskWorkDir()
	// 允许两种形式：绝对路径（必须在任务目录内）或相对任务目录。
	var abs string
	if filepath.IsAbs(path) {
		abs = filepath.Clean(path)
	} else {
		abs = filepath.Join(root, filepath.Clean(path))
	}
	// 安全：不得越出任务目录。
	rel, err := filepath.Rel(root, abs)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("路径越界（只允许读任务目录 %s 内的文件）", root)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", fmt.Errorf("读文件失败: %v", err)
	}
	const maxBytes = 12 * 1024
	if len(data) > maxBytes {
		data = append(data[:maxBytes], []byte("\n…(截断)")...)
	}
	return fmt.Sprintf("[文件 %s]\n%s", abs, string(data)), nil
}

// readTranscript 读任务最近的执行记录（活动摘要）。
func (e *clarifyToolExecutor) readTranscript(limit int) (string, error) {
	if limit <= 0 || limit > 60 {
		limit = 20
	}
	// 任务 → 探索 id
	var explID int64
	tid, _ := strconv.ParseInt(e.taskID, 10, 64)
	if err := e.s.m.pg.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, tid).Scan(&explID); err != nil || explID == 0 {
		return "（该任务暂无执行记录）", nil
	}
	rows, err := e.s.m.pg.Query(`SELECT id, COALESCE(worker,''), COALESCE(summary,''), COALESCE(detail,'')
		FROM activity WHERE exploration_id=$1 AND COALESCE(summary,'') <> '' ORDER BY id DESC LIMIT $2`, explID, limit)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	n := 0
	for rows.Next() {
		var id int64
		var worker, summary, detail string
		if err := rows.Scan(&id, &worker, &summary, &detail); err != nil {
			return "", err
		}
		if len([]rune(detail)) > 400 {
			detail = string([]rune(detail)[:400]) + "…"
		}
		b.WriteString(fmt.Sprintf("记录#%d [%s] %s\n  详情: %s\n", id, worker, summary, detail))
		n++
	}
	if n == 0 {
		return "（无记录）", nil
	}
	return b.String(), nil
}

// searchActivity 按关键词在活动摘要里检索（数据来源追溯）。
func (e *clarifyToolExecutor) searchActivity(keyword string, limit int) (string, error) {
	if limit <= 0 || limit > 60 {
		limit = 30
	}
	kw := strings.TrimSpace(keyword)
	if kw == "" {
		return "（缺少 keyword）", nil
	}
	// activity 表按 exploration_id 归属（没有 task_id 列），先解析任务对应的探索。
	var explID int64
	tid, _ := strconv.ParseInt(e.taskID, 10, 64)
	if err := e.s.m.pg.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, tid).Scan(&explID); err != nil || explID == 0 {
		return "（该任务暂无活动记录）", nil
	}
	rows, err := e.s.m.pg.Query(`SELECT id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(summary,''), COALESCE(detail,'')
		FROM activity WHERE exploration_id=$1 AND (summary ILIKE '%'||$2||'%' OR detail ILIKE '%'||$2||'%')
		ORDER BY id DESC LIMIT $3`, explID, kw, limit)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	n := 0
	for rows.Next() {
		var id int64
		var worker, kind, summary, detail string
		if err := rows.Scan(&id, &worker, &kind, &summary, &detail); err != nil {
			return "", err
		}
		if len([]rune(detail)) > 300 {
			detail = string([]rune(detail)[:300]) + "…"
		}
		b.WriteString(fmt.Sprintf("记录#%d [%s] %s\n  详情: %s\n", id, worker, summary, detail))
		n++
	}
	if n == 0 {
		return fmt.Sprintf("（没有与 %q 相关的记录）", kw), nil
	}
	return b.String(), nil
}

// 保证编译期接口匹配。
var _ intercept.ClarifyExecutor = (*clarifyToolExecutor)(nil)

// readIntent 查规划层（exploration_nodes 的 intent/fact/goal）——这是「谁派的活、
// 目标对象是不是我方创建」的唯一权威来源。只查 activity 会让模型陷入「这条命令
// 自己被拦」的自我循环，最终判不清（2026-12-07 排查 ask_human 的根因之一）。
func (e *clarifyToolExecutor) readIntent(keyword, kind string, limit int) (string, error) {
	if limit <= 0 || limit > 40 {
		limit = 15
	}
	var explID int64
	tid, _ := strconv.ParseInt(e.taskID, 10, 64)
	if err := e.s.m.pg.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, tid).Scan(&explID); err != nil || explID == 0 {
		return "（该任务暂无规划记录）", nil
	}
	kw := strings.TrimSpace(keyword)
	q := `SELECT id, kind, COALESCE(payload->>'detail',''), COALESCE(owner,''), COALESCE(origin,'')
		FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('intent','fact','goal')`
	params := []any{explID}
	if kw != "" {
		q += ` AND payload::text ILIKE '%'||$2||'%'`
		params = append(params, kw)
	}
	if k := strings.TrimSpace(kind); k != "" {
		q += ` AND kind=$` + strconv.Itoa(len(params)+1)
		params = append(params, k)
	}
	q += ` ORDER BY id DESC LIMIT $` + strconv.Itoa(len(params)+1)
	params = append(params, limit)
	rows, err := e.s.m.pg.Query(q, params...)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	n := 0
	for rows.Next() {
		var id int64
		var k, detail, owner, origin string
		if err := rows.Scan(&id, &k, &detail, &owner, &origin); err != nil {
			return "", err
		}
		if len([]rune(detail)) > 500 {
			detail = string([]rune(detail)[:500]) + "…"
		}
		label := map[string]string{"intent": "意图", "fact": "事实", "goal": "目标"}[k]
		b.WriteString(fmt.Sprintf("%s#%d [owner=%s origin=%s] %s\n", label, id, owner, origin, detail))
		n++
	}
	if n == 0 {
		if kw != "" {
			return fmt.Sprintf("（没有与 %q 相关的意图/事实）", kw), nil
		}
		return "（无记录）", nil
	}
	return b.String(), nil
}
