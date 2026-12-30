package server

// clarify_tools.go —— 取证式澄清与范围扩张审计共用的只读取证工具执行器（server 侧实现）。
//
// 原则：证据是模型**主动去取**的（读脚本、读历史、读产物、查意图），而不是预先把
// 上下文塞满。每条工具结果都带「来源标识」（文件路径 / 记录编号 / 材料 id / 意图 id），
// 让模型的 evidence / chain 有据可查、可审计。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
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
		TaskID     any    `json:"task_id"`
		ArtifactID any    `json:"artifact_id"`
		Keyword    string `json:"keyword"`
		Kind       string `json:"kind"`
		Limit      int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return "", fmt.Errorf("参数解析失败: %v", err)
	}
	taskID := jsonValueString(args.TaskID)
	if taskID == "" {
		taskID = e.taskID
	}
	switch name {
	case "read_file":
		return e.readFile(args.Path)
	case "read_transcript":
		return e.readTranscript(args.Limit)
	case "read_artifact":
		artifactID := jsonValueString(args.ArtifactID)
		if id, err := strconv.ParseInt(strings.TrimSpace(artifactID), 10, 64); err == nil && id > 0 {
			tid, _ := strconv.ParseInt(taskID, 10, 64)
			return e.readTaskArtifact(ctx, tid, id)
		}
		// 兼容旧调用：artifact_id 直接给了任务目录内的文件路径。
		return e.readFile(artifactID)
	case "search_activity":
		return e.searchActivity(args.Keyword, args.Limit)
	case "read_intent":
		return e.readIntent(args.Keyword, args.Kind, args.Limit)
	default:
		return "", fmt.Errorf("未知工具: %s", name)
	}
}

func jsonValueString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

// taskWorkDir 返回任务工作目录（取证只允许读这里）。
func (e *clarifyToolExecutor) taskWorkDir() string {
	return filepath.Join(e.dataDir, "tasks", e.taskID)
}

// resolveTaskPath 将模型给的文件路径约束在任务工作目录内（含符号链接目标校验）。
func (e *clarifyToolExecutor) resolveTaskPath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("缺少 path")
	}
	root, err := filepath.Abs(e.taskWorkDir())
	if err != nil {
		return "", fmt.Errorf("解析任务目录失败: %v", err)
	}
	var abs string
	if filepath.IsAbs(path) {
		abs = filepath.Clean(path)
	} else {
		abs = filepath.Join(root, filepath.Clean(path))
	}
	within := func(p string) bool {
		rel, err := filepath.Rel(root, p)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	if !within(abs) {
		return "", fmt.Errorf("路径越界（只允许读任务目录 %s 内的文件）", root)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && !within(resolved) {
		return "", fmt.Errorf("路径越界（符号链接指向任务目录之外）")
	}
	return abs, nil
}

// readFile 读任务目录内的文件（脚本、配置、响应原文）。文件内容截断 12KB。
func (e *clarifyToolExecutor) readFile(path string) (string, error) {
	abs, err := e.resolveTaskPath(path)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("读文件失败: %v", err)
	}
	if st.IsDir() {
		entries, err := os.ReadDir(abs)
		if err != nil {
			return "", fmt.Errorf("读目录失败: %v", err)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "[目录 %s]\n", abs)
		for i, ent := range entries {
			if i >= 200 {
				fmt.Fprintf(&b, "…（共 %d 项，仅列出前 200 项）\n", len(entries))
				break
			}
			name := ent.Name()
			if ent.IsDir() {
				name += "/"
			}
			b.WriteString(name + "\n")
		}
		return b.String(), nil
	}
	content, err := readTextFile(abs, 12*1024)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("[文件 %s]\n%s", abs, content), nil
}

func readTextFile(abs string, maxBytes int64) (string, error) {
	f, err := os.Open(abs)
	if err != nil {
		return "", fmt.Errorf("读文件失败: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("读文件失败: %v", err)
	}
	if len(data) == 0 {
		return "（空文件）", nil
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Sprintf("（二进制文件，已读取 %d 字节，不展示正文）", len(data)), nil
	}
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
		return string(data) + "\n…(截断)", nil
	}
	return string(data), nil
}

// readTranscript 读任务最近的执行记录（活动摘要 + 详情）。
func (e *clarifyToolExecutor) readTranscript(limit int) (string, error) {
	if limit <= 0 || limit > 60 {
		limit = 20
	}
	var explID int64
	tid, _ := strconv.ParseInt(e.taskID, 10, 64)
	if err := e.s.m.pg.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, tid).Scan(&explID); err != nil || explID == 0 {
		return "（该任务暂无执行记录）", nil
	}
	rows, err := e.s.m.pg.Query(`SELECT id, COALESCE(node_id,0), COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,''), COALESCE(detail,'')
		FROM activity WHERE exploration_id=$1 AND kind NOT IN ('thinking','usage')
		AND (COALESCE(summary,'') <> '' OR COALESCE(detail,'') <> '')
		ORDER BY id DESC LIMIT $2`, explID, limit)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	n := 0
	for rows.Next() {
		var id, nodeID int64
		var worker, kind, tool, summary, detail string
		var isErr bool
		if err := rows.Scan(&id, &nodeID, &worker, &kind, &tool, &isErr, &summary, &detail); err != nil {
			return "", err
		}
		if len([]rune(detail)) > 600 {
			detail = string([]rune(detail)[:600]) + "…"
		}
		fmt.Fprintf(&b, "记录#%d [node=%d worker=%s kind=%s tool=%s err=%v] %s\n", id, nodeID, worker, kind, tool, isErr, summary)
		if strings.TrimSpace(detail) != "" {
			fmt.Fprintf(&b, "  详情: %s\n", detail)
		}
		n++
	}
	if n == 0 {
		return "（无记录）", nil
	}
	return b.String(), nil
}

// searchActivity 按关键词在活动摘要/详情里检索（数据来源追溯）。
func (e *clarifyToolExecutor) searchActivity(keyword string, limit int) (string, error) {
	if limit <= 0 || limit > 60 {
		limit = 30
	}
	kw := strings.TrimSpace(keyword)
	if kw == "" {
		return "（缺少 keyword）", nil
	}
	var explID int64
	tid, _ := strconv.ParseInt(e.taskID, 10, 64)
	if err := e.s.m.pg.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, tid).Scan(&explID); err != nil || explID == 0 {
		return "（该任务暂无活动记录）", nil
	}
	rows, err := e.s.m.pg.Query(`SELECT id, COALESCE(node_id,0), COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,''), COALESCE(detail,'')
		FROM activity WHERE exploration_id=$1 AND kind NOT IN ('thinking','usage')
		AND (summary ILIKE '%'||$2||'%' OR detail ILIKE '%'||$2||'%')
		ORDER BY id DESC LIMIT $3`, explID, kw, limit)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	n := 0
	for rows.Next() {
		var id, nodeID int64
		var worker, kind, tool, summary, detail string
		var isErr bool
		if err := rows.Scan(&id, &nodeID, &worker, &kind, &tool, &isErr, &summary, &detail); err != nil {
			return "", err
		}
		if len([]rune(detail)) > 500 {
			detail = string([]rune(detail)[:500]) + "…"
		}
		fmt.Fprintf(&b, "记录#%d [node=%d worker=%s kind=%s tool=%s err=%v] %s\n", id, nodeID, worker, kind, tool, isErr, summary)
		if strings.TrimSpace(detail) != "" {
			fmt.Fprintf(&b, "  详情: %s\n", detail)
		}
		n++
	}
	if n == 0 {
		return fmt.Sprintf("（没有与 %q 相关的记录）", kw), nil
	}
	return b.String(), nil
}

// 保证编译期接口匹配。
var _ intercept.ClarifyExecutor = (*clarifyToolExecutor)(nil)

// readTaskArtifact 按材料 ID 读 task_artifacts 记录的元信息与文件原文。
// 风险隔离材料只返回元信息，绝不把内容送进模型。
func (e *clarifyToolExecutor) readTaskArtifact(ctx context.Context, taskID, artifactID int64) (string, error) {
	if taskID <= 0 || artifactID <= 0 {
		return "", fmt.Errorf("无效的 task_id/artifact_id")
	}
	a, err := e.s.m.pg.GetTaskArtifact(ctx, taskID, artifactID)
	if err != nil {
		return "", fmt.Errorf("查询材料失败: %v", err)
	}
	if a == nil {
		return fmt.Sprintf("（任务 #%d 未找到材料 #%d）", taskID, artifactID), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[材料 #%d] task=%d kind=%s name=%s origin=%s size=%d consume=%s risk=%s\n",
		a.ID, a.TaskID, a.Kind, a.Name, a.Origin, a.SizeBytes, a.ConsumeStatus, a.RiskStatus)
	if strings.TrimSpace(a.RiskReason) != "" {
		fmt.Fprintf(&b, "风险说明: %s\n", a.RiskReason)
	}
	if meta := strings.TrimSpace(string(a.Meta)); meta != "" && meta != "null" {
		if len([]rune(meta)) > 1200 {
			meta = string([]rune(meta)[:1200]) + "…"
		}
		fmt.Fprintf(&b, "meta: %s\n", meta)
	}
	if strings.TrimSpace(a.ObtainHint) != "" {
		fmt.Fprintf(&b, "获取提示: %s\n", a.ObtainHint)
	}
	if a.RiskStatus == db.TaskArtifactRiskRisky {
		b.WriteString("（风险材料已隔离，不返回正文）")
		return b.String(), nil
	}
	path := strings.TrimSpace(a.Path)
	if path == "" {
		b.WriteString("（该材料没有本地文件路径，可能只有线索/URL）")
		return b.String(), nil
	}
	if strings.HasPrefix(strings.ToLower(path), "http://") || strings.HasPrefix(strings.ToLower(path), "https://") {
		fmt.Fprintf(&b, "材料 URL: %s", path)
		return b.String(), nil
	}
	abs, err := e.resolveTaskPath(path)
	if err != nil {
		b.WriteString("（材料路径不在任务工作目录内或无权限读取，仅返回元信息）")
		return b.String(), nil
	}
	st, err := os.Stat(abs)
	if err != nil {
		fmt.Fprintf(&b, "（材料文件不可读: %v）", err)
		return b.String(), nil
	}
	if st.IsDir() {
		entries, _ := os.ReadDir(abs)
		fmt.Fprintf(&b, "材料目录: %s\n", abs)
		for i, ent := range entries {
			if i >= 100 {
				fmt.Fprintf(&b, "…（共 %d 项）\n", len(entries))
				break
			}
			name := ent.Name()
			if ent.IsDir() {
				name += "/"
			}
			b.WriteString(name + "\n")
		}
		return b.String(), nil
	}
	content, err := readTextFile(abs, 12*1024)
	if err != nil {
		fmt.Fprintf(&b, "（材料读取失败: %v）", err)
		return b.String(), nil
	}
	fmt.Fprintf(&b, "[材料原文 %s]\n%s", abs, content)
	return b.String(), nil
}

// readIntent 查规划层（exploration_nodes 的 intent/fact/goal）——判断候选目标
// 属于哪个意图、是否来自任务计划/已确认事实的权威来源。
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
	q := `SELECT id, kind, COALESCE(payload->>'summary',''),
	             COALESCE(payload->>'detail', payload->>'description',''),
	             COALESCE(owner,''), COALESCE(origin,''), COALESCE(state,'')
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
		var k, summary, detail, owner, origin, state string
		if err := rows.Scan(&id, &k, &summary, &detail, &owner, &origin, &state); err != nil {
			return "", err
		}
		if len([]rune(summary)) > 600 {
			summary = string([]rune(summary)[:600]) + "…"
		}
		if len([]rune(detail)) > 800 {
			detail = string([]rune(detail)[:800]) + "…"
		}
		label := map[string]string{"intent": "意图", "fact": "事实", "goal": "目标"}[k]
		fmt.Fprintf(&b, "%s#%d [owner=%s origin=%s state=%s] %s\n", label, id, owner, origin, state, summary)
		if strings.TrimSpace(detail) != "" && detail != summary {
			fmt.Fprintf(&b, "  详情: %s\n", detail)
		}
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
