package server

// projects.go —— artex-hs 二开「项目-任务两级模型」的服务端（T05）。
//
// 设计约束（对照架构文档 §1.1/§1.2/§6.2）：
//   - 项目是纯分组层：不建任务、不碰引擎；任务经 tasks.project_id 可选归属，
//     NULL=无项目，原版路径（createTask/编排 spawn/归档……）零改动。
//   - 响应沿用 writeJSON/writeErr 裸格式，不造 {code,data} 信封。
//   - 详情聚合复用 listTasks 的 taskDTO + TaskListMetricsAll 口径（token/目标/
//     finding 与任务列表页完全同源），不另写一套统计 SQL。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// AttachTaskProject 把已存在的（未启动的）任务挂到项目或摘除归属（T05 挂/摘、
// T06 建后归位共用）。只动 project_id 一列 + 内存 handle，不做队列/状态迁移。
// projectID=nil 表示摘除。
//
// 返回值 changed=本次归属变动涉及的项目 id 集（去重，最多两个）：挂载时含新
// 项目（补该任务存量图投影）、摘除/换挂时含旧项目（清该任务残留行）。调用方
// （tasksAttachProject handler）据此后台异步 RebuildProjectIndex——见小项 X。
// 归属写入本身成功即返回，重建异步进行、失败不回传给本函数。
// DetachProjectTasks 项目被删除后同步内存视图：DB 侧 tasks.project_id 由 FK
// SET NULL 置空，但常驻内存的 Task 对象仍持有旧 project_id，接口会继续返回
// 已不存在的项目（实测踩过）。这里只清内存，不再写库。
func (m *Manager) DetachProjectTasks(projectID int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tasks {
		if t.ProjectID != nil && *t.ProjectID == projectID {
			t.ProjectID = nil
		}
	}
}

func (m *Manager) AttachTaskProject(id string, projectID *int64) (changed []int64, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, err
	}
	// 旧归属先读（UPDATE 后拿不到）：摘除/换挂时旧项目也要重建清残留行。
	var oldPID int64
	{
		var op sql.NullInt64
		if err := m.pg.QueryRow(`SELECT project_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, n).Scan(&op); err != nil {
			return nil, err
		}
		oldPID = op.Int64
	}
	var rows int64
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1 AND deleted_at IS NULL`, n).Scan(&rows); err != nil {
		return nil, err
	}
	if rows == 0 {
		return nil, errors.New("task not found")
	}
	if projectID != nil {
		var exists bool
		if err := m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1)`, *projectID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, errors.New("project not found")
		}
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET project_id=$2 WHERE id=$1`, n, projectID); err != nil {
		return nil, err
	}
	m.mu.Lock()
	var expID int64
	if t := m.tasks[id]; t != nil {
		t.ProjectID = cloneInt64Ptr(projectID)
		expID = t.ExpID
	}
	m.mu.Unlock()
	// 归属变了，消费侧 exploration→project 缓存必须作废，否则在途事件按旧
	// project_id 投影。回调绑定只在 taskFromPG（handle 发布前）做一次且永不
	// 改写（运行期改字段与运行中协程的读构成数据竞争）。[已核实 T12 裁决2]
	// 运行期挂/摘项目的投影语义：挂载后该任务的回调并未新增（事件暂不产生）；
	// 小项 X 起由调用方后台异步 RebuildProjectIndex 立即补齐（不再等任务重启）。
	// 摘除后存量回调的事件因缓存失效解析到新 pid=0 被丢弃，旧投影行由旧项目
	// 这次重建清掉。
	if expID > 0 {
		m.projectIndexer.InvalidateTaskMapping(expID)
	}
	// 汇总受影响项目：旧（>0 且与新不同）+ 新（>0）。dedup 防换挂同项目时空转。
	newPID := int64(0)
	if projectID != nil {
		newPID = *projectID
	}
	if oldPID > 0 && oldPID != newPID {
		changed = append(changed, oldPID)
	}
	if newPID > 0 {
		changed = append(changed, newPID)
	}
	return changed, nil
}

// --- HTTP handlers ---

// projectsCreate 建项目。body {name, description?, owner?, concurrency?,
// observer_enabled?, report_template_id?, auto_report?, auto_report_tasks?,
// reader_enabled?}（auto_report=只出项目汇总；auto_report_tasks=子任务都出，
// 两者可同勾=叠加）。
// V6-DUAL：observer_enabled（跨任务/项目内）与 reader_enabled（跨项目）各自
// 独立生效、各自回显，互不镜像。
func (s *Server) projectsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name             string `json:"name"`
		Description      string `json:"description"`
		Owner            string `json:"owner"`
		Concurrency      int    `json:"concurrency"`
		ObserverEnabled  bool   `json:"observer_enabled"`
		ReportTemplateID *int64 `json:"report_template_id"`
		AutoReport       bool   `json:"auto_report"`
		AutoReportTasks  bool   `json:"auto_report_tasks"`
		ReaderEnabled    bool   `json:"reader_enabled"`
		ReaderVisible    bool   `json:"reader_visible"`
		ScopeEnforce     bool   `json:"scope_enforce"`
		// SandboxEnabled/WallClockEnabled 为项目默认沙箱/墙钟开关；省略默认开启，
		// 跟随蜜罐对抗全局参数。
		SandboxEnabled *bool `json:"sandbox_enabled"`
		// HoneypotMode 项目级蜜罐命令对抗开关（off/standard/strict），与沙箱独立。
		// 仅保留后端兼容；创建/项目表单已移除该设置，新项目默认 off。
		HoneypotMode     string `json:"honeypot_mode"`
		WallClockEnabled *bool  `json:"wall_clock_enabled"`
		// ScopeAutoApprove 项目级范围扩张审批策略覆盖；空串=继承系统全局策略。
		ScopeAutoApprove string `json:"scope_auto_approve"`
		// TaskTemplateID 项目默认任务模板；0/null=不预设。校验存在性后落库。
		TaskTemplateID *int64 `json:"task_template_id"`
		// Targets/Credentials 项目默认测试资产（原始文本）与凭据行；批量下发
		// 时作为默认值带出，项目详情页可编辑。
		Targets string `json:"targets"`
		// PlannerGoal/Goals 解析产物（目标全文 + 目标条目）；下发/同步直接复用。
		PlannerGoal string            `json:"planner_goal"`
		Goals       []db.TemplateGoal `json:"goals"`
		Credentials []map[string]any  `json:"credentials"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "项目名不能为空")
		return
	}
	scopeAutoApprove, scopePolicyOK := db.NormalizeScopeAutoApproveOverride(req.ScopeAutoApprove)
	if !scopePolicyOK {
		writeErr(w, 400, "scope_auto_approve 仅支持 standard|strict 或留空继承")
		return
	}
	req.ScopeAutoApprove = scopeAutoApprove
	// 模板存在性校验（仿 reportgen.go:331-340）：传了 >0 就必须是真的模板行；
	// 0/null 视为不绑定。
	if req.ReportTemplateID != nil && *req.ReportTemplateID > 0 {
		t, err := s.m.PG().GetReportTemplate(*req.ReportTemplateID)
		if err != nil {
			writeErr(w, 500, "读取模板失败: "+err.Error())
			return
		}
		if t == nil {
			writeErr(w, 400, "模板不存在")
			return
		}
	}
	// 项目默认任务模板：传了 >0 就必须是真的模板行（同报告模板校验范式）。
	if req.TaskTemplateID != nil && *req.TaskTemplateID > 0 {
		if t, err := s.m.PG().GetTaskTemplate(*req.TaskTemplateID); err != nil {
			writeErr(w, 500, "读取任务模板失败: "+err.Error())
			return
		} else if t == nil {
			writeErr(w, 400, "任务模板不存在")
			return
		}
	}
	p, err := s.m.PG().CreateProject(db.CreateProjectInput{
		Name:             req.Name,
		Description:      req.Description,
		Owner:            req.Owner,
		Concurrency:      req.Concurrency,
		ObserverEnabled:  req.ObserverEnabled,
		ReportTemplateID: req.ReportTemplateID,
		AutoReport:       req.AutoReport,
		AutoReportTasks:  req.AutoReportTasks,
		ReaderEnabled:    req.ReaderEnabled,
		ReaderVisible:    req.ReaderVisible,
		ScopeEnforce:     req.ScopeEnforce,
		SandboxEnabled:   req.SandboxEnabled,
		HoneypotMode:     req.HoneypotMode,
		WallClockEnabled: req.WallClockEnabled,
		ScopeAutoApprove: req.ScopeAutoApprove,
		TaskTemplateID:   req.TaskTemplateID,
		Targets:          req.Targets,
		Credentials:      req.Credentials,
		PlannerGoal:      req.PlannerGoal,
		Goals:            req.Goals,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, p)
}

// projectsPause 暂停项目：状态置 paused（dispatcher 不再放行排队任务），并把
// 项目内正在跑/等待中的单个任务一并暂停，打 paused_by_project 标记。
// 排队中的批量任务保持 queued：项目非 active，dispatcher 自然不会认领；
// 若把它们也 pause，任务就脱离了批量队列，恢复时只能逐个手动继续。
func (s *Server) projectsPause(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	p, err := s.m.PG().GetProject(pid)
	if errors.Is(err, db.ErrProjectNotFound) {
		writeErr(w, 404, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p.Status == "paused" {
		// 项目已是 paused 也要把旗下在跑/等待的任务压一遍（幂等）：
		// 「先暂停项目、任务后来才启动」的场景下，如果这里直接返回，
		// 这些任务就永远压不住——这正是「项目暂停了但任务还在跑」的根因。
		paused, err2 := s.pauseProjectTasks(pid)
		if err2 != nil {
			writeErr(w, 500, err2.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "status": "paused", "paused": paused})
		return
	}
	if p.Status != "active" {
		writeErr(w, 400, "只有进行中的项目可以暂停（已归档项目请先恢复）")
		return
	}
	st := "paused"
	if _, err := s.m.PG().UpdateProject(pid, db.UpdateProjectPatch{Status: &st}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	paused, err2 := s.pauseProjectTasks(pid)
	if err2 != nil {
		writeErr(w, 500, err2.Error())
		return
	}
	log.Printf("[project-pause] project %d 已暂停，连带暂停 %d 个任务", pid, paused)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "paused", "paused": paused})
}

// projectsResume 继续项目：状态置 active，把所有「因项目暂停而暂停」的任务
// 一次性恢复；用户此前手动暂停的任务（无 paused_by_project 标记）保持暂停。
//
// 2026-12-14：项目级并发额度已作为产品功能取消，恢复不再做额度截断——
// 全部 resume，超额部分由 admitTaskWhen 转 queued 排队（该进行进行、该排队排队），
// 避免出现「留在 paused 等一个永远不会来的下次」。
func (s *Server) projectsResume(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	p, err := s.m.PG().GetProject(pid)
	if errors.Is(err, db.ErrProjectNotFound) {
		writeErr(w, 404, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p.Status == "active" {
		// 项目已经是 active，但可能有「因项目暂停而暂停、额度不够没恢复」的任务
		// （paused_by_project=true）。原实现直接 return，这批任务就永远醒不过来。
		if n := s.resumeProjectBacklog(pid); n > 0 {
			writeJSON(w, 200, map[string]any{"ok": true, "status": "active", "resumed": n})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "status": "active", "resumed": 0})
		return
	}
	if p.Status != "paused" {
		writeErr(w, 400, "只有已暂停的项目可以继续（已归档项目请先恢复）")
		return
	}
	st := "active"
	if _, err := s.m.PG().UpdateProject(pid, db.UpdateProjectPatch{Status: &st}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids, err := s.m.PG().ProjectPausedTaskIDs(pid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 2026-12-10 用户口径：项目恢复必须**先把因项目暂停而暂停的任务全部拉起来**，
	// 恢复完才允许新任务进场。所以这里不再按项目和并发额度截断——额度内的直接开跑，
	// 超额的由 admitTaskWhen 转 queued 排队（该进行进行、该排队排队），
	// 而不是留在 paused 等一个「下次」。
	resumed, kept := 0, 0
	for _, id := range ids {
		tid := strconv.FormatInt(id, 10)
		t, ok := s.m.Task(tid)
		if !ok {
			_ = s.m.PG().ClearTaskPausedByProject(id)
			continue
		}
		// 2026-12-14：DB 已确认该任务 paused（ProjectPausedTaskIDs 的查询条件），
		// 先把内存对齐再 resume——批量 SQL 不走 applyTaskControl，内存可能仍是
		// queued，requirePaused 检查会直接拒绝，导致「恢复项目拉不起来」。
		s.m.ForcePausedInMemory(tid)
		if _, err := s.applyTaskControl(t, "resume"); err != nil {
			log.Printf("[project-resume] task %d 恢复失败: %v", id, err)
			kept++
			continue
		}
		_ = s.m.PG().ClearTaskPausedByProject(id)
		resumed++
	}
	log.Printf("[project-resume] project %d 已继续：恢复 %d 个任务，%d 个仍暂停（项目并发 %d）",
		pid, resumed, kept, p.Concurrency)
	writeJSON(w, 200, map[string]any{
		"ok": true, "status": "active", "resumed": resumed, "still_paused": kept,
		"concurrency": p.Concurrency,
	})
}

// projectsList 返回项目列表（?status=active|archived|paused 过滤；默认全部）。
func (s *Server) projectsList(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && status != "active" && status != "archived" && status != "paused" {
		writeErr(w, 400, "status 仅支持 active|archived|paused")
		return
	}
	list, err := s.m.PG().ListProjects(status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []*db.ProjectWithStats{}
	}
	writeJSON(w, 200, map[string]any{"projects": list})
}

// projectIDParam 解析 {id} 路径参数。
func projectIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "项目 id 无效")
		return 0, false
	}
	return id, true
}

// projectsGet 详情：项目行 + 该项目任务聚合（taskDTO 口径与任务列表一致，
// 带 token/目标进度/finding 分档）+ finding 汇总。
func (s *Server) projectsGet(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	p, err := s.m.PG().GetProject(pid)
	if errors.Is(err, db.ErrProjectNotFound) {
		writeErr(w, 404, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, 16)
	agg := db.ProjectStats{TaskCount: 0, QueuedTask: 0, Findings: map[string]int{}}
	pStr := strconv.FormatInt(pid, 10)
	projectTasks := make([]*Task, 0, 16)
	expIDs := make([]int64, 0, 16)
	for _, t := range s.m.List() {
		if t.ProjectID == nil || strconv.FormatInt(*t.ProjectID, 10) != pStr {
			continue
		}
		projectTasks = append(projectTasks, t)
		expIDs = append(expIDs, t.ExpID)
	}
	metrics, _ := s.m.PG().TaskListMetricsByExplorationIDs(expIDs)
	for _, t := range projectTasks {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		m := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(m.Tokens)
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = m.Goals.Total
		dto.GoalsMet = m.Goals.Met
		dto.InFlight = m.RunningIntents
		dto.Findings = FindingSeverityDTO{Critical: m.Findings.Critical, High: m.Findings.High, Medium: m.Findings.Medium, Low: m.Findings.Low}
		agg.TaskCount++
		if dto.Queued {
			agg.QueuedTask++
		}
		agg.Findings["critical"] += dto.Findings.Critical
		agg.Findings["high"] += dto.Findings.High
		agg.Findings["medium"] += dto.Findings.Medium
		agg.Findings["low"] += dto.Findings.Low
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"project": p, "tasks": dtos, "stats": agg})
}

// projectsUpdate PATCH 项目。body 全部可选：只动传了键的字段。
// name 传了但为空白 = 拒绝（改空项目名没意义）；description/owner 可清空。
func (s *Server) projectsUpdate(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	var patch db.UpdateProjectPatch
	if v, has := raw["name"]; has {
		var sVal string
		if err := json.Unmarshal(v, &sVal); err != nil {
			writeErr(w, 400, "name 须为字符串")
			return
		}
		if strings.TrimSpace(sVal) == "" {
			writeErr(w, 400, "项目名不能为空")
			return
		}
		patch.Name = &sVal
	}
	if v, has := raw["description"]; has {
		var sVal string
		if err := json.Unmarshal(v, &sVal); err != nil {
			writeErr(w, 400, "description 须为字符串")
			return
		}
		patch.Description = &sVal
	}
	if v, has := raw["planner_goal"]; has {
		var sVal string
		if err := json.Unmarshal(v, &sVal); err != nil {
			writeErr(w, 400, "planner_goal 须为字符串")
			return
		}
		patch.PlannerGoal = &sVal
	}
	if v, has := raw["goals"]; has {
		var goals []db.TemplateGoal
		if err := json.Unmarshal(v, &goals); err != nil {
			writeErr(w, 400, "goals 须为目标数组")
			return
		}
		patch.Goals = &goals
	}
	if v, has := raw["owner"]; has {
		var sVal string
		if err := json.Unmarshal(v, &sVal); err != nil {
			writeErr(w, 400, "owner 须为字符串")
			return
		}
		patch.Owner = &sVal
	}
	if v, has := raw["status"]; has {
		var sVal string
		if err := json.Unmarshal(v, &sVal); err != nil {
			writeErr(w, 400, "status 须为字符串")
			return
		}
		patch.Status = &sVal
	}
	if v, has := raw["concurrency"]; has {
		var n int
		if err := json.Unmarshal(v, &n); err != nil {
			writeErr(w, 400, "concurrency 须为整数")
			return
		}
		patch.Concurrency = &n
	}
	if v, has := raw["observer_enabled"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "observer_enabled 须为布尔")
			return
		}
		patch.ObserverEnabled = &b
	}
	// T18 三字段。report_template_id 显式 null=清除绑定（回退默认模板链），
	// 数字>0=绑定（校验存在性，仿 reportgen.go:331-340）；0 同 null。
	if v, has := raw["report_template_id"]; has {
		patch.ReportTemplateIDSet = true
		if string(v) != "null" {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil {
				writeErr(w, 400, "report_template_id 须为整数或 null")
				return
			}
			if n > 0 {
				t, err := s.m.PG().GetReportTemplate(n)
				if err != nil {
					writeErr(w, 500, "读取模板失败: "+err.Error())
					return
				}
				if t == nil {
					writeErr(w, 400, "模板不存在")
					return
				}
				patch.ReportTemplateID = &n
			}
		}
	}
	if v, has := raw["auto_report"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "auto_report 须为布尔")
			return
		}
		patch.AutoReport = &b
	}
	if v, has := raw["auto_report_tasks"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "auto_report_tasks 须为布尔")
			return
		}
		patch.AutoReportTasks = &b
	}
	if v, has := raw["reader_enabled"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "reader_enabled 须为布尔")
			return
		}
		patch.ReaderEnabled = &b
	}
	// 阅读者可视性：改项目会级联写本项目所有任务（db 层做），单任务仍可覆盖。
	if v, has := raw["reader_visible"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "reader_visible 须为布尔")
			return
		}
		patch.ReaderVisible = &b
	}
	if v, has := raw["scope_enforce"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "scope_enforce 须为布尔")
			return
		}
		patch.ScopeEnforce = &b
	}
	if v, has := raw["sandbox_enabled"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "sandbox_enabled 须为布尔")
			return
		}
		patch.SandboxEnabled = &b
	}
	if v, has := raw["honeypot_mode"]; has {
		var mode string
		if err := json.Unmarshal(v, &mode); err != nil {
			writeErr(w, 400, "honeypot_mode 须为字符串")
			return
		}
		mode = strings.ToLower(strings.TrimSpace(mode))
		if mode != "off" && mode != "standard" && mode != "strict" {
			writeErr(w, 400, "honeypot_mode 仅支持 off/standard/strict")
			return
		}
		patch.HoneypotMode = &mode
	}
	if v, has := raw["scope_auto_approve"]; has {
		var policy string
		if err := json.Unmarshal(v, &policy); err != nil {
			writeErr(w, 400, "scope_auto_approve 须为字符串")
			return
		}
		normalized, ok := db.NormalizeScopeAutoApproveOverride(policy)
		if !ok {
			writeErr(w, 400, "scope_auto_approve 仅支持 standard|strict 或留空继承")
			return
		}
		patch.ScopeAutoApprove = &normalized
	}
	if v, has := raw["wall_clock_enabled"]; has {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			writeErr(w, 400, "wall_clock_enabled 须为布尔")
			return
		}
		patch.WallClockEnabled = &b
	}
	// 项目默认任务模板：null/0=清除，>0=绑定（校验存在性，与创建同款）。
	if v, has := raw["task_template_id"]; has {
		patch.TaskTemplateIDSet = true
		if string(v) != "null" {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil {
				writeErr(w, 400, "task_template_id 须为整数或 null")
				return
			}
			if n > 0 {
				if t, err := s.m.PG().GetTaskTemplate(n); err != nil {
					writeErr(w, 500, "读取任务模板失败: "+err.Error())
					return
				} else if t == nil {
					writeErr(w, 400, "任务模板不存在")
					return
				}
				patch.TaskTemplateID = &n
			}
		}
	}
	// 项目默认测试资产：整段替换（空串=清空）；凭据是数组，整段替换。
	// 旧的 targets 先留一份：更新成功后要把增删同步到执行侧（未终态任务）。
	var oldTargets *string
	if _, has := raw["targets"]; has {
		if cur, err := s.m.PG().GetProject(pid); err == nil && cur != nil {
			old := cur.Targets
			oldTargets = &old
		}
	}
	if v, has := raw["targets"]; has {
		var sVal string
		if err := json.Unmarshal(v, &sVal); err != nil {
			writeErr(w, 400, "targets 须为字符串")
			return
		}
		patch.Targets = &sVal
	}
	if v, has := raw["credentials"]; has {
		var rows []map[string]any
		if err := json.Unmarshal(v, &rows); err != nil {
			writeErr(w, 400, "credentials 须为数组")
			return
		}
		patch.Credentials = &rows
	}
	p, err := s.m.PG().UpdateProject(pid, patch)
	if errors.Is(err, db.ErrProjectNotFound) {
		writeErr(w, 404, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 项目级 reader_visible 会级联改本项目全部任务的可见性，项目开关本身也决定
	// 同项目/跨项目候选范围；更新后立刻作废内存匹配索引，避免 TTL 窗口内用旧范围。
	s.invalidateTaskMatchIndex()
	// 项目默认资产增删 → 同步到本项目未终态任务（用户口径：项目里改了，执行侧要跟上）。
	if oldTargets != nil && *oldTargets != p.Targets {
		// 异步：项目可能有上千个任务（外网 1020），同步要逐个任务挂资产/写 scope，
		// 放在 PATCH 请求里会把保存按钮卡住十几秒。同步本身是幂等的，后台跑即可。
		old := *oldTargets
		creds := p.Credentials
		go s.syncProjectTargets(pid, old, p.Targets, creds)
	}
	// 勾选「跨项目阅读」时顺手打开 reader 的全局触发器：项目开关只表示
	// 「允许读」，真正跑不跑还取决于 agent_triggers.enabled（默认关）。否则
	// 用户勾了开关却发现阅读者从不运行，审计页面永远是空的。
	if patch.ReaderEnabled != nil && *patch.ReaderEnabled {
		if n, err := s.m.PG().EnsureAgentTriggerEnabled("reader"); err != nil {
			log.Printf("[project] 打开 reader 触发器失败: %v", err)
		} else if n > 0 {
			log.Printf("[project] 已随项目 %d 的跨项目阅读开关启用 reader 触发器", pid)
		}
	}
	// 投影常开（T12 定稿）：observer_enabled 翻转不影响 project_index，无需
	// 失效任何投影侧缓存。该开关只管 fireProjectGraph 触发（scheduler 每 tick
	// 直查 JOIN projects，无缓存）与 insight 注入（planner resolver 每次直查，
	// 无缓存），两处都即时生效。
	writeJSON(w, 200, p)
}

// deleteProjectRequest 是 DELETE /api/projects/{id} 的可选 body。五个清理开关
// 与任务删除（DeleteTaskOptions）同名同义；delete_tasks=true 表示连同旗下任务
// 一起删。
type deleteProjectRequest struct {
	DeleteTaskOptions
	DeleteTasks bool `json:"delete_tasks"`
}

// projectsDelete 删项目。tasks.project_id FK=ON DELETE SET NULL：默认（不带 body
// 或 delete_tasks=false）任务保留、归属自动摘除。其排队中的批量任务由此脱离
// 项目调度（dispatcher 只认 project_id 命中 ∧ active 项目），停在队列里等用户
// 显式继续——不会偷偷跑，也不会被删。
//
// delete_tasks=true 时先逐任务走与 DELETE /api/tasks/{id} 完全相同的拆除流程
// （排空 agent → 级联删除），单个任务失败不中断整体：错误记入 task_errors，
// 最后再删项目行；失败的任务因 FK SET NULL 保留为未分组。
func (s *Server) projectsDelete(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	var req deleteProjectRequest
	if err := decode(r, &req); err != nil && err != io.EOF {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	tasks, err := s.m.PG().ProjectTasks(pid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tasksDeleted := 0
	taskErrors := []string{}
	if req.DeleteTasks {
		ids := make([]int64, 0, len(tasks))
		for _, t := range tasks {
			ids = append(ids, t.ID)
		}
		// 断开「客户端连接」与「删除作业」：删一个带流量/LLM 记录的任务要几十秒，
		// 用户此时刷新或关闭页面会导致 r.Context() 取消，删到一半就停（半删状态）。
		// 删除一旦开始就必须走完，所以用 WithoutCancel + 总超时。
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Minute)
		deleted, failed := s.deleteTasksParallelCtx(ctx, ids, req.DeleteTaskOptions)
		cancel()
		tasksDeleted = len(deleted)
		for _, id := range failed {
			taskErrors = append(taskErrors, fmt.Sprintf("task %d: 删除失败（详见服务端日志）", id))
		}
	}
	reportPaths, err := s.m.PG().DeleteProjectWithReports(pid, req.DeleteReports)
	if errors.Is(err, db.ErrProjectNotFound) {
		writeErr(w, 404, "项目不存在")
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, p := range reportPaths {
		_ = removeReportArtifacts(s.m.dir, p)
	}
	// 保留分支：FK 已把库里的 project_id 置空，内存对象要同步，否则任务列表
	// 还会显示一个不存在的项目。
	s.m.DetachProjectTasks(pid)
	writeJSON(w, 200, map[string]any{
		"deleted":         pid,
		"tasks_deleted":   tasksDeleted,
		"tasks_kept":      len(tasks) - tasksDeleted,
		"task_errors":     taskErrors,
		"reports_deleted": len(reportPaths),
	})
}

// tasksAttachProject 给任务挂/摘项目：PATCH /api/tasks/{id}/project
// body {"project_id": 3 | null}。挂项目对运行状态不做任何迁移——归属是标签，
// 生命周期归生命周期（拍板：项目层松耦合）。
func (s *Server) tasksAttachProject(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		writeErr(w, 400, "任务 id 无效")
		return
	}
	var req struct {
		ProjectID *int64 `json:"project_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.ProjectID != nil && *req.ProjectID <= 0 {
		writeErr(w, 400, "project_id 无效")
		return
	}
	changed, err := s.m.AttachTaskProject(id, req.ProjectID)
	if err != nil {
		if err.Error() == "task not found" {
			writeErr(w, 404, "任务不存在")
			return
		}
		if err.Error() == "project not found" {
			writeErr(w, 400, "项目不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	// 小项 X：归属变动→后台异步重建受影响项目投影（含被摘除的旧项目，清残留行）。
	s.scheduleProjectRebuild(changed)
	t, _ := s.m.Task(id)
	if t == nil {
		writeJSON(w, 200, map[string]any{"task_id": id, "project_id": req.ProjectID})
		return
	}
	writeJSON(w, 200, taskDTO(t, s.resolvedTaskStatus(t)))
}

// =====================================================================
// 项目默认测试资产 → 执行侧同步
// =====================================================================

// syncProjectTargets 把「项目默认测试资产」的增删同步到本项目所有**未终态**任务。
//
// 语义（用户口径）：项目只是集合，粒度的落点是任务。项目里新增一条资产，项目内
// 正在跑/排队/暂停的任务都要能用到它；删掉一条，就不该再出现在任务的测试资产里。
// 已终态任务不动——它们已经交过报告，改历史只会让人对不上账；补测走「重新检测」。
//
// 只同步资产（增/删），凭据变更不在这里做：改凭据是覆盖 auth，需要按 target 精确
// 匹配，留待单独的「凭据同步」（风险更高，先不混在资产 diff 里）。
func (s *Server) syncProjectTargets(pid int64, oldText, newText string, creds []map[string]any) {
	as := s.m.Assets()
	if as == nil {
		return
	}
	oldSet := map[string]bool{}
	for _, t := range cleanTargets(strings.Split(oldText, "\n")) {
		oldSet[t] = true
	}
	newSet := map[string]bool{}
	for _, t := range cleanTargets(strings.Split(newText, "\n")) {
		newSet[t] = true
	}
	var added, removed []string
	for t := range newSet {
		if !oldSet[t] {
			added = append(added, t)
		}
	}
	for t := range oldSet {
		if !newSet[t] {
			removed = append(removed, t)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return
	}

	var touched int
	for _, task := range s.m.List() {
		if task.ProjectID == nil || *task.ProjectID != pid {
			continue
		}
		lifecycle := task.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) || s.engine.IsDeleting(task.ID) {
			continue
		}
		taskID, _ := strconv.ParseInt(task.ID, 10, 64)
		for _, raw := range added {
			s.seedTargetAsset(task, raw, targetAuth(creds, raw))
			// 范围（覆盖度分母）也要跟上：只挂资产不登记范围，覆盖度会漏掉新目标。
			if kind, value := classifyTarget(raw); kind != "" {
				// 项目同步新增的目标是用户人工声明的任务范围：按 manual 写入（approved 并进入基线），
				// 不再只写 source=auto（auto 不进基线、后续不能按同根域自动扩）。
				switch kind {
				case "service":
					_, _ = as.AddAgentScopeWithPolicy(taskID, "service", value, "项目同步新增目标", "manual", "")
				case "ip":
					_, _ = as.AddAgentScopeWithPolicy(taskID, "ip", value, "项目同步新增目标", "manual", "")
				default:
					_, _ = as.AddAgentScopeWithPolicy(taskID, kind, value, "项目同步新增目标", "manual", "")
				}
			}
			touched++
		}
		for _, raw := range removed {
			s.detachProjectTargetFromTask(task, raw, as)
			touched++
		}
	}
	if touched > 0 {
		log.Printf("[project] 项目 %d 默认资产变更已同步到执行侧：+%d -%d 条×%d 个任务", pid, len(added), len(removed), touched/(len(added)+len(removed)))
	}
}

// targetAuth 从项目凭据行里挑出属于这条资产的条目（target 精确匹配，忽略大小写）。
func targetAuth(creds []map[string]any, target string) []map[string]any {
	var out []map[string]any
	for _, c := range creds {
		if strings.EqualFold(strings.TrimSpace(fmt.Sprint(c["target"])), target) {
			out = append(out, c)
		}
	}
	return out
}

// detachProjectTargetFromTask 从任务上摘掉一条资产，并删掉它对应的 scope 行。
// 只摘本项目默认资产同步下来的那一份；任务自己独有的其它资产不受影响。
func (s *Server) detachProjectTargetFromTask(task *Task, raw string, as *db.AssetStore) {
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if taskID <= 0 {
		return
	}
	want := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	assets, _, err := as.QueryDeclaredTaskAssets(taskID, "", 500, 0)
	if err == nil {
		for _, a := range assets {
			if strings.EqualFold(strings.TrimRight(assetSeedValue(a), "/"), want) {
				if ok, derr := as.DetachAssetFromTask(taskID, a.ID); derr == nil && ok {
					log.Printf("[project] task %s 摘除资产 %s（项目默认资产删除）", task.ID, want)
				}
			}
		}
	}
	scopes, err := as.ListTaskScope(taskID)
	if err != nil {
		return
	}
	for _, sc := range scopes {
		if strings.EqualFold(strings.TrimRight(scopeCanonicalValue(sc), "/"), want) {
			if _, derr := as.DeleteTaskScope(taskID, sc.ID); derr != nil {
				log.Printf("[project] task %s 删除 scope %d 失败: %v", task.ID, sc.ID, derr)
			}
		}
	}
}

// assetSeedValue 取资产的「原始登记值」：service/endpoint 用 URL，其余用域名/IP。
func assetSeedValue(a *db.Asset) string {
	switch a.Type {
	case "service", "endpoint":
		if a.URL != "" {
			return a.URL
		}
		return a.Domain
	case "root_domain", "subdomain":
		return a.Domain
	default:
		return a.IP
	}
}

// scopeCanonicalValue 把一行 scope 还原成用户填的那一串，用于和 targets 文本比对。
func scopeCanonicalValue(sc db.TaskScope) string {
	switch sc.Kind {
	case "service":
		if sc.Value != "" {
			return sc.Value
		}
		return sc.Domain
	case "ip", "cidr":
		return strings.TrimSuffix(strings.TrimSuffix(sc.Net, "/32"), "/128")
	default:
		return sc.Domain
	}
}

// resumeProjectBacklog 在项目 active 时把「因项目暂停而暂停」的任务全部恢复，
// 并清掉 paused_by_project 标记。返回恢复个数。
//
// 为什么需要它：终态钩子与「继续项目」都会调这里，把因为项目暂停而挂起、
// 但被漏掉的任务补齐（sdwan 三个任务曾卡在 paused 9 小时）。
// 2026-12-14：项目级并发额度已取消，函数不再有 concurrency 参数与预算截断。
func (s *Server) resumeProjectBacklog(pid int64) int {
	p, err := s.m.PG().GetProject(pid)
	if err != nil || p == nil || p.Status != "active" {
		return 0
	}
	ids, err := s.m.PG().ProjectPausedTaskIDs(pid)
	if err != nil || len(ids) == 0 {
		return 0
	}
	// 项目并发已取消：恢复全部 paused_by_project 任务，超额部分由全局并发
	// 排队（admitPausedTask → FIFO），不会超发。
	resumed := 0
	for _, id := range ids {
		t, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok {
			_ = s.m.PG().ClearTaskPausedByProject(id)
			continue
		}
		if _, err := s.applyTaskControl(t, "resume"); err != nil {
			log.Printf("[project-backlog] task %d 恢复失败: %v", id, err)
			continue
		}
		_ = s.m.PG().ClearTaskPausedByProject(id)
		resumed++
	}
	if resumed > 0 {
		log.Printf("[project-backlog] project %d 自动恢复 %d 个因项目额度排队暂停的任务", pid, resumed)
	}
	return resumed
}

// pauseProjectTasks 把项目下「在跑/等待」的任务逐个暂停并打项目暂停标记。
// 幂等：Queued/Paused/终态跳过；项目已 paused 时再调一次也能压住后来启动的任务。
func (s *Server) pauseProjectTasks(pid int64) (int, error) {
	// 轻量查询：只取未终态任务的 id/status/paused/queued，不再 hydrate 每个任务
	// 的完整上下文（以前项目任务一多，暂停项目要等数秒）。
	briefs, err := s.m.PG().ProjectTasksPauseBrief(pid)
	if err != nil {
		return 0, err
	}
	paused := 0
	// 2026-12-14：排队任务批量落库为暂停。原实现 `if row.Queued ... continue`
	// 直接跳过，项目暂停后它们仍在 FIFO 里被 dispatcher 拉起，界面上也一直
	// 显示「排队中」而不是「暂停」。
	if n, err := s.m.PG().PauseQueuedTasksByProject(pid); err != nil {
		log.Printf("[project-pause] project %d 批量暂停排队任务失败: %v", pid, err)
	} else if n > 0 {
		paused += int(n)
		log.Printf("[project-pause] project %d 批量暂停 %d 个排队任务", pid, n)
	}
	if n := s.m.SyncProjectQueuedPausedInMemory(pid); n > 0 {
		log.Printf("[project-pause] project %d 内存同步 %d 个排队任务为暂停态", pid, n)
	}

	for _, row := range briefs {
		if row.Paused {
			continue // 已暂停：稍后一条批量 UPDATE 统一补项目标记
		}
		t, ok := s.m.Task(strconv.FormatInt(row.ID, 10))
		if !ok {
			continue
		}
		if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByProject); err != nil {
			log.Printf("[project-pause] task %d 暂停失败: %v", row.ID, err)
			continue
		}
		paused++
	}
	// 一条 UPDATE 给全部已暂停的非终态任务补 paused_by_project 标记，
	// 替代之前逐任务 N 次 UPDATE（项目任务多时是暂停延迟的主要来源）。
	if n, err := s.m.PG().MarkProjectPausedTasksByProject(pid); err != nil {
		log.Printf("[project-pause] project %d 批量补暂停标记失败: %v", pid, err)
	} else if n > 0 {
		log.Printf("[project-pause] project %d 批量标记 %d 个任务 paused_by_project", pid, n)
	}
	return paused, nil
}
