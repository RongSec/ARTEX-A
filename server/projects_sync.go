package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// projectSyncReq 是「编辑项目 → 同步」的完整表单（与新建项目同字段）。
type projectSyncReq struct {
	Name             string               `json:"name"`
	Description      string               `json:"description"`
	Owner            string               `json:"owner"`
	Concurrency      int                  `json:"concurrency"`
	ObserverEnabled  bool                 `json:"observer_enabled"`
	ReaderEnabled    bool                 `json:"reader_enabled"`
	ReaderVisible    bool                 `json:"reader_visible"`
	ScopeEnforce     bool                 `json:"scope_enforce"`
	SandboxEnabled   *bool                `json:"sandbox_enabled"`
	HoneypotMode     string               `json:"honeypot_mode"`
	WallClockEnabled *bool                `json:"wall_clock_enabled"`
	AutoReport       bool                 `json:"auto_report"`
	AutoReportTasks  bool                 `json:"auto_report_tasks"`
	ReportTemplateID *int64               `json:"report_template_id"`
	TaskTemplateID   *int64               `json:"task_template_id"`
	Targets          string               `json:"targets"`
	Credentials      []map[string]any     `json:"credentials"`
	Constraints      []db.ConstraintInput `json:"constraints"`
	// PlannerGoal/Goals 解析产物：随同步保存到项目，并套用到未开跑任务。
	PlannerGoal string            `json:"planner_goal"`
	Goals       []db.TemplateGoal `json:"goals"`
}

// projectsSync 是「编辑项目」的提交端：先改项目本身，再按资产差异动执行侧，最后把
// 非资产字段同步给旗下任务。
//
// 用户口径（逐条对齐）：
//   - 新增的资产 → 直接下发（建任务并排队）；
//   - 减少的资产 → 对应任务完整删除：排队中/暂停的直接删；运行中的先停再删；
//     已完成的也删。删除走 deleteTaskCore，它自己会 cancel + 等静默再清库；
//   - 资产之外的内容（目的、约束、可见性、模板、并发）→ 同步给当前旗下所有任务。
func (s *Server) projectsSync(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	var req projectSyncReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, 400, "项目名不能为空")
		return
	}
	if req.Concurrency < 1 || req.Concurrency > 8 {
		writeErr(w, 400, "并发数须为 1-8 的整数")
		return
	}
	old, err := s.m.PG().GetProject(pid)
	if errors.Is(err, db.ErrProjectNotFound) || old == nil {
		writeErr(w, 404, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 模板存在性校验（与 PATCH 同口径）。
	if req.ReportTemplateID != nil && *req.ReportTemplateID > 0 {
		t, err := s.m.PG().GetReportTemplate(*req.ReportTemplateID)
		if err != nil || t == nil {
			writeErr(w, 400, "报告模板不存在")
			return
		}
	}
	if req.TaskTemplateID != nil && *req.TaskTemplateID > 0 {
		t, err := s.m.PG().GetTaskTemplate(*req.TaskTemplateID)
		if err != nil || t == nil {
			writeErr(w, 400, "任务模板不存在")
			return
		}
	}

	// 先算差异、先动执行侧，最后才写项目行。
	// 反过来的话，一旦某个任务删除失败（比如 Agent 静默超时），项目里的 targets
	// 已经变成新值，下一次同步就再也算不出「这条资产被删过」——孤儿任务永远留着。
	oldSet := targetSet(old.Targets)
	newSet := targetSet(req.Targets)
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

	var tpl *db.TaskTemplate
	if req.TaskTemplateID != nil && *req.TaskTemplateID > 0 {
		if t, err := s.m.PG().GetTaskTemplate(*req.TaskTemplateID); err == nil {
			tpl = t
		}
	}

	tDiff := time.Now()
	created, deleted, failedDeletes := s.syncProjectTaskSet(pid, added, removed, req, tpl)
	log.Printf("[project-sync] project %d 差异执行耗时 %s（+%d -%d 失败 %d）",
		pid, time.Since(tDiff).Round(time.Millisecond), len(added), len(removed), len(failedDeletes))

	sandboxEnabled := old.SandboxEnabled
	if req.SandboxEnabled != nil {
		sandboxEnabled = *req.SandboxEnabled
	}
	wallClockEnabled := old.WallClockEnabled
	if req.WallClockEnabled != nil {
		wallClockEnabled = *req.WallClockEnabled
	}
	projectHoneypotMode := strings.ToLower(strings.TrimSpace(req.HoneypotMode))
	if projectHoneypotMode == "" {
		// 兼容旧前端/旧请求：省略 honeypot_mode 时保持项目原值，避免同步把蜜罐静默关掉。
		projectHoneypotMode = old.HoneypotMode
	}
	if projectHoneypotMode != "off" && projectHoneypotMode != "standard" && projectHoneypotMode != "strict" {
		writeErr(w, 400, "honeypot_mode 仅支持 off/standard/strict")
		return
	}
	patch := db.UpdateProjectPatch{
		Name:                &req.Name,
		Description:         &req.Description,
		Owner:               &req.Owner,
		Concurrency:         &req.Concurrency,
		ObserverEnabled:     &req.ObserverEnabled,
		ReaderEnabled:       &req.ReaderEnabled,
		ReaderVisible:       &req.ReaderVisible,
		ScopeEnforce:        &req.ScopeEnforce,
		SandboxEnabled:      &sandboxEnabled,
		HoneypotMode:        &projectHoneypotMode,
		WallClockEnabled:    &wallClockEnabled,
		AutoReport:          &req.AutoReport,
		AutoReportTasks:     &req.AutoReportTasks,
		ReportTemplateID:    req.ReportTemplateID,
		TaskTemplateID:      req.TaskTemplateID,
		ReportTemplateIDSet: true,
		TaskTemplateIDSet:   true,
		// 资产与凭据也要落库：漏了这两个字段，同步完项目里还是旧资产清单。
		Targets:     &req.Targets,
		Credentials: &req.Credentials,

		// 解析产物落库：否则表单里解析的目标全文/条目保存不下来，套用块也跳过。
		PlannerGoal: &req.PlannerGoal,
		Goals:       &req.Goals,
	}
	if _, err := s.m.PG().UpdateProject(pid, patch); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 重载项目行：后面「项目目标套用到未开跑任务」要用最新值。
	projNow, perr := s.m.PG().GetProject(pid)
	if perr != nil || projNow == nil {
		writeErr(w, 500, "项目重载失败")
		return
	}
	// 约束只在真的变了才整段替换：ReplaceProjectConstraints 会对旗下每个任务
	// 各发两条 SQL，1020 个任务的项目里就算没改约束也要跑 2000 条，白等。
	cChanged := constraintsChanged(s.m.PG(), pid, req.Constraints)
	if cChanged {
		if _, err := s.m.PG().ReplaceProjectConstraints(pid, req.Constraints); err != nil {
			log.Printf("[project-sync] 项目 %d 约束保存失败: %v", pid, err)
		}
	}

	resp := map[string]any{}
	resp["created"] = created
	resp["deleted"] = deleted
	if len(failedDeletes) > 0 {
		resp["failed_deletes"] = failedDeletes
	}

	// 资产之外的内容同步：ReplaceProjectConstraints 内部已经把项目约束同步到
	// 旗下每个任务（origin='project' 的副本先删后插，任务自己加的 human 约束不动），
	// 这里只统计「仍在执行侧、会被后续规划消费」的任务数给前端回显。
	synced := 0
	for _, task := range s.m.List() {
		if task.ProjectID == nil || *task.ProjectID != pid {
			continue
		}
		if !isTerminalStatus(task.lifecycleSnapshot().Status) {
			synced++
		}
	}
	resp["synced_tasks"] = synced

	// 蜜罐对抗开关（沙箱 / 墙钟 / 范围硬边界）以项目设置为准下发到旗下所有未删除任务：
	// 之前 projectsSync 只把开关写进项目行，已有任务的 honeypot_mode/timeout_seconds/
	// scope_enforce 保持旧值，导致同步后任务详情「蜜罐对抗」页仍是旧配置。任务级仍可在
	// 同步之后单独覆盖，直到下一次项目同步重新按项目开关下发。
	if hpSynced, hpErr := s.syncProjectHoneypotToTasks(pid, req.ScopeEnforce, sandboxEnabled, projectHoneypotMode, wallClockEnabled); hpErr != nil {
		log.Printf("[project-sync] project %d 蜜罐对抗设置同步失败: %v", pid, hpErr)
	} else if hpSynced > 0 {
		resp["honeypot_synced"] = hpSynced
		log.Printf("[project-sync] project %d 蜜罐对抗设置已同步到 %d 个任务", pid, hpSynced)
	}

	// 重新选了任务模板 → 把模板内容写进项目下每个未终态任务。
	// 这是用户口径「模板改了只有重新选一遍才覆盖」的落点：不同步的话，任务永远
	// 停在创建时复制下来的那一版。
	notifyReasons := map[string]string{}
	projectTasks := make([]*Task, 0)
	for _, task := range s.m.List() {
		if task.ProjectID == nil || *task.ProjectID != pid {
			continue
		}
		if isTerminalStatus(task.lifecycleSnapshot().Status) {
			continue
		}
		projectTasks = append(projectTasks, task)
	}
	if strings.TrimSpace(projNow.PlannerGoal) != "" || len(projNow.Goals) > 0 {
		// 项目目标实时同步：未开跑任务正常套用；已开跑任务不再跳过——按目标文本
		// + goal 节点增量对齐（保留 human 目标和已达成状态），并唤醒 planner +
		// 广播给运行中 worker。
		reapplied := 0
		for _, task := range projectTasks {
			target := strings.TrimSpace(task.Name)
			if target == "" {
				target = task.ID
			}
			goalText := strings.TrimSpace(strings.ReplaceAll(projNow.PlannerGoal, "{target}", target))
			added, removed, syncErr := syncTaskProjectGoalNodes(task.Store, projNow.Goals, target)
			if syncErr != nil {
				log.Printf("[project-sync] task %s 目标节点同步失败: %v", task.ID, syncErr)
			}
			goalTextChanged := false
			if goalText != "" && s.m.TaskGoalValue(task.ID) != goalText {
				if err := s.m.SetTaskGoalLive(task.ID, goalText); err != nil {
					log.Printf("[project-sync] task %s 目标文本同步失败: %v", task.ID, err)
					continue
				}
				goalTextChanged = true
			}
			if added > 0 || removed > 0 || goalTextChanged {
				reapplied++
				notifyReasons[task.ID] = "项目目标已同步"
			}
		}
		if reapplied > 0 {
			log.Printf("[project-sync] project %d 项目目标已同步到 %d 个任务（含已开跑任务）", pid, reapplied)
			resp["goal_reapplied"] = reapplied
		}
	}
	if cChanged {
		for _, task := range projectTasks {
			if prev := notifyReasons[task.ID]; prev != "" {
				notifyReasons[task.ID] = prev + "；项目约束已更新"
			} else {
				notifyReasons[task.ID] = "项目约束已更新"
			}
		}
	}
	for _, task := range projectTasks {
		if reason := notifyReasons[task.ID]; reason != "" {
			s.notifyTaskPolicyLive(task, reason)
		}
	}

	if tpl != nil {
		applied := 0
		// 先一次性问库：这批任务里哪些已经建过 goal/intent（= 已开跑）。
		var expIDs []int64
		var candidates []*Task
		for _, task := range s.m.List() {
			if task.ProjectID == nil || *task.ProjectID != pid {
				continue
			}
			if isTerminalStatus(task.lifecycleSnapshot().Status) {
				continue
			}
			candidates = append(candidates, task)
			expIDs = append(expIDs, task.ExpID)
		}
		started, _ := s.m.PG().StartedExplorationIDs(expIDs)
		for _, task := range candidates {
			target := strings.TrimSpace(task.Name)
			if target == "" {
				target = task.ID
			}
			desc := strings.ReplaceAll(tpl.Description, "{target}", target)
			goal := strings.ReplaceAll(tpl.Goal, "{target}", target)
			// 只有「一次都没跑过」的任务能换目标：跑过之后 goal 节点已经按旧目标
			// 建好，再改 goal 只会让目标和图对不上账。
			applyGoal := !started[task.ExpID]
			if err := s.m.ApplyTaskTemplate(task.ID, desc, goal, tpl.CategoryID, applyGoal); err != nil {
				log.Printf("[project-sync] task %s 应用模板失败: %v", task.ID, err)
				continue
			}
			if !cChanged {
				// 项目约束本次变了：ReplaceProjectConstraints 已把任务里旧 project 副本及
				// 与旧项目约束同文的 template 副本清理并换成新清单。这里再写模板约束会把
				// 模板里的旧约束重新叠回去（r28 前重复约束的直接来源）。
				if err := s.m.PG().ReplaceTaskTemplateConstraints(task.ExpID, tpl.Constraints); err != nil {
					log.Printf("[project-sync] task %s 模板约束写入失败: %v", task.ID, err)
				}
			}
			applied++
		}
		resp["template_applied"] = applied
		log.Printf("[project-sync] project %d 模板 #%d 已应用到 %d 个任务", pid, tpl.ID, applied)
	}

	log.Printf("[project-sync] project %d：新增任务 %d、删除任务 %d、同步任务 %d（资产 %d→%d）",
		pid, len(created), len(deleted), synced, len(oldSet), len(newSet))
	writeJSON(w, 200, resp)
}

// syncProjectHoneypotToTasks 把项目级蜜罐对抗/沙箱/墙钟开关分别下发到项目下所有未删除任务
// （r37 解耦后三项各管各的，不再用沙箱开关推导 honeypot_mode）：
//   - 蜜罐模式：直接按项目 honeypot_mode（off/standard/strict）覆盖；
//   - 沙箱：直接按项目 sandbox_enabled 覆盖任务 sandbox_enabled；
//   - 墙钟：项目关 → timeout_seconds=0；项目开 → 原有自定义秒数保留，原 0 的任务
//     补全局默认墙钟预算（全局总开关/墙钟策略关闭或默认值<=0 时保持 0）；
//   - 范围硬边界：项目 scope_enforce 直接覆盖任务 scope_enforce（历史字段，不参与 egress 判定）。
//
// 只更新有变化的行，并同步 Manager 内存快照。
func (s *Server) syncProjectHoneypotToTasks(pid int64, scopeEnforce, sandboxEnabled bool, honeypotMode string, wallClockEnabled bool) (int, error) {
	rows, err := s.m.PG().Query(`
SELECT id, COALESCE(honeypot_mode,'off'), COALESCE(sandbox_enabled, COALESCE(honeypot_mode,'off') <> 'off'), COALESCE(scope_enforce,false), COALESCE(timeout_seconds,0)
FROM tasks WHERE project_id=$1 AND deleted_at IS NULL`, pid)
	if err != nil {
		return 0, err
	}
	type row struct {
		id      int64
		mode    string
		sandbox bool
		scope   bool
		timeout int
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.mode, &r.sandbox, &r.scope, &r.timeout); err != nil {
			_ = rows.Close()
			return 0, err
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	policy := s.loadHoneypotPolicy()
	defaultWall := 0
	if policy.Enabled && policy.WallClockEnabled && policy.Budget.TimeoutSeconds > 0 {
		defaultWall = policy.Budget.TimeoutSeconds
	}
	updated := 0
	for _, old := range list {
		newMode := strings.ToLower(strings.TrimSpace(honeypotMode))
		if newMode != "off" && newMode != "standard" && newMode != "strict" {
			newMode = "off"
		}
		newSandbox := sandboxEnabled
		newTimeout := old.timeout
		if !wallClockEnabled {
			newTimeout = 0
		} else if newTimeout == 0 && defaultWall > 0 {
			newTimeout = defaultWall
		}
		if newMode == old.mode && newSandbox == old.sandbox && newTimeout == old.timeout && scopeEnforce == old.scope {
			continue
		}
		modeVal, sandboxVal, timeoutVal, scopeVal := newMode, newSandbox, newTimeout, scopeEnforce
		patch := db.TaskBudgetPatch{
			HoneypotMode:   &modeVal,
			SandboxEnabled: &sandboxVal,
			TimeoutSeconds: &timeoutVal,
			ScopeEnforce:   &scopeVal,
		}
		if _, err := s.m.PG().UpdateTaskBudget(old.id, patch); err != nil {
			log.Printf("[project-sync] task %d 蜜罐设置同步失败: %v", old.id, err)
			continue
		}
		s.m.ApplyTaskBudgetPatch(strconv.FormatInt(old.id, 10), patch)
		updated++
	}
	return updated, nil
}

// syncProjectTaskSet 按资产差异增删任务。added 逐个建任务并入队；removed 找到
// 对应任务后完整删除。
func (s *Server) syncProjectTaskSet(pid int64, added, removed []string, req projectSyncReq, tpl *db.TaskTemplate) (created, deleted, failed []int64) {
	proj, err := s.m.PG().GetProject(pid)
	if err != nil || proj == nil {
		return nil, nil, nil
	}
	// 目标来源优先级：模板（显式选了）> 项目解析产物 > 资产本身。
	var goalSrc *string
	var goalSpecs []db.TemplateGoal
	goalOrigin := "project"
	if tpl != nil {
		goalSrc = &tpl.PlannerGoal
		goalSpecs = tpl.Goals
		goalOrigin = "template"
	} else if strings.TrimSpace(proj.PlannerGoal) != "" {
		goalSrc = &proj.PlannerGoal
		goalSpecs = proj.Goals
	}
	// 已存在同名任务的资产不重复建（即使它在 oldSet 之外，比如人工建过）。
	existing := map[string]bool{}
	for _, task := range s.m.List() {
		if task.ProjectID != nil && *task.ProjectID == pid {
			existing[strings.ToLower(strings.TrimSpace(task.Name))] = true
		}
	}
	descTmpl := strings.TrimSpace(req.Description)
	if descTmpl == "" {
		descTmpl = "目标：{target}"
	}
	sandboxEnabled := proj.SandboxEnabled
	if req.SandboxEnabled != nil {
		sandboxEnabled = *req.SandboxEnabled
	}
	wallClockEnabled := proj.WallClockEnabled
	if req.WallClockEnabled != nil {
		wallClockEnabled = *req.WallClockEnabled
	}
	honeypotMode := strings.ToLower(strings.TrimSpace(req.HoneypotMode))
	if honeypotMode == "" {
		honeypotMode = proj.HoneypotMode
	}
	hp := s.loadHoneypotPolicy()
	mode, sandboxInherited, timeout := resolveTaskSecuritySettings(hp, honeypotMode, &sandboxEnabled, &wallClockEnabled, 0)
	for _, target := range added {
		if existing[strings.ToLower(target)] {
			continue
		}
		goal := target
		desc := ""
		if goalSrc != nil && strings.TrimSpace(*goalSrc) != "" {
			// 有目标全文时描述留空（全文已带全部要求）。
			goal = strings.TrimSpace(strings.ReplaceAll(*goalSrc, "{target}", target))
		} else {
			if tpl != nil && strings.TrimSpace(tpl.Goal) != "" {
				goal = strings.ReplaceAll(tpl.Goal, "{target}", target)
			}
			if descTmpl != "" && descTmpl != "目标：{target}" {
				desc = strings.ReplaceAll(descTmpl, "{target}", target)
			}
		}
		t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
			Name:            target,
			ProjectID:       &pid,
			CategoryID:      tplCategory(tpl),
			CoverageEnabled: boolPtr(true),
			ScopeEnforce:    boolPtr(req.ScopeEnforce),
			HoneypotMode:    mode,
			SandboxEnabled:  &sandboxInherited,
			TimeoutSeconds:  timeout,
		})
		if err != nil {
			log.Printf("[project-sync] project %d 新增任务 %q 失败: %v", pid, target, err)
			continue
		}
		s.seedTargetAsset(t, target, targetAuth(req.Credentials, target))
		if _, err := s.m.PG().CopyProjectConstraintsToTask(pid, t.ExpID); err != nil {
			log.Printf("[project-sync] task %s 复制项目约束失败: %v", t.ID, err)
		}
		if tpl != nil {
			if err := s.m.PG().ReplaceTaskTemplateConstraints(t.ExpID, tpl.Constraints); err != nil {
				log.Printf("[project-sync] task %s 模板约束写入失败: %v", t.ID, err)
			}
		}
		seedGoalSpecs(t, goalSpecs, target, goalOrigin)
		if err := s.m.EnqueueTask(t.ID, "bootstrap"); err != nil {
			log.Printf("[project-sync] task %s 入队失败: %v", t.ID, err)
		}
		created = append(created, t.ExpID)
		log.Printf("[project-sync] project %d 新增资产 %s → 任务 #%s", pid, target, t.ID)
	}

	// 删除：所有「被移除资产」对应的任务一次性查出来（一条 SQL），再并行删。
	// 串行删除 + 每个任务都等静默，是同步按钮转圈的主因。
	if len(removed) > 0 {
		ids, err := s.m.PG().ProjectTaskIDsByTargets(pid, removed)
		if err != nil {
			log.Printf("[project-sync] 查待删任务失败: %v", err)
		}
		if len(ids) > 0 {
			deleted, failed = s.deleteTasksParallel(ids)
		}
	}
	return created, deleted, failed
}

// projectTaskIDsForTarget 找「这个资产对应的任务」：批量任务的名字就是目标本身；
// 也兜底匹配任务名下已登记的测试资产值（防止用户改过任务名）。
func (s *Server) projectTaskIDsForTarget(pid int64, target string) []int64 {
	want := strings.ToLower(strings.TrimSpace(target))
	var out []int64
	as := s.m.Assets()
	for _, task := range s.m.List() {
		if task.ProjectID == nil || *task.ProjectID != pid {
			continue
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		if id <= 0 {
			continue
		}
		if strings.ToLower(strings.TrimSpace(task.Name)) == want {
			out = append(out, id)
			continue
		}
		if as == nil {
			continue
		}
		assets, _, err := as.QueryDeclaredTaskAssets(id, "", 100, 0)
		if err != nil {
			continue
		}
		for _, a := range assets {
			if strings.EqualFold(strings.TrimRight(assetSeedValue(a), "/"), strings.TrimRight(want, "/")) {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

// fullDeleteOptions 是「完整删除」：资产/流量/文件/漏洞/证据/报告/LLM/情报/图谱全清。
func fullDeleteOptions() DeleteTaskOptions {
	return DeleteTaskOptions{
		DeleteAssets: true, DeleteTraffic: true, DeleteFiles: true, DeleteSandboxSnapshots: true, DeleteFindings: true,
		DeleteLLMRecords: true, DeleteIntel: true, DeleteProjectGraph: true,
		DeleteReports: true, DeleteEvidence: true,
	}
}

// targetSet 把一段「一行一个」的资产文本切成集合（去空、去重、保序不重要）。
func targetSet(text string) map[string]bool {
	out := map[string]bool{}
	for _, t := range cleanTargets(strings.Split(text, "\n")) {
		out[t] = true
	}
	return out
}

func boolPtr(b bool) *bool { return &b }

// deleteTasksParallel 并行完整删除一批任务（上限 4 个并发）。
//
// 单个任务删除要先 cancel、等 Agent 静默（最多 10s）、再清库/清文件；串行做 N 个
// 就是 N×等待。任务之间互不影响（各有一把删除闸门），并行是安全的；并发压到 4
// 是为了不把 PG 连接池和磁盘 IO 打满。
func (s *Server) deleteTasksParallel(ids []int64) (deleted, failed []int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	return s.deleteTasksParallelCtx(ctx, ids, fullDeleteOptions())
}

// deleteTasksParallelCtx 与上面同，但允许调用方传 ctx 与清理选项（项目删除复用）。
func (s *Server) deleteTasksParallelCtx(ctx context.Context, ids []int64, opts DeleteTaskOptions) (deleted, failed []int64) {
	const workers = 4
	sem := make(chan struct{}, workers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	deleted = make([]int64, 0, len(ids))
	failed = make([]int64, 0)
	start := time.Now()
	for _, id := range ids {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			t0 := time.Now()
			res, err := s.deleteTaskCore(ctx, strconv.FormatInt(id, 10), opts)
			if err != nil {
				log.Printf("[project-sync] 删除任务 %d 失败（耗时 %s）: %v", id, time.Since(t0).Round(time.Millisecond), err)
				mu.Lock()
				failed = append(failed, id)
				mu.Unlock()
				return
			}
			log.Printf("[project-sync] 已完整删除任务 %d（耗时 %s，%s）", id, time.Since(t0).Round(time.Millisecond), res.Deleted)
			mu.Lock()
			deleted = append(deleted, id)
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	log.Printf("[project-sync] 批量删除 %d 个任务总耗时 %s", len(ids), time.Since(start).Round(time.Millisecond))
	sort.Slice(deleted, func(i, j int) bool { return deleted[i] < deleted[j] })
	sort.Slice(failed, func(i, j int) bool { return failed[i] < failed[j] })
	return deleted, failed
}

// constraintsChanged 判断请求里的约束与库里现有的是否不同（按 kind+text 集合比，
// 与 ReplaceProjectConstraints 同口径先 trim + lower，避免空白/大小写触发无谓同步）。
func constraintsChanged(pg *db.DB, pid int64, next []db.ConstraintInput) bool {
	cur, err := pg.ListProjectConstraints(pid)
	if err != nil {
		return true // 读不出来就按“变了”处理，宁可多同步一次
	}
	want := map[string]bool{}
	for _, c := range next {
		kind := strings.ToLower(strings.TrimSpace(c.Kind))
		text := strings.TrimSpace(c.Text)
		if kind == "" || text == "" {
			continue
		}
		want[kind+"\x00"+text] = true
	}
	have := map[string]bool{}
	for _, c := range cur {
		have[c.Kind+"\x00"+c.Text] = true
	}
	if len(want) != len(have) {
		return true
	}
	for k := range want {
		if !have[k] {
			return true
		}
	}
	return false
}

// tplCategory 取模板的分类（nil 安全）。
func tplCategory(tpl *db.TaskTemplate) *int64 {
	if tpl == nil {
		return nil
	}
	return tpl.CategoryID
}
