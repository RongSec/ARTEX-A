package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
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
	AutoReport       bool                 `json:"auto_report"`
	AutoReportTasks  bool                 `json:"auto_report_tasks"`
	ReportTemplateID *int64               `json:"report_template_id"`
	TaskTemplateID   *int64               `json:"task_template_id"`
	Targets          string               `json:"targets"`
	Credentials      []map[string]any     `json:"credentials"`
	Constraints      []db.ConstraintInput `json:"constraints"`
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

	patch := db.UpdateProjectPatch{
		Name:                &req.Name,
		Description:         &req.Description,
		Owner:               &req.Owner,
		Concurrency:         &req.Concurrency,
		ObserverEnabled:     &req.ObserverEnabled,
		ReaderEnabled:       &req.ReaderEnabled,
		ReaderVisible:       &req.ReaderVisible,
		AutoReport:          &req.AutoReport,
		AutoReportTasks:     &req.AutoReportTasks,
		ReportTemplateID:    req.ReportTemplateID,
		TaskTemplateID:      req.TaskTemplateID,
		ReportTemplateIDSet: true,
		TaskTemplateIDSet:   true,
		// 资产与凭据也要落库：漏了这两个字段，同步完项目里还是旧资产清单，
		// 下次同步会拿旧 oldSet 再算一遍差异（重复建/删任务）。
		Targets:     &req.Targets,
		Credentials: &req.Credentials,
	}
	if _, err := s.m.PG().UpdateProject(pid, patch); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 约束整段替换（项目默认边界），随后逐任务替换，保证执行侧拿到的是新边界。
	if _, err := s.m.PG().ReplaceProjectConstraints(pid, req.Constraints); err != nil {
		log.Printf("[project-sync] 项目 %d 约束保存失败: %v", pid, err)
	}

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

	resp := map[string]any{}
	created, deleted := s.syncProjectTaskSet(pid, added, removed, req)
	resp["created"] = created
	resp["deleted"] = deleted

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

	log.Printf("[project-sync] project %d：新增任务 %d、删除任务 %d、同步任务 %d（资产 %d→%d）",
		pid, len(created), len(deleted), synced, len(oldSet), len(newSet))
	writeJSON(w, 200, resp)
}

// syncProjectTaskSet 按资产差异增删任务。added 逐个建任务并入队；removed 找到
// 对应任务后完整删除。
func (s *Server) syncProjectTaskSet(pid int64, added, removed []string, req projectSyncReq) (created, deleted []int64) {
	proj, err := s.m.PG().GetProject(pid)
	if err != nil || proj == nil {
		return nil, nil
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
	for _, target := range added {
		if existing[strings.ToLower(target)] {
			continue
		}
		desc := strings.ReplaceAll(descTmpl, "{target}", target)
		t, err := s.m.CreateTaskWithOptions(desc, target, db.TaskCreateOptions{
			Name:            target,
			ProjectID:       &pid,
			CoverageEnabled: boolPtr(true),
		})
		if err != nil {
			log.Printf("[project-sync] project %d 新增任务 %q 失败: %v", pid, target, err)
			continue
		}
		s.seedTargetAsset(t, target, targetAuth(req.Credentials, target))
		if _, err := s.m.PG().CopyProjectConstraintsToTask(pid, t.ExpID); err != nil {
			log.Printf("[project-sync] task %s 复制项目约束失败: %v", t.ID, err)
		}
		if err := s.m.EnqueueTask(t.ID, "bootstrap"); err != nil {
			log.Printf("[project-sync] task %s 入队失败: %v", t.ID, err)
		}
		created = append(created, t.ExpID)
		log.Printf("[project-sync] project %d 新增资产 %s → 任务 #%s", pid, target, t.ID)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for _, target := range removed {
		ids := s.projectTaskIDsForTarget(pid, target)
		for _, id := range ids {
			res, err := s.deleteTaskCore(ctx, strconv.FormatInt(id, 10), fullDeleteOptions())
			if err != nil {
				log.Printf("[project-sync] 删除任务 %d（资产 %s）失败: %v", id, target, err)
				continue
			}
			deleted = append(deleted, id)
			log.Printf("[project-sync] project %d 资产 %s 删除任务 %d（%s）", pid, target, id, res.Deleted)
		}
	}
	return created, deleted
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
		DeleteAssets: true, DeleteTraffic: true, DeleteFiles: true, DeleteFindings: true,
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
