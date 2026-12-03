package server

// reports_generate_task.go —— 按任务生成报告（无原报告行的新生成）。
//
// 用户口径 2026-12-03：报告归档页全选删除报告后，任务条目仍应能勾选
// 「重新生成」——但任务条目没有报告 id（regenerate-batch 只能复用已有 job）。
// 这里按任务 findings 直接建 scope=task 的新 job，覆盖「删了报告再生成」的闭环。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// POST /api/reports/generate-task-batch  body {task_ids:[...]}
// 逐任务：校验存在 → 取该任务 findings（无漏洞则失败）→ InsertReport
// （scope=task，template_id=0 走默认解析链）→ 入队生成。
func (s *Server) reportsGenerateTaskBatch(w http.ResponseWriter, r *http.Request) {
	if !s.pgReportDBGuard(w) {
		return
	}
	var body struct {
		TaskIDs []int64 `json:"task_ids"`
		// TemplateID 可选：指定报告模板（0=默认解析链/报告设置）。
		TemplateID int64 `json:"template_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.TaskIDs) == 0 {
		writeErr(w, 400, "task_ids 为空")
		return
	}
	if len(body.TaskIDs) > maxReportBatch {
		writeErr(w, 400, fmt.Sprintf("单次最多生成 %d 份报告", maxReportBatch))
		return
	}
	queued := make([]int64, 0)
	failed := make([]reportBatchFailure, 0)
	for _, tid := range body.TaskIDs {
		if tid <= 0 {
			continue
		}
		t, err := s.m.pg.GetTask(tid)
		if err != nil || t == nil {
			failed = append(failed, reportBatchFailure{ID: tid, Error: fmt.Sprintf("任务 #%d 不存在", tid)})
			continue
		}
		fs, err := s.m.pg.FindingsForReport([]int64{tid}, nil)
		if err != nil {
			failed = append(failed, reportBatchFailure{ID: tid, Error: err.Error()})
			continue
		}
		if len(fs) == 0 {
			failed = append(failed, reportBatchFailure{ID: tid, Error: "任务无漏洞，无法生成报告"})
			continue
		}
		ids := make([]int64, 0, len(fs))
		for _, f := range fs {
			ids = append(ids, f.ID)
		}
		// 模板：走默认解析链（模板 id 0 → 报告设置/默认模板）——否则报告会用
		// 内置重建样式，丢掉上传件的版式（用户口径 2026-12-03）。
		tmplID := body.TemplateID
		if tmplID <= 0 {
			if tm, err := s.m.pg.ResolveTemplateIDBySettings(0); err == nil && tm != nil {
				tmplID = tm.ID
			}
		}
		// 约束 ck_reports_scope_key：scope=task 时 project_id 必须为 NULL（归属
		// 由 COALESCE(r.project_id, t.project_id) 在树查询里推导）——传 0 即可。
		newJob, err := s.m.pg.InsertReport(db.ReportScopeTask, tid, 0, tmplID, "zh-CN", "docx", ids)
		if err != nil {
			failed = append(failed, reportBatchFailure{ID: tid, Error: err.Error()})
			continue
		}
		queued = append(queued, newJob.ID)
		go s.runReportJob(newJob)
	}
	writeJSON(w, 200, map[string]any{"queued": queued, "failed": failed})
}

// 保留 strconv 引用（batchFailure ID 语义与 regenerate 一致时可能用到）。
var _ = strconv.Itoa
