package server

// system_reset.go —— 系统配置「一键清理」：删除除配置外的一切项目数据。
//
// 用户口径（2026-12-03）：后面基本不再手工清库，把「清库」固化成系统配置页的
// 一个按钮——一次点击清掉全部项目数据（项目/任务/发现/报告/资产/活动/会话/审批/
// 统计），保留所有配置（settings、模型配置、agent/工具/触发器、报告模板、拦截
// 规则、公司档案、漏洞情报库）。
//
// 与手工清库相比多做两件必须做的事（此前手工清库踩过的坑）：
//  1) 重置 scheduler_state 水位（不清的话 reporter 等触发器永不点火）；
//  2) 清空 data 目录下的项目数据子目录（tasks/transcripts/traffic/reports/files/tmp）。

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"log"
)

// resetProjectDataSQL 是「项目数据」表的清空清单（RESTART IDENTITY CASCADE：
// 序列归零，资产/任务 id 从 1 重新开始）。刻意不含配置类表：
// settings/llm_profiles/agents/agent_prompts/tools/agent_visibility/agent_triggers/
// mcp_servers/report_templates/report_settings/intercept_rules/asset_intercept_rules/
// notification_channels/companies/task_templates/vuln_*（情报库重同步成本高，保留）。
const resetProjectDataSQL = `TRUNCATE TABLE
	activity, conversation_activities, conversations, main_sessions,
	exploration_anchors, exploration_edges, exploration_nodes, explorations,
	finding_evidence_images, finding_retests, finding_traffic_bindings, findings,
	intercept_pending, audit_events,
	notification_deliveries, notification_events,
	project_constraints, project_graph_events, projects,
	reader_drills, reports, server_logs,
	side_question_requests, side_question_sessions,
	skill_usage, tool_usage, llm_records, llm_usage,
	task_archives, task_asset_links, task_constraints,
	task_foreign_assets, task_intel, task_intel_links, task_intercept_rules,
	task_llm_profiles, task_relations, task_scope, tasks,
	traffic_evidence_snapshots, assets
	RESTART IDENTITY CASCADE`

// 每次清理要清空的 data 子目录（保留目录本身）。
var resetDataDirs = []string{"tasks", "transcripts", "traffic", "reports", "files", "tmp", "uploads"}

// POST /api/system/reset-project-data  body {"confirm":"清理"}
// 二次确认：confirm 必须逐字等于「清理」，防止误触。
func (s *Server) systemResetProjectData(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Confirm != "清理" {
		writeErr(w, 400, "确认失败：请在确认框输入「清理」")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "数据库不可用")
		return
	}
	// 注：task_categories 已从清理清单移除（分类属配置），因此 task_templates 不会被
	// TRUNCATE CASCADE 级联清空。此处额外断一次引用，防止历史库里残留的脏引用。
	if _, err := s.m.pg.Exec(`UPDATE task_templates SET category_id=NULL WHERE category_id IS NOT NULL`); err != nil {
		log.Printf("[reset] 断开模板分类引用失败（模板可能被级联清空）: %v", err)
	}
	if _, err := s.m.pg.Exec(resetProjectDataSQL); err != nil {
		writeErr(w, 500, "清理项目数据失败: "+err.Error())
		return
	}
	// 水位归零：否则 repoter/reader 等触发器永远认为「没有新事件」（历史 BUG）。
	if _, err := s.m.pg.Exec(`UPDATE scheduler_state SET value='0' WHERE key LIKE 'last%'`); err != nil {
		log.Printf("[reset] 重置水位失败: %v", err)
	}
	if _, err := s.m.pg.Exec(`UPDATE scheduler_state SET value='[]' WHERE key='fired_goals'`); err != nil {
		log.Printf("[reset] 重置 fired_goals 失败: %v", err)
	}
	// 清 data 子目录（保留目录本身，避免启动时建目录逻辑报错）。
	cleared := make([]string, 0, len(resetDataDirs))
	if s.dataDir != "" {
		for _, d := range resetDataDirs {
			p := filepath.Join(s.dataDir, d)
			if err := os.RemoveAll(p); err != nil {
				log.Printf("[reset] 清目录 %s 失败: %v", p, err)
				continue
			}
			_ = os.MkdirAll(p, 0o755)
			cleared = append(cleared, d)
		}
	}
	// 清理后内存态：让任务运行态/缓存也失效（重启最干净；响应里提示用户）。
	log.Printf("[reset] 一键清理完成：项目数据已清空，data 子目录 %v 已清空，即将自动重启", cleared)
	// 自动重启（2026-12-08 用户要求）：清理后必须让运行态/缓存归零，否则旧任务还在内存里。
	// 先把响应发出去，再延迟退出；容器 restart=unless-stopped 会把进程重新拉起。
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"restarting": true,
		"dirs":       cleared,
		"notice":     "项目数据已清空（配置保留），服务正在自动重启，约 10 秒后可用。",
	})

	// 延迟重启：先让响应与连接正常收尾，再退出进程；容器 restart=unless-stopped 会自动拉起。
	// 清理后必须重启，否则旧任务/缓存仍在内存里（用户 2026-12-08 要求）。
	go func() {
		time.Sleep(1500 * time.Millisecond)
		log.Printf("[reset] 自动重启服务（清理后运行态归零）")
		os.Exit(0)
	}()
}
