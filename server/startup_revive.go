package server

// startup_revive.go —— 服务启动时的「被中断工作」恢复。
//
// 背景（2026-12-03）：触发式会话（reporter 等）是内存里的 goroutine，容器重启
// （部署 force-recreate）会把正在跑的会话全部杀掉，且触发事件水位已消费——会话
// 不会自己复活。实测两次导致 121 份报告补写中断、125 份已完成时又丢 8 份。
//
// 本文件在启动时做两件事：
//  1) reviveReporterBacklog：对「有 findings 但 report 为空」的漏洞补发
//     report_finding 触发事件（INSERT activity，带 30 分钟去重），让 reporter
//     自动补写——不重跑已完成的报告。
//  2) sweepStaleReportJobs：把上次进程中断留下的 running 报告 job 标记 failed
//     （否则它们永远停在「生成中」，UI 无从下手）。
//
// 判官（拦截判定）是同步调用不受影响；澄清 goroutine 丢掉后 pending 留在人工
// 队列（无害，人工可处理），不在此重试（避免重复打扰）。

import (
	"log"
)

// reviveReporterBacklog 在启动后台执行（等 scheduler 起来后才有意义，但 INSERT
// 事件本身与 scheduler 无关，下一 tick 自然会扫到）。
func (s *Server) reviveReporterBacklog() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	tag, err := s.m.pg.Exec(`
INSERT INTO activity(exploration_id, kind, tool, summary, detail, is_error)
SELECT t.exploration_id, 'tool_result', 'report_finding',
       'finding recorded: ' || f.node_id ||
       ' {"finding_id":"' || f.id || '","finding_node_id":"' || f.node_id || '"}',
       'finding recorded: ' || f.node_id ||
       ' {"finding_id":"' || f.id || '","finding_node_id":"' || f.node_id || '"}',
       false
FROM findings f
JOIN tasks t ON t.id = f.task_id
WHERE (f.report IS NULL OR f.report = '')
  AND t.deleted_at IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM activity a
    WHERE a.exploration_id = t.exploration_id
      AND a.tool = 'report_finding'
      AND a.created_at > now() - interval '30 minutes'
      AND a.detail LIKE '%"finding_id":"' || f.id || '"%'
  )`)
	if err != nil {
		log.Printf("[revive] reporter 补发失败: %v", err)
		return
	}
	if n, _ := tag.RowsAffected(); n > 0 {
		log.Printf("[revive] 启动恢复：补发 %d 个未完成漏洞报告的触发事件（reporter 将自动补写）", n)
	}
}

// sweepStaleReportJobs 清理上次进程中断留下的 running 报告 job。5 分钟保护：
// 启动瞬间没有 job 真正在跑，但保护窗口能避免误伤极短时间内重启的场景。
func (s *Server) sweepStaleReportJobs() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	tag, err := s.m.pg.Exec(`
UPDATE reports
SET status = 'failed',
    error = '服务重启中断（启动时自动清理），请重新生成',
    finished_at = now()
WHERE status = 'running' AND started_at < now() - interval '5 minutes'`)
	if err != nil {
		log.Printf("[revive] 清理中断的报告 job 失败: %v", err)
		return
	}
	if n, _ := tag.RowsAffected(); n > 0 {
		log.Printf("[revive] 启动恢复：%d 个中断的报告任务标记为失败（可重新生成）", n)
	}
}
