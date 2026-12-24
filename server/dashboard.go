package server

import (
	"net/http"
	"sort"
	"time"
)

// dashboardSummary serves GET /api/dashboard/summary.
//
// The dashboard previously polled /api/tasks (all 426 DTOs) and /api/findings
// (up to 500 rows, ~1.8MB) every 5s just to compute counts and show 5 tasks / 8
// findings. This endpoint does the aggregation server-side and returns a compact
// payload (status counts + 5 recent tasks + 8 recent findings + severity totals).
func (s *Server) dashboardSummary(w http.ResponseWriter, r *http.Request) {
	// Counts and recent tasks from memory; metrics only for the 5 tasks we return.
	statusCounts := map[string]int{}
	all := s.m.List()
	for _, t := range all {
		statusCounts[s.resolvedTaskStatus(t)]++
	}
	recent := append([]*Task(nil), all...)
	sort.SliceStable(recent, func(i, j int) bool {
		return recent[i].CreatedAt > recent[j].CreatedAt
	})
	if len(recent) > 5 {
		recent = recent[:5]
	}
	expIDs := make([]int64, 0, len(recent))
	for _, t := range recent {
		expIDs = append(expIDs, t.ExpID)
	}
	metrics, _ := s.m.PG().TaskListMetricsByExplorationIDs(expIDs)
	recentDTOs := make([]TaskDTO, 0, len(recent))
	for _, t := range recent {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		m := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(m.Tokens)
		dto.LastActivity = m.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = m.Goals.Total
		dto.GoalsMet = m.Goals.Met
		dto.InFlight = m.RunningIntents
		dto.Findings = FindingSeverityDTO{Critical: m.Findings.Critical, High: m.Findings.High, Medium: m.Findings.Medium, Low: m.Findings.Low}
		recentDTOs = append(recentDTOs, dto)
	}
	// recent tasks are displayed newest activity first, matching the old client sort.
	sort.SliceStable(recentDTOs, func(i, j int) bool {
		return recentDTOs[i].LastActivity > recentDTOs[j].LastActivity
	})

	var findingsTotal, crit, high, med, low int
	if err := s.m.PG().QueryRow(`
SELECT COUNT(*),
       COUNT(*) FILTER (WHERE severity='critical'),
       COUNT(*) FILTER (WHERE severity='high'),
       COUNT(*) FILTER (WHERE severity='medium'),
       COUNT(*) FILTER (WHERE severity='low')
FROM findings`).Scan(&findingsTotal, &crit, &high, &med, &low); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	severity := map[string]int{"critical": crit, "high": high, "medium": med, "low": low}
	fs, err := s.m.PG().ListFindings(8)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assets := s.resolveFindingAssets(fs)
	recentFindings := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		recentFindings = append(recentFindings, findingFromDB(f, assets))
	}
	writeJSON(w, 200, map[string]any{
		"status_counts":        statusCounts,
		"task_total":           len(all),
		"recent_tasks":         recentDTOs,
		"findings_total":       findingsTotal,
		"findings_by_severity": severity,
		"recent_findings":      recentFindings,
		"generated_at":         time.Now().Format(time.RFC3339),
	})
}
