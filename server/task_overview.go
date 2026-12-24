package server

import (
	"net/http"
	"strconv"
)

// taskOverview serves GET /api/tasks/{id}/overview: a compact aggregate for
// the task overview tab. Previously that tab fetched the full intents list
// (~1 MB) and findings list (~0.7–1.8 MB) every poll; on production-sized
// tasks that dominated the page load and repeated JSON parsing.
func (s *Server) taskOverview(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "store unavailable")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	intents, err := pg.TaskOverviewIntents(r.Context(), t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	findings, err := pg.TaskOverviewFindings(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"intents": map[string]any{
			"total":         intents.Counts.Total,
			"open":          intents.Counts.Open,
			"running":       intents.Counts.Running,
			"blocked":       intents.Counts.Blocked,
			"running_items": taskNodeDTOs(intents.Running),
			"blocked_items": taskNodeDTOs(intents.Blocked),
		},
		"findings": map[string]any{
			"total":  findings.Total,
			"recent": findings.Recent,
		},
	})
}
