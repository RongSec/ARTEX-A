package server

import (
	"net/http"
	"strconv"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
)

func (s *Server) cleanupJobsList(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "cleanup queue unavailable")
		return
	}
	activeOnly := false
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("active"))) {
	case "1", "true", "yes":
		activeOnly = true
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	jobs, err := s.m.pg.ListCleanupJobs(activeOnly, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if jobs == nil {
		jobs = []pgdb.CleanupJob{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) cleanupJobRetry(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "cleanup queue unavailable")
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid cleanup job id")
		return
	}
	ok, err := s.m.pg.RetryCleanupJob(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "cleanup job not found or not failed")
		return
	}
	s.m.wakeCleanup()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
