package server

// llm_retention.go —— LLM 录制页的「自动清理」设置与占用统计（用户口径
// 2026-12-04：页面可开关定期保留、设置保留天数，并显示近 24 小时新增占用）。

import (
	"net/http"
	"strconv"
	"strings"
)

// systemDiskStatus GET /api/system/disk —— 磁盘水位（前端做提示条）。
func (s *Server) systemDiskStatus(w http.ResponseWriter, r *http.Request) {
	if s.m == nil {
		writeErr(w, 503, "服务未就绪")
		return
	}
	st := s.diskGuardStatus()
	writeJSON(w, 200, map[string]any{
		"path": st.Path, "total_gb": st.TotalGB, "free_gb": st.FreeGB,
		"used_pct": st.UsedPct, "min_free_gb": st.MinFreeGB, "alarm": st.Alarm,
		"checked_at": st.CheckedAt,
	})
}

// llmRecordsStats GET /api/llm/records/stats —— 录制总量、近 24h 新增、原始报文字节。
func (s *Server) llmRecordsStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.LLMRecordsStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"count": st.Count, "total_bytes": st.TotalBytes,
		"last24h_bytes": st.Last24h, "raw_bytes": st.RawBytes,
	})
}

// llmRecordsGetRetention GET /api/llm/records/retention
func (s *Server) llmRecordsGetRetention(w http.ResponseWriter, r *http.Request) {
	enabled := s.settingBool("llm_record_autotrim", true)
	days := int(s.settingFloat("llm_record_retention_days", llmRetentionDef))
	minFree := s.settingFloat("disk_guard_min_free_gb", diskGuardMinFreeDef)
	writeJSON(w, 200, map[string]any{
		"enabled": enabled, "days": days, "min_free_gb": minFree,
	})
}

// llmRecordsSetRetention PUT /api/llm/records/retention {enabled, days}
func (s *Server) llmRecordsSetRetention(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
		Days    *int  `json:"days"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	if body.Enabled != nil {
		v := "0"
		if *body.Enabled {
			v = "1"
		}
		if err := s.m.pg.SetSetting("llm_record_autotrim", v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if body.Days != nil {
		d := *body.Days
		if d < 1 {
			d = 1
		}
		if d > 90 {
			d = 90
		}
		if err := s.m.pg.SetSetting("llm_record_retention_days", strconv.Itoa(d)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 立即执行一次（用户改完能看到效果，不用等 5 分钟轮询）。
	if s.settingBool("llm_record_autotrim", true) {
		beforeSize := s.pgDatasetSize("llm_records")
		if n, freed, err := s.m.pg.TrimLLMRecordsRaw(int(s.settingFloat("llm_record_retention_days", llmRetentionDef))); err == nil && n > 0 {
			if afterSize := s.pgDatasetSize("llm_records"); beforeSize > afterSize {
				s.recordStorageCleanup("llm", beforeSize-afterSize, "LLM 原始报文保留策略清理")
				s.invalidateStorageStatsCache()
			}
			s.appendRunLog("llm-trim", "按保留策略清理 "+strconv.FormatInt(n, 10)+" 条原始报文，释放约 "+strconv.FormatInt(freed/1048576, 10)+"MB")
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": s.settingBool("llm_record_autotrim", true), "days": int(s.settingFloat("llm_record_retention_days", llmRetentionDef))})
}

// 便于日志去空白引用
var _ = strings.TrimSpace
