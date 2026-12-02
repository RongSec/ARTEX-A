package server

// metrics_api.go —— 仪表盘用的两个跨任务读接口。
//
//   1) GET /api/exploration/activity（不带 task 参数时）：全局活动流。
//      原版只读「当前活跃任务」，多任务并行时永远空。
//   2) GET /api/llm/metrics?window=1h|6h|24h：LLM 性能指标
//      （失败率/错误分布/吞吐/延迟分位/按模型拆分）。
//
// 两个都是只读聚合，不碰调度与任务状态。

import (
	"net/http"
	"strings"
	"time"
)

// activityGlobal 是全局活动流（任务维度的聚合读法，不依赖 active task）。
func (s *Server) activityGlobal(w http.ResponseWriter, r *http.Request, limit int, since int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.RecentActivityGlobal(r.Context(), limit, since)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var cursor int64 = since
	for _, it := range items {
		if it.ID > cursor {
			cursor = it.ID
		}
	}
	// 按时间正序给前端（前端自己倒着显示最近的在最上面）。
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	writeJSON(w, 200, map[string]any{"items": items, "cursor": cursor, "scope": "global"})
}

// llmMetricsWindows 是卡片支持的窗口（前端切换用，服务端按名字映射时长）。
// 15m 看当下排障，7d 看趋势；窗口越长时间桶越粗（固定切 12 格）。
var llmMetricsWindows = map[string]time.Duration{
	"15m": 15 * time.Minute,
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"3d":  72 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// llmMetrics 返回一个窗口内的 LLM 性能指标。
func (s *Server) llmMetrics(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	win := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("window")))
	dur, ok := llmMetricsWindows[win]
	if !ok {
		dur = time.Hour
		win = "1h"
	}
	profile := strings.TrimSpace(r.URL.Query().Get("profile"))
	m, err := pg.LLMMetricsSince(r.Context(), time.Now().Add(-dur), profile)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"window": win, "profile": profile, "metrics": m})
}
