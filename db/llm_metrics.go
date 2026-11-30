package db

// llm_metrics.go —— 仪表盘 LLM 卡片的性能指标（失败率/速率/延迟分位/按模型拆分）。
//
// 数据源是 llm_records（每次模型调用一行，含 error / latency_ms / token 计数），
// 不是 llm_usage 账本：账本只有 token，没有延迟和错误，回答不了「为什么慢、
// 为什么卡住」。
//
// 窗口由调用方给（1h/6h/24h），全部在一条 SQL 里算完——前端只是切窗口。
// 首字耗时（TTFT）这里没有：llm_records 只记整次调用耗时，流式首字没有落库，
// 想看得在采集侧加一列，不是查询能补的。

import (
	"context"
	"fmt"
	"time"
)

// LLMWindowMetrics 是一个时间窗口内的总览。
type LLMWindowMetrics struct {
	WindowSeconds int     `json:"window_seconds"`
	Requests      int     `json:"requests"`
	Errors        int     `json:"errors"`
	ErrorRate     float64 `json:"error_rate"` // 0-1
	// 吞吐：按窗口长度归一，前端直接显示，不让人自己除。
	TokensPerMin   float64 `json:"tokens_per_min"`
	RequestsPerMin float64 `json:"requests_per_min"`
	InputTokens    int     `json:"input_tokens"`
	OutputTokens   int     `json:"output_tokens"`
	CacheRead      int     `json:"cache_read_tokens"`
	CacheWrite     int     `json:"cache_write_tokens"`
	// 延迟分位（毫秒）。P50 看体感，P95 看长尾。
	LatencyP50 int `json:"latency_p50_ms"`
	LatencyP95 int `json:"latency_p95_ms"`
	LatencyMax int `json:"latency_max_ms"`
}

// LLMModelMetrics 是按 model 拆的一行。
type LLMModelMetrics struct {
	Model     string  `json:"model"`
	Requests  int     `json:"requests"`
	Errors    int     `json:"errors"`
	ErrorRate float64 `json:"error_rate"`
	Tokens    int     `json:"tokens"`
	P95       int     `json:"latency_p95_ms"`
}

// LLMErrorBucket 是错误消息的聚合桶（取前 N 条，按次数降序）。
type LLMErrorBucket struct {
	Message string `json:"message"`
	Count   int    `json:"count"`
}

// LLMMetrics 是整个卡片的数据。
type LLMMetrics struct {
	Summary   LLMWindowMetrics `json:"summary"`
	ByModel   []LLMModelMetrics `json:"by_model"`
	TopErrors []LLMErrorBucket  `json:"top_errors"`
}

// LLMMetricsSince 聚合 since 之后的调用。
func (d *DB) LLMMetricsSince(ctx context.Context, since time.Time) (*LLMMetrics, error) {
	out := &LLMMetrics{ByModel: []LLMModelMetrics{}, TopErrors: []LLMErrorBucket{}}
	windowSec := int(time.Since(since).Seconds())
	if windowSec < 1 {
		windowSec = 1
	}
	out.Summary.WindowSeconds = windowSec
	minutes := float64(windowSec) / 60.0

	err := d.QueryRowContext(ctx, `
SELECT count(*),
       count(*) FILTER (WHERE error <> ''),
       COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
       COALESCE(sum(cache_read),0), COALESCE(sum(cache_write),0),
       COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms),0)::int,
       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms),0)::int,
       COALESCE(max(latency_ms),0)::int
FROM llm_records WHERE ts >= $1`, since).
		Scan(&out.Summary.Requests, &out.Summary.Errors,
			&out.Summary.InputTokens, &out.Summary.OutputTokens,
			&out.Summary.CacheRead, &out.Summary.CacheWrite,
			&out.Summary.LatencyP50, &out.Summary.LatencyP95, &out.Summary.LatencyMax)
	if err != nil {
		return nil, fmt.Errorf("llm metrics summary: %w", err)
	}
	if out.Summary.Requests > 0 {
		out.Summary.ErrorRate = float64(out.Summary.Errors) / float64(out.Summary.Requests)
	}
	totalTokens := out.Summary.InputTokens + out.Summary.OutputTokens
	out.Summary.TokensPerMin = float64(totalTokens) / minutes
	out.Summary.RequestsPerMin = float64(out.Summary.Requests) / minutes

	// 按模型拆：同一窗口内谁在拖后腿（失败率高 / P95 高）。
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(NULLIF(model,''),'(未记录)') AS m,
       count(*),
       count(*) FILTER (WHERE error <> ''),
       COALESCE(sum(input_tokens+output_tokens),0),
       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms),0)::int
FROM llm_records WHERE ts >= $1
GROUP BY 1 ORDER BY 2 DESC LIMIT 8`, since)
	if err != nil {
		return nil, fmt.Errorf("llm metrics by model: %w", err)
	}
	for rows.Next() {
		var m LLMModelMetrics
		if err := rows.Scan(&m.Model, &m.Requests, &m.Errors, &m.Tokens, &m.P95); err != nil {
			rows.Close()
			return nil, err
		}
		if m.Requests > 0 {
			m.ErrorRate = float64(m.Errors) / float64(m.Requests)
		}
		out.ByModel = append(out.ByModel, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// 错误分布：拿不到结构化错误码，就把消息前 80 字符当桶（去掉动态部分后
	// 通常能聚起来，比如全是 "context deadline exceeded"）。
	erows, err := d.QueryContext(ctx, `
SELECT left(regexp_replace(error, '\s+', ' ', 'g'), 80) AS msg, count(*) AS n
FROM llm_records
WHERE ts >= $1 AND error <> ''
GROUP BY 1 ORDER BY n DESC LIMIT 6`, since)
	if err != nil {
		return nil, fmt.Errorf("llm metrics errors: %w", err)
	}
	defer erows.Close()
	for erows.Next() {
		var b LLMErrorBucket
		if err := erows.Scan(&b.Message, &b.Count); err != nil {
			return nil, err
		}
		out.TopErrors = append(out.TopErrors, b)
	}
	return out, erows.Err()
}
