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
	"strconv"
	"strings"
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
	// ActiveSeconds 是窗口内成功调用在途时间的并集（墙钟秒数）：
	// 多路并发重叠的部分只算一次，空闲时间不计入。
	ActiveSeconds float64 `json:"active_seconds"`
	// 总生成速率（并发聚合）：窗口内全部成功调用的 output token ÷ ActiveSeconds。
	// 5 路并发各 20 tok/s 时这里应约为 100 tok/s（系统总产出），而不是单路 20。
	// 注意 TokensPerMin 含输入 token（每次调用都要重发上下文），数字会被 prompt
	// 体量撑大（实测 50 万/min），看起来像吞吐其实不是生成速度。
	OutputTokensPerSec float64 `json:"output_tokens_per_sec"`
	// 单路平均生成速率（旧口径）：output token ÷ Σ 单次耗时之和，等价于按 token
	// 加权的单次调用速度，不含并发放大；保留作为对照。
	PerCallOutputTokensPerSec float64 `json:"per_call_output_tokens_per_sec"`
	InputTokens               int     `json:"input_tokens"`
	OutputTokens              int     `json:"output_tokens"`
	CacheRead                 int     `json:"cache_read_tokens"`
	CacheWrite                int     `json:"cache_write_tokens"`
	// 延迟统计（毫秒）。平均=算术平均；P50=中位数，看体感；P95 看长尾。
	LatencyAvg int `json:"latency_avg_ms"`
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

// LLMTimePoint 是折线图的一个点：一个时间桶内的调用与延迟。
type LLMTimePoint struct {
	TS                 string  `json:"ts"` // HH:MM（本地时区）
	Requests           int     `json:"requests"`
	Errors             int     `json:"errors"`
	Tokens             int     `json:"tokens"`
	OutputTokens       int     `json:"output_tokens"`
	TokensPerMin       float64 `json:"tokens_per_min"`
	ActiveSeconds      float64 `json:"active_seconds"`
	OutputTokensPerSec float64 `json:"output_tokens_per_sec"` // 桶内总生成速率（并发聚合）
	AvgLatencyMs       int     `json:"avg_latency_ms"`
	RequestsPerMin     float64 `json:"requests_per_min"`
}

// LLMMetrics 是整个卡片的数据。
type LLMMetrics struct {
	Summary   LLMWindowMetrics  `json:"summary"`
	ByModel   []LLMModelMetrics `json:"by_model"`
	TopErrors []LLMErrorBucket  `json:"top_errors"`
	Series    []LLMTimePoint    `json:"series"`
}

// llmActiveSeconds 计算窗口内成功调用在途区间的并集秒数，下界裁到 since。
// 用区间并集而不是 Σlatency：多并发重叠的墙钟只算一次，聚合速率才会随并发
// 路数成比例放大；单路串行时并集就是 Σlatency，与单路速率一致。
func (d *DB) llmActiveSeconds(ctx context.Context, since time.Time, profileName string) (float64, error) {
	args := []any{since}
	filter := ""
	if pn := strings.TrimSpace(profileName); pn != "" {
		filter = " AND profile_name = $2"
		args = append(args, pn)
	}
	var secs float64
	err := d.QueryRowContext(ctx, `
WITH succ AS (
  SELECT ts, GREATEST(COALESCE(latency_ms,0),0)::float8 / 1000.0 AS secs
  FROM llm_records
  WHERE ts >= $1 AND COALESCE(error,'') = ''`+filter+`
)
SELECT COALESCE(sum(EXTRACT(EPOCH FROM (upper(r) - lower(r)))), 0)::float8
FROM unnest((
  SELECT COALESCE(range_agg(tstzrange(GREATEST(ts - make_interval(secs => secs), $1), ts, '[)')), '{}'::tstzmultirange)
  FROM succ
  WHERE ts > GREATEST(ts - make_interval(secs => secs), $1)
)) AS r`, args...).Scan(&secs)
	return secs, err
}

// llmActiveSecondsByBucket 按 (ts/bucketSec) 桶返回成功调用在途区间并集秒数。
// 区间下界裁到桶起点，避免跨桶调用的耗时全部算进结束桶。
func (d *DB) llmActiveSecondsByBucket(ctx context.Context, since time.Time, bucketSec int64, profileName string) (map[int64]float64, error) {
	args := []any{since}
	filter := ""
	if pn := strings.TrimSpace(profileName); pn != "" {
		filter = " AND profile_name = $2"
		args = append(args, pn)
	}
	b := strconv.FormatInt(bucketSec, 10)
	rows, err := d.QueryContext(ctx, `
WITH succ AS (
  SELECT (floor(extract(epoch from ts)/`+b+`)*`+b+`)::bigint AS b,
         ts, GREATEST(COALESCE(latency_ms,0),0)::float8 / 1000.0 AS secs
  FROM llm_records
  WHERE ts >= $1 AND COALESCE(error,'') = ''`+filter+`
),
spans AS (
  SELECT b, tstzrange(GREATEST(ts - make_interval(secs => secs), to_timestamp(b)), ts, '[)') AS r
  FROM succ
  WHERE ts > GREATEST(ts - make_interval(secs => secs), to_timestamp(b))
)
SELECT b, COALESCE(sum(EXTRACT(EPOCH FROM (upper(r) - lower(r)))), 0)::float8
FROM (SELECT b, unnest(range_agg(r)) AS r FROM spans GROUP BY b) x
GROUP BY b`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]float64{}
	for rows.Next() {
		var epoch int64
		var secs float64
		if err := rows.Scan(&epoch, &secs); err != nil {
			return nil, err
		}
		out[epoch] = secs
	}
	return out, rows.Err()
}

// LLMMetricsSince 聚合 since 之后的调用。profileName 非空时按 profile_name 过滤
// （仪表盘模型切换；空 = 全部模型，与 llm_usage 的 profile_name 同列同口径）。
func (d *DB) LLMMetricsSince(ctx context.Context, since time.Time, profileName string) (*LLMMetrics, error) {
	out := &LLMMetrics{ByModel: []LLMModelMetrics{}, TopErrors: []LLMErrorBucket{}, Series: []LLMTimePoint{}}
	profileFilter := ""
	args := []any{since}
	if pn := strings.TrimSpace(profileName); pn != "" {
		profileFilter = " AND profile_name = $" + strconv.Itoa(len(args)+1)
		args = append(args, pn)
	}
	windowSec := int(time.Since(since).Seconds())
	if windowSec < 1 {
		windowSec = 1
	}
	out.Summary.WindowSeconds = windowSec
	minutes := float64(windowSec) / 60.0
	var succOutputTokens, succLatencyMs int64

	err := d.QueryRowContext(ctx, `
SELECT count(*),
       count(*) FILTER (WHERE COALESCE(error,'') <> ''),
       COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
       COALESCE(sum(cache_read),0), COALESCE(sum(cache_write),0),
       COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms),0)::int,
       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms),0)::int,
       COALESCE(max(latency_ms),0)::int,
       COALESCE(avg(latency_ms),0)::int,
       -- 生成速率只算成功的调用：失败调用的耗时不该摊到「模型有多快」里。
       COALESCE(sum(output_tokens) FILTER (WHERE COALESCE(error,'') = ''),0)::bigint,
       COALESCE(sum(latency_ms)   FILTER (WHERE COALESCE(error,'') = ''),0)::bigint
FROM llm_records WHERE ts >= $1`+profileFilter, args...).
		Scan(&out.Summary.Requests, &out.Summary.Errors,
			&out.Summary.InputTokens, &out.Summary.OutputTokens,
			&out.Summary.CacheRead, &out.Summary.CacheWrite,
			&out.Summary.LatencyP50, &out.Summary.LatencyP95, &out.Summary.LatencyMax,
			&out.Summary.LatencyAvg,
			&succOutputTokens, &succLatencyMs)
	if err != nil {
		return nil, fmt.Errorf("llm metrics summary: %w", err)
	}
	if out.Summary.Requests > 0 {
		out.Summary.ErrorRate = float64(out.Summary.Errors) / float64(out.Summary.Requests)
	}
	totalTokens := out.Summary.InputTokens + out.Summary.OutputTokens
	out.Summary.TokensPerMin = float64(totalTokens) / minutes
	out.Summary.RequestsPerMin = float64(out.Summary.Requests) / minutes
	if succLatencyMs > 0 {
		// 旧口径保留作对照：单次调用耗时之和作分母，等于按 token 加权的单路速率，
		// 不随并发路数放大。
		out.Summary.PerCallOutputTokensPerSec = float64(succOutputTokens) / (float64(succLatencyMs) / 1000)
	}
	activeSec, aerr := d.llmActiveSeconds(ctx, since, profileName)
	if aerr != nil {
		return nil, fmt.Errorf("llm metrics active seconds: %w", aerr)
	}
	out.Summary.ActiveSeconds = activeSec
	if activeSec > 0 {
		out.Summary.OutputTokensPerSec = float64(succOutputTokens) / activeSec
	}

	// 按模型拆：同一窗口内谁在拖后腿（失败率高 / P95 高）。
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(NULLIF(model,''),'(未记录)') AS m,
       count(*),
       count(*) FILTER (WHERE COALESCE(error,'') <> ''),
       COALESCE(sum(input_tokens+output_tokens),0),
       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms),0)::int
FROM llm_records WHERE ts >= $1`+profileFilter+`
GROUP BY 1 ORDER BY 2 DESC LIMIT 8`, args...)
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

	// 时间序列：窗口固定切 12 桶（15m→75s，1h→5min，6h→30min，24h→2h，
	// 3d→6h，7d→14h），供折线图看趋势。桶按 epoch 对齐（不是按字符串 HH:MM
	// 排序，跨天也不会乱）。
	// 桶宽取整秒的「整日子倍数」（75s/5m/30m/2h/6h/14h），不要用 windowSec/12
	// 算出来的零头：跟 epoch 对齐时零头每秒漂 1 秒，几十年下来能漂掉几小时，
	// 最后一个桶就会显示成好几小时前（实测 7d 窗口末尾显示 10:00，实际 20:00）。
	bucket := 300
	switch {
	case windowSec <= 15*60:
		bucket = 75
	case windowSec <= 3600:
		bucket = 300
	case windowSec <= 6*3600:
		bucket = 1800
	case windowSec <= 24*3600:
		bucket = 7200
	case windowSec <= 3*24*3600:
		bucket = 21600
	default:
		bucket = 50400
	}
	// 桶按「当前时刻」往回对齐：最后一个桶必须是**正在发生的这一段**。
	// 若按 since 往后排（since 对不齐桶边界），最后几个小时的流量会掉出 12 个
	// 格子之外，图看起来像几小时前就停了。
	bucketSec := int64(bucket)
	endEpoch := (time.Now().Unix() / bucketSec) * bucketSec
	startEpoch := endEpoch - 11*bucketSec
	seriesSince := time.Unix(startEpoch, 0)
	// bucket 是服务端计算的整型常量，无注入面，直接内联占位符更省心：
	// series 的 profile 过滤占位符与 bucket 内联互不干扰，参数列表单独构造。
	bucketLiteral := strconv.Itoa(bucket)
	seriesArgs := []any{seriesSince}
	seriesFilter := ""
	if pn := strings.TrimSpace(profileName); pn != "" {
		seriesFilter = " AND profile_name = $" + strconv.Itoa(len(seriesArgs)+1)
		seriesArgs = append(seriesArgs, pn)
	}
	srows, err := d.QueryContext(ctx, `
SELECT (floor(extract(epoch from ts)/`+bucketLiteral+`)*`+bucketLiteral+`)::bigint AS b,
       count(*),
       count(*) FILTER (WHERE COALESCE(error,'') <> ''),
       COALESCE(sum(input_tokens+output_tokens),0),
       COALESCE(sum(latency_ms),0)::bigint,
       COALESCE(sum(output_tokens) FILTER (WHERE COALESCE(error,'') = ''),0)::bigint,
       COALESCE(sum(latency_ms)   FILTER (WHERE COALESCE(error,'') = ''),0)::bigint
FROM llm_records WHERE ts >= $1`+seriesFilter+`
GROUP BY 1 ORDER BY 1`, seriesArgs...)
	if err != nil {
		return nil, fmt.Errorf("llm metrics series: %w", err)
	}
	type bucketAgg struct {
		requests, errs, tokens, latencySum int
		outTokens, succLatency             int
	}
	aggs := map[int64]*bucketAgg{}
	for srows.Next() {
		var epoch int64
		var a bucketAgg
		if err := srows.Scan(&epoch, &a.requests, &a.errs, &a.tokens, &a.latencySum,
			&a.outTokens, &a.succLatency); err != nil {
			srows.Close()
			return nil, err
		}
		aggs[epoch] = &a
	}
	srows.Close()
	if err := srows.Err(); err != nil {
		return nil, err
	}
	activeByBucket, aerr := d.llmActiveSecondsByBucket(ctx, seriesSince, bucketSec, profileName)
	if aerr != nil {
		return nil, fmt.Errorf("llm metrics active seconds series: %w", aerr)
	}
	// 补齐完整 12 个桶（空桶补 0）：只画有数据的点，等于在两个有流量的时刻之间
	// 假装连续，曲线会骗人。空桶必须是 0，不是缺失。
	perMin := float64(bucket) / 60
	// 跨天的窗口只显示 HH:MM 会分不清是哪天（3d/7d 尤其明显），带上月日。
	layout := "15:04"
	if windowSec >= 24*3600 {
		layout = "01-02 15:04"
	}
	for i := int64(0); i < 12; i++ {
		epoch := startEpoch + i*bucketSec
		p := LLMTimePoint{TS: time.Unix(epoch, 0).Format(layout)}
		if a := aggs[epoch]; a != nil && a.requests > 0 {
			p.Requests, p.Errors, p.Tokens = a.requests, a.errs, a.tokens
			p.OutputTokens = a.outTokens
			p.AvgLatencyMs = a.latencySum / a.requests
			p.TokensPerMin = float64(p.Tokens) / perMin
			p.RequestsPerMin = float64(p.Requests) / perMin
			// 桶内总生成速率 = 成功输出 token ÷ 该桶成功调用在途墙钟并集秒数。
			if secs := activeByBucket[epoch]; secs > 0 {
				p.ActiveSeconds = secs
				p.OutputTokensPerSec = float64(a.outTokens) / secs
			}
		}
		out.Series = append(out.Series, p)
	}

	// 错误分布：拿不到结构化错误码，就把消息前 80 字符当桶（去掉动态部分后
	// 通常能聚起来，比如全是 "context deadline exceeded"）。
	errArgs := []any{since}
	errFilter := ""
	if pn := strings.TrimSpace(profileName); pn != "" {
		errFilter = " AND profile_name = $2"
		errArgs = append(errArgs, pn)
	}
	erows, err := d.QueryContext(ctx, `
SELECT left(regexp_replace(error, '\s+', ' ', 'g'), 80) AS msg, count(*) AS n
FROM llm_records
WHERE ts >= $1 AND COALESCE(error,'') <> ''`+errFilter+`
GROUP BY 1 ORDER BY n DESC LIMIT 6`, errArgs...)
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
