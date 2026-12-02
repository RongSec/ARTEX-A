package db

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestLLMMetricsSincePG 守分位数的类型：percentile_cont 返回 double precision，
// 直接 Scan 进 int 会报 "converting driver.Value type float64 to int"——接口 500。
// 这条用例连真库（无 DSN 自动 skip），空表也必须返回零值而不是报错。
func TestLLMMetricsSincePG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN 未设置")
	}
	pg, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pg.Close()
	m, err := pg.LLMMetricsSince(context.Background(), time.Now().Add(-time.Hour), "")
	if err != nil {
		t.Fatalf("LLMMetricsSince: %v", err)
	}
	if m.Summary.WindowSeconds <= 0 {
		t.Fatalf("window 应 > 0，got %d", m.Summary.WindowSeconds)
	}
	t.Logf("req=%d err=%d p50=%d p95=%d models=%d errors=%d",
		m.Summary.Requests, m.Summary.Errors, m.Summary.LatencyP50, m.Summary.LatencyP95,
		len(m.ByModel), len(m.TopErrors))
}
