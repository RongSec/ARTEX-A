package server

import (
	"context"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type silentStreamProvider struct{}

func (p *silentStreamProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}
func (p *silentStreamProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

type tickingStreamProvider struct {
	interval time.Duration
	chunks   int
}

func (p *tickingStreamProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for i := 0; i < p.chunks; i++ {
			select {
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			case <-time.After(p.interval):
			}
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "x"}, nil) {
				return
			}
		}
	}
}
func (p *tickingStreamProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// 模型判定无响应超时：连续 1 秒没有任何输出就中止，并返回明确原因。
func TestStreamCollectTextIdleAbortsWhenSilent(t *testing.T) {
	start := time.Now()
	_, err := streamCollectTextIdle(context.Background(), &silentStreamProvider{}, "sys", "user", 1024, false, 1)
	if err == nil || !strings.Contains(err.Error(), "无响应超时") {
		t.Fatalf("期望无响应超时，得到 err=%v", err)
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 3*time.Second {
		t.Fatalf("无响应超时触发时间异常：%v", d)
	}
}

// 有持续流式输出时无响应计时器不断重置：总耗时超过 idleSecs 也不应被误杀。
func TestStreamCollectTextIdleResetsOnOutput(t *testing.T) {
	p := &tickingStreamProvider{interval: 300 * time.Millisecond, chunks: 4}
	out, err := streamCollectTextIdle(context.Background(), p, "sys", "user", 1024, false, 1)
	if err != nil {
		t.Fatalf("持续有输出不应超时：%v", err)
	}
	if out != "xxxx" {
		t.Fatalf("输出丢失：%q", out)
	}
}

// 整体超时仍由外层 ctx 兜底，且优先返回 ctx 的 DeadlineExceeded。
func TestStreamCollectTextIdleHonorsOverallDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := streamCollectTextIdle(ctx, &silentStreamProvider{}, "sys", "user", 1024, false, 5)
	if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("期望整体超时 deadline exceeded，得到 %v", err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("整体超时未及时生效：%v", d)
	}
}
