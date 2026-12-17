package intercept

import (
	"context"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type clarifySilentProvider struct{}

func (p *clarifySilentProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}
func (p *clarifySilentProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, context.Canceled
}

type clarifyTickingProvider struct {
	interval time.Duration
	chunks   int
}

func (p *clarifyTickingProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for i := 0; i < p.chunks; i++ {
			select {
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			case <-time.After(p.interval):
			}
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: `{"answered":true}`}, nil) {
				return
			}
		}
	}
}
func (p *clarifyTickingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, context.Canceled
}

// 澄清无响应超时：单轮模型调用连续无流式事件达到 IdleTimeout 就中止该轮。
func TestAgenticClarifierIdleTimeoutAbortsSilentTurn(t *testing.T) {
	a := &AgenticClarifier{Provider: &clarifySilentProvider{}, IdleTimeout: 80 * time.Millisecond}
	start := time.Now()
	_, _, err := a.collectTurn(context.Background(), "sys", nil, 1, 6)
	if err == nil || !strings.Contains(err.Error(), "无响应超时") {
		t.Fatalf("期望澄清无响应超时，得到 err=%v", err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("无响应超时未及时触发：%v", d)
	}
}

// 有持续流式输出时，即使整轮耗时超过 IdleTimeout 也不应被误杀。
func TestAgenticClarifierIdleTimeoutResetsOnOutput(t *testing.T) {
	a := &AgenticClarifier{
		Provider:    &clarifyTickingProvider{interval: 40 * time.Millisecond, chunks: 4},
		IdleTimeout: 100 * time.Millisecond,
	}
	text, _, err := a.collectTurn(context.Background(), "sys", nil, 1, 6)
	if err != nil {
		t.Fatalf("持续有输出不应超时：%v", err)
	}
	if !strings.Contains(text, "answered") {
		t.Fatalf("输出丢失：%q", text)
	}
}

// 整体超时由外层 ctx 控制，同样能中止静默中的模型调用。
func TestAgenticClarifierHonorsOverallDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	a := &AgenticClarifier{Provider: &clarifySilentProvider{}, IdleTimeout: 5 * time.Second}
	start := time.Now()
	_, _, err := a.collectTurn(ctx, "sys", nil, 1, 6)
	if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("期望整体超时 deadline exceeded，得到 %v", err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("整体超时未及时生效：%v", d)
	}
}
