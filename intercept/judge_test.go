package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 判官不可用时的回退动作是这套防线里唯一没有第二道保险的开关：
// 短路表在进程内、MCP 校验在写库侧，而判官失败直接决定「这次调用放不放行」。
// 默认必须是 deny —— 回落 allow 等于「让判官失效就能绕过全部规则」。
func TestJudgeFailActionDefaultsToDeny(t *testing.T) {
	for _, in := range []string{"", "   ", "bogus", "DENY", "Allow", "denied"} {
		if got := judgeFailAction(in); got != "deny" {
			t.Fatalf("输入 %q 应回落为 deny，得到 %q", in, got)
		}
	}
}

// 管理员显式配置仍然生效 —— fail-closed 是默认，不是把放宽的口子焊死。
func TestJudgeFailActionHonoursExplicitSetting(t *testing.T) {
	for in, want := range map[string]string{
		"deny":  "deny",
		"ask":   "ask",
		"allow": "allow",
		" ask ": "ask",
	} {
		if got := judgeFailAction(in); got != want {
			t.Fatalf("输入 %q 应得 %q，得到 %q", in, want, got)
		}
	}
}

// 默认常量本身也要钉住：有人把它改回 "allow" 时这条会立刻炸。
func TestDefaultJudgeFailActionIsDeny(t *testing.T) {
	if defaultJudgeFailAction != "deny" {
		t.Fatalf("判官失败默认动作必须是 deny，得到 %q", defaultJudgeFailAction)
	}
}

// ask 超时同样不得放行：人工审批一直不确认时，超时即拒绝，不能默认放行。
func TestDefaultJudgeAskTimeoutActionIsDeny(t *testing.T) {
	if defaultJudgeAskTimeoutAction != "deny" {
		t.Fatalf("ask 超时默认动作必须是 deny，得到 %q", defaultJudgeAskTimeoutAction)
	}
}

// 模型判定整体超时：必须按 JudgeConfig.TimeoutSeconds 真的中止阻塞中的模型调用，
// 并给出「整体超时（N 秒）」留痕；不能无限等模型。
func TestJudgeOverallTimeoutHonorsConfig(t *testing.T) {
	i := New(nil)
	i.SetReviewer(func(ctx context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
		<-ctx.Done()
		return Decision{}, ctx.Err()
	})
	cfg := JudgeConfig{
		Enabled: true, TimeoutSeconds: 1, IdleTimeoutSeconds: 30,
		FailAction: "deny", AskTimeoutSeconds: 7, AskTimeoutAction: "deny",
	}
	start := time.Now()
	d, ok := i.judgeWithConfig(context.Background(), cfg, "Bash", json.RawMessage(`{"command":"ls"}`))
	if !ok || d.Action != "deny" {
		t.Fatalf("判官整体超时应按 fail_action=deny 处理，得到 %+v ok=%v", d, ok)
	}
	if !strings.Contains(d.Message, "整体超时（1 秒）") {
		t.Fatalf("整体超时留痕缺失：%q", d.Message)
	}
	if el := time.Since(start); el < 900*time.Millisecond || el > 3*time.Second {
		t.Fatalf("整体超时未按配置触发：%v", el)
	}
}

// 人工审批：模型判 ask 时，Decision 必须带 JudgeConfig.AskTimeoutSeconds /
// AskTimeoutAction，HandleAsk 按这份配置等待人工。
func TestJudgeAskCarriesConfiguredHumanWaitTimeout(t *testing.T) {
	i := New(nil)
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "ask", Message: "需要人工确认"}, nil
	})
	cfg := JudgeConfig{
		Enabled: true, TimeoutSeconds: 30, IdleTimeoutSeconds: 30,
		FailAction: "deny", AskTimeoutSeconds: 123, AskTimeoutAction: "deny", AskPolicy: judgeAskPolicyHuman,
	}
	d, ok := i.judgeWithConfig(context.Background(), cfg, "Bash", json.RawMessage(`{"command":"rm -rf /tmp/x"}`))
	if !ok || d.Action != "ask" {
		t.Fatalf("期望转人工 ask，得到 %+v ok=%v", d, ok)
	}
	if !d.TimeoutEnabled || d.TimeoutSeconds != 123 || d.TimeoutAction != "deny" {
		t.Fatalf("人工等待超时未采用配置：%+v", d)
	}
}
