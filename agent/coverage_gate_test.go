package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCoverageGoalClassification(t *testing.T) {
	coverageGoals := []string{
		`{"text":"交付 https://example.com 的全部可攻击端点清单，且清单中的每个端点均已完成完整测试"}`,
		`{"text":"对 https://example.com 的每个可攻击端点给出实际危害验证结果与可利用证据，明确排除无实际危害漏洞"}`,
		`{"text":"完成攻击面覆盖闭环：在无新增可攻击端点后结束，并交付最终渗透测试报告"}`,
		`{"text":"对全部接口逐一做未授权测试"}`,
	}
	for _, g := range coverageGoals {
		if !coverageGoalRE.MatchString(nodeText(&db.Node{Payload: []byte(g)})) {
			t.Fatalf("goal 应被识别为端点覆盖目标: %s", g)
		}
	}
	otherGoals := []string{
		`{"text":"拿到管理员账号的越权访问"}`,
		`{"text":"对目标站点完成 SQL 注入验证"}`,
		`{"text":"交付一份总结报告"}`,
	}
	for _, g := range otherGoals {
		if coverageGoalRE.MatchString(nodeText(&db.Node{Payload: []byte(g)})) {
			t.Fatalf("goal 不应被识别为端点覆盖目标: %s", g)
		}
	}
}

func TestCoverageGoalVerdict(t *testing.T) {
	goal := `{"text":"交付全部可攻击端点清单，且清单中的每个端点均已完成完整测试"}`
	// #14115 的真实形态：汇总事实把 171 个端点都做了“归因”，但 detail 自述有未危害验证项。
	evidence := `{"detail":"171 个已登记端点全部映射到 18 条实测意图……仅早期探测、本次未危害验证的写类端点：/oms/admin/*、/rmp/*"}`
	missing := []db.CoverageAsset{{ID: 1, Type: "endpoint", Label: "https://example.test/oms/retry"}, {ID: 2, Type: "endpoint", Label: "https://example.test/rmp/upload"}}
	msg := coverageGoalVerdict(goal, evidence, 171, 9, missing)
	if msg == "" {
		t.Fatal("归因汇总 fact 不应通过端点覆盖目标")
	}
	for _, want := range []string{"171", "9", "162", "未危害验证", "仅早期探测", "fact 或 finding", "asset_ids"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("拒绝理由缺少 %q: %s", want, msg)
		}
	}

	// 全部端点有证据锚点、证据没有未完成自述 → 通过。
	if got := coverageGoalVerdict(goal, `{"detail":"171 个端点均已完成实测并绑定证据，确认 6 个漏洞，其余鉴权强制/空数据/死路由"}`, 171, 171, nil); got != "" {
		t.Fatalf("完整证据应通过，got: %s", got)
	}
	// 非覆盖目标不触发。
	if got := coverageGoalVerdict(`{"text":"拿到管理员账号的越权访问"}`, evidence, 171, 0, missing); got != "" {
		t.Fatalf("非覆盖目标不应拦截，got: %s", got)
	}
	// 没有端点资产时只靠证据自述检查。
	if got := coverageGoalVerdict(goal, evidence, 0, 0, nil); got == "" {
		t.Fatal("证据自述未危害验证时应拦截")
	}
	// 查询不到资产时不应 panic。
	if got := guardCoverageGoal(nil, 1043, &db.Node{Payload: []byte(goal)}, &db.Node{Payload: []byte(evidence)}); got != "" {
		t.Fatalf("无 store 时不应拦截，got %q", got)
	}
}
