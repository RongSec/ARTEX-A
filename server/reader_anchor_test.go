package server

// V17 的纯逻辑单测：锚点渲染与去重口径（「一对任务只在首次成为候选时判定
// 一次」由 SQL 层过滤；这里保护触发消息的提示词不再承诺「下轮可重评」，
// 并明确裁判读的是有界证据视图）。

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestRenderReaderAnchorMessageV17(t *testing.T) {
	a := readerAnchor{
		TaskID: 42, ProjectID: 3, TaskName: "示例任务",
		Surface: []db.IntelKeyRef{
			{Kind: "endpoint", Key: "GET /api/user/list"},
			{Kind: "component", Key: "nginx 1.18"},
		},
		LinkedIDs: []int64{9},
		Cands: []readerLinkCandidate{{
			TaskID: 9, TaskName: "旧任务", ProjectID: 3,
			MatchScore: 63, MatchStrength: "medium", HitCount: 2,
			ScoreParts: "63 分（相同接口3 相似接口12 组件1）",
			Hits: []readerLinkHit{
				{Kind: "endpoint", Key: "GET /api/user/list", Score: 1.0, Match: "exact"},
				{Kind: "component", Key: "nginx 1.18", Score: 0.3, Match: "exact"},
			},
		}},
	}
	msg := renderReaderAnchorMessage(a, time.Now())
	for _, want := range []string{
		"锚点阅读", "task#42", "参与比对的情报", "特征索引机械分候选",
		"judge_related_tasks(task_id=42", "不要再调 request_reader_links", "同项目",
		"有界证据视图", "同一签名已判过的不重复判", "只有证据签名变化才会重新进入候选",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("触发消息缺少 %q:\n%s", want, msg)
		}
	}
	// 候选必须点名命中明细与机械分构成，否则模型没有依据判「值不值得读图」。
	if !strings.Contains(msg, "/api/user/list") || !strings.Contains(msg, "相同接口3") {
		t.Fatalf("候选应带命中明细与分项:\n%s", msg)
	}
	for _, banned := range []string{"完整图", "下轮可重评"} {
		if strings.Contains(msg, banned) {
			t.Fatalf("触发消息不应再出现 %q:\n%s", banned, msg)
		}
	}
}

func TestIntelKeyRefsDedupeAndOrder(t *testing.T) {
	rows := []db.TaskIntel{
		{Kind: db.IntelKindComponent, Key: "nginx 1.18"},
		{Kind: db.IntelKindEndpoint, Key: "GET /api/user/list"},
		{Kind: db.IntelKindEndpoint, Key: "get /api/user/list"}, // 大小写不同＝同一个键
		{Kind: db.IntelKindCredential, Key: "user:pass"},
		{Kind: "", Key: "空 kind 丢弃"},
		{Kind: db.IntelKindAsset, Key: "  "},
	}
	keys := intelKeyRefs(rows, 10)
	if len(keys) != 3 {
		t.Fatalf("去重后应剩 3 个键，得到 %d: %+v", len(keys), keys)
	}
	// 凭据 > 接口 > 组件：越能「直接复用」的排越前。
	if keys[0].Kind != db.IntelKindCredential || keys[1].Kind != db.IntelKindEndpoint || keys[2].Kind != db.IntelKindComponent {
		t.Fatalf("排序不符合价值优先级: %+v", keys)
	}
	if got := intelKeyRefs(rows, 1); len(got) != 1 {
		t.Fatalf("limit 应截断到 1，得到 %d", len(got))
	}
}
