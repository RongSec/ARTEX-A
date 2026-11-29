package server

// V14-ANCHOR 的纯逻辑单测：候选去重、锚点渲染、重复判定闸。
// 这三块决定了「以前挂过的 Hint 不再挂」和「勾连任务变更也会重算」，
// 都是纯函数，不连库。

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestLinkNeedsRejudge(t *testing.T) {
	cand := readerLinkCandidate{
		TaskID: 7,
		Hits: []readerLinkHit{
			{Kind: "endpoint", Key: "get /api/user/list"},
			{Kind: "component", Key: "nginx 1.18"},
		},
	}
	if !linkNeedsRejudge(nil, cand) {
		t.Fatal("从未判定过的一对必须进候选")
	}
	candidateOnly := &db.TaskIntelLink{Decision: "candidate"}
	if !linkNeedsRejudge(candidateOnly, cand) {
		t.Fatal("只落过 candidate 行的一对仍要判")
	}
	same := mustLinkJSON(t, []readerLinkHit{
		{Kind: "endpoint", Key: "GET /api/user/list"},
		{Kind: "component", Key: "nginx 1.18"},
	})
	adoptedSame := &db.TaskIntelLink{Decision: "adopted", Matched: same}
	if linkNeedsRejudge(adoptedSame, cand) {
		t.Fatal("证据完全没变（大小写不同也算同一键）不该重判——否则 hint 会反复挂")
	}
	dismissedSame := &db.TaskIntelLink{Decision: "dismissed", Matched: same}
	if linkNeedsRejudge(dismissedSame, cand) {
		t.Fatal("已 dismissed 且证据没变，不该重判")
	}
	// 出现新接口：允许再判一次（结论若仍是 adopted，写入侧不会重复挂 hint）。
	withNew := readerLinkCandidate{TaskID: 7, Hits: append(cand.Hits,
		readerLinkHit{Kind: "endpoint", Key: "post /api/user/delete"})}
	if !linkNeedsRejudge(dismissedSame, withNew) {
		t.Fatal("出现新证据时必须允许重判，否则勾连任务长出新接口也永远不更新")
	}
}

func mustLinkJSON(t *testing.T, hits []readerLinkHit) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(hits)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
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

func TestRenderReaderAnchorMessage(t *testing.T) {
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
		"锚点阅读", "task#42", "参与比对的情报", "SQL 机械分候选",
		"judge_related_tasks(task_id=42", "不要再调 request_reader_links", "同项目",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("触发消息缺少 %q://n%s", want, msg)
		}
	}
	// 候选必须点名命中明细与机械分构成，否则模型没有依据判「值不值得读图」。
	if !strings.Contains(msg, "/api/user/list") || !strings.Contains(msg, "相同接口3") {
		t.Fatalf("候选应带命中明细与分项:\n%s", msg)
	}
}

