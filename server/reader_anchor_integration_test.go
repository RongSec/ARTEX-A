package server

// 锚点构建的集成测试：连真 PG，验「图变更 → SQL 比对 → 选锚点」这条链路。
// 无 DSN 时 NewManager 会失败，测试跳过（CI 环境不连库）。

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBuildReaderAnchorsFromIntelDelta(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	proj, err := m.pg.CreateProject(db.CreateProjectInput{Name: "_reader_anchor_probe", Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { purgeTestProject(m, proj.ID) })
	// 阅读者受项目开关控制（默认都关）：跨任务要比对，必须打开 observer_enabled。
	if _, err := m.pg.Exec(`UPDATE projects SET observer_enabled=true WHERE id=$1`, proj.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM projects WHERE id=$1`, proj.ID) })

	running, err := m.CreateTaskWithOptions("anchor-running", "anchor goal", db.TaskCreateOptions{ProjectID: &proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	source, err := m.CreateTaskWithOptions("anchor-source", "source goal", db.TaskCreateOptions{ProjectID: &proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	runningID, sourceID := mustTaskID(t, running.ID), mustTaskID(t, source.ID)
	// V16：锚点不再看 status='running'（批量任务在跑时库里仍是 created），而是
	// 「非终态 + 没排队 + 没暂停 + engine 在跑」。这里把 source 置成 done 来模拟
	// 「三个月前测完的旧任务」——它只能当候选，不能当锚点。
	if _, err := m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, sourceID); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// 两边都挂 5 条相同接口 → 机械分 5×12=60，刚过同项目门槛 55。
	// （V15-SCORE 之后单条接口只有 12 分，不再像旧口径那样一条就进候选。）
	rows := make([]db.TaskIntel, 0, 5)
	for i := 0; i < 5; i++ {
		key := fmt.Sprintf("GET /api/user/list/v%d", i)
		rows = append(rows, db.TaskIntel{Kind: db.IntelKindEndpoint, Key: key, Value: key, Source: "finding"})
	}
	for _, taskID := range []int64{runningID, sourceID} {
		if _, err := m.pg.UpsertTaskIntel(ctx, proj.ID, taskID, rows); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: m}
	// V15：锚点构建自己按任务读全量情报，不再吃外部传入的增量；now 传当前时间
	// 表示「窗口到了」（reader_last_at 为空，首轮必跑）。
	anchors, err := s.buildReaderAnchors(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(anchors) != 1 {
		t.Fatalf("应只产生 1 个锚点（只有 running 的那个），得到 %d", len(anchors))
	}
	a := anchors[0]
	if a.TaskID != runningID {
		t.Fatalf("锚点应为 task#%d，得到 task#%d", runningID, a.TaskID)
	}
	if len(a.Cands) != 1 || a.Cands[0].TaskID != sourceID {
		t.Fatalf("候选应只有 task#%d，得到 %+v", sourceID, a.Cands)
	}
	if a.Cands[0].MatchScore < float64(readerLinkMinScoreSameProject) {
		t.Fatalf("5 条相同接口应过同项目门槛 %d，得到 %.2f", readerLinkMinScoreSameProject, a.Cands[0].MatchScore)
	}

	// 同一组证据再跑一次：已 adopted 且命中键没变 → 不再进候选（hint 不重复挂）。
	matched, _ := json.Marshal(a.Cands[0].Hits)
	if _, err := m.pg.SaveTaskIntelLink(ctx, db.TaskIntelLink{
		ProjectID: proj.ID, TaskID: runningID, RelatedTaskID: sourceID,
		Decision: "adopted", Reason: "集成测试：先采纳一次", Matched: matched,
		DecidedBy: "reader", RelevanceScore: 70, RelevanceStrength: "strong",
	}); err != nil {
		t.Fatal(err)
	}
	// 第二轮：先把节流时间往前挪（否则 10 分钟窗口会直接跳过，测不到「不重判」）。
	if _, err := m.pg.Exec(`UPDATE tasks SET reader_last_at = now() - interval '20 minutes' WHERE id=$1`, runningID); err != nil {
		t.Fatal(err)
	}
	anchors2, err := s.buildReaderAnchors(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(anchors2) != 0 {
		t.Fatalf("证据没变时应 0 锚点（否则每 5 分钟重复判、重复挂 hint），得到 %d: %+v", len(anchors2), anchors2)
	}

	// V17 严格口径：即使后续长出【新的】命中键，已出现过的对 (running, source)
	// 也不得再次进入候选。此前实现允许新证据重判，生产上导致同一对反复 28 次
	// context overflow / 循环 dismiss。
	newRowsA := []db.TaskIntel{{Kind: db.IntelKindEndpoint, Key: "POST /api/user/delete/v9", Value: "POST /api/user/delete/v9", Source: "finding"}}
	newRowsB := []db.TaskIntel{{Kind: db.IntelKindEndpoint, Key: "POST /api/user/delete/v9", Value: "POST /api/user/delete/v9", Source: "finding"}}
	if _, err := m.pg.UpsertTaskIntel(ctx, proj.ID, runningID, newRowsA); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.UpsertTaskIntel(ctx, proj.ID, sourceID, newRowsB); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET reader_last_at = now() - interval '20 minutes' WHERE id=$1`, runningID); err != nil {
		t.Fatal(err)
	}
	anchors3, err := s.buildReaderAnchors(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(anchors3) != 0 {
		t.Fatalf("已出现过的 pair 即使出现新命中也不得再进候选，得到 %d: %+v", len(anchors3), anchors3)
	}
}

// V17：只要一次 SQL 比对把 B 列为 A 的候选（candidate 行刚落库、还没判），
// A 后续整个生命周期都不再把 B 放进候选；即使 B 后来长出新的命中键。
func TestReaderPairCandidateOnce(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	proj, err := m.pg.CreateProject(db.CreateProjectInput{Name: "_reader_once_pair", Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { purgeTestProject(m, proj.ID) })
	if _, err := m.pg.Exec(`UPDATE projects SET observer_enabled=true WHERE id=$1`, proj.ID); err != nil {
		t.Fatal(err)
	}

	aTask, err := m.CreateTaskWithOptions("once-a", "a goal", db.TaskCreateOptions{ProjectID: &proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	bTask, err := m.CreateTaskWithOptions("once-b", "b goal", db.TaskCreateOptions{ProjectID: &proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	aID, bID := mustTaskID(t, aTask.ID), mustTaskID(t, bTask.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, bID); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	seed := func(prefix string, n int) []db.TaskIntel {
		out := make([]db.TaskIntel, 0, n)
		for i := 0; i < n; i++ {
			key := fmt.Sprintf("GET /api/once/%s/%d", prefix, i)
			out = append(out, db.TaskIntel{Kind: db.IntelKindEndpoint, Key: key, Value: key, Source: "finding"})
		}
		return out
	}
	baseA, baseB := seed("v1", 5), seed("v1", 5)
	for _, pair := range []struct {
		id   int64
		rows []db.TaskIntel
	}{{aID, baseA}, {bID, baseB}} {
		if _, err := m.pg.UpsertTaskIntel(ctx, proj.ID, pair.id, pair.rows); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: m}
	anchors, err := s.buildReaderAnchors(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(anchors) != 1 || len(anchors[0].Cands) != 1 || anchors[0].Cands[0].TaskID != bID {
		t.Fatalf("首轮应产生 1 个候选 #%d，得到 %+v", bID, anchors)
	}
	link, err := m.pg.TaskIntelLinkFor(ctx, aID, bID)
	if err != nil || link == nil || link.Decision != "candidate" {
		t.Fatalf("首轮候选应已落 candidate 行，得到 link=%+v err=%v", link, err)
	}
	// 只落过 candidate（未 adopt/dismiss）也必须算「出现过候选」；再叠加新命中。
	if _, err := m.pg.UpsertTaskIntel(ctx, proj.ID, aID,
		[]db.TaskIntel{{Kind: db.IntelKindEndpoint, Key: "POST /api/once/new", Value: "POST /api/once/new", Source: "finding"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.UpsertTaskIntel(ctx, proj.ID, bID,
		[]db.TaskIntel{{Kind: db.IntelKindEndpoint, Key: "POST /api/once/new", Value: "POST /api/once/new", Source: "finding"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET reader_last_at = now() - interval '20 minutes' WHERE id=$1`, aID); err != nil {
		t.Fatal(err)
	}
	anchors2, err := s.buildReaderAnchors(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(anchors2) != 0 {
		t.Fatalf("candidate 行已存在且后续出现新命中时不得再进候选，得到 %d: %+v", len(anchors2), anchors2)
	}
}
