package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestReaderJudgeViewBoundedAndPrioritized(t *testing.T) {
	now := time.Now()
	nodes := make([]readerJudgeNode, 0, 2000)
	big := strings.Repeat("超长正文片段-接口细节-", 320) // ~4200 runes
	// 1) 一个带命中线索的 finding：必须被选入且排在最前。
	nodes = append(nodes, readerJudgeNode{
		ID: 9001, Kind: "finding", State: "confirmed",
		Body: "GET /api/secret/export 越权导出已验证 " + big, UpdatedAt: now,
	})
	// 2) 大量普通 finding/fact/digest/intent，其中混入应被排除的 dismissed。
	for i := 0; i < 1800; i++ {
		kind := []string{"finding", "fact", "intent", "digest", "hint"}[i%5]
		state := "confirmed"
		if kind == "intent" {
			state = "done"
		}
		if kind == "hint" && state == "confirmed" {
			state = "open"
		}
		nodes = append(nodes, readerJudgeNode{
			ID: int64(100 + i), Kind: kind, State: state,
			Body: fmt.Sprintf("节点 %d 摘要 %s", i, big), UpdatedAt: now.Add(-time.Duration(i) * time.Second),
		})
	}
	nodes = append(nodes, readerJudgeNode{ID: 777, Kind: "finding", State: "dismissed", Body: "DISMISSED_SHOULD_NOT_SHOW"})

	edges := make([]readerJudgeEdge, 0, 400)
	for i := 0; i < 400; i++ {
		edges = append(edges, readerJudgeEdge{Src: 9001, Rel: "supports", Dst: int64(100 + i)})
	}
	intelLines := make([]readerJudgeIntel, 0, 120)
	for i := 0; i < 120; i++ {
		intelLines = append(intelLines, readerJudgeIntel{
			Kind: db.IntelKindEndpoint, Key: fmt.Sprintf("GET /api/secret/export/%d", i),
			Detail: "用途 " + strings.Repeat("x", 500),
		})
	}
	shared := []readerLinkHit{
		{Kind: db.IntelKindEndpoint, Key: "get /api/secret/export", MatchKey: "/api/secret/export", Score: 1.0, Match: "exact"},
	}
	in := readerJudgeViewInput{
		TaskID: 90, TaskName: "大图候选任务", TaskStatus: "done",
		Goal:        strings.Repeat("目标很长", 500),
		Description: strings.Repeat("描述很长", 500),
		KindCounts:  map[string]int{"finding": 800, "fact": 700, "intent": 300, "digest": 200},
		TotalNodes:  7616, TotalEdges: 10663,
		IntelCounts: map[string]int{db.IntelKindEndpoint: 15000, db.IntelKindCredential: 100, db.IntelKindAsset: 1400},
		TotalIntels: 16500,
		Nodes:       nodes, Edges: edges, IntelLines: intelLines, SharedHits: shared,
	}
	out := buildReaderJudgeViewText(in)
	rc := utf8.RuneCountInString(out)
	if rc > readerJudgeViewMaxRunes {
		t.Fatalf("有界视图超出预算：%d > %d", rc, readerJudgeViewMaxRunes)
	}
	// 原全图正文是 2000*~4200 ≈ 8.4M runes，视图必须压到 36k 以内。
	if rc < 1000 {
		t.Fatalf("视图过短，疑似渲染失败：%d runes\n%s", rc, out)
	}
	for _, want := range []string{
		"有界证据裁判视图", "不是全量图", "全图统计：节点 7616", "机械比对命中",
		"/api/secret/export", "代表节点", "相关边", "情报明细", "有界视图裁剪统计",
		"finding#9001", "未展示≠不存在",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("视图缺少关键内容 %q:\n%s", want, clipText(out, 1200))
		}
	}
	if strings.Contains(out, "DISMISSED_SHOULD_NOT_SHOW") {
		t.Fatal("dismissed 节点不应进入裁判视图")
	}
	if strings.Contains(out, "节点 777 ") {
		t.Fatal("dismissed finding#777 不应进入裁判视图")
	}
	// 单条节点正文必须被截断到 340 字符左右（不能把 4200 字原样塞进去）。
	if strings.Contains(out, big) {
		t.Fatal("超长节点正文未被裁剪")
	}
	// 边和情报都必须受条数上限约束。
	edgeCount, intelCount := 0, 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "- ") && strings.Contains(line, " -supports-> ") {
			edgeCount++
		}
		if strings.HasPrefix(line, "- endpoint GET /api/secret/export/") {
			intelCount++
		}
	}
	if edgeCount > readerJudgeViewMaxEdges {
		t.Fatalf("边条数超限：%d > %d", edgeCount, readerJudgeViewMaxEdges)
	}
	if intelCount > readerJudgeViewMaxIntel {
		t.Fatalf("情报条数超限：%d > %d", intelCount, readerJudgeViewMaxIntel)
	}
	if edgeCount == 0 || intelCount == 0 {
		t.Fatalf("应展示选中节点间边与情报明细，得到 edge=%d intel=%d", edgeCount, intelCount)
	}
}

func TestSelectReaderJudgeNodesQuotaAndClues(t *testing.T) {
	now := time.Now()
	all := []readerJudgeNode{
		{ID: 1, Kind: "finding", State: "confirmed", Body: "无关结论", UpdatedAt: now},
		{ID: 2, Kind: "finding", State: "confirmed", Body: "命中 /api/admin/users 的已验证越权", UpdatedAt: now.Add(-time.Hour)},
		{ID: 3, Kind: "finding", State: "dismissed", Body: "命中 /api/admin/users 但被否决", UpdatedAt: now},
		{ID: 4, Kind: "goal", State: "open", Body: "目标 /api/admin/users", UpdatedAt: now},
		{ID: 5, Kind: "begin", State: "open", Body: "begin", UpdatedAt: now},
	}
	for i := 0; i < 60; i++ {
		all = append(all, readerJudgeNode{ID: int64(100 + i), Kind: "finding", State: "confirmed", Body: "普通发现", UpdatedAt: now})
	}
	needles := readerJudgeHitNeedles([]readerLinkHit{{
		Kind: db.IntelKindEndpoint, Key: "get /api/admin/users", MatchKey: "/api/admin/users", Score: 1.0,
	}})
	sel := selectReaderJudgeNodes(all, needles, 80)
	if len(sel) == 0 {
		t.Fatal("不应选空")
	}
	if sel[0].Kind != "goal" || sel[0].ID != 4 {
		t.Fatalf("goal 应排在代表节点首位，得到 %+v", sel[0])
	}
	found2, foundDismissed, foundBegin := false, false, false
	findingCount := 0
	for _, n := range sel {
		if n.ID == 2 {
			found2 = true
			if n.Score <= 180 {
				t.Fatalf("命中线索的 finding 应获得加分，得到 score=%d", n.Score)
			}
		}
		if n.ID == 3 {
			foundDismissed = true
		}
		if n.ID == 5 {
			foundBegin = true
		}
		if n.Kind == "finding" {
			findingCount++
		}
	}
	if !found2 {
		t.Fatal("命中线索的 finding#2 应被优先选入")
	}
	if foundDismissed || foundBegin {
		t.Fatalf("dismissed/begin 不应进入裁判视图：dismissed=%v begin=%v", foundDismissed, foundBegin)
	}
	if findingCount > 28 {
		t.Fatalf("finding 配额应 <=28，得到 %d", findingCount)
	}
}

func TestBuildReaderJudgeViewHardBudgetTruncation(t *testing.T) {
	nodes := make([]readerJudgeNode, 0, 90)
	for i := 0; i < 90; i++ {
		nodes = append(nodes, readerJudgeNode{
			ID: int64(i + 1), Kind: "finding", State: "confirmed",
			Body: strings.Repeat("预算压力测试正文", 200), UpdatedAt: time.Now(),
		})
	}
	in := readerJudgeViewInput{
		TaskID: 1, TaskName: "budget", TaskStatus: "running", Goal: strings.Repeat("目标", 2000),
		KindCounts: map[string]int{"finding": 90}, TotalNodes: 90, TotalEdges: 0,
		IntelCounts: map[string]int{}, TotalIntels: 0, Nodes: nodes,
	}
	out := buildReaderJudgeViewText(in)
	if rc := utf8.RuneCountInString(out); rc > readerJudgeViewMaxRunes {
		t.Fatalf("硬预算失效：%d > %d", rc, readerJudgeViewMaxRunes)
	}
	if !strings.Contains(out, "裁剪") {
		t.Fatalf("超预算时应有裁剪标记：%s", clipText(out, 500))
	}
}

// 集成测试（需真实 PG）：在 2000+ 节点、上千边、2100 条情报的图上，裁判视图
// 必须仍然有界、带裁剪统计，并优先选入带 SQL 命中线索的 finding。
func TestReaderTaskGraphTextViewBoundedOnLargeGraph(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	proj, err := m.pg.CreateProject(db.CreateProjectInput{Name: "_judge_view_big", Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { purgeTestProject(m, proj.ID) })
	task, err := m.CreateTaskWithOptions("judge-view-big", "goal", db.TaskCreateOptions{ProjectID: &proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	ctx := context.Background()
	var expID int64
	if err := m.pg.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	hitBody := "GET /api/judge-view-hit 越权导出已验证。"
	var hitID int64
	if err := m.pg.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, origin)
VALUES ($1, 'finding', jsonb_build_object('summary', $2::text), 'confirmed', 'test')
RETURNING id`, expID, hitBody).Scan(&hitID); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("大图节点正文-接口与验证细节-", 180)
	if _, err := m.pg.ExecContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, origin)
SELECT $1,
       CASE WHEN g % 4 = 0 THEN 'fact' WHEN g % 4 = 1 THEN 'intent' WHEN g % 4 = 2 THEN 'digest' ELSE 'finding' END,
       jsonb_build_object('summary', $2::text || g::text),
       CASE WHEN g % 4 = 1 THEN 'running' WHEN g % 4 = 2 THEN 'active' ELSE 'confirmed' END,
       'test'
FROM generate_series(1, 2000) g`, expID, big); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
SELECT $1, $2, id, 'proves' FROM exploration_nodes
WHERE exploration_id=$1 AND id<>$2 ORDER BY id LIMIT 300`, expID, hitID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.ExecContext(ctx, `
INSERT INTO task_intel(project_id, task_id, kind, key, match_key, value, detail, source)
SELECT $1, $2, 'endpoint', 'get /api/judge-view-hit/' || g, '/api/judge-view-hit/' || g,
       'GET /api/judge-view-hit/' || g, jsonb_build_object('purpose', '大图情证明细'), 'fact'
FROM generate_series(1, 2000) g`, proj.ID, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.ExecContext(ctx, `
INSERT INTO task_intel(project_id, task_id, kind, key, match_key, value, detail, source)
SELECT $1, $2, 'asset', '10.9.' || (g/256)::text || '.' || (g%256)::text, '',
       '10.9.' || (g/256)::text || '.' || (g%256)::text, '{}'::jsonb, 'fact'
FROM generate_series(1, 100) g`, proj.ID, taskID); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	shared := []readerLinkHit{{
		Kind: db.IntelKindEndpoint, Key: "get /api/judge-view-hit", MatchKey: "/api/judge-view-hit",
		Score: 1.0, Match: "exact",
	}}
	out := s.readerTaskGraphText(ctx, taskID, shared)
	if out == "" {
		t.Fatal("裁判视图不应为空")
	}
	rc := utf8.RuneCountInString(out)
	if rc > readerJudgeViewMaxRunes {
		t.Fatalf("真实大图裁判视图超预算：%d > %d", rc, readerJudgeViewMaxRunes)
	}
	for _, want := range []string{
		"全图统计：节点 2002（finding 501、fact 501、intent 500、digest 500）",
		"边 300", "情报 2100", "机械比对命中", "/api/judge-view-hit",
		"finding#" + fmt.Sprint(hitID), "有界视图裁剪统计",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("真实大图视图缺少 %q:\n%s", want, clipText(out, 1500))
		}
	}
	if strings.Contains(out, big) {
		t.Fatal("大图节点正文未限长")
	}
}
