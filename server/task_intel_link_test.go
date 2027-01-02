package server

// V7-LINK 测试：surface 抽键纯函数 + 临时 PG 上的「申请候选 → 采纳/舍弃 →
// 阅读者标候选」全链路。
//
// 库集成部分照仓库 testDSN 范式：没有 database 配置/连不上 PG 时 skip；有库时
// 用带纳秒后缀的域名/项目名隔离数据。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestIntelSurfaceKeys 守 surface → (kind,key) 的抽取规则（≥6 例）：
// URL、裸路径、host:port、产品+版本、混合文本、空输入。
func TestIntelSurfaceKeys(t *testing.T) {
	cases := []struct {
		name    string
		surface string
		want    []db.IntelKeyRef
	}{
		{
			name:    "绝对 URL → endpoint + asset（数字段折叠/query 只留参数名）",
			surface: "https://app.example.com:8443/api/users/123/profile?uid=7&x=1",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindEndpoint, Key: "get /api/users/{id}/profile?uid&x"},
				{Kind: db.IntelKindAsset, Key: "app.example.com:8443"},
			},
		},
		{
			name:    "带方法的裸路径",
			surface: "GET /api/user/1/detail HTTP/1.1",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindEndpoint, Key: "get /api/user/{id}/detail"},
			},
		},
		{
			name:    "无方法的裸路径（多个）",
			surface: "重点看 /api/v1/login 和 /admin/index.php",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindEndpoint, Key: "get /api/v1/login"},
				{Kind: db.IntelKindEndpoint, Key: "get /admin/index.php"},
			},
		},
		{
			name:    "host:port → asset",
			surface: "10.0.0.8:8080 与 demo.example.com:443",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindAsset, Key: "10.0.0.8:8080"},
				{Kind: db.IntelKindAsset, Key: "demo.example.com:443"},
			},
		},
		{
			name:    "产品+版本 → component（截 major.minor）",
			surface: "nginx 1.18.0 / PHP:7.4.33 / Canal/1.1.5",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindComponent, Key: "nginx@1.18"},
				{Kind: db.IntelKindComponent, Key: "php@7.4"},
				{Kind: db.IntelKindComponent, Key: "canal@1.1"},
			},
		},
		{
			name:    "混合文本：方法+路径 / host:port / 组件",
			surface: "POST /api/order/create 打到 pay.example.com:9443，组件 spring boot 2.7",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindEndpoint, Key: "post /api/order/create"},
				{Kind: db.IntelKindAsset, Key: "pay.example.com:9443"},
				{Kind: db.IntelKindComponent, Key: "spring@2.7"},
			},
		},
		{
			name:    "同一 URL 重复出现只留一份",
			surface: "http://dup.example.com/api/x 和 http://dup.example.com/api/x",
			want: []db.IntelKeyRef{
				{Kind: db.IntelKindEndpoint, Key: "get /api/x"},
				{Kind: db.IntelKindAsset, Key: "dup.example.com:80"},
			},
		},
		{
			name:    "无面可抽",
			surface: "把后台打穿，拿最高权限",
			want:    nil,
		},
	}
	for _, c := range cases {
		got := intelSurfaceKeys(c.surface)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %+v want %+v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: [%d] got %+v want %+v（all %+v）", c.name, i, got[i], c.want[i], got)
			}
		}
	}
}

// intelLinkProject 造一个项目并注册清理（同项目的任务才能 scope=project 命中）。
func intelLinkProject(t *testing.T, pg *db.DB, name string, readerOn bool) int64 {
	t.Helper()
	n := time.Now().UnixNano()
	// ReaderVisible 恒开：这组用例测的是「视角开关」（observer_enabled /
	// reader_enabled），不是可视性；可视性单独由 TestProjectReaderVisibleCascade
	// 与 TestReaderLinkFlow 的 cross 段覆盖。否则 read_task_intel 的任务级过滤
	// 会把它们一起挡掉，测不到原本要测的东西。
	p, err := pg.CreateProject(db.CreateProjectInput{
		Name: fmt.Sprintf("%s-%d", name, n%1000000), ObserverEnabled: true, ReaderEnabled: readerOn,
		ReaderVisible: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pid := p.ID
	t.Cleanup(func() { pg.Exec(`DELETE FROM projects WHERE id=$1`, pid) }) //nolint:errcheck // task_intel/_links 级联删
	return pid
}

// intelLinkTask 在指定项目下造一个任务并注册清理。
func intelLinkTask(t *testing.T, s *Server, pg *db.DB, pid int64, name string) (*Task, int64) {
	t.Helper()
	task, err := s.m.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{ProjectID: &pid})
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	if err := pg.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, task.ExpID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)            //nolint:errcheck
		pg.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExpID) //nolint:errcheck
	})
	return task, taskID
}

// floatOf 安全取 JSON 数字（缺失/类型不符返回 0）。
func floatOf(v any) float64 {
	f, _ := v.(float64)
	return f
}

func callToolJSON(t *testing.T, toolName string, call func(context.Context, json.RawMessage) (string, bool), ctx context.Context, in map[string]any, out any) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := call(ctx, raw)
	if isErr {
		t.Fatalf("%s 返回错误: %s", toolName, text)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			t.Fatalf("%s 返回体不是预期 JSON: %v（原文 %s）", toolName, err, text)
		}
	}
}

// TestTaskIntelToolsWired 守历史 P0：工具绑定进库还不够，必须真的进 hostTools()
// 装配，否则运行时不出现。V9-READER 起五件全部只归 reader，planner 一件不持有。
func TestTaskIntelToolsWired(t *testing.T) {
	s, _ := newInsightTestPG(t)
	tools, _ := s.hostTools()
	got := names(tools)
	for _, k := range []string{
		"request_reader_links", "adopt_related_task", "dismiss_related_task",
		"read_task_intel", "link_tasks",
	} {
		if got[k] == nil {
			t.Errorf("hostTools 缺少 %s（绑定未装配）", k)
		}
	}
	if n := len(s.taskIntelReaderTools()); n != 6 {
		t.Errorf("reader 勾连工具应为 5 件，got %d", n)
	}
	// seed 绑定：工具行必须存在且只绑 reader（planner 不再持有任何一件）。
	s.seedProjectTools()
	for _, name := range []string{
		"request_reader_links", "adopt_related_task", "dismiss_related_task",
		"read_task_intel", "link_tasks",
	} {
		row, err := s.m.pg.GetTool(name)
		if err != nil || row == nil {
			t.Errorf("工具 %s 未入库: err=%v", name, err)
			continue
		}
		if !contains(row.Agents, "reader") {
			t.Errorf("工具 %s 应绑定 reader，got %v", name, row.Agents)
		}
		if contains(row.Agents, "planner") {
			t.Errorf("工具 %s 不应再绑定 planner，got %v", name, row.Agents)
		}
	}
}

// TestTaskIntelToolOwnershipMigration 守存量库迁移：V7 曾把三件绑给 planner，
// 新 seed 必须能把旧绑定改掉（不能只首插）。
func TestTaskIntelToolOwnershipMigration(t *testing.T) {
	s, pg := newInsightTestPG(t)
	// 先造「存量库」：三件工具以 planner 绑定入库。
	for _, name := range []string{"request_reader_links", "adopt_related_task", "dismiss_related_task"} {
		agents, _ := json.Marshal([]string{"planner"})
		schema, _ := json.Marshal(map[string]any{"type": "object"})
		if err := pg.SeedTool(name, "旧描述", schema, agents); err != nil {
			t.Fatal(err)
		}
		if err := pg.SetSystemToolAgents(name, agents); err != nil { // 覆盖可能存在的旧行
			t.Fatal(err)
		}
	}
	// 跑 seed：归属必须迁到 reader。
	s.seedProjectTools()
	for _, name := range []string{"request_reader_links", "adopt_related_task", "dismiss_related_task"} {
		row, err := pg.GetTool(name)
		if err != nil || row == nil {
			t.Fatalf("工具 %s 未入库: err=%v", name, err)
		}
		if len(row.Agents) != 1 || row.Agents[0] != "reader" {
			t.Errorf("存量库迁移后 %s 应只绑 reader，got %v", name, row.Agents)
		}
	}
}

// TestReaderLinkFlow 覆盖工具逻辑（临时 PG）：
//   - A 有 2 endpoint + 1 credential，B 的 surface 命中 1 条 → 返回 A 且命中
//     明细正确、finding/意图计数正确；
//   - 从 A 自己申请则 A 被排除；
//   - scope=cross 且对方项目未开 reader_enabled → 不返回；开启后才返回；
//   - adopt 写 adopted + hint，重复 adopt 幂等；dismiss 写 dismissed 无 hint；
//   - reader 的 link_tasks 不覆盖已 adopted 的行。
func TestReaderLinkFlow(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()

	pid := intelLinkProject(t, pg, "link-p", true)
	taskA, idA := intelLinkTask(t, s, pg, pid, "link-a")
	taskB, idB := intelLinkTask(t, s, pg, pid, "link-b")
	pidC := intelLinkProject(t, pg, "link-c-p", false) // 跨项目开关关；任务可视性下面单独翻
	_, idC := intelLinkTask(t, s, pg, pidC, "link-c")
	// 这一段的被测对象是【任务级可视性】，先显式关掉（helper 建的项目默认可视）。
	if _, err := pg.Exec(`UPDATE tasks SET reader_visible=false WHERE id=$1`, idC); err != nil {
		t.Fatal(err)
	}

	epKey := "get /api/user/{id}"
	rowsA := []db.TaskIntel{
		{Kind: db.IntelKindEndpoint, Key: epKey, Value: "https://a.example.com/api/user/9", Source: "finding"},
		{Kind: db.IntelKindEndpoint, Key: "post /api/login", Value: "https://a.example.com/api/login", Source: "finding"},
		{Kind: db.IntelKindCredential, Key: "password|admin|a.example.com:443", Value: "password for admin@a.example.com:443", Source: "fact"},
		// V9-SCOPE：被勾连任务的资产（带端口，落库时归一成 host）。
		{Kind: db.IntelKindAsset, Key: "10.0.0.9:8080", Value: "10.0.0.9:8080", Source: "asset"},
	}
	if _, err := pg.UpsertTaskIntel(ctx, pid, idA, rowsA); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.UpsertTaskIntel(ctx, pidC, idC, []db.TaskIntel{
		{Kind: db.IntelKindEndpoint, Key: epKey, Value: "https://c.example.com/api/user/1", Source: "finding"},
		{Kind: db.IntelKindAsset, Key: "10.0.0.10:80", Value: "10.0.0.10:80", Source: "asset"},
	}); err != nil {
		t.Fatal(err)
	}
	// A 的价值计数：1 finding + 1 意图。
	var assetID int64
	if err := pg.QueryRow(`INSERT INTO assets(type, domain) VALUES ('root_domain','a.example.com') RETURNING id`).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) }) //nolint:errcheck
	if _, err := pg.AddFinding(idA, 0, "rce", "x", "high", "s", "e", "w", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	if _, err := taskA.Store.AddIntent(map[string]any{"summary": "打 A"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	// ---------- request_reader_links ----------
	req := s.toolRequestReaderLinks()
	call := func(c context.Context, raw json.RawMessage) (string, bool) {
		r, err := req.Call(c, raw, nil)
		if err != nil {
			t.Fatalf("tool call: %v", err)
		}
		return r.Flatten(), r.IsError
	}
	// V9-READER：阅读者按项目视野找候选，显式传 project_id + 排除发起方任务。
	var out struct {
		Candidates []readerLinkCandidate `json:"candidates"`
		Note       string                `json:"note"`
	}
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "GET /api/user/123", "project_id": pid, "exclude_task_id": idB,
	}, &out)

	if len(out.Candidates) != 1 || out.Candidates[0].TaskID != idA {
		t.Fatalf("候选应只有任务 A(%d)，got %+v", idA, out.Candidates)
	}
	cand := out.Candidates[0]
	if cand.HitCount != 1 || len(cand.Hits) != 1 || cand.Hits[0].Kind != db.IntelKindEndpoint || cand.Hits[0].Key != epKey {
		t.Errorf("命中明细不对: %+v", cand.Hits)
	}
	if cand.FindingCount != 1 || cand.IntentCount != 1 {
		t.Errorf("价值计数应为 finding=1/intent=1，got %d/%d", cand.FindingCount, cand.IntentCount)
	}
	if !strings.Contains(out.Note, "以下为候选") || !strings.Contains(out.Note, "adopt") || !strings.Contains(out.Note, "dismiss") {
		t.Errorf("返回必须带「候选须下钻」提示: %q", out.Note)
	}

	// 排除 A 自己：A 必须被排除。
	out.Candidates = nil
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "GET /api/user/123", "project_id": pid, "exclude_task_id": idA,
	}, &out)
	for _, c := range out.Candidates {
		if c.TaskID == idA {
			t.Fatalf("发起方任务 A 不应作为自己的候选: %+v", out.Candidates)
		}
	}

	// scope=cross：C 的任务不可视（reader_visible=false）→ 不返回；开启后才返回。
	// V16-VIS：闸门是【任务级】reader_visible，不是项目级 reader_enabled——项目
	// 开关只决定「我要不要去读别人」，「别人能不能读我」由可视性单独控制。
	out.Candidates = nil
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "GET /api/user/123", "project_id": pid, "exclude_task_id": idB, "scope": "cross",
	}, &out)
	if len(out.Candidates) != 0 {
		t.Fatalf("C 的任务不可视，cross 不应返回任何候选，got %+v", out.Candidates)
	}
	// 即便把项目的跨项目开关打开，也不该让任务可见（入向/出向互不替代）。
	if _, err := pg.Exec(`UPDATE projects SET reader_enabled=true WHERE id=$1`, pidC); err != nil {
		t.Fatal(err)
	}
	out.Candidates = nil
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "GET /api/user/123", "project_id": pid, "exclude_task_id": idB, "scope": "cross",
	}, &out)
	if len(out.Candidates) != 0 {
		t.Fatalf("项目 reader_enabled=true 但任务 reader_visible=false，cross 仍不应返回，got %+v", out.Candidates)
	}
	if _, err := pg.Exec(`UPDATE tasks SET reader_visible=true WHERE id=$1`, idC); err != nil {
		t.Fatal(err)
	}
	out.Candidates = nil
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "GET /api/user/123", "project_id": pid, "exclude_task_id": idB, "scope": "cross",
	}, &out)
	if len(out.Candidates) != 1 || out.Candidates[0].TaskID != idC {
		t.Fatalf("C 的任务开启 reader_visible 后应被 cross 命中，got %+v", out.Candidates)
	}

	// ---------- adopt（阅读者判定相关，暴露给发起方 B 的规划者） ----------
	if _, err := taskA.Store.AddNode(db.KindFact, map[string]any{
		"summary": "A 任务已验证 /api/user/{id} 存在越权",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	var hintGraphEvents int
	ix := newProjectIndexer(pg)
	ix.Start(ctx)
	t.Cleanup(ix.Stop)
	prevHook := taskB.Store.OnGraphChange
	taskB.Store.OnGraphChange = func(ev db.GraphChange) {
		if ev.Kind == db.KindHint {
			hintGraphEvents++
			ix.Enqueue(idB, ev) // 走生产同款投影/事件落库路径
		}
	}
	defer func() { taskB.Store.OnGraphChange = prevHook }()

	adopt := s.toolAdoptRelatedTask()
	adoptCall := func(c context.Context, in map[string]any) string {
		raw, _ := json.Marshal(in)
		r, err := adopt.Call(c, raw, nil)
		if err != nil {
			t.Fatalf("adopt: %v", err)
		}
		if r.IsError {
			t.Fatalf("adopt 返回错误: %s", r.Flatten())
		}
		return r.Flatten()
	}
	adoptCall(ctx, map[string]any{
		"task_id": idB, "related_task_id": idA, "reason": "两边都命中 /api/user/{id}，A 已验证越权",
		"relevance_score": 88,
		"chains": []map[string]any{{
			"entry": epKey, "steps": []string{"A 已验证越权"}, "outcome": "越权读取",
			"verified": true, "node_ids": []int64{},
		}},
		"matched": []map[string]any{{"kind": db.IntelKindEndpoint, "key": epKey, "value": "https://a.example.com/api/user/9"}},
	})
	var decision, reason, matched, decidedBy string
	if err := pg.QueryRow(`SELECT decision, reason, matched::text, decided_by FROM task_intel_links WHERE task_id=$1 AND related_task_id=$2`, idB, idA).
		Scan(&decision, &reason, &matched, &decidedBy); err != nil {
		t.Fatal(err)
	}
	if decision != "adopted" || decidedBy != "reader" || !strings.Contains(reason, "/api/user/{id}") || !strings.Contains(matched, epKey) {
		t.Errorf("adopt 落库不对: decision=%q decided_by=%q reason=%q matched=%s", decision, decidedBy, reason, matched)
	}
	hintCount := func() int {
		var n int
		if err := pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint'`, taskB.ExpID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := hintCount(); n != 1 {
		t.Fatalf("adopt 应写 1 条 hint，got %d", n)
	}
	var payloadRaw []byte
	if err := pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' ORDER BY id DESC LIMIT 1`, taskB.ExpID).Scan(&payloadRaw); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		t.Fatal(err)
	}
	hintText, _ := payload["text"].(string)
	if !strings.Contains(hintText, fmt.Sprintf("#%d", idA)) || !strings.Contains(hintText, epKey) || !strings.Contains(hintText, "下钻") {
		t.Errorf("hint 正文缺少来源任务/重合接口/下钻入口: %q", hintText)
	}
	if got := int64(floatOf(payload["source_task_id"])); got != idA {
		t.Errorf("hint payload.source_task_id=%d want %d", got, idA)
	}
	if got, _ := payload["source_task_name"].(string); strings.TrimSpace(got) == "" {
		t.Errorf("hint payload.source_task_name 不应为空: %+v", payload)
	}
	if got := int64(floatOf(payload["source_project_id"])); got != pid {
		t.Errorf("hint payload.source_project_id=%d want %d", got, pid)
	}
	if got := int64(floatOf(payload["relevance_score"])); got != 88 {
		t.Errorf("hint payload.relevance_score=%d want 88", got)
	}
	// V15 起 overlap_endpoints 存的是「还原大小写的 method + 原始路径」
	// （见 TestOverlapEndpointsRestoresCase），不是归一化 key，这里按尾段断言。
	overlap, _ := payload["overlap_endpoints"].([]any)
	if len(overlap) == 0 || !strings.Contains(strings.ToLower(fmt.Sprint(overlap)), "/api/user/9") {
		t.Errorf("hint payload.overlap_endpoints 应含接口路径 /api/user/9: %+v", overlap)
	}
	// V9-SCOPE：hint 必须自我声明只是经验参考；具体外部地址不进正文（由执行层硬拦）。
	if ref, _ := payload["reference_only"].(bool); !ref {
		t.Errorf("hint payload 必须 reference_only=true: %+v", payload)
	}
	if n := int64(floatOf(payload["foreign_host_count"])); n < 1 {
		t.Errorf("hint payload.foreign_host_count 应 >0: %+v", payload)
	}
	if strings.Contains(hintText, "10.0.0.9") {
		t.Errorf("hint 正文不应列出外部资产地址: %q", hintText)
	}
	// 落库：幂等一行，host 已归一去端口。
	var foreignSource int64
	var foreignCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM task_foreign_assets WHERE task_id=$1`, idB).Scan(&foreignCount); err != nil {
		t.Fatal(err)
	}
	if foreignCount != 1 {
		t.Fatalf("adopt 应写 1 条外部资产，got %d", foreignCount)
	}
	var host string
	if err := pg.QueryRow(`SELECT host, source_task_id FROM task_foreign_assets WHERE task_id=$1`, idB).
		Scan(&host, &foreignSource); err != nil {
		t.Fatal(err)
	}
	if host != "10.0.0.9" || foreignSource != idA {
		t.Fatalf("外部资产应为 host=10.0.0.9 source=%d，got host=%s source=%d", idA, host, foreignSource)
	}
	// 采纳必须落一条图变更事件（project_graph_events）——这是投影/审计/阅读者
	// 水位的真实来源。注意：hint 走 s.m.pg.Exploration(expID)（每次新建 store），
	// 不会触发任务对象上的 OnGraphChange，所以这里断言的是事件表而非钩子计数。
	// 生产链是 OnGraphChange → ProjectIndexer → project_graph_events；等异步
	// 消费者落库，确认事件真的新增（reader 触发器/审计都靠它）。
	var graphEvents int
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := pg.QueryRow(`SELECT COUNT(*) FROM project_graph_events WHERE task_id=$1 AND kind='hint'`, idB).Scan(&graphEvents); err != nil {
			t.Fatal(err)
		}
		if graphEvents > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if graphEvents == 0 {
		t.Error("project_graph_events 应有 hint 事件（规划者由图变更唤醒）")
	}
	taskB.trigMu.Lock()
	var hintTriggers int
	for _, ev := range taskB.pendingTriggers {
		if ev.Kind == "hint" {
			hintTriggers++
		}
	}
	taskB.trigMu.Unlock()
	if hintTriggers == 0 {
		t.Error("adopt 后发起方任务应有 hint 触发事件（NotifyHint 唤醒规划者）")
	}

	// 重复 adopt 幂等：hint 不重复写。
	adoptCall(ctx, map[string]any{
		"task_id": idB, "related_task_id": idA, "reason": "同一用户接口（复核）", "relevance_score": 88,
		"chains": []map[string]any{{"entry": epKey, "steps": []string{"复核"}, "outcome": "越权读取", "verified": true, "node_ids": []int64{}}},
	})
	if n := hintCount(); n != 1 {
		t.Errorf("重复 adopt 不应重复写 hint，got %d", n)
	}
	if n, _ := pg.CountTaskForeignAssets(ctx, idB); n != 1 {
		t.Errorf("重复 adopt 不应重复写外部资产，got %d", n)
	}

	// ---------- dismiss（只留 links，无 hint、无事件、无唤醒） ----------
	eventsBefore := hintGraphEvents
	hintsBefore := hintCount()
	var pgEventsBefore int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM project_graph_events WHERE task_id=$1 AND kind='hint'`, idB).Scan(&pgEventsBefore); err != nil {
		t.Fatal(err)
	}
	dismiss := s.toolDismissRelatedTask()
	rawDismiss, _ := json.Marshal(map[string]any{"task_id": idB, "related_task_id": idC, "reason": "不同资产，读完两边无复用点"})
	rd, err := dismiss.Call(ctx, rawDismiss, nil)
	if err != nil || rd.IsError {
		t.Fatalf("dismiss: err=%v res=%+v", err, rd)
	}
	if err := pg.QueryRow(`SELECT decision, decided_by FROM task_intel_links WHERE task_id=$1 AND related_task_id=$2`, idB, idC).
		Scan(&decision, &decidedBy); err != nil {
		t.Fatal(err)
	}
	if decision != "dismissed" || decidedBy != "reader" {
		t.Errorf("dismiss 决策应为 dismissed/reader，got %q/%q", decision, decidedBy)
	}
	// V9-SCOPE：dismiss 不写外部资产（C 有资产情报，也不得进负向清单）。
	if n, _ := pg.CountTaskForeignAssets(ctx, idB); n != 1 {
		t.Errorf("dismiss 不应写外部资产，task_foreign_assets=%d", n)
	}
	if n := hintCount(); n != hintsBefore {
		t.Errorf("dismiss 不应写 hint，hint 数=%d (before %d)", n, hintsBefore)
	}
	if hintGraphEvents != eventsBefore {
		t.Errorf("dismiss 不应触发图变更，events=%d (before %d)", hintGraphEvents, eventsBefore)
	}
	// 留一点时间让可能的异步投影落库，再确认事件数没涨。
	time.Sleep(100 * time.Millisecond)
	var pgEventsAfter int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM project_graph_events WHERE task_id=$1 AND kind='hint'`, idB).Scan(&pgEventsAfter); err != nil {
		t.Fatal(err)
	}
	if pgEventsAfter != pgEventsBefore {
		t.Errorf("dismiss 不应新增 project_graph_events，got %d (before %d)", pgEventsAfter, pgEventsBefore)
	}
	taskB.trigMu.Lock()
	hintTriggersAfterDismiss := 0
	for _, ev := range taskB.pendingTriggers {
		if ev.Kind == "hint" {
			hintTriggersAfterDismiss++
		}
	}
	taskB.trigMu.Unlock()
	if hintTriggersAfterDismiss != hintTriggers {
		t.Errorf("dismiss 不应唤醒规划者，hint 触发数=%d (before %d)", hintTriggersAfterDismiss, hintTriggers)
	}

	// ---------- reader link_tasks 不覆盖 adopted ----------
	link := s.toolLinkTasks()
	rawLink, _ := json.Marshal(map[string]any{
		"task_id": idB, "related_task_id": idA, "reason": "阅读者候选",
	})
	rl, err := link.Call(ctx, rawLink, nil)
	if err != nil || rl.IsError {
		t.Fatalf("link_tasks: err=%v res=%+v", err, rl)
	}
	if err := pg.QueryRow(`SELECT decision FROM task_intel_links WHERE task_id=$1 AND related_task_id=$2`, idB, idA).Scan(&decision); err != nil {
		t.Fatal(err)
	}
	if decision != "adopted" {
		t.Errorf("link_tasks 不得覆盖 adopted，got %q（返回 %s）", decision, rl.Flatten())
	}
	if !strings.Contains(rl.Flatten(), "未覆盖") {
		t.Errorf("被保护时应如实回报: %s", rl.Flatten())
	}
}

// TestReaderLinkMatchKeyHitPG 复现实网缺陷（任务 #51 → 0 候选）：precise key
// 三个维度全不同（GET vs POST / 带 query vs 不带 / mariadb 10.1 vs 10.3），
// 但按 match_key 必须命中。
//
//	预置 A: endpoint|get /vulnerabilities/sqli/?id + component|mariadb@10.1
//	surface: POST /vulnerabilities/sqli/ SQL 注入 MariaDB 10.3
//	→ A 必须返回，hits 里 endpoint(match_key=/vulnerabilities/sqli/)、
//	  component(match_key=mariadb) 各一条。
//
// 负例：POST /vulnerabilities/upload/ + nginx 1.18 不得返回 A。
func TestReaderLinkMatchKeyHitPG(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()
	pid := intelLinkProject(t, pg, "matchkey-p", true)
	_, idA := intelLinkTask(t, s, pg, pid, "matchkey-a")
	_, idB := intelLinkTask(t, s, pg, pid, "matchkey-b")

	if _, err := pg.UpsertTaskIntel(ctx, pid, idA, []db.TaskIntel{
		{Kind: db.IntelKindEndpoint, Key: "get /vulnerabilities/sqli/?id", Value: "http://dvwa/vulnerabilities/sqli/?id=1", Source: "finding"},
		{Kind: db.IntelKindComponent, Key: "mariadb@10.1", Value: "mariadb 10.1", Source: "asset"},
	}); err != nil {
		t.Fatal(err)
	}

	req := s.toolRequestReaderLinks()
	call := func(c context.Context, raw json.RawMessage) (string, bool) {
		r, err := req.Call(c, raw, nil)
		if err != nil {
			t.Fatalf("tool call: %v", err)
		}
		return r.Flatten(), r.IsError
	}
	var out struct {
		Candidates []readerLinkCandidate `json:"candidates"`
		Keys       []db.IntelKeyRef      `json:"keys"`
		Debug      struct {
			SurfaceKeys      []readerLinkSurfaceKey `json:"surface_keys"`
			QueriedProjectID int64                  `json:"queried_project_id"`
			Scope            string                 `json:"scope"`
		} `json:"debug"`
	}
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "POST /vulnerabilities/sqli/ SQL 注入 MariaDB 10.3", "project_id": pid, "exclude_task_id": idB,
	}, &out)

	// 命中明细用【探针门槛 1 分】直查：本例证据只有 1 条相近接口 + 1 条组件
	// （机械分远低于锚点的 55 / 手动入口的 12），这里要验的是 match_key 归一化
	// 能命中，不是门槛是否该放行。
	q, err := s.queryReaderLinks(ctx, pid, idB, out.Keys, false, 5, 1)
	if err != nil {
		t.Fatalf("queryReaderLinks: %v", err)
	}
	if len(q.Cands) != 1 || q.Cands[0].TaskID != idA {
		t.Fatalf("方法/query/版本都不同也必须命中原任务 A(%d)，got %+v", idA, q.Cands)
	}
	hits := map[string]readerLinkHit{}
	for _, h := range q.Cands[0].Hits {
		hits[h.Kind] = h
	}
	ep, ok := hits[db.IntelKindEndpoint]
	if !ok || ep.Key != "get /vulnerabilities/sqli/?id" || ep.MatchKey != "/vulnerabilities/sqli/" {
		t.Errorf("endpoint 命中不对: %+v", hits)
	}
	comp, ok := hits[db.IntelKindComponent]
	if !ok || comp.Key != "mariadb@10.1" || comp.MatchKey != "mariadb" {
		t.Errorf("component 命中不对: %+v", hits)
	}
	if out.Debug.QueriedProjectID != pid || out.Debug.Scope != "project" || len(out.Debug.SurfaceKeys) == 0 {
		t.Errorf("debug 面不完整: %+v", out.Debug)
	}
	var sawEPQuery bool
	for _, sk := range out.Debug.SurfaceKeys {
		if sk.Kind == db.IntelKindEndpoint && sk.MatchKey == "/vulnerabilities/sqli/" {
			sawEPQuery = true
		}
	}
	if !sawEPQuery {
		t.Errorf("debug.surface_keys 应含 endpoint 的匹配键 /vulnerabilities/sqli/: %+v", out.Debug.SurfaceKeys)
	}

	// 负例：不同接口 + 不同组件 → 不得把 A 连进来。
	out.Candidates = nil
	callToolJSON(t, "request_reader_links", call, ctx, map[string]any{
		"surface": "POST /vulnerabilities/upload/ nginx 1.18", "project_id": pid, "exclude_task_id": idB,
	}, &out)
	for _, c := range out.Candidates {
		if c.TaskID == idA {
			t.Fatalf("不同接口/组件不应命中 A: %+v", out.Candidates)
		}
	}
}

// TestReadTaskIntelTool 守 read_task_intel：按项目增量读、按 kind 分组、
// 返回 next_since_id（下一轮水位）。
func TestReadTaskIntelTool(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()
	pid := intelLinkProject(t, pg, "intel-read-p", true)
	_, idA := intelLinkTask(t, s, pg, pid, "intel-read")

	if _, err := pg.UpsertTaskIntel(ctx, pid, idA, []db.TaskIntel{
		{Kind: db.IntelKindEndpoint, Key: "get /api/a", Value: "https://a/api/a", Source: "finding"},
		{Kind: db.IntelKindEndpoint, Key: "get /api/b", Value: "https://a/api/b", Source: "finding"},
		{Kind: db.IntelKindCredential, Key: "password|admin|a:443", Value: "password for admin@a:443", Source: "fact"},
	}); err != nil {
		t.Fatal(err)
	}

	tool := s.toolReadTaskIntel()
	raw, _ := json.Marshal(map[string]any{"project_id": pid, "since_id": 0})
	res, err := tool.Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("read_task_intel: err=%v res=%+v", err, res)
	}
	var out struct {
		NextSinceID int64 `json:"next_since_rev"` // V11 起水位是 rev（旧字段名保留兼容）
		Projects    []struct {
			ProjectID int64               `json:"project_id"`
			Total     int                 `json:"total"`
			Groups    []intelSummaryGroup `json:"groups"`
		} `json:"projects"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("返回体不是 JSON: %v（%s）", err, res.Flatten())
	}
	if out.NextSinceID <= 0 {
		t.Errorf("next_since_id 应前进，got %d", out.NextSinceID)
	}
	if len(out.Projects) != 1 || out.Projects[0].Total != 3 {
		t.Fatalf("应读到 1 个项目 3 条情报，got %+v", out.Projects)
	}
	counts := map[string]int{}
	for _, g := range out.Projects[0].Groups {
		counts[g.Kind] = g.Count
	}
	if counts[db.IntelKindEndpoint] != 2 || counts[db.IntelKindCredential] != 1 {
		t.Errorf("分组计数不对: %+v", counts)
	}
	// 水位之后无新增 → 0 条。
	raw, _ = json.Marshal(map[string]any{"project_id": pid, "since_id": out.NextSinceID})
	res, err = tool.Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("read_task_intel(增量): err=%v res=%+v", err, res)
	}
	var out2 struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out2); err != nil {
		t.Fatal(err)
	}
	if out2.Total != 0 {
		t.Errorf("水位之后应为 0 条，got %d", out2.Total)
	}
}

// TestReaderLinkScopeSwitches 守「同一类、两个视角、各自开关」（V6-DUAL）：
//   - 跨任务（scope=project）受本项目 observer_enabled 控制，关了就 0 候选并说明原因；
//   - 跨项目（scope=cross）受目标项目 reader_enabled 控制（既有用例已覆盖）；
//   - reader 的 read_task_intel 显式指定项目时，两把开关都关才 skipped。
func TestReaderLinkScopeSwitches(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()

	pid := intelLinkProject(t, pg, "scope-p", false) // observer=true, reader=false
	_, idA := intelLinkTask(t, s, pg, pid, "scope-a")
	_, idB := intelLinkTask(t, s, pg, pid, "scope-b")

	if _, err := pg.UpsertTaskIntel(ctx, pid, idA, []db.TaskIntel{
		{Kind: db.IntelKindEndpoint, Key: "post /vulnerabilities/sqli/", Value: "http://t/vulnerabilities/sqli/", Source: "finding"},
	}); err != nil {
		t.Fatal(err)
	}

	link := s.toolRequestReaderLinks()
	callLink := func(c context.Context, raw json.RawMessage) (string, bool) {
		r, err := link.Call(c, raw, nil)
		if err != nil {
			t.Fatalf("tool call: %v", err)
		}
		return r.Flatten(), r.IsError
	}
	type linkOut struct {
		Candidates []readerLinkCandidate `json:"candidates"`
		Note       string                `json:"note"`
	}

	// 1) observer 开 → 跨任务视角可用。
	var out linkOut
	callToolJSON(t, "request_reader_links", callLink, ctx, map[string]any{
		"surface": "POST /vulnerabilities/sqli/", "project_id": pid, "exclude_task_id": idB,
	}, &out)
	if len(out.Candidates) != 1 || out.Candidates[0].TaskID != idA {
		t.Fatalf("observer_enabled=true 时应命中任务 A，got %+v", out.Candidates)
	}

	// 2) 关掉 observer_enabled → 跨任务候选必须消失，且说明是开关原因。
	if _, err := pg.Exec(`UPDATE projects SET observer_enabled=false WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}
	out.Candidates = nil
	out.Note = ""
	callToolJSON(t, "request_reader_links", callLink, ctx, map[string]any{
		"surface": "POST /vulnerabilities/sqli/", "project_id": pid, "exclude_task_id": idB,
	}, &out)
	if len(out.Candidates) != 0 {
		t.Fatalf("observer_enabled=false 时不应有跨任务候选，got %+v", out.Candidates)
	}
	if !strings.Contains(out.Note, "observer_enabled") || !strings.Contains(out.Note, "跨任务") {
		t.Errorf("0 候选时必须说明是跨任务视角未开启，got %q", out.Note)
	}

	// 3) 三把闸全关（跨任务 / 跨项目 / 可视性）→ read_task_intel 显式指定项目进 skipped。
	read := s.toolReadTaskIntel()
	callRead := func(c context.Context, raw json.RawMessage) (string, bool) {
		r, err := read.Call(c, raw, nil)
		if err != nil {
			t.Fatalf("tool call: %v", err)
		}
		return r.Flatten(), r.IsError
	}
	var readOut struct {
		Total   int              `json:"total"`
		Skipped []map[string]any `json:"skipped"`
	}
	// 可视性也是闸：intelLinkProject 默认让项目/任务可视，这里关掉项目级
	// （级联写任务），才算「三把闸全关」。
	offVis := false
	if _, err := pg.UpdateProject(pid, db.UpdateProjectPatch{ReaderVisible: &offVis}); err != nil {
		t.Fatal(err)
	}
	callToolJSON(t, "read_task_intel", callRead, ctx, map[string]any{"project_id": pid}, &readOut)
	if readOut.Total != 0 || len(readOut.Skipped) != 1 {
		t.Fatalf("三把闸全关应 skipped 且 0 条，got total=%d skipped=%+v", readOut.Total, readOut.Skipped)
	}

	// 4) 只开 reader_enabled（跨项目视角）→ 显式读该项目即可用。
	if _, err := pg.Exec(`UPDATE projects SET reader_enabled=true WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}
	// 只开 reader_enabled（出向）还不够：项目/任务仍不可视 → 任务级过滤后 0 条。
	readOut.Total, readOut.Skipped = 0, nil
	callToolJSON(t, "read_task_intel", callRead, ctx, map[string]any{"project_id": pid}, &readOut)
	if readOut.Total != 0 {
		t.Fatalf("只开出向开关、任务不可视时应 0 条，got %d", readOut.Total)
	}
	// 再把可视性打开 → 能读。
	onVis := true
	if _, err := pg.UpdateProject(pid, db.UpdateProjectPatch{ReaderVisible: &onVis}); err != nil {
		t.Fatal(err)
	}
	readOut.Total, readOut.Skipped = 0, nil // 复位，避免上一步的 skipped 残留
	callToolJSON(t, "read_task_intel", callRead, ctx, map[string]any{"project_id": pid}, &readOut)
	if len(readOut.Skipped) != 0 || readOut.Total == 0 {
		t.Fatalf("reader_enabled=true 时应可读该项目，got total=%d skipped=%+v", readOut.Total, readOut.Skipped)
	}
}

// TestIntelSurfaceKeysHighFreqComponents 守受控产品表：Shiro/WebLogic/fastjson
// 这类 CVE 密集组件必须能被 surface 抽出，否则「同组件版本且有在野利用」这条
// 强信号在实战里永远触发不了。
func TestIntelSurfaceKeysHighFreqComponents(t *testing.T) {
	cases := []struct{ surface, wantKey string }{
		{"识别组件 Apache Shiro 1.7.0，登录返回 user_token", "shiro@1.7"},
		{"fastjson 1.2.47 反序列化可打", "fastjson@1.2"},
		{"WebLogic 12.2.1.3 控制台暴露", "weblogic@12.2"},
	}
	for _, c := range cases {
		keys := intelSurfaceKeys(c.surface)
		found := false
		for _, k := range keys {
			if k.Kind == db.IntelKindComponent && k.Key == c.wantKey {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("surface %q 未抽出组件 %q，实际 keys=%+v", c.surface, c.wantKey, keys)
		}
	}
}

// TestReaderLinkScoringTwoTier 守 V11-READER3 的两级评分第一级：
// 精确 1.0 / 模糊 0.6 / 凭据 1.2 / 资产 0.8 / 组件 0.3；
// Σ≥2.0 strong、Σ≥1.0 medium、Σ<1.0 weak（weak 不进候选）。
// TestReaderLinkScoringMechanical 守 V15-SCORE：机械分是 0-100，门槛按范围
// 分（同项目 55 / 跨项目 70）。旧口径（Σ≥1.0 medium）已废弃——它让「1 精确 +
// 1 模糊」就进候选，跨项目时会送来大量噪声。
func TestReaderLinkScoringMechanical(t *testing.T) {
	// 用户口径的例子：3 条相同接口 + 12 条相似接口（同本体不同 base）+ 1 个组件。
	// 36（12×3）+ 24（6×12，封顶 24）+ 3 = 63。
	mk := func(kind, key string, fuzzy float64) db.IntelTaskMatch {
		m := db.IntelTaskMatch{TaskIntel: db.TaskIntel{TaskID: 1, Kind: kind, Key: key, MatchKey: key}}
		if fuzzy > 0 {
			m.MatchScore, m.MatchKind = fuzzy, "fuzzy"
		}
		return m
	}
	anchorKeys := []db.IntelKeyRef{}
	var matches []db.IntelTaskMatch
	for i := 0; i < 3; i++ {
		path := "/api/user/list" + string(rune('a'+i))
		anchorKeys = append(anchorKeys, db.IntelKeyRef{Kind: db.IntelKindEndpoint, Key: path})
		matches = append(matches, mk(db.IntelKindEndpoint, path, 0))
	}
	// 相似接口：本体相同、base 不同（neikong vs leasing）。
	for i := 0; i < 12; i++ {
		torso := "/user/detail" + string(rune('a'+i))
		anchorKeys = append(anchorKeys, db.IntelKeyRef{Kind: db.IntelKindEndpoint, Key: "/neikong" + torso})
		matches = append(matches, mk(db.IntelKindEndpoint, "/leasing"+torso, 0.8))
	}
	matches = append(matches, mk(db.IntelKindComponent, "nginx@1.18", 0))

	out, dropped := aggregateReaderLinkCandidates(matches, 10, readerLinkMinScoreSameProject, anchorKeys)
	if dropped != 0 || len(out) != 1 {
		t.Fatalf("63 分应过同项目门槛 %d，得到 %d 个候选（丢弃 %d）: %+v", readerLinkMinScoreSameProject, len(out), dropped, out)
	}
	if int(out[0].MatchScore) != 63 {
		t.Fatalf("机械分应为 63，得到 %.0f（%s）", out[0].MatchScore, out[0].ScoreParts)
	}
	// 同一批证据换成显式的高门槛 70：63 < 70，必须被丢弃（验证门槛参数生效）。
	if readerLinkMinScoreCrossProject != 36 {
		t.Fatalf("跨项目门槛应跟随新口径 36，得到 %v", readerLinkMinScoreCrossProject)
	}
	if got, drop2 := aggregateReaderLinkCandidates(matches, 10, 70, anchorKeys); len(got) != 0 || drop2 != 1 {
		t.Fatalf("63 分不该过 70 高门槛，得到 %+v（丢弃 %d）", got, drop2)
	}
}

// TestReaderLinkSameBase：base 相同、接口本体不同 → 弱信号（4 分/条）。
// /neikong/user 与 /neikong/login 属于同一子系统但不是同一个接口。
func TestReaderLinkSameBase(t *testing.T) {
	// 4 条 × 4 分 = 16（正好封顶）。
	score, parts := mechanicalLinkScore([]readerLinkHit{
		{Kind: "endpoint", Key: "/neikong/login", Match: hitTierBase},
		{Kind: "endpoint", Key: "/neikong/role", Match: hitTierBase},
		{Kind: "endpoint", Key: "/neikong/dept", Match: hitTierBase},
		{Kind: "endpoint", Key: "/neikong/menu", Match: hitTierBase},
	})
	if score != 16 || parts["endpoint_base"] != 4 {
		t.Fatalf("4 条相同 base 应得 16 分（base=4），得到 %d %+v", score, parts)
	}
	// 通用 base（api）不算同一子系统：/api/user 与 /api/role 不应进 base 档。
	genericAnchor := []db.IntelKeyRef{{Kind: db.IntelKindEndpoint, Key: "/api/user"}}
	if tier := classifyHit(genericAnchor, "/api/role"); tier == hitTierBase {
		t.Fatalf("api 是通用 base，/api/role 不该判成「相同 base」")
	}
	// 非通用 base 才给分：neikong 下换接口是本子系统的另一条线。
	neikongAnchor := []db.IntelKeyRef{{Kind: db.IntelKindEndpoint, Key: "/neikong/user"}}
	if tier := classifyHit(neikongAnchor, "/neikong/login"); tier != hitTierBase {
		t.Fatalf("/neikong/login 相对 /neikong/user 应判成「相同 base」，得到 %q", tier)
	}
	// base 不同、本体相同 → 相似接口（相似度高于同 base）。
	if tier := classifyHit(neikongAnchor, "/leasing/user"); tier != hitTierTorso {
		t.Fatalf("/leasing/user 相对 /neikong/user 应判成「相似接口」，得到 %q", tier)
	}
}

// TestReaderLinkComponentOnlyDropped 守 V8-SIG：只有组件命中不足以进候选
// （组件是同名/同版本的旁证，不说明测法可迁移）。
func TestReaderLinkComponentOnlyDropped(t *testing.T) {
	matches := []db.IntelTaskMatch{
		{TaskIntel: db.TaskIntel{TaskID: 1, Kind: db.IntelKindComponent, Key: "mariadb@10.1", MatchKey: "mariadb", Value: "MariaDB 10.1"}},
		{TaskIntel: db.TaskIntel{TaskID: 2, Kind: db.IntelKindComponent, Key: "dvwa@1.10", MatchKey: "dvwa", Value: "DVWA 1.10"}},
		{TaskIntel: db.TaskIntel{TaskID: 2, Kind: db.IntelKindEndpoint, Key: "post /vulnerabilities/sqli/", MatchKey: "/vulnerabilities/sqli/", Value: "http://t/x"}},
	}
	out, dropped := aggregateReaderLinkCandidates(matches, 10, readerLinkMinScoreSameProject, nil)
	if len(out) != 0 {
		t.Fatalf("1 个接口 + 1 个组件只有 15 分，不该进候选: %+v", out)
	}
	if dropped != 2 {
		t.Fatalf("两个任务都应被丢弃，得到 %d", dropped)
	}
}

// TestRenderReaderAdoptHintIsDirectionOnly 守 V11-READER4：hint 只给方向，
// 不再携带可复用要点/关键事实/凭据掩码——否则执行者照 hint 就能复述结论，
// ask_reader 没人调（实测一轮 3 次下钻全靠人工注入）。
func TestRenderReaderAdoptHintIsDirectionOnly(t *testing.T) {
	text := renderReaderAdoptHint(readerAdoptHint{
		SourceTaskID: 136, SourceTaskName: "任务D", SourceProjectID: 58,
		Strength: "strong", Score: 72,
		Overlap:    []string{"GET /api/sso/userinfo", "POST /api/sso/login"},
		DrillNodes: []int64{673, 674},
		SelfHits:   []string{"GET /api/sso/userinfo — fact#650 alice→bob 200"},
	})
	// 两段式/授权边界/持久化说明都在 workerReaderSpec 与 plannerLinkGuidance 里，
	// hint 再写一遍只是噪音（实测每条约 900 字，占 planner 上下文的大头）。
	for _, banned := range []string{"可复用要点", "关键事实", "掩码", "secret", "cookie for", "两段", "reference_only", "不会下一轮"} {
		if strings.Contains(text, banned) {
			t.Errorf("hint 不应包含 %q：\n%s", banned, text)
		}
	}
	for _, want := range []string{"#136", "72/100", "GET /api/sso/userinfo", "本任务已测", "node_ids=[673,674]", "边界"} {
		if !strings.Contains(text, want) {
			t.Errorf("hint 缺少 %q：\n%s", want, text)
		}
	}
	if n := len([]rune(text)); n > 340 {
		t.Errorf("hint 过长（%d 字），应只保留来源/重合/已测/下钻/边界五行：\n%s", n, text)
	}
}

// TestOverlapEndpoints 守 hint 的重合接口：只取 endpoint、去重、保序、截断。
func TestOverlapEndpoints(t *testing.T) {
	hits := []readerLinkHit{
		{Kind: db.IntelKindCredential, Key: "cookie|admin|h:80"},
		{Kind: db.IntelKindEndpoint, Key: "GET /a"},
		{Kind: db.IntelKindEndpoint, Key: "GET /a"},
		{Kind: db.IntelKindAsset, Key: "h:80"},
		{Kind: db.IntelKindEndpoint, Key: "POST /b"},
		{Kind: db.IntelKindEndpoint, Key: "GET /c"},
	}
	got := overlapEndpoints(hits, 2)
	if len(got) != 2 || got[0] != "GET /a" || got[1] != "POST /b" {
		t.Fatalf("overlapEndpoints = %#v, want [GET /a POST /b]", got)
	}
}

// TestOverlapEndpointsRestoresCase 守 hint 的大小写：归一化 key 全小写，但
// Linux 路径大小写敏感，显示必须回到原文（方法统一大写）。
func TestOverlapEndpointsRestoresCase(t *testing.T) {
	hits := []readerLinkHit{
		{Kind: db.IntelKindEndpoint, Key: "get /api/sso/userinfo", Value: "https://10.0.0.5:9091/api/SSO/UserInfo?UserID=2"},
		{Kind: db.IntelKindEndpoint, Key: "post /api/sso/login", Value: "POST /api/SSO/Login"},
		{Kind: db.IntelKindEndpoint, Key: "get /api/sso/userinfo", Value: "https://10.0.0.5:9091/api/SSO/UserInfo?UserID=2"},
	}
	got := overlapEndpoints(hits, 4)
	if len(got) != 2 {
		t.Fatalf("去重失败: %#v", got)
	}
	if got[0] != "GET /api/SSO/UserInfo?UserID=2" {
		t.Errorf("URL 路径大小写未还原: %q", got[0])
	}
	if got[1] != "POST /api/SSO/Login" {
		t.Errorf("METHOD /path 大小写未还原: %q", got[1])
	}
}

// TestProjectReaderVisibleCascade 守「阅读者可视性」的三条口径（V16-VIS）：
//  1. 改项目 → 级联改本项目下所有任务；
//  2. 单个任务可以再覆盖（项目不动）；
//  3. 在「项目已可视」之后新建的任务，自动继承项目值（不能是默认 false）。
//
// 这条容易漏：项目级开关只在 PATCH 时级联，新建任务是另一条路径
// （db.CreateTaskWithOptions 的 INSERT ... COALESCE(子查询)）。
func TestProjectReaderVisibleCascade(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()

	p, err := pg.CreateProject(db.CreateProjectInput{Name: "vis-cascade", ObserverEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	pid := p.ID
	t.Cleanup(func() { pg.Exec(`DELETE FROM projects WHERE id=$1`, pid) }) //nolint:errcheck // 任务级联删

	if p.ReaderVisible {
		t.Fatalf("新建项目 reader_visible 默认应为 false")
	}
	_, idA := intelLinkTask(t, s, pg, pid, "vis-a")
	_, idB := intelLinkTask(t, s, pg, pid, "vis-b")

	read := func(id int64) bool {
		var v bool
		if err := pg.QueryRow(`SELECT reader_visible FROM tasks WHERE id=$1`, id).Scan(&v); err != nil {
			t.Fatalf("读 tasks.reader_visible(%d): %v", id, err)
		}
		return v
	}
	if read(idA) || read(idB) {
		t.Fatalf("项目不可视时，任务应默认不可视")
	}

	// 1) 项目开可视 → 级联两个任务。
	on := true
	if _, err := pg.UpdateProject(pid, db.UpdateProjectPatch{ReaderVisible: &on}); err != nil {
		t.Fatal(err)
	}
	if !read(idA) || !read(idB) {
		t.Fatalf("项目开启可视后应级联到所有任务，got a=%v b=%v", read(idA), read(idB))
	}

	// 2) 单任务覆盖：只关 A，B 不受影响，项目本身也不动。
	if _, err := pg.SetTaskReaderVisible(idA, false); err != nil {
		t.Fatal(err)
	}
	if read(idA) {
		t.Fatalf("任务级覆盖失败：A 仍可视")
	}
	if !read(idB) {
		t.Fatalf("关 A 不应影响同项目的 B")
	}
	if proj, err := pg.GetProject(pid); err != nil || !proj.ReaderVisible {
		t.Fatalf("单任务覆盖不应回写项目，got %+v err=%v", proj, err)
	}

	// 3) 项目已可视时新建的任务必须继承 true（不是 schema 默认 false）。
	_, idC := intelLinkTask(t, s, pg, pid, "vis-c")
	if !read(idC) {
		t.Fatalf("项目可视后新建的任务应继承项目值，got false")
	}

	// 4) 项目关可视 → 再次级联，把之前的单任务覆盖也一起盖掉（用户口径：
	//    改项目连带改下面所有任务）。
	off := false
	if _, err := pg.UpdateProject(pid, db.UpdateProjectPatch{ReaderVisible: &off}); err != nil {
		t.Fatal(err)
	}
	if read(idA) || read(idB) || read(idC) {
		t.Fatalf("项目关闭可视后应级联关闭所有任务，got a=%v b=%v c=%v", read(idA), read(idB), read(idC))
	}
	_ = ctx
}

// TestBackfillReaderVisibleV16 守升级回填：老库 reader_enabled=true 表示
// 「参与跨项目串联」（既读别人也被读），V16 拆出 reader_visible 后默认 false。
// 不回填的话，已经在做跨项目串联的库升级瞬间静默失去可见性。
func TestBackfillReaderVisibleV16(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()
	// 清掉一次性标记，让本轮真的执行回填。
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, readerVisibleBackfillFlag); err != nil {
		t.Fatal(err)
	}
	p, err := pg.CreateProject(db.CreateProjectInput{Name: "vis-backfill", ReaderEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	pid := p.ID
	t.Cleanup(func() { pg.Exec(`DELETE FROM projects WHERE id=$1`, pid) }) //nolint:errcheck
	_, tid := intelLinkTask(t, s, pg, pid, "vis-backfill-t")
	// CreateTask 会复制项目当前值（false），这里先把项目改成「老库形态」：
	// reader_enabled=true 且 reader_visible=false。
	if _, err := pg.Exec(`UPDATE projects SET reader_visible=false WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET reader_visible=false WHERE project_id=$1`, pid); err != nil {
		t.Fatal(err)
	}

	s.backfillReaderVisibleV16()

	var pv, tv bool
	if err := pg.QueryRow(`SELECT reader_visible FROM projects WHERE id=$1`, pid).Scan(&pv); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`SELECT reader_visible FROM tasks WHERE id=$1`, tid).Scan(&tv); err != nil {
		t.Fatal(err)
	}
	if !pv || !tv {
		t.Fatalf("回填后项目/任务都应可视，got project=%v task=%v", pv, tv)
	}
	// 幂等：标记置位后再改回 false，重跑不应回填。
	if _, err := pg.Exec(`UPDATE projects SET reader_visible=false WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}
	s.backfillReaderVisibleV16()
	if err := pg.QueryRow(`SELECT reader_visible FROM projects WHERE id=$1`, pid).Scan(&pv); err != nil {
		t.Fatal(err)
	}
	if pv {
		t.Fatalf("一次性标记生效后不应再次回填（否则用户关掉的可视性会被重启覆盖）")
	}
	_ = ctx
}

// TestRunningTaskRefsAdmittedCreated 守一个会让阅读者整体静默失效的坑：
// 批量任务（queue_mode='project_batch'）准入时 ApplyTaskAdmission 传的是
// 当前 status，DB 里全程停在 'created'，跑完才翻 done——没有 'running' 这一站。
// 锚点候选若按 status='running' 过滤，就永远拿不到锚点（V16 实测：4 个任务在跑、
// status='running' 的行数 0，阅读者一次都没触发）。
func TestRunningTaskRefsAdmittedCreated(t *testing.T) {
	s, pg := newInsightTestPG(t)
	ctx := context.Background()
	pid := intelLinkProject(t, pg, "running-refs", true)
	_, live := intelLinkTask(t, s, pg, pid, "live")
	_, queued := intelLinkTask(t, s, pg, pid, "queued")
	if _, err := pg.Exec(`UPDATE tasks SET queued=true, queue_mode='project_batch' WHERE id=$1`, queued); err != nil {
		t.Fatal(err)
	}
	// 确认前提：这条「在跑」的任务，库里状态确实是 created（不是 running）。
	var st string
	if err := pg.QueryRow(`SELECT status FROM tasks WHERE id=$1`, live).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "created" {
		t.Fatalf("测试前提不成立：status=%q（预期 created）", st)
	}

	refs, err := pg.RunningTaskRefs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, r := range refs {
		seen[r.ID] = true
	}
	if !seen[live] {
		t.Fatalf("已准入未终态的任务(%d)必须进锚点候选，got %+v", live, refs)
	}
	if seen[queued] {
		t.Fatalf("排队中的任务(%d)不应进锚点候选", queued)
	}
}
