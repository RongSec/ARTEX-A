package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func callToolText(t *testing.T, tool actool.CoreTool, input string) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	return res.Flatten()
}

func decodeIDs(t *testing.T, raw string) []int64 {
	t.Helper()
	var out struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode add_intent result %q: %v", raw, err)
	}
	if len(out.IDs) == 0 {
		t.Fatalf("add_intent returned no ids: %s", raw)
	}
	return out.IDs
}

func addIntentForTest(t *testing.T, tools *ToolSet, body map[string]any, wantOK bool) ([]int64, string) {
	t.Helper()
	rawIn, _ := json.Marshal(map[string]any{"intents": []any{body}})
	out := callToolText(t, tools.addIntent(), string(rawIn))
	if wantOK {
		return decodeIDs(t, out), out
	}
	return nil, out
}

func TestIntentRetryChainEndToEnd(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("intent-chain-it", "验证意图重试链", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)
	ctx := context.Background()

	origin, err := store.OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact missing: id=%d err=%v", origin, err)
	}
	otherFact, err := store.AddNode(db.KindFact, map[string]any{"summary": "无关事实"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ids, out := addIntentForTest(t, tools, map[string]any{"summary": "A 根失败意图", "parent_ids": []int64{origin}}, true)
	A := ids[0]
	if err := store.SetIntentState(A, "blocked"); err != nil {
		t.Fatal(err)
	}
	f1, err := store.AddNode(db.KindFact, map[string]any{"summary": "A 阶段事实"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(A, db.RelYields, f1); err != nil {
		t.Fatal(err)
	}
	t.Logf("A=%d f1=%d origin=%d first=%s", A, f1, origin, out)

	// 1) 不共享锚定事实 → 拒绝，不产生节点/边
	_, bad := addIntentForTest(t, tools, map[string]any{"summary": "错锚点重试", "retry_of": A, "parent_ids": []int64{otherFact}}, false)
	if !strings.Contains(bad, "至少共享一个锚定") {
		t.Fatalf("expected shared-anchor rejection, got: %s", bad)
	}
	if child, _ := store.RetryChild(A); child != 0 {
		t.Fatalf("rejected retry must not create edge, got child=%d", child)
	}

	// 2) 合法接续：retry_of=A + 共享 origin → B，产生 retries 边和 payload 字段
	ids, _ = addIntentForTest(t, tools, map[string]any{"summary": "B 第一次重试", "retry_of": A, "parent_ids": []int64{origin}}, true)
	B := ids[0]
	if child, err := store.RetryChild(A); err != nil || child != B {
		t.Fatalf("A retry child = %d err=%v, want %d", child, err, B)
	}
	var pb map[string]any
	bn, _ := store.GetNode(B)
	_ = json.Unmarshal(bn.Payload, &pb)
	if int64(pb["retry_of"].(float64)) != A || int64(pb["root_intent_id"].(float64)) != A || int(pb["attempt"].(float64)) != 1 || int(pb["attempt_limit"].(float64)) != 3 {
		t.Fatalf("B chain payload wrong: %s", bn.Payload)
	}
	if ps, _ := store.IntentParentFactIDs(B); len(ps) == 0 || ps[0] != origin {
		t.Fatalf("B shared parent fact not linked: %v", ps)
	}

	// 3) 已接替的 A 不能再接续（单链不分叉）
	_, bad = addIntentForTest(t, tools, map[string]any{"summary": "分叉重试", "retry_of": A, "parent_ids": []int64{origin}}, false)
	if !strings.Contains(bad, "已被重试链后续意图") || !strings.Contains(bad, fmt.Sprintf("#%d", B)) {
		t.Fatalf("expected superseded rejection, got: %s", bad)
	}

	// 4) B→C→D 达到 attempts 上限（根 A + 3 次重试）
	_ = store.SetIntentState(B, "blocked")
	ids, _ = addIntentForTest(t, tools, map[string]any{"summary": "C 第二次重试", "retry_of": B, "parent_ids": []int64{origin}}, true)
	C := ids[0]
	_ = store.SetIntentState(C, "blocked")
	ids, _ = addIntentForTest(t, tools, map[string]any{"summary": "D 第三次重试", "retry_of": C, "parent_ids": []int64{origin}}, true)
	D := ids[0]
	_ = store.SetIntentState(D, "blocked")
	var pd map[string]any
	dn, _ := store.GetNode(D)
	_ = json.Unmarshal(dn.Payload, &pd)
	if int(pd["attempt"].(float64)) != 3 || int64(pd["root_intent_id"].(float64)) != A {
		t.Fatalf("D chain payload wrong: %s", dn.Payload)
	}
	_, bad = addIntentForTest(t, tools, map[string]any{"summary": "E 超限重试", "retry_of": D, "parent_ids": []int64{origin}}, false)
	if !strings.Contains(bad, "熔断") {
		t.Fatalf("expected fused rejection, got: %s", bad)
	}

	// 5) overview 只暴露链末端 D，而不是 A/B/C 三个被接替的旧 blocked
	ov, err := d.TaskOverviewIntents(ctx, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Counts.Blocked != 1 || len(ov.Blocked) != 1 || ov.Blocked[0].ID != D {
		t.Fatalf("overview blocked should be only chain end D=%d: counts=%+v items=%v", D, ov.Counts, nodeIDs(ov.Blocked))
	}
	if ov.Blocked[0].Chain == nil || ov.Blocked[0].Chain.ChainState != db.ChainStateFused || ov.Blocked[0].Chain.Attempt != 3 {
		t.Fatalf("overview endpoint chain meta wrong: %+v", ov.Blocked[0].Chain)
	}

	// 6) 人工重跑：被接替的 A 被拒；批量重跑只重开末端 D
	reopened, err := store.ReopenIntent(A)
	if err != nil {
		t.Fatal(err)
	}
	if reopened {
		t.Fatalf("superseded A must not reopen")
	}
	n, err := store.ReopenBlockedIntents()
	if err != nil || n != 1 {
		t.Fatalf("ReopenBlockedIntents = %d err=%v, want 1 (only D)", n, err)
	}
	dn, _ = store.GetNode(D)
	if dn.State != "open" {
		t.Fatalf("D should be open after reopen, got %s", dn.State)
	}
	for _, id := range []int64{A, B, C} {
		n, _ := store.GetNode(id)
		if n.State != "blocked" {
			t.Fatalf("superseded #%d should stay blocked, got %s", id, n.State)
		}
	}

	// 7) chain_index: 整条链以 D 为末端、chain_facts 含 A 阶段产出 f1
	nodes, _ := store.Nodes(100)
	edges, _ := store.Edges(500)
	idx := db.BuildIntentChainIndex(nodes, edges)
	dm := idx[D]
	if dm == nil || dm.RootIntentID != A || dm.Attempt != 3 || dm.ChainState != db.ChainStateActive {
		t.Fatalf("D chain meta wrong: %+v", dm)
	}
	if len(dm.ChainFacts) == 0 || dm.ChainFacts[0] != f1 {
		t.Fatalf("D chain_facts missing f1=%d: %v", f1, dm.ChainFacts)
	}
	if len(dm.ChainIntentIDs) != 4 || dm.ChainIntentIDs[0] != A || dm.ChainIntentIDs[3] != D {
		t.Fatalf("D chain_intent_ids wrong: %v", dm.ChainIntentIDs)
	}
	if am := idx[A]; am == nil || am.ChainState != db.ChainStateSuperseded || am.SupersededBy != B {
		t.Fatalf("A chain meta wrong: %+v", am)
	}
}

func TestRetireIntentToolGuardrails(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("retire-it", "验证退役工具", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	mkTools := func() *ToolSet {
		ts := NewToolSet(store, "planner")
		ts.SetTaskID(task.ID)
		return ts
	}
	tools := mkTools()
	origin, _ := store.OriginFactID()
	addOpen := func(summary string) int64 {
		ids, out := addIntentForTest(t, tools, map[string]any{"summary": summary, "parent_ids": []int64{origin}}, true)
		if len(ids) != 1 {
			t.Fatalf("add %s: %s", summary, out)
		}
		return ids[0]
	}
	callRetire := func(ts *ToolSet, ids []int64, reason string, sup []int64) string {
		in, _ := json.Marshal(map[string]any{"ids": ids, "reason": reason, "superseded_by": sup})
		return callToolText(t, ts.retireIntent(), string(in))
	}

	// 每轮 6 条上限：先退 5 条，再尝试 2 条被拒，再退 1 条后第 7 条被拒
	var firstIDs []int64
	for i := 0; i < 7; i++ {
		firstIDs = append(firstIDs, addOpen(fmt.Sprintf("queue-%d", i)))
	}
	out := callRetire(tools, firstIDs[:5], "与已覆盖方向重复", nil)
	var rr struct {
		Retired []int64 `json:"retired"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil || len(rr.Retired) != 5 {
		t.Fatalf("retire 5 failed: %s", out)
	}
	out = callRetire(tools, firstIDs[5:7], "与已覆盖方向重复", nil)
	if !strings.Contains(out, "最多还能退役 1 条") {
		t.Fatalf("expected per-round remaining guard, got: %s", out)
	}
	out = callRetire(tools, firstIDs[5:6], "与已覆盖方向重复", nil)
	if !strings.Contains(out, fmt.Sprintf(`"retired_this_round":6`)) {
		t.Fatalf("6th retire should pass: %s", out)
	}
	out = callRetire(tools, firstIDs[6:7], "与已覆盖方向重复", nil)
	if !strings.Contains(out, "本轮退役已达上限 6 条") {
		t.Fatalf("expected round cap rejection, got: %s", out)
	}

	// 新 ToolSet 计数器归零；测试 superseded_by / premise evidence / 状态边界
	tools2 := mkTools()
	dup := addOpen("重复方向")
	live := addOpen("存活替代方向")
	out = callRetire(tools2, []int64{dup}, "与 #X 重复，已有更完整替代", []int64{live})
	if !strings.Contains(out, `"retired":[`) || strings.Contains(out, `"retired":[]`) {
		t.Fatalf("retire with superseded_by failed: %s", out)
	}
	dn, _ := store.GetNode(dup)
	if dn.State != db.StateIntentDeleted || !strings.Contains(dn.DeleteReason, "planner 退役") || !strings.Contains(dn.DeleteReason, fmt.Sprintf("替代意图：#%d", live)) {
		t.Fatalf("retired node state/reason wrong: state=%s reason=%q", dn.State, dn.DeleteReason)
	}

	// superseded_by 指向已退役意图 → 拒绝
	badDup := addOpen("重复方向2")
	out = callRetire(tools2, []int64{badDup}, "重复", []int64{dup})
	if !strings.Contains(out, "已被退役/终止/失败") {
		t.Fatalf("expected dead superseded_by rejection, got: %s", out)
	}

	// 声称前提失效但不引用 fact/finding → 拒绝
	out = callRetire(tools2, []int64{badDup}, "前提已被否定", nil)
	if !strings.Contains(out, "没有引用任何现存 fact/finding") {
		t.Fatalf("expected premise evidence rejection, got: %s", out)
	}
	// 引用真实 fact → 通过
	fact, _ := store.AddNode(db.KindFact, map[string]any{"summary": "否定证据"}, 0, "confirmed", "test", nil)
	out = callRetire(tools2, []int64{badDup}, fmt.Sprintf("前提已被 #%d 否定", fact), nil)
	if strings.Contains(out, "没有引用") || strings.Contains(out, "前提已被否定") {
		t.Fatalf("premise-retire with fact should pass: %s", out)
	}
	// 已 deleted 的不能再次退役（终态）
	out = callRetire(tools2, []int64{dup}, "重复", nil)
	if strings.Contains(out, `"retired":[`) && !strings.Contains(out, `"retired":[]`) {
		t.Fatalf("already-deleted should not retire again: %s", out)
	}
	// running 不能退役，提示先用 kill_work
	running := addOpen("执行中的方向")
	_ = store.SetIntentState(running, "running")
	out = callRetire(tools2, []int64{running}, "重复", nil)
	if !strings.Contains(out, "先用 kill_work 终止") {
		t.Fatalf("expected running rejection, got: %s", out)
	}
	n, _ := store.GetNode(running)
	if n.State != "running" {
		t.Fatalf("running intent must stay running, got %s", n.State)
	}
}

func nodeIDs(ns []*db.Node) []int64 {
	out := make([]int64, 0, len(ns))
	for _, n := range ns {
		out = append(out, n.ID)
	}
	return out
}
