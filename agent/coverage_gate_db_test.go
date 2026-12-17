package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestCoverageGateProveGoalLive verifies prove_goal rejects an attribution-only
// aggregate fact while endpoint evidence anchors are missing, then accepts once
// every endpoint has a fact anchor. Skipped unless ARTEX_PG_DSN is set.
func TestCoverageGateProveGoalLive(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN 未设置")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	name := fmt.Sprintf("coverage-gate-test-%d", time.Now().UnixNano())
	task, err := d.CreateTask(name, "test goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	store := d.Exploration(task.ExplorationID)
	domain := fmt.Sprintf("coverage-gate-%d.invalid", time.Now().UnixNano())
	domainID, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(task.ID, "root_domain", domain, "test", "agent"); err != nil {
		t.Fatal(err)
	}
	epID, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + domain + "/api/a", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = as.DeleteByIDs([]int64{domainID, epID})
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, domain)
	})
	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "交付全部可攻击端点清单，且清单中的每个端点均已完成完整测试"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	// 模拟 #14115：一条把端点“归因”到意图、但自述写接口未危害验证的汇总 fact。
	evidenceID, err := store.AddNode(db.KindFact, map[string]any{
		"summary": "覆盖收敛核对完成：171 个端点全部映射到意图",
		"detail":  "171 个端点归入四类；写类端点仅早期探测、本次未危害验证。",
	}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(store, "planner")
	tsx.SetAssetStore(as, as.Companies())
	tsx.SetTaskID(task.ID)
	tsx.SetCoverageGate(coverageGateFor(as, task.ID))
	prove := tsx.proveGoal()
	input, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": evidenceID, "reason": "归因完成"})
	res, err := prove.Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "覆盖度硬校验") {
		t.Fatalf("归因汇总 fact 应被硬校验拒绝: %+v", res.Flatten())
	}
	g, _ := store.GetNode(goalID)
	if g != nil && g.State == "met" {
		t.Fatal("被拒绝的 prove_goal 不应把目标置为 met")
	}

	// 给端点补一条实测 fact 锚点 + 干净证据，再 prove_goal 应通过。
	evidence2ID, err := store.AddNode(db.KindFact, map[string]any{
		"summary": "端点已完成授权鉴权与危害验证",
		"detail":  "全部端点均已完成实测，确认 0 个额外漏洞。",
	}, 1, "confirmed", "worker", []int64{epID})
	if err != nil {
		t.Fatal(err)
	}
	input, _ = json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": evidence2ID, "reason": "已绑定端点证据"})
	res, err = prove.Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("补齐端点证据后应允许 prove_goal: %s", res.Flatten())
	}
	g, _ = store.GetNode(goalID)
	if g == nil || g.State != "met" {
		t.Fatalf("prove_goal 后目标应为 met: %+v", g)
	}
}
