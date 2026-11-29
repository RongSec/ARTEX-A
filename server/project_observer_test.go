package server

// T11 纯逻辑单测（无库）：validateTrigger 对 on_project_graph 条件的放行。
// 原来的「事件清单渲染 / 项目分组」两条已随 V14-ANCHOR 删除——图变更不再按
// 项目拼变更清单，改为服务端按锚点任务算候选（见 reader_anchor.go）。

import (
	"encoding/json"
	"testing"
)

func TestValidateTriggerOnProjectGraph(t *testing.T) {
	// 仅 on_project_graph=true：合法（新条件计入"至少一种"）。
	on := true
	off := false
	if msg := validateTrigger(&triggerReq{OnProjectGraph: &on}); msg != "" {
		t.Errorf("on_project_graph alone must be a valid condition, got %q", msg)
	}
	// 全 false（含 on_project_graph=false）：仍报"至少一种"。
	if msg := validateTrigger(&triggerReq{OnProjectGraph: &off}); msg == "" {
		t.Error("all-false must be rejected")
	}
	// on_project_graph 缺省（nil）等同未选该条件；靠别的条件满足即可。
	if msg := validateTrigger(&triggerReq{OnFinding: true, OnProjectGraph: nil}); msg != "" {
		t.Errorf("on_finding alone must pass, got %q", msg)
	}
	// 全零值（nil 指针）：无触发条件 → 拒。
	if msg := validateTrigger(&triggerReq{}); msg == "" {
		t.Error("empty trigger must be rejected")
	}
}

// TestTriggerReqOnProjectGraphWireFormat 锁定 JSON 线格式：指针字段缺键反序列化为
// nil（PUT 表单不认识该字段时=保持原值），显式 false 反序列化为 &false（用户显式关）。
// 这是"老前端编辑别的触发器不会静默拆掉 observer 图变更开关"的核心契约。
func TestTriggerReqOnProjectGraphWireFormat(t *testing.T) {
	var absent triggerReq
	if err := json.Unmarshal([]byte(`{"on_finding":true}`), &absent); err != nil {
		t.Fatal(err)
	}
	if absent.OnProjectGraph != nil {
		t.Errorf("absent key must unmarshal to nil pointer, got %v", *absent.OnProjectGraph)
	}
	var explicitFalse triggerReq
	if err := json.Unmarshal([]byte(`{"on_finding":true,"on_project_graph":false}`), &explicitFalse); err != nil {
		t.Fatal(err)
	}
	if explicitFalse.OnProjectGraph == nil || *explicitFalse.OnProjectGraph != false {
		t.Error("explicit false must unmarshal to &false")
	}
}
