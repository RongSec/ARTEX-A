package server

// complete_hint：规划者/执行者把一条阅读者 hint 标记为「已消费」。
//
// 为什么要这个工具：hint 写进任务图后会每轮进规划者的上下文（graph_overview
// 里的 hints 段）。系统已经有一条自动消费（建 borrow 意图 / steer worker 时按
// source_task_id 批量标掉），但它只覆盖「明确引用了来源任务」那条路——规划者
// 读完 hint 决定自己起一个意图、或判断这条不适用时，hint 会一直挂着，每轮
// 重复干扰。给一个显式入口，消费即废弃。
//
// 权限模型：任务 id 不来自模型参数，而是从运行上下文（RunInfoFrom）取
// ——在哪个任务里调用，就只能改那个任务的图。模型无法通过参数越权改别的任务。

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) toolCompleteHint() actool.CoreTool {
	return wrTool("complete_hint",
		"把一条阅读者提示（hint）标记为已消费，之后它不再出现在你的上下文里。\n"+
			"什么时候用：你按这条 hint 建了意图/派了工，或读完判断不适用于当前目标。\n"+
			"hint_id 取自 graph_overview.hints[].id（只接受本任务图里的 hint 节点）。"+
			"不调用也不会报错，但同一条提示会每轮重复出现，干扰后续规划。",
		objSchema(map[string]any{
			"hint_id": map[string]any{"type": "integer", "description": "要标掉的提示节点 id（graph_overview.hints[].id）"},

		}, "hint_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				HintID int64 `json:"hint_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("当前不在任务上下文中，无法标记提示"), nil
			}
			t, err := s.m.pg.GetTask(ri.TaskID)
			if err != nil || t == nil {
				return actool.Errorf(fmt.Sprintf("任务 %d 不存在", ri.TaskID)), nil
			}
			store := s.m.pg.Exploration(t.ExplorationID)
			n, err := store.GetNode(a.HintID)
			if err != nil || n == nil {
				return actool.Errorf(fmt.Sprintf("节点 %d 不存在（hint_id 取自 graph_overview.hints[].id）", a.HintID)), nil
			}
			// 只允许改本任务图里的 hint：GetNode 本身按 exploration_id 过滤，
			// 别的任务的节点根本查不到；这里再挡一次「不是 hint」。
			if n.Kind != db.KindHint {
				return actool.Errorf(fmt.Sprintf("节点 %d 不是提示节点（kind=%s）", a.HintID, n.Kind)), nil
			}
			if n.State == "consumed" {
				return actool.Text(fmt.Sprintf("hint#%d 已是已消费状态", a.HintID)), nil
			}
			if err := store.SetNodeState(a.HintID, "consumed"); err != nil {
				return actool.Errorf(fmt.Sprintf("标记失败: %v", err)), nil
			}
			// 审计：状态变更本身就是图上的可见事实（state consumed），
			// 不再单独写一条活动——这条工具每轮可能被调多次，写活动只会刷屏。
			return actool.Text(fmt.Sprintf("hint#%d 已标记消费，不会再出现在后续上下文里", a.HintID)), nil
		})
}
