package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// TaskPolicySyncMessage builds the highest-priority realtime sync message for
// running workers when a task's goals/constraints (or the task's top-level goal
// text) change. It is delivered by steerHooks before the worker's next
// non-writeback tool call; writeback/control tools are allowed to finish first
// so findings/facts already produced are not lost.
func TaskPolicySyncMessage(ts *db.ExplorationStore, baseGoal string) string {
	if ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("以下为任务最新目标与操作约束（实时同步，覆盖此前版本）：")
	if g := strings.TrimSpace(baseGoal); g != "" {
		b.WriteString("\n\n【任务总目标】\n" + g)
	}
	if nodes, err := ts.ListByKind(db.KindGoal, 10000); err == nil {
		b.WriteString("\n\n【目标节点】")
		if len(nodes) == 0 {
			b.WriteString("\n（当前无目标节点，请以任务总目标为准）")
		} else {
			// ListByKind 是最新在前；提示里按创建顺序（旧→新）展示更稳定。
			for i := len(nodes) - 1; i >= 0; i-- {
				n := nodes[i]
				var p struct {
					Text      string `json:"text"`
					VulnClass string `json:"vulnclass"`
				}
				_ = json.Unmarshal(n.Payload, &p)
				text := strings.TrimSpace(p.Text)
				if text == "" {
					continue
				}
				state := "未达成"
				if n.State == "met" {
					state = "已达成"
				}
				line := "- [" + state + "] " + text
				if vc := strings.TrimSpace(p.VulnClass); vc != "" {
					line += "（漏洞类：" + vc + "）"
				}
				b.WriteString("\n" + line)
			}
		}
	}
	if cb := constraintBlock(ts); cb != "" {
		b.WriteString(cb)
	} else {
		b.WriteString("\n\n【操作约束】\n当前无操作约束。")
	}
	b.WriteString("\n\n请立即以以上最新内容为准；若与旧提示、旧目标或当前计划冲突，以本消息为准，并在下一步动作前调整方向/停止不符合新约束的动作。")
	return b.String()
}
