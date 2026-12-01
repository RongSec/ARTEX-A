package agent

import "strings"

// taskContextBlock 把人工填的「目的（description）」与「目标（goal）」作为一节课，
// 附在规划者/执行者系统提示的末尾——每轮都在。
//
// 为什么不写成 prompt 模板变量：prompt 页允许用户改写，变量一删，这段就静默消失；
// 而目的里的范围、取舍、硬要求（"覆盖全部端点""只测 443"）必须每一轮都约束模型。
// 代码所有（code-owned）才能保证「不会丢」。
func taskContextBlock(goal, desc string) string {
	goal = strings.TrimSpace(goal)
	desc = strings.TrimSpace(desc)
	if goal == "" && desc == "" {
		return ""
	}
	// 描述里可能带上传文件清单，给个上限避免把系统提示撑爆。
	desc = truncateTaskDesc(desc, 6000)
	var b strings.Builder
	b.WriteString("\n\n## 任务背景（每轮必读）\n")
	if goal != "" {
		b.WriteString("目标：" + goal + "\n")
	}
	if desc != "" {
		b.WriteString("目的：" + desc + "\n")
	}
	b.WriteString("目的与目标同等有效：里面对范围、取舍、验收的硬要求不是建议。两者冲突时按更保守的执行。")
	return b.String()
}

// truncateTaskDesc 截断过长的任务描述（带上传文件清单时可能很长）。
// 不复用 reader_drill 的 truncateRunes：那个的语义/后缀不同，别耦合。
func truncateTaskDesc(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
