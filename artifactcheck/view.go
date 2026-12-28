package artifactcheck

import (
	"encoding/json"
	"fmt"
	"strings"
)

// SanitizeReportForAgent 生成适合回传给 LLM agent 的预检摘要与脱敏详情。
//
// 原始 risk_detail 会保留 excerpt（蜜罐 README 中的 prompt injection 原文）和
// 压缩包内文件名，供人工在 UI 查看；但 agent 工具输出不应反复把这些原文带进
// 模型上下文，否则会持续触发不可信输出标记并增加被注入风险。因此：
//   - 丢弃 Excerpt 与 File 字段；
//   - risky 的摘要只保留计数与规则名（规则名为平台常量，不含目标内容）；
//   - clean/skipped 的摘要与统计保留（本身不含目标文本片段）。
func SanitizeReportForAgent(raw json.RawMessage) (summary string, detail json.RawMessage) {
	if len(raw) == 0 {
		return "", json.RawMessage(`{}`)
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return "", json.RawMessage(`{}`)
	}
	safe := Report{
		Status: rep.Status,
		Stats:  rep.Stats,
	}
	if len(rep.Findings) > 0 {
		safe.Findings = make([]Finding, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			safe.Findings = append(safe.Findings, Finding{
				Rule:     f.Rule,
				Severity: f.Severity,
				Reason:   f.Reason,
			})
		}
	}
	if rep.Status == StatusRisky {
		high := 0
		med := 0
		var rules []string
		seen := map[string]bool{}
		for _, f := range rep.Findings {
			if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
				high++
				if !seen[f.Rule] && len(rules) < 3 {
					rules = append(rules, f.Rule)
					seen[f.Rule] = true
				}
			} else {
				med++
			}
		}
		summary = fmt.Sprintf("安全预检判定风险：命中 %d 项高危/严重规则", high)
		if len(rules) > 0 {
			summary += "（" + strings.Join(rules, "；") + "）"
		}
		if med > 0 {
			summary += fmt.Sprintf("；另有 %d 项中风险提示", med)
		}
		safe.Summary = summary
	} else {
		summary = rep.Summary
		safe.Summary = rep.Summary
	}
	b, err := json.Marshal(safe)
	if err != nil {
		return summary, json.RawMessage(`{}`)
	}
	return summary, b
}