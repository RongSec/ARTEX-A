package agent

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// coverage_gate.go —— prove_goal 的端点覆盖硬校验。
//
// 目标要求「每个可攻击端点完成完整测试 / 全部端点给出危害验证」时，Planner
// 很容易拿一条汇总 fact 盖章：fact 里写的是「171 个端点归入四类归因」，其中
// 包含「仅早期探测、未危害验证」「写接口未测」等并未实测的项。归因不是实测，
// 意图资产列表也不是证据。这里的硬校验直接查库：
//  1. 任务覆盖范围内每个 endpoint 资产是否在覆盖度口径里算作已测（fact 锚点，
//     与页面显示的 coverage 完全同一份 SQL/分母）；
//  2. 拿来 prove_goal 的证据文本是否自述存在「未危害验证 / 仅早期探测 / 抽测」
//     等未完成项。
//
// 只有两项都通过才允许标记 met；查询失败时宁放过（与 shell gate 一致，避免
// 一次 DB 抖动把目标判定卡死）。
var (
	// 命中「端点级覆盖/完整测试」类目标：全部/每个/逐一/完整 … 端点/接口/endpoint，
	// 或 端点…全部/每个/覆盖，或 攻击面…覆盖/闭环。
	coverageGoalRE = regexp.MustCompile(`(?i)(?:(?:全部|所有|每个|逐一|完整).{0,12}(?:可攻击)?(?:端点|接口|endpoint)|(?:可攻击)?(?:端点|接口|endpoint).{0,12}(?:全部|所有|每个|逐一|完整|覆盖)|攻击面.{0,8}(?:覆盖|闭环))`)
	// 证据文本自述存在未完成测试的项（而非「明确排除无实际危害漏洞」）。
	coverageEvidenceGapRE = regexp.MustCompile(`仅早期探测|未危害验证|未做危害验证|未完成(?:完整)?测试|未逐一(?:测试|验证)|未复核|抽样|抽测`)
)

func coverageGoalVerdict(goalText, evidenceText string, total, tested int, missing []db.CoverageAsset) string {
	if !coverageGoalRE.MatchString(goalText) {
		return ""
	}
	problems := make([]string, 0, 2)
	if total > 0 && tested < total {
		examples := make([]string, 0, len(missing))
		for _, a := range missing {
			label := strings.TrimSpace(a.Label)
			if label == "" {
				label = fmt.Sprintf("#%d", a.ID)
			}
			examples = append(examples, label)
		}
		ex := ""
		if len(examples) > 0 {
			ex = "，如 " + strings.Join(examples, "、")
		}
		problems = append(problems, fmt.Sprintf("范围内 %d 个 endpoint 资产中仅 %d 个有 fact 证据锚点，还有 %d 个未绑定%s", total, tested, total-tested, ex))
	}
	if evidenceText != "" {
		if hits := coverageEvidenceGapRE.FindAllString(evidenceText, -1); len(hits) > 0 {
			seen := map[string]bool{}
			uniq := make([]string, 0, len(hits))
			for _, h := range hits {
				if !seen[h] {
					seen[h] = true
					uniq = append(uniq, "「"+h+"」")
				}
			}
			problems = append(problems, "证据文本自述存在未完成项（命中 "+strings.Join(uniq, "、")+"）")
		}
	}
	if len(problems) == 0 {
		return ""
	}
	return "【覆盖度硬校验】" + strings.Join(problems, "；") +
		"。仅由意图登记或归因描述不算实测。请先把每个遗漏端点的实测结论写成 fact 并绑定对应 asset_ids（确实无法测试的也要在绑定该端点的 fact 中写明原因），补齐缺口后再 prove_goal。"
}

// guardCoverageGoal 返回非空字符串表示拒绝本次 prove_goal。
// 直接复用任务覆盖度的唯一口径（TaskCoverageWithSources + ListUntestedAssetsWithSources），
// 不再单独维护一套 SQL，避免展示口径和硬校验口径漂移。
func guardCoverageGoal(as *db.AssetStore, taskID int64, goal, evidence *db.Node) string {
	if as == nil || taskID <= 0 || goal == nil {
		return ""
	}
	goalText := nodeText(goal)
	if !coverageGoalRE.MatchString(goalText) {
		return ""
	}
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		return ""
	}
	total, tested := 0, 0
	for _, byType := range cov.ByType {
		if byType.Type == "endpoint" {
			total, tested = byType.Total, byType.Tested
			break
		}
	}
	var missing []db.CoverageAsset
	if total > 0 && tested < total {
		missing, _, _ = as.ListUntestedAssetsWithSources(taskID, "endpoint", 5, 0)
	}
	return coverageGoalVerdict(goalText, nodeText(evidence), total, tested, missing)
}

// coverageGateFor 把端点覆盖硬校验绑到当前任务，注入 ToolSet.coverageGate。
func coverageGateFor(as *db.AssetStore, taskID int64) func(goal, evidence *db.Node) string {
	return func(goal, evidence *db.Node) string {
		return guardCoverageGoal(as, taskID, goal, evidence)
	}
}
