package server

// reader_budget.go —— 阅读者裁判视图与读图工具的预算折算。
//
// 2027-01-01 用户口径：阅读者相关上限不再写死 36k/24k 字符，而是跟随该角色
// 实际解析到的 LLM 配置动态计算（上下文窗口与单次输出上限）。
//
// 换算尽量保守：这里按「1 个输入 token 最多放 0.60 个字符」估算，为中文
// 分词、JSON 转义以及不同供应商的 tokenizer 差异留足余量；同时先扣除输出
// 上限与提示词开销，再从剩余输入预算里分给证据视图。

import (
	"math"

	"github.com/Autumn-27/artex/agent"
)

const (
	// readerDefaultContextWindowTokens 是未配置上下文窗口时的兜底值（200K）。
	// 与 agent.Config.CompactionWindow 的默认口径一致。
	readerDefaultContextWindowTokens = 200000
	// readerDefaultOutputReserveTokens 是配置未写单次输出上限时的保守预留。
	readerDefaultOutputReserveTokens = 8192
	// readerRunesPerInputToken 是预算换算系数：预算 1 个输入 token 只安排 0.6
	// 个字符，宁紧勿爆。
	readerRunesPerInputToken = 0.60
	// readerJudgeMinTotalRunes 是裁判两侧视图合计的最低预算，避免极端小窗口下
	// 视图被裁得只剩标题。
	readerJudgeMinTotalRunes = 6000
)

// readerOutputReserveTokens 返回给「单次输出」预留的 token 数。
func readerOutputReserveTokens(windowTokens, maxOutputTokens int) int {
	if windowTokens <= 0 {
		windowTokens = readerDefaultContextWindowTokens
	}
	out := maxOutputTokens
	if out <= 0 {
		out = readerDefaultOutputReserveTokens
	}
	// 输出上限最多吃掉窗口的 45%，保证输入侧至少还有一半空间。
	if capOut := windowTokens * 45 / 100; out > capOut {
		out = capOut
	}
	if out < 0 {
		out = 0
	}
	return out
}

// readerUsableInputTokens 返回扣掉输出预留与提示词之后的可用输入 token。
func readerUsableInputTokens(windowTokens, maxOutputTokens, promptTokens int) int {
	if windowTokens <= 0 {
		windowTokens = readerDefaultContextWindowTokens
	}
	if promptTokens < 0 {
		promptTokens = 0
	}
	usable := windowTokens - readerOutputReserveTokens(windowTokens, maxOutputTokens) - promptTokens
	// 小窗口或提示词过长时给一个兜底，不允许负数预算。
	if usable < 2048 {
		usable = windowTokens / 4
	}
	if usable < 1024 {
		usable = 1024
	}
	return usable
}

// readerJudgeTotalRunesForConfig 计算裁判调用「两边任务证据视图合计」的字符预算。
// 返回的是两侧合计值，调用方按 /2 分给发起方与候选；若拆分不均，剩余 1 个
// 字符留给发起方即可（可忽略）。promptTokens 传裁判系统提示词 + 包装文案的
// 保守 token 估算（按字符数估）。
func readerJudgeTotalRunesForConfig(windowTokens, maxOutputTokens, promptTokens int) int {
	usable := readerUsableInputTokens(windowTokens, maxOutputTokens, promptTokens)
	total := int(float64(usable) * readerRunesPerInputToken)
	if total < readerJudgeMinTotalRunes {
		total = readerJudgeMinTotalRunes
	}
	return total
}

// readerGraphToolBudgetRunesForConfig 计算阅读者 read_task_graph 单次返回的
// 字符预算。一次读图结果只是阅读者会话里的一件上下文，拿可用输入窗口的
// 25% 作为它的体积上限，避免一次补读把整轮会话顶爆。
func readerGraphToolBudgetRunesForConfig(windowTokens, maxOutputTokens int) int {
	usable := readerUsableInputTokens(windowTokens, maxOutputTokens, 2048)
	budget := int(float64(usable) * 0.25 * readerRunesPerInputToken)
	if budget < 3000 {
		budget = 3000
	}
	return budget
}

// readerModelBudgetConfig 返回阅读者角色当前生效的（上下文窗口 token、
// 单次输出上限 token）。优先取阅读者角色的专属绑定，其次取全局活跃配置；
// 都取不到时退回 200K 窗口/默认输出预留，保证纯单测与未配置环境也能用。
func (s *Server) readerModelBudgetConfig() (int, int) {
	if s != nil && s.m != nil && s.m.pg != nil {
		if _, cfg, ok := s.agentBindingProvider("reader"); ok {
			return cfg.CompactionWindow(), cfg.MaxTokens
		}
	}
	if s != nil {
		if _, cfg, ok := s.globalProvider(); ok {
			return cfg.CompactionWindow(), cfg.MaxTokens
		}
	}
	return (agent.Config{}).CompactionWindow(), 0
}

// readerJudgeViewLimits 是某次有界证据视图的条数/正文长度限制。
type readerJudgeViewLimits struct {
	MaxRunes      int
	ReserveRunes  int
	MaxNodes      int
	MaxEdges      int
	MaxHits       int
	MaxIntel      int
	MaxInterfaces int
	NodeBodyMax   int
	NodeBodyBrief int
	Quotas        map[string]int
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// readerJudgeViewLimitsForBudget 以 36k 字符/任务的基线配置为 1.0 倍，按预算
// 等比放大或缩小条数；正文长度按平方根缩放（预算翻倍时更该多放节点而不是把
// 单条正文拉得特别长）。结果全部有上下界，防止极小/极大配置造成失控。
func readerJudgeViewLimitsForBudget(totalRunes int) readerJudgeViewLimits {
	if totalRunes <= 0 {
		totalRunes = readerJudgeViewMaxRunes
	}
	scale := float64(totalRunes) / float64(readerJudgeViewMaxRunes)
	if scale < 0.2 {
		scale = 0.2
	}
	if scale > 6 {
		scale = 6
	}
	sqrt := math.Sqrt(scale)
	quotaBase := readerJudgeKindQuota()
	quotaMin := map[string]int{"goal": 2, "finding": 6, "fact": 4, "intent": 3, "hint": 2, "digest": 2}
	quotaMax := map[string]int{"goal": 8, "finding": 180, "fact": 120, "intent": 60, "hint": 24, "digest": 24}
	quotas := make(map[string]int, len(quotaBase))
	for k, base := range quotaBase {
		lo, ok := quotaMin[k]
		if !ok {
			lo = 1
		}
		hi, ok := quotaMax[k]
		if !ok {
			hi = base * 6
		}
		quotas[k] = clampInt(int(math.Round(float64(base)*scale)), lo, hi)
	}
	return readerJudgeViewLimits{
		MaxRunes:      totalRunes,
		ReserveRunes:  readerJudgeViewReserveRunes,
		MaxNodes:      clampInt(int(math.Round(float64(readerJudgeViewMaxNodes)*scale)), 20, 480),
		MaxEdges:      clampInt(int(math.Round(float64(readerJudgeViewMaxEdges)*scale)), 24, 500),
		MaxHits:       clampInt(int(math.Round(float64(readerJudgeViewMaxHits)*scale)), 10, 160),
		MaxIntel:      clampInt(int(math.Round(float64(readerJudgeViewMaxIntel)*scale)), 14, 300),
		MaxInterfaces: clampInt(int(math.Round(float64(readerJudgeViewMaxInterface)*scale)), 12, 240),
		NodeBodyMax:   clampInt(int(math.Round(float64(readerJudgeViewNodeBodyMax)*sqrt)), 140, 520),
		NodeBodyBrief: clampInt(int(math.Round(float64(readerJudgeViewNodeBodyBrief)*sqrt)), 90, 340),
		Quotas:        quotas,
	}
}
