package server

// 阅读者勾连的【机械打分】（V15-SCORE）。
//
// 为什么把 Σ 权重换成 0-100：旧口径是 1.0/0.6/1.2 这类相对分，档位只有
// strong/medium/weak 三档，跨项目与同项目用同一把尺子——而跨项目误迁移的
// 代价明显更高（资产、认证体系、业务语义都可能不同）。换成百分制之后，
// 「同项目 55 进候选 / 跨项目 70 进候选」是两个可以直接调的阈值，模型侧
// 的 60/75 也落在同一量纲上，人看得懂、也能对着历史数据回算。
//
// 打分完全机械：只看命中条数与命中类型，不看模型判断。权重与封顶值如下，
// 封顶是为了防「一个任务 200 个接口」把分数撑满（数量不等于相关性）。

import (
	"fmt"
	"strings"
)

const (
	// 相同接口：归一化后完全相等（method+path）。最强的可迁移信号。
	scoreSameEndpoint = 12
	// 同构接口：参数/版本归一后相等（/api/user/{id} 与 /api/user/123、
	// /apiv2/user/login 与 /api/user/login）。测法同构，略低于完全相同。
	scoreAnalogEndpoint = 6
	// 相似接口：段级相似（同 controller、父子资源、路径模板相近）。
	scoreSimilarEndpoint = 2
	// 相同凭据：同服务同类型（可直接复用登录态）。一条就够可疑。
	scoreCredential = 15
	// 相同资产：同一 host。它只说明「同一个系统」，不说明测法可迁移。
	scoreAsset = 8
	// 相同组件：同名同版本。仅旁证，单独命中不足以进候选。
	scoreComponent = 3

	// 各类封顶（分）。总和超过 100 直接截断。
	capEndpointExact  = 60 // 5 条相同接口
	capEndpointAnalog = 24 // 同构 + 相似共享额度（12 条相似 / 4 条同构）
	capCredential     = 45 // 3 条
	capAsset          = 24 // 3 条
	capComponent      = 15 // 5 条
)

// 进候选的机械分门槛。同项目宽一些（还有项目上下文兜底），跨项目严得多
// （误迁移会把整套打法搬到不同系统上，浪费的是一个任务的时间）。
const (
	readerLinkMinScoreSameProject  = 55
	readerLinkMinScoreCrossProject = 70
)

// mechanicalLinkScore 把候选的命中明细算成 0-100 分，并返回分项计数
// （写进审计 reason，复盘时能解释「为什么是 63 分」）。
//
// 分档按命中方式：exact=归一化完全相等；analog=模糊相似度为 1（参数/版本
// 归一后相等）；similar=其余模糊命中。
func mechanicalLinkScore(hits []readerLinkHit) (int, map[string]int) {
	var exact, analog, similar, cred, asset, comp int
	for _, h := range hits {
		switch h.Kind {
		case "endpoint":
			switch h.Match {
			case "exact":
				exact++
			case "analog":
				analog++
			default:
				similar++
			}
		case "credential":
			cred++
		case "asset":
			asset++
		case "component":
			comp++
		}
	}
	capBy := func(n, per, max int) int {
		if v := n * per; v < max {
			return v
		}
		return max
	}
	// 同构 + 相似共享额度：先给同构，再用剩余额度给相似（都是「接口像」，
	// 分开算等于给两次额度）。
	analogPts := capBy(analog, scoreAnalogEndpoint, capEndpointAnalog)
	similarPts := capBy(similar, scoreSimilarEndpoint, capEndpointAnalog-analogPts)

	score := capBy(exact, scoreSameEndpoint, capEndpointExact) +
		analogPts + similarPts +
		capBy(cred, scoreCredential, capCredential) +
		capBy(asset, scoreAsset, capAsset) +
		capBy(comp, scoreComponent, capComponent)
	if score > 100 {
		score = 100
	}
	return score, map[string]int{
		"endpoint_same": exact, "endpoint_analog": analog, "endpoint_similar": similar,
		"credential": cred, "asset": asset, "component": comp,
	}
}

// scorePartsText 把分项渲染成一行短文本（审计用，例如
// "同接口3 同构0 相似12 凭据0 资产1 组件2"）。
func scorePartsText(score int, parts map[string]int) string {
	segs := make([]string, 0, 6)
	add := func(label, key string) {
		if parts[key] > 0 {
			segs = append(segs, fmt.Sprintf("%s%d", label, parts[key]))
		}
	}
	add("同接口", "endpoint_same")
	add("同构", "endpoint_analog")
	add("相似", "endpoint_similar")
	add("凭据", "credential")
	add("资产", "asset")
	add("组件", "component")
	if len(segs) == 0 {
		return fmt.Sprintf("%d 分", score)
	}
	return fmt.Sprintf("%d 分（%s）", score, strings.Join(segs, " "))
}
