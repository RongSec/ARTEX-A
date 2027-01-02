package server

// 阅读者勾连的【机械打分】（V15-SCORE → V16-BASE）。
//
// 分级不再靠「精确 / 模糊」两档，而是先把路径拆成「业务 base + 接口本体」，
// 再分四类（用户口径，只拆一层）：
//
//	/neikong/user/login  → base=neikong  torso=/user/login
//	/leasing/user/login  → base=leasing  torso=/user/login
//	/api/user/login      → base=api      torso=/user/login（api 是通用 base）
//
//   - 相同接口：归一化后整条路径相等（含 base）；
//   - 相似接口：接口本体相等、base 不同（neikong vs leasing）——同一个业务接口
//     的两套前缀，测法基本可迁移；
//   - 相同 base：base 相同（且不是 api 这类通用 base）、接口本体不同——
//     同一子系统里的另一个接口，只能算弱信号；
//   - 其余：段级相似度 ≥0.6（同 controller、父子资源），最弱一档。
//
// 封顶只为防「一个任务 200 个接口」把分数刷满（数量不等于相关性）；分档本身
// 才是排序依据。凭据与资产各封一条：它们的语义是「能不能直接复用登录态 /
// 是不是同一个系统」，第二条起不提供新信息。

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	scoreSameEndpoint = 12 // 整条路径相等
	scoreSameTorso    = 6  // 接口本体相等、base 不同（相似接口）
	scoreSameBase     = 4  // base 相同、接口本体不同
	scoreSimilarPath  = 2  // 段级相似（同 controller / 父子资源）

	// 相同凭据：一条就够可疑（可直接复用登录态）；相同资产只说明「同一个系统」；
	// 相同组件仅作旁证。
	scoreCredential = 15
	scoreAsset      = 8
	scoreComponent  = 3

	// 封顶（分）。凭据/资产各一条：它们的语义是「可复用登录态 / 同一系统」，
	// 第二条不提供新信息。
	capEndpointExact = 60
	capEndpointTorso = 24
	capEndpointBase  = 16
	capEndpointNear  = 12
	capCredential    = 15 // 一条
	capAsset         = 8  // 一条
	capComponent     = 15
)

// 进候选的机械分门槛。2027-01-02 单项分值整体下调后同步下调：
// 同项目 24 分（约 1.5 条同主机同接口或 2 条同接口异主机）、跨项目 36 分
// （需要两条同主机同接口或等效组合），单条同主机同接口 18 分不再直接入围。
const (
	readerLinkMinScoreSameProject  = 24
	readerLinkMinScoreCrossProject = 36
)

// 手动探测入口（request_reader_links）的探针门槛。
//
// 为什么另一套：锚点路径的 surface 是「本任务当前全部情报」（最多 60 条），
// 55 分门槛等价于「至少 5 条同接口 / 1 凭据 + 若干同构」；而手动入口传的是
// 一段已知攻击面，常常只有一两条，用 55 会被挡成 0 候选——那不是「不相关」，
// 是「问得太窄」。
//
// 探针门槛取「一条相同接口」的分值（12）：有一条精确命中就回候选，剩下的
// 相关性判断交给判官读图。跨项目在这条路上不再加码——加码的是锚点路径
// （70），因为那里是「拿整套攻击面去扫别人」，误命中代价高。
const readerLinkProbeMinScore = scoreSameEndpoint

// 命中档位：写进 readerLinkHit.Match，也是审计里解释分数构成的依据。
const (
	hitTierExact = "exact"   // 相同接口
	hitTierTorso = "torso"   // 相似接口（同本体不同 base）
	hitTierBase  = "base"    // 相同 base
	hitTierNear  = "similar" // 段级相似
)

// classifyHit 判断「候选侧这条接口」相对锚点侧全部接口属于哪一档。
// 返回最高档：exact > torso > base > near。
func classifyHit(anchorKeys []db.IntelKeyRef, candKey string) string {
	candBase, candTorso, candGeneric := db.SplitPathBase(candKey)
	candNorm := strings.ToLower(strings.TrimSpace(candKey))
	best := ""
	for _, k := range anchorKeys {
		if strings.ToLower(strings.TrimSpace(k.Kind)) != db.IntelKindEndpoint {
			continue
		}
		base, torso, generic := db.SplitPathBase(k.Key)
		norm := strings.ToLower(strings.TrimSpace(k.Key))
		if norm == candNorm || (norm == "" && candNorm == "") {
			return hitTierExact
		}
		if torso != "" && torso == candTorso {
			best = hitTierTorso
			continue
		}
		if !generic && !candGeneric && base != "" && base == candBase {
			if best == "" {
				best = hitTierBase
			}
			continue
		}
		if best == "" && db.FuzzyPathScore(k.Key, candKey) >= 0.6 {
			best = hitTierNear
		}
	}
	return best
}

// mechanicalLinkScore 把候选的命中明细算成 0-100 分，并返回分项计数
// （写进审计 reason，复盘时能解释「为什么是 63 分」）。
func mechanicalLinkScore(hits []readerLinkHit) (int, map[string]int) {
	var exact, torso, base, near, cred, asset, comp int
	for _, h := range hits {
		switch h.Kind {
		case "endpoint":
			switch h.Match {
			case hitTierExact:
				exact++
			case hitTierTorso:
				torso++
			case hitTierBase:
				base++
			default:
				near++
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
	score := capBy(exact, scoreSameEndpoint, capEndpointExact) +
		capBy(torso, scoreSameTorso, capEndpointTorso) +
		capBy(base, scoreSameBase, capEndpointBase) +
		capBy(near, scoreSimilarPath, capEndpointNear) +
		capBy(cred, scoreCredential, capCredential) +
		capBy(asset, scoreAsset, capAsset) +
		capBy(comp, scoreComponent, capComponent)
	if score > 100 {
		score = 100
	}
	return score, map[string]int{
		"endpoint_same": exact, "endpoint_torso": torso, "endpoint_base": base, "endpoint_near": near,
		"credential": cred, "asset": asset, "component": comp,
	}
}

// scorePartsText 把分项渲染成一行短文本（审计用，例如
// "63 分（相同接口3 相似接口12 组件1）"）。
func scorePartsText(score int, parts map[string]int) string {
	segs := make([]string, 0, 7)
	add := func(label, key string) {
		if parts[key] > 0 {
			segs = append(segs, fmt.Sprintf("%s%d", label, parts[key]))
		}
	}
	add("相同接口", "endpoint_same")
	add("相似接口", "endpoint_torso")
	add("相同base", "endpoint_base")
	add("路径相近", "endpoint_near")
	add("凭据", "credential")
	add("资产", "asset")
	add("组件", "component")
	if len(segs) == 0 {
		return fmt.Sprintf("%d 分", score)
	}
	return fmt.Sprintf("%d 分（%s）", score, strings.Join(segs, " "))
}
