package server

// 裁判的【有界证据视图】。
//
// 背景：早期版本把两边整张探索图（节点正文/全部边/全部情报）拼给裁判。大任务
// 图可到 7,600 节点 / 1,088 万字符 / 1.65 万条情报，单边约 12.6MB，必然超过
// 模型上下文上限（生产 24h 内 400 context overflow 106 次），小图也会因为
// 每次裁判请求太大而变慢。
//
// 现在不再「读全图」：SQL 只取必要字段并单条限长，按 SQL 重合命中线索 +
// 结论优先级（finding > fact > intent > hint/digest）挑选代表节点，边只保留
// 选中节点之间的，情报只取定向类型与近期明细。36k 字符/任务是默认基线；
// 生产调用按阅读者角色的 LLM 上下文窗口与输出上限动态计算预算（见 reader_budget.go）。
// 裁判只看边界清晰的证据视图；证据不足就低分；确有需要由阅读者按需补读。
// 裁剪统计必须显式写给模型，避免它把「没展示」误判成「不存在」。

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

const (
	// readerJudgeViewMaxRunes 是单任务证据视图的默认基线预算（字符数，不是 token）。
	// 生产预算跟随阅读者角色的 LLM 配置动态计算；这里作为未配置/单测的兜底。
	readerJudgeViewMaxRunes = 36000
	// readerJudgeViewReserveRunes 留给页脚裁剪统计与截断提示。
	readerJudgeViewReserveRunes  = 500
	readerJudgeViewMaxNodes      = 80
	readerJudgeViewMaxEdges      = 120
	readerJudgeViewMaxHits       = 40
	readerJudgeViewMaxIntel      = 70
	readerJudgeViewMaxInterface  = 60
	readerJudgeViewNodeBodyMax   = 340
	readerJudgeViewNodeBodyBrief = 220
)

type readerJudgeNode struct {
	ID        int64
	Kind      string
	State     string
	Body      string
	UpdatedAt time.Time
	Score     int
}

type readerJudgeEdge struct {
	Src   int64
	Rel   string
	Dst   int64
	Score int
}

type readerJudgeIntel struct {
	Kind   string
	Key    string
	Detail string
}

// readerJudgeViewInput 是渲染有界视图所需的全部输入（纯数据，便于单测）。
type readerJudgeViewInput struct {
	TaskID      int64
	TaskName    string
	TaskStatus  string
	Goal        string
	Description string
	KindCounts  map[string]int
	TotalNodes  int
	TotalEdges  int
	TotalIntels int
	IntelCounts map[string]int
	Nodes       []readerJudgeNode
	Edges       []readerJudgeEdge
	IntelLines  []readerJudgeIntel
	Interfaces  []db.TaskInterface
	SharedHits  []readerLinkHit
}

// readerJudgeKindQuota 是每类节点进入裁判视图的配额。
// 结论（finding/fact）优先；goal 数量天然很少；intent/hint/digest 只取少量代表。
func readerJudgeKindQuota() map[string]int {
	return map[string]int{
		"goal":    3,
		"finding": 28,
		"fact":    20,
		"intent":  10,
		"hint":    4,
		"digest":  4,
	}
}

func readerJudgeKindRank(kind string) int {
	switch kind {
	case "goal":
		return 0
	case "finding":
		return 1
	case "fact":
		return 2
	case "intent":
		return 3
	case "hint":
		return 4
	case "digest":
		return 5
	default:
		return 9
	}
}

func readerJudgeKindBaseScore(kind string) int {
	switch kind {
	case "goal":
		return 260
	case "finding":
		return 180
	case "fact":
		return 130
	case "intent":
		return 90
	case "hint":
		return 60
	case "digest":
		return 40
	default:
		return 5
	}
}

func readerJudgeStateBonus(kind, state string) int {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "confirmed", "met":
		return 25
	case "running", "active", "done":
		return 15
	case "open":
		return 8
	case "origin":
		return 5
	case "exhausted", "blocked":
		return 2
	}
	return 0
}

// readerJudgeHitNeedles 从 SQL 命中明细中提取用于正文加权的线索词。
// 只取有区分度的长度 >= 4 的键/路径，避免 "get" "/" 这类噪声命中所有节点。
func readerJudgeHitNeedles(hits []readerLinkHit) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(hits)*2)
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if utf8.RuneCountInString(s) < 4 {
			return
		}
		if seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, h := range hits {
		kind := strings.ToLower(strings.TrimSpace(h.Kind))
		key := strings.TrimSpace(h.Key)
		add(h.MatchKey)
		switch kind {
		case db.IntelKindEndpoint:
			if i := strings.Index(key, " "); i > 0 {
				add(strings.TrimSpace(key[i+1:]))
			} else {
				add(key)
			}
		case db.IntelKindComponent:
			fields := strings.Fields(key)
			if len(fields) > 0 {
				add(fields[0])
			}
		default:
			add(key)
		}
		if len(out) >= 80 {
			break
		}
	}
	return out
}

func readerJudgeNodeScore(n readerJudgeNode, needles []string) int {
	score := readerJudgeKindBaseScore(n.Kind) + readerJudgeStateBonus(n.Kind, n.State)
	body := strings.ToLower(n.Body)
	matched := 0
	for _, needle := range needles {
		if strings.Contains(body, needle) {
			score += 60
			matched++
			if matched >= 4 {
				break
			}
		}
	}
	return score
}

// selectReaderJudgeNodes 按默认基线配额选代表节点（保留给单测/旧调用）。
func selectReaderJudgeNodes(all []readerJudgeNode, needles []string, maxTotal int) []readerJudgeNode {
	return selectReaderJudgeNodesWithQuotas(all, needles, maxTotal, readerJudgeKindQuota())
}

// selectReaderJudgeNodesWithQuotas 按指定配额选代表节点。返回选中的节点
// （已按类别、分数排序）。
func selectReaderJudgeNodesWithQuotas(all []readerJudgeNode, needles []string, maxTotal int, quota map[string]int) []readerJudgeNode {
	if maxTotal <= 0 {
		maxTotal = readerJudgeViewMaxNodes
	}
	scored := make([]readerJudgeNode, 0, len(all))
	for _, n := range all {
		kind := strings.ToLower(strings.TrimSpace(n.Kind))
		state := strings.ToLower(strings.TrimSpace(n.State))
		if quota[kind] <= 0 {
			continue // begin 或不认识的类型不进裁判视图
		}
		if state == "dismissed" || state == "deleted" || state == "superseded" || state == "abandoned" {
			continue
		}
		n.Kind = kind
		n.State = state
		n.Score = readerJudgeNodeScore(n, needles)
		scored = append(scored, n)
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		if !scored[i].UpdatedAt.Equal(scored[j].UpdatedAt) {
			return scored[i].UpdatedAt.After(scored[j].UpdatedAt)
		}
		return scored[i].ID < scored[j].ID
	})
	taken := map[string]int{}
	selected := make([]readerJudgeNode, 0, maxTotal)
	for _, n := range scored {
		if len(selected) >= maxTotal {
			break
		}
		if taken[n.Kind] >= quota[n.Kind] {
			continue
		}
		taken[n.Kind]++
		selected = append(selected, n)
	}
	sort.SliceStable(selected, func(i, j int) bool {
		ri, rj := readerJudgeKindRank(selected[i].Kind), readerJudgeKindRank(selected[j].Kind)
		if ri != rj {
			return ri < rj
		}
		if selected[i].Score != selected[j].Score {
			return selected[i].Score > selected[j].Score
		}
		return selected[i].ID < selected[j].ID
	})
	return selected
}

type judgeViewWriter struct {
	b    strings.Builder
	used int
	max  int
}

func (w *judgeViewWriter) addLine(line string) bool {
	line = redact.TestMethod(strings.TrimRight(line, "\r\n"))
	n := utf8.RuneCountInString(line) + 1
	if w.used+n > w.max {
		return false
	}
	w.b.WriteString(line)
	w.b.WriteByte('\n')
	w.used += n
	return true
}

func (w *judgeViewWriter) addBlock(title string, lines []string) int {
	if len(lines) == 0 {
		return 0
	}
	if !w.addLine(title) {
		return 0
	}
	written := 0
	for _, ln := range lines {
		if !w.addLine(ln) {
			break
		}
		written++
	}
	if written < len(lines) {
		_ = w.addLine(fmt.Sprintf("- …本块另有 %d 行因视图预算裁剪", len(lines)-written))
	}
	return written
}

// addBlockWithin 给单个内容块设一个子预算：最多只允许用到 w.used+share，
// 保证节点块不会把后面的边、情报表全部挤掉；块没用完的额度自然回流给后块。
func (w *judgeViewWriter) addBlockWithin(share int, title string, lines []string) int {
	if share <= 0 {
		return 0
	}
	oldMax := w.max
	if capMax := w.used + share; capMax < oldMax {
		w.max = capMax
	}
	n := w.addBlock(title, lines)
	w.max = oldMax
	return n
}

func readerJudgeKindCounts(kindCounts map[string]int) string {
	order := []string{"goal", "finding", "fact", "intent", "hint", "digest"}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		if kindCounts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, kindCounts[k]))
		}
	}
	if len(parts) == 0 {
		return "无"
	}
	return strings.Join(parts, "、")
}

func readerJudgeIntelKindSummary(counts map[string]int) string {
	order := []string{db.IntelKindCredential, db.IntelKindEndpoint, db.IntelKindVuln, db.IntelKindComponent}
	parts := make([]string, 0, len(order))
	total := 0
	for _, k := range order {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
			total += counts[k]
		}
	}
	if total == 0 {
		return "无（资产类不展示）"
	}
	return strings.Join(parts, "、")
}

// buildReaderJudgeViewText 是默认预算入口（保留给单测/旧调用）。
func buildReaderJudgeViewText(in readerJudgeViewInput) string {
	return buildReaderJudgeViewTextWithBudget(in, readerJudgeViewMaxRunes)
}

// readerJudgeInterfaceLines 把按主机拆行的任务接口表渲染成紧凑文本；优先展示与
// 本次机械命中相关的接口，其次人工/执行者登记的接口，再按更新时间。
func formatInterfaceParamsCompact(it db.TaskInterface) string {
	if len(it.ParamDetails) > 0 {
		parts := make([]string, 0, len(it.ParamDetails))
		for _, p := range it.ParamDetails {
			meta := make([]string, 0, 6)
			if p.In != "" {
				meta = append(meta, p.In)
			}
			if p.Type != "" {
				meta = append(meta, p.Type)
			}
			if p.Required {
				meta = append(meta, "必填")
			}
			if p.Description != "" {
				meta = append(meta, p.Description)
			}
			if p.Example != "" {
				meta = append(meta, "例:"+p.Example)
			}
			if len(meta) == 0 {
				parts = append(parts, p.Name)
			} else {
				parts = append(parts, p.Name+"("+strings.Join(meta, "/")+")")
			}
		}
		return clipText(strings.Join(parts, "；"), 240)
	}
	if len(it.Params) > 0 {
		return clipText(strings.Join(it.Params, ","), 100)
	}
	return ""
}

func readerJudgeInterfaceLines(ifaces []db.TaskInterface, shared []readerLinkHit, max int) []string {
	if len(ifaces) == 0 || max <= 0 {
		return nil
	}
	needles := readerJudgeHitNeedles(shared)
	arr := append([]db.TaskInterface(nil), ifaces...)
	score := func(it db.TaskInterface) int {
		s := 0
		if it.Source == "agent" {
			s += 20
		}
		body := strings.ToLower(it.Host + " " + it.Method + " " + it.Path + " " + it.Purpose)
		for _, nd := range needles {
			if strings.Contains(body, nd) {
				s += 50
			}
		}
		return s
	}
	sort.SliceStable(arr, func(i, j int) bool {
		si, sj := score(arr[i]), score(arr[j])
		if si != sj {
			return si > sj
		}
		if !arr[i].UpdatedAt.Equal(arr[j].UpdatedAt) {
			return arr[i].UpdatedAt.After(arr[j].UpdatedAt)
		}
		return arr[i].ID < arr[j].ID
	})
	if len(arr) > max {
		arr = arr[:max]
	}
	lines := make([]string, 0, len(arr))
	for _, it := range arr {
		line := fmt.Sprintf("- %s %s %s | 用途：%s", clipText(it.Host, 60), strings.ToUpper(it.Method), clipText(it.Path, 100), clipText(it.Purpose, 60))
		if it.UsageNotes != "" {
			line += " | 用法：" + clipText(it.UsageNotes, 120)
		}
		if ps := formatInterfaceParamsCompact(it); ps != "" {
			line += " | 参数：" + ps
		}
		if len(it.StatusCodes) > 0 {
			parts := make([]string, 0, len(it.StatusCodes))
			for _, c := range it.StatusCodes {
				parts = append(parts, fmt.Sprintf("%d", c))
			}
			line += " | 状态：" + strings.Join(parts, ",")
		}
		if it.AuthRequired != nil {
			if *it.AuthRequired {
				line += " | 需登录"
			} else {
				line += " | 免登录"
			}
		}
		if it.AuthDetail != "" {
			line += "（" + clipText(it.AuthDetail, 80) + "）"
		}
		if it.RequestExample != "" {
			line += " | 请求示例：" + clipText(it.RequestExample, 140)
		}
		if it.ResponseExample != "" {
			line += " | 响应示例：" + clipText(it.ResponseExample, 100)
		}
		if it.Evidence != "" {
			line += " | 证据：" + clipText(it.Evidence, 80)
		}
		if it.Source == "agent" {
			line += " | 执行登记"
		} else {
			line += " | 自动抽取"
		}
		lines = append(lines, line)
	}
	return lines
}

// buildReaderJudgeViewTextWithBudget 是纯函数：输入任务/图/情报数据与本次
// 字符预算（由 LLM 配置动态算出），输出有界证据视图。保证输出字符数不超过
// maxRunes。
func buildReaderJudgeViewTextWithBudget(in readerJudgeViewInput, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = readerJudgeViewMaxRunes
	}
	limits := readerJudgeViewLimitsForBudget(maxRunes)
	totalRunes := maxRunes
	w := &judgeViewWriter{max: totalRunes - limits.ReserveRunes}
	if w.max < 1000 {
		w.max = totalRunes
	}

	// 头部：任务元信息与全图统计（截断目标/描述）。
	w.addLine(fmt.Sprintf("任务#%d「%s」状态=%s", in.TaskID, clipText(in.TaskName, 80), clipText(in.TaskStatus, 24)))
	w.addLine("目标：" + clipText(in.Goal, 720))
	if d := strings.TrimSpace(in.Description); d != "" {
		w.addLine("描述：" + clipText(d, 480))
	}
	w.addLine(fmt.Sprintf("全图统计：节点 %d（%s）；边 %d；情报 %d（非资产：%s）。",
		in.TotalNodes, readerJudgeKindCounts(in.KindCounts), in.TotalEdges, in.TotalIntels, readerJudgeIntelKindSummary(in.IntelCounts)))
	w.addLine("说明：本视图是【有界证据裁判视图】，不是全量图；按机械比对线索与结论优先级选入代表节点、相关边和定向情报。未展示不等于不存在，证据不足请给低分。")

	// 1) SQL 重合命中明细（优先展示分值最高的若干条，用来解释为什么这对任务成为候选）。
	if len(in.SharedHits) > 0 {
		hits := append([]readerLinkHit{}, in.SharedHits...)
		sort.SliceStable(hits, func(i, j int) bool {
			if hits[i].Score != hits[j].Score {
				return hits[i].Score > hits[j].Score
			}
			ki, kj := strings.ToLower(hits[i].Kind), strings.ToLower(hits[j].Kind)
			if ki != kj {
				return ki < kj
			}
			return hits[i].Key < hits[j].Key
		})
		lines := make([]string, 0, limits.MaxHits)
		for _, h := range hits {
			if len(lines) >= limits.MaxHits {
				break
			}
			lines = append(lines, fmt.Sprintf("- %s %s（命中方式 %s，分值 %.2f）",
				clipText(h.Kind, 20), clipText(h.Key, 120), clipText(h.Match, 12), h.Score))
		}
		title := fmt.Sprintf("机械比对命中（共 %d 条，展示前 %d 条）：", len(in.SharedHits), len(lines))
		// 命中明细最多吃掉可用空间的 15%，避免把代表节点挤没。
		share := (w.max - w.used) * 15 / 100
		if share < 200 {
			share = 200
		}
		w.addBlockWithin(share, title, lines)
	}

	// 2) 代表节点。
	selected := selectReaderJudgeNodesWithQuotas(in.Nodes, readerJudgeHitNeedles(in.SharedHits), limits.MaxNodes, limits.Quotas)
	nodeLines := make([]string, 0, len(selected))
	nodeScore := make(map[int64]int, len(selected))
	for _, n := range selected {
		nodeScore[n.ID] = n.Score
		maxBody := limits.NodeBodyMax
		if n.Kind == "intent" || n.Kind == "hint" || n.Kind == "digest" {
			maxBody = limits.NodeBodyBrief
		}
		nodeLines = append(nodeLines, fmt.Sprintf("- [%s#%d%s] %s", n.Kind, n.ID, stateSuffix(n.State), clipText(n.Body, maxBody)))
	}
	nodeTitle := fmt.Sprintf("代表节点（按重合线索/结论优先级/时间选入 %d/%d）：", len(selected), len(in.Nodes))
	// 节点块最多占当前剩余空间的 52%，给边和情报留出固定位置。
	nodeShare := (w.max - w.used) * 52 / 100
	nodeWritten := w.addBlockWithin(nodeShare, nodeTitle, nodeLines)

	// 3) 只保留选中节点之间的边，避免大图边表淹没上下文。
	selectedSet := make(map[int64]bool, len(selected))
	for _, n := range selected {
		selectedSet[n.ID] = true
	}
	edges := make([]readerJudgeEdge, 0)
	for _, e := range in.Edges {
		if !selectedSet[e.Src] || !selectedSet[e.Dst] {
			continue
		}
		e.Score = nodeScore[e.Src] + nodeScore[e.Dst]
		edges = append(edges, e)
	}
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].Score != edges[j].Score {
			return edges[i].Score > edges[j].Score
		}
		if edges[i].Src != edges[j].Src {
			return edges[i].Src < edges[j].Src
		}
		return edges[i].Dst < edges[j].Dst
	})
	edgeLines := make([]string, 0, limits.MaxEdges)
	for _, e := range edges {
		if len(edgeLines) >= limits.MaxEdges {
			break
		}
		edgeLines = append(edgeLines, fmt.Sprintf("- %d -%s-> %d", e.Src, clipText(e.Rel, 40), e.Dst))
	}

	// 4) 情报：只展示定向类型与近期/代表明细，不加载全部 1.6 万条。
	intelLines := make([]string, 0, limits.MaxIntel)
	for _, it := range in.IntelLines {
		if len(intelLines) >= limits.MaxIntel {
			break
		}
		line := fmt.Sprintf("- %s %s", clipText(it.Kind, 20), clipText(it.Key, 120))
		if d := strings.TrimSpace(it.Detail); d != "" {
			line += " | " + clipText(d, 120)
		}
		intelLines = append(intelLines, line)
	}
	ifaceLines := readerJudgeInterfaceLines(in.Interfaces, in.SharedHits, limits.MaxInterfaces)

	// 接口表、边与情报分剩余空间。接口表是「业务用途+按主机拆行」的事实底座，
	// 优先给它；三块都有时：边 15%、接口表 50%、情报 35%。
	avail := w.max - w.used
	if avail < 0 {
		avail = 0
	}
	edgeShare, ifaceShare, intelShare := 0, 0, 0
	hasEdges, hasIntel, hasIface := len(edgeLines) > 0, len(intelLines) > 0, len(ifaceLines) > 0
	switch {
	case hasEdges && hasIface && hasIntel:
		edgeShare = avail * 15 / 100
		ifaceShare = avail * 50 / 100
		intelShare = avail - edgeShare - ifaceShare
	case hasIface && hasIntel:
		ifaceShare = avail * 55 / 100
		intelShare = avail - ifaceShare
	case hasEdges && hasIface:
		edgeShare = avail * 20 / 100
		ifaceShare = avail - edgeShare
	case hasIface:
		ifaceShare = avail
	case hasEdges && hasIntel:
		edgeShare = avail * 25 / 100
		intelShare = avail - edgeShare
	case hasEdges:
		edgeShare = avail
	case hasIntel:
		intelShare = avail
	}
	edgeTitle := fmt.Sprintf("相关边（选中节点间 %d 条，展示 %d 条；全图 %d 条）：", len(edges), len(edgeLines), in.TotalEdges)
	edgeWritten := w.addBlockWithin(edgeShare, edgeTitle, edgeLines)
	ifaceTitle := fmt.Sprintf("接口表（按主机一行，共 %d 行，展示 %d 行；用途为执行者/规划者登记或抽取器兜底）：", len(in.Interfaces), len(ifaceLines))
	ifaceWritten := w.addBlockWithin(ifaceShare, ifaceTitle, ifaceLines)
	intelTitle := fmt.Sprintf("情报明细（非资产 %d 条，定向选入 %d 条展示 %d 条）：",
		in.TotalIntels-countMapNonAsset(in.IntelCounts, in.TotalIntels), len(in.IntelLines), len(intelLines))
	intelWritten := w.addBlockWithin(intelShare, intelTitle, intelLines)

	footer := fmt.Sprintf("[有界视图裁剪统计] 节点展示 %d/%d；边展示 %d/%d（候选边 %d）；接口表展示 %d/%d；情报展示 %d/%d（定向取数 %d）。未展示≠不存在，需要时请阅读者用 read_task_graph 按节点类型分批读取、指定 node_ids 或 before_id 补证。",
		nodeWritten, len(in.Nodes), edgeWritten, in.TotalEdges, len(edges), ifaceWritten, len(in.Interfaces), intelWritten,
		in.TotalIntels, len(in.IntelLines))
	// 页脚允许使用预留预算；若仍放不下则截断正文兜底。
	w.max = totalRunes
	if !w.addLine(footer) {
		out := w.b.String()
		return truncateRunes(out, totalRunes-120) + "\n[视图预算已满，裁剪统计省略]"
	}
	out := w.b.String()
	if utf8.RuneCountInString(out) > totalRunes {
		out = truncateRunes(out, totalRunes)
	}
	return out
}

func countMapNonAsset(counts map[string]int, fallbackTotal int) int {
	n := 0
	for k, v := range counts {
		if k != db.IntelKindAsset {
			n += v
		}
	}
	if n > 0 {
		return n
	}
	// 没有任何非资产计数时，把 fallback 视为全为非资产（避免负数的展示口径）。
	return fallbackTotal
}

// readerJudgeSharedHits 读取 (taskID, candID) 的 SQL 命中明细。若任务还没落
// candidate 行（例如测试直接调用裁判），返回 nil，视图仍可正常渲染。
func (s *Server) readerJudgeSharedHits(ctx context.Context, taskID, candID int64) []readerLinkHit {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || candID <= 0 {
		return nil
	}
	link, err := s.m.pg.TaskIntelLinkFor(ctx, taskID, candID)
	if err != nil || link == nil || len(link.Matched) == 0 {
		return nil
	}
	var hits []readerLinkHit
	if err := json.Unmarshal(link.Matched, &hits); err != nil {
		return nil
	}
	return hits
}

// readerTaskGraphText 构造某任务给裁判看的有界证据视图（默认 36k 预算，
// 保留给单测/旧调用）。
func (s *Server) readerTaskGraphText(ctx context.Context, taskID int64, shared []readerLinkHit) string {
	return s.readerTaskGraphTextWithBudget(ctx, taskID, shared, readerJudgeViewMaxRunes)
}

// readerTaskGraphTextWithBudget 按指定单任务字符预算构造有界证据视图。
// 预算由裁判调用方根据阅读者角色的 LLM 配置算出后传入。
func (s *Server) readerTaskGraphTextWithBudget(ctx context.Context, taskID int64, shared []readerLinkHit, maxRunes int) string {
	pg := s.m.pg
	if pg == nil || taskID <= 0 {
		return ""
	}
	if maxRunes <= 0 {
		maxRunes = readerJudgeViewMaxRunes
	}
	limits := readerJudgeViewLimitsForBudget(maxRunes)
	t, err := pg.GetTask(taskID)
	if err != nil || t == nil {
		return ""
	}
	in := readerJudgeViewInput{
		TaskID: taskID, TaskName: strings.TrimSpace(t.Name), TaskStatus: t.Status,
		Goal: t.Goal, Description: t.Description, SharedHits: shared,
		KindCounts: map[string]int{}, IntelCounts: map[string]int{},
	}

	// 节点：必要字段 + 单条限长（先 left 到 2400 字符再按业务优先级裁剪），不把
	// 整个 JSON payload 拉进内存。
	rows, qerr := pg.QueryContext(ctx, `
SELECT id, kind, COALESCE(state,''),
       left(COALESCE(payload->>'summary', payload->>'text', payload::text), 2400),
       COALESCE(updated_at, created_at, now())
FROM exploration_nodes WHERE exploration_id=$1`, t.ExplorationID)
	if qerr == nil {
		defer rows.Close()
		for rows.Next() {
			var n readerJudgeNode
			if err := rows.Scan(&n.ID, &n.Kind, &n.State, &n.Body, &n.UpdatedAt); err != nil {
				continue
			}
			in.TotalNodes++
			in.KindCounts[n.Kind]++
			in.Nodes = append(in.Nodes, n)
		}
	}

	// 边：规模可控地一次读出（只取三个标量列），渲染时再按选中节点过滤/限条。
	erows, eerr := pg.QueryContext(ctx, `
SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id=$1 ORDER BY created_at, src_id LIMIT 50000`, t.ExplorationID)
	if eerr == nil {
		defer erows.Close()
		for erows.Next() {
			var e readerJudgeEdge
			if err := erows.Scan(&e.Src, &e.Rel, &e.Dst); err != nil {
				continue
			}
			in.TotalEdges++
			in.Edges = append(in.Edges, e)
		}
	}

	// 情报计数。
	if crows, cerr := pg.QueryContext(ctx, `
SELECT kind, count(*) FROM task_intel WHERE task_id=$1 GROUP BY kind`, taskID); cerr == nil {
		for crows.Next() {
			var kind string
			var n int
			if err := crows.Scan(&kind, &n); err != nil {
				continue
			}
			in.IntelCounts[kind] = n
			in.TotalIntels += n
		}
		crows.Close()
	}

	// 情报明细：按预算分配定向取数（接口最多、凭据/组件次之、漏洞少量），
	// 近优先 + id 倒序，避免加载全部 1.6 万条。
	intelBudget := limits.MaxIntel
	intelQuotas := []struct {
		kind  string
		limit int
	}{
		{db.IntelKindCredential, clampInt(intelBudget*16/100, 3, 60)},
		{db.IntelKindEndpoint, clampInt(intelBudget*65/100, 10, 220)},
		{db.IntelKindVuln, clampInt(intelBudget*8/100, 2, 40)},
		{db.IntelKindComponent, clampInt(intelBudget*15/100, 4, 60)},
	}
	for _, q := range intelQuotas {
		irows, ierr := pg.QueryContext(ctx, `
SELECT kind, key, COALESCE(value,''), COALESCE(detail::text,'{}')
FROM task_intel WHERE task_id=$1 AND kind=$2
ORDER BY updated_at DESC, id DESC LIMIT $3`, taskID, q.kind, q.limit)
		if ierr != nil {
			continue
		}
		for irows.Next() {
			var it readerJudgeIntel
			var value string
			if err := irows.Scan(&it.Kind, &it.Key, &value, &it.Detail); err != nil {
				continue
			}
			// 复用 intelDetailText 的字段挑选逻辑：优先 detail 里的 purpose/title/evidence，
			// 没有则退回 value。
			it.Detail = intelDetailText(db.TaskIntel{Kind: it.Kind, Key: it.Key, Value: value, Detail: json.RawMessage(it.Detail)})
			in.IntelLines = append(in.IntelLines, it)
		}
		irows.Close()
	}

	if ifaces, ierr := pg.ListTaskInterfaces(ctx, taskID); ierr == nil {
		in.Interfaces = ifaces
	}
	return buildReaderJudgeViewTextWithBudget(in, maxRunes)
}
