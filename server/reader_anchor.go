package server

// 阅读者的【锚点】模型（V14-ANCHOR → V15-SCOPE → V16-VIS）。
//
// 一个阅读者、两种范围、同一套流程：
//   - 每 10 分钟（按任务节流）对一个正在运行的任务做一次锚点阅读；
//   - 输入是这个任务【当前全部】情报（接口/凭据/组件/资产），不是增量——
//     增量模型要求每轮新证据，但「A 任务新加的一个接口可能和 B 任务三个月前
//     测过的接口撞上」，只看增量会一直漏；
//   - 比对范围（出向，由本项目开关决定）：同项目全部任务（observer_enabled）
//     + 其它项目（reader_enabled）；对方任务能不能被我读，另由【任务的
//     reader_visible】决定（入向，与项目 reader_enabled 无关）；
//     另外把「本任务采纳过的来源任务」的情报也并进比对输入（它们在别的项目、
//     没开开关，也要能贡献可复用面）；
//   - 机械打分（reader_score.go）先筛：同项目 ≥55、跨项目 ≥70 进候选；
//   - 有候选才起一轮阅读者，消息里直接给 task_id 与候选清单。模型只负责读
//     图、判分、写 hint（≥60 同项目 / ≥75 跨项目，见提示词）。
//
// 「以前挂过的 Hint 不再挂」/「一对任务只判一次」由 SQL 层保证：
//   - queryReaderLinks 在聚合、limit 截断和落 candidate 之前，按
//     task_intel_links 里该锚点已有的任意状态记录（candidate/adopted/dismissed）
//     剔除整对 (task_id, related_task_id)；
//   - 一旦某轮 SQL 比对把 B 选成 A 的候选，B 在 A 的后续整个生命周期都不再
//     进候选（即使后来长出新的命中键）；
//   - 写入层：adopt 检测到已是 adopted 时不重复写 hint。

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// readerAnchor 是一个「要读的任务」：正在跑、且本轮比对后有候选。
type readerAnchor struct {
	TaskID    int64
	ProjectID int64
	TaskName  string
	// Surface 是本轮参与比对的键（锚点自己的 + 被勾连来源的），只用于渲染
	// 「这轮为什么触发」，不参与打分。
	Surface []db.IntelKeyRef
	// LinkedIDs 是被勾连来源任务（它们的情报也进了比对）。
	LinkedIDs []int64
	// Cands 是仍需判定的候选（已按范围门槛过滤、已排除 A 历史上出现过的任何 pair）。
	Cands []readerLinkCandidate
	// Scopes 是本轮实际生效的视角（跨任务 / 跨项目），渲染给模型看。
	Scopes []string
}

// readerAnchorInterval 是同一个任务两次锚点阅读的最小间隔。
// 用户口径：任务开始 10 分钟后触发一次，之后每 10 分钟一个窗口，窗口内累计
// 的图变更合并到下一次。10 分钟是「够攒出一批可比对的变化」与「不把 worker
// 的模型配额挤掉」之间的折中。
const readerAnchorInterval = 10 * time.Minute

// readerAnchorMaxPerTick 是一次 tick 最多起几轮阅读者（按候选分从高到低）。
// 20 个任务同时到期时不能一次起 20 轮：一轮要读两张图 + 一次裁判调用。
const readerAnchorMaxPerTick = 3

// readerAnchorMaxKeys 是单个锚点参与比对的非接口信号上限（防一次查太宽）。
const readerAnchorMaxKeys = 60

// readerAnchorMaxInterfaces 是单轮锚点带上限的接口行数：接口表按主机拆行后
// 一个任务可能上百行（生产最多 1 万+），锚点默认全量带上限 200 行，覆盖
// 常见任务；超出的由阅读者手动 request_reader_links 按攻击面补查。
const readerAnchorMaxInterfaces = 200

// readerAnchorMaxRowsRender 是触发消息里最多列几行比对输入。
const readerAnchorMaxRowsRender = 12

// buildReaderAnchors 找出本轮该读的锚点。now 由调用方传入（便于测试）。
//
// 纯服务端动作，不调模型：这就是「到点就 SQL 比对」。
func (s *Server) buildReaderAnchors(ctx context.Context, now time.Time) ([]readerAnchor, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	running, err := s.m.pg.RunningTaskRefs(ctx)
	if err != nil {
		return nil, err
	}
	if len(running) == 0 {
		return nil, nil
	}
	var out []readerAnchor
	for _, rt := range running {
		// DB 只能给出「已准入、没排队、没暂停、非终态」的候选，里面还混着
		// 重启前「已认领未准入」和崩溃残留的行；真给它们起阅读者只是白烧一轮
		// 模型，所以再按 engine 实况确认一次。
		if !s.taskLive(rt.ID) {
			continue
		}
		// 10 分钟节流：还没到窗口就跳过，不查库、不比对。
		if rt.LastReaderAt.Valid && now.Sub(rt.LastReaderAt.Time) < readerAnchorInterval {
			continue
		}
		a, ok := s.buildOneAnchor(ctx, rt)
		if !ok {
			// 没有候选也要记一次「读过」：否则每 5s tick 都会重新扫一遍 SQL。
			_ = s.m.pg.MarkTaskReaderRun(ctx, rt.ID)
			continue
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return topCandidateScore(out[i]) > topCandidateScore(out[j])
	})
	if len(out) > readerAnchorMaxPerTick {
		out = out[:readerAnchorMaxPerTick]
	}
	return out, nil
}

// buildOneAnchor 对一个任务做完整比对（同项目 + 跨项目 + 勾连来源）。
func (s *Server) buildOneAnchor(ctx context.Context, rt db.RunningTaskRef) (readerAnchor, bool) {
	ownIfaces, ownSignals, err := s.anchorIndexInput(ctx, rt.ID)
	if err != nil || (len(ownIfaces) == 0 && len(ownSignals) == 0) {
		return readerAnchor{}, false
	}
	// 勾连来源：它们的接口/凭据/组件也进比对面（来源项目没开开关也能贡献）。
	linked := s.adoptedSourceIDs(ctx, rt.ID)
	var linkedHit []int64
	ifaces := append([]db.TaskInterface{}, ownIfaces...)
	signals := append([]db.IntelKeyRef{}, ownSignals...)
	for _, id := range linked {
		if2, s2, lerr := s.anchorIndexInput(ctx, id)
		if lerr != nil || (len(if2) == 0 && len(s2) == 0) {
			continue
		}
		ifaces = append(ifaces, if2...)
		signals = append(signals, s2...)
		linkedHit = append(linkedHit, id)
	}
	if len(ifaces) > readerAnchorMaxInterfaces {
		ifaces = ifaces[:readerAnchorMaxInterfaces]
	}
	if len(signals) > readerAnchorMaxKeys {
		signals = signals[:readerAnchorMaxKeys]
	}
	if len(ifaces) == 0 && len(signals) == 0 {
		return readerAnchor{}, false
	}
	// 触发消息里展示的 surface：优先复用旧 intelKeyRefs 的可读键，不够用接口补齐。
	surfRows, _ := s.m.pg.TaskIntelForTask(ctx, rt.ID)
	keys := intelKeyRefs(surfRows, readerAnchorMaxRowsRender)
	if len(keys) == 0 {
		for _, it := range ifaces {
			keys = append(keys, db.IntelKeyRef{Kind: db.IntelKindEndpoint, Key: it.Method + " " + it.Path})
			if len(keys) >= readerAnchorMaxRowsRender {
				break
			}
		}
	}

	cands := make([]readerLinkCandidate, 0, 6)
	seen := map[int64]bool{}
	var scopes []string
	// 两个视角是独立的开关（用户口径：视角不同，不是同一件事）：
	//   - 跨任务（observer_enabled）：本项目内任务互相比对；
	//   - 跨项目（reader_enabled）  ：本项目去读别人的任务；
	//   反过来「别人能不能读我」由任务级 reader_visible 决定（V16-VIS）。
	obsOn, ownCrossOn := s.projectReaderSwitches(ctx, rt.ProjectID)
	if obsOn {
		if q, qerr := s.queryReaderLinksIndexed(ctx, rt.ProjectID, rt.ID, ifaces, signals, false, readerLinkDefaultLimit, 0); qerr == nil {
			for _, c := range q.Cands {
				if !seen[c.TaskID] {
					seen[c.TaskID] = true
					cands = append(cands, c)
				}
			}
			if len(q.Cands) > 0 {
				scopes = append(scopes, "跨任务")
			}
		}
	}
	if ownCrossOn {
		if q, qerr := s.queryReaderLinksIndexed(ctx, rt.ProjectID, rt.ID, ifaces, signals, true, readerLinkDefaultLimit, 0); qerr == nil {
			for _, c := range q.Cands {
				if !seen[c.TaskID] {
					seen[c.TaskID] = true
					cands = append(cands, c)
				}
			}
			if len(q.Cands) > 0 {
				scopes = append(scopes, "跨项目")
			}
		}
	}
	// queryReaderLinks 已在聚合、limit 截断和落库之前，把 A 历史上任何状态
	// （candidate/adopted/dismissed）出现过的 pair 全部剔除；本轮的候选由它刚
	// 落了 candidate 行供下一轮过滤，所以这里不能再查 TaskIntelLinkFor 把本轮
	// 刚落库的候选当成「以前出现过」而丢掉。
	need := cands
	if len(need) == 0 {
		return readerAnchor{}, false
	}
	// 高分优先，最多 5 个候选进一轮（再多模型也判不完）。
	sort.SliceStable(need, func(i, j int) bool { return need[i].MatchScore > need[j].MatchScore })
	if len(need) > readerLinkDefaultLimit {
		need = need[:readerLinkDefaultLimit]
	}
	return readerAnchor{
		TaskID: rt.ID, ProjectID: rt.ProjectID, TaskName: rt.Name,
		Surface: keys, LinkedIDs: linkedHit, Cands: need, Scopes: scopes,
	}, true
}

// taskLive 判断任务是不是真的在跑：engine 已启动，或它正占着并发槽。
//
// 为什么需要这一步：`RunningTaskRefs` 的 SQL 只能按库里的状态挑候选（非终态 +
// 没排队 + 没暂停），服务重启后遗留的「已认领未准入」行、崩溃残留行都长这样，
// 但它们没有引擎在跑。给它们起锚点阅读＝白烧一轮模型、还白白占掉 tick 配额
// （一轮最多 3 个锚点）。engine 不可用（测试里手工构造的 Server）时按存活处理，
// 保持旧行为。
func (s *Server) taskLive(taskID int64) bool {
	if s == nil || s.engine == nil {
		return true
	}
	id := strconv.FormatInt(taskID, 10)
	if s.engine.Started(id) {
		return true
	}
	if t, ok := s.m.Task(id); ok && t != nil {
		return s.occupiesConcurrencySlot(t)
	}
	return false
}

// adoptedSourceIDs 返回本任务 adopt 过的来源任务 id（只取 out 方向）。
// 用 db.AdoptedRelatedTaskIDs 这一条只读 id 的 SQL，不套 ReaderRefs
// （那是给规划者的富视图，每条 ref 还要算重合接口与五类计数）。
func (s *Server) adoptedSourceIDs(ctx context.Context, taskID int64) []int64 {
	ids, err := s.m.pg.AdoptedRelatedTaskIDs(ctx, taskID)
	if err != nil {
		return nil
	}
	return ids
}

// projectReaderSwitches 读项目的两个阅读开关：
//
//	跨任务 observer_enabled —— 本项目内任务互相比对
//	跨项目 reader_enabled   —— 本项目参与跨项目比对（双向：读别人 + 被读）
//
// 任务没挂项目时两个都按关闭处理：没有项目就没有可比范围。
func (s *Server) projectReaderSwitches(ctx context.Context, projectID int64) (crossTask, crossProject bool) {
	if projectID <= 0 {
		return false, false
	}
	p, err := s.m.pg.GetProject(projectID)
	if err != nil || p == nil {
		return false, false
	}
	return p.ObserverEnabled, p.ReaderEnabled
}

func topCandidateScore(a readerAnchor) float64 {
	if len(a.Cands) == 0 {
		return 0
	}
	return a.Cands[0].MatchScore
}

// readerCandidatesFor 保留给测试与旧调用点：只查同项目，门槛 55。
// 已出现过候选的对由 queryReaderLinks 在 SQL 结果层过滤。
func (s *Server) readerCandidatesFor(ctx context.Context, projectID, anchorTaskID int64, keys []db.IntelKeyRef) []readerLinkCandidate {
	q, err := s.queryReaderLinks(ctx, projectID, anchorTaskID, keys, false, readerLinkDefaultLimit, 0)
	if err != nil {
		return nil
	}
	return q.Cands
}

// intelKeyRefs 把情报行转成比对键（kind+key 去重，按 kind 价值排序后截断）。
func intelKeyRefs(rows []db.TaskIntel, limit int) []db.IntelKeyRef {
	seen := map[string]bool{}
	out := make([]db.IntelKeyRef, 0, len(rows))
	for _, r := range rows {
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		key := strings.TrimSpace(r.Key)
		if kind == "" || key == "" {
			continue
		}
		id := kind + "\x00" + strings.ToLower(key)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, db.IntelKeyRef{Kind: kind, Key: key})
	}
	// 凭据/资产/接口优先：它们才是「可迁移」的信号；组件同名只作旁证。
	weight := func(kind string) int {
		switch kind {
		case db.IntelKindCredential:
			return 4
		case db.IntelKindEndpoint:
			return 3
		case db.IntelKindAsset:
			return 2
		case db.IntelKindVuln:
			return 1
		default:
			return 0
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		wi, wj := weight(out[i].Kind), weight(out[j].Kind)
		if wi != wj {
			return wi > wj
		}
		return out[i].Key < out[j].Key
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// renderReaderAnchorMessage 渲染给阅读者的触发消息：锚点 + 本轮比对输入 + 候选。
// 候选直接给定，模型不需要再调 request_reader_links 现查。
func renderReaderAnchorMessage(a readerAnchor, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n【本次锚点阅读 · 任务 task#%d（项目 #%d）】", a.TaskID, a.ProjectID)
	if n := strings.TrimSpace(a.TaskName); n != "" {
		fmt.Fprintf(&b, " %s", clipText(n, 80))
	}
	fmt.Fprintf(&b, "\n时间：%s（每 %d 分钟一个窗口）", now.Format("2006-01-02 15:04"), int(readerAnchorInterval.Minutes()))
	if len(a.Scopes) > 0 {
		fmt.Fprintf(&b, "\n本轮生效视角：%s（项目开关）", strings.Join(a.Scopes, " + "))
	}
	fmt.Fprintf(&b, "\n参与比对的情报 %d 条（本任务全部 + 勾连来源）：", len(a.Surface))
	shown := a.Surface
	if len(shown) > readerAnchorMaxRowsRender {
		shown = shown[:readerAnchorMaxRowsRender]
	}
	for _, k := range shown {
		fmt.Fprintf(&b, "\n- %s %s", k.Kind, clipText(k.Key, 120))
	}
	if len(a.Surface) > len(shown) {
		fmt.Fprintf(&b, "\n- …另有 %d 条", len(a.Surface)-len(shown))
	}
	if len(a.LinkedIDs) > 0 {
		fmt.Fprintf(&b, "\n其中勾连来源：%s（它们的情报也进了比对）", taskIDList(a.LinkedIDs))
	}
	fmt.Fprintf(&b, "\n\n【特征索引机械分候选（同项目门槛 %d / 跨项目门槛 %d，低于门槛已丢弃；强档≥%d、中档≥%d：同主机同接口 18、同接口异主机 10、同主机 4、凭据 10、同路径异方法 4、参数重叠每项 1 封顶 2、同路径族 2、同组件 2）】",
		readerLinkMinScoreSameProject, readerLinkMinScoreCrossProject, int(readerMatchStrongThreshold), readerLinkMinScoreSameProject)
	for _, c := range a.Cands {
		scope := "跨项目"
		threshold := readerThresholdCrossProject
		if c.ProjectID == a.ProjectID {
			scope, threshold = "同项目", readerThresholdSameProject
		}
		fmt.Fprintf(&b, "\n- task#%d %s（机械分 %.0f，%s，%s，%s，采纳门槛 %d，命中 %d 条）：%s",
			c.TaskID, clipText(c.TaskName, 40), c.MatchScore, c.MatchStrength, c.ScoreParts, scope, threshold, c.HitCount, renderCandidateHits(c.Hits, 4))
	}
	fmt.Fprintf(&b, "\n\n判定方式：对每个候选 judge_related_tasks(task_id=%d, candidate_ids=[...]) 一次判完；"+
		"裁判读两边【有界证据视图】（图摘要+代表节点+相关边+事实+接口表，带全图统计与裁剪说明，不是全量图）并给 score/signal_strength/evidence_trace/plays。"+
		"门槛：同项目 ≥%d 采纳、跨项目 ≥%d 采纳。"+
		"若裁判 missing 非空或证据不足：用 read_task_graph 按候选节点补读，把摘录放 supplement 只对该候选重判一次，不要拉全图。"+
		"采纳必须带 task_id=%d、reason 和 plays（按「一个接口×一种打法」逐条给出，每条 play 写一条独立可消费 hint）。"+
		"★只有证据签名变化才会重新进入候选（新接口/用途/参数/凭据）；同一签名已判过的不重复判。"+
		"★判官 error 的候选留在 candidate 等下轮重试，不要为了清队列 dismiss；低于门槛才 dismiss。"+
		"不要再调 request_reader_links 现查候选。",
		a.TaskID, readerThresholdSameProject, readerThresholdCrossProject, a.TaskID)
	return b.String()
}

// renderCandidateHits 渲染候选的命中明细（最多 n 条，按分值从高到低）。
func renderCandidateHits(hits []readerLinkHit, n int) string {
	hs := append([]readerLinkHit{}, hits...)
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].Score > hs[j].Score })
	if n > 0 && len(hs) > n {
		hs = hs[:n]
	}
	parts := make([]string, 0, len(hs))
	for _, h := range hs {
		parts = append(parts, clipText(h.Kind+" "+h.Key, 90))
	}
	return strings.Join(parts, "、")
}

func taskIDList(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprintf("task#%d", id))
	}
	return strings.Join(parts, "、")
}
