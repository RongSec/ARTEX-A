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
// 「以前挂过的 Hint 不再挂」由两层保证：
//   - SQL 层：候选按 (task_id, related_task_id) 的既有决策过滤，证据没变就不进候选；
//   - 写入层：adopt 检测到已是 adopted 时不重复写 hint。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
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
	// Cands 是仍需判定的候选（已按范围门槛过滤、已排除「判过且证据未变」）。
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

// readerAnchorMaxKeys 是单个锚点参与 SQL 比对的键上限（防一次 JOIN 太宽）。
const readerAnchorMaxKeys = 60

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
	own, err := s.m.pg.TaskIntelForTask(ctx, rt.ID)
	if err != nil || len(own) == 0 {
		return readerAnchor{}, false
	}
	// 勾连来源：它们的情报也进比对输入（来源项目没开 reader_enabled 也能贡献面）。
	linked := s.adoptedSourceIDs(ctx, rt.ID)
	var linkedRows []db.TaskIntel
	var linkedHit []int64
	for _, id := range linked {
		rows, lerr := s.m.pg.TaskIntelForTask(ctx, id)
		if lerr != nil || len(rows) == 0 {
			continue
		}
		linkedRows = append(linkedRows, rows...)
		linkedHit = append(linkedHit, id)
	}
	keys := intelKeyRefs(append(append([]db.TaskIntel{}, own...), linkedRows...), readerAnchorMaxKeys)
	if len(keys) == 0 {
		return readerAnchor{}, false
	}

	cands := make([]readerLinkCandidate, 0, 6)
	seen := map[int64]bool{}
	var scopes []string
	// 两个视角是独立的开关（用户口径：视角不同，不是同一件事）：
	//   - 跨任务（observer_enabled）：本项目内任务互相比对；
	//   - 跨项目（reader_enabled）  ：本项目去读别人的任务；
	//   反过来「别人能不能读我」由任务级 reader_visible 决定（V16-VIS，
	//   项目改动会级联写任务列），SQL 侧已经按它过滤。
	obsOn, ownCrossOn := s.projectReaderSwitches(ctx, rt.ProjectID)
	if obsOn {
		if q, qerr := s.queryReaderLinks(ctx, rt.ProjectID, rt.ID, keys, false, readerLinkDefaultLimit, 0); qerr == nil {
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
		if q, qerr := s.queryReaderLinks(ctx, rt.ProjectID, rt.ID, keys, true, readerLinkDefaultLimit, 0); qerr == nil {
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
	// 只留「还需要判」的对：判过且命中键没变的，正则层就挡掉。
	need := make([]readerLinkCandidate, 0, len(cands))
	for _, c := range cands {
		prev, perr := s.m.pg.TaskIntelLinkFor(ctx, rt.ID, c.TaskID)
		if perr != nil {
			continue
		}
		if !linkNeedsRejudge(prev, c) {
			continue
		}
		// 方案 A（2026-12-15 用户拍板）：已 adopted 的 pair 出现新命中时，
		// 不再调判官重读两张完整图（此前同一 pair 重复判 16 次、最高 157 次），
		// 直接把新命中并入 matched。
		if prev != nil && prev.Decision == "adopted" && s.extendAdoptedLink(ctx, rt.ID, c, prev) {
			continue
		}
		need = append(need, c)
	}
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
func (s *Server) readerCandidatesFor(ctx context.Context, projectID, anchorTaskID int64, keys []db.IntelKeyRef) []readerLinkCandidate {
	q, err := s.queryReaderLinks(ctx, projectID, anchorTaskID, keys, false, readerLinkDefaultLimit, 0)
	if err != nil {
		return nil
	}
	out := make([]readerLinkCandidate, 0, len(q.Cands))
	for _, c := range q.Cands {
		prev, perr := s.m.pg.TaskIntelLinkFor(ctx, anchorTaskID, c.TaskID)
		if perr != nil {
			continue
		}
		if linkNeedsRejudge(prev, c) {
			out = append(out, c)
		}
	}
	return out
}

// extendAdoptedLink 把「已 adopted」pair 的新命中并入 task_intel_links.matched，
// 不调判官。返回 true 表示已处理（无需再判）；false 走原 judge 路径。
// 这是方案 A：已相关任务图变更时不再重读双图重新打分——SQL 归一化命中本身
// 就是「同一个接口/凭据/资产又对上了」的证据，没必要再让 LLM 判一遍分数。
func (s *Server) extendAdoptedLink(ctx context.Context, taskID int64, c readerLinkCandidate, prev *db.TaskIntelLink) bool {
	if prev == nil || prev.Decision != "adopted" || len(c.Hits) == 0 {
		return false
	}
	var old []readerLinkHit
	if len(prev.Matched) > 0 {
		_ = json.Unmarshal(prev.Matched, &old)
	}
	seen := make(map[string]bool, len(old))
	merged := append([]readerLinkHit{}, old...)
	for _, h := range old {
		seen[strings.ToLower(strings.TrimSpace(h.Kind))+"\x00"+strings.ToLower(strings.TrimSpace(h.Key))] = true
	}
	added := 0
	for _, h := range c.Hits {
		k := strings.ToLower(strings.TrimSpace(h.Kind)) + "\x00" + strings.ToLower(strings.TrimSpace(h.Key))
		if seen[k] {
			continue
		}
		seen[k] = true
		merged = append(merged, h)
		added++
	}
	if added == 0 {
		return false
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return false
	}
	if _, err := s.m.pg.SaveTaskIntelLink(ctx, db.TaskIntelLink{
		ProjectID: prev.ProjectID, TaskID: taskID, RelatedTaskID: c.TaskID,
		Decision: "adopted", Reason: prev.Reason, Matched: raw, DecidedBy: prev.DecidedBy,
		MatchStrength: c.MatchStrength, MatchScore: c.MatchScore, MatchHits: c.HitCount,
		RelevanceScore: prev.RelevanceScore, RelevanceStrength: prev.RelevanceStrength, Chains: prev.Chains,
	}); err != nil {
		log.Printf("[reader] 已采纳 pair %d↔%d 新命中并入失败（回退判官）: %v", taskID, c.TaskID, err)
		return false
	}
	log.Printf("[reader] 已采纳 pair %d↔%d 新增 %d 条命中并入 matched（跳过判官）", taskID, c.TaskID, added)
	return true
}

// linkNeedsRejudge 判断一对 (锚点, 候选) 是否值得再判一次。
//
// 用户口径「以前挂过的 Hint 不应该再挂」：同一组证据重复判定 → 不判。
// 但「勾连任务图变更后要更新 hint」也需要出口：本轮命中里只要出现上次
// 决策里没有的键（新接口/新组件/新凭据），就值得再判一次——判完若结论
// 仍是 adopted，adopt 侧不会重复写 hint（只更新决策明细）。
func linkNeedsRejudge(prev *db.TaskIntelLink, cand readerLinkCandidate) bool {
	if prev == nil {
		return true
	}
	if prev.Decision != "adopted" && prev.Decision != "dismissed" {
		return true // candidate 行：还没判过
	}
	var old []readerLinkHit
	if len(prev.Matched) > 0 {
		_ = json.Unmarshal(prev.Matched, &old)
	}
	seen := make(map[string]bool, len(old))
	for _, h := range old {
		seen[strings.ToLower(strings.TrimSpace(h.Kind))+"\x00"+strings.ToLower(strings.TrimSpace(h.Key))] = true
	}
	for _, h := range cand.Hits {
		k := strings.ToLower(strings.TrimSpace(h.Kind)) + "\x00" + strings.ToLower(strings.TrimSpace(h.Key))
		if !seen[k] {
			return true // 出现了新证据
		}
	}
	return false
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
	fmt.Fprintf(&b, "\n\n【SQL 机械分候选（同项目门槛 %d / 跨项目门槛 %d，低于门槛已丢弃）】",
		readerLinkMinScoreSameProject, readerLinkMinScoreCrossProject)
	for _, c := range a.Cands {
		scope := "跨项目"
		threshold := readerThresholdCrossProject
		if c.ProjectID == a.ProjectID {
			scope, threshold = "同项目", readerThresholdSameProject
		}
		fmt.Fprintf(&b, "\n- task#%d %s（%s，%s，采纳门槛 %d，命中 %d 条）：%s",
			c.TaskID, clipText(c.TaskName, 40), c.ScoreParts, scope, threshold, c.HitCount, renderCandidateHits(c.Hits, 4))
	}
	fmt.Fprintf(&b, "\n\n判定方式：对每个候选 judge_related_tasks(task_id=%d, candidate_ids=[...]) 一次判完；"+
		"裁判会读两边完整图并给 0-100 分。门槛：同项目 ≥%d 采纳、跨项目 ≥%d 采纳。"+
		"采纳必须带 task_id=%d（hint 落到这个任务上）。"+
		"★本轮每个候选都必须有结论（adopt_related_task 或 dismiss_related_task 二选一），不许留在 candidate；"+
		"判官 error 的候选先重试一次，仍失败也要 dismiss 并写明理由。不要再调 request_reader_links 现查候选。",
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
