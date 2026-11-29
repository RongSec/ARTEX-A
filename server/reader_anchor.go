package server

// 阅读者的【锚点】模型（V14-ANCHOR）。
//
// 旧模型（V6~V13）：图变更 → 每项目起一轮阅读者，消息里是一张变更清单，
// 「发起方任务」由模型自己从清单里挑，候选由模型调 request_reader_links 现查。
// 三个实际问题：
//  1. 没有记忆载体：每轮是新会话，next_since_rev 传不回来，read_task_intel
//     事实上每轮全量重读；「rev 增量」等于没生效。
//  2. 锚点靠模型猜：一轮里同项目多条事件的 task_id 并列，模型可能把 A 的
//     情报挂到 B 上（实测出现过 hint 写进非变更任务）。
//  3. 勾连任务在别的项目时完全看不见：事件按项目分组，B 项目的事件不会
//     触发 A 项目那一轮，A 永远不知道自己勾连的旧任务又长出了新接口。
//
// 新模型（用户口径）：图变更（5 分钟节流）→ 服务端拿情报 rev 增量做 SQL 比对
// → 对每个**正在运行**的锚点任务算出「有新证据的候选」，有候选才起一轮阅读者，
// 消息里直接给 task_id 与候选清单；阅读者只负责读图判定 + adopt/dismiss，
// hint 落在这个锚点上。
//
// 这样「以前挂过的 Hint 不再挂」由两层保证：
//   - SQL 层：候选按 (task_id, related_task_id) 的既有决策过滤，证据没变就不再进候选；
//   - 写入层：adopt 检测到已是 adopted 时不重复写 hint（toolAdoptRelatedTask 已有）。

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// readerAnchor 是一个「要读的任务」：正在跑、且本轮情报增量在它身上有候选。
type readerAnchor struct {
	TaskID    int64
	ProjectID int64
	TaskName  string
	// NewRows 是参与本次比对的增量情报行（锚点自己的 + 被勾连任务的），
	// 只用于渲染给模型看「这轮为什么触发」，不参与打分。
	NewRows []db.TaskIntel
	// LinkedIDs 是本轮增量来自的被勾连任务（锚点自己 adopt 过的来源）。
	LinkedIDs []int64
	// Cands 是 SQL 比对后仍需判定的候选（已过滤 weak 与「判过且证据未变」）。
	Cands []readerLinkCandidate
}

// readerAnchorMaxPerTick 是一次 tick 最多起几轮阅读者。
// 一个项目同时跑 8 个任务时，一轮变更可能给 8 个锚点都算出候选；全起会
// 把 worker 的模型配额挤掉（阅读者是后台增强，不能反客为主）。按候选分
// 从高到低取前 N 个，剩下的留给下个节流窗口（情报不会消失，水位按锚点推进）。
const readerAnchorMaxPerTick = 3

// readerAnchorMaxKeys 是单个锚点参与 SQL 比对的键上限。情报增量可能一次
// 几十行（ticker 重建），全拿去 JOIN 会退化成长 IN 列表；按分值取前 N。
const readerAnchorMaxKeys = 40

// readerAnchorMaxRowsRender 是触发消息里最多列几行增量（防一批积压把
// 上下文撑大；行本身仍可通过 read_task_intel 查）。
const readerAnchorMaxRowsRender = 12

// buildReaderAnchors 把「本轮情报增量」变成「要读的锚点 + 候选」。
// 纯服务端动作，不调模型：这就是用户说的「图变更就 SQL 比对」。
func (s *Server) buildReaderAnchors(ctx context.Context, rows []db.TaskIntel) ([]readerAnchor, error) {
	if s == nil || s.m == nil || s.m.pg == nil || len(rows) == 0 {
		return nil, nil
	}
	running, err := s.m.pg.RunningTaskRefs(ctx)
	if err != nil {
		return nil, err
	}
	if len(running) == 0 {
		return nil, nil
	}
	// 情报增量按任务分组：key 是产生这行的任务。
	byTask := map[int64][]db.TaskIntel{}
	for _, r := range rows {
		byTask[r.TaskID] = append(byTask[r.TaskID], r)
	}
	var out []readerAnchor
	for _, rt := range running {
		own := byTask[rt.ID]
		// 被勾连任务（本任务 adopt 过的来源）本轮也长了新东西 → 一并参与比对。
		// 方向只看 out：hint 落在「发起方」，所以锚点必须是 link.task_id 那一侧。
		linked := s.adoptedSourceIDs(ctx, rt.ID)
		var linkedRows []db.TaskIntel
		var linkedHit []int64
		for _, id := range linked {
			if rs := byTask[id]; len(rs) > 0 {
				linkedRows = append(linkedRows, rs...)
				linkedHit = append(linkedHit, id)
			}
		}
		if len(own) == 0 && len(linkedRows) == 0 {
			continue // 这个锚点本轮没有任何新证据：不空跑
		}
		keys := intelKeyRefs(append(append([]db.TaskIntel{}, own...), linkedRows...), readerAnchorMaxKeys)
		if len(keys) == 0 {
			continue
		}
		cands := s.readerCandidatesFor(ctx, rt.ProjectID, rt.ID, keys)
		if len(cands) == 0 {
			continue // 比对后没有值得读图的候选：不空跑
		}
		out = append(out, readerAnchor{
			TaskID: rt.ID, ProjectID: rt.ProjectID, TaskName: rt.Name,
			NewRows: append(append([]db.TaskIntel{}, own...), linkedRows...),
			LinkedIDs: linkedHit, Cands: cands,
		})
	}
	// 候选分高的锚点优先（一次 tick 有预算上限）。
	sort.SliceStable(out, func(i, j int) bool {
		return topCandidateScore(out[i]) > topCandidateScore(out[j])
	})
	if len(out) > readerAnchorMaxPerTick {
		out = out[:readerAnchorMaxPerTick]
	}
	return out, nil
}

func topCandidateScore(a readerAnchor) float64 {
	if len(a.Cands) == 0 {
		return 0
	}
	return a.Cands[0].MatchScore
}

// readerCandidatesFor 是「SQL 比对」本体：拿锚点的键在同项目里找别的任务，
// 合并精确 + 模糊命中，聚合成候选，再滤掉「判过且证据没变」的对。
func (s *Server) readerCandidatesFor(ctx context.Context, projectID, anchorTaskID int64, keys []db.IntelKeyRef) []readerLinkCandidate {
	matches, err := s.m.pg.MatchTaskIntel(ctx, projectID, keys, anchorTaskID, false)
	if err != nil {
		return nil
	}
	if fuzzy, ferr := s.m.pg.MatchTaskIntelFuzzy(ctx, projectID, keys, anchorTaskID, false, 0.6); ferr == nil {
		matches = mergeIntelMatches(matches, fuzzy)
	}
	cands, _ := aggregateReaderLinkCandidates(matches, readerLinkDefaultLimit)
	if len(cands) == 0 {
		return nil
	}
	out := make([]readerLinkCandidate, 0, len(cands))
	for _, c := range cands {
		prev, perr := s.m.pg.TaskIntelLinkFor(ctx, anchorTaskID, c.TaskID)
		if perr != nil {
			continue
		}
		if !linkNeedsRejudge(prev, c) {
			continue
		}
		out = append(out, c)
	}
	return out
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
		seen[strings.ToLower(h.Kind)+"\x00"+strings.ToLower(h.Key)] = true
	}
	for _, h := range cand.Hits {
		if !seen[strings.ToLower(h.Kind)+"\x00"+strings.ToLower(h.Key)] {
			return true // 出现了新证据
		}
	}
	return false
}

// adoptedSourceIDs 返回本任务 adopt 过的来源任务 id（只取 out 方向）。
func (s *Server) adoptedSourceIDs(ctx context.Context, taskID int64) []int64 {
	traces, err := s.m.pg.ListTaskIntelLinkTraces(ctx, taskID)
	if err != nil {
		return nil
	}
	var out []int64
	for _, t := range traces {
		if t.Direction != "out" || t.Decision != "adopted" {
			continue
		}
		if t.RelatedTaskID > 0 && t.RelatedTaskID != taskID {
			out = append(out, t.RelatedTaskID)
		}
	}
	return out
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

// renderReaderAnchorMessage 渲染给阅读者的触发消息：锚点 + 本轮增量 + 候选。
// 候选直接给定，模型不需要再调 request_reader_links 现查——少一轮工具往返，
// 也避免它自己换 surface 把候选查成另一批。
func renderReaderAnchorMessage(a readerAnchor, revFrom, revTo int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n【本次由图变更触发 · 锚点任务 task#%d（项目 #%d）】", a.TaskID, a.ProjectID)
	if n := strings.TrimSpace(a.TaskName); n != "" {
		fmt.Fprintf(&b, " %s", clipText(n, 80))
	}
	fmt.Fprintf(&b, "\n情报增量 rev %d→%d（本轮与该锚点相关的 %d 行）：", revFrom, revTo, len(a.NewRows))
	shown := a.NewRows
	if len(shown) > readerAnchorMaxRowsRender {
		shown = shown[:readerAnchorMaxRowsRender]
	}
	for _, r := range shown {
		fmt.Fprintf(&b, "\n- [task#%d %s] %s", r.TaskID, r.Kind, clipText(r.Key, 120))
	}
	if len(a.NewRows) > len(shown) {
		fmt.Fprintf(&b, "\n- …另有 %d 行（read_task_intel 可查）", len(a.NewRows)-len(shown))
	}
	if len(a.LinkedIDs) > 0 {
		fmt.Fprintf(&b, "\n其中来自你已勾连的来源任务：%s（它们本轮也长了新东西）", taskIDList(a.LinkedIDs))
	}
	fmt.Fprintf(&b, "\n\n【SQL 比对候选（已排除 weak 与「判过且证据未变」的对；按命中分排序）】")
	for _, c := range a.Cands {
		fmt.Fprintf(&b, "\n- task#%d %s（%.2f/%s，命中 %d 条）：%s",
			c.TaskID, clipText(c.TaskName, 40), c.MatchScore, c.MatchStrength, c.HitCount, renderCandidateHits(c.Hits, 4))
	}
	fmt.Fprintf(&b, "\n\n判定方式：直接 judge_related_tasks(task_id=%d, candidate_ids=[上面的候选 id]) 一次判完；"+
		"只有判官报证据不足时，才用 read_task_graph 单独补读那一张图。不要再调 request_reader_links 现查候选。"+
		"采纳必须带 task_id=%d（hint 落到这个锚点任务上），判过且证据没变的对不会重复出现在这里。", a.TaskID, a.TaskID)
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
