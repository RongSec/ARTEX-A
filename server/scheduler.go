package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
	// 项目图变更触发的按【锚点任务】节流：任务运行时 2~3 秒就有一批图事件，
	// 若不节流会每 5s tick 起一轮阅读者（每轮 3 个候选 × 3 万 token），把任务
	// 本身的 LLM 配额挤掉。5 分钟内同一锚点最多触发一次；窗口内跳过的证据不
	// 会丢——候选过滤在 SQL 层按「证据是否变过」判，下一个窗口仍会算出来。
	graphMu    sync.Mutex
	lastAnchor map[int64]time.Time
}

// projectGraphFireInterval 是同项目两次图变更触发的最小间隔。
// 任务运行时事件几乎不间断；阅读者每轮要判多个候选（每个约 2~3 万输入
// token），1 分钟一轮会把 worker 的模型配额吃掉。5 分钟足够捕捉跨任务复用，
// 又不会让阅读者成为主要成本。
const projectGraphFireInterval = 5 * time.Minute

// readerAnchorFireInterval 与 projectGraphFireInterval 同值不同义：前者按
// 锚点任务节流（一个项目里 5 个运行任务 = 5 个独立锚点），后者是历史上按
// 项目的口径。保留两个名字是为了让调用点自解释。
const readerAnchorFireInterval = projectGraphFireInterval

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
	schedKeyLastProjGraph  = "last_projgraph_id"  // artex-hs T11: max project_graph_events id fired for
	schedKeyLastIntelRev   = "last_intel_rev"     // V14: max task_intel.rev 已参与过 SQL 比对的水位
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency()      // 并发上限:有空位就把排队任务补位启动
			sc.s.projectDispatcher.Step(ctx) // artex-hs T07：批量任务的项目二道闸门（同持 concMu，认领先于 reconcile 下一 tick）
			sc.step()
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		var maxID int64
		if evs, err := sc.pg.NewFindingsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		if evs, err := sc.pg.MetGoals(); err == nil {
			for _, e := range evs {
				set[e.NodeID] = true
			}
		}
		sc.saveFiredGoalSet(set)
	}
	if sc.mustState(schedKeyLastTimeout) == "" {
		var maxID int64
		if evs, err := sc.pg.TimedOutTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastToolCall) == "" {
		var maxID int64
		if evs, err := sc.pg.NewToolCallsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		var maxID int64
		if evs, err := sc.pg.NewTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
	}
	// T11 项目图事件水位：首启取全表 MAX(id)——只统计「调度器首次启动之后」
	// 产生的事件，存量投影/旧事件不回放（与 finding 水位同源语义；observer
	// 项目级开关迟开时的历史事件雪崩同样被本水位+下方 disabled 过滤挡住）。
	if sc.mustState(schedKeyLastProjGraph) == "" {
		var maxID int64
		if err := sc.pg.QueryRow(`SELECT COALESCE(max(id),0) FROM project_graph_events`).Scan(&maxID); err == nil {
			_ = sc.pg.SetSchedState(schedKeyLastProjGraph, strconv.FormatInt(maxID, 10))
		}
	}
}

func (sc *Scheduler) step() {
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
	sc.fireProjectGraph(triggers)
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		_ = sc.pg.TouchTriggerFire(tr.ID)
		ctx := "\n\n【本次为定时触发】" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("定时触发 · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastFinding), 10, 64)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务发现 finding 触发】\n发现: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("finding 触发 · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireProjectGraph 是阅读者的图变更入口（V14-ANCHOR 重写）。
//
// 旧实现：每项目起一轮，消息里是变更清单，候选由模型自己现查——见
// reader_anchor.go 顶部注释里列的三条缺陷。
//
// 新实现分三步，全部在服务端完成「SQL 比对」这一步：
//  1. 图事件水位（谁变了）+ 情报 rev 水位（拿什么比对）各自推进；
//  2. buildReaderAnchors 找出【正在运行】且本轮有新证据、且 SQL 比对后确实
//     还有「需要判」的候选的锚点任务——有候选才起 run，没候选不空跑；
//  3. 每个锚点起一轮，触发消息里直接带 task_id 与候选清单（阅读者只判不找）。
//
// 这样「勾连任务在别的项目长了新接口」也能触发：情报增量是全局 rev 水位读的，
// 不按项目分组；锚点侧再用 adopted 关联把来源任务的增量并进来比对。
//
// 水位推进：图事件沿用旧口径（无条件推进，防迟开回放）；情报 rev 只在比对
// 成功后才推进——构建失败时保留原水位，下一 tick 重算，证据不会静默丢失。
func (sc *Scheduler) fireProjectGraph(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnProjectGraph {
			want = append(want, tr)
		}
	}
	lastGraph, _ := strconv.ParseInt(sc.mustState(schedKeyLastProjGraph), 10, 64)
	events, graphWM, err := sc.pg.NewGraphEventsSince(lastGraph, 0)
	if err != nil {
		return
	}
	if graphWM > lastGraph {
		_ = sc.pg.SetSchedState(schedKeyLastProjGraph, strconv.FormatInt(graphWM, 10))
	}
	if len(want) == 0 {
		return
	}
	// 情报 rev 增量是「比对输入」：图变了但情报没变（例如只新增了一个 intent
	// 节点），比对结果必然与上轮相同，不必起 run。反过来，情报行被 ticker 补
	// 富了（purpose/params 变详细）rev 也会涨——那正是需要复核的时机。
	lastRev, _ := strconv.ParseInt(sc.mustState(schedKeyLastIntelRev), 10, 64)
	if lastRev == 0 {
		// 首次启用（升级后第一次 tick）：只把水位抬到当前最大值，不回放历史情报。
		// 否则会把整张情报表当成「本轮新增」喂给每个运行中任务，一次性判出
		// 一批基于旧证据的 hint——正是用户说的「以前挂过的 Hint 不该再挂」。
		if _, wm, werr := sc.pg.IntelSinceAll(sc.s.ctx, 0); werr == nil && wm > 0 {
			_ = sc.pg.SetSchedState(schedKeyLastIntelRev, strconv.FormatInt(wm, 10))
		}
		return
	}
	rows, intelWM, err := sc.pg.IntelSinceAll(sc.s.ctx, lastRev)
	if err != nil {
		return
	}
	if len(events) == 0 && len(rows) == 0 {
		return
	}
	anchors, aerr := sc.s.buildReaderAnchors(sc.s.ctx, rows)
	if aerr != nil {
		return // 水位不动，下个 tick 重算
	}
	if intelWM > lastRev {
		_ = sc.pg.SetSchedState(schedKeyLastIntelRev, strconv.FormatInt(intelWM, 10))
	}
	if len(anchors) == 0 {
		return
	}
	for _, a := range anchors {
		// 按锚点节流：同一任务 5 分钟内只读一轮，避免「任务猛出接口」时把
		// worker 的模型配额挤掉。窗口内跳过的证据不丢——候选过滤按证据是否
		// 变过判，下个窗口仍会算出来。
		sc.graphMu.Lock()
		if sc.lastAnchor == nil {
			sc.lastAnchor = map[int64]time.Time{}
		}
		now := time.Now()
		prev, seen := sc.lastAnchor[a.TaskID]
		if seen && now.Sub(prev) < readerAnchorFireInterval {
			sc.graphMu.Unlock()
			continue
		}
		sc.lastAnchor[a.TaskID] = now
		sc.graphMu.Unlock()

		msg := trReaderAnchorPrefix + renderReaderAnchorMessage(a, lastRev, intelWM)
		for _, tr := range want {
			// mergeable=false：一次触发已按锚点聚合；taskID=锚点（hint 落点）。
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("图变更 · 锚点 task#%d", a.TaskID),
				msg, a.TaskID, false, "", "")
		}
	}
}

// trReaderAnchorPrefix 是图变更触发的消息前缀。阅读者靠【scope=project】判别
// 作用域（另一条是定时触发的【scope=cross】），改成锚点模型后前缀不变，
// 以免存量提示词与判别逻辑同时失效。
const trReaderAnchorPrefix = "【scope=project】"

// projectEventGroup 是 fireProjectGraph 的分组结果（纯函数产物，单测断言用）。
type projectEventGroup struct {
	projectID int64
	events    []db.GraphEvent
}

// groupGraphEventsByProject 纯函数：把一批事件按 project_id 分组，组顺序=
// 该项目首事件的出现顺序（水位扫出是 id 升序→项目按"最早变更"排序，稳定
// 且对测试可断言）；组内保持原顺序。
func groupGraphEventsByProject(events []db.GraphEvent) []projectEventGroup {
	byProject := map[int64][]db.GraphEvent{}
	var order []int64
	for _, e := range events {
		if _, seen := byProject[e.ProjectID]; !seen {
			order = append(order, e.ProjectID)
		}
		byProject[e.ProjectID] = append(byProject[e.ProjectID], e)
	}
	out := make([]projectEventGroup, 0, len(order))
	for _, pid := range order {
		out = append(out, projectEventGroup{projectID: pid, events: byProject[pid]})
	}
	return out
}

// renderEventLimit 触发清单最多渲染的事件条数（超出的只报计数，防一批积压
// 把 observer 上下文撑爆——投影/事件全量仍可读，清单只是"本次有哪些变更"）。
const renderEventLimit = 30

// renderProjectGraphMessage 纯函数：把某项目的一批图事件渲染成喂 observer 的
// 触发消息正文（不含 agent 的用户消息模板 tr.ProjectGraphMessage——那由调用方
// 拼接，与本渲染解耦、便于单测）。清单 ≤renderEventLimit 条，含 kind/摘要/
// task_id；超出部分折叠成一行计数。无事件返回 ""（调用方已提前拦，这里防御）。
func renderProjectGraphMessage(projectID int64, events []db.GraphEvent) string {
	if len(events) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n【本次由项目 #%d 的探索图变更触发】", projectID)
	shown := events
	omitted := 0
	if len(shown) > renderEventLimit {
		omitted = len(shown) - renderEventLimit
		shown = shown[:renderEventLimit]
	}
	fmt.Fprintf(&b, "\n本批 %d 条变更：", len(events))
	for _, e := range shown {
		fmt.Fprintf(&b, "\n- %s", e.DeltaSummary)
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "\n- …另有 %d 条未列出（用 query_project_index 查看全量投影）", omitted)
	}
	return b.String()
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired := sc.firedGoalSet()
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务完成目标触发】\n达成目标: %s", e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("目标触发 · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务超时触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("超时触发 · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTaskCreate), 10, 64)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务创建触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("任务创建触发 · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastToolCall), 10, 64)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n【本次由工具调用触发】\n工具: %s\n入参: %s\n返回: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("工具触发 · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(已截断,共 %d 字)", len(r))
}

func (sc *Scheduler) mustState(key string) string {
	v, _ := sc.pg.GetSchedState(key)
	return v
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
