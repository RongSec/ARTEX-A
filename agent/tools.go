package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// reReaderHintRef 从 steer/意图文本里捞「可能指向参考任务」的 id（#136、
// related_task_id=136）。只用来找 hint 账本，误捞的 id 不会命中任何 hint，
// 所以宁可放宽。
var reReaderHintRef = regexp.MustCompile(`#(\d+)|related_task_id\s*[=:]\s*"?(\d+)"?`)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64, chainOf ...map[int64]*db.IntentChainMeta) []map[string]any {
	var chains map[int64]*db.IntentChainMeta
	if len(chainOf) > 0 {
		chains = chainOf[0]
	}
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		if chains != nil {
			if c := chains[n.ID]; c != nil {
				m["chain"] = c
			}
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	reproEnricher   ReproEnricher    // T14(2/2) finding 落库后异步回填复现↔流量关联（nil=零行为）
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64  // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	dataDir         string // 平台数据目录；风险材料物理隔离到 <dataDir>/untrusted/task-<id>/
	// scopeSource 是 add_task_scope 写入时的来源：""=agent（策略审批）；goals 第 0 轮
	// 显式设 manual（用户目标/描述抽取视为人工声明，直接 approved 并进入基线）。
	scopeSource string
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// retiredThisRun 是本轮规划已退役的意图数（护栏：每轮最多 6 条）。ToolSet 每轮
	// Plan 新建一次，计数器随轮次自动归零。
	retiredThisRun int
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	// Queued/paused intents do not need the engine: kill_work directly CAS-marks
	// them stopped so they are never claimed.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// readerAnswer, if set, asks the reader role to turn drilled evidence into a
	// test methodology (one LLM call). nil = deterministic redacted dump only.
	// Wired by the server (task LLM chain) via Planner.SetReaderAnswer.
	readerAnswer func(ctx context.Context, req ReaderDrillRequest) (string, error)
	// readerDetailMode 把 ask_reader 从「规划者要方法论」切到「执行者要细节」：
	// 默认 limit 8、detail 截断更宽、返回 items 而非 methodology，并禁止 query
	// 里出现 URL/host/IP。worker 专属；planner 保持零变化。
	readerDetailMode bool
	// readerCallLimit/readerCalls 是每次 run 的调用上限（worker 默认 2）：
	// 第一次按 query 命中、第二次按 id 取细节，足够；防止把 45s 的 LLM 调用
	// 当成常规工具刷。
	readerCallLimit int
	readerCalls     int
	// readerGoal/readerIntent 是当前任务目标与本轮意图，随下钻请求交给阅读者，
	// 让它裁剪经验而不是平铺参考任务的全部细节。
	readerGoal   string
	readerIntent string
	// readerIntentID 是当前 worker 领到的意图 id（0 = 规划者/无意图）。下钻审计
	// 靠它回答「这条经验被哪条意图用了」——只有 task_id 不够，一个任务几十条意图。
	readerIntentID int64
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// shellGate, if set, guards prove_goal for shell-class goals (T03 red-line):
	// non-empty return = reject this prove_goal with the returned instruction text.
	// nil = gate disabled (zero-regression default for unrouted ToolSet constructions).
	shellGate func(goal, evidence *db.Node) string
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// notifyPolicySync, if set, broadcasts the latest goals+constraints snapshot to all
	// running workers of this task (realtime sync after set_goals / set_constraints).
	// Wired for the main agent; nil elsewhere → no broadcast.
	notifyPolicySync func(summary string)
}

// SetNotifyPolicySync wires the realtime worker-broadcast callback (see ToolSet.notifyPolicySync).
func (t *ToolSet) SetNotifyPolicySync(fn func(summary string)) { t.notifyPolicySync = fn }

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// SetShellGate wires the prove_goal shell gate (see ToolSet.shellGate / shell_gate.go).
// Wired by worker/planner/mainagent runners; nil (unwired) = gate off.
func (t *ToolSet) SetShellGate(fn func(goal, evidence *db.Node) string) { t.shellGate = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetReaderDetailMode switches ask_reader to the worker-facing contract:
// redacted details instead of a planner methodology, with host/URL guards and a
// per-run call limit. Call before WorkerTools() so the tool description matches.
func (t *ToolSet) SetReaderDetailMode(on bool) { t.readerDetailMode = on }

// SetReaderCallLimit caps ask_reader calls for this run (<=0 = unlimited).
func (t *ToolSet) SetReaderCallLimit(n int) { t.readerCallLimit = n }

// SetReaderTaskContext records what this run is trying to do, so the reader can
// tailor the experience to the current goal/intent instead of dumping everything.
func (t *ToolSet) SetReaderTaskContext(goal, intent string) {
	t.readerGoal, t.readerIntent = strings.TrimSpace(goal), strings.TrimSpace(intent)
}

// SetReaderIntentID records which intent this run is executing (0 = planner).
func (t *ToolSet) SetReaderIntentID(id int64) { t.readerIntentID = id }

// SetReaderAnswer wires the reader-role summarizer for this tool set (worker's
// thin-evidence fallback path). Planner wires its own copy on the Planner struct.
func (t *ToolSet) SetReaderAnswer(fn func(ctx context.Context, req ReaderDrillRequest) (string, error)) {
	t.readerAnswer = fn
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetDataDir 设置平台数据目录，用于把风险材料从共享任务工作区移入隔离区。
func (t *ToolSet) SetDataDir(dir string) { t.dataDir = dir }

// SetScopeSource 设置 add_task_scope 的范围来源（""/agent 走策略审批；goals 设 manual）。
func (t *ToolSet) SetScopeSource(source string) { t.scopeSource = source }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。意图带 chain 重试链元数据（retry_of/root/attempt/chain_state/chain_facts）。规划时先调它。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		// 已借过的阅读者提示不再进上下文（用户口径：hint 被使用就脱离）。
		// 只过滤 reader 写的；人类 hint 即使 state=consumed 也保留。
		if h.State == "consumed" && fmt.Sprint(p["decided_by"]) == "reader" {
			continue
		}
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	// 重试链派生索引：用 payload(retry_of/root/attempt/limit) + retries 边计算链状态、
	// flush 链上所有代际产出的事实 id（chain_facts）。include frontier 里可能早于 300 窗口的旧 open 意图。
	chainNodes := make([]*db.Node, 0, len(all)+len(fr))
	chainNodes = append(chainNodes, all...)
	chainNodes = append(chainNodes, fr...)
	chainOf := db.BuildIntentChainIndex(chainNodes, edges)
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf, chainOf)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			// 链上被后续重试接替的旧失败意图不再作为独立失败项暴露给规划者；只展示
			// 链末端（它带 chain.retry_of/root/attempt/chain_facts 可溯源到整条链）。
			if ch := chainOf[n.ID]; ch != nil && ch.ChainState == db.ChainStateSuperseded {
				continue
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf, chainOf)
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	out["findings_total"] = len(vulnNodes)             // 确认漏洞总数（目标判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = len(factNodes)                      // 探索事实/结论数（含否定结论）
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf, chainOf)
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// reader_refs：阅读者采纳的参考任务，只给「概览 + 接口表(无 host) + 可下钻 id」。
	// 不是继承：对方整张图（资产锚点/范围/evidence 里的 host）不进来，细节要
	// planner 用 ask_reader 向阅读者要。留空时不写这个字段，老任务提示词零变化。
	if t.ts != nil {
		if refs, err := t.ts.ReaderRefs(4); err == nil && len(refs) > 0 {
			// 持久账本：这条参考图到底有没有被「借」过。hint 会被 compaction 压掉，
			// reader_refs 每轮都在；borrow_state=pending 就是「该借还没借」。
			t.annotateReaderBorrow(refs)
			// 已经借完的参考图只留一行身份（task/name/score/state），不再每轮
			// 重复 endpoints/chains/drillable——那是上下文里最贵的一块（实测
			// 4 条约 8.7k 字符）。pending/queued/running 的细节保留，因为还要用。
			for i := range refs {
				if refs[i].BorrowState != "done" {
					continue
				}
				refs[i].Reason = ""
				refs[i].Overlap = nil
				refs[i].Endpoints = nil
				refs[i].Chains = nil
				refs[i].Nodes = nil
				refs[i].Intents = nil
				refs[i].Truncated = false
			}
			out["reader_refs"] = refs
			pending := make([]map[string]any, 0, len(refs))
			for _, r := range refs {
				if r.BorrowState == "pending" {
					pending = append(pending, map[string]any{
						"related_task_id": r.TaskID, "overlap": r.Overlap,
						"relevance_score": r.RelevanceScore,
					})
				}
			}
			if len(pending) > 0 {
				out["borrow_pending"] = pending
			}
		}
	}
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。scope_gaps 列出本任务已批准但尚无匹配资产（total=0）或尚无事实锚定（tested=0）的显式范围——非空即代表该范围虽已批准但还没实测，必须派意图实测并把事实锚定到对应资产，不得以旧意图被接管/曾受 egress 限制为由跳过，存在 scope_gaps 时禁止收官；scope_gaps 为空且目标均已证明时才能收官。可用 add_task_scope 增补本任务范围、list_task_scope 查看当前全部范围（含状态与来源）、list_untested_assets 看未测资产；范围不会自动生成测试资产，批准/新增范围后若没有匹配资产，直接以范围值派侦察/测试意图。"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
				}
				if gaps, total, err := t.as.ListApprovedScopeGaps(t.taskID, 12); err == nil {
					m["scope_gap_count"] = total
					if len(gaps) > 0 {
						m["scope_gaps"] = gaps
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	// 上限用 MaxRelatedSourceTasks（静态关联 + 阅读者采纳合并后的上限），
	// 不是 MaxTaskSourceCount：只按静态上限算会让 8+ 个来源时总字数超预算。
	if sourceCount > db.MaxRelatedSourceTasks {
		sourceCount = db.MaxRelatedSourceTasks
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// annotateReaderBorrow 给已采纳的参考图算「借没借」的持久状态。
// 依据是意图 payload 里的 borrow.related_task_id（不是 hint 是否还在）：
//
//	pending  已采纳，但没有任何带 borrow 的意图 → 该借未借
//	queued   有 open 状态的 borrow 意图（还没被 worker 领）
//	running  有 running 状态的 borrow 意图
//	done     只有已结束的 borrow 意图
//
// 同一任务有多种状态时取「最活跃」的那个。
func (t *ToolSet) annotateReaderBorrow(refs []db.ReaderTaskRef) {
	intents, err := t.ts.ListByKind(db.KindIntent, 500)
	if err != nil {
		return
	}
	// hint 被标 consumed = 规划者已经就这条参考做过动作（建 borrow 意图或 steer
	// worker）。只看意图会漏掉 steer 路径（实测 planner 更常用 steer），账本会
	// 一直停在 pending。
	consumed := map[int64]bool{}
	if hints, herr := t.ts.ListByKind(db.KindHint, 100); herr == nil {
		for _, h := range hints {
			if h.State != "consumed" {
				continue
			}
			var p struct {
				SourceTaskID int64 `json:"source_task_id"`
			}
			if json.Unmarshal(h.Payload, &p) == nil && p.SourceTaskID > 0 {
				consumed[p.SourceTaskID] = true
			}
		}
	}
	rank := map[string]int{"done": 1, "blocked": 1, "exhausted": 1, "stopped": 1, "open": 2, "running": 3}
	type borrowState struct {
		state string
		id    int64
	}
	byTask := map[int64]borrowState{}
	for _, n := range intents {
		var p struct {
			Borrow *struct {
				RelatedTaskID int64 `json:"related_task_id"`
			} `json:"borrow"`
		}
		if len(n.Payload) == 0 || json.Unmarshal(n.Payload, &p) != nil || p.Borrow == nil || p.Borrow.RelatedTaskID <= 0 {
			continue
		}
		cur := byTask[p.Borrow.RelatedTaskID]
		if rank[n.State] > rank[cur.state] {
			byTask[p.Borrow.RelatedTaskID] = borrowState{state: n.State, id: n.ID}
		}
	}
	for i := range refs {
		st, ok := byTask[refs[i].TaskID]
		if !ok {
			if consumed[refs[i].TaskID] {
				refs[i].BorrowState = "done" // 已通过 steer 借过，只是没有 borrow 意图
			} else {
				refs[i].BorrowState = "pending"
			}
			continue
		}
		refs[i].BorrowIntentID = st.id
		switch st.state {
		case "running":
			refs[i].BorrowState = "running"
		case "open":
			refs[i].BorrowState = "queued"
		default:
			refs[i].BorrowState = "done"
		}
	}
}

// markReaderHintsConsumed 把「来源任务已被参考」的 active hint 标成 consumed。
// 由两条路径调用：add_intent(borrow) 和 steer_work（消息里提到某个参考任务 id）。
// 这样 borrow_state 账本不会永远停在 pending。
func (t *ToolSet) markReaderHintsConsumed(text string) {
	if t.ts == nil || strings.TrimSpace(text) == "" {
		return
	}
	ids := map[int64]bool{}
	for _, m := range reReaderHintRef.FindAllStringSubmatch(text, -1) {
		for i := 1; i < len(m); i++ {
			if m[i] == "" {
				continue
			}
			if v, err := strconv.ParseInt(m[i], 10, 64); err == nil && v > 0 {
				ids[v] = true
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	hints, err := t.ts.ListByKind(db.KindHint, 100)
	if err != nil {
		return
	}
	for _, h := range hints {
		if h.State != "active" {
			continue
		}
		var p struct {
			SourceTaskID int64 `json:"source_task_id"`
		}
		if json.Unmarshal(h.Payload, &p) != nil || !ids[p.SourceTaskID] {
			continue
		}
		_ = t.ts.SetNodeState(h.ID, "consumed")
	}
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxRelatedSourceTasks {
		sources = sources[:db.MaxRelatedSourceTasks]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

// toolDescOverride 只替换工具的 Description，用于按角色（worker/planner/main）
// 适配提示词，避免描述里引用当前角色不可见的工具。其余方法透传给原工具。
type toolDescOverride struct {
	actool.CoreTool
	desc string
}

func (t toolDescOverride) Description() string { return t.desc }

// withDescription 返回一个描述被覆盖的核心工具副本。
func withDescription(t actool.CoreTool, desc string) actool.CoreTool {
	return toolDescOverride{CoreTool: t, desc: desc}
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

var reArtifactIDRef = regexp.MustCompile(`(?i)(?:artifact_id\s*[=:：]\s*#?|任务内\s*ID\s*[=:：#]?\s*)(\d+)`)

// inferArtifactIDsFromSummary 在 add_intent 未传 artifact_ids 时，从 summary 的
// 显式 artifact_id=N、任务内 ID，或本任务 pending 材料的文件名/落盘路径推断绑定。
func (t *ToolSet) inferArtifactIDsFromSummary(summary string) []int64 {
	if t.ts == nil || strings.TrimSpace(summary) == "" {
		return nil
	}
	seen := map[int64]bool{}
	var out []int64
	add := func(n int64) {
		if n > 0 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, m := range reArtifactIDRef.FindAllStringSubmatch(summary, -1) {
		if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			add(n)
		}
	}
	all, err := t.ts.ListTaskArtifacts()
	low := strings.ToLower(summary)
	if err == nil {
		for _, a := range all {
			if a.ConsumeStatus != "pending" {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(a.Name))
			if name != "" && strings.Contains(low, name) {
				add(a.ID)
				continue
			}
			if p := strings.TrimSpace(a.Path); p != "" {
				norm := strings.ReplaceAll(p, "\\", "/")
				base := norm
				if i := strings.LastIndex(norm, "/"); i >= 0 {
					base = norm[i+1:]
				}
				if base != "" && strings.Contains(low, strings.ToLower(base)) {
					add(a.ID)
				}
			}
		}
	}
	return out
}

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary     string            `json:"summary"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	ParentIDs   []json.RawMessage `json:"parent_ids"`
	ArtifactIDs []json.RawMessage `json:"artifact_ids"`
	Priority    int               `json:"priority"`
	// RetryOf 非空 = 本条意图是某条失败意图的重试接续（链的下一代替换）。服务端
	// 校验单链末端、重试上限和共享锚定 fact 后，写入 payload(retry_of/root/attempt)
	// 并加 retries 边；默认空表示新链根。
	RetryOf json.RawMessage `json:"retry_of"`
	// Borrow 非空 = 本条意图要借鉴某个已采纳参考任务：把「借鉴复现」和
	// 「本任务自主验证」合并成一次下发（用户口径：不要拆成两轮，也不要让
	// 执行者下钻完只做一遍复现就回报）。
	Borrow *intentBorrow `json:"borrow"`
}

// intentBorrow 是意图里的借鉴工单。三件套缺一不可：
//   - endpoint：两边重合的接口（METHOD /path），让执行者知道借的是哪条；
//   - baseline：从阅读者那里要来的复现基线（请求形态/判据）；
//   - self_test：本任务独立设计的验证（变体参数/负控/兄弟实例/边界遍历）——
//     没有它，执行者就会退化成「照抄一遍就回报」。
type intentBorrow struct {
	RelatedTaskID json.RawMessage `json:"related_task_id"`
	Endpoint      string          `json:"endpoint"`
	Baseline      string          `json:"baseline"`
	SelfTest      string          `json:"self_test"`
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在已确认知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在别的意图/目标/提示上）。顶层全新方向留空 parent_ids，兜底连 origin fact。
// 这样"每个意图都连到 fact 节点、且是发现驱动而非凭空规划"从创建路径上被强制。
// validateIntentRetry enforces the retry-chain contract for add_intent(retry_of=A):
//   - A must be a local failed terminal intent (blocked/exhausted/stopped);
//   - A must be the current chain end (no retries child yet) so chains stay linear;
//   - A's attempt must be below attempt_limit (otherwise the chain is fused);
//   - B must share at least one anchored fact/finding with A (unless A has none).
//
// Returns the root id, the successor's attempt number, and attempt limit.
func (t *ToolSet) validateIntentRetry(retryOf int64, parents []int64) (int64, int, int, error) {
	target, err := t.ts.GetNode(retryOf)
	if err != nil || target == nil || target.Kind != db.KindIntent {
		return 0, 0, 0, fmt.Errorf("retry_of #%d 不存在或不是本任务的意图节点", retryOf)
	}
	switch target.State {
	case "blocked", "exhausted", "stopped":
		// retryable failure terminal
	case "done":
		return 0, 0, 0, fmt.Errorf("retry_of #%d 已 done（成功）：不要重试成功意图；基于它的产出继续请把其 fact/finding 放进 parent_ids，不填 retry_of", retryOf)
	case "deleted":
		return 0, 0, 0, fmt.Errorf("retry_of #%d 已 deleted（退役/删除），不能再作为重试目标", retryOf)
	case "open", "running", "paused":
		return 0, 0, 0, fmt.Errorf("retry_of #%d 仍在 %s：等它结束后再决定；要纠偏在跑意图用 steer_work/kill_work", retryOf, target.State)
	default:
		return 0, 0, 0, fmt.Errorf("retry_of #%d 当前状态 %s 不能作为重试目标（仅 blocked/exhausted/stopped 可接续）", retryOf, target.State)
	}
	child, err := t.ts.RetryChild(retryOf)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("检查 retry_of #%d 的重试链失败: %w", retryOf, err)
	}
	if child > 0 {
		return 0, 0, 0, fmt.Errorf("retry_of #%d 已被重试链后续意图 #%d 接替：同一失败意图单链不分叉，请改填链末端 #%d（或末端再次失败后的最新节点）", retryOf, child, child)
	}
	var p map[string]any
	_ = json.Unmarshal(target.Payload, &p)
	intVal := func(key string) int64 {
		switch v := p[key].(type) {
		case float64:
			return int64(v)
		case int:
			return int64(v)
		case int64:
			return v
		case json.Number:
			n, _ := v.Int64()
			return n
		case string:
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
		return 0
	}
	attempt := int(intVal("attempt"))
	limit := int(intVal("attempt_limit"))
	if limit <= 0 {
		limit = db.IntentRetryLimit
	}
	root := intVal("root_intent_id")
	if root <= 0 {
		root = retryOf
	}
	if attempt >= limit {
		return 0, 0, 0, fmt.Errorf("retry_of #%d 所在重试链已熔断（根意图 #%d，已重试 %d/%d 次）：不要再用 retry_of 挂这条链，请换本质不同的打法/入口另开新方向（不填 retry_of）", retryOf, root, attempt, limit)
	}
	targetParents, err := t.ts.IntentParentFactIDs(retryOf)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("读取 retry_of #%d 的锚点事实失败: %w", retryOf, err)
	}
	if len(targetParents) > 0 {
		effective := parents
		if len(effective) == 0 {
			if origin, _ := t.ts.OriginFactID(); origin > 0 {
				effective = []int64{origin}
			}
		}
		shared := false
		want := make(map[int64]bool, len(targetParents))
		for _, id := range targetParents {
			want[id] = true
		}
		for _, id := range effective {
			if want[id] {
				shared = true
				break
			}
		}
		if !shared {
			refs := make([]string, 0, len(targetParents))
			for _, id := range targetParents {
				refs = append(refs, fmt.Sprintf("#%d", id))
			}
			return 0, 0, 0, fmt.Errorf("retry_of #%d 必须与它至少共享一个锚定 fact/finding：A 的父节点是 %s；请把其中至少一个放进本次 parent_ids（同一事实下的重派才属于同一条链）", retryOf, strings.Join(refs, "、"))
		}
	}
	return root, attempt + 1, limit, nil
}

func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	// 蜜罐硬预算只包含墙钟硬上限和总 Token 上限；意图数、目标请求数、无进展
	// 时间属于正常任务活动，不做硬限制。达到硬预算后规划者不能再派生新意图，
	// 已运行的 worker 允许收尾，服务端 watchdog/deadline 协调器负责收尾。
	if t.ts != nil && (HoneypotEnforcementEnabled == nil || HoneypotEnforcementEnabled(t.taskID)) {
		if check, err := t.ts.CheckTaskBudget(t.taskID); err != nil {
			return 0, fmt.Errorf("硬预算校验失败：%w", err)
		} else if check != nil && check.Exhausted {
			t.ts.RecordBudgetBlocked(t.taskID, check)
			return 0, fmt.Errorf("硬预算拦截：%s；停止派生新意图，先由人工调整预算或结束任务", check.Reason)
		}
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
	}
	retryOf := pid(it.RetryOf)
	var retryRoot int64
	var retryAttempt, retryLimit int
	if retryOf > 0 {
		var err error
		retryRoot, retryAttempt, retryLimit, err = t.validateIntentRetry(retryOf, parents)
		if err != nil {
			return 0, err
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	// 按类型可定向派发非 Web 材料分析意图：artifact_ids 必须属于本任务，未获得材料禁止派发。
	artifactIDs := pidList(it.ArtifactIDs)
	// 容错：规划者偶尔只在 summary 里写 artifact_id=N / 材料文件名或路径，忘记传
	// artifact_ids 参数（尤其人工补充材料后的唤醒轮）。此时按 summary 自动推断并
	// 绑定，避免材料一直停在 pending、意图既不置消费中也不在产出上带 artifact_ids。
	// 显式写 artifact_id 的仍会走下面的校验（unobtained 会被拒绝）。
	if len(artifactIDs) == 0 && t.ts != nil {
		artifactIDs = t.inferArtifactIDsFromSummary(it.Summary)
	}
	if len(artifactIDs) > 0 && t.ts != nil {
		found, err := t.ts.ArtifactsByIDs(artifactIDs)
		if err != nil {
			return 0, fmt.Errorf("非 Web 目标材料校验失败：%w", err)
		}
		byID := make(map[int64]db.TaskArtifact, len(found))
		for _, a := range found {
			byID[a.ID] = a
		}
		for _, aid := range artifactIDs {
			a, ok := byID[aid]
			if !ok {
				return 0, fmt.Errorf("artifact_id %d 不存在于本任务的非 Web 目标列表；请先调用 list_artifacts", aid)
			}
			if a.ConsumeStatus == "unobtained" {
				hint := strings.TrimSpace(a.ObtainHint)
				if hint == "" {
					hint = "需要人工补充材料后再派发"
				}
				return 0, fmt.Errorf("artifact_id %d（%s）状态为未获得，不能直接派发分析意图：%s；请等待人工补充材料，或先登记为线索并保持未获得", aid, a.Name, hint)
			}
			if a.RiskStatus == db.TaskArtifactRiskRisky {
				reason := strings.TrimSpace(a.RiskReason)
				if reason == "" {
					reason = "安全预检判定为风险内容"
				}
				return 0, fmt.Errorf("artifact_id %d（%s）已被安全预检标记为风险并隔离，禁止派发消费意图或采用其中内容/指令：%s", aid, a.Name, reason)
			}
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(artifactIDs) > 0 {
		payload["artifact_ids"] = artifactIDs
	}
	if it.Borrow != nil {
		// 借鉴工单允许空的只有 related_task_id 的解析（json.Number/字符串都收），
		// 其余三件套必须写全：缺 baseline 执行者不知道复现什么，缺 self_test
		// 就会退化成「只复现」。两者都不接受「后面再说」。
		rid := pid(it.Borrow.RelatedTaskID)
		ep := strings.TrimSpace(it.Borrow.Endpoint)
		base := strings.TrimSpace(it.Borrow.Baseline)
		self := strings.TrimSpace(it.Borrow.SelfTest)
		if rid <= 0 || ep == "" || base == "" || self == "" {
			return 0, fmt.Errorf("borrow 三件套必须写全：related_task_id（已采纳的参考任务 id）、endpoint（METHOD /path）、baseline（借鉴到的复现基线）、self_test（本任务独立设计的验证）。只复现不算完成，所以 self_test 不能空；如果还没想好怎么自测，就先用 ask_reader 下钻或先不写 borrow")
		}
		payload["borrow"] = map[string]any{
			"related_task_id": rid,
			"endpoint":        ep,
			"baseline":        base,
			"self_test":       self,
		}
		// 账本：这条参考已经有 borrow 意图，hint 可以收口了（不再每轮提醒）。
		t.markReaderHintsConsumed(fmt.Sprintf("#%d", rid))
	}
	if retryOf > 0 {
		payload["retry_of"] = retryOf
		payload["root_intent_id"] = retryRoot
		payload["attempt"] = retryAttempt
		payload["attempt_limit"] = retryLimit
	}
	var id int64
	var err error
	if retryOf > 0 {
		id, err = t.ts.AddRetryIntent(payload, priority, anchors, "planner", retryOf)
		if err != nil {
			return 0, err
		}
	} else {
		id, err = t.ts.AddIntent(payload, priority, anchors, "planner")
		if err != nil {
			return 0, err
		}
	}
	if len(artifactIDs) > 0 {
		_ = t.ts.SetArtifactsStatusForIntent(id, "consuming", "")
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"+
		"★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。\n"+
		"★接续失败意图：若这是某条 blocked/exhausted/stopped 意图的重试/接续，必须填 retry_of=该失败意图 id，并在 parent_ids 中至少保留一个与它相同的 fact/finding 锚点；系统会写 retries 边并自动累加代数（最多重试 3 次，熔断后拒绝再挂）。重试的意图是新节点，不是复活旧意图。",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同下方顶层字段（summary/asset_ids/parent_ids/artifact_ids/priority/borrow/retry_of）。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，不依赖资产 id。"),
			"retry_of":   intp("可选（仅接续失败意图时填）：被接续的 blocked/exhausted/stopped 意图 id，默认空=新链根。要求目标必须是当前重试链末端（尚未被接替）、未达重试上限（3 次），且本次 parent_ids 与它至少共享一个锚定 fact/finding。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（**尽量传**，0/1/多个；是 list_assets 返回的资产 id，不是探索节点 id）：这条探索方向针对哪些资产（站点/接口/参数/主机等）。只要方向围绕某些具体资产就务必传上——它是「这条探索打哪些目标」的结构化标记，用于覆盖去重、把意图连入资产链路。仅当纯全局侦察、确实没有具体目标资产时才留空。"},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。"},
			"artifact_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要处理/审计的【非 Web 目标材料任务内 ID】（可选，0/1/多个；来自 list_artifacts，不是探索节点 id）。**只要意图是为某个非 Web 材料（源码/APP/小程序/固件/工控）派发的，就必须带上对应 artifact_ids**：创建意图后系统会把材料状态置为「消费中」，意图完成并产出 fact/finding 后自动置为「已消费」。状态为 unobtained（未获得）的材料不能直接派发；risk_status=risky（安全预检判定风险并隔离）的材料禁止派发/引用，系统会拒绝。"},
			"priority":   intp("优先级 0-10，默认5"),
			"borrow": map[string]any{"type": "object", "description": "可选：本条意图要借鉴某个已采纳参考任务时填（把「借鉴复现」和「自主验证」合并成一次下发，不要拆成两条意图）。字段：related_task_id=reader_refs[].related_task_id；endpoint=两边重合的 METHOD /path；baseline=从阅读者下钻/链摘要得到的复现基线；self_test=本任务独立设计的验证（变体参数/负控/兄弟实例/边界遍历）。四项都必须写，缺 self_test 会被拒绝——只复现不算完成。",
				"properties": map[string]any{
					"related_task_id": map[string]any{"type": "integer", "description": "已采纳的参考任务 id（reader_refs[].related_task_id）"},
					"endpoint":        str("重合接口：METHOD /path"),
					"baseline":        str("借鉴到的复现基线：请求形态 + 判据（来自 reader_refs.chains 或 ask_reader）"),
					"self_test":       str("本任务独立设计的验证：变体参数/负控/低权账号/兄弟实例/边界遍历，至少一条"),
				}, "required": []string{"related_task_id", "endpoint", "baseline", "self_test"}},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

// scopeGapBlockMessage returns a non-empty instruction when this task still has
// explicitly approved scope rows that have never been exercised (no matching
// asset or no fact anchor). Used to hard-block closure so an approved range can
// never be skipped like #1066's ten ports.
func (t *ToolSet) scopeGapBlockMessage() string {
	if t == nil || t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	gaps, total, err := t.as.ListApprovedScopeGaps(t.taskID, 8)
	if err != nil || total == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "不能收官：仍有 %d 条已批准范围未实测（scope_gaps）：", total)
	for _, g := range gaps {
		fmt.Fprintf(&b, " [scope#%d %s %s assets=%d tested=%d]", g.ScopeID, g.Kind, g.Value, g.Total, g.Tested)
	}
	if total > len(gaps) {
		fmt.Fprintf(&b, " 等共 %d 条", total)
	}
	b.WriteString("。请先派意图实际探测这些目标（端口关闭/不可达也要写 fact 并锚定对应资产），待 scope_gaps 清空后再证明目标或调用 goal_met。")
	return b.String()
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			// 目标要的是「拿到 shell / 权限」，而证据只是一次命令回显、本任务从头到尾
			// 没有登记过任何 shell 会话 —— 这不是达成，是把「能执行」记成了「已拿到」。
			if t.shellGate != nil {
				if msg := t.shellGate(goalNode, evidenceNode); msg != "" {
					return actool.Errorf(msg), nil
				}
			}
			// 若本次 prove_goal 会让全部目标 met，先检查是否还有已批准未实测的显式范围。
			// 有缺口就拒绝，不置 met、不触发 GoalMet；非最后目标仍允许正常 met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMetAfter := true
				for _, g := range goals {
					if g.State != "met" && g.ID != goal {
						allMetAfter = false
						break
					}
				}
				if allMetAfter {
					if msg := t.scopeGapBlockMessage(); msg != "" {
						return actool.Errorf(msg), nil
					}
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。",
		obj(map[string]any{"reason": str("达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类结束本轮的理由）")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			if msg := t.scopeGapBlockMessage(); msg != "" {
				return actool.Errorf(msg), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "记录确认的漏洞（**登记前先用 list_findings 看本任务已有漏洞，同名同资产的不会重复入库**），用 evidence 提供命令输出、日志等可验证证据。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。**name 必须在本次调用里由你根据已确认的漏洞直接写成简洁明了的中文标题**（8-24 字左右，说清「对象/接口 + 漏洞类型」，如「search 接口 UNION 注入读用户表」「404 错误页模板注入 SSTI」）；细节放 summary/reproduction，系统不再替你按规则抽取或截断标题。", obj(map[string]any{
		"vulnclass": str("漏洞类别"),
		"name":      str("**必填**：由你直接给出的简洁明了中文标题（建议 8-24 字，格式「接口/组件 + 漏洞类型」），如「repairUserList 接口 SQL 注入」「404 错误页模板注入 SSTI」；不要只写笼统类别，不写完整 URL/路径/参数、payload、数据影响或括号解释（这些写进 summary/evidence/reproduction）"),
		"severity":  str("critical|high|medium|low"), "summary": str("发现摘要"),
		"intent_id": idp("当前任务的意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id"},
		"evidence": str("证据/PoC 文本"),
		"reproduction": map[string]any{"type": "object", "description": "**结构化复现过程（确认漏洞务必填，决定报告能否被人工从零复现）**：" +
			"entry_point=触发漏洞的关键接口(方法+URL)；prerequisites=复现前置(需要的账号/角色/前序步骤，若需测试账号写清【如何注册】：接口+关键请求要点)；" +
			"steps=有序复现步骤数组，每步 {request, response, expected, proves}——**request/response 必须逐字取自你本次真实发出/收到的原文，严禁改写、编造，严禁用\"…\"/\"(略)\"/placeholder 省略或截断响应**；" +
			"expected=该步预期/结论一句话，proves=证明了什么；provenance=该漏洞的攻击链来源/依赖。你刚打完最清楚每一步，事后没人能替你还原准确。" +
			"纯命令类漏洞(无 HTTP 报文)在 request/response 里填真实命令与其输出原文即可。",
			"properties": map[string]any{
				"entry_point":   str("入口接口：方法+URL"),
				"prerequisites": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "复现前置条件(账号/角色/前序步骤；测试账号写清如何注册)"},
				"provenance":    str("攻击链来源/依赖"),
				"steps": map[string]any{"type": "array", "description": "有序复现步骤", "items": obj(map[string]any{
					"request":  str("该步真实请求原文(逐字，别改写/别编造)"),
					"response": str("该步真实响应原文(状态码+关键 header+完整 body，逐字取自真实返回；响应里的敏感字段值(clientSecret/passwordSalt/token 等)也逐字保留、不要打码成 ***，JSON 的中间字段不要用 ... 省略——报告需要完整请求响应包作证据)"),
					"expected": str("该步预期/结论一句话"),
					"proves":   str("该步证明了什么"),
				})},
			}},
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
	}, "name", "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
			Reproduction                                 json.RawMessage   `json:"reproduction"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// T14(1/2)：reproduction 原样进双写链路（节点 payload + findings 列）。
		// T14(2/2)：落库【后】异步把每步逐字报文回填成真实 exchange_id——见
		// ReproEnricher 契约（旁路、非阻塞、失败只 log，绝不影响登记）。
		// 查重兜底：模型不一定每次都先 list_findings。同任务 + 同名（忽略大小写）+ 同类别 +
		// 同资产集合 = 同一条漏洞，直接返回已有 id，不再插一条重复记录。
		// 标题由模型在 report_finding 调用中直接给出；这里只做最小清理（去空白/反引号），
		// 不做规则抽取或 28 字截断，避免把模型写的清晰标题改坏。空标题才回退到漏洞类别。
		a.Name = strings.Join(strings.Fields(strings.ReplaceAll(a.Name, "`", "")), " ")
		if a.Name == "" {
			a.Name = strings.TrimSpace(a.VulnClass)
		}
		if dup, derr := t.ts.FindDuplicateFinding(t.taskID, a.VulnClass, a.Name, a.Summary, pidList(a.AssetIDs)); derr == nil && dup > 0 {
			return actool.Text(fmt.Sprintf("duplicate: 本任务已登记过这条漏洞（finding_id=%d，同名/同类别/同资产），本次未重复登记。补充证据请用 bind_finding_traffic 或 update_finding_report，不要重复 report_finding。", dup)), nil
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), Reproduction: a.Reproduction}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// T14(2/2)：异步回填。finding 已经完整落库（含未关联的 reproduction），
		// 这里把「逐步报文 → 本任务时间窗内真实 exchange」的收窄匹配甩到后台
		// 协程——report_finding 立刻返回，登记路径不被 SQLite/PG 查询拖慢，
		// 更不可能被拖坏（enricher 内部自带 recover+log，永不抛错回本栈）。
		if t.reproEnricher != nil && db.HasReproSteps(a.Reproduction) && recorded != nil {
			enricher := t.reproEnricher
			fid, tid := recorded.FindingID, t.taskID
			repro := append(json.RawMessage(nil), a.Reproduction...)
			go enricher(fid, tid, repro)
		}
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	var artifactIDs []int64
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
		// 把意图关联的非 Web 材料 ID 写入 fact payload，便于主代理/规划者按材料 ID 追溯产出。
		artifactIDs = db.TaskArtifactIDsInPayload(node.Payload)
	}
	if len(artifactIDs) > 0 {
		payload["artifact_ids"] = artifactIDs
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n"+
		"  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n"+
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断）。\n"+
		"  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写\"观察 + 试探性读法\"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed。",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/confidence/intent_id/asset_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":  idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":     str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":   str("【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
			"confidence": str("observed（输出里直接看到）| inferred（据现象推断）。否定结论务必如实标注。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":      str("[单条] 一个独立可验证的最终目标"),
			"vulnclass": str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
				// 目标已变化 → 立刻把最新目标/约束广播给所有运行中 worker（实时的同步通道）。
				if t.notifyPolicySync != nil {
					t.notifyPolicySync(fmt.Sprintf("新增 %d 个目标：%s", len(addedTexts), strings.Join(addedTexts, "；")))
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 约束变更立即唤醒 planner，并把最新目标/约束广播给运行中 worker。
				if t.notify != nil {
					t.notify()
				}
				if t.notifyPolicySync != nil {
					t.notifyPolicySync(fmt.Sprintf("新增 %d 条操作约束：%s", len(addedTexts), strings.Join(addedTexts, "；")))
				}
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止或取消一条意图：运行中的 work 会收到终止信号并标记 stopped；排队中(open)或已暂停(paused)的意图直接标记 stopped，不再被 worker 领取。用于叫停跑偏/无意义的探索；先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止/取消的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			// 最多两轮：处理 open→running 或 running→终态 的并发状态变化。
			for attempt := 0; attempt < 2; attempt++ {
				node, err := t.ts.GetNode(id)
				if err != nil || node == nil || node.Kind != db.KindIntent {
					return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
				}
				switch node.State {
				case "open", "paused":
					changed, err := t.ts.CompareAndSetIntentState(id, node.State, "stopped")
					if err != nil {
						return actool.Errorf(fmt.Sprintf("取消意图 %d 失败: %v", id, err)), nil
					}
					if changed {
						label := "排队中"
						if node.State == "paused" {
							label = "已暂停"
						}
						return actool.Text(fmt.Sprintf("已取消%s的意图 %d，标记为 stopped", label, id)), nil
					}
					continue // 状态被并发推进，重读后再决定
				case "running":
					if err := t.killWork(id); err != nil {
						// 可能刚刚跑完/被取消，重读一次：若已不在 running 则按实际状态回复；
						// 若仍在 running（例如刚被领取但 work 尚未注册），保留原错误。
						latest, gerr := t.ts.GetNode(id)
						if gerr == nil && latest != nil && latest.Kind == db.KindIntent && latest.State != "running" {
							continue
						}
						return actool.Errorf(err.Error()), nil
					}
					return actool.Text(fmt.Sprintf("已向运行中的意图 %d 的 work 发送终止信号", id)), nil
				case "done", "blocked", "exhausted", "stopped", "deleted":
					return actool.Text(fmt.Sprintf("意图 %d 已是 %s 状态，无需终止", id, node.State)), nil
				default:
					return actool.Errorf(fmt.Sprintf("意图 %d 当前状态为 %s，无法终止", id, node.State)), nil
				}
			}
			return actool.Errorf(fmt.Sprintf("意图 %d 状态并发变化，请稍后重试", id)), nil
		})
}

// retireIntent lets the planner soft-retire queued (open) intents that have not
// started yet, e.g. when a new fact invalidates its premise or a live replacement
// already covers the direction. Mirrors Pojun's retire_intent guardrails: only
// open intents; per-round cap 6; duplicate retirements must point superseded_by
// at a live replacement; premise-invalid reasons must cite an existing fact/finding.
func (t *ToolSet) retireIntent() actool.CoreTool {
	return t.writeExpTool("retire_intent",
		"退役【尚未开始】的排队意图（open）。当新事实否定了某条排队意图的前提（死目标、入口已在别处找到、方向已被结论排除），"+
			"或它已被更完整的存活意图覆盖时调用；退役不删除证据/血缘，只置为 deleted 并记录原因，之后不会再被 worker 领取。"+
			"正在执行/已暂停的用 kill_work 终止，已 blocked/exhausted 的失败意图用 add_intent(retry_of=...) 接续；本工具不能删终态意图。\n"+
			"护栏：每轮最多 6 条；因『重复』退役必须用 superseded_by 指明存活的替代意图（open/running/done，不能指向本次要退役的）；"+
			"声称『前提失效』时必须在 reason 里引用否定它的事实/finding 节点号（如 #123）。",
		obj(map[string]any{
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要退役的意图节点 id（必须都是 open 状态；可多条；本轮累计最多 6 条）"},
			"reason": str("退役原因（必填）：写清哪条事实否定了它的前提，或为什么不再需要这条方向"),
			"superseded_by": map[string]any{"type": "array", "items": map[string]any{"type": "integer"},
				"description": "【因重复/被替代而退役时填】替代它的存活意图 id（open/running/done）。禁止指向已 deleted 的意图——那会造成覆盖断链。前提失效类退役不需要填。"},
		}, "ids", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IDs          []json.RawMessage `json:"ids"`
				Reason       string            `json:"reason"`
				SupersededBy []json.RawMessage `json:"superseded_by"`
			}
			_ = json.Unmarshal(in, &a)
			ids := pidList(a.IDs)
			reason := strings.TrimSpace(a.Reason)
			sup := pidList(a.SupersededBy)
			if len(ids) == 0 {
				return actool.Errorf("ids 不能为空：只能退役 open 状态的排队意图"), nil
			}
			if reason == "" {
				return actool.Errorf("reason 必填：写清是哪条事实/结论否定了它的前提，或为何不再需要这条方向"), nil
			}
			if remaining := maxIntentRetirePerRun - t.retiredThisRun; remaining <= 0 {
				return actool.Errorf(fmt.Sprintf("本轮退役已达上限 %d 条：先让 worker 消化积压，下一轮再清理（避免一轮清空导致链式误伤）", maxIntentRetirePerRun)), nil
			} else if len(ids) > remaining {
				return actool.Errorf(fmt.Sprintf("本轮最多还能退役 %d 条，本次提交 %d 条：请分轮处理，优先保留证据更完整的替代方向", remaining, len(ids))), nil
			}
			if len(sup) > 0 {
				for _, sid := range sup {
					if sid <= 0 {
						continue
					}
					for _, id := range ids {
						if sid == id {
							return actool.Errorf(fmt.Sprintf("superseded_by 不能指向本次要退役的意图 #%d（自指替代等于没有覆盖）", sid)), nil
						}
					}
					sn, err := t.ts.GetNode(sid)
					if err != nil || sn == nil {
						return actool.Errorf(fmt.Sprintf("superseded_by #%d 不存在：替代必须是本任务已存在的意图", sid)), nil
					}
					if sn.Kind != db.KindIntent {
						return actool.Errorf(fmt.Sprintf("superseded_by #%d 是 %q 节点：只能是意图 id", sid, sn.Kind)), nil
					}
					switch sn.State {
					case "open", "running", "done":
						// 存活替代，可接受
					default:
						return actool.Errorf(fmt.Sprintf("superseded_by #%d 当前状态为 %s：替代已被退役/终止/失败，禁止链式退役（请先确认该覆盖类仍有存活意图或事实兜底）", sid, sn.State)), nil
					}
				}
				reason += "；替代意图：" + joinNodeRefs(sup)
			}
			if reasonClaimsPremiseInvalid(reason) && !t.reasonCitesKnowledge(reason) {
				return actool.Errorf("reason 声称『前提失效/被否定』但没有引用任何现存 fact/finding 节点号：请写出否定它的事实 id（如 #123），或改为 superseded_by 表达重复"), nil
			}
			retired := []int64{}
			errs := map[string]string{}
			for _, id := range ids {
				key := strconv.FormatInt(id, 10)
				n, err := t.ts.GetNode(id)
				if err != nil || n == nil {
					errs[key] = "意图不存在（只能是本任务的意图）"
					continue
				}
				if n.Kind != db.KindIntent {
					errs[key] = "不是意图节点：" + n.Kind
					continue
				}
				switch n.State {
				case "open":
					// 可退役
				case "running", "paused":
					errs[key] = "正在执行：先用 kill_work 终止，再退役"
					continue
				default:
					errs[key] = "已是终态（" + n.State + "），无需退役"
					continue
				}
				if _, err := t.ts.SoftDeleteIntent(id, "planner 退役："+reason); err != nil {
					errs[key] = err.Error()
					continue
				}
				t.retiredThisRun++
				retired = append(retired, id)
			}
			out := map[string]any{"retired": retired, "retired_this_round": t.retiredThisRun, "round_limit": maxIntentRetirePerRun}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

const maxIntentRetirePerRun = 6

func reasonClaimsPremiseInvalid(reason string) bool {
	for _, w := range []string{"前提", "否定", "失效", "证伪", "已被回答", "死目标"} {
		if strings.Contains(reason, w) {
			return true
		}
	}
	return false
}

func (t *ToolSet) reasonCitesKnowledge(reason string) bool {
	for _, id := range nodeRefIDs(reason) {
		n, err := t.ts.GetNode(id)
		if err != nil || n == nil {
			continue
		}
		if n.Kind == db.KindFact || n.Kind == db.KindFinding {
			return true
		}
	}
	return false
}

func nodeRefIDs(s string) []int64 {
	var out []int64
	for i := 0; i < len(s); i++ {
		if s[i] != '#' {
			continue
		}
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j > i+1 {
			if n, err := strconv.ParseInt(s[i+1:j], 10, 64); err == nil && n > 0 && n < 1<<40 {
				out = append(out, n)
			}
		}
		i = j
	}
	return out
}

func joinNodeRefs(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, "#"+strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, "/")
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 消息里提到哪个参考任务，就把对应 hint 收口：账本从 pending 转 done，
			// 避免 planner 下一轮又看到 borrow_pending 重复派活。
			t.markReaderHintsConsumed(a.Message)
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("（该 work 尚无任何输出）"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// ask_reader：阅读者采纳的参考任务只能「按需下钻」——拿到的是脱敏后的
		// 测试方法（无 host/凭据），不是对方整张图。
		t.askReader(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.retireIntent(), t.steerWorkTool(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_task_scope：查看当前任务全部范围行（状态/来源/授权边界）。
		t.listTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// list_artifacts：查看任务级非 Web 目标材料（源码/APP/固件/工控等），据此派专项意图。
		t.listArtifacts(),
		// register_artifact：规划者发现/确认材料类型后也可直接登记，和主代理/worker 同工具。
		t.registerArtifact(),
	}
}
