package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const maxBatchControlIDs = 100

type taskControlResult struct {
	ID           string `json:"id"`
	Paused       bool   `json:"paused"`
	Queued       bool   `json:"queued"`
	PriorityRank int64  `json:"priority_rank,omitempty"`
	Status       string `json:"status"`
}

type intentControlResult struct {
	ID      int64             `json:"id"`
	State   string            `json:"state"`
	Deleted *db.IntentCleanup `json:"deleted,omitempty"`
}

// parsedTaskID carries one requested batch id together with whether it parsed.
// Invalid ids are kept rather than dropped so the response can name them.
type parsedTaskID struct {
	id    string
	valid bool
}

// normalizeBatchTaskIDs trims, canonicalizes and de-duplicates the ids of one
// batch request while preserving the caller's order. Shared by every batch
// endpoint so they agree on what counts as a duplicate.
func normalizeBatchTaskIDs(raw []string) []parsedTaskID {
	seen := map[string]bool{}
	seenInvalid := map[string]bool{}
	taskIDs := make([]parsedTaskID, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		id, valid := canonicalTaskID(trimmed)
		if !valid {
			if seenInvalid[trimmed] {
				continue
			}
			seenInvalid[trimmed] = true
			taskIDs = append(taskIDs, parsedTaskID{id: trimmed})
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		taskIDs = append(taskIDs, parsedTaskID{id: id, valid: true})
	}
	return taskIDs
}

type batchControlItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Queued bool   `json:"queued,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *Server) resumeAdmissionMode(t *Task) string {
	if t == nil {
		return "resume"
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.QueueMode == "bootstrap" {
		return "bootstrap"
	}
	if lifecycle.FirstRunAt == 0 {
		goals, err := t.Store.ListByKind(db.KindGoal, 1)
		if err == nil && len(goals) == 0 {
			return "bootstrap"
		}
	}
	return "resume"
}

// prepareResumeAdmission runs the engine warm-up needed by an already-started
// task before admission (its sessions may have been closed during a long
// pause). A never-run queued_departure task must NOT enter Engine.Run here:
// Run starts the planner loop immediately, and with no goals/intents yet the
// goalless branch would CAS it to done before admission can bootstrap it.
// Bootstrap tasks are started by startAdmittedTask after goals are created.
func (s *Server) prepareResumeAdmission(t *Task) string {
	mode := s.resumeAdmissionMode(t)
	if mode != "bootstrap" {
		s.engine.Run(s.ctx, t)
	}
	return mode
}

// applyTaskControl is shared by the single and batch endpoints. Task resume is
// deliberately limited to paused tasks; reruns and finding follow-ups use
// admitTask directly when they need to revive a terminal task.
func (s *Server) clearTaskExhaustedReason(t *Task) {
	if s == nil || s.m == nil || t == nil {
		return
	}
	if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 && s.m.PG() != nil {
		_ = s.m.PG().ClearTaskBudgetExhausted(id)
	}
	s.m.ApplyTaskBudgetPatch(t.ID, db.TaskBudgetPatch{ClearExhausted: true})
}

func (s *Server) applyTaskControl(t *Task, action string) (taskControlResult, error) {
	return s.applyTaskControlWithCause(t, action, agent.AbortPausedByUser)
}

func (s *Server) applyTaskControlWithCause(t *Task, action string, pauseCause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	switch action {
	case "force_start":
		// 强制启动（2026-12-08 用户要求）：排队中/暂停的任务直接跑，**绕过并发上限**。
		// 场景：全局并发额度被长任务占满，用户想让某个排队任务立刻开始，不等 FIFO。
		s.concMu.Lock()
		defer s.concMu.Unlock()
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, fmt.Errorf("终态任务不能强制启动，请先「重新运行」")
		}
		if s.engine.IsDeleting(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法启动")
		}
		if !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法启动")
		}
		defer s.engine.decInflight(t.ID)
		mode := s.resumeAdmissionMode(t)
		// 解暂停 + 出队 + 置 running，然后不走 reconcile 的 slots 检查直接启动。
		// 待发车（FirstRunAt==0 且无目标）必须走 bootstrap，否则引擎没有目标会立刻判完成。
		s.engine.Resume(t)
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, "running", false, mode, false); err != nil {
			return out, err
		}
		s.clearTaskExhaustedReason(t)
		s.startAdmittedTask(t, mode)
		out.Status = "running"
		log.Printf("[control] task %s 强制启动（忽略并发上限）", t.ID)
	case "priority_enqueue":
		// 加入优先队列：仍然是排队状态，不绕过并发上限；下一个空位优先拉它。
		s.concMu.Lock()
		defer s.concMu.Unlock()
		current, exists := s.m.Task(t.ID)
		if !exists || current != t || s.engine.IsDeleting(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法控制")
		}
		if !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法控制")
		}
		defer s.engine.decInflight(t.ID)
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, fmt.Errorf("终态任务不能加入优先队列")
		}
		if !lifecycle.Queued || lifecycle.Paused {
			return out, fmt.Errorf("仅排队中的任务可以加入优先队列")
		}
		rank, err := s.m.AddTaskToPriorityQueue(t.ID)
		if err != nil {
			return out, fmt.Errorf("加入优先队列失败：%w", err)
		}
		out.Status, out.Queued, out.PriorityRank = "queued", true, rank
		log.Printf("[control] task %s 加入优先队列（第 %d 位）", t.ID, rank)
	case "priority_remove":
		// 移出优先队列：回到普通 FIFO 排队（保留原 queued_at，不丢排队位置）。
		s.concMu.Lock()
		defer s.concMu.Unlock()
		if s.engine.IsDeleting(t.ID) || !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法控制")
		}
		defer s.engine.decInflight(t.ID)
		if err := s.m.RemoveTaskFromPriorityQueue(t.ID); err != nil {
			return out, err
		}
		lifecycle := t.lifecycleSnapshot()
		out.Status, out.Queued = "queued", lifecycle.Queued
		log.Printf("[control] task %s 移出优先队列", t.ID)
	case "pause":
		s.concMu.Lock()
		defer s.concMu.Unlock()
		current, exists := s.m.Task(t.ID)
		if !exists || current != t || s.engine.IsDeleting(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法控制")
		}
		if !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("任务正在删除，无法控制")
		}
		defer s.engine.decInflight(t.ID)
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, fmt.Errorf("终态任务不能执行暂停")
		}
		if lifecycle.Paused {
			return out, fmt.Errorf("任务已经暂停")
		}
		wasQueued := lifecycle.Queued
		wasEnginePaused := s.engine.IsPaused(t.ID)
		if pauseCause == nil {
			pauseCause = agent.AbortPausedByUser
		}
		s.engine.Pause(t.ID, pauseCause)
		if err := s.m.ApplyTaskPause(t.ID); err != nil {
			if !wasEnginePaused && !wasQueued {
				s.engine.Resume(t)
			}
			return out, err
		}
		// Main Agent is independently cancellable. Only cancel its current turn
		// after the persistent pause commits, so a failed control request is fully
		// compensated and does not lose an otherwise valid conversation turn.
		s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
		out.Paused, out.Status = true, "paused"
		go s.reconcileConcurrency()
	case "resume":
		// 项目已暂停时不允许 resume：绕过它会把「项目暂停但任务在跑」的口子
		// 重新撕开（2026-12-02 批量恢复就踩过这个）。先恢复项目再恢复任务。
		if t.ProjectID != nil {
			if p, err := s.m.PG().GetProject(*t.ProjectID); err == nil && p != nil && p.Status == "paused" {
				return out, fmt.Errorf("所属项目已暂停，无法继续任务（先恢复项目）")
			}
		}
		// 被墙钟超时结束的任务属于可赦免终态：预算豁免或重新设置限制后，只要
		// 图里还有 open 目标或 open/running 意图，点击继续就直接走 revive 路径，
		// 由 admitTask 重置首跑时间/deadline 并清掉 timeout 收尾标记；没有剩余
		// 工作则不假复活，避免拉起后立刻又被 goalless 分支落 done。
		lifecycle := t.lifecycleSnapshot()
		var queued bool
		var err error
		if lifecycle.Status == "timeout" {
			hasWork, werr := t.Store.HasResumableWork()
			if werr != nil {
				return out, werr
			}
			if !hasWork {
				return out, fmt.Errorf("任务已没有可继续执行的目标或意图")
			}
			queued, err = s.admitTask(t, "resume")
		} else {
			// 2026-12-14 修复：项目暂停/继续后，引擎的 planner/worker session 可能
			// 已被关闭（重启、或长时间暂停），此时 admitTaskWhen 里 ReadyFor(t)=false
			// 会判 shouldQueue=true，把「继续」变成「重新入队」——用户看到任务停在
			// 排队、且因为并发槽占满再也不启动。先 Run 把 session 建起来再准入。
			// 但待发车首启（bootstrap）不能先 Run：空图会被 goalless 分支抢先落 done，
			// 必须由 startTaskEngine 先做第 0 轮目标拆解再启动引擎。
			s.prepareResumeAdmission(t)
			queued, err = s.admitPausedTask(t)
		}
		if err != nil {
			return out, err
		}
		// 手动继续（或项目继续）后清掉项目暂停标记：下次项目暂停重新打标，
		// 不会把「以前被项目暂停过、后来手动恢复」的任务重复算进来。
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			_ = s.m.PG().ClearTaskPausedByProject(id)
		}
		// 恢复后清掉旧的“预算/越界耗尽”停摆原因，避免 DTO/规划者上下文仍显示
		// 已遏制原因，造成状态矛盾或 planner 误以为违规计数仍满载。
		s.clearTaskExhaustedReason(t)
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	default:
		return out, fmt.Errorf("action must be pause|resume|force_start|priority_enqueue|priority_remove")
	}
	log.Printf("[task] #%s %s", t.ID, map[string]string{"pause": "已暂停", "resume": "已继续", "priority_enqueue": "已加入优先队列", "priority_remove": "已移出优先队列"}[action])
	return out, nil
}

// intentSummaryOf 取意图 payload 里的 summary,供删除通知在意图节点消失(真删除)前留档。
func intentSummaryOf(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
	}
	return ""
}

func (s *Server) applyIntentControl(ctx context.Context, t *Task, iid int64, action, reason, mode string) (intentControlResult, error) {
	out := intentControlResult{ID: iid}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return out, err
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return out, fmt.Errorf("继承意图为只读，不能控制")
		}
		return out, fmt.Errorf("intent not found")
	}
	if node.Kind != db.KindIntent {
		return out, fmt.Errorf("node is not an intent")
	}
	switch action {
	case "pause":
		if node.State != "running" {
			return out, fmt.Errorf("仅运行中的意图可以暂停")
		}
		if err := s.engine.ControlWork(ctx, iid, "pause"); err != nil {
			return out, err
		}
		out.State = "paused"
	case "resume":
		if node.State != "paused" {
			return out, fmt.Errorf("仅已暂停的意图可以恢复")
		}
		changed, err := t.Store.CompareAndSetIntentState(iid, "paused", "open")
		if err != nil {
			return out, err
		}
		if !changed {
			return out, fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
		}
		t.Notify()
		out.State = "open"
	case "cancel":
		// 删除支持两种模式:
		//   soft(默认,假删除):意图停到 state='deleted'、删除原因记入 delete_reason 字段,
		//     保留意图节点与全部产出/血缘,不再在图上另挂 fact。
		//   hard(真删除):物理删除该意图及"仅由它支撑"的独占子孙节点(级联到叶子),避免留下
		//     孤立数据;共享节点、goal、任务根事实保留。
		// 两种模式都用 cancelled 触发告知 planner(意图内容 + 删除原因),让它据此重规划。
		if node.State != "running" && node.State != "paused" && node.State != "open" {
			return out, fmt.Errorf("仅待领/运行中/已暂停的意图可以删除")
		}
		reason = strings.TrimSpace(reason)
		if reason == "" {
			return out, fmt.Errorf("请填写删除原因")
		}
		if node.State == "running" {
			if err := s.engine.ControlWork(ctx, iid, "cancel"); err != nil {
				return out, err
			}
		}
		summary := intentSummaryOf(node)
		if mode == "hard" {
			cleanup, err := t.Store.CancelIntent(iid)
			if err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.Deleted = &cleanup
			out.State = "" // 节点已删除,前端据 Deleted 从列表移除
		} else {
			if _, err := t.Store.SoftDeleteIntent(iid, reason); err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.State = db.StateIntentDeleted
		}
	default:
		return out, fmt.Errorf("action must be pause|resume|cancel")
	}
	return out, nil
}

func (s *Server) controlTasksBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		writeErr(w, 400, fmt.Sprintf("task_ids 数量必须为 1-%d", maxBatchControlIDs))
		return
	}
	items := make([]batchControlItem, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := batchControlItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
			items = append(items, item)
			continue
		}
		t, ok := s.m.Task(parsed.id)
		if !ok {
			item.Error = "task not found"
			items = append(items, item)
			continue
		}
		result, err := s.applyTaskControl(t, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
