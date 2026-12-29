package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// priorityQueueItem 是优先队列弹窗展示所需的最小任务信息。
type priorityQueueItem struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	ProjectID    *int64 `json:"project_id,omitempty"`
	Status       string `json:"status"`
	PriorityRank int64  `json:"priority_rank"`
}

func (s *Server) priorityQueueItemsLocked() []priorityQueueItem {
	items := make([]priorityQueueItem, 0)
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if !lifecycle.Queued || lifecycle.PriorityRank <= 0 || isTerminalStatus(lifecycle.Status) {
			continue
		}
		items = append(items, priorityQueueItem{
			ID:           task.ID,
			Name:         lifecycle.Name,
			Description:  task.Description,
			ProjectID:    cloneInt64Ptr(task.ProjectID),
			Status:       s.resolvedTaskStatus(task),
			PriorityRank: lifecycle.PriorityRank,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].PriorityRank != items[j].PriorityRank {
			return items[i].PriorityRank < items[j].PriorityRank
		}
		return items[i].ID < items[j].ID
	})
	for i := range items {
		items[i].PriorityRank = int64(i + 1)
	}
	return items
}

// priorityQueueList 返回当前优先队列（按排队位次从前往后）。
func (s *Server) priorityQueueList(w http.ResponseWriter, r *http.Request) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	writeJSON(w, 200, map[string]any{"items": s.priorityQueueItemsLocked()})
}

// priorityQueueReorder 用完整的有序 id 列表重排优先队列；客户端必须提交与服务端
// 当前队列完全一致的任务集合，防止拖动期间队列发生变化导致越权重排。
func (s *Server) priorityQueueReorder(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > 2000 {
		writeErr(w, 400, "ids 数量必须为 1-2000")
		return
	}
	seen := make(map[string]struct{}, len(req.IDs))
	ids := make([]string, 0, len(req.IDs))
	for _, raw := range req.IDs {
		id, ok := canonicalTaskID(strings.TrimSpace(raw))
		if !ok {
			writeErr(w, 400, "bad task id")
			return
		}
		if _, dup := seen[id]; dup {
			writeErr(w, 400, "ids 包含重复任务")
			return
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	s.concMu.Lock()
	defer s.concMu.Unlock()
	active := s.priorityQueueItemsLocked()
	if len(active) != len(ids) {
		writeErr(w, 409, "优先队列已变化，请刷新后重试")
		return
	}
	for _, item := range active {
		if _, ok := seen[item.ID]; !ok {
			writeErr(w, 409, "优先队列已变化，请刷新后重试")
			return
		}
	}
	if err := s.m.ReorderPriorityQueue(ids); err != nil {
		if errors.Is(err, db.ErrPriorityQueueChanged) {
			writeErr(w, 409, "优先队列已变化，请刷新后重试")
			return
		}
		writeErr(w, 500, fmt.Sprintf("保存优先队列顺序失败：%v", err))
		return
	}
	writeJSON(w, 200, map[string]any{"items": s.priorityQueueItemsLocked()})
}
