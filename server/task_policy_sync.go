package server

import (
	"encoding/json"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// broadcastTaskPolicyWorkers sends the latest goals+constraints snapshot to every
// worker currently running under t. Returns how many running works received it.
func (s *Server) broadcastTaskPolicyWorkers(t *Task, summary string) int {
	if s == nil || s.engine == nil || s.m == nil || t == nil || t.Store == nil {
		return 0
	}
	msg := agent.TaskPolicySyncMessage(t.Store, s.m.TaskGoalValue(t.ID))
	if msg == "" {
		return 0
	}
	n := s.engine.BroadcastTaskPolicySync(t.ID, msg)
	if n > 0 {
		log.Printf("[policy-sync] task %s 已把最新目标/约束投递给 %d 个运行中 worker（%s）", t.ID, n, summary)
	}
	return n
}

// notifyTaskPolicyLive wakes the planner with a policy_sync trigger and broadcasts
// the latest goals+constraints snapshot to running workers.
func (s *Server) notifyTaskPolicyLive(t *Task, summary string) {
	if t == nil {
		return
	}
	t.NotifyPolicySync(summary)
	s.broadcastTaskPolicyWorkers(t, summary)
}

// broadcastTaskPolicyByID is the callback fallback for callers that only know the
// numeric task id (main-agent set_goals / set_constraints).
func (s *Server) broadcastTaskPolicyByID(taskID int64, summary string) {
	if s == nil || taskID <= 0 {
		return
	}
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
		s.broadcastTaskPolicyWorkers(t, summary)
	}
}

func (s *Server) notifyProjectConstraintsLive(pid int64, summary string) {
	if s == nil || s.m == nil || pid <= 0 {
		return
	}
	for _, task := range s.m.List() {
		if task == nil || task.ProjectID == nil || *task.ProjectID != pid {
			continue
		}
		if isTerminalStatus(task.lifecycleSnapshot().Status) {
			continue
		}
		s.notifyTaskPolicyLive(task, summary)
	}
}

type projectGoalKey struct {
	text      string
	vulnClass string
}

func projectGoalKeys(goals []db.TemplateGoal, target string) []projectGoalKey {
	out := make([]projectGoalKey, 0, len(goals))
	seen := map[projectGoalKey]bool{}
	for _, g := range goals {
		text := strings.TrimSpace(strings.ReplaceAll(g.Text, "{target}", target))
		if text == "" {
			continue
		}
		k := projectGoalKey{text: text, vulnClass: strings.TrimSpace(g.VulnClass)}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

func goalNodeKey(n *db.Node) projectGoalKey {
	if n == nil {
		return projectGoalKey{}
	}
	var p struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return projectGoalKey{text: strings.TrimSpace(p.Text), vulnClass: strings.TrimSpace(p.VulnClass)}
}

// syncTaskProjectGoalNodes aligns a task's goal nodes with the project's parsed
// goals while preserving human-authored goals and the met/open state of unchanged
// goals. It returns (added, removed). Uses the project idempotent definition:
// non-human goals not present in the project goal list are removed; missing
// project goals are added as origin="project".
func syncTaskProjectGoalNodes(store *db.ExplorationStore, goals []db.TemplateGoal, target string) (int, int, error) {
	if store == nil {
		return 0, 0, nil
	}
	desired := projectGoalKeys(goals, target)
	desiredSet := make(map[projectGoalKey]bool, len(desired))
	for _, k := range desired {
		desiredSet[k] = true
	}
	existing, err := store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return 0, 0, err
	}
	existingSet := map[projectGoalKey]bool{}
	var remove []*db.Node
	for _, n := range existing {
		k := goalNodeKey(n)
		if k.text != "" {
			existingSet[k] = true
		}
		if n.Origin == "human" {
			continue // 任务自己/人工加的目标不动
		}
		if !desiredSet[k] {
			remove = append(remove, n)
		}
	}
	added := 0
	for _, k := range desired {
		if existingSet[k] {
			continue
		}
		payload := map[string]any{"text": k.text}
		if k.vulnClass != "" {
			payload["vulnclass"] = k.vulnClass
		}
		id, err := store.AddGoal(payload, "project")
		if err != nil {
			return added, 0, err
		}
		if of, _ := store.OriginFactID(); of > 0 && id > 0 {
			_ = store.Link(of, db.RelSpawns, id)
		}
		existingSet[k] = true
		added++
	}
	removed := 0
	for _, n := range remove {
		if err := store.DeleteGoal(n.ID); err != nil {
			continue
		}
		removed++
	}
	return added, removed, nil
}
