package server

import (
	"testing"
	"time"
)

func TestTaskDeadlineHonorsBudgetExempt(t *testing.T) {
	e := &Engine{}
	deadline := time.Now().Add(time.Hour).Unix()
	task := &Task{ID: "1", TimeoutSeconds: 86400}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.DeadlineAt = deadline
		state.BudgetExempt = true
	})
	if got := e.taskDeadline(task); got != 0 {
		t.Fatalf("taskDeadline with BudgetExempt = %d, want 0", got)
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.BudgetExempt = false
	})
	if got := e.taskDeadline(task); got != deadline {
		t.Fatalf("taskDeadline after clearing BudgetExempt = %d, want %d", got, deadline)
	}
}
