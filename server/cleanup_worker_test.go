package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeleteTaskQueuesCleanupJobsAndDrains(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("delete queue", "delete queue", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)

	// 工作区文件（暂存后由 files 作业在后台 RemoveAll）。
	workspace := filepath.Join(m.dir, "tasks", task.ID)
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "body.bin"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 1200 条 LLM 记录验证按 task_id 分批删除（批大小 1000）。
	for i := 0; i < 1200; i++ {
		if _, err := m.pg.Exec(`INSERT INTO llm_records(task_id, worker, status) VALUES ($1, 'planner', 'ok')`, task.ID); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	res, err := m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteLLMRecords: true, DeleteFiles: true})
	if err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if !res.CleanupQueued || res.CleanupJobsQueued < 2 {
		t.Fatalf("expected queued llm+files cleanup jobs, got queued=%v count=%d", res.CleanupQueued, res.CleanupJobsQueued)
	}
	t.Logf("DeleteTask returned in %s with %d queued cleanup jobs", time.Since(start).Round(time.Millisecond), res.CleanupJobsQueued)

	deadline := time.Now().Add(15 * time.Second)
	for {
		llmLeft, err := m.pg.CountLLMRecordsForTask(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		active, err := m.pg.ListCleanupJobs(true, 100)
		if err != nil {
			t.Fatal(err)
		}
		taskJobsActive := 0
		for _, j := range active {
			if j.TaskID == taskID {
				taskJobsActive++
			}
		}
		_, statErr := os.Stat(workspace)
		if llmLeft == 0 && taskJobsActive == 0 && os.IsNotExist(statErr) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cleanup did not drain in time: llmLeft=%d taskJobsActive=%d workspaceStatErr=%v", llmLeft, taskJobsActive, statErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got, err := m.pg.GetTask(taskID); err != nil || got != nil {
		t.Fatalf("task %d still exists after delete: got=%v err=%v", taskID, got, err)
	}
}
