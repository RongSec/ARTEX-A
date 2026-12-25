package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// r40：删除任务/项目的外部清理 worker（对齐 Pojun cleanup_jobs）。
// 单通道顺序消费 cleanup_jobs；每条作业独立重试 3 次，状态和进度落库，
// 进程重启后可继续执行。LLM 记录按 task_id 索引分批删除，流量删除与
// 暂存目录 RemoveAll 均不再阻塞 HTTP 请求或 PostgreSQL 删除事务。
func (m *Manager) startCleanupWorker() {
	if m == nil || m.pg == nil {
		return
	}
	if m.cleanupWake == nil {
		m.cleanupWake = make(chan struct{}, 1)
	}
	if n, err := m.pg.RequeueStaleCleanupJobs(); err != nil {
		log.Printf("[cleanup] 恢复上次未完成清理作业失败: %v", err)
	} else if n > 0 {
		log.Printf("[cleanup] 已将 %d 条退出时 running 的清理作业放回队列", n)
	}
	if err := m.RecoverTaskDeleteStages(); err != nil {
		log.Printf("[cleanup] 恢复任务文件暂存目录失败: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cleanupCancel = cancel
	m.cleanupWG.Add(1)
	go func() {
		defer m.cleanupWG.Done()
		m.cleanupLoop(ctx)
	}()
}

func (m *Manager) wakeCleanup() {
	if m == nil || m.cleanupWake == nil {
		return
	}
	select {
	case m.cleanupWake <- struct{}{}:
	default:
	}
}

func (m *Manager) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		worked, err := m.runOneCleanupJob(ctx)
		if err != nil {
			log.Printf("[cleanup] 领取清理作业失败: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		if worked {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-m.cleanupWake:
		case <-ticker.C:
		}
	}
}

func (m *Manager) runOneCleanupJob(ctx context.Context) (bool, error) {
	job, err := m.pg.ClaimCleanupJob(ctx)
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}
	done, total, execErr := m.executeCleanupJob(ctx, job)
	if execErr != nil {
		if ctx.Err() != nil {
			// 进程退出：保持 running，下次启动由 RequeueStaleCleanupJobs 恢复。
			log.Printf("[cleanup] 作业 #%d task=%d kind=%s 因进程退出中断", job.ID, job.TaskID, job.Kind)
			return true, nil
		}
		if ferr := m.pg.FailCleanupJob(job.ID, execErr); ferr != nil {
			log.Printf("[cleanup] 作业 #%d 记录失败状态出错: %v", job.ID, ferr)
		}
		log.Printf("[cleanup] 作业 #%d task=%d kind=%s 第 %d 次执行失败: %v", job.ID, job.TaskID, job.Kind, job.Attempts, execErr)
		return true, nil
	}
	if err := m.pg.FinishCleanupJob(job.ID, done, total); err != nil {
		log.Printf("[cleanup] 作业 #%d 完成状态落库失败: %v", job.ID, err)
	}
	log.Printf("[cleanup] 作业 #%d task=%d kind=%s 完成 done=%d total=%d", job.ID, job.TaskID, job.Kind, done, total)
	return true, nil
}

func (m *Manager) executeCleanupJob(ctx context.Context, job *pgdb.CleanupJob) (int64, int64, error) {
	if job == nil {
		return 0, 0, nil
	}
	switch job.Kind {
	case pgdb.CleanupKindLLM:
		taskID := strconv.FormatInt(job.TaskID, 10)
		total, err := m.pg.CountLLMRecordsForTask(taskID)
		if err != nil {
			return 0, 0, fmt.Errorf("count llm_records: %w", err)
		}
		_ = m.pg.UpdateCleanupJobProgress(job.ID, 0, total)
		var done int64
		for {
			if ctx != nil && ctx.Err() != nil {
				return done, total, ctx.Err()
			}
			n, err := m.pg.DeleteLLMRecordsBatch(taskID, 1000)
			if err != nil {
				return done, total, fmt.Errorf("delete llm_records batch: %w", err)
			}
			if n <= 0 {
				break
			}
			done += n
			if done > total {
				total = done
			}
			_ = m.pg.UpdateCleanupJobProgress(job.ID, done, total)
		}
		return done, total, nil

	case pgdb.CleanupKindTraffic:
		var payload struct {
			Hosts []string `json:"hosts"`
		}
		if strings.TrimSpace(job.Payload) != "" {
			if err := json.Unmarshal([]byte(job.Payload), &payload); err != nil {
				return 0, 0, fmt.Errorf("decode traffic payload: %w", err)
			}
		}
		if m.traffic == nil || len(payload.Hosts) == 0 {
			return 0, 0, nil
		}
		n, err := m.traffic.DeleteHostsExact(payload.Hosts)
		if err != nil {
			return n, 0, fmt.Errorf("delete traffic hosts: %w", err)
		}
		return n, n, nil

	case pgdb.CleanupKindFiles:
		var payload struct {
			StageDir string `json:"stage_dir"`
		}
		if strings.TrimSpace(job.Payload) != "" {
			if err := json.Unmarshal([]byte(job.Payload), &payload); err != nil {
				return 0, 0, fmt.Errorf("decode files payload: %w", err)
			}
		}
		stageDir := strings.TrimSpace(payload.StageDir)
		if stageDir == "" {
			return 0, 0, nil
		}
		parent := filepath.Join(m.dir, ".delete-staging")
		if !pathWithinDir(parent, stageDir) || filepath.Clean(stageDir) == filepath.Clean(parent) {
			return 0, 0, fmt.Errorf("refuse to remove path outside delete staging: %s", stageDir)
		}
		if err := os.RemoveAll(stageDir); err != nil {
			return 0, 0, fmt.Errorf("remove staged task files: %w", err)
		}
		return 1, 1, nil
	default:
		return 0, 0, fmt.Errorf("unknown cleanup kind %q", job.Kind)
	}
}

func pathWithinDir(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, candAbs)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// RecoverTaskDeleteStages resolves task workspace/transcript staging dirs left by
// a process exit. If the task row still exists, PostgreSQL rolled back and the
// staged paths are restored; if the task row is gone, the staged dir is purged.
func (m *Manager) RecoverTaskDeleteStages() error {
	if m == nil || m.pg == nil {
		return nil
	}
	parent := filepath.Join(m.dir, ".delete-staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(stageDir, taskDeleteStageJournalName))
		if os.IsNotExist(err) {
			// 旧版本没有 journal，无法无损恢复；保留目录供人工检查。
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("读取任务文件暂存日志 %s: %w", stageDir, err))
			continue
		}
		var journal taskDeleteStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("解析任务文件暂存日志 %s: %w", stageDir, err))
			continue
		}
		if journal.Version != 1 || journal.TaskID == "" {
			errs = append(errs, fmt.Errorf("任务文件暂存日志 %s 缺少有效版本或任务 ID", stageDir))
			continue
		}
		taskID, err := strconv.ParseInt(journal.TaskID, 10, 64)
		if err != nil || taskID <= 0 {
			errs = append(errs, fmt.Errorf("任务文件暂存日志 %s 任务 ID 无效", stageDir))
			continue
		}
		moves := make([]stagedTaskPath, 0, len(journal.Moves))
		valid := true
		for _, move := range journal.Moves {
			if !pathWithinDir(m.dir, move.Source) || !pathWithinDir(stageDir, move.Staged) {
				errs = append(errs, fmt.Errorf("任务文件暂存日志 %s 含越界路径", stageDir))
				valid = false
				break
			}
			moves = append(moves, move)
		}
		if !valid {
			continue
		}
		var exists bool
		if err := m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, taskID).Scan(&exists); err != nil {
			errs = append(errs, fmt.Errorf("检查任务 %d 是否存在失败: %w", taskID, err))
			continue
		}
		if exists {
			stage := &taskFileDeleteStage{stageDir: stageDir, moves: moves}
			if err := stage.rollback(); err != nil {
				errs = append(errs, fmt.Errorf("恢复任务 %d 暂存文件失败: %w", taskID, err))
			} else {
				log.Printf("[cleanup] 已恢复任务 %d 的暂存文件（数据库事务已回滚）", taskID)
			}
			continue
		}
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("清理任务 %d 已提交暂存目录失败: %w", taskID, err))
		} else {
			log.Printf("[cleanup] 已清理任务 %d 的残留暂存目录（数据库已提交）", taskID)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("恢复任务文件暂存目录存在错误: %v", errs)
	}
	return nil
}
