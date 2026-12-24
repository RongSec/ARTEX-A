package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// RoundTaint collects signals observed during one planner/main-agent round
// that make its workspace untrusted (prompt-injection output, hard guard block,
// scope violation). A tainted round is never promoted to the trusted task
// checkpoint; the next round resumes from the last clean checkpoint.
type RoundTaint struct {
	mu      sync.Mutex
	reasons []string
}

type roundTaintKey struct{}

// WithRoundTaint attaches a fresh taint recorder to ctx.
func WithRoundTaint(ctx context.Context) (context.Context, *RoundTaint) {
	rt := &RoundTaint{}
	return context.WithValue(ctx, roundTaintKey{}, rt), rt
}

// MarkRoundTaint records a taint reason on the round carried by ctx. It is a
// no-op outside a planner/main-agent round (worker/retest/etc).
func MarkRoundTaint(ctx context.Context, reason string) {
	if ctx == nil || reason == "" {
		return
	}
	rt, _ := ctx.Value(roundTaintKey{}).(*RoundTaint)
	if rt == nil {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, r := range rt.reasons {
		if r == reason {
			return
		}
	}
	if len(rt.reasons) < 8 {
		rt.reasons = append(rt.reasons, reason)
	}
}

// Reasons returns a sorted copy of the recorded taint reasons.
func (rt *RoundTaint) Reasons() []string {
	if rt == nil {
		return nil
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	out := append([]string(nil), rt.reasons...)
	sort.Strings(out)
	return out
}

// plannerRound is the live state of one disposable planner/main-agent round.
type plannerRound struct {
	DataDir    string
	TaskID     int64
	Purpose    string
	TaskDir    string
	RoundDir   string
	BackupDir  string
	MarkerPath string
	lockKey    string
}

type roundMarker struct {
	Purpose   string `json:"purpose"`
	TaskID    int64  `json:"task_id"`
	TaskDir   string `json:"task_dir"`
	BackupDir string `json:"backup_dir"`
	RoundDir  string `json:"round_dir"`
	StartedAt string `json:"started_at"`
}

var roundLocks sync.Map // dataDir|taskID -> *sync.Mutex

func lockTaskRound(key string) *sync.Mutex {
	v, _ := roundLocks.LoadOrStore(key, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu
}

func unlockTaskRound(key string) {
	if v, ok := roundLocks.Load(key); ok {
		v.(*sync.Mutex).Unlock()
	}
}

func roundBaseDir(dataDir string, taskID int64) string {
	return filepath.Join(dataDir, "runtime", "rounds", "task-"+strconv.FormatInt(taskID, 10))
}

// isWorkerEntry reports whether a top-level entry in data/tasks/<id> belongs
// to a worker intent directory (i<intentID>) or its history symlink. Planner /
// main-agent round backup, rollback and snapshots must never copy, restore or
// archive active worker trees.
func isWorkerEntry(name string) bool {
	if len(name) < 2 || name[0] != 'i' {
		return false
	}
	for _, r := range name[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// beginPlannerRound creates a backup of the current trusted checkpoint and a
// crash marker before a planner/main-agent call starts. If a marker from a
// crashed previous round exists, the workspace is restored first. The caller
// must finish via finishPlannerRound or abortPlannerRound (both release the
// per-task round lock).
func beginPlannerRound(dataDir string, taskID int64, purpose, taskDir string) (*plannerRound, error) {
	if dataDir == "" || taskID <= 0 || purpose == "" || taskDir == "" {
		return nil, fmt.Errorf("invalid planner round args")
	}
	key := dataDir + "|" + strconv.FormatInt(taskID, 10)
	lockTaskRound(key)
	base := roundBaseDir(dataDir, taskID)
	if err := os.MkdirAll(base, 0o700); err != nil {
		unlockTaskRound(key)
		return nil, err
	}
	markerPath := filepath.Join(base, purpose+".json")
	if _, err := os.Stat(markerPath); err == nil {
		if rerr := recoverOneRoundMarker(dataDir, taskID, purpose, markerPath); rerr != nil {
			unlockTaskRound(key)
			return nil, rerr
		}
	}
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		unlockTaskRound(key)
		return nil, err
	}
	roundDir := filepath.Join(base, fmt.Sprintf("%s-%d", purpose, time.Now().UnixNano()))
	backupDir := filepath.Join(roundDir, "backup")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		unlockTaskRound(key)
		return nil, err
	}
	if err := copyPlannerOwned(taskDir, backupDir); err != nil {
		_ = os.RemoveAll(roundDir)
		unlockTaskRound(key)
		return nil, fmt.Errorf("backup planner workspace failed: %w", err)
	}
	m := roundMarker{
		Purpose: purpose, TaskID: taskID, TaskDir: taskDir, BackupDir: backupDir,
		RoundDir: roundDir, StartedAt: time.Now().Format(time.RFC3339),
	}
	raw, _ := json.MarshalIndent(m, "", "  ")
	tmp := markerPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		_ = os.RemoveAll(roundDir)
		unlockTaskRound(key)
		return nil, err
	}
	if err := os.Rename(tmp, markerPath); err != nil {
		_ = os.Remove(tmp)
		_ = os.RemoveAll(roundDir)
		unlockTaskRound(key)
		return nil, err
	}
	return &plannerRound{
		DataDir: dataDir, TaskID: taskID, Purpose: purpose, TaskDir: taskDir,
		RoundDir: roundDir, BackupDir: backupDir, MarkerPath: markerPath, lockKey: key,
	}, nil
}

// abortPlannerRound cleans up a round that failed before the sandbox started.
// The workspace has not been modified yet, so the backup is simply discarded.
func abortPlannerRound(r *plannerRound) {
	if r == nil {
		return
	}
	_ = os.Remove(r.MarkerPath)
	_ = os.RemoveAll(r.RoundDir)
	unlockTaskRound(r.lockKey)
}

// finishPlannerRound closes the round sandbox, snapshots the planner-owned
// workspace into audit/sandbox, and either commits it as the new trusted
// checkpoint (clean round) or rolls the workspace back to the previous
// checkpoint (tainted / failed round). Worker intent dirs are untouched.
func finishPlannerRound(dataDir string, taskID int64, purpose, taskDir string, round *plannerRound, sb *actool.ExecSandbox, cfg SandboxRuntimeConfig, taint *RoundTaint) {
	if round == nil {
		if sb != nil {
			sb.Close()
		}
		return
	}
	defer unlockTaskRound(round.lockKey)
	if sb != nil {
		sb.Close()
	}
	reasons := taint.Reasons()
	tainted := len(reasons) > 0

	manifest, files, total, snapErr := SnapshotPlannerRound(dataDir, taskID, purpose, taskDir, tainted, reasons, !tainted)
	cleanupRound := func() {
		_ = os.Remove(round.MarkerPath)
		_ = os.RemoveAll(round.RoundDir)
	}
	if snapErr != nil {
		if rerr := restorePlannerOwned(taskDir, round.BackupDir); rerr == nil {
			if SandboxAuditEvent != nil {
				SandboxAuditEvent(taskID, 0, "planner_round_quarantined",
					fmt.Sprintf("%s 本轮工作区快照失败，已回滚到上一可信检查点并销毁本轮状态", roundPurposeLabel(purpose)),
					map[string]any{"purpose": purpose, "tainted": true, "reasons": []string{"snapshot_failed"}, "restored": true, "error": snapErr.Error()})
			}
			cleanupRound()
			return
		} else {
			if SandboxAuditEvent != nil {
				SandboxAuditEvent(taskID, 0, "planner_round_restore_failed",
					fmt.Sprintf("%s 本轮快照失败且工作区回滚失败：%v", roundPurposeLabel(purpose), rerr),
					map[string]any{"purpose": purpose, "snapshot_error": snapErr.Error(), "error": rerr.Error()})
			}
			return // keep marker/backup for next-round recovery
		}
	}
	if tainted {
		if rerr := restorePlannerOwned(taskDir, round.BackupDir); rerr != nil {
			if SandboxAuditEvent != nil {
				SandboxAuditEvent(taskID, 0, "planner_round_restore_failed",
					fmt.Sprintf("%s 本轮被标记污染（%s），工作区回滚失败：%v", roundPurposeLabel(purpose), strings.Join(reasons, ","), rerr),
					map[string]any{"purpose": purpose, "tainted": true, "reasons": reasons, "manifest": manifest, "error": rerr.Error()})
			}
			return // keep marker/backup for next-round recovery
		}
		if SandboxAuditEvent != nil {
			SandboxAuditEvent(taskID, 0, "planner_round_quarantined",
				fmt.Sprintf("%s 本轮命中污染信号（%s）：工作区已回滚到上一可信检查点，污染快照隔离留存（%d 个文件 / %d 字节）",
					roundPurposeLabel(purpose), strings.Join(reasons, ","), files, total),
				map[string]any{"purpose": purpose, "tainted": true, "reasons": reasons, "manifest": manifest, "files": files, "bytes": total, "restored": true, "granularity": cfg.Granularity})
		}
		cleanupRound()
		return
	}
	if SandboxAuditEvent != nil {
		SandboxAuditEvent(taskID, 0, "planner_round_committed",
			fmt.Sprintf("%s 本轮通过可信检查：工作区已快照归档并提交为新检查点（%d 个文件 / %d 字节）",
				roundPurposeLabel(purpose), files, total),
			map[string]any{"purpose": purpose, "tainted": false, "manifest": manifest, "files": files, "bytes": total, "promoted": true, "granularity": cfg.Granularity})
	}
	cleanupRound()
}

func roundPurposeLabel(purpose string) string {
	switch purpose {
	case "planner":
		return "规划者"
	case "mainagent":
		return "主 Agent"
	default:
		return purpose
	}
}

// SnapshotPlannerRound archives only planner/main-agent-owned files (worker
// i<intent> trees excluded) into audit/sandbox/task-<id>/<timestamp>/.
func SnapshotPlannerRound(dataDir string, taskID int64, purpose, dir string, tainted bool, reasons []string, promoted bool) (string, int, int64, error) {
	opt := snapshotOptions{
		purpose: purpose, tainted: tainted, taintReasons: append([]string(nil), reasons...), promoted: promoted,
		skipDir: func(rel, name string) bool {
			return !strings.Contains(rel, "/") && isWorkerEntry(name)
		},
	}
	return snapshotSandbox(dataDir, taskID, 0, dir, opt)
}

// copyPlannerOwned copies planner/main-agent-owned regular files/dirs from src
// to dst. Worker entries (i<intent>) and sandbox runtime artifacts are skipped;
// symlinks are never followed or copied.
func copyPlannerOwned(src, dst string) error {
	st, err := os.Stat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !st.IsDir() {
		return nil
	}
	return filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return nil
		}
		top := rel
		if i := strings.IndexRune(rel, os.PathSeparator); i >= 0 {
			top = rel[:i]
		}
		if isWorkerEntry(top) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if rel == ".sandbox-ca.pem" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		target := filepath.Join(dst, rel)
		if info.Mode()&os.ModeSymlink != 0 {
			// Preserve non-worker symlinks (e.g. terminal task snapshot links)
			// verbatim in the backup so rollback does not drop the trusted
			// read-only view. Worker entries were already skipped above.
			linkTarget, lerr := os.Readlink(path)
			if lerr != nil {
				return nil
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.Remove(target)
			_ = os.Symlink(linkTarget, target)
			return nil
		}
		if !info.Mode().IsRegular() && !d.IsDir() {
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyRegularFile(path, target, info.Mode().Perm())
	})
}

func copyRegularFile(src, dst string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	mode := os.FileMode(0o644)
	if perm&0o111 != 0 {
		mode = 0o755
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

// restorePlannerOwned replaces planner/main-agent-owned entries in taskDir with
// the backup copy, leaving worker i<intent> entries untouched.
func restorePlannerOwned(taskDir, backupDir string) error {
	if taskDir == "" || backupDir == "" {
		return fmt.Errorf("empty taskDir or backupDir")
	}
	if _, err := os.Stat(backupDir); err != nil {
		return fmt.Errorf("backup dir unavailable: %w", err)
	}
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if isWorkerEntry(e.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(taskDir, e.Name())); err != nil {
			return err
		}
	}
	return copyPlannerOwned(backupDir, taskDir)
}

func readRoundMarker(path string) (roundMarker, error) {
	var m roundMarker
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, err
	}
	return m, nil
}

func recoverOneRoundMarker(dataDir string, taskID int64, purpose, markerPath string) error {
	m, err := readRoundMarker(markerPath)
	if err != nil {
		// Corrupt marker: do not trap the task forever, drop it with an audit note.
		_ = os.Remove(markerPath)
		if SandboxAuditEvent != nil {
			SandboxAuditEvent(taskID, 0, "planner_round_recovered",
				fmt.Sprintf("%s 发现损坏的轮次标记并已清除（未恢复工作区）", roundPurposeLabel(purpose)),
				map[string]any{"purpose": purpose, "marker": markerPath, "error": err.Error()})
		}
		return nil
	}
	if _, statErr := os.Stat(m.BackupDir); statErr != nil {
		_ = os.Remove(markerPath)
		if m.RoundDir != "" {
			_ = os.RemoveAll(m.RoundDir)
		}
		if SandboxAuditEvent != nil {
			SandboxAuditEvent(taskID, 0, "planner_round_recovered",
				fmt.Sprintf("%s 发现上次未正常结束的轮次，但备份已丢失，已清除标记", roundPurposeLabel(purpose)),
				map[string]any{"purpose": purpose, "marker": markerPath, "backup": m.BackupDir})
		}
		return nil
	}
	if err := restorePlannerOwned(m.TaskDir, m.BackupDir); err != nil {
		return fmt.Errorf("recover planner round %s: %w", purpose, err)
	}
	_ = os.Remove(markerPath)
	if m.RoundDir != "" {
		_ = os.RemoveAll(m.RoundDir)
	}
	if SandboxAuditEvent != nil {
		SandboxAuditEvent(taskID, 0, "planner_round_recovered",
			fmt.Sprintf("%s 上次轮次未正常结束，启动新一轮前已从备份回滚工作区到上一可信检查点", roundPurposeLabel(purpose)),
			map[string]any{"purpose": purpose, "marker": markerPath, "restored": true, "backup": m.BackupDir})
	}
	return nil
}

// RecoverPlannerRounds rolls back any crashed planner/main-agent round markers
// for a task. The terminal task sweeper calls this before archiving the task
// workspace so a crashed dirty round cannot leak into the terminal snapshot.
func RecoverPlannerRounds(dataDir string, taskID int64) error {
	if dataDir == "" || taskID <= 0 {
		return nil
	}
	key := dataDir + "|" + strconv.FormatInt(taskID, 10)
	lockTaskRound(key)
	defer unlockTaskRound(key)
	base := roundBaseDir(dataDir, taskID)
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var firstErr error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		purpose := strings.TrimSuffix(e.Name(), ".json")
		if err := recoverOneRoundMarker(dataDir, taskID, purpose, filepath.Join(base, e.Name())); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// Best-effort: prune empty round base.
	_ = os.Remove(base)
	return firstErr
}
