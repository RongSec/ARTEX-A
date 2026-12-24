package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"context"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxRuntimeConfig is the per-task runtime sandbox policy resolved by the
// server from the honeypot policy + task honeypot mode.
type SandboxRuntimeConfig struct {
	Enabled          bool
	Granularity      string // "task" | "intent"
	RetentionMinutes int
}

// SandboxConfigForTask is wired by the server at startup. It returns the
// effective runtime sandbox settings for a task; nil hook = sandbox disabled.
var SandboxConfigForTask func(taskID int64) SandboxRuntimeConfig

// SandboxAuditEvent is wired by the server to append audit records into
// honeypot_events. It intentionally lives outside the sandbox workspace.
var SandboxAuditEvent func(taskID, intentID int64, kind, message string, meta map[string]any)

// HoneypotEnforcementEnabled is wired by the server to reflect the global
// honeypot master switch. When it returns false, intent-creation hard-budget
// interception is skipped so ordinary tasks are unaffected. nil preserves the
// legacy behavior for standalone agent unit tests.
var HoneypotEnforcementEnabled func(taskID int64) bool

// RetestSandboxConfig / RetestEgressPolicy are wired by the server for
// 漏洞复测会话（ChatAgent/retester）。复测会话不属于任务执行流，按会话工作区
// 套同一套 bubblewrap 运行时隔离 + 空 netns egress 代理；原任务/漏洞资产用于
// 解析 allowlist，避免复测重新把目标内容暴露在宿主工作目录里。
var (
	RetestSandboxConfig func() SandboxRuntimeConfig
	RetestEgressPolicy  func(taskID, findingID int64) (guard.ScopeAllowlist, bool, error)
)

// RetestScope carries the original task/finding ids through context into
// ChatAgent.Chat for retester sessions.
type RetestScope struct {
	TaskID    int64
	FindingID int64
}

type retestScopeKey struct{}

func WithRetestScope(ctx context.Context, taskID, findingID int64) context.Context {
	return context.WithValue(ctx, retestScopeKey{}, RetestScope{TaskID: taskID, FindingID: findingID})
}

func RetestScopeFromContext(ctx context.Context) (RetestScope, bool) {
	v, ok := ctx.Value(retestScopeKey{}).(RetestScope)
	return v, ok
}

// newRetestSandbox builds the runtime-isolated sandbox for one retest
// conversation turn. Returns (nil, cfg, nil) when sandbox is disabled.
func newRetestSandbox(taskID, findingID, conversationID int64, dataDir, runDir string, env []string) (*actool.ExecSandbox, SandboxRuntimeConfig, error) {
	if RetestSandboxConfig == nil {
		return nil, SandboxRuntimeConfig{}, nil
	}
	cfg := RetestSandboxConfig()
	if !cfg.Enabled {
		return nil, cfg, nil
	}
	sb, err := actool.NewBwrapSandbox(fmt.Sprintf("retest-finding%d-conv%d", findingID, conversationID), runDir, env)
	if err != nil {
		return nil, cfg, fmt.Errorf("retest runtime sandbox enabled but unavailable: %w", err)
	}
	if dataDir != "" && taskID > 0 {
		taskDir := filepath.Join(dataDir, "tasks", fmt.Sprintf("%d", taskID))
		if st, serr := os.Stat(taskDir); serr == nil && st.IsDir() {
			sb.AddReadOnlyBind(taskDir, taskDir)
		}
		snapTaskDir := filepath.Join(dataDir, "audit", "sandbox", fmt.Sprintf("task-%d", taskID))
		if st, serr := os.Stat(snapTaskDir); serr == nil && st.IsDir() {
			sb.AddReadOnlyBind(snapTaskDir, snapTaskDir)
		}
	}
	if RetestEgressPolicy != nil {
		allow, enabled, perr := RetestEgressPolicy(taskID, findingID)
		if perr != nil {
			sb.Close()
			return nil, cfg, fmt.Errorf("retest egress policy failed (fail-closed): %w", perr)
		}
		if enabled {
			if EgressBridgeBinary == "" {
				sb.Close()
				return nil, cfg, fmt.Errorf("retest egress enabled but bridge binary is not prepared")
			}
			upstream := upstreamProxyFromEnv(env)
			sock := filepath.Join(runDir, ".egress.sock")
			policyFn := func(int64) (guard.ScopeAllowlist, bool, error) {
				return RetestEgressPolicy(taskID, findingID)
			}
			proxy, serr := StartEgressProxyWithPolicy(taskID, 0, sock, upstream, allow, policyFn)
			if serr != nil {
				sb.Close()
				return nil, cfg, fmt.Errorf("retest egress proxy start failed (fail-closed): %w", serr)
			}
			proxy.SetAuditMeta(map[string]any{"purpose": "retest", "finding_id": findingID, "conversation_id": conversationID})
			sb.EnableEgress(EgressBridgeBinary, sock)
			sb.SetCleanup(proxy.Close)
			if SandboxAuditEvent != nil {
				SandboxAuditEvent(taskID, 0, "egress_enforced",
					fmt.Sprintf("漏洞复测会话 #%d（漏洞 #%d）已启用网络层 egress 强制：独立网络命名空间 + 白名单代理", conversationID, findingID),
					map[string]any{"runtime": "bubblewrap-egress", "purpose": "retest", "finding_id": findingID, "conversation_id": conversationID, "upstream": strings.TrimSpace(upstream)})
			}
		}
	}
	if SandboxAuditEvent != nil {
		SandboxAuditEvent(taskID, 0, "sandbox_created",
			fmt.Sprintf("漏洞复测会话 #%d（漏洞 #%d）已启用运行时隔离沙箱（bubblewrap，只读根 + 独立命名空间 + 仅会话工作区可写）", conversationID, findingID),
			map[string]any{"runtime": sb.Runtime, "workdir": runDir, "granularity": cfg.Granularity, "purpose": "retest", "finding_id": findingID, "conversation_id": conversationID})
	}
	return sb, cfg, nil
}

// finishRetestSandbox closes the turn's sandbox, snapshots the session
// workspace into the external audit archive, then removes the working directory.
// Retest conversations are per-turn disposable workspaces: follow-up turns get a
// fresh writable session dir and a fresh bwrap/egress sandbox. Pass taskID=0
// only for findings without an originating task (archive goes under task-0).
func finishRetestSandbox(dataDir string, taskID, findingID, conversationID int64, runDir string, sb *actool.ExecSandbox, cfg SandboxRuntimeConfig) {
	if sb == nil {
		return
	}
	sb.Close()
	if dataDir == "" || runDir == "" {
		return
	}
	manifest, files, total, err := SnapshotSandbox(dataDir, taskID, 0, runDir)
	if err == nil {
		if rmErr := os.RemoveAll(runDir); rmErr != nil {
			if SandboxAuditEvent != nil {
				SandboxAuditEvent(taskID, 0, "sandbox_destroy_failed",
					fmt.Sprintf("漏洞复测会话 #%d 沙箱工作区销毁失败：%v", conversationID, rmErr),
					map[string]any{"purpose": "retest", "finding_id": findingID, "conversation_id": conversationID, "workdir": runDir, "manifest": manifest, "error": rmErr.Error()})
			}
			return
		}
		if SandboxAuditEvent != nil {
			SandboxAuditEvent(taskID, 0, "sandbox_destroyed",
				fmt.Sprintf("漏洞复测会话 #%d 本轮结束：工作区已快照归档（%d 个文件 / %d 字节）并销毁", conversationID, files, total),
				map[string]any{"runtime": "bubblewrap", "granularity": cfg.Granularity, "purpose": "retest", "finding_id": findingID, "conversation_id": conversationID, "workdir": runDir, "manifest": manifest, "files": files, "bytes": total})
		}
		return
	}
	// Snapshot failed: the workspace is still disposable, but record the loss.
	_ = os.RemoveAll(runDir)
	if SandboxAuditEvent != nil {
		SandboxAuditEvent(taskID, 0, "sandbox_destroyed",
			fmt.Sprintf("漏洞复测会话 #%d 本轮结束：工作区已销毁（审计归档失败：%v）", conversationID, err),
			map[string]any{"runtime": "bubblewrap", "granularity": cfg.Granularity, "purpose": "retest", "finding_id": findingID, "conversation_id": conversationID, "workdir": runDir, "snapshot_error": err.Error()})
	}
}

func newRunSandbox(taskID, intentID int64, dataDir, runDir string, env []string) (*actool.ExecSandbox, SandboxRuntimeConfig, error) {
	if SandboxConfigForTask == nil {
		return nil, SandboxRuntimeConfig{}, nil
	}
	cfg := SandboxConfigForTask(taskID)
	if !cfg.Enabled {
		return nil, cfg, nil
	}
	sb, err := actool.NewBwrapSandbox(fmt.Sprintf("task%d-intent%d", taskID, intentID), runDir, env)
	if err != nil {
		return nil, cfg, fmt.Errorf("runtime sandbox enabled but unavailable: %w", err)
	}
	// 历史快照适配：已销毁的意图工作区保留为指向最新快照的只读 symlink；
	// 对旧版本遗留的「目录已删、快照还在」的意图，补建 symlink，使规划者 /
	// worker 继续按原路径读取历史内容。快照目录与任务目录以只读方式绑定进
	// 沙箱，避免回溯/复测时在旧工作区里直接执行或改写木马文件。
	if dataDir != "" {
		linkExistingSnapshots(dataDir, taskID)
		taskDir := filepath.Join(dataDir, "tasks", fmt.Sprintf("%d", taskID))
		if filepath.Clean(runDir) != filepath.Clean(taskDir) {
			if st, err := os.Stat(taskDir); err == nil && st.IsDir() {
				sb.AddReadOnlyBind(taskDir, taskDir)
			}
		}
		snapTaskDir := filepath.Join(dataDir, "audit", "sandbox", fmt.Sprintf("task-%d", taskID))
		if st, err := os.Stat(snapTaskDir); err == nil && st.IsDir() {
			sb.AddReadOnlyBind(snapTaskDir, snapTaskDir)
		}
	}
	if intentID > 0 && SandboxAuditEvent != nil {
		SandboxAuditEvent(taskID, intentID, "sandbox_created",
			fmt.Sprintf("任务 #%d 意图 #%d 已启用运行时隔离沙箱（bubblewrap，只读根 + 独立命名空间 + 仅工作区可写）", taskID, intentID),
			map[string]any{"runtime": sb.Runtime, "workdir": runDir, "granularity": cfg.Granularity})
	}
	// Network-layer egress enforcement (P1): all execution sandboxes owned by a
	// honeypot task (worker intents + planner/main-agent sessions) get their own
	// empty netns + loopback bridge to the host-side allowlist proxy; direct
	// outbound traffic is impossible. Host-side tools (WebFetch/web_search) are
	// constrained separately by guard allowlist / configured search backend.
	if EgressPolicyForTask != nil {
		allow, enabled, perr := EgressPolicyForTask(taskID)
		if perr != nil {
			sb.Close()
			return nil, cfg, fmt.Errorf("egress policy failed (fail-closed): %w", perr)
		}
		if enabled {
			if EgressBridgeBinary == "" {
				sb.Close()
				return nil, cfg, fmt.Errorf("egress enabled but bridge binary is not prepared")
			}
			upstream := upstreamProxyFromEnv(env)
			sock := filepath.Join(runDir, ".egress.sock")
			proxy, perr := StartEgressProxy(taskID, intentID, sock, upstream, allow)
			if perr != nil {
				sb.Close()
				return nil, cfg, fmt.Errorf("egress proxy start failed (fail-closed): %w", perr)
			}
			sb.EnableEgress(EgressBridgeBinary, sock)
			sb.SetCleanup(proxy.Close)
			if SandboxAuditEvent != nil {
				msg := fmt.Sprintf("任务 #%d 意图 #%d 已启用网络层 egress 强制：独立网络命名空间 + 白名单代理", taskID, intentID)
				if intentID <= 0 {
					msg = fmt.Sprintf("任务 #%d 规划/总控会话已启用网络层 egress 强制：独立网络命名空间 + 白名单代理", taskID)
				}
				SandboxAuditEvent(taskID, intentID, "egress_enforced", msg,
					map[string]any{"runtime": "bubblewrap-egress", "upstream": strings.TrimSpace(upstream)})
			}
		}
	}
	return sb, cfg, nil
}

func upstreamProxyFromEnv(env []string) string {
	for _, kv := range env {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		k, v := kv[:i], strings.TrimSpace(kv[i+1:])
		if strings.EqualFold(k, "HTTPS_PROXY") || strings.EqualFold(k, "HTTP_PROXY") {
			if v != "" {
				return v
			}
		}
	}
	return ""
}

// finishRunSandbox handles intent-granularity lifecycle: snapshot the sandbox
// workspace into the external audit archive, append audit event, then remove
// the sandbox directory. Task-granularity sandboxes are kept until task terminal
// and swept by the server sweeper. The egress proxy listener is always closed.
func finishRunSandbox(dataDir string, taskID, intentID int64, runDir string, sb *actool.ExecSandbox, cfg SandboxRuntimeConfig) {
	if sb == nil {
		return
	}
	defer sb.Close()
	// Stop the loopback bridge and remove its Unix socket before snapshotting
	// or deleting the workspace so the archive contains only task artifacts.
	sb.Close()
	if cfg.Granularity != "intent" || intentID <= 0 {
		return
	}
	manifest, files, total, err := SnapshotSandbox(dataDir, taskID, intentID, runDir)
	if err == nil {
		if rmErr := os.RemoveAll(runDir); rmErr != nil {
			if SandboxAuditEvent != nil {
				SandboxAuditEvent(taskID, intentID, "sandbox_destroy_failed",
					fmt.Sprintf("意图 #%d 沙箱销毁失败：%v（工作区 %s）", intentID, rmErr, runDir),
					map[string]any{"workdir": runDir, "manifest": manifest, "error": rmErr.Error()})
			}
			return
		}
		// 原路径保留为只读历史入口（指向最新快照 files 目录），供规划者/worker
		// 回溯读取；重跑同一意图时 ensureRunDir 会先移除该 symlink 再建新沙箱。
		linkLatestSnapshot(dataDir, taskID, intentID, manifest)
		if SandboxAuditEvent != nil {
			SandboxAuditEvent(taskID, intentID, "sandbox_destroyed",
				fmt.Sprintf("意图 #%d 结束时已销毁运行时沙箱工作区（先归档 %d 个文件 / %d 字节，清单 %s）", intentID, files, total, manifest),
				map[string]any{"runtime": "bubblewrap", "granularity": "intent", "workdir": runDir, "manifest": manifest, "files": files, "bytes": total})
		}
		return
	}
	// Snapshot failed: still destroy (sandbox is disposable), record failure.
	_ = os.RemoveAll(runDir)
	if SandboxAuditEvent != nil {
		SandboxAuditEvent(taskID, intentID, "sandbox_destroyed",
			fmt.Sprintf("意图 #%d 结束时已销毁运行时沙箱工作区（审计归档失败：%v）", intentID, err),
			map[string]any{"runtime": "bubblewrap", "granularity": "intent", "workdir": runDir, "snapshot_error": err.Error()})
	}
}

type SandboxSnapshotFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Copied bool   `json:"copied"`
}

type SandboxSnapshotManifest struct {
	TaskID       int64                 `json:"task_id"`
	IntentID     int64                 `json:"intent_id,omitempty"`
	Purpose      string                `json:"purpose,omitempty"` // planner | mainagent | retest (empty = intent/task snapshot)
	Tainted      bool                  `json:"tainted,omitempty"`
	TaintReasons []string              `json:"taint_reasons,omitempty"`
	Promoted     bool                  `json:"promoted,omitempty"` // planner/mainagent clean round promoted to trusted checkpoint
	SourceDir    string                `json:"source_dir"`
	CreatedAt    string                `json:"created_at"`
	Quarantine   bool                  `json:"quarantine"`
	Executable   bool                  `json:"executable"`
	Note         string                `json:"note"`
	Files        []SandboxSnapshotFile `json:"files"`
	TotalSize    int64                 `json:"total_size"`
}

// snapshotOptions tunes SnapshotSandbox for per-round planner/mainagent
// workspaces. Zero value preserves the legacy intent/task snapshot behavior.
type snapshotOptions struct {
	purpose      string
	tainted      bool
	taintReasons []string
	promoted     bool
	// skipDir is called for directories below the snapshot root with the
	// slash-separated relative path and base name; returning true skips the tree.
	skipDir func(rel, name string) bool
}

// SnapshotSandbox copies a sandbox workspace into <dataDir>/audit/sandbox/...
// and writes a SHA-256 manifest. The archive lives outside the sandbox so
// destroying the sandbox never destroys evidence/audit.
func SnapshotSandbox(dataDir string, taskID, intentID int64, dir string) (string, int, int64, error) {
	return snapshotSandbox(dataDir, taskID, intentID, dir, snapshotOptions{})
}

func snapshotSandbox(dataDir string, taskID, intentID int64, dir string, opt snapshotOptions) (string, int, int64, error) {
	if dataDir == "" || dir == "" {
		return "", 0, 0, fmt.Errorf("empty data dir or sandbox dir")
	}
	if _, err := os.Stat(dir); err != nil {
		return "", 0, 0, err
	}
	base := filepath.Join(dataDir, "audit", "sandbox", fmt.Sprintf("task-%d", taskID))
	if intentID > 0 {
		base = filepath.Join(base, fmt.Sprintf("intent-%d", intentID))
	}
	dest := filepath.Join(base, time.Now().Format("20060102-150405.000"))
	filesDir := filepath.Join(dest, "files")
	if err := os.MkdirAll(filesDir, 0o700); err != nil {
		return "", 0, 0, err
	}
	_ = os.Chmod(base, 0o700)
	manifest := SandboxSnapshotManifest{
		TaskID: taskID, IntentID: intentID, Purpose: opt.purpose,
		Tainted: opt.tainted, TaintReasons: opt.taintReasons, Promoted: opt.promoted,
		SourceDir: dir, CreatedAt: time.Now().Format(time.RFC3339),
		Quarantine: true, Executable: false,
		Note: "analysis-only quarantine: files copied without execute bits; never execute directly on the host; re-test in a fresh sandbox",
	}
	var total int64
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if rel != "." && opt.skipDir != nil && opt.skipDir(filepath.ToSlash(rel), d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		// 沙箱运行期内部文件（CA 副本/egress socket）不属于任务产物。
		if rel == ".sandbox-ca.pem" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		entry := SandboxSnapshotFile{Path: filepath.ToSlash(rel), Size: info.Size()}
		if !info.Mode().IsRegular() {
			// 跳过符号链接/设备/套接字等非普通文件：历史入口 symlink 指向已归档
			// 快照，不能把链接本身当文件再抄一遍，更不能跟随它访问宿主路径。
			return nil
		}
		src, err := os.Open(path)
		if err != nil {
			return nil
		}
		h := sha256.New()
		dstPath := filepath.Join(filesDir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(dstPath), 0o700)
		dst, cpErr := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if cpErr != nil {
			_, _ = io.Copy(h, src)
			_ = src.Close()
			entry.SHA256 = hex.EncodeToString(h.Sum(nil))
			manifest.Files = append(manifest.Files, entry)
			return nil
		}
		_, _ = io.Copy(io.MultiWriter(h, dst), src)
		_ = dst.Close()
		_ = os.Chmod(dstPath, 0o400) // strip execute + write bits: archive is quarantine evidence, never runnable/writable in place
		_ = src.Close()
		entry.SHA256 = hex.EncodeToString(h.Sum(nil))
		entry.Copied = true
		total += info.Size()
		manifest.Files = append(manifest.Files, entry)
		return nil
	})
	if err != nil {
		return "", 0, 0, err
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	manifest.TotalSize = total
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", 0, 0, err
	}
	manifestPath := filepath.Join(dest, "manifest.json")
	if err := os.WriteFile(manifestPath, raw, 0o400); err != nil {
		return "", 0, 0, err
	}
	return manifestPath, len(manifest.Files), total, nil
}

// linkLatestSnapshot creates/replaces tasks/<taskID>/i<intentID> as a relative
// symlink to <timestamp>/files so previous absolute paths used by planner/worker
// still resolve to the archived (read-only, non-executable) content.
func linkLatestSnapshot(dataDir string, taskID, intentID int64, manifestPath string) {
	if dataDir == "" || taskID <= 0 || intentID <= 0 || manifestPath == "" {
		return
	}
	filesDir := filepath.Join(filepath.Dir(manifestPath), "files")
	if st, err := os.Stat(filesDir); err != nil || !st.IsDir() {
		return
	}
	taskDir := filepath.Join(dataDir, "tasks", fmt.Sprintf("%d", taskID))
	linkPath := filepath.Join(taskDir, "i"+fmt.Sprintf("%d", intentID))
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		return
	}
	rel, err := filepath.Rel(taskDir, filesDir)
	if err != nil {
		return
	}
	if st, err := os.Lstat(linkPath); err == nil {
		if st.Mode()&os.ModeSymlink == 0 {
			return // real directory (e.g. task-granularity sandbox) — never overwrite
		}
		_ = os.Remove(linkPath)
	}
	_ = os.Symlink(rel, linkPath)
}

// WorkspaceUsesSnapshotLinks reports whether taskDir contains no regular files
// and only symlinks resolving inside <dataDir>/audit/sandbox (or is empty). The
// terminal sweeper uses this to recognize an already-archived readonly view and
// avoid creating repeated empty snapshots/events every sweep tick.
func WorkspaceUsesSnapshotLinks(dataDir, taskDir string) bool {
	if dataDir == "" || taskDir == "" {
		return false
	}
	snapRoot := filepath.Join(filepath.Clean(dataDir), "audit", "sandbox")
	linked := true
	err := filepath.WalkDir(taskDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == taskDir {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if info.Mode()&os.ModeSymlink == 0 {
			linked = false
			return filepath.SkipAll
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			linked = false
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(snapRoot, real)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			linked = false
			return filepath.SkipAll
		}
		return nil
	})
	return err == nil && linked
}

// ReplaceTaskWorkspaceWithSnapshotLinks materializes a terminal task workspace
// as a read-only view of its archived snapshot: every regular file under
// taskDir is replaced by a relative symlink to the matching file in the task
// snapshot's files/ directory; existing snapshot history symlinks (i<intent>)
// pointing inside audit/sandbox are kept, others are removed. This keeps the
// same data/tasks/<id>/... path working for workspace browser and finding
// re-tests regardless of whether honeypot sandboxing was enabled.
func ReplaceTaskWorkspaceWithSnapshotLinks(dataDir string, taskID int64, taskDir, manifestPath string) error {
	if dataDir == "" || taskID <= 0 || taskDir == "" || manifestPath == "" {
		return fmt.Errorf("invalid task snapshot link args")
	}
	filesDir := filepath.Join(filepath.Dir(manifestPath), "files")
	if st, err := os.Stat(filesDir); err != nil || !st.IsDir() {
		return fmt.Errorf("snapshot files dir unavailable: %s", filesDir)
	}
	taskDir = filepath.Clean(taskDir)
	snapRoot := filepath.Join(filepath.Clean(dataDir), "audit", "sandbox")
	withinSnapRoot := func(p string) bool {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return false
		}
		rel, err := filepath.Rel(snapRoot, real)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	err := filepath.WalkDir(taskDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path == taskDir || d.IsDir() {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if withinSnapRoot(path) {
				return nil
			}
			_ = os.Remove(path)
			return nil
		}
		if !info.Mode().IsRegular() {
			_ = os.Remove(path)
			return nil
		}
		rel, err := filepath.Rel(taskDir, path)
		if err != nil {
			return nil
		}
		archived := filepath.Join(filesDir, rel)
		if _, err := os.Stat(archived); err != nil {
			// 未被归档的特殊文件（如运行期 socket）直接清掉。
			_ = os.Remove(path)
			return nil
		}
		target, err := filepath.Rel(filepath.Dir(path), archived)
		if err != nil {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		return os.Symlink(target, path)
	})
	if err != nil {
		return err
	}
	// 确保所有已归档意图目录都有历史入口（含旧版本遗留）。
	linkExistingSnapshots(dataDir, taskID)
	return nil
}

// linkExistingSnapshots backfills history symlinks for intents whose workspace
// was deleted by an older build (snapshots exist under audit/sandbox but the
// task dir entry is missing). Existing real dirs/symlinks are left untouched.
func linkExistingSnapshots(dataDir string, taskID int64) {
	if dataDir == "" || taskID <= 0 {
		return
	}
	taskDir := filepath.Join(dataDir, "tasks", fmt.Sprintf("%d", taskID))
	snapRoot := filepath.Join(dataDir, "audit", "sandbox", fmt.Sprintf("task-%d", taskID))
	entries, err := os.ReadDir(snapRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "intent-") {
			continue
		}
		idStr := strings.TrimPrefix(e.Name(), "intent-")
		if _, err := strconv.ParseInt(idStr, 10, 64); err != nil {
			continue
		}
		linkPath := filepath.Join(taskDir, "i"+idStr)
		if _, err := os.Lstat(linkPath); err == nil {
			continue // current run dir or existing symlink: keep as-is
		}
		intentDir := filepath.Join(snapRoot, e.Name())
		times, err := os.ReadDir(intentDir)
		if err != nil {
			continue
		}
		var names []string
		for _, t := range times {
			if t.IsDir() {
				if st, err := os.Stat(filepath.Join(intentDir, t.Name(), "files")); err == nil && st.IsDir() {
					names = append(names, t.Name())
				}
			}
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		filesDir := filepath.Join(intentDir, names[len(names)-1], "files")
		if err := os.MkdirAll(taskDir, 0o755); err != nil {
			continue
		}
		rel, err := filepath.Rel(taskDir, filesDir)
		if err == nil {
			_ = os.Symlink(rel, linkPath)
		}
	}
}

// snapshotHistorySpec is appended to planner/worker system prompts.
func snapshotHistorySpec(dataDir string) string {
	return "\n\n**历史快照（只读隔离区）**：已结束意图的工作区会被销毁并归档到 " + filepath.Join(dataDir, "audit", "sandbox") + "/task-<任务ID>/intent-<意图ID>/<时间戳>/files；原路径 " + filepath.Join(dataDir, "tasks") + "/<任务ID>/i<意图ID> 保留为指向最新快照的只读符号链接（任务终态后原路径仍然有效，供规划/复测/工作区浏览按同一路径读取；任务被删除或快照清理后失效）。快照文件已去除写/执行权限并隔离（manifest 标记 quarantine），**只能读取分析，禁止直接执行或改写**；需要复测时在当前新沙箱中用新命令重建，不要把旧路径当写目录。"
}
