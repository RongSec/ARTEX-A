package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSnapshotQuarantineAndHistorySymlink(t *testing.T) {
	dataDir := t.TempDir()
	taskID, intentID := int64(7), int64(99)
	runDir := ensureRunDir(dataDir, taskID, intentID)
	payload := filepath.Join(runDir, "payload.sh")
	if err := os.WriteFile(payload, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, files, _, err := SnapshotSandbox(dataDir, taskID, intentID, runDir)
	if err != nil {
		t.Fatalf("SnapshotSandbox: %v", err)
	}
	if files != 1 {
		t.Fatalf("files = %d, want 1", files)
	}
	filesDir := filepath.Join(filepath.Dir(manifest), "files")
	fi, err := os.Stat(filepath.Join(filesDir, "payload.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o111 != 0 {
		t.Fatalf("snapshot file still executable: %v", fi.Mode())
	}
	if fi.Mode().Perm()&0o200 != 0 {
		t.Fatalf("snapshot file still owner-writable: %v", fi.Mode())
	}
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return // creating symlinks on Windows needs extra privilege; verified on Linux runner
	}
	linkLatestSnapshot(dataDir, taskID, intentID, manifest)
	link := filepath.Join(dataDir, "tasks", "7", "i99")
	st, err := os.Lstat(link)
	if err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected history symlink at %s, err=%v", link, err)
	}
	// Following the history path still reads the archived file.
	if b, err := os.ReadFile(filepath.Join(link, "payload.sh")); err != nil || string(b) != "#!/bin/sh\necho hi\n" {
		t.Fatalf("history read = %q err=%v", b, err)
	}
	// Re-running the same intent must replace the symlink with a fresh real dir,
	// never follow it into the read-only snapshot archive.
	fresh := ensureRunDir(dataDir, taskID, intentID)
	st, err = os.Lstat(fresh)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		t.Fatalf("ensureRunDir should replace symlink with real dir, mode=%v err=%v", st, err)
	}
}

func TestSnapshotSkipsSymlinkEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privilege on Windows; verified on Linux runner")
	}
	dataDir := t.TempDir()
	runDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(runDir, "real.txt"), []byte("real"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(runDir, "real.txt"), filepath.Join(runDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	manifest, files, _, err := SnapshotSandbox(dataDir, 1, 2, runDir)
	if err != nil {
		t.Fatal(err)
	}
	if files != 1 {
		t.Fatalf("files = %d, want 1 (symlink must not be counted)", files)
	}
	filesDir := filepath.Join(filepath.Dir(manifest), "files")
	if _, err := os.Lstat(filepath.Join(filesDir, "link.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink entry must not be copied into snapshot, err=%v", err)
	}
}

func TestLinkExistingSnapshotsBackfill(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privilege on Windows; verified on Linux runner")
	}
	dataDir := t.TempDir()
	taskID, intentID := int64(8), int64(55)
	runDir := ensureRunDir(dataDir, taskID, intentID)
	if err := os.WriteFile(filepath.Join(runDir, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, _, _, err := SnapshotSandbox(dataDir, taskID, intentID, runDir)
	if err != nil {
		t.Fatal(err)
	}
	// simulate old build: directory deleted, snapshot remains, no symlink
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatal(err)
	}
	linkExistingSnapshots(dataDir, taskID)
	link := filepath.Join(dataDir, "tasks", "8", "i55")
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("expected backfilled symlink: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(filepath.Join(filepath.Dir(manifest), "files"))
	if resolved != want || target == "" {
		t.Fatalf("backfilled link resolves to %q, want %q", resolved, want)
	}
}

func TestReplaceTaskWorkspaceWithSnapshotLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privilege on Windows; verified on Linux runner")
	}
	dataDir := t.TempDir()
	taskID := int64(12)
	taskDir := filepath.Join(dataDir, "tasks", "12")
	runDir := filepath.Join(taskDir, "i31")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "found.txt"), []byte("proof"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "report.md"), []byte("# report"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 模拟另一个意图已归档的历史入口链接：统一落盘时必须保留。
	otherRun := filepath.Join(dataDir, "tasks", "12", "i30")
	_ = os.MkdirAll(otherRun, 0o755)
	_ = os.WriteFile(filepath.Join(otherRun, "old.txt"), []byte("old"), 0o644)
	oldManifest, _, _, err := SnapshotSandbox(dataDir, taskID, 30, otherRun)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(otherRun)
	linkLatestSnapshot(dataDir, taskID, 30, oldManifest)
	// 模拟运行期残留的 socket/外部符号链接
	if err := os.Symlink("/etc/passwd", filepath.Join(taskDir, "escape")); err != nil {
		t.Fatal(err)
	}
	manifest, _, _, err := SnapshotSandbox(dataDir, taskID, 0, taskDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceTaskWorkspaceWithSnapshotLinks(dataDir, taskID, taskDir, manifest); err != nil {
		t.Fatalf("ReplaceTaskWorkspaceWithSnapshotLinks: %v", err)
	}
	if !WorkspaceUsesSnapshotLinks(dataDir, taskDir) {
		t.Fatal("替换后的快照链接工作区应被识别为已归档")
	}
	for _, p := range []string{filepath.Join(taskDir, "i31", "found.txt"), filepath.Join(taskDir, "report.md")} {
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s should be a symlink, mode=%v err=%v", p, st, err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(taskDir, "i31", "found.txt")); err != nil || string(b) != "proof" {
		t.Fatalf("read through unified path = %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(taskDir, "i30", "old.txt")); err != nil || string(b) != "old" {
		t.Fatalf("history symlink must survive: %q err=%v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(taskDir, "escape")); !os.IsNotExist(err) {
		t.Fatalf("external symlink must be removed, err=%v", err)
	}
	// 历史路径经过再次归档后仍应读到旧内容，不被 task 快照覆盖成空。
	if _, err := os.Stat(filepath.Join(taskDir, "i30")); err != nil {
		t.Fatalf("i30 missing: %v", err)
	}
}
