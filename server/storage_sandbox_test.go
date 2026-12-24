package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanupDanglingSandboxSymlinks(t *testing.T) {
	dataDir := t.TempDir()
	snapDir := filepath.Join(dataDir, "audit", "sandbox", "task-1074", "intent-1", "ts", "files")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "a.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskDir := filepath.Join(dataDir, "tasks", "1074", "i1")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(taskDir, "a.txt")
	rel, err := filepath.Rel(taskDir, filepath.Join(snapDir, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, link); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}
	// 指向 audit/sandbox 树之外的悬空链接不允许被清理逻辑误删。
	ext := filepath.Join(taskDir, "external-link")
	if err := os.Symlink(filepath.Join(dataDir, "outside-missing"), ext); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	// 删除快照后再清理：内部悬空链接应被删除，外部链接保留。
	if err := os.RemoveAll(filepath.Join(dataDir, "audit", "sandbox", "task-1074")); err != nil {
		t.Fatal(err)
	}
	if n := cleanupDanglingSandboxSymlinks(dataDir, 1074); n != 1 {
		t.Fatalf("removed=%d, want 1", n)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("dangling snapshot symlink not removed: %v", err)
	}
	if _, err := os.Lstat(ext); err != nil {
		t.Fatalf("external symlink must be kept: %v", err)
	}
}
