package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestBackup(t *testing.T, root, name string, dumpBytes int, meta, okMarker bool) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if dumpBytes > 0 {
		if err := os.WriteFile(filepath.Join(dir, "db.dump"), make([]byte, dumpBytes), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if meta {
		if err := os.WriteFile(filepath.Join(dir, "upgrade.txt"),
			[]byte("from=v0.4.58\nto=v0.4.59\nonline=1\ntime=2027-01-01 14:54:29\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if okMarker {
		if err := os.WriteFile(filepath.Join(dir, "db.dump.ok"), []byte("validated\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestListStorageBackupsFiltersAndLabels(t *testing.T) {
	root := t.TempDir()
	writeTestBackup(t, root, "20270101-145429", 128, true, true)
	writeTestBackup(t, root, "20270101-120000", 64, false, false)
	// 只有元数据没有数据库快照的目录不应出现在「数据备份」列表里。
	metaOnly := filepath.Join(root, "20270101-130000")
	if err := os.MkdirAll(metaOnly, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metaOnly, "upgrade.txt"), []byte("online=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 根目录下的普通文件也不应影响扫描。
	if err := os.WriteFile(filepath.Join(root, "README.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	items, present, err := listStorageBackups(root)
	if err != nil || !present {
		t.Fatalf("listStorageBackups present=%v err=%v", present, err)
	}
	if len(items) != 2 {
		t.Fatalf("应列出 2 个数据库备份，got %+v", items)
	}
	if items[0].Name != "20270101-145429" {
		t.Fatalf("最新备份应排第一，got %+v", items)
	}
	first := items[0]
	if first.Kind != "online" || first.KindLabel != "在线更新" || !first.Validated ||
		first.From != "v0.4.58" || first.To != "v0.4.59" || first.CreatedAt != "2027-01-01 14:54:29" {
		t.Fatalf("在线更新备份元数据解析错误：%+v", first)
	}
	if first.DumpBytes != 128 || first.SizeBytes < 128 {
		t.Fatalf("备份体积统计错误：%+v", first)
	}
	second := items[1]
	if second.Name != "20270101-120000" || second.Kind != "manual" || second.Validated {
		t.Fatalf("手动/历史备份识别错误：%+v", second)
	}
	if second.CreatedAt != "2027-01-01 12:00:00" {
		t.Fatalf("无 upgrade.txt 时应按目录名解析时间，got %q", second.CreatedAt)
	}

	missingRoot := filepath.Join(t.TempDir(), "not-exist")
	items, present, err = listStorageBackups(missingRoot)
	if err != nil || present || len(items) != 0 {
		t.Fatalf("目录不存在应返回空列表且 present=false：items=%v present=%v err=%v", items, present, err)
	}
}

func TestDeleteStorageBackupGuardsAndRemoves(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "backups")
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := writeTestBackup(t, root, "20270101-145429", 128, true, true)
	metaOnly := filepath.Join(root, "meta-only")
	if err := os.MkdirAll(metaOnly, 0o755); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", ".", "..", "../victim", "a/b", `a\b`} {
		if _, err := deleteStorageBackup(root, bad); !errors.Is(err, errBackupInvalidName) {
			t.Fatalf("非法名称 %q 应被拒绝，got %v", bad, err)
		}
	}
	if _, err := deleteStorageBackup(root, "meta-only"); !errors.Is(err, errBackupNotBackup) {
		t.Fatalf("非备份目录应被拒绝，got %v", err)
	}
	if _, err := os.Stat(filepath.Join(victim, "keep.txt")); err != nil {
		t.Fatalf("拒绝删除后外部文件不应受影响：%v", err)
	}
	freed, err := deleteStorageBackup(root, "20270101-145429")
	if err != nil {
		t.Fatalf("删除合法备份失败：%v", err)
	}
	if freed < 128 {
		t.Fatalf("释放字节数异常：%d", freed)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("备份目录应已删除，stat err=%v", err)
	}
	if _, err := deleteStorageBackup(root, "20270101-145429"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("重复删除应返回不存在，got %v", err)
	}
}

func TestStorageBackupHandlers(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "backups")
	writeTestBackup(t, root, "20270101-145429", 128, true, true)
	t.Setenv("ARTEX_BACKUP_DIR", root)

	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/storage/backups", s.storageBackups)
	mux.HandleFunc("DELETE /api/storage/backups/{name}", s.storageBackupDelete)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/storage/backups", nil))
	if rec.Code != 200 {
		t.Fatalf("GET 状态码=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		DirPresent bool                `json:"dir_present"`
		Items      []storageBackupItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析列表响应失败：%v", err)
	}
	if !listResp.DirPresent || len(listResp.Items) != 1 || listResp.Items[0].Name != "20270101-145429" {
		t.Fatalf("列表响应异常：%+v", listResp)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/storage/backups/20270101-145429", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("DELETE 状态码=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/storage/backups/20270101-145429", nil))
	if rec.Code != 404 {
		t.Fatalf("重复 DELETE 应返回 404，got %d body=%s", rec.Code, rec.Body.String())
	}
}
