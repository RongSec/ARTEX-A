package server

// storage_backup.go —— 存储管理里的「数据备份」列表与删除（2027-01-01）。
//
// 备份目录由部署机的 update.sh 维护：在线更新前写 backups/<时间>/db.dump，
// 校验通过后留下 db.dump.ok；手动 ./update.sh backup 只写 db.dump。容器内
// 通过 ARTEX_BACKUP_DIR 指向挂载进来的同一目录（默认 ../backups → /app/backups）。
//
// 这里只做两件事：
//   GET    /api/storage/backups        列出包含数据库快照的备份目录
//   DELETE /api/storage/backups/{name} 删除指定备份目录（用户确认系统正常后手动操作）
// 删除只允许根目录下直接子目录、且必须包含普通文件 db.dump，拒绝路径穿越/软链接。

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type storageBackupItem struct {
	Name       string `json:"name"`
	CreatedAt  string `json:"created_at"`
	Kind       string `json:"kind"`
	KindLabel  string `json:"kind_label"`
	From       string `json:"from,omitempty"`
	To         string `json:"to,omitempty"`
	DumpBytes  int64  `json:"dump_bytes"`
	SizeBytes  int64  `json:"size_bytes"`
	Validated  bool   `json:"validated"`
}

var (
	errBackupInvalidName = errors.New("备份名称非法")
	errBackupNotBackup   = errors.New("目录不是数据备份")
)

// backupRootDir 返回容器内可见的备份根目录：优先 ARTEX_BACKUP_DIR，其次
// 数据目录的兄弟目录 backups（/app/data → /app/backups，与 compose 挂载一致）。
func (s *Server) backupRootDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_BACKUP_DIR")); v != "" {
		return filepath.Clean(v)
	}
	if s != nil && s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		return filepath.Join(filepath.Dir(filepath.Clean(s.m.dir)), "backups")
	}
	return ""
}

func readBackupKVMeta(path string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func backupCreatedAt(name string, meta map[string]string, mod time.Time) time.Time {
	if v := strings.TrimSpace(meta["time"]); v != "" {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", v, time.Local); err == nil {
			return t
		}
	}
	if t, err := time.ParseInLocation("20060102-150405", name, time.Local); err == nil {
		return t
	}
	return mod
}

func dirSizeNoFollow(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.Type().IsRegular() {
			if info, e := d.Info(); e == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// listStorageBackups 扫描备份根目录，只返回带 db.dump 的目录，按时间倒序。
func listStorageBackups(root string) ([]storageBackupItem, bool, error) {
	items := make([]storageBackupItem, 0)
	if strings.TrimSpace(root) == "" {
		return items, false, nil
	}
	st, err := os.Stat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return items, false, nil
		}
		return items, false, err
	}
	if !st.IsDir() {
		return items, false, nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return items, true, err
	}
	for _, ent := range entries {
		if !ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		dir := filepath.Join(root, ent.Name())
		dump := filepath.Join(dir, "db.dump")
		dst, err := os.Lstat(dump)
		if err != nil || !dst.Mode().IsRegular() || dst.Size() <= 0 {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		meta := readBackupKVMeta(filepath.Join(dir, "upgrade.txt"))
		created := backupCreatedAt(ent.Name(), meta, info.ModTime())
		kind, label := "manual", "手动/历史备份"
		if len(meta) > 0 {
			if meta["online"] == "1" {
				kind, label = "online", "在线更新"
			} else {
				kind, label = "history", "历史备份"
			}
		}
		_, okErr := os.Stat(filepath.Join(dir, "db.dump.ok"))
		items = append(items, storageBackupItem{
			Name:      ent.Name(),
			CreatedAt: created.Format("2006-01-02 15:04:05"),
			Kind:      kind,
			KindLabel: label,
			From:      meta["from"],
			To:        meta["to"],
			DumpBytes: dst.Size(),
			SizeBytes: dirSizeNoFollow(dir),
			Validated: okErr == nil,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].CreatedAt != items[j].CreatedAt {
			return items[i].CreatedAt > items[j].CreatedAt
		}
		return items[i].Name > items[j].Name
	})
	return items, true, nil
}

// deleteStorageBackup 删除根目录下指定的数据库备份目录，返回释放字节数。
func deleteStorageBackup(root, name string) (int64, error) {
	if strings.TrimSpace(root) == "" {
		return 0, os.ErrNotExist
	}
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." ||
		strings.ContainsAny(name, `/\`) {
		return 0, errBackupInvalidName
	}
	rootAbs, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return 0, err
	}
	target := filepath.Join(rootAbs, name)
	if filepath.Dir(target) != rootAbs {
		return 0, errBackupInvalidName
	}
	st, err := os.Lstat(target)
	if err != nil {
		return 0, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return 0, errBackupNotBackup
	}
	dumpBase := filepath.Join(target, "db.dump")
	dst, err := os.Lstat(dumpBase)
	if err != nil || !dst.Mode().IsRegular() || dst.Size() <= 0 {
		return 0, errBackupNotBackup
	}
	freed := dirSizeNoFollow(target)
	if err := os.RemoveAll(target); err != nil {
		return 0, err
	}
	return freed, nil
}

func (s *Server) storageBackups(w http.ResponseWriter, r *http.Request) {
	root := s.backupRootDir()
	items, present, err := listStorageBackups(root)
	if err != nil {
		writeErr(w, 500, "读取数据备份目录失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"dir_present": present,
		"items":       items,
	})
}

func (s *Server) storageBackupDelete(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeErr(w, 400, "缺少备份名称")
		return
	}
	root := s.backupRootDir()
	freed, err := deleteStorageBackup(root, name)
	if err != nil {
		switch {
		case errors.Is(err, errBackupInvalidName):
			writeErr(w, 400, "备份名称非法")
		case errors.Is(err, os.ErrNotExist):
			writeErr(w, 404, "备份不存在或已被删除")
		case errors.Is(err, errBackupNotBackup):
			writeErr(w, 400, "该目录不是可删除的数据备份")
		default:
			writeErr(w, 500, "删除备份失败: "+err.Error())
		}
		return
	}
	s.invalidateStorageStatsCache()
	s.appendRunLog("存储", "删除数据备份 "+name+"，释放 "+strconv.FormatInt(freed, 10)+" 字节")
	writeJSON(w, 200, map[string]any{"ok": true, "freed_bytes": freed})
}
