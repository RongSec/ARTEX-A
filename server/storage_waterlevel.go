package server

// storage_waterlevel.go —— 磁盘水位半量清理（2026-12-24 用户口径）。
//
// 规则：可用空间 < disk_guard_min_free_gb 时，先按各数据集保留天数清理过期数据；
// 仍不足则按当前占用从大到小依次对每个数据集清理最旧的约 50%（每个数据集最多
// 一轮，清理后立刻重读水位，达到阈值即停）。整片分区/快照/分片是离散删除单元，
// 删除量不超过当前占用的 50%；只有第一个单元本身就超过 50% 时才会删掉它。
// 当天活跃流量分片、以及仍被任务工作区软链引用的快照永远不删，避免规划者读到悬空链接。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type storageSizeItem struct {
	tbl  storageTable
	size int64
}

func (s *Server) pgDatasetSize(table string) int64 {
	var size int64
	_ = s.m.pg.QueryRow(`SELECT COALESCE(
		(SELECT SUM(pg_total_relation_size(c.oid))::bigint
		 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
		 WHERE i.inhparent = $1::regclass),
		pg_total_relation_size($1::regclass), 0)`, table).Scan(&size)
	return size
}

func (s *Server) storageTypeSize(tbl storageTable) int64 {
	switch {
	case tbl.Key == "snapshots":
		size, _, _, _ := s.snapshotStats()
		return size
	case tbl.Dir != "":
		size, _ := dirSize(filepath.Join(s.m.dir, tbl.Dir))
		return size
	default:
		return s.pgDatasetSize(tbl.Table)
	}
}

// cleanupHalfBySize 按当前占用从大到小依次清理每个数据集约 50%。每次清理后
// 重读水位，达标（不再 Alarm）立即停止，返回最后一次水位。
func (s *Server) cleanupHalfBySize(ctx context.Context, minFree float64) diskStatus {
	defer s.invalidateStorageStatsCache()
	st := diskUsage(s.m.dir, minFree)
	if !st.Alarm {
		return st
	}
	var items []storageSizeItem
	for _, tbl := range storageTables {
		items = append(items, storageSizeItem{tbl: tbl, size: s.storageTypeSize(tbl)})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].size > items[j].size })

	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		st = diskUsage(s.m.dir, minFree)
		if !st.Alarm {
			break
		}
		cur := s.storageTypeSize(it.tbl)
		if cur <= 0 {
			continue
		}
		target := cur / 2
		if target <= 0 {
			continue
		}
		var freed int64
		var detail string
		var err error
		switch it.tbl.Key {
		case "llm":
			freed, detail, err = s.cleanupLLMHalf(ctx, cur, target)
		case "snapshots":
			freed, detail, err = s.cleanupSnapshotsHalf(ctx, target)
		case "traffic":
			var tr = s.m.Traffic()
			if tr == nil {
				continue
			}
			var removed int
			var rows int64
			freed, removed, rows = tr.PruneOldestBytesCtx(ctx, target, s.trafficKeepHosts())
			detail = fmt.Sprintf("删除最旧分片 %d 个（%d 条，保留当天活跃分片）", removed, rows)
		case "activity", "intercept":
			var rows int64
			rows, detail, err = s.deleteOldestHalfRows(ctx, it.tbl)
			if rows > 0 {
				freed = cur / 2
			}
		default:
			continue
		}
		if err != nil {
			log.Printf("[storage] 水位半量清理 %s 失败: %v", it.tbl.Key, err)
			s.appendRunLog("存储", "水位半量清理 "+it.tbl.Name+" 失败："+err.Error())
			continue
		}
		// 用真实占用差值记账（DELETE 不缩表时为 0；DROP/TRUNCATE/删文件才计入）。
		// 采样/水位清理只需要目录大小，不调用 dirStats 的行数查询。
		afterCur := s.storageTypeSize(it.tbl)
		actual := cur - afterCur
		if actual < 0 {
			actual = 0
		}
		if actual > 0 {
			s.recordStorageCleanup(it.tbl.Key, actual, "水位半量清理: "+detail)
		}
		freed = actual
		if freed > 0 {
			msg := fmt.Sprintf("水位半量清理 %s：清理前占用 %.1fG，目标 %.1fG，实际释放 %.1fG（%s）",
				it.tbl.Name, float64(cur)/1073741824, float64(target)/1073741824, float64(freed)/1073741824, detail)
			log.Printf("[storage] %s", msg)
			s.appendRunLog("存储", msg)
		} else if detail != "" {
			s.appendRunLog("存储", "水位半量清理 "+it.tbl.Name+"："+detail)
		}
	}
	return diskUsage(s.m.dir, minFree)
}

// cleanupLLMHalf drops the oldest daily partitions until just under half of the
// current llm_records footprint is freed. Falls back to row deletion only when
// llm_records is still the legacy non-partitioned table.
func (s *Server) cleanupLLMHalf(ctx context.Context, cur, target int64) (int64, string, error) {
	partitioned, err := s.m.pg.IsLLMRecordsPartitioned(ctx)
	if err != nil {
		return 0, "", err
	}
	if !partitioned {
		rows, detail, derr := s.deleteOldestHalfRows(ctx, storageTable{Key: "llm", Name: "LLM 录制", Table: "llm_records", TSCol: "ts"})
		if derr != nil {
			return 0, detail, derr
		}
		if rows > 0 {
			return cur / 2, detail, nil
		}
		return 0, detail, nil
	}
	stats, err := s.m.pg.LLMPartitionStats(ctx)
	if err != nil {
		return 0, "", err
	}
	var names []string
	var planned int64
	todayKey := time.Now().Format("20060102")
	for _, p := range stats {
		if p.SizeBytes <= 0 {
			continue
		}
		// 当天/未来分区永远保护：清掉当天分区会把后续数据逼进 default 分区，
		// 正是生产出现 default 膨胀、无法新建日分区的根源。
		if p.DayKey >= todayKey {
			continue
		}
		if len(names) > 0 && planned+p.SizeBytes > target {
			break
		}
		names = append(names, p.Name)
		planned += p.SizeBytes
		if planned >= target {
			break
		}
	}
	if len(names) == 0 {
		return 0, "没有可删的过期分区（均在保留窗口内且单分区超过 50% 上限）", nil
	}
	rows, dropped, err := s.m.pg.DropLLMPartitionNames(ctx, names)
	if err != nil {
		return 0, "", err
	}
	detail := fmt.Sprintf("DROP 最旧分区 %d 个（%d 行）: %s", len(dropped), rows, strings.Join(dropped, ","))
	if planned < target {
		detail += fmt.Sprintf("；下一分区会超过 50%% 上限，停在 %.1f%%", float64(planned)*100/float64(cur))
	}
	return planned, detail, nil
}

// deleteOldestHalfRows deletes ~50% of the oldest rows of a regular PG table in
// batches. For intercept_pending, still-pending approvals are never deleted.
func (s *Server) deleteOldestHalfRows(ctx context.Context, tbl storageTable) (int64, string, error) {
	where := ""
	if tbl.Key == "intercept" {
		where = " WHERE status <> 'pending'"
	}
	var total int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tbl.Table+where).Scan(&total); err != nil {
		return 0, "", err
	}
	target := total / 2
	if target <= 0 {
		return 0, "行数不足 2 行，无需清理", nil
	}
	const batch = 5000
	var deleted int64
	for deleted < target {
		if ctx.Err() != nil {
			return deleted, "", ctx.Err()
		}
		limit := target - deleted
		if limit > batch {
			limit = batch
		}
		// ORDER BY ts, id keeps deterministic oldest-first order; ctid limits the
		// DELETE to this batch without needing a huge IN list.
		sqlText := fmt.Sprintf(`DELETE FROM %s WHERE ctid IN (
			SELECT ctid FROM %s%s ORDER BY %s ASC, id ASC LIMIT %d)`,
			tbl.Table, tbl.Table, where, tbl.TSCol, limit)
		res, err := s.m.pg.ExecContext(ctx, sqlText)
		if err != nil {
			return deleted, "", err
		}
		n, _ := res.RowsAffected()
		if n <= 0 {
			break
		}
		deleted += n
	}
	detail := fmt.Sprintf("按最旧记录删除 %d/%d 行", deleted, total)
	if deleted > 0 {
		// DELETE only marks pages reusable; VACUUM FULL returns disk space to the OS.
		vctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		if _, verr := s.m.pg.ExecContext(vctx, `VACUUM (FULL, ANALYZE) `+tbl.Table); verr != nil {
			log.Printf("[storage] VACUUM FULL %s 失败（行已删但空间可能未归还 OS）: %v", tbl.Table, verr)
			detail += "；VACUUM FULL 失败，磁盘空间可能尚未归还"
		} else {
			detail += "；已 VACUUM FULL 归还空间"
		}
		cancel()
	}
	return deleted, detail, nil
}

type sandboxSnapshotEntry struct {
	taskID  int64
	path    string
	created time.Time
	size    int64
}

// collectSandboxSnapshots lists every timestamp snapshot dir under
// audit/sandbox/task-* that contains manifest.json (both task- and
// intent-granularity layouts).
func (s *Server) collectSandboxSnapshots() ([]sandboxSnapshotEntry, error) {
	base, err := filepath.Abs(filepath.Join(s.m.dir, "audit", "sandbox"))
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []sandboxSnapshotEntry
	add := func(taskID int64, tsPath string) {
		raw, rerr := os.ReadFile(filepath.Join(tsPath, "manifest.json"))
		if rerr != nil {
			return
		}
		created := time.Time{}
		var m struct {
			CreatedAt string `json:"created_at"`
		}
		if json.Unmarshal(raw, &m) == nil {
			if t, perr := time.Parse(time.RFC3339, m.CreatedAt); perr == nil {
				created = t
			}
		}
		if created.IsZero() {
			if fi, serr := os.Stat(tsPath); serr == nil {
				created = fi.ModTime()
			} else {
				created = time.Now()
			}
		}
		var size int64
		_ = filepath.Walk(tsPath, func(_ string, fi os.FileInfo, walkErr error) error {
			if walkErr == nil && fi != nil && !fi.IsDir() {
				size += fi.Size()
			}
			return nil
		})
		out = append(out, sandboxSnapshotEntry{taskID: taskID, path: tsPath, created: created, size: size})
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "task-") {
			continue
		}
		taskID, _ := strconv.ParseInt(strings.TrimPrefix(e.Name(), "task-"), 10, 64)
		taskPath := filepath.Join(base, e.Name())
		children, cerr := os.ReadDir(taskPath)
		if cerr != nil {
			continue
		}
		for _, c := range children {
			if !c.IsDir() {
				continue
			}
			cp := filepath.Join(taskPath, c.Name())
			if strings.HasPrefix(c.Name(), "intent-") {
				times, terr := os.ReadDir(cp)
				if terr != nil {
					continue
				}
				for _, te := range times {
					if te.IsDir() {
						add(taskID, filepath.Join(cp, te.Name()))
					}
				}
			} else if _, serr := os.Stat(filepath.Join(cp, "manifest.json")); serr == nil {
				add(taskID, cp)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].created.Equal(out[j].created) {
			return out[i].path < out[j].path
		}
		return out[i].created.Before(out[j].created)
	})
	return out, nil
}


// protectedSnapshotRoots returns the snapshot timestamp dirs currently targeted
// by task workspace symlinks; deleting them would break planner/worker reads.
func (s *Server) protectedSnapshotRoots() map[string]bool {
	out := map[string]bool{}
	absData, err := filepath.Abs(s.m.dir)
	if err != nil {
		return out
	}
	snapBase := filepath.Join(absData, "audit", "sandbox")
	tasksRoot := filepath.Join(absData, "tasks")
	_ = filepath.Walk(tasksRoot, func(p string, info os.FileInfo, werr error) error {
		if werr != nil || info == nil || info.Mode()&os.ModeSymlink == 0 {
			return nil
		}
		target, rerr := os.Readlink(p)
		if rerr != nil {
			return nil
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		abs, aerr := filepath.Abs(target)
		if aerr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(snapBase, abs)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		parts := strings.Split(rel, string(os.PathSeparator))
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "task-") {
			return nil
		}
		root := filepath.Join(snapBase, parts[0], parts[1])
		if strings.HasPrefix(parts[1], "intent-") && len(parts) >= 3 {
			root = filepath.Join(root, parts[2])
		}
		if _, serr := os.Stat(filepath.Join(root, "manifest.json")); serr == nil {
			out[root] = true
		}
		return nil
	})
	return out
}

// cleanupSnapshotsHalf deletes the oldest unprotected snapshot dirs until just
// under half of the current sandbox snapshot footprint is freed.
func (s *Server) cleanupSnapshotsHalf(ctx context.Context, target int64) (int64, string, error) {
	entries, err := s.collectSandboxSnapshots()
	if err != nil {
		return 0, "", err
	}
	protected := s.protectedSnapshotRoots()
	var freed int64
	var deleted int
	protectedSkipped := 0
	touchedTasks := map[int64]bool{}
	for _, e := range entries {
		if ctx.Err() != nil {
			return freed, "", ctx.Err()
		}
		if e.size <= 0 {
			continue
		}
		if protected[e.path] {
			protectedSkipped++
			continue
		}
		if deleted > 0 && freed+e.size > target {
			break
		}
		_, filesBytes := snapshotDirMeta(e.path)
		if err := os.RemoveAll(e.path); err != nil {
			log.Printf("[storage] 删除沙箱快照 %s 失败: %v", e.path, err)
			continue
		}
		s.recordSnapshotDeletion(e.created, filesBytes, "水位半量清理")
		freed += e.size
		deleted++
		if e.taskID > 0 {
			touchedTasks[e.taskID] = true
		}
		if freed >= target {
			break
		}
	}
	for taskID := range touchedTasks {
		taskPath := filepath.Join(s.m.dir, "audit", "sandbox", "task-"+strconv.FormatInt(taskID, 10))
		removeEmptyDirs(taskPath)
		cleanupDanglingSandboxSymlinks(s.m.dir, taskID)
	}
	detail := fmt.Sprintf("删除最旧快照 %d 个，跳过受软链保护 %d 个", deleted, protectedSkipped)
	return freed, detail, nil
}