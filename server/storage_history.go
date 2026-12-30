package server

// storage_history.go —— 存储管理“24h 新增”的真实增量账本（2026-12-29）。
//
// 之前用“当前总占用 × 最近24h行数 / 总行数”估算，数据全在 24h 内时看起来
// 就等于总量，也不包含期间自动清理释放的空间。现在改成真实占用口径：
//   - 后台每分钟记录各数据集实际占用（PostgreSQL总占用 / 流量目录大小）；
//   - 每次清理记录实际释放的字节（DROP/TRUNCATE/删分片/删快照等）；
//   - 24h 新增 = 当前占用 - 24h前基准采样 + 基准之后清理释放字节。
// 这样期间即便自动删除把空间清掉，加回释放量后仍是这24小时真实累计新增。
// 快照按快照文件的 created_at 统计；被清理掉的、24h内创建的快照继续由清理事件
// 的 birth_ts + freed_bytes 补回。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	storageUsageSampleInterval  = time.Minute
	storageUsageHistoryKeep     = 72 * time.Hour
	storageUsageSampleBootDelay = time.Second
)

// startStorageUsageSampler 启动后立即采一次基准，之后每分钟采样一次；同时清理
// 超过 72h 的历史采样与事件，表很小。
func (s *Server) startStorageUsageSampler(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(storageUsageSampleBootDelay):
		}
		s.sampleStorageUsage(ctx)
		t := time.NewTicker(storageUsageSampleInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.sampleStorageUsage(ctx)
			}
		}
	}()
}

// sampleStorageUsage 记录当前各数据集真实占用。快照不参与采样（按 manifest
// 创建时间统计，避免每分钟遍历 30GB+ 快照目录）。
func (s *Server) sampleStorageUsage(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	for _, tbl := range storageTables {
		if tbl.Key == "snapshots" {
			continue
		}
		size := s.storageTypeSize(tbl)
		if _, err := s.m.pg.ExecContext(ctx,
			`INSERT INTO storage_usage_samples(kind, size_bytes) VALUES ($1, $2)`, tbl.Key, size); err != nil {
			if ctx.Err() == nil {
				log.Printf("[storage] 记录 %s 占用采样失败: %v", tbl.Key, err)
			}
		}
	}
	_, _ = s.m.pg.ExecContext(ctx,
		`DELETE FROM storage_usage_samples WHERE ts < now() - make_interval(secs => $1)`, int64(storageUsageHistoryKeep.Seconds()))
	_, _ = s.m.pg.ExecContext(ctx,
		`DELETE FROM storage_cleanup_events WHERE ts < now() - make_interval(secs => $1)`, int64(storageUsageHistoryKeep.Seconds()))
}

// recordStorageCleanup 记录一次清理实际释放的字节。非快照类数据在 24h 增量
// 公式里作为“加回项”；note 截断避免写坏了列。
func (s *Server) recordStorageCleanup(kind string, freed int64, note string) {
	if s == nil || s.m == nil || s.m.pg == nil || freed <= 0 {
		return
	}
	if len(note) > 500 {
		note = note[:500]
	}
	if _, err := s.m.pg.Exec(
		`INSERT INTO storage_cleanup_events(kind, freed_bytes, note) VALUES ($1, $2, $3)`,
		kind, freed, note); err != nil {
		log.Printf("[storage] 记录 %s 清理释放失败: %v", kind, err)
	}
}

// recordSnapshotDeletion 记录被清理的快照，birth_ts 是快照创建时间；查询 24h
// 新增时只把“创建在24h内、删除也在24h内”的字节加回。
func (s *Server) recordSnapshotDeletion(created time.Time, bytes int64, note string) {
	if s == nil || s.m == nil || s.m.pg == nil || bytes <= 0 || created.IsZero() {
		return
	}
	if len(note) > 500 {
		note = note[:500]
	}
	if _, err := s.m.pg.Exec(
		`INSERT INTO storage_cleanup_events(kind, freed_bytes, birth_ts, note) VALUES ('snapshots', $1, $2, $3)`,
		bytes, created, note); err != nil {
		log.Printf("[storage] 记录快照删除失败: %v", err)
	}
}

// storageLast24hBytes 返回一个数据集最近24小时的真实增量（字节）。
// 缺采样时返回 0（新部署启动后的第一次采样即基准；24h后自动过渡到完整滚动窗口）。
func (s *Server) storageLast24hBytes(kind string, currentSize int64) int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	var baseTS time.Time
	var baseSize int64
	err := s.m.pg.QueryRow(
		`SELECT ts, size_bytes FROM storage_usage_samples
		 WHERE kind = $1 AND ts <= $2 AND ts >= $2 - interval '48 hours'
		 ORDER BY ts DESC LIMIT 1`, kind, cutoff).Scan(&baseTS, &baseSize)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.m.pg.QueryRow(
			`SELECT ts, size_bytes FROM storage_usage_samples
			 WHERE kind = $1 AND ts >= $2
			 ORDER BY ts ASC LIMIT 1`, kind, cutoff).Scan(&baseTS, &baseSize)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	if err != nil {
		log.Printf("[storage] %s 24h基准采样读取失败: %v", kind, err)
		return 0
	}
	var freed int64
	if err := s.m.pg.QueryRow(
		`SELECT COALESCE(SUM(freed_bytes), 0) FROM storage_cleanup_events
		 WHERE kind = $1 AND birth_ts IS NULL AND ts >= $2`, kind, baseTS).Scan(&freed); err != nil {
		log.Printf("[storage] %s 24h清理释放汇总失败: %v", kind, err)
		return 0
	}
	delta := currentSize - baseSize + freed
	if delta < 0 {
		delta = 0
	}
	return delta
}

// snapshotDirMeta 读取一个快照目录的创建时间（manifest.created_at，退回目录
// mtime）和 files/ 下文件字节数（与 snapshotStats 的统计口径一致）。
func snapshotDirMeta(tsPath string) (created time.Time, filesBytes int64) {
	created = time.Now()
	manifest := filepath.Join(tsPath, "manifest.json")
	if raw, err := os.ReadFile(manifest); err == nil {
		var m struct {
			CreatedAt string `json:"created_at"`
		}
		if json.Unmarshal(raw, &m) == nil {
			if t, perr := time.Parse(time.RFC3339, m.CreatedAt); perr == nil {
				created = t
			}
		}
	} else if fi, err := os.Stat(tsPath); err == nil {
		created = fi.ModTime()
	}
	_ = filepath.Walk(filepath.Join(tsPath, "files"), func(p string, fi os.FileInfo, e error) error {
		if e == nil && fi != nil && !fi.IsDir() {
			filesBytes += fi.Size()
		}
		return nil
	})
	return created, filesBytes
}

// recordSnapshotDeletionOfDir 在删除快照目录前记录它的创建时间与文件字节数。
func (s *Server) recordSnapshotDeletionOfDir(tsPath, note string) {
	if _, err := os.Stat(filepath.Join(tsPath, "manifest.json")); err != nil {
		return
	}
	created, bytes := snapshotDirMeta(tsPath)
	s.recordSnapshotDeletion(created, bytes, note)
}

// snapshotDirsInTask 枚举一个 task-* 目录下的快照目录（兼容 task 粒度和
// intent-* 粒度，仅认带 manifest.json 的目录）。
func snapshotDirsInTask(taskPath string) []string {
	var out []string
	entries, err := os.ReadDir(taskPath)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(taskPath, e.Name())
		if strings.HasPrefix(e.Name(), "intent-") {
			sub, err := os.ReadDir(p)
			if err != nil {
				continue
			}
			for _, se := range sub {
				if se.IsDir() {
					q := filepath.Join(p, se.Name())
					if _, err := os.Stat(filepath.Join(q, "manifest.json")); err == nil {
						out = append(out, q)
					}
				}
			}
		} else if _, err := os.Stat(filepath.Join(p, "manifest.json")); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// snapshotDeletedRecentBytes 返回最近24h内删除、且创建时间也在最近24h内的
// 快照文件字节数（当前已不在磁盘上，用于补回 24h 新增）。
func (s *Server) snapshotDeletedRecentBytes() int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	var n int64
	if err := s.m.pg.QueryRow(
		`SELECT COALESCE(SUM(freed_bytes), 0) FROM storage_cleanup_events
		 WHERE kind = 'snapshots' AND birth_ts IS NOT NULL AND ts >= $1 AND birth_ts >= $1`,
		cutoff).Scan(&n); err != nil {
		log.Printf("[storage] 快照24h删除补回失败: %v", err)
		return 0
	}
	return n
}