package traffic

// migrate.go —— 把旧版单库索引（data/traffic/_index/index.sqlite）拆成按天分片
// （data/traffic/_shards/YYYYMMDD/index.sqlite + _blobs）。一次性工具，供
// cmd/traffic-migrate 调用（也可被测试直接调用）。
//
// 分两阶段，业务可不停机：
//  1. 全量：对旧库的在线快照副本跑（AfterRowID=0），逐天拷贝 exchanges /
//     exchange_bodies / blob_refs（保留 rowid，FTS 的 rowid 引用才对得上）、
//     把当天引用的 blob 拷进分片自己的 _blobs、按天重建 ex_fts（trigram）。
//     每天一个目录，写完落 .ready 标记；重跑会跳过已完成的片。
//  2. 增量追平：停掉旧服务后对旧库本体跑（AfterRowID=快照的 MAX(rowid)），
//     只把 rowid 更大的新行补进对应天分片并补建 FTS。

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// MigrateOptions configures MigrateLegacyIndex.
type MigrateOptions struct {
	SrcPath    string // old single-DB index.sqlite (a snapshot copy is recommended for the full pass)
	LegacyBlob string // old traffic/_blobs directory (source of blob files)
	TrafficDir string // destination traffic dir; shards are written under _shards/YYYYMMDD
	Workers    int    // parallel day migrations (default 2)
	AfterRowID int64  // >0: incremental catch-up — only copy rows with rowid > AfterRowID
	Logf       func(format string, args ...any)
}

// MigrateResult summarizes one migration pass.
type MigrateResult struct {
	Days    int   // day shards touched (or skipped as already done)
	Rows    int64 // exchange rows copied in this pass
	Blobs   int   // blob files copied in this pass
	Skipped int   // days skipped because a finished shard already existed
}

type migrateDayRange struct {
	key   string
	start int64 // local midnight, unix seconds
	end   int64 // next local midnight
	count int64
}

const shardReadyMarker = ".ready"
const migrateFTSStep = 20000

// MigrateLegacyIndex splits (or catches up) the legacy single-database index into
// per-day shards.
func MigrateLegacyIndex(opt MigrateOptions) (MigrateResult, error) {
	var res MigrateResult
	logf := opt.Logf
	if logf == nil {
		logf = log.Printf
	}
	if opt.SrcPath == "" || opt.TrafficDir == "" {
		return res, fmt.Errorf("migrate: src and traffic dir are required")
	}
	if opt.Workers <= 0 {
		opt.Workers = 2
	}
	if _, err := os.Stat(opt.SrcPath); err != nil {
		return res, fmt.Errorf("migrate: open source: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(opt.TrafficDir, shardsDirName), 0o755); err != nil {
		return res, err
	}
	delta := opt.AfterRowID > 0

	// Map every row (or every row beyond the snapshot) to its local day.
	src, err := sql.Open("sqlite", "file:"+opt.SrcPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return res, err
	}
	defer src.Close()
	scanQ := `SELECT ts FROM exchanges`
	var scanArgs []any
	if delta {
		scanQ += ` WHERE rowid > ?`
		scanArgs = append(scanArgs, opt.AfterRowID)
	}
	rows, err := src.Query(scanQ, scanArgs...)
	if err != nil {
		return res, fmt.Errorf("migrate: scan days: %w", err)
	}
	byKey := map[string]*migrateDayRange{}
	for rows.Next() {
		var ts int64
		if err := rows.Scan(&ts); err != nil {
			rows.Close()
			return res, err
		}
		key := shardKeyForTS(ts)
		d := byKey[key]
		if d == nil {
			start, perr := time.ParseInLocation(shardKeyLayout, key, time.Local)
			if perr != nil {
				rows.Close()
				return res, perr
			}
			d = &migrateDayRange{key: key, start: start.Unix(), end: start.AddDate(0, 0, 1).Unix()}
			byKey[key] = d
		}
		d.count++
	}
	if err := rows.Close(); err != nil {
		return res, err
	}
	if err := rows.Err(); err != nil {
		return res, err
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var jobs []*migrateDayRange
	for _, k := range keys {
		dstDir := filepath.Join(opt.TrafficDir, shardsDirName, k)
		done := fileExists(filepath.Join(dstDir, shardReadyMarker)) && fileExists(filepath.Join(dstDir, shardIndexFile))
		if !delta && done {
			res.Skipped++
			res.Days++
			logf("[migrate] %s 分片已完成，跳过", k)
			continue
		}
		jobs = append(jobs, byKey[k])
	}
	logf("[migrate] 待迁移 %d 天（跳过 %d 天），workers=%d，deltaAfterRowID=%d", len(jobs), res.Skipped, opt.Workers, opt.AfterRowID)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		rowsDone atomic.Int64
		blobs    atomic.Int64
	)
	jobCh := make(chan *migrateDayRange)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for w := 0; w < opt.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if ctx.Err() != nil {
					return
				}
				n, b, err := migrateOneDay(opt, j, delta, logf)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("迁移 %s 分片: %w", j.key, err)
					}
					mu.Unlock()
					cancel()
					return
				}
				rowsDone.Add(n)
				blobs.Add(int64(b))
			}
		}()
	}
	for _, j := range jobs {
		select {
		case jobCh <- j:
		case <-ctx.Done():
		}
	}
	close(jobCh)
	wg.Wait()
	res.Rows = rowsDone.Load()
	res.Blobs = int(blobs.Load())
	res.Days += len(jobs)
	if firstErr != nil {
		return res, firstErr
	}

	// Final consistency check: the full pass must see every source row in the
	// shards; the delta pass must have inserted exactly the rows beyond the cut.
	var srcCount int64
	if delta {
		if err := src.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE rowid > ?`, opt.AfterRowID).Scan(&srcCount); err != nil {
			return res, err
		}
	} else {
		if err := src.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&srcCount); err != nil {
			return res, err
		}
	}
	if !delta {
		var allShardCount int64
		for _, k := range keys {
			c, err := countShardRows(filepath.Join(opt.TrafficDir, shardsDirName, k))
			if err != nil {
				return res, err
			}
			allShardCount += c
		}
		if allShardCount != srcCount {
			return res, fmt.Errorf("migrate: 校验失败：分片合计 %d 行 ≠ 源库 %d 行", allShardCount, srcCount)
		}
		logf("[migrate] 全量校验通过：%d 个分片合计 %d 行 = 源库 %d 行", len(keys), allShardCount, srcCount)
	} else {
		if res.Rows != srcCount {
			return res, fmt.Errorf("migrate: 增量校验失败：本次补入 %d 行 ≠ 源库待补 %d 行", res.Rows, srcCount)
		}
		logf("[migrate] 增量校验通过：补入 %d 行", srcCount)
	}
	return res, nil
}

// migrateOneDay builds (or extends) one day's shard.
func migrateOneDay(opt MigrateOptions, day *migrateDayRange, delta bool, logf func(string, ...any)) (rows int64, blobs int, err error) {
	started := time.Now()
	dstDir := filepath.Join(opt.TrafficDir, shardsDirName, day.key)
	if delta {
		if err := os.MkdirAll(filepath.Join(dstDir, "_blobs"), 0o755); err != nil {
			return 0, 0, err
		}
	} else {
		// Start from a clean directory: an interrupted earlier run may have left a
		// half-built shard without the .ready marker.
		if err := os.RemoveAll(dstDir); err != nil {
			return 0, 0, err
		}
		if err := os.MkdirAll(filepath.Join(dstDir, "_blobs"), 0o755); err != nil {
			return 0, 0, err
		}
	}
	ctx := context.Background()
	db, err := openShardDB(filepath.Join(dstDir, shardIndexFile))
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	if err := initShardSchema(ctx, db, true); err != nil {
		return 0, 0, fmt.Errorf("初始化分片表结构: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	// Bulk-load pragmas: this file is brand new (or only being appended to) and is
	// rebuilt from the source if interrupted, so durability can wait until the end.
	for _, p := range []string{`PRAGMA synchronous=OFF`, `PRAGMA journal_mode=MEMORY`, `PRAGMA temp_store=MEMORY`, `PRAGMA cache_size=-65536`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return 0, 0, fmt.Errorf("%s: %w", p, err)
		}
	}
	if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS old`, opt.SrcPath); err != nil {
		return 0, 0, fmt.Errorf("挂载源库: %w", err)
	}

	tsCond := `e.ts >= ? AND e.ts < ?`
	tsArgs := []any{day.start, day.end}
	if delta {
		tsCond += ` AND e.rowid > ?`
		tsArgs = append(tsArgs, opt.AfterRowID)
	}
	// 1) metadata rows, rowid preserved (ex_fts is addressed by rowid).
	res, err := conn.ExecContext(ctx, `INSERT INTO exchanges(rowid,id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
SELECT e.rowid,e.id,e.ts,e.host,e.method,e.url_template,e.url,e.status,e.content_type,e.req_len,e.resp_len,e.path
FROM old.exchanges e WHERE `+tsCond+` ORDER BY e.rowid`, tsArgs...)
	if err != nil {
		return 0, 0, fmt.Errorf("拷贝 exchanges: %w", err)
	}
	rows, _ = res.RowsAffected()
	// 2) bodies
	if _, err := conn.ExecContext(ctx, `INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
SELECT b.id,b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob
FROM old.exchange_bodies b JOIN old.exchanges e ON e.id=b.id WHERE `+tsCond, tsArgs...); err != nil {
		return 0, 0, fmt.Errorf("拷贝 exchange_bodies: %w", err)
	}
	// 3) blob references
	if _, err := conn.ExecContext(ctx, `INSERT INTO blob_refs(hash,exchange_id)
SELECT r.hash,r.exchange_id FROM old.blob_refs r JOIN old.exchanges e ON e.id=r.exchange_id WHERE `+tsCond, tsArgs...); err != nil {
		return 0, 0, fmt.Errorf("拷贝 blob_refs: %w", err)
	}
	// 4) blobs referenced by this day → this shard's own _blobs
	hashRows, err := conn.QueryContext(ctx, `SELECT DISTINCT r.hash FROM old.blob_refs r JOIN old.exchanges e ON e.id=r.exchange_id WHERE `+tsCond, tsArgs...)
	if err != nil {
		return 0, 0, fmt.Errorf("查询 blob 列表: %w", err)
	}
	var hashes []string
	for hashRows.Next() {
		var h string
		if err := hashRows.Scan(&h); err != nil {
			hashRows.Close()
			return 0, 0, err
		}
		hashes = append(hashes, h)
	}
	if err := hashRows.Close(); err != nil {
		return 0, 0, err
	}
	var missing []string
	for _, h := range hashes {
		copied, err := copyLegacyBlob(opt.LegacyBlob, h, dstDir)
		if err != nil {
			return 0, 0, fmt.Errorf("拷贝 blob %s: %w", h, err)
		}
		if copied {
			blobs++
		} else if !fileExists(filepath.Join(dstDir, "_blobs", "sha256", h[:2], h+".bin")) {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		logf("[migrate] %s 警告：%d 个 blob 文件在旧 _blobs 里找不到（保留引用，读取时会报不存在）", day.key, len(missing))
	}
	// 5) FTS rebuilt from the copied rows, in rowid chunks to bound WAL growth.
	var lo, hi sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT MIN(rowid), MAX(rowid) FROM exchanges`).Scan(&lo, &hi); err != nil {
		return 0, 0, err
	}
	var ftsRows int64
	if lo.Valid && hi.Valid {
		const ftsBase = `INSERT INTO ex_fts(rowid, content)
SELECT e.rowid, e.url || char(10) || COALESCE(b.req_head,'') || char(10) || COALESCE(CAST(b.req_body AS TEXT),'') || char(10) ||
  COALESCE(b.resp_head,'') || char(10) || COALESCE(CAST(b.resp_body AS TEXT),'')
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id
WHERE e.rowid > ? AND e.rowid <= ? AND (e.content_type LIKE 'text/%' OR e.content_type LIKE '%json%' OR e.content_type LIKE '%xml%' OR e.content_type LIKE '%javascript%')`
		for a := lo.Int64 - 1; a < hi.Int64; a += migrateFTSStep {
			b := a + migrateFTSStep
			q := ftsBase
			qargs := []any{a, b}
			if delta {
				q += ` AND e.rowid > ?`
				qargs = append(qargs, opt.AfterRowID)
			}
			r, err := conn.ExecContext(ctx, q, qargs...)
			if err != nil {
				return rows, blobs, fmt.Errorf("重建 FTS rowid %d..%d: %w", a, b, err)
			}
			n, _ := r.RowsAffected()
			ftsRows += n
		}
	}
	// Detach the source before restoring durability: wal_checkpoint acts on every
	// attached WAL database, and the shared source is still open in other workers,
	// so checkpointing it from here fails with "database table is locked".
	if _, err := conn.ExecContext(ctx, `DETACH DATABASE old`); err != nil {
		return rows, blobs, fmt.Errorf("卸载源库: %w", err)
	}
	// Restore durable settings and fold everything into the main db file.
	if _, err := conn.ExecContext(ctx, `PRAGMA journal_mode=WAL`); err != nil {
		return rows, blobs, fmt.Errorf("恢复 journal_mode=WAL: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA synchronous=FULL`); err != nil {
		return rows, blobs, fmt.Errorf("恢复 synchronous=FULL: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return rows, blobs, fmt.Errorf("checkpoint: %w", err)
	}
	if !delta {
		if err := os.WriteFile(filepath.Join(dstDir, shardReadyMarker), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o644); err != nil {
			return rows, blobs, err
		}
	}
	logf("[migrate] 分片 %s 完成：%d 行，%d 个 blob，FTS 索引 %d 条，耗时 %.0fs", day.key, rows, blobs, ftsRows, time.Since(started).Seconds())
	return rows, blobs, nil
}

// copyLegacyBlob copies one blob from the legacy top-level _blobs store (one- or
// two-level bucket layout) into the shard's own _blobs. Returns true when a file
// was actually copied; false with nil error when neither source path exists.
func copyLegacyBlob(legacyRoot, hash, shardDir string) (bool, error) {
	if !blobHashRe.MatchString(hash) {
		return false, fmt.Errorf("非法的 blob hash %q", hash)
	}
	dst := filepath.Join(shardDir, "_blobs", "sha256", hash[:2], hash+".bin")
	if fileExists(dst) {
		return false, nil
	}
	var src string
	for _, cand := range []string{
		filepath.Join(legacyRoot, "sha256", hash[:2], hash+".bin"),
		filepath.Join(legacyRoot, "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		if fileExists(cand) {
			src = cand
			break
		}
	}
	if src == "" {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return false, err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return false, err
	}
	if err := out.Close(); err != nil {
		return false, err
	}
	return true, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func countShardRows(shardDir string) (int64, error) {
	p := filepath.Join(shardDir, shardIndexFile)
	if !fileExists(p) {
		return 0, fmt.Errorf("分片索引不存在: %s", p)
	}
	db, err := sql.Open("sqlite", "file:"+p+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var n int64
	if err := db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}
