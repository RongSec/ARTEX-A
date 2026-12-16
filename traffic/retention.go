package traffic

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PruneOlderThan 删除 ts 早于 cutoff 的流量记录（含 FTS/正文/blob 引用）。
//
// 2026-12-14 P10：data/traffic 5.1G 且无保留策略，随任务线性增长。
// 设计取舍：
//   - 只按时间删，不碰有 finding 关联的判断——catalog 里没有这种关联，
//     宁可少删也不误删证据。需要长期留存的 host 通过 keepHosts 白名单排除。
//   - 复用 deleteWhere（同一套级联：fts → bodies → blob_refs → exchanges），
//     blob 文件本体由既有 reclaim 流程按引用归零后回收，这里不直接 rm，
//     避免删掉仍被其它 exchange 引用的共享 blob。
//   - 失败只记日志，不影响启动；下次启动会再试。
func (t *Traffic) PruneOlderThan(days int, keepHosts map[string]bool) (int64, error) {
	return t.PruneOlderThanCtx(context.Background(), days, keepHosts)
}

// PruneOlderThanCtx 是 PruneOlderThan 的带 ctx 版本。
//
// 2026-12-15 用户口径：改成「取一批 → 小事务删 → 提交 → 释放锁」循环，每批 500 条。
// 之前把全部命中的 id 一次取出、单事务 commit：21 万条时启动被阻塞 5 分钟+（v0.4.24
// 实测卡死），而且整段持有 wmu 锁把流量录制卡住。分批提交后：
//   - 不再有大事务/WAL 爆炸（每批 500 行的 WAL 页面很快 checkpoint）；
//   - 批间释放 wmu，录制可以穿插进行；
//   - ctx 取消时已提交的批次保留，返回已删数量。
//
// 白名单 host 在 SQL 里排除（否则它们每批都被重新选中空转）。
func (t *Traffic) PruneOlderThanCtx(ctx context.Context, days int, keepHosts map[string]bool) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()

	conn, err := t.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	// 2026-12-15 实测：批删 SQL 每批 ~0.1s，但默认 synchronous=FULL 下 commit 的
	// fsync 要 20-30s/批（同日测得关闭后 0.03s）——21 万条会跑十几小时。
	// 清理期间把这条连接的 synchronous 降到 NORMAL（WAL 官方推荐档：断电最多丢最近
	// 未 checkpoint 的事务、不损坏库；流量属可重删数据可接受），并关掉自动 checkpoint
	// （统一在收尾做一次）。归还连接前恢复。
	_, _ = conn.ExecContext(ctx, `PRAGMA synchronous=NORMAL`)
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_autocheckpoint=0`)
	defer func() {
		bg, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, _ = conn.ExecContext(bg, `PRAGMA synchronous=FULL`)
		_, _ = conn.ExecContext(bg, `PRAGMA wal_autocheckpoint=1000`)
		cancel()
	}()

	var total int64
	const batch = 500
	for {
		if err := ctx.Err(); err != nil {
			log.Printf("[traffic-retention] 清理被取消（已删除 %d 条）: %v", total, err)
			t.finishPrune(conn, total > 0)
			t.maybeRebuildFTS(total)
			return total, err
		}
		n, more, err := t.pruneBatchOn(ctx, conn, cutoff, keepHosts, batch)
		if err != nil {
			log.Printf("[traffic-retention] 清理出错（已删除 %d 条）: %v", total, err)
			t.finishPrune(conn, total > 0)
			t.maybeRebuildFTS(total)
			return total, err
		}
		total += n
		if !more {
			break
		}
	}
	if total > 0 {
		log.Printf("[traffic-retention] 清理 %d 天前流量 %d 条（白名单 host %d 个跳过）", days, total, len(keepHosts))
	}
	t.finishPrune(conn, total > 0)
	t.maybeRebuildFTS(total)
	return total, nil
}

// finishPrune 清理收尾：合并 FTS 墓碑 → incremental_vacuum 回收空闲页 →
// wal_checkpoint(TRUNCATE) → 回收无引用的 blob 文件。
// 不调用 t.reclaim()（它按 5 分钟后台预算慢慢跑）：清理接口要立刻看到磁盘占用
// 下降，这里同步做完；与 reclaim 共用 reclaimChunk（同一套 merge/vacuum 逻辑）。
func (t *Traffic) finishPrune(conn *sql.Conn, changed bool) {
	if !changed {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	merges := reclaimMergeSteps
	for i := 0; i < 96; i++ {
		if ctx.Err() != nil {
			break
		}
		t.wmu.Lock()
		progressed, err := t.reclaimChunk(ctx, conn, &merges)
		t.wmu.Unlock()
		if err != nil {
			log.Printf("[traffic-retention] 收尾（合并/回收页）失败: %v", err)
			break
		}
		if !progressed {
			break
		}
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		log.Printf("[traffic-retention] WAL 截断失败: %v", err)
	}
	t.wmu.Lock()
	if err := t.gcBlobs(); err != nil {
		log.Printf("[traffic-retention] 回收 blob 失败: %v", err)
	}
	t.wmu.Unlock()
}

// pruneBatchOn 在指定连接（已设 synchronous=NORMAL / 关自动 checkpoint）上删一批。
func (t *Traffic) pruneBatchOn(ctx context.Context, conn *sql.Conn, cutoff int64, keepHosts map[string]bool, limit int) (int64, bool, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()

	q := `SELECT id FROM exchanges WHERE ts < ?`
	args := []any{cutoff}
	var kept []string
	for h := range keepHosts {
		if h = strings.TrimSpace(h); h != "" {
			kept = append(kept, h)
		}
	}
	if len(kept) > 0 {
		q += ` AND host NOT IN (?` + strings.Repeat(",?", len(kept)-1) + `)`
		for _, h := range kept {
			args = append(args, h)
		}
	}
	q += ` LIMIT ?`
	args = append(args, limit)
	rows, err := conn.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, false, err
	}
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, false, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, false, err
	}
	if len(ids) == 0 {
		return 0, false, nil
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	ph := make([]string, len(ids))
	dargs := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = "?"
		dargs[i] = id
	}
	n, err := t.deleteWhereNoFTS(tx, `id IN (`+strings.Join(ph, ",")+`)`, dargs...)
	if err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return n, len(ids) >= limit, nil
}

// pruneOldBlobs 删除不再被任何 exchange 引用的 blob 文件（保守：只删 0 引用的）。
// 由 PruneOlderThan 之后调用；单独拆出来便于按需手动跑。
func (t *Traffic) pruneOldBlobs(retention time.Duration) (int, error) {
	root := filepath.Join(t.dir, "_blobs", "sha256")
	cutoff := time.Now().Add(-retention)
	removed := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || !strings.HasSuffix(path, ".bin") {
			return nil // 文件不存在等情形跳过，不中断整轮
		}
		if info.ModTime().After(cutoff) {
			return nil
		}
		hash := strings.TrimSuffix(filepath.Base(path), ".bin")
		var n int
		e := t.db.QueryRow(`SELECT COUNT(*) FROM blob_refs WHERE hash=?`, hash).Scan(&n)
		if e != nil && e != sql.ErrNoRows {
			return nil
		}
		if n > 0 {
			return nil // 仍被引用，保留
		}
		if err := os.Remove(path); err == nil {
			removed++
		}
		return nil
	})
	return removed, err
}

// deleteWhereNoFTS 与 deleteWhere 相同，但不删 ex_fts（2026-12-15）。
//
// 原因（实测）：FTS5 trigram 全文索引逐行删除的写放大 ~310KB WAL/行——
//   - 只删 ex_fts 500 行：commit 15.4s、WAL +157MB；
//   - 只删 bodies/blob_refs/exchanges 500 行：0.54s、WAL +1.3MB。
//
// 所以 prune 不再逐行删 FTS，改为整批删完后后台重建索引（RebuildFTSAsync）。
// 注意：这里跳过 FTS 后，在重建完成前 ex_fts 里还留着被删行的索引项（rowid 已不在
// exchanges 中，搜索走 rowid IN (SELECT rowid FROM ex_fts ...) 过滤，不会命中）；
// 重建完成后一致。
func (t *Traffic) deleteWhereNoFTS(tx *sql.Tx, where string, args ...any) (int64, error) {
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除正文: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除 blob 引用: %w", err)
	}
	res, err := tx.Exec(`DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("删除索引行: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// RebuildFTSAsync 后台整表重建 ex_fts（trigram 全文索引）。
// 从 exchanges + exchange_bodies（req_head/req_body/resp_head/resp_body）按 rowid
// 分段 INSERT（每段 2 万行一个事务），顺序写比逐行删除快一个数量级（实测 2000 条
// 正文建索引 ~1.6s）。同一时刻只允许一个重建。
func (t *Traffic) RebuildFTSAsync() {
	if !t.fts {
		return
	}
	if !t.ftsRebuild.CompareAndSwap(false, true) {
		return
	}
	t.reaping.Go(func() {
		defer t.ftsRebuild.Store(false)
		if err := t.rebuildFTS(); err != nil {
			log.Printf("[traffic-fts] 重建失败: %v", err)
		}
	})
}

func (t *Traffic) rebuildFTS() error {
	ctx := context.Background()
	start := time.Now()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, _ = conn.ExecContext(ctx, `PRAGMA synchronous=NORMAL`)
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_autocheckpoint=1000`)

	t.wmu.Lock()
	_, err = conn.ExecContext(ctx, `DROP TABLE IF EXISTS ex_fts`)
	if err == nil {
		_, err = conn.ExecContext(ctx, ftsSchema)
	}
	t.wmu.Unlock()
	if err != nil {
		return fmt.Errorf("重建 FTS 表: %w", err)
	}
	var maxRow int64
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid),0) FROM exchanges`).Scan(&maxRow); err != nil {
		return err
	}
	// 2026-12-16：分段 2 万 → 2 千，缩短每段持 wmu 的时间（重建期间不影响流量录制太久）
	const step = 2000
	var last, total int64
	for last < maxRow {
		hi := last + step
		t.wmu.Lock()
		res, ierr := conn.ExecContext(ctx, `INSERT INTO ex_fts(rowid, content)
			SELECT e.rowid,
			  e.url || char(10) || COALESCE(b.req_head,'') || char(10) || COALESCE(CAST(b.req_body AS TEXT),'') || char(10) ||
			  COALESCE(b.resp_head,'') || char(10) || COALESCE(CAST(b.resp_body AS TEXT),'')
			FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id
			WHERE e.rowid > ? AND e.rowid <= ?
			  AND (e.content_type LIKE 'text/%' OR e.content_type LIKE '%json%' OR e.content_type LIKE '%xml%' OR e.content_type LIKE '%javascript%')`,
			last, hi)
		t.wmu.Unlock()
		if ierr != nil {
			return fmt.Errorf("重建 FTS 段 %d..%d: %w", last, hi, ierr)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			total += n
		}
		last = hi
		if (last/step)%10 == 0 && last > 0 {
			log.Printf("[traffic-fts] 重建中 rowid<=%d 已索引 %d 条（%.0fs）", last, total, time.Since(start).Seconds())
		}
	}
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	t.setStaleRows(0)
	log.Printf("[traffic-fts] 重建完成：索引 %d 条，耗时 %.0fs", total, time.Since(start).Seconds())
	return nil
}

// ---- 2026-12-16：FTS 重建改为「累计陈旧量达阈值才做」 ----
//
// 上一版 prune 完必重建，实测一次全量重建 8703s（2.4 小时）——日常清理太重，
// 违背「快速、不影响业务」。改为：
//   - 每次 prune 把删掉的行数累加到 traffic_meta.fts_stale_rows；
//   - 累计值 < max(1000, 剩余行数*5%) 时**不重建**（陈旧索引项无害：搜索按
//     rowid IN (SELECT rowid FROM ex_fts ...) 过滤，被删行不在 exchanges 里，不会误命中）；
//   - 累计 ≥ 阈值才 RebuildFTSAsync()，成功后 stale 归零。
func (t *Traffic) ensureMetaTable() {
	_, _ = t.db.Exec(`CREATE TABLE IF NOT EXISTS traffic_meta(k TEXT PRIMARY KEY, v TEXT)`)
}

func (t *Traffic) staleRows() int64 {
	t.ensureMetaTable()
	var v string
	_ = t.db.QueryRow(`SELECT v FROM traffic_meta WHERE k='fts_stale_rows'`).Scan(&v)
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func (t *Traffic) setStaleRows(n int64) {
	t.ensureMetaTable()
	_, _ = t.db.Exec(`INSERT INTO traffic_meta(k,v) VALUES('fts_stale_rows',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(n, 10))
}

func (t *Traffic) maybeRebuildFTS(deleted int64) {
	if deleted <= 0 || !t.fts {
		return
	}
	stale := t.staleRows() + deleted
	t.setStaleRows(stale)
	var remaining int64
	_ = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&remaining)
	threshold := remaining / 20 // 5%
	if threshold < 1000 {
		threshold = 1000
	}
	if stale < threshold {
		log.Printf("[traffic-fts] 暂不重建：累计陈旧 %d 条 < 阈值 %d（剩余 %d 条 的 5%%）", stale, threshold, remaining)
		return
	}
	log.Printf("[traffic-fts] 累计陈旧 %d 条 ≥ 阈值 %d → 启动后台重建", stale, threshold)
	t.RebuildFTSAsync()
}
