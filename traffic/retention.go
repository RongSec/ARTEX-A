package traffic

import (
	"context"
	"database/sql"
	"log"
	"os"
	"path/filepath"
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
	var total int64
	const batch = 500
	for {
		if err := ctx.Err(); err != nil {
			log.Printf("[traffic-retention] 清理被取消（已删除 %d 条）: %v", total, err)
			return total, err
		}
		n, more, err := t.pruneBatch(cutoff, keepHosts, batch)
		if err != nil {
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
	return total, nil
}

// pruneBatch 删一批（≤limit 条）并独立提交，返回删除条数与是否可能还有下一批。
func (t *Traffic) pruneBatch(cutoff int64, keepHosts map[string]bool, limit int) (int64, bool, error) {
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
	rows, err := t.db.Query(q, args...)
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
	tx, err := t.db.Begin()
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
	n, err := t.deleteWhere(tx, `id IN (`+strings.Join(ph, ",")+`)`, dargs...)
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
