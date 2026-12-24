package traffic

// retention.go —— 流量「按天分片」后的到期清理（2026-12-16）。
//
// 旧版清理是对单库逐行 DELETE（500 条一批）+ FTS 重建：文件不缩、索引墓碑越
// 积越多，只能靠 VACUUM INTO 停服替换。
//
// 分片后到期清理不再走 SQL 逐行删：一个分片 = 一个自然日的完整目录（index.sqlite
// + _blobs）。过期 = 把整片目录从磁盘删掉，空间立刻归还，没有 freelist、没有 FTS
// 墓碑、不需要 VACUUM。
//
// 过期判定（按自然日、本地时区）：
//
//	cutoffKey = 今天 - keepDays（YYYYMMDD）
//	分片 key <= cutoffKey → 整片删除
//
// 即 keep=7 时保留「今天 + 过去 6 个自然日」，7 天前那一整天整片删掉。片内不按
// 小时拆，所以相比滚动 7×24 小时，边界那天会被提前（最多不到 24 小时）删除，
// 换来零 SQL 删除、空间立即释放、索引无墓碑。
//
// keepHosts 白名单：只要片内还有白名单 host 的行，整片跳过不删（宁可多留）；
// 白名单为空（默认）时不受影响。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"
)

// PruneOlderThan deletes whole day shards older than the retention window.
func (t *Traffic) PruneOlderThan(days int, keepHosts map[string]bool) (int64, error) {
	return t.PruneOlderThanCtx(context.Background(), days, keepHosts)
}

// PruneOlderThanCtx is the context-aware version of PruneOlderThan. It returns
// the number of exchange rows that went away with the dropped shards.
func (t *Traffic) PruneOlderThanCtx(ctx context.Context, days int, keepHosts map[string]bool) (int64, error) {
	if t == nil || days <= 0 {
		return 0, nil
	}
	cutoffKey := time.Now().AddDate(0, 0, -days).Format(shardKeyLayout)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	var total int64
	for _, sh := range t.shardList() {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		// Keys are YYYYMMDD, so lexical order is chronological order.
		if sh.key > cutoffKey {
			continue
		}
		if len(keepHosts) > 0 && t.shardHasKeptHost(sh, keepHosts) {
			log.Printf("[traffic] 到期清理：分片 %s 命中保留 host 白名单，整片跳过", sh.key)
			continue
		}
		rows, freed, err := t.dropShardLocked(sh)
		if err != nil {
			return total, fmt.Errorf("删除分片 %s: %w", sh.key, err)
		}
		total += rows
		log.Printf("[traffic] 到期清理：删除分片 %s（%d 条，释放 %d 字节）", sh.key, rows, freed)
	}
	return total, nil
}

// shardHasKeptHost reports whether any row in the shard belongs to a host in the
// keep whitelist. A failed lookup keeps the shard (conservative: never delete a
// possibly whitelisted day on an error).
func (t *Traffic) shardHasKeptHost(sh *shard, keepHosts map[string]bool) bool {
	for host := range keepHosts {
		if host == "" {
			continue
		}
		var one int
		err := sh.db.QueryRow(`SELECT 1 FROM exchanges WHERE host=? LIMIT 1`, host).Scan(&one)
		if err == nil {
			return true
		}
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("[traffic] 到期清理：分片 %s 查询保留 host 失败，按命中白名单保守跳过：%v", sh.key, err)
			return true
		}
	}
	return false
}

// DeleteAllShardsCtx drops every day shard regardless of age or keep-host
// whitelist. It backs the storage page's keep_days=0 「全清」 action.
func (t *Traffic) DeleteAllShardsCtx(ctx context.Context) (int64, error) {
	if t == nil {
		return 0, nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	var total int64
	for _, sh := range t.shardList() {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		rows, freed, err := t.dropShardLocked(sh)
		if err != nil {
			return total, fmt.Errorf("删除分片 %s: %w", sh.key, err)
		}
		total += rows
		log.Printf("[traffic] 全量清理：删除分片 %s（%d 条，释放 %d 字节）", sh.key, rows, freed)
	}
	return total, nil
}

// DeleteOldestShards drops up to limit of the oldest shards (diskguard's last
// resort when the disk is about to fill). Returns bytes freed and shards removed.
func (t *Traffic) DeleteOldestShards(limit int) (freed int64, removed int) {
	if t == nil || limit <= 0 {
		return 0, 0
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for _, sh := range t.shardList() {
		if removed >= limit {
			break
		}
		_, f, err := t.dropShardLocked(sh)
		if err != nil {
			continue
		}
		freed += f
		removed++
		log.Printf("[traffic] 水位清理：删除最久分片 %s（释放 %d 字节）", sh.key, f)
	}
	return freed, removed
}

// PruneOldestBytesCtx removes whole day shards older than today (never the
// active today shard) until roughly targetBytes are freed, without exceeding
// targetBytes unless no shard could be removed otherwise. It backs the
// water-level "delete ~50% of the largest storage type" policy.
func (t *Traffic) PruneOldestBytesCtx(ctx context.Context, targetBytes int64, keepHosts map[string]bool) (freed int64, removed int, rows int64) {
	if t == nil || targetBytes <= 0 {
		return 0, 0, 0
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	todayKey := shardKeyForTime(time.Now())
	for _, sh := range t.shardList() {
		if ctx.Err() != nil {
			return freed, removed, rows
		}
		if sh.key >= todayKey {
			continue // 保留当天活跃分片，避免把正在写入的流量删空
		}
		if len(keepHosts) > 0 && t.shardHasKeptHost(sh, keepHosts) {
			continue
		}
		sz := shardDirBytes(sh.dir)
		if freed > 0 && freed+sz > targetBytes {
			break
		}
		r, f, err := t.dropShardLocked(sh)
		if err != nil {
			continue
		}
		rows += r
		freed += f
		removed++
		log.Printf("[traffic] 水位半量清理：删除最久分片 %s（%d 条，释放 %d 字节）", sh.key, r, f)
		if freed >= targetBytes {
			break
		}
	}
	return freed, removed, rows
}
