package traffic

import (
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
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()

	t.wmu.Lock()
	defer t.wmu.Unlock()

	// 先取要删的 id（限制在 cutoff 之前），再按 host 白名单过滤。
	rows, err := t.db.Query(`SELECT id, host FROM exchanges WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id, host string
		if err := rows.Scan(&id, &host); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if keepHosts != nil && keepHosts[strings.TrimSpace(host)] {
			continue
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	if len(ids) == 0 {
		return 0, nil
	}

	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var total int64
	// 分批删，避免单条 SQL 参数过多。
	const batch = 500
	for i := 0; i < len(ids); i += batch {
		end := i + batch
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[i:end]
		ph := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for j, id := range chunk {
			ph[j] = "?"
			args[j] = id
		}
		n, err := t.deleteWhere(tx, `id IN (`+strings.Join(ph, ",")+`)`, args...)
		if err != nil {
			return 0, err
		}
		total += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	log.Printf("[traffic-retention] 清理 %d 天前流量 %d 条（白名单 host %d 个跳过）", days, total, len(keepHosts))
	return total, nil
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
