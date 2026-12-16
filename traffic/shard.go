package traffic

// shard.go —— 流量库「按天分片」的基础设施（2026-12-16）。
//
// 此前全部流量写进 data/traffic/_index/index.sqlite 单库：到期清理走 DELETE，
// 只让行不可见，文件不缩、FTS trigram 墓碑越积越多；要真正释放空间只能
// VACUUM INTO + 停服替换（实测整库重建 158 万行要 2.4 小时）。
//
// 改为按自然日（本地时区）分片，每天一个自包含目录：
//
//	data/traffic/_shards/YYYYMMDD/index.sqlite   exchanges / exchange_bodies / blob_refs / ex_fts
//	data/traffic/_shards/YYYYMMDD/_blobs/...     该天大报文的 blob（按内容 sha256 寻址）
//
// 到期删除 = 整片目录磁盘删除（不经过 SQL 逐行删）；跨片读取用 ATTACH + UNION ALL
// 在一条语句里合并；写入只进当天的片。任务/项目/删 host 的原生删除逻辑按片逐个执行。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	shardsDirName  = "_shards"
	shardKeyLayout = "20060102"
	shardIndexFile = "index.sqlite"
)

var shardKeyRe = regexp.MustCompile(`^\d{8}$`)

// shard is one day's self-contained SQLite index + blob store.
type shard struct {
	key string // local date, YYYYMMDD
	dir string
	db  *sql.DB
}

func (s *shard) dbPath() string          { return filepath.Join(s.dir, shardIndexFile) }
func (s *shard) blobRoot() string        { return filepath.Join(s.dir, "_blobs") }
func shardKeyForTime(t time.Time) string { return t.Format(shardKeyLayout) }
func shardKeyForTS(ts int64) string      { return time.Unix(ts, 0).Format(shardKeyLayout) }

func (t *Traffic) shardsRoot() string { return filepath.Join(t.dir, shardsDirName) }

// openShardDB opens one shard's SQLite file. busy_timeout is a per-connection
// setting, so it belongs in the DSN; journal_mode=WAL persists in the file header.
func openShardDB(path string) (*sql.DB, error) {
	dsn := path
	if !strings.ContainsRune(path, '?') {
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	}
	return sql.Open("sqlite", dsn)
}

// probeFTS reports whether this driver build can create the trigram FTS5 table.
func probeFTS() bool {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return false
	}
	defer db.Close()
	if _, err := db.Exec(ftsSchema); err != nil {
		return false
	}
	return true
}

// initShardSchema applies the schema to one shard. On a brand-new file it first
// sets auto_vacuum=incremental (harmless on shards, and keeps host-deletes inside
// a shard from leaking pages forever) on a single pinned connection: the pragma
// only takes effect through the VACUUM that follows it, and both must run on the
// same connection.
func initShardSchema(ctx context.Context, db *sql.DB, fts bool) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, err := conn.ExecContext(ctx, p); err != nil {
				return err
			}
		}
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	if fts {
		if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
			return fmt.Errorf("创建全文索引失败: %w", err)
		}
	}
	return nil
}

// loadShards opens every existing day shard under _shards.
func (t *Traffic) loadShards() error {
	entries, err := os.ReadDir(t.shardsRoot())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var keys []string
	for _, e := range entries {
		if !e.IsDir() || !shardKeyRe.MatchString(e.Name()) {
			continue
		}
		if _, err := os.Stat(filepath.Join(t.shardsRoot(), e.Name(), shardIndexFile)); err == nil {
			keys = append(keys, e.Name())
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		dir := filepath.Join(t.shardsRoot(), key)
		db, err := openShardDB(filepath.Join(dir, shardIndexFile))
		if err != nil {
			t.closeShardDBs()
			return fmt.Errorf("打开流量分片 %s: %w", key, err)
		}
		var one int
		if err := db.QueryRow(`SELECT 1 FROM sqlite_master LIMIT 1`).Scan(&one); err != nil && !errors.Is(err, sql.ErrNoRows) {
			db.Close()
			t.closeShardDBs()
			return fmt.Errorf("打开流量分片 %s: %w", key, err)
		}
		t.shards[key] = &shard{key: key, dir: dir, db: db}
	}
	return nil
}

func (t *Traffic) closeShardDBs() error {
	var errs []error
	for k, sh := range t.shards {
		if err := sh.db.Close(); err != nil {
			errs = append(errs, err)
		}
		delete(t.shards, k)
	}
	return errors.Join(errs...)
}

// snapshotShards returns the shards sorted by day. Callers must hold t.mu
// (read or write).
func (t *Traffic) snapshotShards() []*shard {
	out := make([]*shard, 0, len(t.shards))
	for _, sh := range t.shards {
		out = append(out, sh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

// shardList returns a key-sorted snapshot without holding t.mu afterwards.
func (t *Traffic) shardList() []*shard {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.snapshotShards()
}

// shardForDay returns the shard for day, creating it on first write. Callers
// must hold wmu (all shard creation is serialized by it).
func (t *Traffic) shardForDay(day string) (*shard, error) {
	t.mu.RLock()
	sh := t.shards[day]
	t.mu.RUnlock()
	if sh != nil {
		return sh, nil
	}
	dir := filepath.Join(t.shardsRoot(), day)
	if err := os.MkdirAll(filepath.Join(dir, "_blobs"), 0o755); err != nil {
		return nil, err
	}
	db, err := openShardDB(filepath.Join(dir, shardIndexFile))
	if err != nil {
		return nil, err
	}
	if err := initShardSchema(context.Background(), db, t.fts); err != nil {
		db.Close()
		return nil, err
	}
	sh = &shard{key: day, dir: dir, db: db}
	t.mu.Lock()
	t.shards[day] = sh
	t.mu.Unlock()
	return sh, nil
}

// shardDirBytes sums the file sizes of one shard directory (index + wal + blobs).
func shardDirBytes(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// dropShardLocked deletes one whole shard from disk: it is removed from the live
// map, its SQLite handle closed and its directory (index + WAL + blobs) unlinked.
// No row-level delete, no VACUUM, no FTS tombstone — the file is simply gone.
// Callers must hold wmu. Returns the exchange rows the shard held and bytes freed.
func (t *Traffic) dropShardLocked(sh *shard) (rows int64, freed int64, err error) {
	_ = sh.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&rows)
	freed = shardDirBytes(sh.dir)
	t.mu.Lock()
	if t.shards[sh.key] == sh {
		delete(t.shards, sh.key)
	}
	t.mu.Unlock()
	_ = sh.db.Close()
	if err := os.RemoveAll(sh.dir); err != nil {
		log.Printf("[traffic] 删除分片目录 %s 失败（已摘除并关闭，残留目录可在重启后再清）：%v", sh.dir, err)
		return rows, 0, err
	}
	return rows, freed, nil
}

// maxAttachPerUnion caps how many day shards one ATTACH/UNION statement mounts.
// SQLite's default SQLITE_MAX_ATTACHED is 10: with a retention longer than ~10
// days (e.g. the 30-day setting) one statement can no longer attach every shard.
// Callers chunk the shard list at this size and merge per-chunk results in Go.
const maxAttachPerUnion = 8

// chunkShards splits shards into slices of at most size (nil/<=0 uses
// maxAttachPerUnion), preserving order.
func chunkShards(shards []*shard, size int) [][]*shard {
	if size <= 0 {
		size = maxAttachPerUnion
	}
	out := make([][]*shard, 0, (len(shards)+size-1)/size)
	for len(shards) > 0 {
		n := size
		if len(shards) < n {
			n = len(shards)
		}
		out = append(out, shards[:n])
		shards = shards[n:]
	}
	return out
}

// openUnion attaches the given shards (at most maxAttachPerUnion — callers use
// chunkShards) onto a one-connection in-memory database under aliases s0, s1, …
// so one statement can read them as a single table. The caller must keep
// t.mu.RLock held while using the returned handle so no shard can be closed or
// removed underneath the query.
func (t *Traffic) openUnion(shards []*shard) (*sql.DB, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for i, sh := range shards {
		if _, err := db.Exec(fmt.Sprintf(`ATTACH DATABASE ? AS s%d`, i), sh.dbPath()); err != nil {
			db.Close()
			return nil, fmt.Errorf("挂载流量分片 %s: %w", sh.key, err)
		}
	}
	return db, nil
}

// unionSQL builds "(SELECT cols FROM s0.table WHERE … UNION ALL …)" and repeats
// args once per branch. where must use unqualified column names only (each branch
// reads a single table). An FTS condition must be written as
// `rowid IN (SELECT rowid FROM {fts}.ex_fts WHERE content MATCH ?)` — the {fts}
// placeholder becomes the branch's own schema alias sN; an unqualified `ex_fts`
// would resolve to the first attached shard for every branch, and a qualified
// `sN.ex_fts MATCH` is rejected by SQLite (no such column), while the column form
// `content MATCH ?` is accepted and stays scoped to the qualified table.
func unionSQL(shards []*shard, table, cols, where string, args []any) (string, []any) {
	parts := make([]string, 0, len(shards))
	all := make([]any, 0, len(args)*len(shards))
	for i := range shards {
		alias := fmt.Sprintf("s%d", i)
		branchWhere := strings.ReplaceAll(where, "{fts}", alias)
		parts = append(parts, fmt.Sprintf("SELECT %s FROM %s.%s%s", cols, alias, table, branchWhere))
		all = append(all, args...)
	}
	return "(" + strings.Join(parts, " UNION ALL ") + ")", all
}

// TrafficStats is the storage-page summary of the sharded traffic store.
type TrafficStats struct {
	Shards     int   `json:"shards"`
	Rows       int64 `json:"rows"`
	Last24Rows int64 `json:"last24h_rows"`
	OldestTS   int64 `json:"oldest_ts"`
	NewestTS   int64 `json:"newest_ts"`
}

// Stats aggregates row counts across all shards for the storage page.
func (t *Traffic) Stats() (TrafficStats, error) {
	var st TrafficStats
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	t.mu.RLock()
	defer t.mu.RUnlock()
	shards := t.snapshotShards()
	st.Shards = len(shards)
	for _, sh := range shards {
		var n, recent int64
		if err := sh.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN ts > ? THEN 1 ELSE 0 END),0) FROM exchanges`, cutoff).Scan(&n, &recent); err != nil {
			return st, err
		}
		st.Rows += n
		st.Last24Rows += recent
		var lo, hi sql.NullInt64
		if err := sh.db.QueryRow(`SELECT MIN(ts), MAX(ts) FROM exchanges`).Scan(&lo, &hi); err != nil {
			return st, err
		}
		if lo.Valid && (st.OldestTS == 0 || lo.Int64 < st.OldestTS) {
			st.OldestTS = lo.Int64
		}
		if hi.Valid && hi.Int64 > st.NewestTS {
			st.NewestTS = hi.Int64
		}
	}
	return st, nil
}
