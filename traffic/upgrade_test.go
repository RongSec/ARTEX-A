package traffic

// upgrade_test.go —— 从旧版单库（_index/index.sqlite）升级到按天分片的路径。
// 旧版布局不再被 Open 接受：必须先跑 traffic-migrate 拆片、再把 _index 移走。

import (
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// openLegacyIndex builds the index exactly as the pre-sharding versions did: a
// single _index/index.sqlite with auto_vacuum left at its default 0.
func openLegacyIndex(t *testing.T, dir string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000"} {
		if _, err := old.Exec(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := old.Exec(indexSchema); err != nil {
		t.Fatal(err)
	}
	return old
}

// TestOpenRefusesLegacySingleIndex: an install that still has the old single
// database must not silently start with an empty shard store; Open tells the
// operator to run traffic-migrate first.
func TestOpenRefusesLegacySingleIndex(t *testing.T) {
	dir := t.TempDir()
	old := openLegacyIndex(t, dir)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err == nil {
		tr.Close()
		t.Fatal("旧单库存在时 Open 应拒绝启动，而不是悄悄开一个空分片库")
	}
	if !strings.Contains(err.Error(), "traffic-migrate") {
		t.Fatalf("错误信息应提示 traffic-migrate: %v", err)
	}
}

// TestMigrateLegacyIndexFullAndDelta covers the two-phase cutover:
//  1. full pass from a snapshot copy → one dir per local day, rows preserved with
//     rowid, FTS rebuilt inside each shard, referenced blobs copied into that
//     shard's own _blobs;
//  2. delta pass against the live old db with AfterRowID=max(rowid of snapshot)
//     → only newer rows land in their day shard (and get indexed);
//     after moving _index aside, Open serves everything from the shards.
func TestMigrateLegacyIndexFullAndDelta(t *testing.T) {
	dir := t.TempDir()
	legacyBlobs := filepath.Join(dir, "_blobs")
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(ftsSchema); err != nil {
		t.Fatal(err)
	}
	tsA := time.Date(2026, 12, 14, 10, 0, 0, 0, time.Local).Unix()
	tsB := time.Date(2026, 12, 15, 9, 0, 0, 0, time.Local).Unix()
	dayA, dayB := shardKeyForTS(tsA), shardKeyForTS(tsB)

	hash := strings.Repeat("c3", 32)
	blobBody := "blob-body-" + hash[:8]
	blobFile := filepath.Join(legacyBlobs, "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(blobFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobFile, []byte(blobBody), 0o644); err != nil {
		t.Fatal(err)
	}

	insert := func(db *sql.DB, id string, ts int64, host, url, path, respHead, respBody, respBlob, ftsContent string) int64 {
		t.Helper()
		res, err := db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/x',?,200,'text/html',0,9,?)`, id, ts, host, url, path)
		if err != nil {
			t.Fatal(err)
		}
		rowid, _ := res.LastInsertId()
		if _, err := db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob)
VALUES(?,'GET /x HTTP/1.1','',? ,?,?)`, id, respHead, respBody, respBlob); err != nil {
			t.Fatal(err)
		}
		if respBlob != "" {
			if _, err := db.Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?,?)`, respBlob, id); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, ftsContent); err != nil {
			t.Fatal(err)
		}
		return rowid
	}
	insert(old, "old-0001", tsA, "old.example.com", "http://old.example.com/1", "", "HTTP 200", "老数据正文 secret-token", "", "old.example.com secret-token")
	insert(old, "old-0002", tsA+60, "old.example.com", "http://old.example.com/2", "", "HTTP 200", "老数据正文 secret-token", "", "old.example.com secret-token")
	insert(old, "old-0003", tsB, "legacy.example.com", "http://legacy.example.com/3", "legacy.example.com/GET/x", "HTTP 200", "preview-正文", hash, "legacy.example.com preview")
	var maxRowID int64
	if err := old.QueryRow(`SELECT MAX(rowid) FROM exchanges`).Scan(&maxRowID); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if maxRowID != 3 {
		t.Fatalf("maxRowID=%d，应为 3", maxRowID)
	}

	// Snapshot copy (the real cutover takes an online backup; a closed file is an
	// equivalent standalone snapshot).
	srcPath := filepath.Join(dir, "_index", "index.sqlite")
	snapPath := filepath.Join(t.TempDir(), "snapshot.sqlite")
	snapBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapPath, snapBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// ---- phase 1: full pass from the snapshot
	res, err := MigrateLegacyIndex(MigrateOptions{
		SrcPath: snapPath, LegacyBlob: legacyBlobs, TrafficDir: dir, Workers: 2,
		Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("全量迁移失败: %v", err)
	}
	if res.Days != 2 || res.Rows != 3 || res.Blobs != 1 || res.Skipped != 0 {
		t.Fatalf("全量迁移结果=%+v，应为 2 天/3 行/1 blob", res)
	}
	for key, want := range map[string]int64{dayA: 2, dayB: 1} {
		shardDir := filepath.Join(dir, "_shards", key)
		if !fileExists(filepath.Join(shardDir, shardReadyMarker)) {
			t.Fatalf("分片 %s 缺少 .ready 标记", key)
		}
		got, err := countShardRows(shardDir)
		if err != nil || got != want {
			t.Fatalf("分片 %s 行数=(%d,%v)，应为 %d", key, got, err, want)
		}
	}
	// The shard's journal mode must be WAL after the bulk-load pragmas were undone.
	raw, err := sql.Open("sqlite", filepath.Join(dir, "_shards", dayA, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var jmode string
	if err := raw.QueryRow(`PRAGMA journal_mode`).Scan(&jmode); err != nil {
		t.Fatal(err)
	}
	var autoVac int
	if err := raw.QueryRow(`PRAGMA auto_vacuum`).Scan(&autoVac); err != nil {
		t.Fatal(err)
	}
	// FTS lives inside the shard: the text body is indexed under its day.
	var ftsHits int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote("secret-token")).Scan(&ftsHits); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if jmode != "wal" {
		t.Fatalf("分片 journal_mode=%q，应为 wal", jmode)
	}
	if autoVac != 2 {
		t.Fatalf("分片 auto_vacuum=%d，应为 2(incremental)", autoVac)
	}
	if ftsHits != 2 {
		t.Fatalf("分片 %s 的 FTS 命中 %d，应为 2", dayA, ftsHits)
	}
	// Blob copied into the day shard that references it.
	shardBlob := filepath.Join(dir, "_shards", dayB, "_blobs", "sha256", hash[:2], hash+".bin")
	if data, err := os.ReadFile(shardBlob); err != nil || string(data) != blobBody {
		t.Fatalf("分片 blob 未正确拷贝: %q err=%v", string(data), err)
	}

	// Re-running the full pass skips finished days instead of duplicating rows.
	res2, err := MigrateLegacyIndex(MigrateOptions{SrcPath: snapPath, LegacyBlob: legacyBlobs, TrafficDir: dir, Workers: 2, Logf: func(string, ...any) {}})
	if err != nil || res2.Skipped != 2 || res2.Rows != 0 {
		t.Fatalf("重跑全量=(%+v,%v)，应为 skipped=2 rows=0", res2, err)
	}

	// ---- phase 2: delta catch-up against the live old db
	old2, err := sql.Open("sqlite", srcPath)
	if err != nil {
		t.Fatal(err)
	}
	insert(old2, "delta-0004", tsB+120, "new.example.com", "http://new.example.com/4", "", "HTTP 200", "delta fresh token", "", "new.example.com delta fresh token")
	if err := old2.Close(); err != nil {
		t.Fatal(err)
	}
	res3, err := MigrateLegacyIndex(MigrateOptions{
		SrcPath: srcPath, LegacyBlob: legacyBlobs, TrafficDir: dir, Workers: 2, AfterRowID: maxRowID,
		Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("增量迁移失败: %v", err)
	}
	if res3.Rows != 1 || res3.Days != 1 {
		t.Fatalf("增量迁移结果=%+v，应为 1 天/1 行", res3)
	}
	if got, err := countShardRows(filepath.Join(dir, "_shards", dayB)); err != nil || got != 2 {
		t.Fatalf("增量后分片 %s 行数=(%d,%v)，应为 2", dayB, got, err)
	}

	// ---- cutover: move _index aside, new binary opens the shards
	if err := os.Rename(filepath.Join(dir, "_index"), filepath.Join(dir, "_index.old-20261216")); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("新版本无法打开迁移后的分片库: %v", err)
	}
	defer tr.Close()

	if n, err := tr.Count(); err != nil || n != 4 {
		t.Fatalf("Count=(%d,%v)，应为 4", n, err)
	}
	if st, err := tr.Stats(); err != nil || st.Rows != 4 || st.Shards != 2 {
		t.Fatalf("Stats=%+v err=%v", st, err)
	}
	// FTS rebuilt per shard is searchable across shards, including delta rows.
	if !tr.fts {
		t.Fatal("迁移后的分片库应启用 FTS")
	}
	if rows, total, err := tr.Page(PageQuery{Query: "secret-token", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("Page(secret-token)=(%d,%d,%v)，应为 2", len(rows), total, err)
	}
	if rows, total, err := tr.Page(PageQuery{Query: "delta fresh token", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 || len(rows) != 1 || rows[0].ID != "delta-0004" {
		t.Fatalf("Page(delta)=(%d,%d,%v)，应为 1 条 delta-0004", len(rows), total, err)
	}
	// History body readable; spilled body resolves to the shard blob.
	if _, resp, err := tr.Get("old-0001"); err != nil || !strings.Contains(resp, "老数据正文") {
		t.Fatalf("Get(old-0001) resp=%q err=%v", resp, err)
	}
	if f, _, err := tr.Blob(hash); err != nil {
		t.Fatalf("Blob: %v", err)
	} else {
		b, _ := io.ReadAll(f)
		f.Close()
		if string(b) != blobBody {
			t.Fatalf("Blob=%q，应为 %q", string(b), blobBody)
		}
	}
	// legacy path<>'' column survived the migration.
	var legacyPath string
	found := false
	for _, sh := range tr.shardList() {
		err := sh.db.QueryRow(`SELECT path FROM exchanges WHERE id='old-0003'`).Scan(&legacyPath)
		if err == nil {
			found = true
			break
		}
	}
	if !found || legacyPath != "legacy.example.com/GET/x" {
		t.Fatalf("legacy 行 path=%q found=%v", legacyPath, found)
	}
	// Native host delete works across migrated shards.
	if n, err := tr.DeleteHost("old.example.com"); err != nil || n != 2 {
		t.Fatalf("DeleteHost=(%d,%v)，应为 2", n, err)
	}
	if n, err := tr.Count(); err != nil || n != 2 {
		t.Fatalf("删除后 Count=(%d,%v)，应为 2", n, err)
	}
}
