package traffic

// shard_test.go —— 按天分片（2026-12-16）后的核心行为测试：
//   - 每天一个自包含分片目录（index.sqlite + _blobs），跨片查询/删除合并；
//   - 到期清理 = 整片目录磁盘删除（不是逐行 DELETE）；
//   - 删 host / 清空 仍按片执行原生删除。

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bulkRecord fills the current shard with inline bodies.
func bulkRecord(tr *Traffic, host string, n, size int) {
	body := []byte(strings.Repeat("A", size))
	for i := 0; i < n; i++ {
		tr.record(newFlow(host, "GET", fmt.Sprintf("/blob/%d", i), nil, body,
			withRespType("application/octet-stream")))
	}
}

// shardKeyDaysAgo returns the shard key (YYYYMMDD, local) for N days before today.
func shardKeyDaysAgo(days int) string {
	return time.Now().AddDate(0, 0, -days).Format(shardKeyLayout)
}

// insertShardExchange seeds one historical row directly into the shard of day
// (the same layout record() writes), keeping FTS in sync so cross-shard search
// sees it.
func insertShardExchange(t *testing.T, tr *Traffic, day, id, host, url string, ts int64, respBody string) {
	t.Helper()
	tr.wmu.Lock()
	sh, err := tr.shardForDay(day)
	tr.wmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	res, err := sh.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/','',200,'text/plain',0,?,'')`, id, ts, host, len(respBody))
	if err != nil {
		t.Fatal(err)
	}
	rowid, _ := res.LastInsertId()
	if _, err := sh.db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,'GET / HTTP/1.1','','HTTP 200 OK',?)`, id, []byte(respBody)); err != nil {
		t.Fatal(err)
	}
	if tr.fts {
		if _, err := sh.db.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, url+"\n"+respBody); err != nil {
			t.Fatal(err)
		}
	}
}

// TestNewShardEnablesIncrementalVacuum: a new day shard is created with
// auto_vacuum=incremental (so host-deletes inside a shard can still return
// pages), even though whole-shard drops don't need it.
func TestNewShardEnablesIncrementalVacuum(t *testing.T) {
	tr, _ := openTraffic(t)
	bulkRecord(tr, "a.example.com", 1, 16)
	var mode int
	if err := tr.DB().QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != 2 {
		t.Fatalf("auto_vacuum=%d，应为 2(incremental)", mode)
	}
}

// TestShardsPerLocalDayAndCrossShardQueries: rows seeded into older day shards and
// a live record() into today's shard are all visible through every read path
// (Count/Search/Page/Hosts/Get/Stats), and survive a reopen.
func TestShardsPerLocalDayAndCrossShardQueries(t *testing.T) {
	tr, dir := openTraffic(t)
	if !tr.fts {
		t.Skip("驱动未启用 FTS5")
	}
	dOld, dMid := shardKeyDaysAgo(3), shardKeyDaysAgo(1)
	insertShardExchange(t, tr, dOld, "old-1", "old.example.com", "http://old.example.com/a", time.Now().AddDate(0, 0, -3).Unix(), "unique-old-body-token")
	insertShardExchange(t, tr, dMid, "mid-1", "mid.example.com", "http://mid.example.com/b", time.Now().AddDate(0, 0, -1).Unix(), "unique-mid-body-token")
	tr.record(newFlow("live.example.com", "GET", "/c", nil, []byte("unique-live-body-token")))

	if n, err := tr.Count(); err != nil || n != 3 {
		t.Fatalf("Count=(%d,%v)，应为 3", n, err)
	}
	if rows, err := tr.Search("", 0, 10); err != nil || len(rows) != 3 {
		t.Fatalf("Search 全量=(%d,%v)，应为 3", len(rows), err)
	}
	if rows, err := tr.Search("mid.example.com", 0, 10); err != nil || len(rows) != 1 {
		t.Fatalf("Search(mid)=(%d,%v)，应为 1", len(rows), err)
	}
	hosts, err := tr.Hosts()
	if err != nil || len(hosts) != 3 {
		t.Fatalf("Hosts=(%d,%v)，应为 3 个 host", len(hosts), err)
	}
	// Get routes to the old shard even though today's shard is the newest.
	if _, resp, err := tr.Get("old-1"); err != nil || !strings.Contains(resp, "unique-old-body-token") {
		t.Fatalf("Get(old-1) resp=%q err=%v", resp, err)
	}
	// Page: FTS inside each UNION branch resolves that branch's own shard index.
	if rows, total, err := tr.Page(PageQuery{Query: "unique-old-body-token", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 || len(rows) != 1 || rows[0].ID != "old-1" {
		t.Fatalf("Page(Query old)=(%d,%d,%v)", len(rows), total, err)
	}
	if rows, total, err := tr.Page(PageQuery{Body: "unique-mid-body", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 || len(rows) != 1 || rows[0].ID != "mid-1" {
		t.Fatalf("Page(Body mid)=(%d,%d,%v)", len(rows), total, err)
	}
	if rows, total, err := tr.Page(PageQuery{Host: "example.com", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("Page(Host)=(%d,%d,%v)，应为 3", len(rows), total, err)
	}
	// tool query path
	if rows, err := tr.query("old.example.com", "", "unique-old-body", 0, 10); err != nil || len(rows) != 1 {
		t.Fatalf("query(old)=(%d,%v)", len(rows), err)
	}
	st, err := tr.Stats()
	if err != nil || st.Rows != 3 || st.Shards != 3 || st.Last24Rows != 1 {
		t.Fatalf("Stats=%+v err=%v", st, err)
	}

	// Reopen: every shard directory is rediscovered.
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	if n, err := tr2.Count(); err != nil || n != 3 {
		t.Fatalf("重开后 Count=(%d,%v)，应为 3", n, err)
	}
	if rows, total, err := tr2.Page(PageQuery{Query: "unique-old-body-token", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 {
		t.Fatalf("重开后 Page=(%d,%d,%v)", len(rows), total, err)
	}
}

// TestPruneOlderThanDropsWholeShards: expiry removes whole day directories from
// disk — rows, index, WAL and that shard's blobs go together, without any
// row-by-row DELETE or VACUUM.
func TestPruneOlderThanDropsWholeShards(t *testing.T) {
	tr, dir := openTraffic(t)
	d8, d7, d6 := shardKeyDaysAgo(8), shardKeyDaysAgo(7), shardKeyDaysAgo(6)
	for i := 0; i < 2; i++ {
		insertShardExchange(t, tr, d8, fmt.Sprintf("d8-%d", i), "d8.example.com", "http://d8.example.com/", time.Now().AddDate(0, 0, -8).Unix(), "expired-eight")
	}
	for i := 0; i < 3; i++ {
		insertShardExchange(t, tr, d7, fmt.Sprintf("d7-%d", i), "d7.example.com", "http://d7.example.com/", time.Now().AddDate(0, 0, -7).Unix(), "expired-seven")
	}
	insertShardExchange(t, tr, d6, "d6-0", "d6.example.com", "http://d6.example.com/", time.Now().AddDate(0, 0, -6).Unix(), "kept-six")
	tr.record(newFlow("today.example.com", "GET", "/x", nil, []byte("kept-today")))

	// A stray blob in the expiring shard must vanish with the directory.
	d8Blob := filepath.Join(dir, "_shards", d8, "_blobs", "sha256", "ab", strings.Repeat("ab", 32)+".bin")
	if err := os.MkdirAll(filepath.Dir(d8Blob), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d8Blob, []byte("blob"), 0o644); err != nil {
		t.Fatal(err)
	}

	// keep=7 → cutoffKey = today-7 → d8 and d7 expire; d6 and today stay.
	n, err := tr.PruneOlderThanCtx(context.Background(), 7, nil)
	if err != nil || n != 5 {
		t.Fatalf("PruneOlderThanCtx=(%d,%v)，应为 (5,nil)", n, err)
	}
	for _, gone := range []string{d8, d7} {
		if _, err := os.Stat(filepath.Join(dir, "_shards", gone)); !os.IsNotExist(err) {
			t.Fatalf("过期分片目录 %s 仍在: %v", gone, err)
		}
	}
	for _, kept := range []string{d6, shardKeyDaysAgo(0)} {
		if _, err := os.Stat(filepath.Join(dir, "_shards", kept, shardIndexFile)); err != nil {
			t.Fatalf("未过期分片 %s 被误删: %v", kept, err)
		}
	}
	if got, err := tr.Count(); err != nil || got != 2 {
		t.Fatalf("清理后 Count=(%d,%v)，应为 2", got, err)
	}
	if st, err := tr.Stats(); err != nil || st.Shards != 2 || st.Rows != 2 {
		t.Fatalf("清理后 Stats=%+v err=%v", st, err)
	}
	// FTS no longer matches dropped rows; the kept ones still match.
	if rows, total, err := tr.Page(PageQuery{Query: "expired-seven", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("被删分片的 FTS 仍命中: total=%d err=%v", total, err)
	}
	if rows, total, err := tr.Page(PageQuery{Query: "kept-six", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("保留分片 FTS 失效: total=%d err=%v", total, err)
	}
	// Second run is a no-op; days<=0 is a no-op.
	if n, err := tr.PruneOlderThanCtx(context.Background(), 7, nil); err != nil || n != 0 {
		t.Fatalf("再次 prune=(%d,%v)，应为 0", n, err)
	}
	if n, err := tr.PruneOlderThanCtx(context.Background(), 0, nil); err != nil || n != 0 {
		t.Fatalf("days=0 prune=(%d,%v)，应为 0", n, err)
	}
}

// TestPruneSkipsShardHoldingKeptHost: a whitelisted host keeps its whole day
// shard alive; without the whitelist the same shard expires.
func TestPruneSkipsShardHoldingKeptHost(t *testing.T) {
	tr, dir := openTraffic(t)
	d8 := shardKeyDaysAgo(8)
	insertShardExchange(t, tr, d8, "keep-1", "keep.example.com", "http://keep.example.com/", time.Now().AddDate(0, 0, -8).Unix(), "keep")
	insertShardExchange(t, tr, d8, "other-1", "other.example.com", "http://other.example.com/", time.Now().AddDate(0, 0, -8).Unix(), "other")

	if n, err := tr.PruneOlderThanCtx(context.Background(), 7, map[string]bool{"keep.example.com": true}); err != nil || n != 0 {
		t.Fatalf("白名单应让整片跳过: (%d,%v)", n, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "_shards", d8, shardIndexFile)); err != nil {
		t.Fatalf("白名单分片被误删: %v", err)
	}
	if n, err := tr.PruneOlderThanCtx(context.Background(), 7, nil); err != nil || n != 2 {
		t.Fatalf("无白名单 prune=(%d,%v)，应为 2", n, err)
	}
}

// TestDeleteHostAcrossShardsAndPerShardBlobGC: the native host delete spans all
// shards and garbage-collects each shard's own blobs (keeping blobs other
// exchanges in that shard still reference).
func TestDeleteHostAcrossShardsAndPerShardBlobGC(t *testing.T) {
	tr, dir := openTraffic(t)
	dOld := shardKeyDaysAgo(2)
	tr.wmu.Lock()
	sh, err := tr.shardForDay(dOld)
	tr.wmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	hashVictim := strings.Repeat("a1", 32)
	hashInnocent := strings.Repeat("b2", 32)
	seed := func(id, host, hash string) {
		if _, err := sh.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,? ,?,'GET','/','http://x/',200,'application/octet-stream',0,300000,'')`, id, time.Now().AddDate(0, 0, -7).Unix(), host); err != nil {
			t.Fatal(err)
		}
		if _, err := sh.db.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_blob) VALUES(?, 'GET / HTTP/1.1','HTTP 200 OK',?)`, id, hash); err != nil {
			t.Fatal(err)
		}
		if _, err := sh.db.Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, id); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "_shards", dOld, "_blobs", "sha256", hash[:2], hash+".bin")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("blob-"+hash[:2]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	seed("old-victim", "victim.example.com", hashVictim)
	seed("old-innocent", "innocent.example.com", hashInnocent)

	// Today's shard gets a spilled (blob-backed) exchange for the same host.
	big := []byte(strings.Repeat("V", maxInlineBody+2048))
	tr.record(newFlow("victim.example.com", "GET", "/big", nil, big, withRespType("application/octet-stream")))
	todaySh := tr.shardList()[len(tr.shardList())-1]
	var todayHash string
	if err := todaySh.db.QueryRow(`SELECT hash FROM blob_refs LIMIT 1`).Scan(&todayHash); err != nil {
		t.Fatalf("今日分片未登记 blob 引用: %v", err)
	}

	n, err := tr.DeleteHost("victim.example.com")
	if err != nil || n != 2 {
		t.Fatalf("DeleteHost=(%d,%v)，应为 2（跨片）", n, err)
	}
	oldVictimBlob := filepath.Join(dir, "_shards", dOld, "_blobs", "sha256", hashVictim[:2], hashVictim+".bin")
	oldInnocentBlob := filepath.Join(dir, "_shards", dOld, "_blobs", "sha256", hashInnocent[:2], hashInnocent+".bin")
	if _, err := os.Stat(oldVictimBlob); !os.IsNotExist(err) {
		t.Fatalf("旧分片里被删 host 的 blob 未回收: %v", err)
	}
	if _, err := os.Stat(oldInnocentBlob); err != nil {
		t.Fatalf("旧分片里无关 host 的 blob 被误删: %v", err)
	}
	if _, err := os.Stat(filepath.Join(todaySh.dir, "_blobs", "sha256", todayHash[:2], todayHash+".bin")); !os.IsNotExist(err) {
		t.Fatalf("今日分片里被删 host 的 blob 未回收: %v", err)
	}
	if got, err := tr.Count(); err != nil || got != 1 {
		t.Fatalf("删除后 Count=(%d,%v)，应为 1", got, err)
	}
}

// TestDeleteAllDropsEveryShard: clear-everything unlinks every shard directory
// (index + blobs) and orphaned legacy host trees; recording still works after.
func TestDeleteAllDropsEveryShard(t *testing.T) {
	tr, dir := openTraffic(t)
	bulkRecord(tr, "a.example.com", 10, 200*1024)
	bulkRecord(tr, "b.example.com", 10, 200*1024)
	tr.record(newFlow("c.example.com", "GET", "/page", nil, []byte(strings.Repeat("secret-token ", 500))))
	tr.record(newFlow("c.example.com", "GET", "/big", nil,
		[]byte(strings.Repeat("B", maxInlineBody+1024)), withRespType("application/sql")))
	insertShardExchange(t, tr, shardKeyDaysAgo(2), "old-1", "old.example.com", "http://old.example.com/", 1, "old")
	orphan := filepath.Join(dir, "orphan.example.com")
	if err := os.MkdirAll(orphan, 0o755); err != nil {
		t.Fatal(err)
	}
	grown := tr.indexBytes()
	if grown < 5<<20 {
		t.Fatalf("索引只有 %d 字节，样本不足", grown)
	}

	deleted, reclaimed, err := tr.DeleteAll()
	if err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if deleted != 23 {
		t.Fatalf("deleted=%d，应为 23", deleted)
	}
	tr.reaping.Wait()
	if reclaimed < grown/2 {
		t.Fatalf("只回收了 %d 字节（删除前索引 %d）", reclaimed, grown)
	}
	if left := tr.shardList(); len(left) != 0 {
		t.Fatalf("清空后仍有 %d 个分片", len(left))
	}
	if after := tr.indexBytes(); after != 0 {
		t.Fatalf("清空后索引文件仍占 %d 字节", after)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "_shards"))
	for _, e := range entries {
		if shardKeyRe.MatchString(e.Name()) {
			t.Fatalf("分片目录 %s 未删除", e.Name())
		}
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("孤立的历史 host 目录未被清理：%v", err)
	}
	// Recording must keep working: the next exchange recreates today's shard.
	tr.record(newFlow("d.example.com", "GET", "/after", nil, []byte("清空后仍可录制")))
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("清空后 Count=(%d,%v)，应为 (1,nil)", n, err)
	}
}

// TestStageDeleteHostsExactAcrossShards: the staged (PG-coordinated) delete opens
// one transaction per shard; rollback restores every shard, commit removes rows
// from every shard.
func TestStageDeleteHostsExactAcrossShards(t *testing.T) {
	tr, _ := openTraffic(t)
	dOld := shardKeyDaysAgo(2)
	insertShardExchange(t, tr, dOld, "old-1", "multi.example.com", "http://multi.example.com/", 1, "old")
	insertShardExchange(t, tr, dOld, "old-2", "other.example.com", "http://other.example.com/", 1, "old2")
	tr.record(newFlow("multi.example.com", "GET", "/a", nil, []byte("today")))

	stage, err := tr.StageDeleteHostsExact([]string{"multi.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 2 {
		t.Fatalf("stage.Deleted()=%d，应为 2", stage.Deleted())
	}
	if err := stage.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.Count(); err != nil || n != 3 {
		t.Fatalf("回滚后 Count=(%d,%v)，应为 3", n, err)
	}

	stage, err = tr.StageDeleteHostsExact([]string{"multi.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("提交后 Count=(%d,%v)，应为 1", n, err)
	}
}
