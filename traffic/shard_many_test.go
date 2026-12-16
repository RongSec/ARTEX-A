package traffic

// shard_many_test.go —— 回归：分片数超过 SQLite 单连接 ATTACH 上限（默认 10）。
// 到期保留天数设长（如 30 天）时，任何跨片查询都必须仍正确工作：查询按 ≤8 片
// 分批 ATTACH，再在 Go 中按全局排序/分页/分组语义合并。

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// DeleteAllShardsCtx backs storage cleanup keep_days=0 (全清): every shard
// directory must be dropped and the store must work afterwards with no shards.
func TestDeleteAllShardsCtx(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := 0; i < 3; i++ {
		ts := time.Now().Unix() - int64(i)*86400
		day := shardKeyForTS(ts)
		insertShardExchange(t, tr, day, fmt.Sprintf("%d-%04d", ts, i+1), "all.example.com",
			fmt.Sprintf("http://all.example.com/%d", i), ts, "all-clear-body")
	}
	n, err := tr.DeleteAllShardsCtx(context.Background())
	if err != nil || n != 3 {
		t.Fatalf("DeleteAllShardsCtx=(%d,%v) want 3", n, err)
	}
	if got := len(tr.shardList()); got != 0 {
		t.Fatalf("shards after clear=%d want 0", got)
	}
	if c, err := tr.Count(); err != nil || c != 0 {
		t.Fatalf("Count after clear=(%d,%v)", c, err)
	}
	if rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("Page after clear=(%d,%d,%v)", len(rows), total, err)
	}
}

func TestManyShardsUnionQueriesBeyondAttachLimit(t *testing.T) {
	tr, _ := openTraffic(t)
	const n = 17 // 超过 SQLITE_MAX_ATTACHED=10，且跨 3 个 chunk（8+8+1）
	base := time.Now().Unix() - 40*86400
	type seed struct {
		id  string
		ts  int64
		day string
	}
	seeds := make([]seed, 0, n)
	for i := 0; i < n; i++ {
		ts := base + int64(i*86400)
		day := shardKeyForTS(ts)
		host := fmt.Sprintf("h%d.example.com", i%2)
		url := fmt.Sprintf("http://%s/day%02d", host, i)
		body := fmt.Sprintf("marker%02d %s", i, string(make([]byte, i*7)))
		id := fmt.Sprintf("%d-%04d", ts, i+1)
		insertShardExchange(t, tr, day, id, host, url, ts, body)
		seeds = append(seeds, seed{id: id, ts: ts, day: day})
	}
	if got := len(tr.shardList()); got != n {
		t.Fatalf("shards=%d want %d", got, n)
	}

	// Count
	cnt, err := tr.Count()
	if err != nil || cnt != n {
		t.Fatalf("Count=%d err=%v", cnt, err)
	}

	// Hosts: group across chunks
	hosts, err := tr.Hosts()
	if err != nil {
		t.Fatalf("Hosts: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("Hosts len=%d want 2: %+v", len(hosts), hosts)
	}
	sum := 0
	for _, h := range hosts {
		sum += h.Count
	}
	if sum != n {
		t.Fatalf("Hosts sum=%d want %d", sum, n)
	}
	// 最新一条在奇数索引 16（h0），Hosts 按 last DESC 排序
	if hosts[0].Host != "h0.example.com" || hosts[0].Count != 9 || hosts[1].Count != 8 {
		t.Fatalf("Hosts order/count unexpected: %+v", hosts)
	}

	// Search: global ts DESC paging across chunks
	p0, err := tr.Search("", 0, 5)
	if err != nil || len(p0) != 5 {
		t.Fatalf("Search page0 len=%d err=%v", len(p0), err)
	}
	if p0[0].ID != seeds[n-1].id || p0[4].ID != seeds[n-5].id {
		t.Fatalf("Search page0 wrong order: first=%s last=%s", p0[0].ID, p0[4].ID)
	}
	p1, err := tr.Search("", 1, 5)
	if err != nil || len(p1) != 5 || p1[0].ID != seeds[n-6].id {
		t.Fatalf("Search page1 wrong: %v err=%v", p1, err)
	}
	// 分页边界在 chunk 边界处：4 页之后剩余的 2 条
	p3, err := tr.Search("", 3, 5)
	if err != nil || len(p3) != 2 || p3[0].ID != seeds[1].id || p3[1].ID != seeds[0].id {
		t.Fatalf("Search last page wrong: %v err=%v", p3, err)
	}

	// Page: total summed across chunks + global sort by resp_len desc
	pq := func(sortCol, order, query, body string) PageQuery {
		return PageQuery{Sort: sortCol, Order: order, Query: query, Body: body, RespMin: -1, RespMax: -1}
	}
	rows, total, err := tr.Page(pq("resp_len", "desc", "", ""), 0, 6)
	if err != nil || total != n {
		t.Fatalf("Page total=%d err=%v", total, err)
	}
	if len(rows) != 6 {
		t.Fatalf("Page len=%d", len(rows))
	}
	for i := 0; i < len(rows); i++ {
		wantLen := 9 + (n-1-i)*7 // body "markerNN " (9 bytes) + i*7 NULs
		if rows[i].RespLen != wantLen {
			t.Fatalf("Page resp_len[%d]=%d want %d (rows=%+v)", i, rows[i].RespLen, wantLen, rows)
		}
	}
	// Page: ts asc across chunks
	asc, _, err := tr.Page(pq("ts", "asc", "", ""), 0, 3)
	if err != nil || len(asc) != 3 || asc[0].ID != seeds[0].id || asc[2].ID != seeds[2].id {
		t.Fatalf("Page asc wrong: %v err=%v", asc, err)
	}
	// Page: FTS filters inside each chunk (Query + Body)
	fq, ft, err := tr.Page(pq("", "", "marker16", ""), 0, 10)
	if err != nil || ft != 1 || len(fq) != 1 || fq[0].ID != seeds[16].id {
		t.Fatalf("Page Query FTS wrong: total=%d rows=%v err=%v", ft, fq, err)
	}
	fb, ft2, err := tr.Page(pq("", "", "", "marker09"), 0, 10)
	if err != nil || ft2 != 1 || len(fb) != 1 || fb[0].ID != seeds[9].id {
		t.Fatalf("Page Body FTS wrong: total=%d rows=%v err=%v", ft2, fb, err)
	}

	// tool query(): global ts DESC + host filter + FTS across chunks
	qrows, err := tr.query("h0.example.com", "", "marker16", 0, 3)
	if err != nil || len(qrows) != 1 || qrows[0].ID != seeds[16].id {
		t.Fatalf("query FTS wrong: %v err=%v", qrows, err)
	}
	qall, err := tr.query("h0.example.com", "", "", 0, 10)
	if err != nil || len(qall) != 9 || qall[0].ID != seeds[16].id || qall[8].ID != seeds[0].id {
		t.Fatalf("query host wrong: len=%d err=%v", len(qall), err)
	}

	// WindowCandidates: cross-chunk window + limit + ts ASC
	cands, err := tr.WindowCandidates(seeds[0].ts, seeds[n-1].ts, 5)
	if err != nil || len(cands) != 5 || cands[0].ID != seeds[0].id || cands[4].ID != seeds[4].id {
		t.Fatalf("WindowCandidates wrong: %v err=%v", cands, err)
	}
	allCands, err := tr.WindowCandidates(seeds[0].ts, seeds[n-1].ts, 100)
	if err != nil || len(allCands) != n || allCands[n-1].ID != seeds[n-1].id {
		t.Fatalf("WindowCandidates all wrong: len=%d err=%v", len(allCands), err)
	}
}
