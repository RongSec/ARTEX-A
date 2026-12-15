package server

// storage.go —— 存储管理（2026-12-07 用户要求）。
//
// 背景：磁盘写满曾直接导致 PostgreSQL checkpoint 损坏。审批、活动、LLM 录制、
// 流量都往库里写，各自单独做清理既分散又容易漏。这里统一成一个模块：
//   GET  /api/storage/stats    → 各表占用/行数 + 磁盘水位
//   POST /api/storage/cleanup  → 按类型 + 保留天数清理
// 保留策略本身也存 settings，前端可改。

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// storageTable 描述一个可清理的数据集。
type storageTable struct {
	Key   string `json:"key"`   // 前端用的标识
	Name  string `json:"name"`  // 中文名
	Table string `json:"table"` // 物理表
	TSCol string `json:"ts_col"`
	// BlobCols 大字段：清理时可只清空它们，保留行骨架（省空间但留审计线索）。
	BlobCols []string `json:"-"`
	// Dir 非空表示这个数据集不是 PG 表，而是 data/ 下的目录（流量就是这种：
	// /app/data/traffic 下是 SQLite 索引 + blob 分片，PG 里没有 traffic 表）。
	Dir string `json:"-"`
}

var storageTables = []storageTable{
	{Key: "llm", Name: "LLM 录制", Table: "llm_records", TSCol: "ts", BlobCols: []string{"raw_request", "raw_response", "request_body", "response_body"}},
	// activity 表的时间列是 created_at，不是 ts（2026-12-10 修：之前写 ts 导致
	// 24h 增量 SQL 一直失败、界面恒显示 —）。
	{Key: "activity", Name: "任务活动", Table: "activity", TSCol: "created_at"},
	{Key: "intercept", Name: "审批记录", Table: "intercept_pending", TSCol: "created_at"},
	// 流量不是 PG 表：落盘在 data/traffic（index.sqlite + _blobs）。
	// 2026-12-10 修：以前写 Table:"traffic" 指向一张不存在的表，界面永远 0。
	{Key: "traffic", Name: "流量记录", Dir: "traffic"},
}

// dirStats 统计 data/<dir> 的磁盘占用与索引行数。
// 流量目录结构：index.sqlite（SQLite 索引）+ _blobs（报文分片）+ _ca（证书）。
func (s *Server) dirStats(dir string) (size, rows, last24 int64) {
	base := filepath.Join(s.m.dir, dir)
	_ = filepath.Walk(base, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	// 行数从 SQLite 索引里读；失败不影响大小展示。
	db, err := sql.Open("sqlite", filepath.Join(base, "_index", "index.sqlite")+"?mode=ro")
	if err != nil {
		return size, 0, 0
	}
	defer db.Close()
	// 一条 exchanges 记录 = 一次请求/响应（页面「共 N 条」就是这个数）；
	// blob_refs 只是报文分片引用，不能当条数用。
	_ = db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&rows)
	// 2026-12-15：近 24h 新增（此前 Dir 型写死 0，页面恒显示 —）。exchanges.ts 是 unix 秒，有 idx_ex_ts。
	_ = db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE ts > ?`, time.Now().Add(-24*time.Hour).Unix()).Scan(&last24)
	return size, rows, last24
}

// GET /api/storage/stats
func (s *Server) storageStats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	items := []map[string]any{}
	for _, t := range storageTables {
		var size, rows, last24 int64
		if t.Dir != "" {
			// 目录型数据集（流量）：大小取目录内文件总和，行数取 SQLite 索引的行数。
			size, rows, last24 = s.dirStats(t.Dir)
			keep := s.storageKeepDays(t.Key)
			var last24Bytes int64
			if rows > 0 && last24 > 0 {
				last24Bytes = size * last24 / rows
			}
			items = append(items, map[string]any{
				"key": t.Key, "name": t.Name, "size_bytes": size, "rows": rows,
				"last24h_rows": last24, "last24h_bytes": last24Bytes, "keep_days": keep,
				"dir": t.Dir,
			})
			continue
		}
		_ = s.m.pg.QueryRow(`SELECT COALESCE(pg_total_relation_size($1::regclass),0)`, t.Table).Scan(&size)
		_ = s.m.pg.QueryRow(`SELECT COUNT(*) FROM ` + t.Table).Scan(&rows)
		// 保留天数（settings 里可配，默认 7）
		keep := s.storageKeepDays(t.Key)
		// 近 24h 增量（2026-12-09 用户要求）：PG 没有「24 小时前的表大小」快照，
		// 用「24h 新增行数 × 当前平均行字节」估算；行数很少时误差可忽略。
		var last24Rows int64
		if err := s.m.pg.QueryRow(`SELECT COUNT(*) FROM ` + t.Table + ` WHERE ` + t.TSCol + ` > now() - interval '24 hours'`).Scan(&last24Rows); err != nil {
			log.Printf("[storage] %s 24h 增量统计失败（表或时间列不存在）: %v", t.Key, err)
		}
		var last24Bytes int64
		if rows > 0 && last24Rows > 0 {
			last24Bytes = size * last24Rows / rows
		}
		items = append(items, map[string]any{
			"key": t.Key, "name": t.Name, "size_bytes": size, "rows": rows, "keep_days": keep,
			"last24h_rows": last24Rows, "last24h_bytes": last24Bytes,
		})
	}
	out["items"] = items
	// 磁盘：复用已有的 diskguard（diskguard.go 每轮检查会更新状态）。
	out["disk"] = s.diskGuardStatus()
	// 数据目录
	if du, err := dirSize(s.m.dir); err == nil {
		out["data_dir_bytes"] = du
	}
	writeJSON(w, 200, out)
}

// POST /api/storage/cleanup {kind, keep_days}
func (s *Server) storageCleanup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind     string `json:"kind"`
		KeepDays int    `json:"keep_days"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	var target *storageTable
	for i := range storageTables {
		if storageTables[i].Key == body.Kind {
			target = &storageTables[i]
		}
	}
	if target == nil {
		writeErr(w, 400, "未知类型: "+body.Kind)
		return
	}
	keep := body.KeepDays
	if keep < 0 {
		keep = 30
	}
	if keep == 0 {
		keep = 0 // 0 = 全清
	}
	// 2026-12-15：改分批提交后 21 万条流量清理要几分钟；给 10 分钟预算（ctx 取消时
	// 已提交的批次保留，返回 deleted 与错误）。
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	// 2026-12-15：Dir 型（流量）此前走 `DELETE FROM ` 空表名直接 SQL 报错——
	// 这里改走 traffic.PruneOlderThan。保留天数与存储管理「流量记录」同一份
	// （storage_keep_days_traffic）。
	if target.Dir != "" {
		tr := s.m.Traffic()
		if tr == nil {
			writeErr(w, 400, "流量记录：流量捕获未启用，无法清理")
			return
		}
		days := keep
		if days == 0 {
			days = 36500 // 0=全清：PruneOlderThan 只吃正数天数，100 年等效全删
		}
		n, err := tr.PruneOlderThanCtx(ctx, days, s.trafficKeepHosts())
		if err != nil {
			writeErr(w, 500, "清理流量失败: "+err.Error())
			return
		}
		s.appendRunLog("存储", "清理 "+target.Name+"："+strconv.FormatInt(n, 10)+" 条")
		writeJSON(w, 200, map[string]any{"ok": true, "deleted": n})
		return
	}

	// 2026-12-15：PG 侧同样改分批小事务删（每批 5000），避免一条大 DELETE 长事务。
	var deleted int64
	var derr error
	if keep == 0 {
		deleted, derr = s.deleteWherePG(ctx, target.Table, target.TSCol, time.Time{}, true, storageDeleteBatch)
	} else {
		deleted, derr = s.deleteWherePG(ctx, target.Table, target.TSCol, time.Now().AddDate(0, 0, -keep), false, storageDeleteBatch)
	}
	if derr != nil {
		writeErr(w, 500, derr.Error())
		return
	}
	// 大字段单独清空（保留行）：用于 LLM 录制只想留元数据、不留请求体时。
	if len(target.BlobCols) > 0 {
		for _, col := range target.BlobCols {
			_, _ = s.m.pg.ExecContext(ctx, `UPDATE `+target.Table+` SET `+col+`=NULL WHERE `+col+` IS NOT NULL`)
		}
	}
	s.appendRunLog("存储", "清理 "+target.Name+"："+strconv.FormatInt(deleted, 10)+" 行")
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": deleted})
}

// trafficKeepHosts 读 traffic_keep_hosts 白名单（逗号分隔）。
func (s *Server) trafficKeepHosts() map[string]bool {
	keep := map[string]bool{}
	raw, _, _ := s.m.pg.GetSetting(settingTrafficKeepHosts)
	for _, h := range strings.Split(raw, ",") {
		if h = strings.TrimSpace(h); h != "" {
			keep[h] = true
		}
	}
	return keep
}

// storageDeleteBatch 是 PG 分批删除每批行数。
const storageDeleteBatch = 5000

// deleteWherePG 分批删除（每批独立语句/事务，避免大 DELETE 长事务锁表）。
// all=true 删除全表（keep=0 全清）；否则按 tsCol < cutoff 删。
func (s *Server) deleteWherePG(ctx context.Context, table, tsCol string, cutoff time.Time, all bool, batch int) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var res sql.Result
		var err error
		if all {
			res, err = s.m.pg.ExecContext(ctx,
				`DELETE FROM `+table+` WHERE ctid IN (SELECT ctid FROM `+table+` LIMIT $1)`, batch)
		} else {
			res, err = s.m.pg.ExecContext(ctx,
				`DELETE FROM `+table+` WHERE ctid IN (SELECT ctid FROM `+table+` WHERE `+tsCol+` < $1 LIMIT $2)`, cutoff, batch)
		}
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < int64(batch) {
			break
		}
	}
	return total, nil
}

// storageKeepDays 读某类数据的保留天数（默认 30）。
func (s *Server) storageKeepDays(kind string) int {
	if v, ok, err := s.m.pg.GetSetting("storage_keep_days_" + kind); err == nil && ok {
		if n, e := strconv.Atoi(v); e == nil && n >= 0 {
			return n
		}
	}
	return 7
}

// dirSize 估算目录占用（只看文件，不递归符号链接）。
func dirSize(root string) (int64, error) {
	var total int64
	err := walkDir(root, func(path string, size int64) { total += size })
	return total, err
}

func walkDir(root string, add func(path string, size int64)) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := root + "/" + e.Name()
		if e.IsDir() {
			_ = walkDir(p, add)
			continue
		}
		if info, err := e.Info(); err == nil {
			add(p, info.Size())
		}
	}
	return nil
}

// 保证 JSON 可编码（map 里混类型时用）。
var _ = json.Marshal

// ---- 自动清理策略（2026-12-07 用户要求）----
//   storage_auto_cleanup_enabled   总开关（默认 true）
//   storage_cleanup_threshold_pct  磁盘水位阈值（默认 85%，超过即清理）
//   storage_keep_days_<kind>       各类型保留天数（默认 30）

const (
	settingStorageAutoCleanup = "storage_auto_cleanup_enabled"
	settingStorageCleanupPct  = "storage_cleanup_threshold_pct"
	defaultStorageKeepDays    = 30
	defaultStorageCleanupPct  = 85
)

// storageConfigGet / set —— 前端读写自动清理策略。
func (s *Server) storageConfigGet(w http.ResponseWriter, r *http.Request) {
	enabled := true
	if v, ok, err := s.m.pg.GetSetting(settingStorageAutoCleanup); err == nil && ok {
		enabled = v == "1" || v == "true"
	}
	pct := defaultStorageCleanupPct
	if v, ok, err := s.m.pg.GetSetting(settingStorageCleanupPct); err == nil && ok {
		if n, e := strconv.Atoi(v); e == nil && n >= 50 && n <= 99 {
			pct = n
		}
	}
	keep := map[string]int{}
	for _, t := range storageTables {
		keep[t.Key] = s.storageKeepDays(t.Key)
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled, "threshold_pct": pct, "keep_days": keep})
}

func (s *Server) storageConfigSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled      *bool          `json:"enabled"`
		ThresholdPct *int           `json:"threshold_pct"`
		KeepDays     map[string]int `json:"keep_days"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	if body.Enabled != nil {
		v := "0"
		if *body.Enabled {
			v = "1"
		}
		_ = s.m.pg.SetSetting(settingStorageAutoCleanup, v)
	}
	if body.ThresholdPct != nil {
		n := *body.ThresholdPct
		if n < 50 {
			n = 50
		}
		if n > 99 {
			n = 99
		}
		_ = s.m.pg.SetSetting(settingStorageCleanupPct, strconv.Itoa(n))
	}
	for k, d := range body.KeepDays {
		if d < 0 {
			d = 0
		}
		_ = s.m.pg.SetSetting("storage_keep_days_"+k, strconv.Itoa(d))
	}
	s.appendRunLog("存储", "自动清理策略已更新")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// autoCleanupIfNeeded 由 diskguard 的检查循环调用：磁盘水位达到阈值就按保留天数
// 自动清理最占空间的数据集（LLM 录制优先），把水位压回去。
func (s *Server) autoCleanupIfNeeded(ctx context.Context) {
	if v, ok, err := s.m.pg.GetSetting(settingStorageAutoCleanup); err == nil && ok {
		if v != "1" && !strings.EqualFold(v, "true") {
			return
		}
	}
	st := s.diskGuardStatus()
	if !st.Alarm && st.UsedPct < float64(s.storageCleanupPct()) {
		return
	}
	// 按占用从大到小清理，每类按自己的保留天数。
	type row struct {
		key  string
		size int64
	}
	var rows []row
	for _, t := range storageTables {
		var size int64
		if t.Dir != "" {
			size, _, _ = s.dirStats(t.Dir)
		} else {
			_ = s.m.pg.QueryRow(`SELECT COALESCE(pg_total_relation_size($1::regclass),0)`, t.Table).Scan(&size)
		}
		rows = append(rows, row{t.Key, size})
	}
	for i := 0; i < len(rows); i++ {
		for j := i + 1; j < len(rows); j++ {
			if rows[j].size > rows[i].size {
				rows[i], rows[j] = rows[j], rows[i]
			}
		}
	}
	for _, rw := range rows {
		keep := s.storageKeepDays(rw.key)
		var tbl *storageTable
		for i := range storageTables {
			if storageTables[i].Key == rw.key {
				tbl = &storageTables[i]
			}
		}
		if tbl == nil || keep <= 0 {
			continue
		}
		if tbl.Dir != "" {
			tr := s.m.Traffic()
			if tr == nil {
				continue
			}
			if n, err := tr.PruneOlderThanCtx(ctx, keep, s.trafficKeepHosts()); err == nil && n > 0 {
				s.appendRunLog("存储", "自动清理 "+tbl.Name+"："+strconv.FormatInt(n, 10)+" 条（水位触发）")
			}
			continue
		}
		if n, err := s.deleteWherePG(ctx, tbl.Table, tbl.TSCol, time.Now().AddDate(0, 0, -keep), false, storageDeleteBatch); err == nil && n > 0 {
			s.appendRunLog("存储", "自动清理 "+tbl.Name+"："+strconv.FormatInt(n, 10)+" 行（水位触发）")
		}
	}
}

// storageCleanupPct 读水位阈值（默认 85）。
func (s *Server) storageCleanupPct() int {
	if v, ok, err := s.m.pg.GetSetting(settingStorageCleanupPct); err == nil && ok {
		if n, e := strconv.Atoi(v); e == nil && n >= 50 && n <= 99 {
			return n
		}
	}
	return defaultStorageCleanupPct
}
