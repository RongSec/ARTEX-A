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
	"sync"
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
	// 流量不是 PG 表：落盘在 data/traffic。2026-12-16 起按天分片：
	// data/traffic/_shards/YYYYMMDD/index.sqlite + _blobs（每片自带索引与正文）。
	// 2026-12-10 修：以前写 Table:"traffic" 指向一张不存在的表，界面永远 0。
	{Key: "traffic", Name: "流量记录", Dir: "traffic"},
}

// dirStats 统计 data/<dir> 的磁盘占用与索引行数。
// 流量目录结构（按天分片后）：_shards/YYYYMMDD/index.sqlite + _shards/YYYYMMDD/_blobs + _ca。
// 大小走文件系统遍历；行数走 Traffic.Stats() 跨片合计（不再直接打开某个 sqlite 文件）。
func (s *Server) dirStats(dir string) (size, rows, last24 int64) {
	base := filepath.Join(s.m.dir, dir)
	_ = filepath.Walk(base, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	if dir == "traffic" {
		if tr := s.m.Traffic(); tr != nil {
			if st, err := tr.Stats(); err == nil {
				rows, last24 = st.Rows, st.Last24Rows
			}
		}
	}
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
		// 2026-12-16：llm_records 分区后父表本身不存数据，pg_total_relation_size
		// 只算父表会得到 0；分区表改为汇总所有子分区的 heap/TOAST/索引大小。
		_ = s.m.pg.QueryRow(`SELECT COALESCE(
			(SELECT SUM(pg_total_relation_size(c.oid))::bigint
			 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
			 WHERE i.inhparent = $1::regclass),
			pg_total_relation_size($1::regclass), 0)`, t.Table).Scan(&size)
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

	// 2026-12-16：流量按天分片后，到期清理 = 整片删除过期的日分片目录（磁盘级
	// 删除，不走 SQL 逐行删）。保留天数与存储管理「流量记录」同一份
	// （storage_keep_days_traffic）；0=全清（删除全部分片目录）。
	if target.Dir != "" {
		tr := s.m.Traffic()
		if tr == nil {
			writeErr(w, 400, "流量记录：流量捕获未启用，无法清理")
			return
		}
		days := keep
		var n int64
		var err error
		if days == 0 {
			n, err = tr.DeleteAllShardsCtx(ctx)
		} else {
			n, err = tr.PruneOlderThanCtx(ctx, days, s.trafficKeepHosts())
		}
		if err != nil {
			writeErr(w, 500, "清理流量失败: "+err.Error())
			return
		}
		s.appendRunLog("存储", "清理 "+target.Name+"："+strconv.FormatInt(n, 10)+" 条（整片删除过期日分片）")
		writeJSON(w, 200, map[string]any{"ok": true, "deleted": n})
		return
	}

	deleted, detail, derr := s.cleanupPGDataset(ctx, *target, keep)
	if derr != nil {
		writeErr(w, 500, derr.Error())
		return
	}
	// 2026-12-15 移除：原来这里会无条件把整张表的 raw_request/raw_response 等
	// 大字段全部置 NULL（不只是过期行）——「清理过期」会把未过期录制也洗掉。
	// 清理只删过期行，不动其它行的大字段。
	msg := "清理 " + target.Name + "：" + strconv.FormatInt(deleted, 10) + " 行"
	if detail != "" {
		msg += "（" + detail + "）"
	}
	s.appendRunLog("存储", msg)
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": deleted, "detail": detail})
}

// cleanupPGDataset 清理一个 PG 数据集；LLM 录制在分区模式下走 DROP 过期日分区
// （keep=0 走 TRUNCATE 清空），其它表及未迁移的旧版 llm_records 仍走原分批 DELETE。
func (s *Server) cleanupPGDataset(ctx context.Context, tbl storageTable, keep int) (int64, string, error) {
	if tbl.Key == "llm" {
		if partitioned, err := s.m.pg.IsLLMRecordsPartitioned(ctx); err == nil && partitioned {
			if keep == 0 {
				n, err := s.m.pg.ClearLLMRecordsPartitioned(ctx)
				if err != nil {
					return 0, "", err
				}
				return n, "分区表 TRUNCATE 清空", nil
			}
			cutoffDay := time.Now().AddDate(0, 0, -keep)
			n, dropped, err := s.m.pg.DropLLMPartitionsOlderThan(ctx, cutoffDay)
			if err != nil {
				return n, "", err
			}
			if len(dropped) == 0 {
				return n, "", nil
			}
			return n, "DROP 过期分区 " + strconv.Itoa(len(dropped)) + " 个: " + strings.Join(dropped, ","), nil
		}
	}
	if keep == 0 {
		n, err := s.deleteWherePG(ctx, tbl.Table, tbl.TSCol, time.Time{}, true, storageDeleteBatch)
		return n, "", err
	}
	n, err := s.deleteWherePG(ctx, tbl.Table, tbl.TSCol, time.Now().AddDate(0, 0, -keep), false, storageDeleteBatch)
	return n, "", err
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
	// 2026-12-16 用户要求：新增「按保留天数每日自动清理」开关（与水位/阈值开关独立）。
	// 默认关（false）；打开后每天按各数据集 keep_days 清一次（流量记录=整片删过期分片）。
	settingStorageAutoCleanupDays = "storage_auto_cleanup_days_enabled"
	// 上次按天自动清理的日期（YYYY-MM-DD），保证一天只跑一次。
	settingStorageDaysLastRun = "storage_days_cleanup_last_run"
	// 2026-12-16 用户口径：原来的「阈值 %」不是触发条件（diskguard 只有可用空间 < minFree
	// 才进入清理分支），前端改为直接暴露 disk_guard_min_free_gb（Alarm 阈值，默认 12G）。
	settingDiskGuardMinFreeGB = "disk_guard_min_free_gb"
	defaultStorageKeepDays    = 30
	defaultDiskGuardMinFreeGB = diskGuardMinFreeDef
)

// storageConfigGet / set —— 前端读写自动清理策略。
// 两个独立开关：enabled=可用空间低于阈值时自动清理；days_auto_enabled=按保留天数每日自动清理。
func (s *Server) storageConfigGet(w http.ResponseWriter, r *http.Request) {
	enabled := true
	if v, ok, err := s.m.pg.GetSetting(settingStorageAutoCleanup); err == nil && ok {
		enabled = v == "1" || v == "true"
	}
	daysAuto := s.settingBool(settingStorageAutoCleanupDays, false)
	minFree := s.settingFloat(settingDiskGuardMinFreeGB, defaultDiskGuardMinFreeGB)
	keep := map[string]int{}
	for _, t := range storageTables {
		keep[t.Key] = s.storageKeepDays(t.Key)
	}
	writeJSON(w, 200, map[string]any{
		"enabled": enabled, "days_auto_enabled": daysAuto,
		"min_free_gb": minFree, "keep_days": keep,
	})
}

func (s *Server) storageConfigSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled         *bool          `json:"enabled"`
		DaysAutoEnabled *bool          `json:"days_auto_enabled"`
		MinFreeGB       *float64       `json:"min_free_gb"`
		KeepDays        map[string]int `json:"keep_days"`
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
	turnOnDays := false
	if body.DaysAutoEnabled != nil {
		v := "0"
		if *body.DaysAutoEnabled {
			v = "1"
			turnOnDays = true
		}
		_ = s.m.pg.SetSetting(settingStorageAutoCleanupDays, v)
	}
	if body.MinFreeGB != nil {
		v := *body.MinFreeGB
		if v < 1 {
			v = 1
		}
		if v > 500 {
			v = 500
		}
		_ = s.m.pg.SetSetting(settingDiskGuardMinFreeGB, strconv.FormatFloat(v, 'f', -1, 64))
	}
	for k, d := range body.KeepDays {
		if d < 0 {
			d = 0
		}
		_ = s.m.pg.SetSetting("storage_keep_days_"+k, strconv.Itoa(d))
	}
	s.appendRunLog("存储", "自动清理策略已更新")
	// 打开「按天自动清理」时立即跑一次（当天没跑过的话），之后由每日定时器接管。
	if turnOnDays {
		go s.storageDaysCleanupOnce(context.Background())
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// autoCleanupIfNeeded 由 diskguard 的检查循环调用：磁盘水位达到阈值就按保留天数
// 自动清理最占空间的数据集（LLM 录制优先），把水位压回去。受 enabled 开关控制。
func (s *Server) autoCleanupIfNeeded(ctx context.Context) {
	if v, ok, err := s.m.pg.GetSetting(settingStorageAutoCleanup); err == nil && ok {
		if v != "1" && !strings.EqualFold(v, "true") {
			return
		}
	}
	st := s.diskGuardStatus()
	// 2026-12-16：唯一的触发条件是 diskguard 的 Alarm（可用空间 < disk_guard_min_free_gb）。
	// 原来还有「或 used_pct ≥ storage_cleanup_threshold_pct」——已随阈值设置一起去掉。
	if !st.Alarm {
		return
	}
	s.cleanupByKeepDays(ctx, "水位触发")
}

// cleanupByKeepDays 按各数据集自己的保留天数（keep_days）清一遍全部数据集。
// 触发方式只影响运行日志措辞：trigger =「水位触发」/「按天定时」。
// 流量记录走 PruneOlderThanCtx → 整片删除过期的日分片目录（磁盘级删除）。
func (s *Server) cleanupByKeepDays(ctx context.Context, trigger string) {
	for _, tbl := range storageTables {
		keep := s.storageKeepDays(tbl.Key)
		if keep <= 0 {
			continue
		}
		if tbl.Dir != "" {
			tr := s.m.Traffic()
			if tr == nil {
				continue
			}
			n, err := tr.PruneOlderThanCtx(ctx, keep, s.trafficKeepHosts())
			if err != nil {
				log.Printf("[storage] 自动清理 %s 失败: %v", tbl.Key, err)
				continue
			}
			if n > 0 {
				s.appendRunLog("存储", "自动清理 "+tbl.Name+"："+strconv.FormatInt(n, 10)+" 条（"+trigger+"，整片删除过期分片）")
			}
			continue
		}
		n, detail, err := s.cleanupPGDataset(ctx, tbl, keep)
		if err != nil {
			log.Printf("[storage] 自动清理 %s 失败: %v", tbl.Key, err)
			continue
		}
		if n > 0 || detail != "" {
			msg := "自动清理 " + tbl.Name + "：" + strconv.FormatInt(n, 10) + " 行（" + trigger + "）"
			if detail != "" {
				msg = "自动清理 " + tbl.Name + "：" + detail + "（" + trigger + "）"
			}
			s.appendRunLog("存储", msg)
		}
	}
}

const (
	storageDaysCleanupInterval = 30 * time.Minute
	storageDaysCleanupBootWait = 2 * time.Minute
)

// startStorageDaysCleanup 拉起「按保留天数每日自动清理」的定时器：服务启动 2 分钟
// 后先检查一次，之后每 30 分钟检查一次；开关打开且今天还没跑过就跑一遍
// cleanupByKeepDays（日期记在 settings.storage_days_cleanup_last_run）。
func (s *Server) startStorageDaysCleanup(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(storageDaysCleanupBootWait):
		}
		s.storageDaysCleanupOnce(ctx)
		t := time.NewTicker(storageDaysCleanupInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.storageDaysCleanupOnce(ctx)
			}
		}
	}()
}

// storageDaysCleanupMu serializes storageDaysCleanupOnce between the background
// ticker and the immediate run kicked off when the switch is turned on, so the
// same day's cleanup can never start twice.
var storageDaysCleanupMu sync.Mutex

// storageDaysCleanupOnce 是「按天自动清理」的一次检查：开关关闭直接返回；当天
// 已经跑过也返回；否则记下今天日期并执行 cleanupByKeepDays。
func (s *Server) storageDaysCleanupOnce(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	storageDaysCleanupMu.Lock()
	defer storageDaysCleanupMu.Unlock()
	if !s.settingBool(settingStorageAutoCleanupDays, false) {
		return
	}
	today := time.Now().Format("2006-01-02")
	if v, ok, err := s.m.pg.GetSetting(settingStorageDaysLastRun); err == nil && ok && v == today {
		return
	}
	_ = s.m.pg.SetSetting(settingStorageDaysLastRun, today)
	log.Printf("[storage] 按天自动清理开始（各数据集按 storage_keep_days_* 保留天数）")
	s.cleanupByKeepDays(ctx, "按天定时")
}
