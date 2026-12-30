package db

// llm_partitions.go —— PostgreSQL llm_records 按自然日范围分区（2026-12-16）。
//
// 仅 llm_records 一张表分区，其它业务表保持普通表：
//   llm_records (PARTITION BY RANGE (ts))
//     ├── llm_records_YYYYMMDD  [本地自然日 00:00:00+08, 次日 00:00:00+08)
//     └── llm_records_default   兜底（ts NULL / 漏建日期）
//
// 存储管理的 LLM 到期清理 = DROP 过期日分区（立即释放磁盘、不走逐行 DELETE、
// 不需要 VACUUM），与流量 SQLite 按天分片删目录语义一致。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	llmRecordsTable        = "llm_records"
	llmPartitionPrefix     = "llm_records_"
	llmDefaultPartition    = "llm_records_default"
	llmPartitionNameLayout = "20060102"
	// DefaultLLMPartitionDaysAhead is how many future daily partitions to keep ready.
	DefaultLLMPartitionDaysAhead = 7
)

var llmDailyPartitionRe = regexp.MustCompile(`^llm_records_(\d{8})$`)

type llmSQLQ interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func quoteIdent(s string) string {
	out := make([]rune, 0, len(s)+2)
	out = append(out, '"')
	for _, r := range s {
		if r == '"' {
			out = append(out, '"')
		}
		out = append(out, r)
	}
	out = append(out, '"')
	return string(out)
}

// LLMPartitionSpec returns the child table name and explicit-offset timestamptz
// bounds for the local calendar day containing day.
func LLMPartitionSpec(day time.Time) (name, fromLit, toLit string) {
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.Local)
	end := start.AddDate(0, 0, 1)
	name = llmPartitionPrefix + start.Format(llmPartitionNameLayout)
	fromLit = start.Format("2006-01-02 15:04:05Z07:00")
	toLit = end.Format("2006-01-02 15:04:05Z07:00")
	return name, fromLit, toLit
}

func isLLMRecordsPartitionedQ(ctx context.Context, q llmSQLQ) (bool, error) {
	var relkind string
	err := q.QueryRowContext(ctx, `
SELECT c.relkind::text
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = current_schema() AND c.relname = $1`, llmRecordsTable).Scan(&relkind)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return relkind == "p", nil
}

// IsLLMRecordsPartitioned reports whether public.llm_records is a partitioned parent.
func (d *DB) IsLLMRecordsPartitioned(ctx context.Context) (bool, error) {
	return isLLMRecordsPartitionedQ(ctx, d)
}

func createLLMPartitionQ(ctx context.Context, q llmSQLQ, parent string, day time.Time) error {
	name, fromLit, toLit := LLMPartitionSpec(day)
	stmt := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s')`,
		quoteIdent(name), quoteIdent(parent), fromLit, toLit)
	if _, err := q.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("create partition %s [%s, %s): %w", name, fromLit, toLit, err)
	}
	return nil
}

func ensureLLMPartitionsTx(ctx context.Context, tx *sql.Tx, base time.Time, daysAhead int) error {
	partitioned, err := isLLMRecordsPartitionedQ(ctx, tx)
	if err != nil {
		return err
	}
	if !partitioned {
		// 旧版单表尚未迁移：不做 DDL，v0.4.32 行为保持可用。
		return nil
	}
	if base.IsZero() {
		base = time.Now()
	}
	if daysAhead < 0 {
		daysAhead = 0
	}
	// 检查 default 分区是否已挂接、以及里面是否有冲突行。正常情况 default 应
	// 始终为空；一旦历史异常（水位清理误删当天分区或旧版逻辑）让 default 里
	// 有了日期行，直接 CREATE 新的日分区会被 PostgreSQL 23514 拒绝，进而每次
	// 启动/每小时维护都失败。修复方式（2026-12-29）：事务内 detach default，
	// 按 default 中已有日期补齐日分区并迁移行走父表路由，最后清空 default 再
	// attach 回去；事务提交后原子生效，期间不暴露中间态。
	var defaultAttached bool
	if err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
  SELECT 1 FROM pg_inherits i
  JOIN pg_class p ON p.oid = i.inhparent
  JOIN pg_class c ON c.oid = i.inhrelid
  WHERE p.oid = to_regclass('llm_records') AND c.relname = $1
)`, llmDefaultPartition).Scan(&defaultAttached); err != nil {
		return err
	}
	if defaultAttached {
		var hasRows bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+quoteIdent(llmDefaultPartition)+` LIMIT 1)`).Scan(&hasRows); err != nil {
			return err
		}
		if hasRows {
			return repairDefaultLLMPartitionTx(ctx, tx, base, daysAhead)
		}
	}
	for i := 0; i <= daysAhead; i++ {
		if err := createLLMPartitionQ(ctx, tx, llmRecordsTable, base.AddDate(0, 0, i)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF %s DEFAULT`,
		quoteIdent(llmDefaultPartition), quoteIdent(llmRecordsTable)))
	if err != nil {
		return fmt.Errorf("create llm_records default partition: %w", err)
	}
	return nil
}

// repairDefaultLLMPartitionTx 自愈 default 分区含日期行的坏状态。
// 1) detach default（此时父表暂时没有兜底分区，事务未提交外部不可见）；
// 2) 建 today..today+daysAhead，以及 default 里已有日期/既有日分区对应的日分区；
// 3) 把 default 中落在这些日期的行按日 INSERT 回父表（自动路由进对应日分区），
//    再从 default 删除；
// 4) default 清空后 TRUNCATE 回收空间，再 ATTACH 回父表。
func repairDefaultLLMPartitionTx(ctx context.Context, tx *sql.Tx, base time.Time, daysAhead int) error {
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s DETACH PARTITION %s`,
		quoteIdent(llmRecordsTable), quoteIdent(llmDefaultPartition))); err != nil {
		return fmt.Errorf("detach llm_records_default: %w", err)
	}
	days := map[string]time.Time{}
	addDay := func(t time.Time) {
		start := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
		days[start.Format(llmPartitionNameLayout)] = start
	}
	for i := 0; i <= daysAhead; i++ {
		addDay(base.AddDate(0, 0, i))
	}
	// 既有日分区日期也纳入搬迁（避免 default 里残留与既有分区冲突的旧日期行）。
	rows, err := tx.QueryContext(ctx, `
SELECT c.relname FROM pg_inherits i
JOIN pg_class p ON p.oid = i.inhparent
JOIN pg_class c ON c.oid = i.inhrelid
WHERE p.oid = to_regclass('llm_records')`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		if m := llmDailyPartitionRe.FindStringSubmatch(name); len(m) == 2 {
			if t, perr := time.ParseInLocation(llmPartitionNameLayout, m[1], time.Local); perr == nil {
				addDay(t)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// default 里日期跨度通常很小（生产是 1~2 天）；跨度不大时把所有出现日期都迁移，
	// 保证 default 彻底清空；异常跨度很大时只迁移今天起/既有分区日期，其余保留。
	var minTS, maxTS sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT MIN(ts), MAX(ts) FROM `+quoteIdent(llmDefaultPartition)).Scan(&minTS, &maxTS); err != nil {
		return err
	}
	spanSmall := false
	var rangeStart, rangeEndEx time.Time
	if minTS.Valid && maxTS.Valid {
		start := time.Date(minTS.Time.Year(), minTS.Time.Month(), minTS.Time.Day(), 0, 0, 0, 0, time.Local)
		end := time.Date(maxTS.Time.Year(), maxTS.Time.Month(), maxTS.Time.Day(), 0, 0, 0, 0, time.Local)
		if end.Sub(start) <= 400*24*time.Hour {
			spanSmall = true
			rangeStart = start
			rangeEndEx = end.AddDate(0, 0, 1)
			for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
				addDay(d)
			}
		}
	}
	keys := make([]string, 0, len(days))
	for k := range days {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	selectCols := strings.Trim(llmRecordsCopyCols, "()")
	// 先把所有该有的日分区建好（CREATE IF NOT EXISTS，已存在的跳过）。
	for _, k := range keys {
		if err := createLLMPartitionQ(ctx, tx, llmRecordsTable, days[k]); err != nil {
			return err
		}
	}
	// 快速路径（生产 12-29 的 20GB default 就是这种）：default 中所有行都有 ts，
	// 且日期跨度在已建分区覆盖范围内。用一条 INSERT ... SELECT 走父表按日路由，
	// 随后直接 DROP 旧 default 并重建空 default：只扫一遍 20GB、不做逐日 DELETE，
	// 避免几十 GB 的 WAL 与长时间删行；旧 default 文件随事务提交回收。
	if spanSmall {
		var nullRows int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM `+quoteIdent(llmDefaultPartition)+` WHERE ts IS NULL`).Scan(&nullRows); err != nil {
			return err
		}
		if nullRows == 0 {
			// 拷贝阶段可放宽本地提交等待，降低大事务延迟（仅本事务生效）。
			_, _ = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`)
			insertSQL := fmt.Sprintf(`INSERT INTO %s %s SELECT %s FROM %s WHERE ts >= $1 AND ts < $2`,
				quoteIdent(llmRecordsTable), llmRecordsCopyCols, selectCols, quoteIdent(llmDefaultPartition))
			if _, err := tx.ExecContext(ctx, insertSQL, rangeStart, rangeEndEx); err != nil {
				return fmt.Errorf("move default rows [%s, %s): %w", rangeStart.Format("2006-01-02"), rangeEndEx.Format("2006-01-02"), err)
			}
			if _, err := tx.ExecContext(ctx, `DROP TABLE `+quoteIdent(llmDefaultPartition)); err != nil {
				return fmt.Errorf("drop old llm_records_default: %w", err)
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`CREATE TABLE %s PARTITION OF %s DEFAULT`,
				quoteIdent(llmDefaultPartition), quoteIdent(llmRecordsTable))); err != nil {
				return fmt.Errorf("recreate llm_records_default: %w", err)
			}
			return nil
		}
	}
	// 兜底路径：跨度异常大或含 ts NULL 行，逐日搬走已覆盖日期的行后 attach 回原 default。
	for _, k := range keys {
		day := days[k]
		from := day
		to := day.AddDate(0, 0, 1)
		insertSQL := fmt.Sprintf(`INSERT INTO %s %s SELECT %s FROM %s WHERE ts >= $1 AND ts < $2`,
			quoteIdent(llmRecordsTable), llmRecordsCopyCols, selectCols, quoteIdent(llmDefaultPartition))
		var n int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM `+quoteIdent(llmDefaultPartition)+` WHERE ts >= $1 AND ts < $2`,
			from, to).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, insertSQL, from, to); err != nil {
			return fmt.Errorf("move default rows for %s: %w", k, err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM `+quoteIdent(llmDefaultPartition)+` WHERE ts >= $1 AND ts < $2`,
			from, to); err != nil {
			return fmt.Errorf("delete moved default rows for %s: %w", k, err)
		}
	}
	var remaining int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(llmDefaultPartition)).Scan(&remaining); err != nil {
		return err
	}
	if remaining == 0 {
		// 清空 default 并回收膨胀空间，否则 attach 回去后它仍占着磁盘。
		if _, err := tx.ExecContext(ctx, `TRUNCATE TABLE `+quoteIdent(llmDefaultPartition)); err != nil {
			return fmt.Errorf("truncate llm_records_default: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s ATTACH PARTITION %s DEFAULT`,
		quoteIdent(llmRecordsTable), quoteIdent(llmDefaultPartition))); err != nil {
		return fmt.Errorf("attach llm_records_default: %w", err)
	}
	return nil
}

// EnsureLLMPartitions creates today..today+daysAhead day partitions and the
// default partition when llm_records is partitioned. It is a no-op for a legacy
// non-partitioned table.
func (d *DB) EnsureLLMPartitions(ctx context.Context, base time.Time, daysAhead int) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if err := ensureLLMPartitionsTx(ctx, tx, base, daysAhead); err != nil {
		return err
	}
	return tx.Commit()
}

// DropLLMPartitionsOlderThan drops day partitions whose local date key is
// <= cutoffDay's date (same natural-day rule as traffic shards: keep=7 on
// 2026-12-16 drops keys <= 20261209). It returns the number of rows that went
// away with the dropped partitions and the dropped partition names.
func (d *DB) DropLLMPartitionsOlderThan(ctx context.Context, cutoffDay time.Time) (int64, []string, error) {
	partitioned, err := d.IsLLMRecordsPartitioned(ctx)
	if err != nil {
		return 0, nil, err
	}
	if !partitioned {
		return 0, nil, fmt.Errorf("llm_records 不是分区表")
	}
	cutoff := time.Date(cutoffDay.Year(), cutoffDay.Month(), cutoffDay.Day(), 0, 0, 0, 0, time.Local)
	cutoffKey := cutoff.Format(llmPartitionNameLayout)

	rows, err := d.QueryContext(ctx, `
SELECT c.relname
FROM pg_inherits i
JOIN pg_class p ON p.oid = i.inhparent
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE p.oid = to_regclass('llm_records') AND n.nspname = current_schema()`)
	if err != nil {
		return 0, nil, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return 0, nil, err
		}
		if llmDailyPartitionRe.MatchString(name) {
			names = append(names, name)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, nil, err
	}
	rows.Close()
	sort.Strings(names)

	var deleted int64
	var dropped []string
	for _, name := range names {
		m := llmDailyPartitionRe.FindStringSubmatch(name)
		if len(m) != 2 || m[1] > cutoffKey {
			continue
		}
		var n int64
		if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(name)).Scan(&n); err != nil {
			return deleted, dropped, fmt.Errorf("count partition %s: %w", name, err)
		}
		if _, err := d.ExecContext(ctx, `DROP TABLE IF EXISTS `+quoteIdent(name)); err != nil {
			return deleted, dropped, fmt.Errorf("drop partition %s: %w", name, err)
		}
		deleted += n
		dropped = append(dropped, name)
	}

	// default 分区正常情况下为空；若历史/异常写入落进了 default，也按日期清掉。
	var defOID sql.NullString
	if err := d.QueryRowContext(ctx, `SELECT to_regclass('llm_records_default')::text`).Scan(&defOID); err == nil && defOID.Valid {
		res, derr := d.ExecContext(ctx, `DELETE FROM llm_records_default WHERE ts < $1`, cutoff)
		if derr != nil {
			return deleted, dropped, fmt.Errorf("clean llm_records_default: %w", derr)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			deleted += n
		}
	}
	return deleted, dropped, nil
}

// ClearLLMRecordsPartitioned truncates the partitioned parent (all partitions)
// for the storage "keep_days=0 全清" action; TRUNCATE is metadata/file truncation,
// no row-by-row DELETE.
func (d *DB) ClearLLMRecordsPartitioned(ctx context.Context) (int64, error) {
	partitioned, err := d.IsLLMRecordsPartitioned(ctx)
	if err != nil {
		return 0, err
	}
	if !partitioned {
		return 0, fmt.Errorf("llm_records 不是分区表")
	}
	var n int64
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM llm_records`).Scan(&n); err != nil {
		return 0, err
	}
	if _, err := d.ExecContext(ctx, `TRUNCATE TABLE llm_records`); err != nil {
		return 0, err
	}
	return n, nil
}

// LLMPartitionStat describes one daily llm_records partition for size-based
// water-level cleanup.
type LLMPartitionStat struct {
	Name      string
	DayKey    string
	SizeBytes int64
	Rows      int64
}

// LLMPartitionStats lists daily llm_records partitions ordered oldest -> newest
// with pg_total_relation_size (heap + TOAST + indexes). Default partition is
// excluded: it normally stays empty and cannot be dropped safely.
func (d *DB) LLMPartitionStats(ctx context.Context) ([]LLMPartitionStat, error) {
	partitioned, err := d.IsLLMRecordsPartitioned(ctx)
	if err != nil {
		return nil, err
	}
	if !partitioned {
		return nil, fmt.Errorf("llm_records 不是分区表")
	}
	rows, err := d.QueryContext(ctx, `
SELECT c.relname, pg_total_relation_size(c.oid)::bigint
FROM pg_inherits i
JOIN pg_class p ON p.oid = i.inhparent
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE p.oid = to_regclass('llm_records') AND n.nspname = current_schema()
ORDER BY c.relname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMPartitionStat
	for rows.Next() {
		var name string
		var size int64
		if err := rows.Scan(&name, &size); err != nil {
			return nil, err
		}
		m := llmDailyPartitionRe.FindStringSubmatch(name)
		if len(m) != 2 {
			continue
		}
		var cnt int64
		_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(name)).Scan(&cnt)
		out = append(out, LLMPartitionStat{Name: name, DayKey: m[1], SizeBytes: size, Rows: cnt})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// DropLLMPartitionNames drops the named daily partitions (validated against the
// llm_records_YYYYMMDD pattern) and returns dropped rows and names.
func (d *DB) DropLLMPartitionNames(ctx context.Context, names []string) (int64, []string, error) {
	var rows int64
	var dropped []string
	for _, name := range names {
		if !llmDailyPartitionRe.MatchString(name) {
			return rows, dropped, fmt.Errorf("非法分区名: %s", name)
		}
		var n int64
		_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(name)).Scan(&n)
		if _, err := d.ExecContext(ctx, `DROP TABLE IF EXISTS `+quoteIdent(name)); err != nil {
			return rows, dropped, fmt.Errorf("drop partition %s: %w", name, err)
		}
		rows += n
		dropped = append(dropped, name)
	}
	return rows, dropped, nil
}
