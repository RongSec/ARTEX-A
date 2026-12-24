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
