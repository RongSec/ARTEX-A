package db

// llm_partition_migrate.go —— 一次性把旧版普通表 llm_records 迁移为按自然日
// 范围分区的父表。按用户口径只保留最新 KeepRatio（默认 0.30）的行，更旧的
// 行留在旧表里随旧表 DROP 一起丢弃（不是逐行 DELETE，不需要 VACUUM）。
//
// 整个过程在一个事务内完成并持有 llm_records 的 ACCESS EXCLUSIVE 锁：
//   - 旧表、新表、索引在同一事务里切换，失败自动回滚；
//   - 成功提交后旧表文件随 DROP 释放；
//   - 不改变数据内容（只保留最新 N 行），保留序列值（setval到保留行 max(id)）。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"time"
)

const llmPartitionMigrateLockKey int64 = 7337741003

// LLMPartitionMigrateOptions controls MigrateLLMRecordsToPartitions.
// KeepRatio is used when KeepRows == 0 (ceil(total * KeepRatio)); KeepRows > 0
// is an exact override (mainly for lab tests).
type LLMPartitionMigrateOptions struct {
	KeepRatio float64
	KeepRows  int64
	DaysAhead int
	Logf      func(format string, args ...any)
}

// LLMPartitionMigrateResult summarizes what the migration kept and dropped.
type LLMPartitionMigrateResult struct {
	TotalRows   int64
	KeptRows    int64
	DeletedRows int64
	MinTS       time.Time
	MaxTS       time.Time
	Partitions  []string
	Duration    time.Duration
}

var expectedLLMRecordColumns = []string{
	"id", "ts", "model", "profile_name", "session_id", "task_id", "worker",
	"latency_ms", "input_tokens", "output_tokens", "cache_read", "cache_write",
	"status", "error", "request_body", "response_body", "raw_request", "raw_response",
}

const llmRecordsNewParentDDL = `
CREATE TABLE llm_records_new (
    id            BIGINT NOT NULL DEFAULT nextval('llm_records_id_seq'::regclass),
    ts            TIMESTAMPTZ NOT NULL DEFAULT now(),
    model         TEXT,
    profile_name  TEXT,
    session_id    TEXT,
    task_id       TEXT,
    worker        TEXT,
    latency_ms    INTEGER,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    cache_read    INTEGER,
    cache_write   INTEGER,
    status        TEXT,
    error         TEXT,
    request_body  TEXT,
    response_body TEXT,
    raw_request   TEXT,
    raw_response  TEXT
) PARTITION BY RANGE (ts)`

const llmRecordsCopyCols = `(id, ts, model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)`

// MigrateLLMRecordsToPartitions performs the one-shot legacy -> partitioned
// conversion. Callers must stop the application first (the tool additionally
// takes ACCESS EXCLUSIVE, failing fast if writes are still active).
func MigrateLLMRecordsToPartitions(ctx context.Context, d *DB, opt LLMPartitionMigrateOptions) (LLMPartitionMigrateResult, error) {
	started := time.Now()
	logf := opt.Logf
	if logf == nil {
		logf = log.Printf
	}
	var res LLMPartitionMigrateResult

	ratio := opt.KeepRatio
	if opt.KeepRows <= 0 && (ratio <= 0 || ratio >= 1) {
		return res, fmt.Errorf("keep-ratio 必须在 (0,1) 内，或显式传 keep-rows")
	}

	conn, err := d.DB.Conn(ctx)
	if err != nil {
		return res, fmt.Errorf("acquire migration conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, llmPartitionMigrateLockKey); err != nil {
		return res, fmt.Errorf("migration advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, llmPartitionMigrateLockKey)
	}()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '15s'`); err != nil {
		return res, err
	}
	if _, err := tx.ExecContext(ctx, `LOCK TABLE llm_records IN ACCESS EXCLUSIVE MODE`); err != nil {
		return res, fmt.Errorf("无法锁定 llm_records（请确认应用已停止写入）: %w", err)
	}

	// 1. 前置校验：旧表必须是普通表，列集合与当前版本一致。
	var relkind string
	err = tx.QueryRowContext(ctx, `
SELECT c.relkind::text
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = current_schema() AND c.relname = 'llm_records'`).Scan(&relkind)
	if errors.Is(err, sql.ErrNoRows) {
		return res, fmt.Errorf("llm_records 表不存在")
	}
	if err != nil {
		return res, err
	}
	if relkind == "p" {
		return res, fmt.Errorf("llm_records 已经是分区表，无需迁移")
	}
	if relkind != "r" {
		return res, fmt.Errorf("llm_records 不是普通表（relkind=%s）", relkind)
	}

	colsRows, err := tx.QueryContext(ctx, `
SELECT column_name
FROM information_schema.columns
WHERE table_schema = current_schema() AND table_name = 'llm_records'
ORDER BY ordinal_position`)
	if err != nil {
		return res, err
	}
	var actualCols []string
	for colsRows.Next() {
		var c string
		if err := colsRows.Scan(&c); err != nil {
			colsRows.Close()
			return res, err
		}
		actualCols = append(actualCols, c)
	}
	if err := colsRows.Err(); err != nil {
		colsRows.Close()
		return res, err
	}
	colsRows.Close()
	actualSet := make(map[string]bool, len(actualCols))
	for _, c := range actualCols {
		actualSet[c] = true
	}
	var missing, extra []string
	for _, c := range expectedLLMRecordColumns {
		if !actualSet[c] {
			missing = append(missing, c)
		}
	}
	wantSet := make(map[string]bool, len(expectedLLMRecordColumns))
	for _, c := range expectedLLMRecordColumns {
		wantSet[c] = true
	}
	for _, c := range actualCols {
		if !wantSet[c] {
			extra = append(extra, c)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		return res, fmt.Errorf("llm_records 列与预期不一致（missing=%v extra=%v），拒绝静默丢列", missing, extra)
	}

	var hasSeq sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('llm_records_id_seq')::text`).Scan(&hasSeq); err != nil {
		return res, err
	}
	if !hasSeq.Valid {
		return res, fmt.Errorf("未找到 llm_records_id_seq")
	}

	// 2. 计算保留窗口。
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), MIN(ts), MAX(ts) FROM llm_records`).
		Scan(&res.TotalRows, &sqlNullTime{&res.MinTS}, &sqlNullTime{&res.MaxTS}); err != nil {
		return res, fmt.Errorf("stat old table: %w", err)
	}
	keepCount := opt.KeepRows
	if keepCount <= 0 {
		keepCount = llmKeepCount(res.TotalRows, opt.KeepRatio)
	}
	if keepCount > res.TotalRows {
		return res, fmt.Errorf("keep-rows=%d 超过总行数 %d", keepCount, res.TotalRows)
	}
	res.KeptRows = keepCount
	res.DeletedRows = res.TotalRows - keepCount

	// 保留集的基本统计与自然日分布（在 Go 里按 time.Local 归日，与分区边界一致）。
	var keptCountCheck int64
	var keptMaxID int64
	var keptMinNull, keptMaxNull sql.NullTime
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(MAX(id), 0), MIN(ts), MAX(ts)
FROM (SELECT id, ts FROM llm_records ORDER BY ts DESC NULLS LAST, id DESC LIMIT $1) s`, keepCount).
		Scan(&keptCountCheck, &keptMaxID, &keptMinNull, &keptMaxNull); err != nil {
		return res, fmt.Errorf("stat kept window: %w", err)
	}
	if keptCountCheck != keepCount {
		return res, fmt.Errorf("保留窗口行数不一致: got %d want %d", keptCountCheck, keepCount)
	}

	dayMap := map[string]time.Time{}
	rows, err := tx.QueryContext(ctx, `
SELECT ts FROM (SELECT ts FROM llm_records ORDER BY ts DESC NULLS LAST, id DESC LIMIT $1) s`, keepCount)
	if err != nil {
		return res, err
	}
	var nullTS int64
	for rows.Next() {
		var ts sql.NullTime
		if err := rows.Scan(&ts); err != nil {
			rows.Close()
			return res, err
		}
		if !ts.Valid {
			nullTS++
			continue
		}
		lt := ts.Time.In(time.Local)
		day := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, time.Local)
		dayMap[day.Format(llmPartitionNameLayout)] = day
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return res, err
	}
	rows.Close()
	if nullTS > 0 {
		return res, fmt.Errorf("保留窗口内有 %d 行 ts 为 NULL，无法归入自然日分区，请先处理", nullTS)
	}

	nowLocal := time.Now()
	today := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 0, time.Local)
	daysAhead := opt.DaysAhead
	if daysAhead < 0 {
		daysAhead = 0
	}
	for i := 0; i <= daysAhead; i++ {
		day := today.AddDate(0, 0, i)
		dayMap[day.Format(llmPartitionNameLayout)] = day
	}

	// 3. 目标对象不能已存在（失败重试前需要人工确认清理残留，避免误覆盖）。
	checkNames := []string{"llm_records_new", llmDefaultPartition}
	dayKeys := make([]string, 0, len(dayMap))
	for k := range dayMap {
		dayKeys = append(dayKeys, k)
	}
	sort.Strings(dayKeys)
	for _, k := range dayKeys {
		checkNames = append(checkNames, llmPartitionPrefix+k)
	}
	for _, name := range checkNames {
		var got sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, name).Scan(&got); err != nil {
			return res, err
		}
		if got.Valid {
			return res, fmt.Errorf("目标对象已存在: %s（请确认是否为上次失败残留）", name)
		}
	}

	// 4. 创建新父表 + 日分区 + default + 拷贝数据。
	// 先解除旧序列的 OWNED BY，防止后面 DROP 旧表把序列一并删掉。
	if _, err := tx.ExecContext(ctx, `ALTER SEQUENCE llm_records_id_seq OWNED BY NONE`); err != nil {
		return res, fmt.Errorf("detach sequence ownership: %w", err)
	}
	if _, err := tx.ExecContext(ctx, llmRecordsNewParentDDL); err != nil {
		return res, fmt.Errorf("create llm_records_new: %w", err)
	}
	logf("[migrate] old rows=%d, keeping newest %d (%.1f%%), dropping %d",
		res.TotalRows, res.KeptRows, float64(res.KeptRows)*100/float64(maxInt64(res.TotalRows, 1)), res.DeletedRows)
	logf("[migrate] kept ts range: %v .. %v; partitions for %d local days",
		timePtrString(keptMinNull), timePtrString(keptMaxNull), len(dayKeys))

	for _, k := range dayKeys {
		day := dayMap[k]
		if err := createLLMPartitionQ(ctx, tx, "llm_records_new", day); err != nil {
			return res, err
		}
		res.Partitions = append(res.Partitions, llmPartitionPrefix+k)
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`CREATE TABLE %s PARTITION OF llm_records_new DEFAULT`,
		quoteIdent(llmDefaultPartition))); err != nil {
		return res, fmt.Errorf("create default partition: %w", err)
	}

	copyStart := time.Now()
	logf("[migrate] copying %d rows into llm_records_new ...", keepCount)
	copySQL := fmt.Sprintf(`INSERT INTO llm_records_new %s
SELECT %s FROM (
    SELECT %s FROM llm_records ORDER BY ts DESC NULLS LAST, id DESC LIMIT $1
) keep`,
		llmRecordsCopyCols, strings.Trim(llmRecordsCopyCols, "()"), strings.Trim(llmRecordsCopyCols, "()"))
	if _, err := tx.ExecContext(ctx, copySQL, keepCount); err != nil {
		return res, fmt.Errorf("copy rows: %w", err)
	}
	logf("[migrate] copy finished in %s", time.Since(copyStart).Round(time.Millisecond))

	var newCount, newMaxID int64
	var newMinTS, newMaxTS sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(id), 0), MIN(ts), MAX(ts) FROM llm_records_new`).
		Scan(&newCount, &newMaxID, &newMinTS, &newMaxTS); err != nil {
		return res, err
	}
	if newCount != keepCount {
		return res, fmt.Errorf("新表行数校验失败: got %d want %d", newCount, keepCount)
	}
	if newMaxID != keptMaxID {
		return res, fmt.Errorf("新表 max(id) 校验失败: got %d want %d", newMaxID, keptMaxID)
	}
	// 旧表在 ACCESS EXCLUSIVE 锁下不会被写，确认行数没有变化。
	var oldCount int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM llm_records`).Scan(&oldCount); err != nil {
		return res, err
	}
	if oldCount != res.TotalRows {
		return res, fmt.Errorf("迁移期间旧表行数发生变化: %d -> %d", res.TotalRows, oldCount)
	}

	// 5. 在新表上建主键与索引（先灌数据后建索引更快）。
	indexStart := time.Now()
	if _, err := tx.ExecContext(ctx, `ALTER TABLE llm_records_new ADD CONSTRAINT llm_records_new_pkey PRIMARY KEY (id, ts)`); err != nil {
		return res, fmt.Errorf("add primary key: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX idx_llm_records_new_ts ON llm_records_new(ts)`); err != nil {
		return res, fmt.Errorf("create ts index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX idx_llm_records_new_session ON llm_records_new(session_id)`); err != nil {
		return res, fmt.Errorf("create session index: %w", err)
	}
	logf("[migrate] indexes built in %s", time.Since(indexStart).Round(time.Millisecond))

	// 6. 序列推进到保留行最大 id。
	if _, err := tx.ExecContext(ctx, `
SELECT setval('llm_records_id_seq',
    COALESCE((SELECT MAX(id) FROM llm_records_new), 1),
    EXISTS(SELECT 1 FROM llm_records_new))`); err != nil {
		return res, fmt.Errorf("setval sequence: %w", err)
	}

	// 7. 同一事务内原子切换并 DROP 旧表（旧 70% 随旧表释放，不逐行 DELETE）。
	legacyName := "llm_records_legacy_" + time.Now().Format("20060102_150405")
	swapStart := time.Now()
	swapStmts := []string{
		fmt.Sprintf(`ALTER TABLE llm_records RENAME TO %s`, quoteIdent(legacyName)),
		`ALTER TABLE llm_records_new RENAME TO llm_records`,
		// 先 DROP 旧表释放旧索引名（llm_records_pkey / idx_llm_records_ts /
		// idx_llm_records_session），再把新表的临时索引名改成标准名。
		fmt.Sprintf(`DROP TABLE %s`, quoteIdent(legacyName)),
		`ALTER INDEX llm_records_new_pkey RENAME TO llm_records_pkey`,
		`ALTER INDEX idx_llm_records_new_ts RENAME TO idx_llm_records_ts`,
		`ALTER INDEX idx_llm_records_new_session RENAME TO idx_llm_records_session`,
		`ALTER SEQUENCE llm_records_id_seq OWNED BY llm_records.id`,
	}
	for _, stmt := range swapStmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return res, fmt.Errorf("swap step failed (%s): %w", stmt, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit swap: %w", err)
	}
	logf("[migrate] swap + drop legacy committed in %s", time.Since(swapStart).Round(time.Millisecond))

	if _, err := conn.ExecContext(ctx, `ANALYZE llm_records`); err != nil {
		logf("[migrate] WARN analyze llm_records: %v", err)
	}
	res.Duration = time.Since(started)
	res.MinTS = keptMinNull.Time
	res.MaxTS = keptMaxNull.Time
	logf("[migrate] done: kept=%d dropped=%d duration=%s", res.KeptRows, res.DeletedRows, res.Duration.Round(time.Second))
	return res, nil
}

// sqlNullTime adapts *time.Time to sql.Scanner for nullable timestamp columns.
type sqlNullTime struct{ dst *time.Time }

func (n *sqlNullTime) Scan(v any) error {
	if v == nil {
		*n.dst = time.Time{}
		return nil
	}
	switch t := v.(type) {
	case time.Time:
		*n.dst = t
		return nil
	case []byte:
		parsed, err := time.Parse(time.RFC3339Nano, string(t))
		if err != nil {
			return err
		}
		*n.dst = parsed
		return nil
	case string:
		parsed, err := time.Parse(time.RFC3339Nano, t)
		if err != nil {
			return err
		}
		*n.dst = parsed
		return nil
	default:
		return fmt.Errorf("unsupported timestamp type %T", v)
	}
}

// llmKeepCount returns ceil(total*ratio), clamped to [1,total] for non-empty
// tables and 0 for an empty table.
func llmKeepCount(total int64, ratio float64) int64 {
	if total <= 0 {
		return 0
	}
	n := int64(math.Ceil(float64(total) * ratio))
	if n < 1 {
		n = 1
	}
	if n > total {
		n = total
	}
	return n
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func timePtrString(t sql.NullTime) string {
	if !t.Valid {
		return "<null>"
	}
	return t.Time.In(time.Local).Format("2006-01-02 15:04:05 MST")
}
