// Command llm-partition-migrate converts a legacy plain llm_records table into
// a daily range-partitioned table, keeping only the newest -keep-ratio slice
// (default 0.30) and dropping the rest together with the old table.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"

	"github.com/Autumn-27/artex/db"
)

func main() {
	var (
		dsn       = flag.String("dsn", "", "PostgreSQL DSN (default: ARTEX_PG_DSN / config file)")
		keepRatio = flag.Float64("keep-ratio", 0.30, "fraction of newest rows to keep (ceil(total*ratio))")
		keepRows  = flag.Int64("keep-rows", 0, "exact newest row count to keep (overrides -keep-ratio when >0)")
		daysAhead = flag.Int("days-ahead", 7, "also pre-create partitions for today..today+days-ahead")
	)
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	connStr := *dsn
	if connStr == "" {
		resolved, src, err := db.DSN()
		if err != nil {
			log.Fatalf("resolve DSN: %v", err)
		}
		connStr = resolved
		log.Printf("[migrate] DSN source: %s", src)
	}

	sqlDB, err := sql.Open("pgx", connStr)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer sqlDB.Close()
	sqlDB.SetMaxOpenConns(2)

	ctx := context.Background()
	if err := sqlDB.PingContext(ctx); err != nil {
		log.Fatalf("ping db: %v", err)
	}

	res, err := db.MigrateLLMRecordsToPartitions(ctx, db.WrapSQLDB(sqlDB), db.LLMPartitionMigrateOptions{
		KeepRatio: *keepRatio,
		KeepRows:  *keepRows,
		DaysAhead: *daysAhead,
		Logf:      log.Printf,
	})
	if err != nil {
		log.Fatalf("migration failed: %v", err)
	}

	out, _ := json.MarshalIndent(map[string]any{
		"total_rows":   res.TotalRows,
		"kept_rows":    res.KeptRows,
		"deleted_rows": res.DeletedRows,
		"min_ts":       res.MinTS,
		"max_ts":       res.MaxTS,
		"partitions":   res.Partitions,
		"duration":     res.Duration.String(),
	}, "", "  ")
	fmt.Println(string(out))
}
