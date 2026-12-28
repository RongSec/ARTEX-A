package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newPGServer 构造仅含 PG + 临时 dataDir 的 Server（报告相关端点的最小依赖）。
// 本地/CI 无 PG 时跳过（照 finding_retests_test.go 范式）。
func newPGServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("test postgres not configured (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir()}}
	return s, pg
}

// insertFinishedReport 直接落一条 done/failed 的报告行（项目 id 无需真实存在，
// reports 表无外键）。
func insertFinishedReport(t *testing.T, pg *db.DB, projectID int64, format, filePath, errText string) *db.Report {
	t.Helper()
	job, err := pg.InsertReport(db.ReportScopeProject, 0, projectID, 0, "zh-CN", format, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.AdvanceReportStatus(job.ID, db.ReportPending, db.ReportRunning); err != nil {
		t.Fatal(err)
	}
	if errText != "" {
		if err := pg.FinishReportFailed(job.ID, errText); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := pg.FinishReportDone(job.ID, filePath, ""); err != nil {
			t.Fatal(err)
		}
	}
	got, err := pg.GetReport(job.ID)
	if err != nil || got == nil {
		t.Fatalf("reload report %d: %v", job.ID, err)
	}
	return got
}

func uniqueMissingReportID(t *testing.T, pg *db.DB) int64 {
	t.Helper()
	id := time.Now().UnixNano()
	for i := 0; i < 100; i++ {
		job, err := pg.GetReport(id)
		if err != nil {
			t.Fatal(err)
		}
		if job == nil {
			return id
		}
		id++
	}
	t.Fatal("cannot find a missing report id")
	return 0
}