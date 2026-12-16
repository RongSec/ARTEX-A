package db

import (
	"testing"
	"time"
)

func TestLLMPartitionSpecLocalDayBounds(t *testing.T) {
	day := time.Date(2026, 12, 16, 13, 45, 0, 0, time.Local)
	name, fromLit, toLit := LLMPartitionSpec(day)
	if name != "llm_records_20261216" {
		t.Fatalf("name = %q", name)
	}
	from, err := time.Parse("2006-01-02 15:04:05Z07:00", fromLit)
	if err != nil {
		t.Fatal(err)
	}
	to, err := time.Parse("2006-01-02 15:04:05Z07:00", toLit)
	if err != nil {
		t.Fatal(err)
	}
	wantFrom := time.Date(2026, 12, 16, 0, 0, 0, 0, time.Local)
	wantTo := wantFrom.AddDate(0, 0, 1)
	if !from.Equal(wantFrom) || !to.Equal(wantTo) {
		t.Fatalf("bounds = [%s, %s), want [%s, %s)", from, to, wantFrom, wantTo)
	}
	if to.Sub(from) != 24*time.Hour {
		t.Fatalf("day length = %s", to.Sub(from))
	}
}

func TestLLMKeepCountCeil(t *testing.T) {
	cases := []struct {
		total int64
		ratio float64
		want  int64
	}{
		{120153, 0.30, 36046},
		{100, 0.30, 30},
		{1, 0.30, 1},
		{0, 0.30, 0},
		{10, 0.999, 10},
	}
	for _, c := range cases {
		if got := llmKeepCount(c.total, c.ratio); got != c.want {
			t.Fatalf("llmKeepCount(%d,%v) = %d, want %d", c.total, c.ratio, got, c.want)
		}
	}
}

func TestQuoteIdent(t *testing.T) {
	if got := quoteIdent(`llm_records_20261216`); got != `"llm_records_20261216"` {
		t.Fatalf("got %q", got)
	}
	if got := quoteIdent(`a"b`); got != `"a""b"` {
		t.Fatalf("got %q", got)
	}
}
