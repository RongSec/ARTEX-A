package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestArtifactsConsumedAfterRun(t *testing.T) {
	cases := []struct {
		name  string
		state string
		wrote agent.WriteCounts
		want  bool
	}{
		{"done with facts", "done", agent.WriteCounts{Facts: 1}, true},
		{"done with nothing", "done", agent.WriteCounts{}, false},
		{"exhausted with source audit fact", "exhausted", agent.WriteCounts{Facts: 1, Assets: 10}, true},
		{"exhausted with verification finding", "exhausted", agent.WriteCounts{Findings: 2}, true},
		{"exhausted with nothing", "exhausted", agent.WriteCounts{}, false},
		{"stopped with facts after terminal task", "stopped", agent.WriteCounts{Facts: 1}, true},
		{"stopped with nothing", "stopped", agent.WriteCounts{}, false},
		{"blocked with assets only", "blocked", agent.WriteCounts{Assets: 3}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := artifactsConsumedAfterRun(tc.state, tc.wrote); got != tc.want {
				t.Fatalf("artifactsConsumedAfterRun(%q, %+v)=%v, want %v", tc.state, tc.wrote, got, tc.want)
			}
			wantStatus := "pending"
			if tc.want {
				wantStatus = "consumed"
			}
			if got := settleArtifactStatus(tc.state, tc.wrote); got != wantStatus {
				t.Fatalf("settleArtifactStatus(%q, %+v)=%v, want %v", tc.state, tc.wrote, got, wantStatus)
			}
		})
	}
}