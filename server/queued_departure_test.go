package server

import "testing"

func TestQueuedDepartureDoesNotOccupyConcurrencySlot(t *testing.T) {
	s := &Server{m: &Manager{}}
	cases := []struct {
		name       string
		task       *Task
		wantStatus string
	}{
		{
			name:       "queued_departure",
			task:       &Task{ID: "1", Status: "created", Paused: true},
			wantStatus: "queued_departure",
		},
		{
			name:       "paused_after_queue",
			task:       &Task{ID: "2", Status: "created", Paused: true, QueuedAt: 1},
			wantStatus: "paused",
		},
		{
			name:       "queued_for_concurrency",
			task:       &Task{ID: "3", Status: "running", Queued: true},
			wantStatus: "queued",
		},
		{
			name:       "terminal",
			task:       &Task{ID: "4", Status: "done"},
			wantStatus: "done",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.resolvedTaskStatus(tc.task); got != tc.wantStatus {
				t.Fatalf("resolvedTaskStatus=%q, want %q", got, tc.wantStatus)
			}
			if s.occupiesConcurrencySlot(tc.task) {
				t.Fatalf("task %s 不应占用并发槽", tc.name)
			}
		})
	}
}
