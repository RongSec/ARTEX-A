package agent

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

type recordedAudit struct {
	taskID, intentID int64
	kind             string
	meta             map[string]any
}

func captureAudit(t *testing.T) *[]recordedAudit {
	t.Helper()
	old := EgressAuditHook
	var events []recordedAudit
	EgressAuditHook = func(taskID, intentID int64, kind string, meta map[string]any) {
		cp := make(map[string]any, len(meta))
		for k, v := range meta {
			cp[k] = v
		}
		events = append(events, recordedAudit{taskID: taskID, intentID: intentID, kind: kind, meta: cp})
	}
	t.Cleanup(func() { EgressAuditHook = old })
	return &events
}

func TestEgressAuditAggregatesSameBucket(t *testing.T) {
	events := captureAudit(t)
	p := &EgressProxy{taskID: 7, intentID: 8, auditAgg: map[egressAuditAggKey]*egressAuditBucket{}}
	p.audit("egress_blocked", "example.com", 1, "get", "port_not_allowed")
	p.audit("egress_blocked", "example.com", 2, "GET", "port_not_allowed")
	p.audit("egress_blocked", "example.com", 3, "POST", "port_not_allowed")
	p.audit("egress_blocked", "example.com", 4, "GET", "host_not_in_scope")
	if len(*events) != 0 {
		t.Fatalf("audit must only aggregate in memory before flush: %d events", len(*events))
	}
	p.flushAudit()
	if len(*events) != 3 {
		t.Fatalf("flush events=%d want 3: %+v", len(*events), *events)
	}
	var getBucket *recordedAudit
	for i := range *events {
		e := &(*events)[i]
		if e.meta["method"] == "GET" && e.meta["reason"] == "port_not_allowed" {
			getBucket = e
		}
		if e.taskID != 7 || e.intentID != 8 || e.kind != "egress_blocked" {
			t.Fatalf("unexpected event identity: %+v", e)
		}
		if e.meta["aggregated"] != true || e.meta["runtime"] != "bubblewrap-egress" || e.meta["host"] != "example.com" {
			t.Fatalf("bad meta: %+v", e.meta)
		}
	}
	if getBucket == nil || getBucket.meta["count"] != int64(2) {
		t.Fatalf("GET port_not_allowed bucket = %+v", getBucket)
	}
	if getBucket.meta["port"] != 0 || getBucket.meta["port_min"] != 1 || getBucket.meta["port_max"] != 2 {
		t.Fatalf("port aggregate = %+v", getBucket.meta)
	}
	if ports, ok := getBucket.meta["ports_sample"].([]int); !ok || len(ports) != 2 {
		t.Fatalf("sample ports = %#v", getBucket.meta["ports_sample"])
	}
}

func TestEgressAuditOverflowBucket(t *testing.T) {
	events := captureAudit(t)
	p := &EgressProxy{taskID: 1, intentID: 2, auditAgg: map[egressAuditAggKey]*egressAuditBucket{}}
	for i := 0; i < egressAuditMaxBuckets+6; i++ {
		p.audit("egress_blocked", fmt.Sprintf("h%d.example", i), 80, "GET", "host_not_in_scope")
	}
	p.flushAudit()
	if len(*events) != egressAuditMaxBuckets+1 {
		t.Fatalf("bucket events=%d want %d", len(*events), egressAuditMaxBuckets+1)
	}
	var overflow *recordedAudit
	for i := range *events {
		if (*events)[i].meta["host"] == "__overflow__" {
			overflow = &(*events)[i]
		}
	}
	if overflow == nil {
		t.Fatal("missing overflow bucket")
	}
	if overflow.meta["count"] != int64(6) {
		t.Fatalf("overflow count=%v want 6", overflow.meta["count"])
	}
	hosts, ok := overflow.meta["hosts_sample"].([]string)
	if !ok || len(hosts) == 0 || len(hosts) > 8 {
		t.Fatalf("overflow hosts_sample=%#v", overflow.meta["hosts_sample"])
	}
}

func TestEgressAuditCloseFlushesPending(t *testing.T) {
	events := captureAudit(t)
	oldInterval := EgressAuditFlushInterval
	EgressAuditFlushInterval = time.Hour
	t.Cleanup(func() { EgressAuditFlushInterval = oldInterval })
	sock := filepath.Join(t.TempDir(), "egress.sock")
	p, err := StartEgressProxy(3, 4, sock, "", guard.ScopeAllowlist{HostPorts: map[string][]int{}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	var mu sync.Mutex
	p.audit("egress_blocked", "a.example", 22, "CONNECT", "port_not_allowed")
	p.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(*events) != 1 || (*events)[0].meta["count"] != int64(1) || (*events)[0].kind != "egress_blocked" {
		t.Fatalf("close did not flush: %+v", *events)
	}
}
