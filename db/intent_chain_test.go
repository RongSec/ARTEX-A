package db

import (
	"encoding/json"
	"reflect"
	"testing"
)

func chainNode(id int64, state string, payload map[string]any) *Node {
	raw, _ := json.Marshal(payload)
	return &Node{ID: id, Kind: KindIntent, State: state, Payload: raw}
}

func TestBuildIntentChainIndexLinearAndFused(t *testing.T) {
	nodes := []*Node{
		chainNode(101, "blocked", map[string]any{"summary": "root"}),
		chainNode(102, "blocked", map[string]any{"summary": "r1", "retry_of": 101, "root_intent_id": 101, "attempt": 1, "attempt_limit": 3}),
		chainNode(103, "done", map[string]any{"summary": "r2", "retry_of": 102, "root_intent_id": 101, "attempt": 2, "attempt_limit": 3}),
		chainNode(104, "blocked", map[string]any{"summary": "fused", "retry_of": 1040, "root_intent_id": 1040, "attempt": 3, "attempt_limit": 3}),
		chainNode(105, "done", map[string]any{"summary": "plain done"}),
		chainNode(106, "deleted", map[string]any{"summary": "retired", "retry_of": 102, "root_intent_id": 101, "attempt": 2, "attempt_limit": 3}),
	}
	edges := []Edge{
		{From: 101, Rel: RelRetries, To: 102},
		{From: 102, Rel: RelRetries, To: 103},
		{From: 101, Rel: RelYields, To: 201},
		{From: 102, Rel: RelYields, To: 202},
		{From: 103, Rel: RelYields, To: 203},
		{From: 103, Rel: RelYields, To: 201}, // duplicate fact across generations
	}
	idx := BuildIntentChainIndex(nodes, edges)
	if idx[105] != nil {
		t.Fatalf("plain done intent should not be annotated as a retry chain: %+v", idx[105])
	}
	if got := idx[101]; got == nil || got.ChainState != ChainStateSuperseded || got.SupersededBy != 102 || got.RootIntentID != 101 || got.RetryOf != 0 {
		t.Fatalf("root chain meta wrong: %+v", got)
	} else if want := []int64{101, 102, 103}; !reflect.DeepEqual(got.ChainIntentIDs, want) {
		t.Fatalf("root chain ids = %v, want %v", got.ChainIntentIDs, want)
	} else if want := []int64{201, 202, 203}; !reflect.DeepEqual(got.ChainFacts, want) {
		t.Fatalf("root chain facts = %v, want %v", got.ChainFacts, want)
	}
	if got := idx[103]; got == nil || got.ChainState != ChainStateResolved || got.Attempt != 2 || got.AttemptLimit != 3 || got.RetryOf != 102 || got.RootIntentID != 101 {
		t.Fatalf("resolved end wrong: %+v", got)
	}
	if got := idx[102]; got == nil || got.ChainState != ChainStateSuperseded || got.SupersededBy != 103 || got.Attempt != 1 {
		t.Fatalf("middle wrong: %+v", got)
	}
	// Same node id overwritten by deleted; ensure deleted chain end maps to retired.
	if got := idx[106]; got == nil || got.ChainState != ChainStateRetired || got.RetryOf != 102 {
		t.Fatalf("deleted chain node should be retired: %+v", got)
	}
	if got := idx[104]; got == nil || got.ChainState != ChainStateFused {
		t.Fatalf("attempt==limit should be fused: %+v", got)
	}
}

func TestBuildIntentChainIndexFusedLimit(t *testing.T) {
	nodes := []*Node{
		chainNode(301, "blocked", map[string]any{"summary": "r3", "retry_of": 300, "root_intent_id": 300, "attempt": 3, "attempt_limit": 3}),
		chainNode(302, "blocked", map[string]any{"summary": "legacy root"}),
		chainNode(303, "exhausted", map[string]any{"summary": "budget end", "retry_of": 302, "root_intent_id": 302, "attempt": 1, "attempt_limit": 3}),
	}
	edges := []Edge{{From: 302, Rel: RelRetries, To: 303}}
	idx := BuildIntentChainIndex(nodes, edges)
	if got := idx[301]; got == nil || got.ChainState != ChainStateFused || got.AttemptLimit != 3 {
		t.Fatalf("attempt==limit should be fused: %+v", got)
	}
	if got := idx[302]; got == nil || got.ChainState != ChainStateSuperseded {
		t.Fatalf("legacy root now superseded: %+v", got)
	}
	if got := idx[303]; got == nil || got.ChainState != ChainStateRetryable || got.Attempt != 1 {
		t.Fatalf("exhausted endpoint with attempts left should be retryable: %+v", got)
	}
	// Overview-style call (no edges): payload alone still classifies as retryable/fused.
	idx2 := BuildIntentChainIndex([]*Node{nodes[2]}, nil)
	if got := idx2[303]; got == nil || got.ChainState != ChainStateRetryable || got.RootIntentID != 302 || len(got.ChainIntentIDs) != 2 {
		t.Fatalf("payload-only annotation wrong: %+v", got)
	}
}
