package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// IntentRetryLimit is the maximum number of planner retry generations allowed
// after the root intent of a retry chain (attempt 0 = root, 1..3 = retries).
// Once the chain end fails with attempt == limit, the chain is fused: the
// planner must open a materially different direction instead of retrying it.
const IntentRetryLimit = 3

// Derived chain states (never stored on the node; recomputed from state + retries edges).
const (
	ChainStateActive     = "active"     // open/running/paused chain end
	ChainStateRetryable  = "retryable"  // failed chain end, retries still allowed
	ChainStateFused      = "fused"      // failed chain end, retry limit reached
	ChainStateResolved   = "resolved"   // chain end done
	ChainStateSuperseded = "superseded" // an older generation, already replaced by retries child
	ChainStateRetired    = "retired"    // chain end soft-deleted
)

// IntentChainMeta is the derived retry-chain view returned on intent nodes.
// The authoritative links are the persisted node payload (retry_of/root_intent_id/
// attempt/attempt_limit) and the exploration_edges row with rel='retries'.
type IntentChainMeta struct {
	RetryOf        int64   `json:"retry_of,omitempty"`
	RootIntentID   int64   `json:"root_intent_id,omitempty"`
	Attempt        int     `json:"attempt"`
	AttemptLimit   int     `json:"attempt_limit"`
	ChainState     string  `json:"chain_state"`
	SupersededBy   int64   `json:"superseded_by,omitempty"`
	ChainIntentIDs []int64 `json:"chain_intent_ids,omitempty"`
	ChainFacts     []int64 `json:"chain_facts,omitempty"`
}

func chainPayloadInt(p map[string]any, key string) int64 {
	v, ok := p[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	}
	return 0
}

// BuildIntentChainIndex computes derived chain metadata for all relevant intent
// nodes in nodes, using the local exploration edges available in edges. Passing
// nil edges still works for overview slices: payload fields (retry_of/root/
// attempt/limit) + node state are enough to classify a chain end.
func BuildIntentChainIndex(nodes []*Node, edges []Edge) map[int64]*IntentChainMeta {
	child := map[int64]int64{}
	parent := map[int64]int64{}
	yields := map[int64][]int64{}
	for _, e := range edges {
		switch e.Rel {
		case RelRetries:
			child[e.From] = e.To
			parent[e.To] = e.From
		case RelYields:
			yields[e.From] = append(yields[e.From], e.To)
		}
	}
	payloads := map[int64]map[string]any{}
	intents := make([]*Node, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Kind != KindIntent || n.Inherited {
			continue
		}
		intents = append(intents, n)
		var p map[string]any
		if len(n.Payload) > 0 && json.Unmarshal(n.Payload, &p) == nil {
			payloads[n.ID] = p
		} else {
			payloads[n.ID] = map[string]any{}
		}
		if p := payloads[n.ID]; p != nil {
			if retryOf := chainPayloadInt(p, "retry_of"); retryOf > 0 && parent[n.ID] == 0 {
				parent[n.ID] = retryOf
				if child[retryOf] == 0 {
					child[retryOf] = n.ID
				}
			}
		}
	}
	out := make(map[int64]*IntentChainMeta, len(intents))
	for _, n := range intents {
		p := payloads[n.ID]
		retryOf := parent[n.ID]
		if v := chainPayloadInt(p, "retry_of"); v > 0 {
			retryOf = v
		}
		kid := child[n.ID]
		attempt := int(chainPayloadInt(p, "attempt"))
		limit := int(chainPayloadInt(p, "attempt_limit"))
		if limit <= 0 {
			limit = IntentRetryLimit
		}
		declaredRoot := chainPayloadInt(p, "root_intent_id")

		// Path: ascend via retries parents (from edges or payload fallback), then
		// descend through children so old superseded nodes still see the whole chain.
		asc := []int64{n.ID}
		seen := map[int64]bool{n.ID: true}
		for cur := n.ID; ; {
			par := parent[cur]
			if par <= 0 || seen[par] || len(asc) > 64 {
				break
			}
			seen[par] = true
			asc = append(asc, par)
			cur = par
		}
		// reverse asc → root..n.ID
		path := make([]int64, 0, len(asc)+1)
		for i := len(asc) - 1; i >= 0; i-- {
			path = append(path, asc[i])
		}
		root := declaredRoot
		if root <= 0 {
			root = path[0]
		} else if root != path[0] && !seen[root] {
			// Parent edges were not loaded for the declared root (overview slice):
			// prepend it so chain_intent_ids still starts at the chain root.
			seen[root] = true
			path = append([]int64{root}, path...)
		}
		for cur := n.ID; ; {
			ch := child[cur]
			if ch <= 0 || seen[ch] || len(path) > 64 {
				break
			}
			seen[ch] = true
			path = append(path, ch)
			cur = ch
		}
		// If attempt was not persisted, infer it from the chain position.
		if attempt == 0 && len(parent) > 0 {
			for i, id := range path {
				if id == n.ID {
					attempt = i
					break
				}
			}
		}
		hasChild := kid > 0
		chainState := ""
		switch {
		case hasChild:
			chainState = ChainStateSuperseded
		case n.State == "done":
			chainState = ChainStateResolved
		case n.State == "open" || n.State == "running" || n.State == "paused":
			chainState = ChainStateActive
		case n.State == "blocked" || n.State == "exhausted" || n.State == "stopped":
			if attempt >= limit {
				chainState = ChainStateFused
			} else {
				chainState = ChainStateRetryable
			}
		case n.State == StateIntentDeleted:
			chainState = ChainStateRetired
		}
		relevant := retryOf > 0 || declaredRoot > 0 || attempt > 0 || hasChild || chainState == ChainStateRetryable || chainState == ChainStateFused
		if !relevant {
			continue
		}
		// Union of all facts yielded by every generation of this chain.
		factSet := map[int64]bool{}
		for _, cid := range path {
			for _, fid := range yields[cid] {
				factSet[fid] = true
			}
		}
		facts := make([]int64, 0, len(factSet))
		for fid := range factSet {
			facts = append(facts, fid)
		}
		sort.Slice(facts, func(i, j int) bool { return facts[i] < facts[j] })
		meta := &IntentChainMeta{
			RetryOf:        retryOf,
			RootIntentID:   root,
			Attempt:        attempt,
			AttemptLimit:   limit,
			ChainState:     chainState,
			ChainIntentIDs: path,
			ChainFacts:     facts,
		}
		if hasChild {
			meta.SupersededBy = kid
		}
		out[n.ID] = meta
	}
	return out
}

// AnnotateIntentChains fills n.Chain on the given intent nodes in place. It is
// cheap (no DB access) and safe to call on any node slice.
func AnnotateIntentChains(nodes []*Node, edges []Edge) {
	idx := BuildIntentChainIndex(nodes, edges)
	for _, n := range nodes {
		if n == nil || n.Kind != KindIntent {
			continue
		}
		n.Chain = idx[n.ID]
	}
}

// RetryChild returns the intent id that superseded intentID in its retry chain,
// or 0 when intentID has no retries child (i.e. it is a chain end).
func (s *ExplorationStore) RetryChild(intentID int64) (int64, error) {
	var child int64
	err := s.db.QueryRow(`SELECT dst_id FROM exploration_edges
WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 LIMIT 1`, s.expID, intentID, RelRetries).Scan(&child)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return child, nil
}

// RetryChildren maps every failed/old intent id to its retries child id.
func (s *ExplorationStore) RetryChildren() (map[int64]int64, error) {
	rows, err := s.db.Query(`SELECT src_id, dst_id FROM exploration_edges
WHERE exploration_id=$1 AND rel=$2`, s.expID, RelRetries)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var src, dst int64
		if err := rows.Scan(&src, &dst); err != nil {
			return nil, err
		}
		out[src] = dst
	}
	return out, rows.Err()
}

// IntentParentFactIDs returns the fact/finding ids this intent was derived from
// (the shared-anchor set a retry successor must overlap with).
func (s *ExplorationStore) IntentParentFactIDs(intentID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT DISTINCT e.src_id
FROM exploration_edges e JOIN exploration_nodes n ON n.id=e.src_id
WHERE e.exploration_id=$1 AND e.dst_id=$2 AND e.rel=$3 AND n.kind IN ($4,$5)
ORDER BY e.src_id`, s.expID, intentID, RelDerivedFrom, KindFact, KindFinding)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AddRetryIntent inserts a successor intent and its retries edge in one
// transaction so the single-chain invariant (old → new) cannot be half-written.
func (s *ExplorationStore) AddRetryIntent(payload map[string]any, priority int, anchors []int64, origin string, retryOf int64) (int64, error) {
	raw, _ := json.Marshal(payload)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRow(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, $4, 'open', $5) RETURNING id`,
		s.expID, KindIntent, string(raw), priority, origin).Scan(&id); err != nil {
		return 0, err
	}
	for _, a := range anchors {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, a); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1,$2,$3,$4) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, retryOf, RelRetries, id)
	if err != nil {
		return 0, fmt.Errorf("link retry chain %d → %d: %w", retryOf, id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, fmt.Errorf("retry chain %d already has a child", retryOf)
	}
	if err := tx.Commit(); err != nil {
		return id, err
	}
	s.emitGraphChange(GraphChange{
		ExplorationID: s.expID, NodeID: id, Kind: KindIntent, State: "open",
		Summary: nodeSummaryOf(payload), Severity: nodeSeverityOf(payload, KindIntent), AssetIDs: anchors,
	})
	return id, nil
}
