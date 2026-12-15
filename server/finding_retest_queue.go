package server

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"
)

// 2026-12-15 用户要求：发现页「待复测」状态 → 复测队列 → 按并发依次复测。
//
// 之前只有「单条手动复测」，没有并发控制：用户在发现页一个个点复测，多个会话
// 同时把 LLM 网关打满、复测定时慢；也无从看到队里有多少。
//
// 模型：
//   - finding 状态 retest_pending = 待复测 = 在队列里等；
//   - 后台 worker 每 3s tick：active 复测数 < 并发设置（settingFindingRetestConcurrency，
//     默认 2，1..20）时，从 retest_pending 里按 id 升序取够空位的数量，逐个走与单条
//     复测相同的 launchFindingRetest 启动；
//   - 复测结束（finishRetest / FinishFindingRetest）：非 fixed 结论回退到入队前状态
//     （retest_prev_status，缺省 pending），fixed 走原有「已修复」；不会停在
//     retest_pending 被反复入队；
//   - 进度：settings 的 finding_retest_queue_batch 记 {total,done}（本轮入队总数与完成数）；
//     全做完（done>=total）后下一次入队开启新 batch。
const (
	settingFindingRetestConcurrency = "finding_retest_concurrency"
	settingFindingRetestQueueBatch  = "finding_retest_queue_batch"
	defaultFindingRetestConcurrency = 2
	maxFindingRetestConcurrency     = 20
)

// retestQueueMu 串行化 batch 计数（入队/完成两条路径都改 settings 里的 JSON）。
var retestQueueMu sync.Mutex

func (s *Server) findingRetestConcurrency() int {
	n := s.m.pg.GetInt(settingFindingRetestConcurrency, defaultFindingRetestConcurrency)
	if n < 1 {
		n = 1
	}
	if n > maxFindingRetestConcurrency {
		n = maxFindingRetestConcurrency
	}
	return n
}

type retestQueueBatch struct {
	Total     int       `json:"total"`
	Done      int       `json:"done"`
	StartedAt time.Time `json:"started_at,omitempty"`
}

func (s *Server) retestQueueBatchGet() retestQueueBatch {
	var b retestQueueBatch
	if raw, ok, err := s.m.pg.GetSetting(settingFindingRetestQueueBatch); err == nil && ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &b)
	}
	return b
}

func (s *Server) retestQueueBatchSave(b retestQueueBatch) {
	raw, _ := json.Marshal(b)
	_ = s.m.pg.SetSetting(settingFindingRetestQueueBatch, string(raw))
}

// retestQueueEnqueued 把新入队的 n 条记进本轮进度；上一轮已做完就开新的一轮。
func (s *Server) retestQueueEnqueued(n int) {
	if n <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	retestQueueMu.Lock()
	defer retestQueueMu.Unlock()
	b := s.retestQueueBatchGet()
	if b.Total <= 0 || b.Done >= b.Total {
		b = retestQueueBatch{StartedAt: time.Now()}
	}
	b.Total += n
	s.retestQueueBatchSave(b)
}

// retestQueueFinished 一条复测结束，本轮 done+1（仅当前有 batch 时）。
func (s *Server) retestQueueFinished(n int) {
	if n <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	retestQueueMu.Lock()
	defer retestQueueMu.Unlock()
	b := s.retestQueueBatchGet()
	if b.Total <= 0 {
		return
	}
	b.Done += n
	if b.Done > b.Total {
		b.Done = b.Total
	}
	s.retestQueueBatchSave(b)
}

// runFindingRetestQueue 后台队列 worker（服务启动时 go 出去）。
func (s *Server) runFindingRetestQueue() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.retestQueueTick()
		}
	}
}

func (s *Server) retestQueueTick() {
	ctx := s.ctx
	if ctx.Err() != nil {
		return
	}
	conc := s.findingRetestConcurrency()
	active, err := s.m.pg.ListActiveFindingRetests(ctx)
	if err != nil {
		return
	}
	slots := conc - len(active)
	if slots <= 0 {
		return
	}
	ids, err := s.m.pg.ListRetestPendingFindings(ctx, slots)
	if err != nil {
		return
	}
	for _, id := range ids {
		f, ferr := s.m.pg.GetFinding(id)
		if ferr != nil || f == nil {
			continue
		}
		_, _, created, code, lerr := s.launchFindingRetest(ctx, f, "")
		if lerr != nil {
			log.Printf("[retest-queue] 启动 finding#%d 失败（%d）: %v", id, code, lerr)
			continue
		}
		if created {
			log.Printf("[retest-queue] 并发上限 %d，已启动 finding#%d 复测（进行中 %d）", conc, id, len(active)+1)
		}
	}
}

// GET /api/exploration/findings/retest-queue —— 发现页顶部进度条数据。
func (s *Server) findingRetestQueueStats(w http.ResponseWriter, r *http.Request) {
	waiting, running, err := s.m.pg.RetestQueueCounts(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	b := s.retestQueueBatchGet()
	writeJSON(w, 200, map[string]any{
		"concurrency": s.findingRetestConcurrency(),
		"waiting":     waiting,
		"running":     running,
		"batch_total": b.Total,
		"batch_done":  b.Done,
	})
}
