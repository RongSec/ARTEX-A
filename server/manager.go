package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/artifactcheck"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID    string `json:"id"`
	ExpID int64  `json:"exploration_id"`
	// ProjectID 项目归属（artex-hs T05）；nil=无项目，行为与基线一致。
	ProjectID    *int64 `json:"project_id,omitempty"`
	Name         string `json:"name"` // 可选任务名称;空=未命名
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // 进入终态的 unix 秒;0=未完成
	Paused       bool   `json:"paused"`
	Queued       bool   `json:"queued"` // 因并发上限被挂起、等待空位自动启动;true=尚未开跑
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	PriorityRank       int64   `json:"priority_rank,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // 父任务 id(编排 spawn 记录)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // 指定运行本任务 planner/worker 的 LLM 配置;nil=用全局激活配置
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // persisted lifecycle status (done/failed/timeout 为终态；空/其它则由运行态推导)
	// 任务级超时(见 docs/任务级超时与收尾设计.md)。DeadlineAt/FirstRunAt 为 unix 秒,0=未设/未运行。
	TimeoutSeconds       int   `json:"timeout_seconds"`
	PlanHeartbeatSeconds int   `json:"plan_heartbeat_seconds"` // planner 心跳触发间隔(秒)
	CoverageEnabled      bool  `json:"coverage_enabled"`       // 资产覆盖度功能开关(创建时定,默认开)
	FirstRunAt           int64 `json:"first_run_at,omitempty"`
	DeadlineAt           int64 `json:"deadline_at,omitempty"`
	// ReaderVisible 是任务级【阅读者可视性】（V16-VIS）：其它任务的阅读者
	// 能不能把本任务当候选。跟 lifecycle 锁走（与 Name/PinnedAt 同一套快照），
	// 因为 taskDTO 读的是快照而不是裸字段。
	ReaderVisible bool `json:"reader_visible"`
	// 蜜罐对抗模式与硬预算（v0.4.48）。
	ScopeEnforce          bool                   `json:"scope_enforce"`
	ScopeAutoApprove      string                 `json:"scope_auto_approve"`
	HoneypotMode          string                 `json:"honeypot_mode"`
	SandboxEnabled        bool                   `json:"sandbox_enabled"`
	MaxIntents            int                    `json:"max_intents"`
	MaxTotalTokens        int64                  `json:"max_total_tokens"`
	MaxTargetRequests     int                    `json:"max_target_requests"`
	MaxNoProgressSeconds  int                    `json:"max_no_progress_seconds"`
	BudgetExhaustedReason string                 `json:"budget_exhausted_reason,omitempty"`
	BudgetExempt          bool                   `json:"budget_exempt,omitempty"`
	Store                 *pgdb.ExplorationStore `json:"-"`
	Guard                 *guard.Guard           `json:"-"`
	notify                chan struct{}
	lifecycleMu           sync.RWMutex
	llmMu                 sync.RWMutex

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	Name                  string
	PinnedAt              int64
	Status                string
	Paused                bool
	Queued                bool
	QueuedAt              int64
	PriorityRank          int64
	QueueMode             string
	CompletedAt           int64
	FirstRunAt            int64
	DeadlineAt            int64
	SourceTaskIDs         []int64
	CompanyIDs            []int64
	CategoryID            *int64
	CategoryName          string
	ReaderVisible         bool
	TimeoutSeconds        int
	ScopeEnforce          bool
	ScopeAutoApprove      string
	HoneypotMode          string
	SandboxEnabled        bool
	MaxIntents            int
	MaxTotalTokens        int64
	MaxTargetRequests     int
	MaxNoProgressSeconds  int
	BudgetExhaustedReason string
	BudgetExempt          bool
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name:             t.Name,
		PinnedAt:         t.PinnedAt,
		Status:           t.Status,
		Paused:           t.Paused,
		Queued:           t.Queued,
		QueuedAt:         t.QueuedAt,
		PriorityRank:     t.PriorityRank,
		QueueMode:        t.QueueMode,
		CompletedAt:      t.CompletedAt,
		FirstRunAt:       t.FirstRunAt,
		DeadlineAt:       t.DeadlineAt,
		SourceTaskIDs:    append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:       append([]int64(nil), t.CompanyIDs...),
		CategoryID:       cloneInt64Ptr(t.CategoryID),
		CategoryName:     t.CategoryName,
		ReaderVisible:    t.ReaderVisible,
		TimeoutSeconds:   t.TimeoutSeconds,
		ScopeEnforce:     t.ScopeEnforce,
		ScopeAutoApprove: t.ScopeAutoApprove,
		HoneypotMode:     t.HoneypotMode, SandboxEnabled: t.SandboxEnabled, MaxIntents: t.MaxIntents, MaxTotalTokens: t.MaxTotalTokens,
		MaxTargetRequests: t.MaxTargetRequests, MaxNoProgressSeconds: t.MaxNoProgressSeconds,
		BudgetExhaustedReason: t.BudgetExhaustedReason,
		BudgetExempt:          t.BudgetExempt,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.PriorityRank = state.PriorityRank
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.ReaderVisible = state.ReaderVisible
	t.TimeoutSeconds = state.TimeoutSeconds
	t.ScopeEnforce = state.ScopeEnforce
	t.ScopeAutoApprove = state.ScopeAutoApprove
	t.HoneypotMode = state.HoneypotMode
	t.SandboxEnabled = state.SandboxEnabled
	t.MaxIntents = state.MaxIntents
	t.MaxTotalTokens = state.MaxTotalTokens
	t.MaxTargetRequests = state.MaxTargetRequests
	t.MaxNoProgressSeconds = state.MaxNoProgressSeconds
	t.BudgetExhaustedReason = state.BudgetExhaustedReason
	t.BudgetExempt = state.BudgetExempt
	t.lifecycleMu.Unlock()
}

// MarkTaskBudgetExhausted mirrors a watchdog hard-stop reason into the live task
// snapshot so task lists show it without requiring a restart.
func (m *Manager) MarkTaskBudgetExhausted(taskID, reason string) {
	t, ok := m.Task(taskID)
	if !ok || t == nil {
		return
	}
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.BudgetExhaustedReason = reason
	})
}

// ApplyTaskBudgetPatch updates a task's honeypot/budget fields in memory after
// the DB write. The DB row is the source of truth across restarts; this keeps
// list/detail DTOs fresh without reloading the whole project.
func (m *Manager) ApplyTaskBudgetPatch(taskID string, patch pgdb.TaskBudgetPatch) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	m.mu.RLock()
	t := m.tasks[taskID]
	m.mu.RUnlock()
	if t == nil {
		return
	}
	t.updateLifecycle(func(state *taskLifecycleState) {
		if patch.ScopeEnforce != nil {
			state.ScopeEnforce = *patch.ScopeEnforce
		}
		if patch.ScopeAutoApprove != nil {
			state.ScopeAutoApprove = *patch.ScopeAutoApprove
		}
		if patch.HoneypotMode != nil {
			state.HoneypotMode = *patch.HoneypotMode
		}
		if patch.SandboxEnabled != nil {
			state.SandboxEnabled = *patch.SandboxEnabled
		}
		if patch.TimeoutSeconds != nil {
			state.TimeoutSeconds = *patch.TimeoutSeconds
		}
		if patch.MaxTotalTokens != nil {
			state.MaxTotalTokens = *patch.MaxTotalTokens
		}
		if patch.BudgetExempt != nil {
			state.BudgetExempt = *patch.BudgetExempt
		}
		if patch.ClearExhausted {
			state.BudgetExhaustedReason = ""
		}
	})
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets           bool `json:"delete_assets"`
	DeleteTraffic          bool `json:"delete_traffic"`
	DeleteFiles            bool `json:"delete_files"`
	DeleteSandboxSnapshots bool `json:"delete_sandbox_snapshots"` // data/audit/sandbox/task-<id> 快照目录
	DeleteFindings         bool `json:"delete_findings"`
	DeleteLLMRecords       bool `json:"delete_llm_records"`
	DeleteIntel            bool `json:"delete_intel"`         // 情报表 + 阅读者勾连/下钻记录
	DeleteProjectGraph     bool `json:"delete_project_graph"` // 项目图谱投影 + 图事件
	DeleteReports          bool `json:"delete_reports"`       // 报告记录 + data/reports 下的产物
	DeleteEvidence         bool `json:"delete_evidence"`      // 证据截图目录 report_assets/evidence/<fid>
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted                    string `json:"deleted"`
	AssetsDeleted              int64  `json:"assets_deleted"`
	AssetsDetached             int64  `json:"assets_detached"`
	TrafficDeleted             int64  `json:"traffic_deleted"`
	FilesDeleted               bool   `json:"files_deleted"`
	FindingsDeleted            int64  `json:"findings_deleted"`
	LLMRecordsDeleted          int64  `json:"llm_records_deleted"`
	IntelDeleted               int64  `json:"intel_deleted"`
	DrillsDeleted              int64  `json:"drills_deleted"`
	GraphIndexDeleted          int64  `json:"graph_index_deleted"`
	GraphEventsDeleted         int64  `json:"graph_events_deleted"`
	SnapshotsDeleted           int64  `json:"snapshots_deleted"`
	SandboxSnapshotDirsDeleted int    `json:"sandbox_snapshot_dirs_deleted"`
	ReportsDeleted             int64  `json:"reports_deleted"`
	EvidenceDeleted            int64  `json:"evidence_deleted"`
	CleanupWarning             string `json:"cleanup_warning,omitempty"`
	CleanupQueued              bool   `json:"cleanup_queued"`
	CleanupJobsQueued          int    `json:"cleanup_jobs_queued,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (may be nil)
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules

	companyMu sync.Mutex // serializes task/company-scope commits with live handle registration
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu sync.Mutex
	mu          sync.RWMutex
	tasks       map[string]*Task
	active      string
	trafficOn   bool // 流量捕获开关（默认关；settings.traffic_capture）
	llmRecOn    bool // LLM 录制开关（默认关；settings.llm_record）
	// 联网搜索开关与来源（默认关；settings.web_search_*）。brave-free 需要 braveKey；tavily 需要 tavilyKey。
	// webSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关。
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
	outboundProxy    string // 上网代理（检索/情报/自更新），空=回落 webSearchProxy→globalProxy
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on it becomes the MITM's upstream; when capture is off it is
	// injected into agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy string

	// projectIndexer 是项目投影异步消费者（artex-hs T10）。nil=链路未启用，
	// 此时 taskFromPG 不给 store 设 OnGraphChange 回调 = 原版三原语零改动路径。
	// 由 server.New 创建并 Start，Manager.Close 里 Stop（须在 pg.Close 之前）。
	projectIndexer *ProjectIndexer

	// r40：删除任务/项目的外部清理队列单通道 worker（对齐 Pojun cleanup_jobs）。
	cleanupWake   chan struct{}
	cleanupCancel context.CancelFunc
	cleanupWG     sync.WaitGroup

	// OnTaskTerminal 是任务终态钩子（artex-hs T18）：任务状态落库为终态
	// （done/failed/timeout）成功后异步派发 (taskID, status)，供「整项目收官
	// 自动写报告」等旁路功能消费。nil=链路未启用，emitTaskTerminal 首行短路
	// =原版零改动路径（注入范式同 bindGraphHook 的 OnGraphChange）。
	// 由 server.New 在 PG 就绪后装配。
	OnTaskTerminal func(taskID int64, status string)
	// terminalEmitted 记录本进程已派发过终态的任务（防重：同一任务重复落同一
	// 终态只 emit 一次；SetTaskStatus 是无条件 UPDATE 不像 Guarded 有 DB CAS，
	// 任务从终态改回运行态时清除标记，允许再次收官派发）。
	terminalEmitted sync.Map // int64 -> struct{}
	// autoReportMu 按项目串行化「终态→建报告 job」判定（T18）。并发双终态时
	// 两个钩子协程会各自查库都见全终态；互斥 + HasOpenProjectReport 在途检查
	// 把「查收官→入队」压成一个不交错的动作，后到者看到在途 job 直接跳过。
	autoReportMu sync.Map // int64(projectID) -> *sync.Mutex
	// projectSettleNudgeAt 记录「项目收官 → 唤起 reader」的上次触发时刻（V4-E）。
	// 同项目 60s 内只唤起一轮（并发收官/收官后复活再收官都会重复进钩子）。
	projectSettleNudgeAt sync.Map // int64(projectID) -> time.Time
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture      = "traffic_capture"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	// settingOutboundProxy 是「上网代理」：搜索引擎、漏洞情报同步、PoC 聚合、
	// 自更新这类**访问外网检索资源**的流量走它；渗透测试流量不走（那走 global_proxy）。
	// 兼容旧值：outbound 为空时回落到 web_search_proxy，再回落到 global_proxy。
	settingOutboundProxy = "outbound_proxy"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy = "global_proxy"
	settingWorkers     = "workers"
	settingLLMRecord   = "llm_record"
	// LLM 轮询(故障转移)。默认关闭——开启后走「全局激活配置」的 agent 在当前配置
	// 不可用(余额不足/key 失效/限流/服务异常)时自动切到下一个配置。
	// settingLLMPoolBindFallback 仅在轮询开启时有意义:默认关闭,即 agent/任务显式
	// 绑定了某个配置就只用它、失败即失败;开启后绑定的配置失败也会回落到轮询链。
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// 任务并发上限:开关 + 上限数。默认关闭;开启后默认上限 5(见 defaultConcurrencyLimit)。
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// 实验功能:noa 模型驱动上下文压缩(norma v0.4.0)。默认关闭——开启后平台接入的四类
	// agent(planner/worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction。
	// 每 run 读一次,切换只影响之后启动的 run。
	settingNoaCompaction       = "noa_compaction"
	settingNoaContextLimit     = "noa_context_limit"
	settingNoaNudgeMaxPct      = "noa_nudge_max_pct"
	settingNoaPreserveTokens   = "noa_preserve_recent_tokens"
	settingNoaMinCompressRange = "noa_min_compress_range"
	// 2026-12-15：流量保留天数已并入 storage_keep_days_traffic（存储管理），
	// 这里只留 host 白名单。
	settingTrafficKeepHosts = "traffic_keep_hosts"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend borrows the active LLM profile instead of its own
	// key, so it only works on an anthropic-format profile pointed at DeepSeek.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	// 默认开启（用户口径 2026-12-02）：全局额度是基线，所有运行中项目共享；
	// 管理员显式设为 false 才关闭。未配置时 limit=defaultConcurrencyLimit。
	if on != "" && strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	return n
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers 必须 >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] 数据库配置来源: %s", source)
	pg, err := pgdb.OpenWithDataDir(dsn, dir)
	if err != nil {
		return nil, err
	}
	// 机密统一来自 docker/.env：首次启动把 LLM key、搜索 key、情报 token、代理
	// 导入数据库（库里已有非空值就不动）。必须在下面的 LoadSettings 之前跑，
	// 否则本次启动读到的还是旧值。
	pg.SeedSecretsFromEnv()
	if err := pg.EnsureFindingRetestQueueSchema(); err != nil {
		log.Printf("[retest] 迁移 retest_prev_status 列失败（忽略）: %v", err)
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	// 一次性清理：task_intel_links 历史上没有指向 tasks 的外键，删任务不会级联，
	// 留下指向不存在任务的孤儿行（线上曾出现 task_id=54 这类残留）。幂等，
	// 每次启动跑一遍；新删除由 DeleteTaskCascadePrepared 的显式级联负责。
	if n, err := pg.CleanupOrphanTaskIntelLinks(context.Background()); err != nil {
		log.Printf("[intel] 清理孤儿勾连记录失败: %v", err)
	} else if n > 0 {
		log.Printf("[intel] 已清理孤儿勾连记录 %d 条", n)
	}
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
	if proxyAddr != "" {
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("归档流量暂存日志缺少任务 ID")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Archived/permanently deleted tasks are hidden from GetTask. A
				// restored task is visible and needs the staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			// 2026-12-15 用户口径：流量保留天数统一走存储管理「流量记录」
			// （storage_keep_days_traffic，与「清理过期」按钮 / 水位自动清理同一份），
			// **启动不再同步做全量清理**——22G 的 SQLite 上删 21 万条大事务会阻塞启动
			// 好几分钟（v0.4.24 实测卡死）。清理交给 storageCleanup（手动）与
			// autoCleanupIfNeeded（磁盘水位触发）。白名单 host 的过滤在 storage.go。
			m.traffic = tr
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	m.trafficOn = pg.GetBool(settingTrafficCapture, false)
	// LLM 录制开关（默认关）。录制器每次调用时读取此标志。
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	if v, ok, _ := pg.GetSetting(settingOutboundProxy); ok && strings.TrimSpace(v) != "" {
		m.outboundProxy = strings.TrimSpace(v)
	} else {
		// 老库没有 outbound_proxy：把旧的搜索代理当成上网代理，语义等价。
		m.outboundProxy = strings.TrimSpace(m.webSearchProxy)
	}
	// Global egress proxy (default: direct). When capture is on, feed it to the
	// MITM as its upstream so recorded traffic exits through it; when capture is
	// off, ProxyAddr hands it to agents directly (bash env / WebFetch).
	if v, ok, _ := pg.GetSetting(settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] 全局代理 %q 无效，已忽略: %v", m.globalProxy, err)
		}
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	m.startCleanupWorker()
	return m, nil
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (默认关；settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (默认关；settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// NoaRuntimeConfig 从 settings 读 4 个可调参数（0 = 未设置 = 用 norma 默认）。
func (m *Manager) NoaRuntimeConfig() *agent.NoaRuntimeConfig {
	if m == nil || m.pg == nil {
		return nil
	}
	return &agent.NoaRuntimeConfig{
		ModelContextLimit:    m.pg.GetInt(settingNoaContextLimit, 0),
		NudgeMaxPct:          m.pg.GetFloat(settingNoaNudgeMaxPct, 0),
		PreserveRecentTokens: m.pg.GetInt(settingNoaPreserveTokens, 0),
		MinCompressRange:     m.pg.GetInt(settingNoaMinCompressRange, 0),
	}
}

// LLMPoolEnabled reports whether LLM failover ("轮询") is on (默认关；
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (默认关：绑定即
// 独占，失败即失败). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.outboundProxyLocked()
}

// outboundProxyLocked 计算检索类流量应走的代理。调用方需持有 m.mu（读锁即可）：
// 上网代理优先，其次兼容旧的 web_search_proxy，最后回落到全局代理——全局代理的
// 语义是「所有出网流量」，检索流量自然包含在内。
func (m *Manager) outboundProxyLocked() string {
	if m.outboundProxy != "" {
		return m.outboundProxy
	}
	if m.webSearchProxy != "" {
		return m.webSearchProxy
	}
	return m.globalProxy
}

// OutboundProxy 返回「上网代理」的生效值（已按优先级回落）。
func (m *Manager) OutboundProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.outboundProxyLocked()
}

// SetOutboundProxy 保存上网代理。空字符串=清空（检索流量回落全局代理/直连）。
func (m *Manager) SetOutboundProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingOutboundProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.outboundProxy = raw
	m.mu.Unlock()
	return nil
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	// 自建 SearXNG：地址单独一项（设置页可改），缺地址时关掉工具而不是让
	// norma 在构造期报错——后者会把整个 agent 的构建搞崩，而用户只是没填地址。
	if backend == searxngBackend {
		if v, _, err := m.pg.GetSetting(settingSearxngURL); err == nil {
			o.SearxngURL = strings.TrimSpace(v)
		}
		if o.SearxngURL == "" {
			o.SearxngURL = defaultSearxngURL
		}
	}
	return o
}

// SearXNG 作为 web_search 的后端（norma 侧 backend="searxng"，见 third_party/norma）。
const (
	searxngBackend = "searxng"
	// settingSearxngURL 是实例地址（设置 → 网络搜索 → 来源选 SearXNG 后可改）。
	settingSearxngURL = "searxng_url"
	// defaultSearxngURL 是本机默认值：host 网络部署时 SearXNG 走宿主映射端口。
	// 与 docker-compose.hs.yml 的 ARTEX_SEARXNG_PORT 默认值保持一致（2026-12-08：
	// 实际部署里该端口是 8088，旧默认 18080 让「配了却搜不到」）。
	defaultSearxngURL = "http://127.0.0.1:8088"
)

// ensureSearxngSetting 在启动时把 SearXNG 地址落成一条可见的设置项。
// 已经有值（用户手改过）就绝不动。
func (s *Server) ensureSearxngSetting() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if v, has, err := s.m.pg.GetSetting(settingSearxngURL); err == nil && has && strings.TrimSpace(v) != "" {
		return
	}
	u := strings.TrimSpace(os.Getenv("ARTEX_SEARXNG_URL"))
	if u == "" {
		u = defaultSearxngURL
	}
	if err := s.m.pg.SetSetting(settingSearxngURL, u); err != nil {
		log.Printf("[searxng] 预填地址失败: %v", err)
		return
	}
	log.Printf("[searxng] 已预填搜索后端地址: %s", u)
}

// searxngURL 返回当前 SearXNG 地址（设置里空=默认本机实例）。设置页的
// 「测试搜索」与 agent 工具读同一份，避免两处各算一次。
func (s *Server) searxngURL() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultSearxngURL
	}
	if v, _, err := s.m.pg.GetSetting(settingSearxngURL); err == nil {
		if u := strings.TrimSpace(v); u != "" {
			return u
		}
	}
	return defaultSearxngURL
}

// deepSeekSearchCreds resolves the credentials the "deepseek" search backend
// borrows from the active LLM profile (it has no key of its own). Whether that
// profile can actually drive server-side search — DeepSeek exposes it only on
// the Anthropic-format endpoint — is deliberately NOT validated here: the UI
// states the requirement and the user decides. A profile that can't serve it
// simply fails at search time (or at the settings page's 测试 button), which is
// the same feedback every other backend gives for a bad key.
func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	p, err := m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", "", ""
	}
	return p.BaseURL, p.APIKey, p.Model
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		// 旧字段 web_search_proxy 现在等同「上网代理」：写新键并保持旧字段同步，
		// 避免老版本回滚后读到空配置。
		p := strings.TrimSpace(*proxy)
		if p != "" {
			if _, err := traffic.ValidateProxyURL(p); err != nil {
				return err
			}
		}
		if err := m.pg.SetSetting(settingOutboundProxy, p); err != nil {
			return err
		}
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.outboundProxy = p
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser 代理同步: 读取 MCP 列表失败: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	args := stripProxyArgs(decodeStrSlice(srv.Args))
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser 代理同步失败: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP 已挂捕获代理 %s (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP 已移除捕获代理配置")
	}
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	// Keep the browser MCP's egress in sync with the new global proxy too.
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) Close() error {
	if m.cleanupCancel != nil {
		m.cleanupCancel()
		m.cleanupWG.Wait()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		m.traffic.Close()
	}
	// 投影消费者须在 pg.Close 之前收尾：Stop 取消消费协程并 flush 在途批次
	// （flush 用 DB 连接）。放在 traffic 之后、pg 之前。
	if m.projectIndexer != nil {
		m.projectIndexer.Stop()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(m *Manager, pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	// 项目投影回调注入（T10）：仅当任务已挂项目且 indexer 已启用。
	// 1:1 映射在此闭合：store 按 pt.ExplorationID 构造、与任务同生命周期
	// （每任务一个 handle，见调用点），闭包直接捕获 pt.ID 作 taskID——消费侧
	// 零归属查询。运行期挂/摘项目不改这个回调（避免与运行中协程的字段读
	// 竞争），只做缓存失效；补账走 RebuildProjectIndex。不设回调 = nil =
	// 三原语逐字节原版路径（原版任务恒此路径，零回归）。
	m.bindGraphHook(store, pt)
	return &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		ProjectID:  cloneInt64Ptr(pt.ProjectID),
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), PriorityRank: pt.PriorityRank, QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		CoverageEnabled:  pt.CoverageEnabled,
		ReaderVisible:    pt.ReaderVisible,
		ScopeEnforce:     pt.ScopeEnforce,
		ScopeAutoApprove: pt.ScopeAutoApprove,
		HoneypotMode:     pt.HoneypotMode, SandboxEnabled: pt.SandboxEnabled, MaxIntents: pt.MaxIntents, MaxTotalTokens: pt.MaxTotalTokens,
		MaxTargetRequests: pt.MaxTargetRequests, MaxNoProgressSeconds: pt.MaxNoProgressSeconds,
		BudgetExhaustedReason: pt.BudgetExhaustedReason,
		BudgetExempt:          pt.BudgetExempt,
		FirstRunAt:            unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guardForManager(m, ic), notify: make(chan struct{}, 1),
	}
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
	})
	return task, nil
}

// SetTaskReaderVisible 改单个任务的【阅读者可视性】，同时刷库与内存快照。
//
// 为什么要经过 Manager 而不是直接写 pg：taskDTO 读的是内存里的 lifecycle
// 快照，只改库会让页面上那颗眼睛图标点完不动（要等重启或重新加载任务）。
// 返回更新后的内存任务，handler 直接拿它出 DTO。
func (m *Manager) SetTaskReaderVisible(taskID string, visible bool) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	if _, err := m.pg.SetTaskReaderVisible(id, visible); err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.ReaderVisible = visible
	})
	return task, nil
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = 不限时).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	t := taskFromPG(m, pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// their 主 Agent 对话 keeps running on the chain after the task finishes.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	// 终态任务不重开额度阻塞意图:任务已经没有 worker 在跑,重开只会把它们从
	// blocked 挪到 open——那里既没人执行,也不再满足「重跑意图」的可重跑条件,
	// 反而变成死状态。终态任务想接着跑,走重跑意图/新增目标,那条路会把任务重新
	// admit 回运行态。
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := taskFromPG(m, pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPaused(n, paused); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var priorityRank sql.NullInt64
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    priority_rank=CASE
	        WHEN $3 AND $2 NOT IN ('done','failed','timeout') THEN priority_rank
	        ELSE NULL
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    first_run_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE deadline_at
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at, priority_rank`, n, status, queued, mode, preservePosition, expectedStatus).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt, &priorityRank)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.PriorityRank = 0
			if priorityRank.Valid {
				state.PriorityRank = priorityRank.Int64
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ForcePausedInMemory 把单个任务的内存生命周期对齐为「暂停」。
// 项目恢复时 DB 已确认这些任务 paused=true（ProjectPausedTaskIDs 查出来的），
// 但内存可能因批量 SQL 未逐条同步而仍是 queued——admitTaskWhen 的 requirePaused
// 检查读内存，不一致就会报「仅已暂停的任务可以继续」，任务永远拉不起来。
func (m *Manager) ForcePausedInMemory(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(st *taskLifecycleState) {
			st.Paused = true
			st.Queued = false
			st.QueuedAt = 0
			st.PriorityRank = 0
		})
	}
}

// SyncProjectQueuedPausedInMemory 把内存中该项目「排队中」的任务同步为暂停态。
// 与 DB.PauseQueuedTasksByProject 的批量落库配对：resolvedTaskStatus 读内存快照，
// 只改库不改内存会让界面继续显示「排队中」。
func (m *Manager) SyncProjectQueuedPausedInMemory(projectID int64) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, t := range m.tasks {
		if t == nil || t.ProjectID == nil || *t.ProjectID != projectID {
			continue
		}
		if t.Queued && !isTerminalStatus(t.Status) {
			t.updateLifecycle(func(st *taskLifecycleState) {
				st.Paused = true
				st.Queued = false
				st.PriorityRank = 0
				// 刻意保留 QueuedAt：它是「这个任务入过队」的证据，
				// resolvedTaskStatus 靠它区分「项目暂停」与「仅创建不执行（待发车）」。
			})
			n++
		}
	}
	return n
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode, newStatus string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, queued=false, queued_at=NULL, priority_rank=NULL,
		    status=CASE WHEN status='running' THEN 'created' ELSE status END
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,''), status`, n).Scan(&mode, &newStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
			state.PriorityRank = 0
			state.QueueMode = mode
			// 状态归一化（2026-12-24）：暂停任务不再保留持久化的 running，
			// 与 #83/#90/#106 的 created+paused 约定一致，消除 running+paused 矛盾行。
			state.Status = newStatus
		})
	}
	m.mu.Unlock()
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			state.PriorityRank = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// AddTaskToPriorityQueue puts a queued task into the priority admission queue.
// Callers must serialize with admission/reconcile (Server.concMu).
func (m *Manager) AddTaskToPriorityQueue(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	rank, err := m.pg.AddTaskToPriorityQueue(n)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.PriorityRank = rank
		})
	}
	m.mu.Unlock()
	return rank, nil
}

// RemoveTaskFromPriorityQueue clears a task's priority marker without changing
// its queued state. Callers must serialize with admission/reconcile.
func (m *Manager) RemoveTaskFromPriorityQueue(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.RemoveTaskFromPriorityQueue(n); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.PriorityRank = 0
		})
	}
	m.mu.Unlock()
	return nil
}

// ReorderPriorityQueue rewrites priority ranks to the given order (1..N).
// Callers must serialize with admission/reconcile.
func (m *Manager) ReorderPriorityQueue(ids []string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	nums := make([]int64, len(ids))
	for i, id := range ids {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return err
		}
		nums[i] = n
	}
	if err := m.pg.ReorderTaskPriorityQueue(nums); err != nil {
		return err
	}
	m.mu.Lock()
	for i, id := range ids {
		if t := m.tasks[id]; t != nil {
			rank := int64(i + 1)
			t.updateLifecycle(func(state *taskLifecycleState) {
				state.PriorityRank = rank
			})
		}
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = 不限).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.

func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.Queued = false
			state.QueuedAt = 0
			state.PriorityRank = 0
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	// 终态 DB 写入成功且本次赢得转换（Guarded CAS 通过）→ 派发终态钩子。
	m.emitTaskTerminal(n, status)
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatus(n, status); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				state.Paused = false
				state.Queued = false
				state.QueuedAt = 0
				state.PriorityRank = 0
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	// DB 写入成功后的唯一收口点。非终态时 emitTaskTerminal 内部判 IsTerminal
	// 并清除防重标记（允许重新收官），无额外开销。
	m.emitTaskTerminal(n, status)
	return nil
}

// emitTaskTerminal 是任务终态钩子的唯一派发口（T18）：全仓只有三处写终态
// （engine.go goalless-done / engine.go planner-done / engine_timeout.go
// done|timeout），全部经 SetTaskStatus 或 SetTaskStatusGuarded 进来，因此挂
// 在这两个收口方法上即可「防漏」；用 sync.Map 的 LoadOrStore 做「防重」——
// 同一任务在本进程内只派发一次终态（重复落同一终态、或 Guarded 失败后再次
// 尝试都不二次触发）。任务从终态回到非终态（继续/追问复活）时清除标记，
// 让它再次收官能重新派发。
//
// 派发是异步的（goroutine + recover），绝不能在 taskStateMu 内同步跑钩子逻辑：
// 钩子要查库、要起报告 job，慢查询会把所有任务的状态写入串行卡住。nil 钩子
// 首行短路 = 原版零行为。
func (m *Manager) emitTaskTerminal(taskID int64, status string) {
	hook := m.OnTaskTerminal
	if !pgdb.IsTerminal(status) {
		// 非终态：清掉可能存在的标记，使该任务后续真正收官时仍能派发一次。
		m.terminalEmitted.Delete(taskID)
		return
	}
	if hook == nil {
		return
	}
	if _, loaded := m.terminalEmitted.LoadOrStore(taskID, struct{}{}); loaded {
		return // 本进程已为该任务派发过终态
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[terminal-hook] task %d (%s) 钩子 panic（已吞）: %v", taskID, status, r)
			}
		}()
		hook(taskID, status)
	}()
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		// 任务行已经不在了（重复删除、或有人直接删库）。以前这里直接返回，
		// 工作区目录与 transcript 就永远留在盘上——线上出现过 41 个无主任务
		// 目录正是这个分支造成的。现在按 taskID 尽力清掉工作区（transcript
		// 需要 exploration_id，没有行就拿不到，只能留给人工/巡检）。
		if opts.DeleteFiles {
			if dir := filepath.Join(m.dir, "tasks", id); dir != "" {
				if _, statErr := os.Lstat(dir); statErr == nil {
					if rmErr := os.RemoveAll(dir); rmErr != nil {
						log.Printf("[task-delete] task %s 行已不存在，清理工作区失败: %v", id, rmErr)
					} else {
						result.FilesDeleted = true
						log.Printf("[task-delete] task %s 行已不存在，已按 id 清理孤儿工作区 %s", id, dir)
					}
				}
			}
		}
		if opts.DeleteSandboxSnapshots {
			snapDir := filepath.Join(m.dir, "audit", "sandbox", "task-"+id)
			if _, statErr := os.Lstat(snapDir); statErr == nil {
				result.SandboxSnapshotDirsDeleted = countSandboxSnapshotDirs(snapDir)
				if rmErr := os.RemoveAll(snapDir); rmErr != nil {
					log.Printf("[task-delete] task %s 行已不存在，清理沙箱快照失败: %v", id, rmErr)
				}
			}
		}
		log.Printf("[task-delete] task %s 不存在（可能已被删除）；options=%+v 未做级联清理", id, opts)
		m.forgetTask(id, n)
		return result, nil
	}

	tFileStage := time.Now()
	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles || opts.DeleteSandboxSnapshots {
		var extraPaths []string
		if opts.DeleteSandboxSnapshots {
			snapDir := filepath.Join(m.dir, "audit", "sandbox", "task-"+id)
			if _, statErr := os.Lstat(snapDir); statErr == nil {
				result.SandboxSnapshotDirsDeleted = countSandboxSnapshotDirs(snapDir)
				extraPaths = append(extraPaths, snapDir)
			}
		}
		fileStage, err = stageTaskFilesExt(m.dir, id, registered.ExplorationID, opts.DeleteFiles, extraPaths)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted && opts.DeleteFiles
		// 即使只勾了「沙箱快照」，暂存/后台清理阶段也复用 fileStage。
		if opts.DeleteSandboxSnapshots {
			result.FilesDeleted = result.FilesDeleted || fileStage.deleted
		}
	}

	log.Printf("[task-delete] task %s 暂存工作区耗时 %s", id, time.Since(tFileStage).Round(time.Millisecond))
	// r40：外部清理全部改为异步作业（对齐 Pojun cleanup_jobs）。流量删除不再
	// 在 PostgreSQL 事务里执行，LLM 记录按 task_id 索引分批删，暂存目录由
	// files 作业后台 RemoveAll；数据库事务只删任务行并入队，毫秒级提交。
	var trafficStage *traffic.HostDeleteStage // 保留给 rollbackTaskDelete 的兼容参数；异步路径恒为 nil
	queueCleanup := opts.DeleteLLMRecords || (opts.DeleteTraffic && m.traffic != nil) || (fileStage != nil && fileStage.deleted)
	fileStageDir := ""
	if fileStage != nil && fileStage.deleted {
		fileStageDir = fileStage.stageDir
	}

	tDBCascade := time.Now()
	dbResult, err := m.pg.DeleteTaskCascadeOptions(
		n, pgdb.TaskDeleteOptions{
			DeleteAssets:       opts.DeleteAssets,
			DeleteFindings:     opts.DeleteFindings,
			DeleteLLMRecords:   opts.DeleteLLMRecords,
			DeleteIntel:        opts.DeleteIntel,
			DeleteProjectGraph: opts.DeleteProjectGraph,
			DeleteReports:      opts.DeleteReports,
			DeleteEvidence:     opts.DeleteEvidence,
			QueueCleanup:       queueCleanup,
			QueueTraffic:       opts.DeleteTraffic && m.traffic != nil,
			FileStageDir:       fileStageDir,
		},
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	log.Printf("[task-delete] task %s 数据库级联耗时 %s（流量 %d 条）", id, time.Since(tDBCascade).Round(time.Millisecond), result.TrafficDeleted)
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted
	result.IntelDeleted = dbResult.IntelDeleted
	result.DrillsDeleted = dbResult.DrillsDeleted
	result.GraphIndexDeleted = dbResult.GraphIndexDeleted
	result.GraphEventsDeleted = dbResult.GraphEventsDeleted
	result.SnapshotsDeleted = dbResult.SnapshotsDeleted
	result.ReportsDeleted = dbResult.ReportsDeleted
	result.CleanupQueued = dbResult.CleanupQueued
	result.CleanupJobsQueued = len(dbResult.CleanupJobIDs)

	// 报告产物与证据目录在 DB 提交之后删：事务回滚时不能已经动过磁盘。
	// 删不掉只记警告，不回滚——记录已经没了，重建文件没有意义。
	var fileCleanupErrs []string
	for _, path := range dbResult.ReportFilePaths {
		if err := removeReportArtifacts(m.dir, path); err != nil {
			fileCleanupErrs = append(fileCleanupErrs, err.Error())
		}
	}
	for _, fid := range dbResult.EvidenceFindingIDs {
		dir := filepath.Join(m.dir, "report_assets", "evidence", strconv.FormatInt(fid, 10))
		// 只有目录真的存在才计入删除数，RemoveAll 对不存在的路径也返回 nil，
		// 直接计数会把「本来就没有截图」的漏洞算成已删目录。
		if _, statErr := os.Lstat(dir); statErr != nil {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			fileCleanupErrs = append(fileCleanupErrs, fmt.Sprintf("删证据目录 %s: %v", dir, err))
			continue
		}
		result.EvidenceDeleted++
	}
	if len(fileCleanupErrs) > 0 {
		result.CleanupWarning = strings.Join(fileCleanupErrs, "; ")
	}

	// r40：文件暂存目录的 RemoveAll 已入队 cleanup_jobs（files 作业）；进程崩溃
	// 由启动恢复处理，事务提交后只需唤醒后台清理 worker。
	if result.CleanupQueued {
		m.wakeCleanup()
	}
	m.forgetTask(id, n)
	// 一行审计：删除是破坏性操作，事后要能回答「勾了哪些、实际删了多少」。
	// 线上那次「勾了全部却只掉了 DB 行」正是因为这条日志不存在。
	log.Printf("[task-delete] task %s options=%+v → assets=%d(detach %d) findings=%d(intel %d drills %d idx %d ev %d snap %d) cleanup_queued=%v jobs=%d",
		id, opts, result.AssetsDeleted, result.AssetsDetached, result.FindingsDeleted,
		result.IntelDeleted, result.DrillsDeleted, result.GraphIndexDeleted,
		result.GraphEventsDeleted, result.SnapshotsDeleted, result.CleanupQueued, result.CleanupJobsQueued)
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

const taskDeleteStageJournalName = "journal.json"

type taskDeleteStageJournal struct {
	Version       int              `json:"version"`
	TaskID        string           `json:"task_id"`
	ExplorationID int64            `json:"exploration_id"`
	Moves         []stagedTaskPath `json:"moves"`
}

// stageTaskFiles atomically renames the task workspace and owned transcripts to
// a same-filesystem staging directory. The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64, extraPaths ...string) (*taskFileDeleteStage, error) {
	return stageTaskFilesExt(dataDir, taskID, explorationID, true, extraPaths)
}

// countSandboxSnapshotDirs counts timestamp snapshot directories under a
// task's audit/sandbox/task-<id> tree (best effort, for deletion reporting).
func countSandboxSnapshotDirs(taskSnapDir string) int {
	count := 0
	_ = filepath.WalkDir(taskSnapDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if path == taskSnapDir {
			return nil
		}
		if _, statErr := os.Stat(filepath.Join(path, "manifest.json")); statErr == nil {
			count++
		}
		return nil
	})
	return count
}

func stageTaskFilesExt(dataDir, taskID string, explorationID int64, includeWorkspace bool, extraPaths []string) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	if includeWorkspace {
		taskDir := filepath.Join(dataDir, "tasks", taskID)
		if _, err := os.Lstat(taskDir); err == nil {
			targets = append(targets, taskDir)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	// 风险材料物理隔离目录在任务工作区之外，删除任务时一并清理。
	if taskIDInt, perr := strconv.ParseInt(taskID, 10, 64); perr == nil && taskIDInt > 0 {
		quarantineDir := artifactcheck.QuarantineRoot(dataDir, taskIDInt)
		if _, err := os.Lstat(quarantineDir); err == nil {
			targets = append(targets, quarantineDir)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	for _, extra := range extraPaths {
		if extra == "" {
			continue
		}
		if _, err := os.Lstat(extra); err == nil {
			targets = append(targets, extra)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	for _, source := range targets {
		staged := filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", len(stage.moves), filepath.Base(source)))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{Source: source, Staged: staged})
	}
	// 持久化恢复日志：进程在 PostgreSQL 提交前后退出时，启动恢复可据此决定
	// 回滚到原路径还是把暂存目录彻底删掉（对齐 Pojun 的 .delete-staging journal）。
	journal := taskDeleteStageJournal{Version: 1, TaskID: taskID, ExplorationID: explorationID, Moves: stage.moves}
	if b, jerr := json.Marshal(journal); jerr == nil {
		if werr := os.WriteFile(filepath.Join(stage.stageDir, taskDeleteStageJournalName), b, 0o600); werr != nil {
			cause := fmt.Errorf("write task delete stage journal: %w", werr)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := os.RemoveAll(s.stageDir)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.Source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.Source, err))
			continue
		}
		if err := os.Rename(move.Staged, move.Source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.Source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// 置顶任务优先，组内按置顶时间倒序；普通任务按 id 倒序。m.tasks 是 map，
	// 每次轮询都必须重排，id 则为同刻创建任务提供稳定且唯一的兜底顺序。
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "人新增了 N 个目标：…" instead of the planner having to spot new open goals in
// the overview. One call → one trigger event (set_goals 的一次批量算一条，不逐条刷屏).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent, or by cross-task orchestration — then wakes the
// planner, so the next round is told "人新增了 N 条战略提示：…" and looks at them
// directly instead of having to spot the new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted records that the human deleted a goal (via 总览的目标管理), then
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal (via 总览的目标管理), then wakes
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyScopeApproved records that a pending task scope row was approved by a
// human and wakes the planner with the concrete scope summary, so it immediately
// schedules testing for the newly approved range instead of waiting for the next
// unrelated wake-up. Survives an early-returning terminal round like other triggers.
func (t *Task) NotifyScopeApproved(detail string) {
	t.NotifyScopeChange("scope_approved", detail)
}

// NotifyScopeChange wakes the planner with the concrete scope change (added /
// approved / removed / rejected) so it can immediately schedule testing for a
// new scope or stop/steer out-of-scope running intents after a removal.
func (t *Task) NotifyScopeChange(kind, detail string) {
	detail = strings.TrimSpace(detail)
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: kind, Detail: detail})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyAssetChange wakes the planner when an operator adds or removes a manual
// test asset. A test asset is an explicit target source (not a scope); the
// trigger carries the asset label so the planner can decide whether to test it
// or recall intents that depended on it.
func (t *Task) NotifyAssetChange(kind, detail string) {
	detail = strings.TrimSpace(detail)
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: kind, Detail: detail})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyPolicySync records a realtime target/constraint sync change and wakes the
// planner so the next round explicitly sees the updated policy snapshot.
func (t *Task) NotifyPolicySync(detail string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "policy_sync", Detail: strings.TrimSpace(detail)})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = 删除原因), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}

// ApplyTaskTemplate 把任务模板写进一个已存在任务（库 + 内存）。
//
// 只有「还没起跑」的任务才允许换 goal：goal 决定 goal 节点与整轮规划，跑到一半
// 换等于目标与图对不上账。描述/分类是元信息，任何时候都可以跟模板走。
// 内存里的 t.Goal 由引擎每轮规划时直接读，这里只在任务未运行时写，避免竞态。
// 运行时目标同步走 SetTaskGoalLive（项目同步/目标实时更新）。
func (m *Manager) ApplyTaskTemplate(taskID, description, goal string, categoryID *int64, applyGoal bool) error {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil
	}
	if err := m.pg.ApplyTaskTemplateToTask(id, description, goal, categoryID, applyGoal); err != nil {
		return err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil
	}
	m.mu.Lock()
	task.Description = description
	if applyGoal {
		task.Goal = goal
	}
	m.mu.Unlock()
	return nil
}

// TaskGoalValue reads the task's current top-level goal text under Manager.mu.
func (m *Manager) TaskGoalValue(taskID string) string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[taskID]; t != nil {
		return t.Goal
	}
	return ""
}

// SetTaskGoalLive updates a task's top-level goal in DB + memory. Unlike
// ApplyTaskTemplate this is explicitly for runtime goal sync (project sync /
// started tasks); callers also broadcast the latest goal/constraint snapshot.
func (m *Manager) SetTaskGoalLive(taskID, goal string) error {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil
	}
	if err := m.pg.ApplyTaskTemplateToTask(id, "", goal, nil, true); err != nil {
		return err
	}
	m.mu.Lock()
	if task := m.tasks[taskID]; task != nil {
		task.Goal = goal
	}
	m.mu.Unlock()
	return nil
}
