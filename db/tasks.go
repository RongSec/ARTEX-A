package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"` // 可选任务名称;空=未命名
	CategoryID    *int64     `json:"category_id,omitempty"`
	CategoryName  string     `json:"category_name,omitempty"`
	Pinned        bool       `json:"pinned"`
	PinnedAt      *time.Time `json:"pinned_at,omitempty"`
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	// ProjectID 是 artex-hs 二开的可选项目归属（T05）；nil=无项目，全链路行为与原版一致。
	ProjectID *int64     `json:"project_id,omitempty"`
	Status    string     `json:"status"`
	Paused    bool       `json:"paused"`
	Queued    bool       `json:"queued"`
	QueuedAt  *time.Time `json:"queued_at,omitempty"`
	// PriorityRank 非空=在优先队列中的位置（越小越先），普通排队为 NULL/0。
	PriorityRank int64  `json:"priority_rank,omitempty"`
	QueueMode    string `json:"queue_mode,omitempty"`
	LLMProfileID *int64 `json:"llm_profile_id,omitempty"`
	// Task-level ordered LLM chain. LLMProfileID remains the compatibility alias
	// for ActiveLLMProfileID while older API clients still send one profile id.
	LLMProfileIDs      []int64    `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64     `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64      `json:"-"`
	LLMFailoverState   string     `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string     `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64    `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64    `json:"company_ids,omitempty"`
	ParentRef          string     `json:"parent_ref,omitempty"` // 父任务 id(编排 spawn 记录;空=顶层)
	CreatedAt          time.Time  `json:"created_at"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"` // 进入终态(done/failed/timeout)的时刻;非终态为 nil
	// 任务级超时(见 docs/任务级超时与收尾设计.md)。
	TimeoutSeconds int        `json:"timeout_seconds"`        // 0=不限时
	FirstRunAt     *time.Time `json:"first_run_at,omitempty"` // 首次真正开始运行的时刻(非 created_at);nil=尚未运行
	DeadlineAt     *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds;nil=不限或未运行
	// planner 心跳触发间隔(秒)：距上轮 plan 结束/任务开始满该值且期间无触发 → 触发一轮。
	// 下限=默认=300(5min)，低于一律抬到 300(在 CreateTask 归一)。见 docs/planner-trigger-impl-plan.md
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// CoverageEnabled 是「资产覆盖度功能」总开关(默认 true)。false 时：不计算/不展示测试
	// 覆盖度、不自动累积 task_scope(source=auto)、不给 agent 开放 add_task_scope/
	// list_untested_assets、态势里不注入 coverage 块(scope 字段仍保留)。company 关联
	// (task_scope kind=company)与此开关无关，永不受影响。见 db/task_scope.go。
	CoverageEnabled bool `json:"coverage_enabled"`
	// AutoReport 是任务级「完成后自动生成报告」开关（R5，默认关）。任务终态
	// 钩子据此建 task 级报告 job；叠加语义：勾了就一定出该任务报告（与项目
	// 的 auto_report / auto_report_tasks 无关）。
	AutoReport bool `json:"auto_report"`
	// ReaderVisible 是任务级的【阅读者可视性】覆盖（默认跟随项目开关；
	// 改项目会连带写一遍本列）。
	ReaderVisible bool `json:"reader_visible"`
	// 蜜罐对抗模式与任务级硬预算（v0.4.48）。timeout_seconds 复用为墙钟上限。
	// ScopeEnforce 是任务级「范围硬边界」开关（独立于 honeypot_mode）。
	ScopeEnforce bool `json:"scope_enforce"`
	// ScopeAutoApprove 是任务级范围扩张审批策略覆盖（standard/strict）；
	// 空串=继承所属项目，项目为空再继承系统全局策略。
	ScopeAutoApprove string `json:"scope_auto_approve"`
	HoneypotMode     string `json:"honeypot_mode"`
	// SandboxEnabled 是任务级运行时沙箱/egress 开关（r37 起独立于 honeypot_mode）。
	SandboxEnabled        bool   `json:"sandbox_enabled"`
	MaxIntents            int    `json:"max_intents"`
	MaxTotalTokens        int64  `json:"max_total_tokens"` // stored in legacy max_input_tokens column; now total tokens (input+output)
	MaxTargetRequests     int    `json:"max_target_requests"`
	MaxNoProgressSeconds  int    `json:"max_no_progress_seconds"`
	BudgetExhaustedReason string `json:"budget_exhausted_reason,omitempty"`
	BudgetExempt          bool   `json:"budget_exempt,omitempty"`
}

// ErrTaskProjectNotFound 拒绝把任务挂到不存在的项目 id 上（T05）。
var ErrTaskProjectNotFound = errors.New("project not found")

// TaskDeleteResult reports optional related-data cleanup performed in the same
// transaction as the task/exploration delete.
type TaskDeleteResult struct {
	AssetsDeleted      int64
	AssetsDetached     int64
	FindingsDeleted    int64
	LLMRecordsDeleted  int64
	IntelDeleted       int64 // task_intel 行
	DrillsDeleted      int64 // reader_drills 行（本任务发起或引用本任务）
	GraphIndexDeleted  int64 // project_index 投影行
	GraphEventsDeleted int64 // project_graph_events 事件行
	SnapshotsDeleted   int64 // 随漏洞删除、且无其他漏洞引用的流量证据快照
	ReportsDeleted     int64 // reports 行（scope=task ∧ task_ids=本任务）
	// ReportFilePaths 是已删报告行的产物路径,由调用方在事务提交后删除磁盘文件。
	ReportFilePaths []string
	// EvidenceFindingIDs 是需要清理 report_assets/evidence 目录的漏洞 id。
	EvidenceFindingIDs []int64
	// CleanupQueued 表示流量/LLM/文件清理已写入 cleanup_jobs，由后台 worker 执行。
	CleanupQueued bool
	CleanupJobIDs []int64
}

// TaskDeleteOptions 是任务拆除的完整开关集。比旧的三参数版本多两个开关：
//   - DeleteIntel：task_intel（情报表）与 reader_drills（下钻审计）。这两张表
//     没有指向 tasks 的外键，不显式删就是永久孤儿行。
//   - DeleteProjectGraph：project_index / project_graph_events（项目图谱投影）。
//     同理无外键，任务删掉后节点 id 指向不存在的 exploration，项目图谱会悬空。
//
// Prepare 与旧版语义一致：在 PostgreSQL 事务内、asset/anchor 写者被排除后执行，
// 只能做可回滚的外部暂存（流量、工作区目录）。
type TaskDeleteOptions struct {
	DeleteAssets       bool
	DeleteFindings     bool
	DeleteLLMRecords   bool
	DeleteIntel        bool
	DeleteProjectGraph bool
	// DeleteReports 删除该任务的报告记录（reports.scope='task' ∧ task_ids=本任务）,
	// 并把产物路径回传给调用方做磁盘清理——文件不在事务里删，避免回滚后
	// 记录还在而文件没了。
	DeleteReports bool
	// DeleteEvidence 回传该任务全部漏洞 id,调用方据此删除 report_assets/evidence/<fid>/
	// 目录。证据图是 findings 的附属文件,库行随 findings 级联,但目录不会。
	DeleteEvidence bool
	Prepare        func(TaskDeletePreparation) error
	// QueueCleanup 为 true 时，流量删除、LLM 记录删除和文件暂存目录清理不在事务内
	// 同步执行，而是在同一事务里写入 cleanup_jobs，由后台 worker 执行（r40）。
	QueueCleanup bool
	QueueTraffic bool
	// FileStageDir 是已 rename 的任务文件暂存目录；QueueCleanup 时入队 files 作业。
	FileStageDir string
}

// TaskDeletePreparation is produced inside the PostgreSQL deletion transaction
// after asset and anchor writers have been excluded. Prepare callbacks may use
// TrafficHosts to stage an external traffic deletion before PostgreSQL commits.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
	Tx            *sql.Tx
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// 单一真源，替换散落各处的 done/failed 硬编码判定。
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = 不限时); deadline_at is
// stamped later at first real run (see engine), not here.
// MinPlanHeartbeatSeconds 是 planner 心跳间隔的下限 = 默认 = 10min。
// 低于它(含缺省 0 / 负值 / 误配的小值)一律抬到 10min，防止把 planner 打爆。
const MinPlanHeartbeatSeconds = 600

// MaxTaskSourceCount bounds the amount of live inherited context one task can
// pull into every planner/main-agent prompt. Inheritance is intentionally direct
// only; keeping the fan-in bounded also prevents a single create request from
// multiplying graph and asset-context queries without limit.
const MaxTaskSourceCount = 8

// MaxTaskCompanyCount bounds the number of company asset scopes attached to a
// task. Company scopes are prompt context, and their currently attributed
// assets are snapshotted into the task at creation time.
const MaxTaskCompanyCount = 32

const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates IDs and removes duplicates while retaining
// the user's first-seen order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

func normalizeHeartbeat(sec int) int {
	if sec < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return sec
}

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains the task data that must be committed atomically
// with the task/exploration row.
type TaskCreateOptions struct {
	// ProjectID 挂项目（artex-hs T05）；nil=不挂，行为与基线完全一致。
	ProjectID            *int64
	Name                 string // 可选任务名称;空=未命名
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	// CoverageEnabled 是「资产覆盖度功能」开关;nil=默认开(true)，让不关心该开关的创建
	// 路径(编排 spawn、老 API)沿用原行为。仅 web 创建任务时可显式传 false 关闭。
	CoverageEnabled *bool
	// AutoReport 是任务级「完成后自动生成报告」开关（R5；默认 false）。叠加
	// 语义：勾了就一定出该任务报告。
	AutoReport bool
	// InterceptRules 是任务级资产拦截规则,创建时随任务在同一事务内写入 task_intercept_rules。
	InterceptRules []TaskInterceptRuleInput
	// ScopeEnforce 是任务级范围硬边界开关；nil=按旧兼容（蜜罐模式非 off 则开启）。
	ScopeEnforce *bool
	// ScopeAutoApprove 任务级范围扩张审批策略覆盖；空串=继承项目/全局。
	ScopeAutoApprove string
	// 蜜罐对抗模式与硬预算（0=使用蜜罐政策默认值，负值归一为 0）。
	HoneypotMode string
	// SandboxEnabled 独立控制运行时沙箱 + egress；nil=旧兼容（honeypot_mode 非 off 即开启）。
	SandboxEnabled       *bool
	MaxIntents           int
	MaxTotalTokens       int64
	MaxTargetRequests    int
	MaxNoProgressSeconds int
}

// CreateTaskWithOptions creates an exploration, task, direct source relations,
// and the ordered task LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	// 项目归属先校验存在性（FK 也会挡，但提前挡给出可行动的 400 语义而非 500）。
	if opts.ProjectID != nil {
		var projExists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1)`, *opts.ProjectID).Scan(&projExists); err != nil {
			return nil, err
		}
		if !projExists {
			return nil, fmt.Errorf("%w: %d", ErrTaskProjectNotFound, *opts.ProjectID)
		}
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return nil, err
	}
	opts.CompanyIDs = companyIDs
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return nil, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, _ := json.Marshal(map[string]any{
		"summary":     "任务起点：" + description + "；目标：" + goal,
		"description": description,
		"goal":        goal,
	})
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return nil, err
	}
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	if opts.MaxIntents < 0 {
		opts.MaxIntents = 0
	}
	if opts.MaxTotalTokens < 0 {
		opts.MaxTotalTokens = 0
	}
	if opts.MaxTargetRequests < 0 {
		opts.MaxTargetRequests = 0
	}
	if opts.MaxNoProgressSeconds < 0 {
		opts.MaxNoProgressSeconds = 0
	}
	if opts.HoneypotMode == "" {
		opts.HoneypotMode = "off"
	}
	scopeAutoApprove, ok := NormalizeScopeAutoApproveOverride(opts.ScopeAutoApprove)
	if !ok {
		return nil, fmt.Errorf("invalid scope_auto_approve: must be standard, strict or empty")
	}
	opts.ScopeAutoApprove = scopeAutoApprove
	scopeEnforce := opts.HoneypotMode != "off"
	if opts.ScopeEnforce != nil {
		scopeEnforce = *opts.ScopeEnforce
	}
	sandboxEnabled := opts.HoneypotMode != "off"
	if opts.SandboxEnabled != nil {
		sandboxEnabled = *opts.SandboxEnabled
	}
	opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
	coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
	var categoryName string
	if opts.CategoryID != nil {
		if *opts.CategoryID <= 0 {
			return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
		}
		if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
			if err == sql.ErrNoRows {
				return nil, ErrTaskCategoryNotFound
			}
			return nil, err
		}
	}
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	t := &Task{
		ProjectID: opts.ProjectID,
		Name:      opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:  append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:  append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), opts.CompanyIDs...),
		TimeoutSeconds: opts.TimeoutSeconds, PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		CoverageEnabled: coverageEnabled, AutoReport: opts.AutoReport, ScopeEnforce: scopeEnforce,
		ScopeAutoApprove: opts.ScopeAutoApprove,
		HoneypotMode:     opts.HoneypotMode, SandboxEnabled: sandboxEnabled, MaxIntents: opts.MaxIntents, MaxTotalTokens: opts.MaxTotalTokens,
		MaxTargetRequests: opts.MaxTargetRequests, MaxNoProgressSeconds: opts.MaxNoProgressSeconds,
	}
	if err := tx.QueryRow(`
INSERT INTO tasks(project_id, name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, coverage_enabled, auto_report, reader_visible, scope_enforce, honeypot_mode, sandbox_enabled, max_intents, max_input_tokens, max_target_requests, max_no_progress_seconds, scope_auto_approve)
VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8,$9,$10,$11,
        COALESCE((SELECT reader_visible FROM projects WHERE id=$1), false), $12, $13,$14,$15,$16,$17,$18,$19)
RETURNING id, status, paused, created_at, reader_visible`, opts.ProjectID, opts.Name, opts.CategoryID, description, goal, expID, active, opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, coverageEnabled, opts.AutoReport, scopeEnforce, opts.HoneypotMode, sandboxEnabled, opts.MaxIntents, opts.MaxTotalTokens, opts.MaxTargetRequests, opts.MaxNoProgressSeconds, opts.ScopeAutoApprove).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt, &t.ReaderVisible); err != nil {
		return nil, err
	}
	if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
		return nil, err
	}
	if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs); err != nil {
		return nil, err
	}
	if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
		return nil, err
	}
	if err := insertTaskInterceptRules(tx, t.ID, opts.InterceptRules); err != nil {
		return nil, err
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	return t, tx.Commit()
}

func insertTaskCompanies(tx *sql.Tx, taskID int64, companyIDs []int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Company scope edits rebuild assets.company_id. Serialize the creation-time
	// snapshot with those edits so the task sees one committed attribution state.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	var inserted int
	err := tx.QueryRow(`
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT $1, 'company', companies.id, 'manual', '任务创建时关联企业'
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}

	// Updating task_ids fires sync_task_asset_links, which first creates generic
	// source rows. The provenance upsert must therefore run afterwards so the
	// company name and creation-time reason remain visible to operators.
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, '任务创建时关联企业：' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource); err != nil {
		return err
	}
	return nil
}

func insertTaskRelations(tx *sql.Tx, taskID int64, sourceIDs []int64) error {
	seen := map[int64]bool{}
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		res, err := tx.Exec(`INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx *sql.Tx, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, project_id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(priority_rank,0), COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(coverage_enabled,true), COALESCE(auto_report,false), COALESCE(reader_visible,false), first_run_at, deadline_at, COALESCE(scope_enforce, COALESCE(honeypot_mode,'off') <> 'off'), COALESCE(honeypot_mode,'off'), COALESCE(sandbox_enabled, COALESCE(honeypot_mode,'off') <> 'off'), COALESCE(max_intents,0), COALESCE(max_input_tokens,0), COALESCE(max_target_requests,0), COALESCE(max_no_progress_seconds,0), COALESCE(budget_exhausted_reason,''), COALESCE(budget_exempt,false), COALESCE(scope_auto_approve,'')`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	if err := sc.Scan(&t.ID, &t.ProjectID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.PriorityRank, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.CoverageEnabled, &t.AutoReport, &t.ReaderVisible, &t.FirstRunAt, &t.DeadlineAt, &t.ScopeEnforce, &t.HoneypotMode, &t.SandboxEnabled, &t.MaxIntents, &t.MaxTotalTokens, &t.MaxTargetRequests, &t.MaxNoProgressSeconds, &t.BudgetExhaustedReason, &t.BudgetExempt, &t.ScopeAutoApprove); err != nil {
		return nil, err
	}
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// SetParentRef records a task's parent task id (编排 agent spawn_task 关联).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns alive tasks with pinned tasks first, then newest ids.
func (d *DB) ListTasks() ([]*Task, error) {
	// id 是 BIGSERIAL，同一时刻创建的任务也有稳定且唯一的顺序。
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name   *string
	Pinned *bool
}

// UpdateTask applies a partial task name/pin mutation and returns the updated row.
// Re-pinning an already pinned task preserves its original position.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(d.QueryRow(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	_, err := d.Exec(`UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
	return err
}

// Enqueue places a task at the tail of the persistent admission queue. Repeating
// the operation while it is already queued keeps its original FIFO position.
func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	_, err := d.Exec(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue removes the concurrency hold. clearMode is false when a user pauses a
// queued task, preserving whether its next admission must bootstrap or resume.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	_, err := d.Exec(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    priority_rank=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// AddTaskToPriorityQueue 把排队中的任务加入优先队列尾部并返回其位置。
// 已在优先队列里的任务保持原位置（幂等）。只允许 queued=true 的非终态任务。
func (d *DB) AddTaskToPriorityQueue(id int64) (int64, error) {
	var rank int64
	err := d.QueryRow(`
UPDATE tasks
SET priority_rank = COALESCE(priority_rank, (
    SELECT COALESCE(MAX(priority_rank), 0) + 1
    FROM tasks
    WHERE deleted_at IS NULL AND queued=true AND priority_rank IS NOT NULL
))
WHERE id=$1 AND deleted_at IS NULL AND queued=true AND paused=false
  AND status NOT IN ('done','failed','timeout')
RETURNING priority_rank`, id).Scan(&rank)
	if err == sql.ErrNoRows {
		return 0, ErrTaskNotQueued
	}
	return rank, err
}

// RemoveTaskFromPriorityQueue 把任务移出优先队列（仍保持普通排队/原状态）。
func (d *DB) RemoveTaskFromPriorityQueue(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET priority_rank=NULL WHERE id=$1 AND priority_rank IS NOT NULL`, id)
	return err
}

// ReorderTaskPriorityQueue 按给定任务顺序重写优先队列位置为 1..N。
func (d *DB) ReorderTaskPriorityQueue(ids []int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, id := range ids {
		res, err := tx.Exec(`UPDATE tasks SET priority_rank=$2
WHERE id=$1 AND deleted_at IS NULL AND queued=true AND priority_rank IS NOT NULL`, id, i+1)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrPriorityQueueChanged
		}
	}
	return tx.Commit()
}

var (
	ErrTaskNotQueued        = errors.New("task is not queued")
	ErrPriorityQueueChanged = errors.New("priority queue changed")
)

// SetQueued is the compatibility helper used by older callers and tests. New
// scheduling code should use Enqueue/Dequeue so FIFO metadata is explicit.
func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time.
func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       paused = CASE WHEN $1 IN ('done','failed','timeout') THEN false ELSE paused END,
       queued = CASE WHEN $1 IN ('done','failed','timeout') THEN false ELSE queued END,
       queued_at = CASE WHEN $1 IN ('done','failed','timeout') THEN NULL ELSE queued_at END,
       priority_rank = CASE WHEN $1 IN ('done','failed','timeout') THEN NULL ELSE priority_rank END
 WHERE id = $2`, status, id)
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
func (d *DB) SetTerminalStatusGuarded(id int64, status string) (won bool, err error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now()),
       paused = false,
       queued = false,
       queued_at = NULL,
       priority_rank = NULL
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// StampFirstRun records a task's first-real-run moment and computes its absolute
// deadline (= now + timeoutSeconds). Idempotent: only stamps when first_run_at is
// still NULL, so restarts / re-entries keep the original clock. timeoutSeconds<=0
// leaves deadline_at NULL (不限时). Returns the resulting deadline (nil = 不限/未变).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- 已盖过章：不动
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// deletableAssetIDs 返回「勾选删除资产时真正会被删掉」的资产 id，口径必须与
// 上面的 DELETE 完全一致（同一 CTE）。删除后在事务内用这批 id 清漏洞引用。
func deletableAssetIDs(tx *sql.Tx, taskID, expID int64) ([]int64, error) {
	rows, err := tx.Query(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
)
SELECT a.id
FROM assets a
JOIN candidate_assets c ON c.id=a.id
WHERE NOT EXISTS (
  SELECT 1 FROM tasks t
  WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
) AND NOT EXISTS (
  SELECT 1
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  JOIN tasks t ON t.exploration_id=n.exploration_id
  WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
)`, taskID, expID)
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

// taskFindingSnapshotIDs 取该任务所有漏洞绑定的流量证据快照 id（去重）。
// 必须在 DELETE findings 之前调用：bindings 有 ON DELETE CASCADE，删完就查不到了。
func taskFindingSnapshotIDs(tx *sql.Tx, taskID int64) ([]string, error) {
	rows, err := tx.Query(`SELECT DISTINCT b.snapshot_id
FROM finding_traffic_bindings b
JOIN findings f ON f.id=b.finding_id
WHERE f.task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DeleteTask preserves the historical behavior: remove the task and its
// exploration subgraph while retaining global assets.
func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascadeOptions(id, TaskDeleteOptions{
		// 历史行为：保留全局资产与漏洞；但任务自身的情报表与图谱投影属于该
		// 任务，任务没了就该一起清，否则留下悬空 id。
		DeleteIntel:        true,
		DeleteProjectGraph: true,
	})
	return err
}

// DeleteTaskCascade hard-deletes a task and its exploration subgraph
// (nodes/edges/activity via ON DELETE CASCADE). Optional standalone findings and
// assets owned only by this task are deleted in the same transaction; shared
// assets are retained and only have this task id detached. deleteLLMRecords is
// optional to preserve callers of the original two-option API.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external deletion with the
// PostgreSQL cascade. When prepare is non-nil, host ownership is resolved and
// prepare is invoked inside this transaction while asset and anchor writers are
// excluded. The locks remain held through commit, closing the window where a
// host could become shared after its traffic had already been staged.
//
// prepare must only stage reversible work. Any returned error or later database
// error rolls PostgreSQL back; the caller remains responsible for rolling back
// external work that its callback staged successfully.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	prepare func(TaskDeletePreparation) error,
) (TaskDeleteResult, error) {
	return d.DeleteTaskCascadeOptions(id, TaskDeleteOptions{
		DeleteAssets:     deleteAssets,
		DeleteFindings:   deleteFindings,
		DeleteLLMRecords: deleteLLMRecords,
		Prepare:          prepare,
	})
}

// DeleteTaskCascadeOptions 是带完整开关集的级联删除，语义见 TaskDeleteOptions。
func (d *DB) DeleteTaskCascadeOptions(
	id int64,
	o TaskDeleteOptions,
) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return result, nil // already gone
		}
		return result, err
	}

	needHosts := o.Prepare != nil || (o.QueueCleanup && o.QueueTraffic)
	// SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE on these
	// tables and with another coordinated deletion. Taking both in one fixed order
	// prevents phantoms (a distinct asset row for the same host) as well as new
	// ownership/anchor references until the deletion transaction commits.
	if o.DeleteAssets || needHosts {
		if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	}
	var trafficHosts []string
	if needHosts {
		hosts, err := hostsForTaskDeletion(tx, id, expID)
		if err != nil {
			return result, err
		}
		trafficHosts = hosts
		if o.Prepare != nil {
			if err := o.Prepare(TaskDeletePreparation{
				ExplorationID: expID,
				TrafficHosts:  hosts,
				Tx:            tx,
			}); err != nil {
				return result, err
			}
		}
	}
	if o.QueueCleanup {
		enqueue := func(kind string, payload any) error {
			jobID, err := EnqueueCleanupJobTx(tx, id, kind, payload)
			if err != nil {
				return fmt.Errorf("enqueue cleanup %s: %w", kind, err)
			}
			result.CleanupJobIDs = append(result.CleanupJobIDs, jobID)
			result.CleanupQueued = true
			return nil
		}
		if o.QueueTraffic && len(trafficHosts) > 0 {
			if err := enqueue(CleanupKindTraffic, map[string]any{"hosts": trafficHosts}); err != nil {
				return result, err
			}
		}
		if o.DeleteLLMRecords {
			if err := enqueue(CleanupKindLLM, map[string]any{}); err != nil {
				return result, err
			}
		}
		if strings.TrimSpace(o.FileStageDir) != "" {
			if err := enqueue(CleanupKindFiles, map[string]any{"stage_dir": o.FileStageDir}); err != nil {
				return result, err
			}
		}
	}
	if o.DeleteAssets {
		// Ownership is the union of explicit task_ids and this exploration's anchors.
		// An asset is deletable only when no other live task references it through
		// either mechanism. This covers legacy anchor-only seeds without destroying
		// evidence anchored by another task.
		// 先取「将被删掉的资产 id」——DELETE 之后这些行就查不到了，而保留的
		// 漏洞里还要按 id 清引用。
		ids, err := deletableAssetIDs(tx, id, expID)
		if err != nil {
			return result, err
		}
		res, err := tx.Exec(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
		if err != nil {
			return result, err
		}
		result.AssetsDeleted, _ = res.RowsAffected()
		// findings.asset_ids 存的是 assets.id 数组（无外键）。资产真删掉后，
		// 保留的漏洞（未勾删除漏洞时）里会留下指向空资产的 id。把被删资产的
		// id 从所有漏洞的数组里摘掉，前端的「关联资产」才不会显示死链。
		for _, aid := range ids {
			if _, err := tx.Exec(`UPDATE findings
SET asset_ids = COALESCE((
  SELECT jsonb_agg(v)
  FROM jsonb_array_elements(CASE WHEN jsonb_typeof(asset_ids)='array' THEN asset_ids ELSE '[]'::jsonb END) v
  WHERE v <> to_jsonb($1::bigint)
), '[]'::jsonb)
WHERE asset_ids @> to_jsonb(ARRAY[$1::bigint])`, aid); err != nil {
				return result, err
			}
		}
	}
	// 无论是否删资产，都要把已删任务的 id 从 assets.task_ids 里摘掉：数组里的
	// 悬空 id 会让资产详情显示「关联任务 #N」而任务早已不存在（前端按 id 反查
	// 只能得到空）。保留资产 ≠ 保留指向已删任务的引用。
	res, err := tx.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, id)
	if err != nil {
		return result, err
	}
	result.AssetsDetached, _ = res.RowsAffected()

	// 证据图目录按 finding id 组织（report_assets/evidence/<fid>/）。findings
	// 删掉后 id 就查不到了,必须在级联之前收集。仅回传 id,磁盘删除由调用方在
	// 事务提交后执行——回滚时目录不能已经没了。
	if o.DeleteEvidence {
		rows, err := tx.Query(`SELECT id FROM findings WHERE task_id=$1 ORDER BY id`, id)
		if err != nil {
			return result, err
		}
		for rows.Next() {
			var fid int64
			if err := rows.Scan(&fid); err != nil {
				rows.Close()
				return result, err
			}
			result.EvidenceFindingIDs = append(result.EvidenceFindingIDs, fid)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return result, err
		}
		rows.Close()
	}
	if o.DeleteFindings {
		// 漏洞的流量证据快照没有 task_id，只靠 finding_traffic_bindings 关联；
		// 删 findings 会级联掉 bindings，但快照本身会永久留在盘里。必须在级联
		// 之前把 id 取出来，删完再清掉不再被任何漏洞引用的那些。
		snapshotIDs, err := taskFindingSnapshotIDs(tx, id)
		if err != nil {
			return result, err
		}
		res, err := tx.Exec(`DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return result, err
		}
		result.FindingsDeleted, _ = res.RowsAffected()
		for _, sid := range snapshotIDs {
			r, err := tx.Exec(`DELETE FROM traffic_evidence_snapshots s
WHERE s.id=$1 AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=$1)`, sid)
			if err != nil {
				return result, err
			}
			n, _ := r.RowsAffected()
			result.SnapshotsDeleted += n
		}
	}
	if o.DeleteLLMRecords && !o.QueueCleanup {
		res, err := tx.Exec(`DELETE FROM llm_records WHERE task_id=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return result, err
		}
		result.LLMRecordsDeleted, _ = res.RowsAffected()
	}
	// llm_usage (the token metering ledger) is intentionally NOT deleted with the
	// task — it is kept as historical accounting even after the task is gone.
	//
	// task_intel_links 没有指向 tasks 的外键（表建得比删档流程早），必须在这里
	// 显式级联：发起方与被勾连方任一被删，记录就失去对端，留着只会在审计面
	// 里指向不存在的任务（线上曾残留 task_id=54 这类孤儿行）。这条无条件执行：
	// 对端已删的关联记录留着必然是悬空引用，没有「保留」的合理语义。
	if _, err := tx.Exec(`DELETE FROM task_intel_links WHERE task_id=$1 OR related_task_id=$1`, id); err != nil {
		return result, err
	}
	if o.DeleteIntel {
		// task_intel 与 reader_drills 同样没有外键。task_intel 里 task_id 已不
		// 存在的行无法再参与任何比对（比对只发生在活任务之间）；reader_drills
		// 留着会让「参考任务 #N」链接指向空页。
		r, err := tx.Exec(`DELETE FROM task_intel WHERE task_id=$1`, id)
		if err != nil {
			return result, err
		}
		result.IntelDeleted, _ = r.RowsAffected()
		r, err = tx.Exec(`DELETE FROM reader_drills WHERE task_id=$1 OR related_task_id=$1`, id)
		if err != nil {
			return result, err
		}
		result.DrillsDeleted, _ = r.RowsAffected()
	}
	if o.DeleteProjectGraph {
		// 项目图谱投影与事件流无外键。任务删掉后 exploration_nodes 已不存在，
		// 投影里留下的 node_id/task_id 都是悬空 id：项目图谱会出现打不开的节点，
		// observer 也会被已删任务的事件唤醒。按 task_id 精确清理，不碰同项目
		// 其他任务的投影。
		r, err := tx.Exec(`DELETE FROM project_index WHERE task_id=$1`, id)
		if err != nil {
			return result, err
		}
		result.GraphIndexDeleted, _ = r.RowsAffected()
		r, err = tx.Exec(`DELETE FROM project_graph_events WHERE task_id=$1`, id)
		if err != nil {
			return result, err
		}
		result.GraphEventsDeleted, _ = r.RowsAffected()
	}
	// 任务归档包里的来源清单（task_archives.source_task_ids）没有外键：被引用的
	// 任务删掉后，数组里会留下一个永远打不开的任务 id，恢复归档时按 id 反查
	// 来源任务只能得到空。这里把该 id 从所有归档包的数组里摘掉——不是删归档，
	// 只是解除引用。（活任务的来源关系存在 task_relations，那里是 CASCADE。）
	if _, err := tx.Exec(`UPDATE task_archives SET source_task_ids = array_remove(source_task_ids, $1)
WHERE $1 = ANY(source_task_ids)`, id); err != nil {
		return result, err
	}
	// 报告行与任务没有外键（reports.task_ids 是普通 BIGINT 列），不显式删就
	// 永远留一份指向已删任务的报告。产物路径随 RETURNING 回传,提交后由调用方
	// 清磁盘；只回传非空路径,未完成的 job 没有文件。
	if o.DeleteReports {
		rows, err := tx.Query(`DELETE FROM reports WHERE scope='task' AND task_ids=$1 RETURNING file_path`, id)
		if err != nil {
			return result, err
		}
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				rows.Close()
				return result, err
			}
			result.ReportsDeleted++
			if path != "" {
				result.ReportFilePaths = append(result.ReportFilePaths, path)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return result, err
		}
		rows.Close()
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

// SetTaskSystemName 写入 agent 在测试中确认的系统名（报告封面/文件名用）。
// 空串=清除；返回更新前行数（0=任务不存在）。
func (d *DB) SetTaskSystemName(taskID int64, name string) (int64, error) {
	res, err := d.Exec(`UPDATE tasks SET system_name=$2 WHERE id=$1 AND deleted_at IS NULL`,
		taskID, strings.TrimSpace(name))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// RunningTaskRef 是「正在运行」任务的最小投影：阅读者挑锚点只用这三样。
type RunningTaskRef struct {
	ID        int64
	ProjectID int64
	Name      string
	// LastReaderAt 是这个任务上一次锚点阅读的时刻（零值=从未读过）。
	// 阅读者按任务 10 分钟节流，判断依据就是它。
	LastReaderAt sql.NullTime
}

// RunningTaskRefs 返回「已准入、正在跑」的任务候选（未删除、非终态、未排队、未暂停）。
//
// 为什么查库而不是用 Manager 的内存表：暂停、排队、刚唤醒、刚好在两次唤醒之间
// 的任务在内存表里是缺的，而「给当前任务挂 Hint」必须覆盖这类边界状态——挂不上
// 等于这一轮白判。
//
// 为什么不再用 status='running'：批量下发（queue_mode='project_batch'）的任务
// 准入时跑 ApplyTaskAdmission(..., status, status, ...)，DB status 停在 'created'
// 直到跑完才翻 done —— 全程没有 'running' 这一站（V16 实测：4 个任务在跑，库里
// status='running' 的行数是 0）。按 status 过滤会让锚点阅读者永远拿不到锚点，
// 阅读者整个功能静默失效。改成「非终态 + 没排队 + 没暂停」，再由调用方用
// engine 实况确认（见 server.buildReaderAnchors 的 taskLive）。
func (d *DB) RunningTaskRefs(ctx context.Context) ([]RunningTaskRef, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(project_id,0), COALESCE(NULLIF(name,''), description), reader_last_at
FROM tasks
WHERE deleted_at IS NULL
  AND status NOT IN ('done','failed','timeout')
  AND queued = false
  AND paused = false
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunningTaskRef
	for rows.Next() {
		var r RunningTaskRef
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.Name, &r.LastReaderAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetTaskReaderVisible 改单个任务的阅读者可视性（任务级覆盖）。
func (d *DB) SetTaskReaderVisible(taskID int64, visible bool) (int64, error) {
	res, err := d.Exec(`UPDATE tasks SET reader_visible=$2 WHERE id=$1 AND deleted_at IS NULL`, taskID, visible)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// MarkTaskReaderRun 记一次锚点阅读的时刻（节流依据）。失败只影响下一轮是否
// 提前一点跑，不影响本次判定，所以调用方可以忽略错误。
func (d *DB) MarkTaskReaderRun(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE tasks SET reader_last_at=now() WHERE id=$1`, taskID)
	return err
}

// TaskSystemName 读任务已登记的系统名；空=未登记（报告回退任务 ID）。
func (d *DB) TaskSystemName(taskID int64) (string, error) {
	var name string
	err := d.QueryRow(`SELECT COALESCE(system_name,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(name), nil
}
