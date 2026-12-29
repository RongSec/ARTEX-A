package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask 或 orchestration spawn_task),避免两处复制粘贴:
//  1. seed 根资产,喂给事件驱动 loop;
//  2. 可选种子意图,worker 免等首轮 planner 直接开跑;
//  3. 后台异步做目标分解(发「第 0 轮目标拆解」round + LLM 分解步骤 + 逐条 goal,页面可见),
//     分解完再 engine.Run —— 引擎在 goal 节点就绪后才启动,避免 planner 抢在 goal 之前跑的竞态。
//
// 异步(goroutine)所以调用方立即返回,两条路径行为一致:秒建任务、后台拆目标。
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	s.launchTaskWithAuth(t, seedText, seedFirstIntent, nil)
}

// launchTaskWithCredentials 是建任务带凭据的入口。凭据分两类落点：
//   - 通用凭据（Target 为空）：写进种子文本解析出的那个目标资产；
//   - 指定目标的凭据：逐个写进它自己的目标资产——单任务的资产列表在描述
//     文本里而不是结构化字段，只按种子文本匹配会漏（线上实测这类凭据
//     assets.auth 为空）。
//
// assets.auth 在 Upsert 里是「合并去重」，同一资产被多次 seed 不会覆盖旧凭据。
//
// targets 是建任务表单里「资产」那一列，原样透传：有它就按字面登记（URL 仍是
// URL），不再从描述/目标里正则提取——提取会把 https://x/path 解析成 host，
// 落库成 ip，授权边界和用户填的东西就对不上了。
func (s *Server) seedTaskAssets(t *Task, creds []TaskCredentialInput, targets []string, seedText string) {
	explicit := cleanTargets(targets)
	if len(explicit) > 0 {
		for _, raw := range explicit {
			s.seedTargetAsset(t, raw, authItemsFor(creds, raw))
		}
	} else {
		// 没填资产（只有描述/目标）时保留原来的兜底：从文本里提取一个目标。
		s.seedWithAuth(t, seedText, authItemsFor(creds, seedText))
	}
	for _, target := range credentialTargets(creds) {
		s.seedWithAuth(t, target, authItemsFor(creds, target))
	}
	// 资产入库后登记当前环境 DNS + 公网 DNS 解析结果到「允许请求范围」，
	// 只记录 IP，不把解析 IP 建成独立资产（避免同一目标被重复测试）。
	if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
		s.refreshTaskAssetResolutionsAsync(id)
	}
}

func (s *Server) launchTaskWithCredentials(t *Task, seedText string, seedFirstIntent bool, creds []TaskCredentialInput, targets []string) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seedTaskAssets(t, creds, targets, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s 启动失败: %v", t.ID, err)
	}
}

// cleanTargets 去掉空行与重复项，保持用户输入顺序（测试资产的顺序是人的习惯，
// 不排序）。值本身一个字都不改——原样透传是这条链路的全部意义。
func cleanTargets(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// classifyTarget 只做「形态归类」，不改写值：URL→service、IP→ip、域名→子域/根域。
// 不做 URL 解析、不截断路径、不把 IP 从 URL 里抠出来——那正是之前踩的坑。
func classifyTarget(raw string) (kind, value string) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", ""
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return "service", v
	}
	if net.ParseIP(v) != nil {
		return "ip", v
	}
	if strings.Contains(v, "/") {
		if _, _, err := net.ParseCIDR(v); err == nil {
			return "cidr", v
		}
	}
	// host:port（无 scheme）：规范化为 http(s)://host:port 的 service 资产，
	// 保留端口用于 egress/范围硬边界的端口绑定；否则会被误判成带冒号的域名。
	if h, p, err := net.SplitHostPort(v); err == nil && h != "" {
		if port, perr := strconv.Atoi(p); perr == nil && port > 0 && port <= 65535 {
			if looksLikeDomainHost(h) {
				scheme := "http"
				if port == 443 {
					scheme = "https"
				}
				return "service", scheme + "://" + v
			}
		}
	}
	if strings.Contains(v, "/") && strings.Contains(v, ":") {
		return "", "" // 网段/带路径的复杂写法，资产表没有对应类型
	}
	if strings.Contains(v, ".") && !strings.ContainsAny(v, " /\\") {
		if strings.Count(strings.Trim(v, "."), ".") >= 2 {
			return "subdomain", v
		}
		return "root_domain", v
	}
	return "", ""
}

func looksLikeDomainHost(h string) bool {
	h = strings.Trim(h, "[]")
	if net.ParseIP(h) != nil {
		return true
	}
	return strings.Contains(h, ".") && !strings.ContainsAny(h, " /\\:")
}

// seedTargetAsset 把「创建任务时用户填的一条资产」原样登记到该任务名下。
// 与 seedWithAuth 的区别：这条不做文本提取，值就是用户写的那一串。
func (s *Server) seedTargetAsset(t *Task, raw string, auth []map[string]any) {
	kind, value := classifyTarget(raw)
	as := s.m.Assets()
	if as == nil {
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if kind == "cidr" {
		// 资产表没有网段类型；CIDR 作为人工声明的任务范围写入 task_scope，
		// 由 egress allowlist / 范围基线按策略读取（CIDR 原样、不扩）。
		if _, e := as.AddAgentScopeWithPolicy(taskID, "cidr", value, "创建任务时登记（CIDR 原样透传）", "manual", db.ScopeAutoApproveStandard); e != nil {
			log.Printf("[seed] task %s: CIDR 范围 %q 登记失败: %v", t.ID, value, e)
			return
		}
		log.Printf("[seed] task %s: 测试范围 cidr %s（原样透传）", t.ID, value)
		return
	}
	if kind == "" {
		log.Printf("[seed] task %s: 资产 %q 形态无法归类（只支持 URL / IP / CIDR / 域名），未登记", t.ID, raw)
		return
	}
	if gw := s.llmHost(); gw != "" && strings.EqualFold(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(value), "https://"), "http://"), gw) {
		log.Printf("[seed] task %s: 资产 %q 是 LLM 网关，拒绝作为渗透目标", t.ID, value)
		return
	}
	var id int64
	switch kind {
	case "service":
		id, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: value, Auth: auth, TaskID: taskID})
	case "ip":
		id, _ = as.UpsertIP(db.UpsertIPReq{IP: value, Auth: auth, TaskID: taskID})
	case "subdomain":
		id, _ = as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: value, Auth: auth, TaskID: taskID})
	default:
		id, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: value, Auth: auth, TaskID: taskID})
	}
	if id <= 0 {
		return
	}
	// source='task' 才会出现在「测试资产」卡片：这是创建时登记，不是 agent 扫到的。
	_ = as.SetTaskAssetSource(taskID, id, "task", "创建任务时登记（表单资产原样透传）", nil)
	if begin, _ := t.Store.OriginFactID(); begin > 0 {
		_ = t.Store.Anchor(begin, id)
	}
	log.Printf("[seed] task %s: 测试资产 %s %s（原样透传）", t.ID, kind, value)
}

// launchTaskWithAuth 是 launchTask 的带凭据版本：种子资产落库时把 auth 一起
// 写进 assets.auth。普通建任务（无凭据）走的仍是 launchTask → auth=nil。
func (s *Server) launchTaskWithAuth(t *Task, seedText string, seedFirstIntent bool, auth []map[string]any) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seedWithAuth(t, seedText, auth)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s 启动失败: %v", t.ID, err)
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "第 0 轮目标拆解"})
	goals := s.createGoals(ctx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete installs its barrier under concMu as well. Re-resolve after acquiring
	// the lock so a request that captured a task pointer before successful deletion
	// cannot revive that stale handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("终态任务不能执行继续")
		}
		if !lifecycle.Paused {
			return false, fmt.Errorf("仅已暂停的任务可以继续")
		}
		mode = s.resumeAdmissionMode(t)
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); err != nil {
			return false, err
		}
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "任务等待运行准入",
			"任务正在等待并发队列或准入状态提交，本次执行已停止；只有获得运行槽后才会重新领取意图"))
	}

	status := lifecycle.Status
	if wasTerminal {
		status = "running"
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if lifecycle.Status == "timeout" && status == "running" {
		// ApplyTaskAdmission reset this timed-out run's persisted clock. Clear the
		// matching Engine gates before either parking it in FIFO or starting work;
		// otherwise the old settling flag would make every worker skip forever.
		s.engine.resetTimeoutRevival(t.ID)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf("已排队：达到并发上限 %d，等待空位后自动开始", limit)
			switch {
			case !ready:
				summary = "已排队：当前没有可运行的 LLM 配置，配置恢复后自动开始"
			case readyBacklog:
				summary = "已排队：已有更早的任务等待运行，将按 FIFO 顺序自动开始"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
		s.refreshTaskAssetResolutionsAsync(id)
	}
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTimeoutRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

// queuedTask 是准入循环里的一条排队行（task 句柄 + 当时的状态快照）。
// 提成包级类型是为了让 projectAdmissionBudget 也能用同一份快照。
type queuedTask struct {
	task      *Task
	lifecycle taskLifecycleState
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM 不可用，任务进入等待队列",
				"任务当前无法解析可运行的 Planner/Worker LLM，已释放并发槽；配置恢复后按队列顺序继续"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s 因 LLM 不可用入队失败: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "已排队：当前没有可运行的 LLM 配置，配置恢复后自动开始"})
		}
	}

	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		// 排队行一律进候选：批量下发的任务也是普通任务（V17），不再有独立的
		// project_batch 轨道——准入就只有这一条原生路径。
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		leftPriority, rightPriority := queued[i].lifecycle.PriorityRank, queued[j].lifecycle.PriorityRank
		if (leftPriority > 0) != (rightPriority > 0) {
			return leftPriority > 0
		}
		if leftPriority > 0 && rightPriority > 0 && leftPriority != rightPriority {
			return leftPriority < rightPriority
		}
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	// 项目级并发已取消（用户口径 2026-12-02）：全局额度是唯一闸门，所有运行中
	// 项目共享。准入只看全局 slots，FIFO 顺序不变。
	//
	// 2026-12-14：但「项目暂停」必须硬拦——暂停项目的排队任务一律不得出队。
	// 此前只看全局 slots，暂停项目后 dispatcher 会把该项目排队任务拉起来接着跑，
	// 这就是「项目暂停但任务在跑」反复复发的根因。
	pausedProjects := s.m.PG().PausedProjectIDs()
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		if task.ProjectID != nil && pausedProjects[*task.ProjectID] {
			continue
		}
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask 让一个已停下的任务重新跑起来:把终态(done/failed/timeout)拉回 running、
// 解除暂停,并(重)启动引擎循环 + 唤醒。已在 running 且未暂停的任务:只剩 Run 里的一次
// Notify,近乎无副作用。用于「主 agent set_goals 新增目标」和「重跑 blocked 意图」两处。
//
// 为什么必须显式复活:planner/worker 循环的终态门(engine.go)会吞掉普通 notify——光改
// 图 + Notify 唤不醒已判完成的任务;重启后终态任务的 goroutine 也可能已不在,故还要 Run。
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s 恢复失败: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective).
// Decomposition is done ENTIRELY by the LLM (the project requires an LLM). There is
// no rule-based fallback splitter — it only ever produced garbage (shredded URLs,
// meaningless 2-way splits). If the LLM yields nothing (an error), the raw task goal
// is used verbatim as a single goal so the task still has something to judge against.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	if t == nil {
		return nil
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	var specs []goalSpec
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	// r37：目标拆解第 0 轮抽取的范围按 manual（人工声明）直接 approved 并进入基线；
	// 沙箱/egress 只采信 approved 范围，pending/rejected 不生效。
	// 旧版此处对蜜罐任务禁用范围抽取，会导致解耦后“开沙箱+关蜜罐”或新任务基线缺项，已移除。
	// 模板已预置目标：第 0 轮降级为「仅范围」——目标不再重拆（避免模型漂移与重复
	// goal 节点），但仍要按实际资产登记范围，否则覆盖度分母会缺。
	if preset, _ := t.Store.ListByKind(db.KindGoal, 1); len(preset) > 0 {
		s.engine.BeginLLMCall(t.ID)
		rt := s.agentsForTask(t).runtime
		agent.ExtractScopesOnly(ctx, rt, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, rt.nonStreaming(), rt.maxTokens(), emit)
		s.engine.EndLLMCall(t.ID)
		log.Printf("[goals] task %s 目标已由模板预置（%d 条），第 0 轮只登记范围", t.ID, len(preset))
		return nil
	}
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	// 已有约束（创建表单/模板/项目带入，或此前人工加过）→ 拆解器跳过约束抽取，
	// 但把清单原样注入提示：否则它只看得到「已有约束」一句话，既会在界面上
	// 声称「未登记约束」，也可能拆出撞红线（如内网横向）的目标白跑一轮。
	var existing []db.Constraint
	if list, err := t.Store.ListConstraints(); err == nil {
		existing = list
	}
	decomposed := agent.DecomposeGoalsWithConstraints(ctx, goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit, existing)
	s.engine.EndLLMCall(t.ID)
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 {
		// No decomposed goals (LLM error / no provider): use the raw task goal verbatim
		// as a single goal so the task still has something to judge against. This is the
		// only path that writes here — decomposed goals are already persisted by the tool.
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM 目标拆解无产出，回退为「原始目标作为单目标」", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id) // goal descends from the task root (origin fact)
			}
			specs = []goalSpec{{Text: g}}
		}
	}
	return specs
}

// projectAdmissionBudget 是原生准入循环用的「项目剩余额度」快照：
// pid → 本 tick 还能放行几个任务（0 = 不放行）。
//
// 为什么放在这一层而不是另起一个调度器：项目只是任务的集合与下发层，任务才是
// 实际口径。准入、FIFO、全局上限都由原生 reconcileConcurrency 负责，项目额度
// 只是在同一条循环里多问一句「这个项目还有空位吗」——两套调度器会各自维护
// 「谁在跑」的口径，迟早对不上（V16 的 project_batch 轨道就是这么把阅读者
// 搞瞎的：任务在跑，DB status 还是 created）。
//
// 项目不存在 / 非 active → 0（排队行留在队列里等人工处置）；没有项目的任务
// 不进 map，调用方按「不限」处理。
func (s *Server) projectAdmissionBudget(queued []queuedTask) map[int64]int {
	out := map[int64]int{}
	if len(queued) == 0 {
		return out
	}
	occupied := map[int64]int{}
	for _, t := range s.m.List() {
		if t.ProjectID != nil && s.occupiesConcurrencySlot(t) {
			occupied[*t.ProjectID]++
		}
	}
	for _, e := range queued {
		if e.task.ProjectID == nil {
			continue
		}
		pid := *e.task.ProjectID
		if _, seen := out[pid]; seen {
			continue
		}
		p, err := s.m.PG().GetProject(pid)
		if err != nil || p == nil {
			out[pid] = 0
			continue
		}
		if p.Status != "active" {
			out[pid] = 0 // 暂停/归档项目：排队行不动，恢复后自然继续
			continue
		}
		left := p.Concurrency - occupied[pid]
		if left < 0 {
			left = 0
		}
		out[pid] = left
	}
	return out
}

// seedGoalSpecs 把目标条目种成 goal 节点（{target} 已替换）。模板/项目/单任务
// 预拆解共用；origin 用于区分来源（template / project / preseed）。
func seedGoalSpecs(t *Task, goals []db.TemplateGoal, target, origin string) int {
	if t == nil || t.Store == nil || len(goals) == 0 {
		return 0
	}
	n := 0
	for _, g := range goals {
		text := strings.TrimSpace(strings.ReplaceAll(g.Text, "{target}", target))
		if text == "" {
			continue
		}
		payload := map[string]any{"text": text}
		if vc := strings.TrimSpace(g.VulnClass); vc != "" {
			payload["vulnclass"] = vc
		}
		id, err := t.Store.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
		if err != nil {
			continue
		}
		if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
			_ = t.Store.Link(of, db.RelSpawns, id)
		}
		n++
	}
	return n
}
