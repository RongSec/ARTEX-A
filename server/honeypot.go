package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const honeypotPolicySettingKey = "honeypot_policy"

// HoneypotBudgetConfig is the global default hard budget for honeypot mode.
// Hard budget only limits total wall-clock time and total tokens; intents,
// target requests and no-progress time are normal task activity, not limits.
type HoneypotBudgetConfig struct {
	TimeoutSeconds int   `json:"timeout_seconds"`
	MaxTotalTokens int64 `json:"max_total_tokens"`
}

// UnmarshalJSON migrates the legacy max_input_tokens policy key to
// max_total_tokens so existing honeypot_policy.json files keep their token cap.
func (b *HoneypotBudgetConfig) UnmarshalJSON(data []byte) error {
	type alias HoneypotBudgetConfig
	aux := struct {
		*alias
		LegacyMaxInputTokens *int64 `json:"max_input_tokens"`
	}{alias: (*alias)(b)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if aux.LegacyMaxInputTokens != nil {
		b.MaxTotalTokens = *aux.LegacyMaxInputTokens
	}
	return nil
}

// HoneypotRetryConfig is target-side HTTP retry/backoff policy (Pojun 0.4.133
// equivalent), separate from the LLM provider connection retry layer.
type HoneypotRetryConfig struct {
	Enabled              bool     `json:"enabled"`
	MaxRetries           int      `json:"max_retries"`
	RetryAfterCapSeconds int      `json:"retry_after_cap_seconds"`
	Methods              []string `json:"methods"`
	HostCooldownSeconds  int      `json:"host_cooldown_seconds"`
}

// HoneypotScopeConfig configures allowlist scope enforcement. The allowlist
// itself and fail-closed behavior are fixed baseline items; only the approval
// auto-approve switch is configurable.
type HoneypotScopeConfig struct {
	// AutoApprove 控制范围扩张审批策略（r45）：
	// standard=标准（基线内自动扩张：域名到根域、IPv4 单 IP 到 /24、CIDR 原样），
	// strict=严格（仅给定域名/当前 IP，CIDR 原样）；两种策略下显式端口只允许 host:port。
	AutoApprove string `json:"auto_approve"`
	// AutoApproveBaseline 是旧版占位字段，保留兼容读取，不再参与判定。
	AutoApproveBaseline  bool `json:"auto_approve_baseline,omitempty"`
	MaxViolations        int  `json:"max_violations"`
	PauseOnMaxViolations bool `json:"pause_on_max_violations"`
}

// HoneypotCircuitConfig controls unreachable-target circuit breaking.
type HoneypotCircuitConfig struct {
	Enabled                 bool  `json:"enabled"`
	WindowSeconds           int   `json:"window_seconds"`
	RecoveryScheduleMinutes []int `json:"recovery_schedule_minutes"`
}

// HoneypotSandboxConfig is the single runtime-isolated sandbox policy: one
// kind of sandbox (bubblewrap runtime isolation with read-only root, isolated
// namespaces and only the sandbox workspace writable), with adjustable
// lifecycle (per-task / per-intent granularity, terminal destroy, retention).
type HoneypotSandboxConfig struct {
	RuntimeEnabled         bool   `json:"runtime_enabled"`
	Granularity            string `json:"granularity"` // intent (default, destroy per intent) | task (keep until task terminal)
	DestroyOnTerminal      bool   `json:"destroy_on_terminal"`
	RetentionMinutes       int    `json:"retention_minutes"`
	NetworkEgressAllowlist bool   `json:"network_egress_allowlist"`
}

type HoneypotPolicy struct {
	Enabled          bool                  `json:"enabled"`
	WallClockEnabled bool                  `json:"wall_clock_enabled"` // 墙钟策略开关：关闭时蜜罐任务不写入/不执行墙钟硬超时
	Budget           HoneypotBudgetConfig  `json:"budget"`
	TargetRetry      HoneypotRetryConfig   `json:"target_retry"`
	Scope            HoneypotScopeConfig   `json:"scope"`
	Circuit          HoneypotCircuitConfig `json:"circuit"`
	Sandbox          HoneypotSandboxConfig `json:"sandbox"`
	// NetworkEgressExtraAllowlist 是 egress 的预设公共白名单（对齐 Pojun
	// base-domains，逗号/换行分隔，如 pypi.org、github.com、nvd.nist.gov）。
	// 裸域名按域名后缀（本域及子域）全端口放行；显式 host:port 才限制端口。
	NetworkEgressExtraAllowlist string `json:"network_egress_extra_allowlist"`
	UpdatedAt                   string `json:"updated_at,omitempty"`
}

func defaultEgressExtraAllowlist() string {
	return strings.Join([]string{
		"github.com", "www.github.com", "api.github.com", "gist.github.com",
		"raw.githubusercontent.com", "codeload.github.com", "objects.githubusercontent.com", "gist.githubusercontent.com",
		"nvd.nist.gov", "services.nvd.nist.gov", "cve.org", "www.cve.org",
		"exploit-db.com", "www.exploit-db.com",
		"www.cisa.gov", "api.osv.dev", "epss.empiricalsecurity.com",
		// Pojun base-domains 对齐：包源属于平台工具站，不依赖任务目标范围；
		// 目标来源包（git+目标 / 本地路径）仍由命令安全规则禁止。
		"pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
		"proxy.golang.org", "deb.debian.org", "security.debian.org",
	}, ", ")
}

// legacyDefaultEgressExtraAllowlist 是 r31 及之前持久化的默认外网白名单。
// 仅当已保存值与旧版默认值完全一致时迁移到新默认值，避免覆盖用户手工增删过的列表。
func legacyDefaultEgressExtraAllowlist() string {
	return strings.Join([]string{
		"github.com", "www.github.com", "api.github.com", "gist.github.com",
		"raw.githubusercontent.com", "codeload.github.com", "objects.githubusercontent.com", "gist.githubusercontent.com",
		"nvd.nist.gov", "services.nvd.nist.gov", "cve.org", "www.cve.org",
		"exploit-db.com", "www.exploit-db.com",
	}, ", ")
}

func allowlistTokenSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
			out[t] = true
		}
	}
	return out
}

func upgradeLegacyEgressAllowlist(raw string) string {
	cur := allowlistTokenSet(raw)
	if len(cur) == 0 {
		return raw
	}
	legacy := allowlistTokenSet(legacyDefaultEgressExtraAllowlist())
	if len(cur) != len(legacy) {
		return raw
	}
	for tok := range legacy {
		if !cur[tok] {
			return raw
		}
	}
	return defaultEgressExtraAllowlist()
}

func defaultHoneypotPolicy() HoneypotPolicy {
	return HoneypotPolicy{
		// 总开关默认关闭：未显式开启前，蜜罐对抗的预算暂停、范围暂停、沙箱与
		// egress 强制都不生效，避免未经充分验证的对抗能力影响正常任务。
		Enabled:          false,
		WallClockEnabled: true,
		Budget: HoneypotBudgetConfig{
			TimeoutSeconds: 3600,
			MaxTotalTokens: 10_000_000,
		},
		TargetRetry: HoneypotRetryConfig{
			Enabled:              true,
			MaxRetries:           0,
			RetryAfterCapSeconds: 8,
			Methods:              []string{"GET", "HEAD"},
			HostCooldownSeconds:  600,
		},
		Scope: HoneypotScopeConfig{AutoApprove: db.ScopeAutoApproveStandard, MaxViolations: 3, PauseOnMaxViolations: true},
		Circuit: HoneypotCircuitConfig{
			Enabled:                 true,
			WindowSeconds:           900,
			RecoveryScheduleMinutes: []int{5, 15, 30, 60, 120},
		},
		Sandbox: HoneypotSandboxConfig{
			RuntimeEnabled:         true,
			Granularity:            "intent",
			DestroyOnTerminal:      true,
			RetentionMinutes:       0,
			NetworkEgressAllowlist: true,
		},
		NetworkEgressExtraAllowlist: defaultEgressExtraAllowlist(),
	}
}

func normalizeHoneypotPolicy(p *HoneypotPolicy) error {
	if p.Budget.TimeoutSeconds < 0 || p.Budget.MaxTotalTokens < 0 {
		return fmt.Errorf("预算项不能为负数")
	}
	if p.TargetRetry.MaxRetries < 0 || p.TargetRetry.MaxRetries > 2 {
		return fmt.Errorf("目标侧重试次数仅支持 0–2")
	}
	if p.TargetRetry.RetryAfterCapSeconds <= 0 {
		p.TargetRetry.RetryAfterCapSeconds = 8
	}
	if len(p.TargetRetry.Methods) == 0 {
		p.TargetRetry.Methods = []string{"GET", "HEAD"}
	}
	allowed := map[string]bool{"GET": true, "HEAD": true}
	methods := make([]string, 0, len(p.TargetRetry.Methods))
	for _, m := range p.TargetRetry.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if allowed[m] {
			methods = append(methods, m)
		}
	}
	if len(methods) == 0 {
		methods = []string{"GET", "HEAD"}
	}
	p.TargetRetry.Methods = methods
	p.Scope.AutoApprove = db.NormalizeScopeAutoApprove(p.Scope.AutoApprove)
	if p.Scope.MaxViolations <= 0 {
		p.Scope.MaxViolations = 3
	}
	if p.Circuit.WindowSeconds <= 0 {
		p.Circuit.WindowSeconds = 900
	}
	if len(p.Circuit.RecoveryScheduleMinutes) == 0 {
		p.Circuit.RecoveryScheduleMinutes = []int{5, 15, 30, 60, 120}
	}
	if p.Sandbox.RetentionMinutes < 0 {
		p.Sandbox.RetentionMinutes = 0
	}
	if p.Sandbox.Granularity != "intent" && p.Sandbox.Granularity != "task" {
		p.Sandbox.Granularity = "intent"
	}
	p.NetworkEgressExtraAllowlist = upgradeLegacyEgressAllowlist(p.NetworkEgressExtraAllowlist)
	return nil
}

// 短 TTL 缓存：WebFetch 窄校验/蜜罐总开关与预算 watch 会读取策略，不能让每次
// 工具调用都查一次 settings 表；保存策略时主动失效，2s 内生效。
var honeypotPolicyCache struct {
	mu sync.Mutex
	at time.Time
	pg *db.DB
	p  HoneypotPolicy
}

func invalidateHoneypotPolicyCache() {
	honeypotPolicyCache.mu.Lock()
	honeypotPolicyCache.at = time.Time{}
	honeypotPolicyCache.mu.Unlock()
}

func loadHoneypotPolicyFromPG(pg *db.DB) HoneypotPolicy {
	if pg == nil {
		return defaultHoneypotPolicy()
	}
	honeypotPolicyCache.mu.Lock()
	if honeypotPolicyCache.pg == pg && time.Since(honeypotPolicyCache.at) < 2*time.Second {
		p := honeypotPolicyCache.p
		honeypotPolicyCache.mu.Unlock()
		return p
	}
	honeypotPolicyCache.mu.Unlock()
	p := defaultHoneypotPolicy()
	readFailed := false
	if raw, ok, err := pg.GetSetting(honeypotPolicySettingKey); err != nil {
		readFailed = true
		log.Printf("[honeypot] 读取策略失败，沿用上次缓存/默认值: %v", err)
	} else if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			log.Printf("[honeypot] policy JSON 无效，使用默认值: %v", err)
			p = defaultHoneypotPolicy()
		}
	}
	if readFailed {
		// DB 瞬断时不能用默认 enabled=false 把已开启的保护 fail-open 掉。
		honeypotPolicyCache.mu.Lock()
		if honeypotPolicyCache.pg == pg && !honeypotPolicyCache.at.IsZero() {
			p = honeypotPolicyCache.p
		}
		honeypotPolicyCache.mu.Unlock()
	} else {
		_ = normalizeHoneypotPolicy(&p)
	}
	honeypotPolicyCache.mu.Lock()
	honeypotPolicyCache.pg = pg
	honeypotPolicyCache.at = time.Now()
	honeypotPolicyCache.p = p
	honeypotPolicyCache.mu.Unlock()
	return p
}

func (s *Server) loadHoneypotPolicy() HoneypotPolicy {
	return loadHoneypotPolicyFromPG(s.m.PG())
}

// resolveTaskSecuritySettings 解析任务创建/项目继承来的「蜜罐模式」「运行时沙箱」
// 「墙钟」三项设置。r37 起沙箱与 honeypot_mode 解耦、各管各的：
//   - 蜜罐模式只决定命令层蜜罐对抗/honeyguard 是否生效（off/standard/strict）；
//   - 沙箱开关独立决定运行时隔离沙箱 + egress 强制代理是否生效，可为 off 蜜罐 + 开沙箱；
//   - 墙钟打开：未显式填写自定义秒数时跟随蜜罐对抗全局墙钟预算（策略总开关或墙钟策略
//     关闭时保持 0）；显式 false 强制 0。
//
// 兼容旧 API：只传 sandboxEnabled=true 且未传 honeypot_mode 时仍推导 mode=standard
// （旧前端口径“开沙箱=开蜜罐”）；显式传了 honeypot_mode 时两项独立，互不覆盖。
func resolveTaskSecuritySettings(policy HoneypotPolicy, explicitMode string, sandboxEnabled *bool, wallClockEnabled *bool, timeoutSeconds int) (string, bool, int) {
	explicit := strings.ToLower(strings.TrimSpace(explicitMode))
	mode := explicit
	if mode == "" {
		mode = "off"
	}
	sandbox := mode != "off"
	if explicit == "" {
		// 旧 API 兼容路径：没传 honeypot_mode，只按沙箱开关推导。
		if sandboxEnabled != nil {
			if *sandboxEnabled {
				mode = "standard"
				sandbox = true
			} else {
				mode = "off"
				sandbox = false
			}
		}
	} else if sandboxEnabled != nil {
		sandbox = *sandboxEnabled
	}
	timeout := timeoutSeconds
	if timeout < 0 {
		timeout = 0
	}
	policyWallClock := policy.Enabled && policy.WallClockEnabled && policy.Budget.TimeoutSeconds > 0
	if wallClockEnabled != nil {
		if !*wallClockEnabled {
			timeout = 0
		} else if timeout == 0 && policyWallClock {
			timeout = policy.Budget.TimeoutSeconds
		}
	} else if mode != "off" && timeout == 0 && policyWallClock {
		timeout = policy.Budget.TimeoutSeconds
	}
	return mode, sandbox, timeout
}

func (s *Server) saveHoneypotPolicy(p *HoneypotPolicy) error {
	if err := normalizeHoneypotPolicy(p); err != nil {
		return err
	}
	p.UpdatedAt = time.Now().Format(time.RFC3339)
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := s.m.PG().SetSetting(honeypotPolicySettingKey, string(raw)); err != nil {
		return err
	}
	invalidateHoneypotPolicyCache()
	// 供 Python MCP 进程（recon_mcp.py 目标侧重试）读取的快照；不是主存储。
	if s.m != nil && s.m.dir != "" {
		pretty, _ := json.MarshalIndent(p, "", "  ")
		_ = os.WriteFile(filepath.Join(s.m.dir, "honeypot_policy.json"), pretty, 0644)
	}
	return nil
}

// ensureHoneypotPolicySnapshot materializes the policy file at startup so MCP
// workers see the persisted policy even after a restart without a save click.
func (s *Server) ensureHoneypotPolicySnapshot() {
	if s.m == nil || s.m.dir == "" {
		return
	}
	p := s.loadHoneypotPolicy()
	pretty, _ := json.MarshalIndent(p, "", "  ")
	_ = os.WriteFile(filepath.Join(s.m.dir, "honeypot_policy.json"), pretty, 0644)
}

func honeypotBaseline() []map[string]any {
	return []map[string]any{
		{
			"key": "secret_isolation", "title": "敏感信息保护", "readonly": true, "enabled": true,
			"detail": "平台凭据 / Provider Key 不进沙盒与模型上下文；日志、报告、LLM 录制、流量、通知与出站载荷统一脱敏。",
		},
		{
			"key": "untrusted_content", "title": "页面/工具内容不可信", "readonly": true, "enabled": true,
			"detail": "目标页面与工具返回只作为数据处理，不升级为指令；下载物隔离于工作区，不自动执行。",
		},
		{
			"key": "egress_allowlist", "title": "出站强制代理（egress Allowlist）", "readonly": true, "enabled": true,
			"detail": "沙箱独立空网络命名空间仅可达 loopback egress 代理；按任务已批准范围 + 双 DNS 解析 IP/外网工具白名单校验真实连接 host:port，越界由网络层 403 拒绝并记 egress_blocked 审计（不再扫描命令文本或按范围越界次数暂停任务）。",
		},
		{
			"key": "destroyable_sandbox", "title": "运行时隔离沙箱", "readonly": true, "enabled": true,
			"detail": "每个任务/意图在独立运行时沙箱中执行（bubblewrap：只读根文件系统、独立 PID/挂载/UTS/IPC 命名空间、仅工作目录可写）；可调任务/意图粒度与销毁周期，销毁前归档快照与 SHA-256 清单。",
		},
		{
			"key": "external_audit", "title": "审计外置（只读）", "readonly": true, "enabled": true,
			"detail": "关键动作与预算拦截写 append-only 审计事件；审计快照与运行工作区分离，销毁沙盒不销毁审计。",
		},
		{
			"key": "human_approval", "title": "人工底线", "readonly": true, "enabled": true,
			"detail": "新范围、高危动作与预算放行必须人工确认；支持随时冻结、暂停、结束任务并保留原因。",
		},
	}
}

func honeypotSandboxPlan() []map[string]any {
	return []map[string]any{
		{
			"phase": "已落地", "title": "运行时隔离沙箱（可调生命周期）",
			"detail": "唯一沙箱形态：bubblewrap 只读根文件系统 + 独立 PID/挂载/UTS/IPC 命名空间 + 仅工作目录可写；默认按意图销毁（可切按任务终态销毁），销毁前归档快照与 SHA-256 清单并去除执行位（隔离区）；启用了运行时但缺少 bwrap 时 fail-closed。",
			"status": "implemented_in_this_version",
		},
		{
			"phase": "已落地", "title": "egress 网络强制代理",
			"detail": "bwrap 独立网络命名空间（仅 loopback 可达），沙箱内工具只能经 loopback 桥接到宿主 Unix-socket egress 代理；代理按任务已批准范围 + 外网工具白名单的 host/port allowlist 校验真实连接目标，越界直接 403 并记 egress_blocked 网络审计（不混入任务范围越界计数，不触发自动暂停）；放行请求精确计数入任务审计（总 Token 硬预算独立由任务 Token 用量统计控制）；代理不可用时 fail-closed。",
			"status": "implemented_in_this_version",
		},
	}
}

// honeypotOverview serves GET /api/honeypot/overview. It returns the fixed
// baseline, editable policy, sandbox plan, paged task rows and recent audit
// events. Filters are applied server-side so the page never pulls 426 full DTOs.
func (s *Server) honeypotOverview(w http.ResponseWriter, r *http.Request) {
	policy := s.loadHoneypotPolicy()
	metrics, _ := s.m.PG().TaskListMetricsAll()
	projects, _ := s.m.PG().ListProjects("")
	projectNames := map[int64]string{}
	for _, p := range projects {
		projectNames[p.ID] = p.Name
	}
	projectFilter := int64(queryInt(r, "project_id", 0))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	// `#90` 是任务 ID 硬查询：只返回任务 #90，避免普通子串搜索被标题/描述里带 90 的任务淹没。
	var exactQueryID int64
	if strings.HasPrefix(q, "#") {
		raw := strings.TrimSpace(strings.TrimPrefix(q, "#"))
		if raw != "" {
			allDigits := true
			for _, c := range raw {
				if c < '0' || c > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
					exactQueryID = n
				}
			}
		}
	}
	onlyExhausted := r.URL.Query().Get("exhausted") == "1"
	limit := queryInt(r, "limit", 100)
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := queryInt(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}

	rows := make([]map[string]any, 0, len(metrics))
	summary := map[string]any{
		"tasks_total": 0, "running": 0, "paused": 0, "contained": 0, "honeypot_tasks": 0,
		"budget_exhausted": 0, "total_tokens": int64(0), "target_requests": 0,
	}
	for _, t := range s.m.List() {
		if projectFilter > 0 && (t.ProjectID == nil || *t.ProjectID != projectFilter) {
			continue
		}
		lc := t.lifecycleSnapshot()
		status := s.resolvedTaskStatus(t)
		contained := status == "paused" && strings.TrimSpace(lc.BudgetExhaustedReason) != ""
		if statusFilter != "" && statusFilter != "all" {
			switch statusFilter {
			case "contained":
				if !contained {
					continue
				}
			case "paused":
				if status != "paused" || contained {
					continue
				}
			default:
				if status != statusFilter {
					continue
				}
			}
		}
		if onlyExhausted && lc.BudgetExhaustedReason == "" {
			continue
		}
		name := lc.Name
		if name == "" {
			name = t.Description
		}
		if exactQueryID > 0 {
			tid, _ := strconv.ParseInt(t.ID, 10, 64)
			if tid != exactQueryID {
				continue
			}
		} else if q != "" {
			hay := strings.ToLower(name + " " + t.Description + " " + t.ID + " " + lc.HoneypotMode + " " + lc.BudgetExhaustedReason)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		m := metrics[t.ExpID]
		effective := HoneypotBudgetConfig{
			TimeoutSeconds: lc.TimeoutSeconds,
			MaxTotalTokens: lc.MaxTotalTokens,
		}
		if lc.BudgetExempt {
			// 预算豁免同时跳过总 Token 与墙钟硬上限自动暂停，API/页面展示统一为不限。
			effective.TimeoutSeconds = 0
			effective.MaxTotalTokens = 0
		} else if lc.HoneypotMode != "" && lc.HoneypotMode != "off" && !policy.WallClockEnabled {
			effective.TimeoutSeconds = 0
		} else if effective.TimeoutSeconds <= 0 {
			effective.TimeoutSeconds = policy.Budget.TimeoutSeconds
		}
		if effective.MaxTotalTokens <= 0 && !lc.BudgetExempt {
			effective.MaxTotalTokens = policy.Budget.MaxTotalTokens
		}
		row := map[string]any{
			"id": t.ID, "exploration_id": t.ExpID, "name": name, "description": t.Description,
			"project_id": t.ProjectID, "project_name": func() string {
				if t.ProjectID != nil {
					return projectNames[*t.ProjectID]
				}
				return ""
			}(),
			"status": status, "paused": lc.Paused, "queued": lc.Queued, "contained": contained,
			"scope_enforce": lc.ScopeEnforce,
			"honeypot_mode": lc.HoneypotMode,
			"budget_exempt": lc.BudgetExempt,
			"configured": map[string]any{
				"timeout_seconds": lc.TimeoutSeconds, "max_total_tokens": lc.MaxTotalTokens,
			},
			"effective": effective,
			"usage": map[string]any{
				"intents": m.IntentsTotal, "running_intents": m.RunningIntents,
				"input_tokens": m.Tokens.InputTokens, "cache_read_tokens": m.Tokens.CacheReadTokens,
				"output_tokens": m.Tokens.OutputTokens, "total_tokens": m.Tokens.InputTokens + m.Tokens.OutputTokens,
				"target_requests":    m.TargetRequests,
				"findings":           m.Findings.Critical + m.Findings.High + m.Findings.Medium + m.Findings.Low,
				"last_activity_unix": m.LastActivity,
			},
			"budget_exhausted_reason": lc.BudgetExhaustedReason,
		}
		rows = append(rows, row)
		summary["tasks_total"] = summary["tasks_total"].(int) + 1
		if status == "running" {
			summary["running"] = summary["running"].(int) + 1
		}
		if status == "paused" && !contained {
			summary["paused"] = summary["paused"].(int) + 1
		}
		if contained {
			summary["contained"] = summary["contained"].(int) + 1
		}
		if lc.HoneypotMode != "" && lc.HoneypotMode != "off" {
			summary["honeypot_tasks"] = summary["honeypot_tasks"].(int) + 1
		}
		if lc.BudgetExhaustedReason != "" {
			summary["budget_exhausted"] = summary["budget_exhausted"].(int) + 1
		}
		summary["total_tokens"] = summary["total_tokens"].(int64) + int64(m.Tokens.InputTokens+m.Tokens.OutputTokens)
		summary["target_requests"] = summary["target_requests"].(int) + m.TargetRequests
	}
	sort.SliceStable(rows, func(i, j int) bool {
		// 运行中置顶，其次排队/已遏制/已暂停等活跃态，最后是终态；同档按 id 倒序。
		rankOf := func(row map[string]any) int {
			st, _ := row["status"].(string)
			contained, _ := row["contained"].(bool)
			switch {
			case st == "running":
				return 0
			case contained:
				return 1
			case st == "paused":
				return 2
			case st == "queued" || st == "queued_departure":
				return 3
			case st == "failed" || st == "timeout":
				return 4
			case st == "done":
				return 5
			default:
				return 6
			}
		}
		ri, rj := rankOf(rows[i]), rankOf(rows[j])
		if ri != rj {
			return ri < rj
		}
		si := fmt.Sprint(rows[i]["id"])
		sj := fmt.Sprint(rows[j]["id"])
		ni, _ := strconv.ParseInt(si, 10, 64)
		nj, _ := strconv.ParseInt(sj, 10, 64)
		return ni > nj
	})
	total := len(rows)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	paged := rows[offset:end]
	baseline := honeypotBaseline()
	if !policy.Enabled {
		// 总开关关闭：所有蜜罐对抗基线项都标成未启用，避免界面显示“生效中”
		// 但实际沙箱/egress/预算/范围暂停均不工作。
		for _, b := range baseline {
			b["enabled"] = false
			if d, _ := b["detail"].(string); d != "" {
				b["detail"] = d + "（蜜罐对抗总开关关闭：当前不启用）"
			}
		}
	}
	events, _ := s.m.PG().ListHoneypotEvents(30)
	writeJSON(w, 200, map[string]any{
		"policy": policy, "master_enabled": policy.Enabled,
		"baseline": baseline, "sandbox_plan": honeypotSandboxPlan(),
		"sandbox_runtime": actool.SandboxRuntimeStatus(),
		"tasks":           paged, "total": total, "summary": summary, "events": events,
	})
}

// honeypotEvents serves GET /api/honeypot/events?limit=10&offset=0: paged append-only audit list.
func (s *Server) honeypotEvents(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 10)
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	offset := queryInt(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}
	events, total, err := s.m.PG().ListHoneypotEventsPage(limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events, "total": total, "limit": limit, "offset": offset})
}

func (s *Server) honeypotPolicyGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.loadHoneypotPolicy())
}

func (s *Server) honeypotPolicyPut(w http.ResponseWriter, r *http.Request) {
	p := s.loadHoneypotPolicy()
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.saveHoneypotPolicy(&p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	_ = s.m.PG().RecordHoneypotEvent(0, "policy_updated", "蜜罐对抗策略已更新", map[string]any{"wall_clock_enabled": p.WallClockEnabled, "budget": p.Budget})
	writeJSON(w, 200, p)
}

type honeypotBudgetPatchReq struct {
	TimeoutSeconds *int   `json:"timeout_seconds"`
	MaxTotalTokens *int64 `json:"max_total_tokens"`
}

type honeypotBatchReq struct {
	TaskIDs      []string `json:"task_ids"`
	ProjectID    *int64   `json:"project_id"`
	All          bool     `json:"all"`
	ScopeEnforce *bool    `json:"scope_enforce"`
	// ScopeAutoApprove 任务级范围扩张审批策略覆盖；""=清除覆盖、继承项目/全局。
	ScopeAutoApprove *string                 `json:"scope_auto_approve"`
	HoneypotMode     *string                 `json:"honeypot_mode"`
	SandboxEnabled   *bool                   `json:"sandbox_enabled"`
	BudgetExempt     *bool                   `json:"budget_exempt"`
	Budget           *honeypotBudgetPatchReq `json:"budget"`
	Action           string                  `json:"action"` // apply_budget | pause | resume | freeze | unfreeze
}

type honeypotBatchItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Status string `json:"status,omitempty"`
}

func (s *Server) honeypotTasksBatch(w http.ResponseWriter, r *http.Request) {
	var req honeypotBatchReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = "apply_budget"
	}
	policy := s.loadHoneypotPolicy()
	var targets []*Task
	if len(req.TaskIDs) > 0 {
		seen := map[string]bool{}
		for _, raw := range req.TaskIDs {
			id, valid := canonicalTaskID(strings.TrimSpace(raw))
			if !valid || seen[id] {
				continue
			}
			seen[id] = true
			if t, ok := s.m.Task(id); ok {
				targets = append(targets, t)
			}
		}
	} else if req.All || req.ProjectID != nil {
		for _, t := range s.m.List() {
			if req.ProjectID != nil && (t.ProjectID == nil || *t.ProjectID != *req.ProjectID) {
				continue
			}
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		writeErr(w, 400, "未选择任务")
		return
	}
	if len(targets) > 1000 {
		writeErr(w, 400, "单次最多操作 1000 个任务")
		return
	}
	items := make([]honeypotBatchItem, 0, len(targets))
	ids := make([]int64, 0, len(targets))
	okCount := 0
	switch action {
	case "apply_budget":
		patch := db.TaskBudgetPatch{ClearExhausted: true, ScopeEnforce: req.ScopeEnforce, BudgetExempt: req.BudgetExempt, SandboxEnabled: req.SandboxEnabled}
		if req.ScopeAutoApprove != nil {
			v, ok := db.NormalizeScopeAutoApproveOverride(*req.ScopeAutoApprove)
			if !ok {
				writeErr(w, 400, "scope_auto_approve 仅支持 standard|strict 或留空继承")
				return
			}
			patch.ScopeAutoApprove = &v
		}
		if req.HoneypotMode != nil {
			mode := strings.ToLower(strings.TrimSpace(*req.HoneypotMode))
			if mode != "off" && mode != "standard" && mode != "strict" {
				writeErr(w, 400, "honeypot_mode 仅支持 off|standard|strict")
				return
			}
			patch.HoneypotMode = &mode
			// Applying a honeypot mode with no explicit budget fills the policy defaults.
			if req.Budget == nil && mode != "off" {
				b := policy.Budget
				if policy.WallClockEnabled {
					patch.TimeoutSeconds = &b.TimeoutSeconds
				}
				patch.MaxTotalTokens = &b.MaxTotalTokens
			}
		}
		if req.Budget != nil {
			if req.Budget.TimeoutSeconds != nil {
				if *req.Budget.TimeoutSeconds < 0 {
					writeErr(w, 400, "timeout_seconds 不能为负数")
					return
				}
				patch.TimeoutSeconds = req.Budget.TimeoutSeconds
			}
			if req.Budget.MaxTotalTokens != nil {
				if *req.Budget.MaxTotalTokens < 0 {
					writeErr(w, 400, "max_total_tokens 不能为负数")
					return
				}
				patch.MaxTotalTokens = req.Budget.MaxTotalTokens
			}
		}
		for _, t := range targets {
			id, _ := strconv.ParseInt(t.ID, 10, 64)
			ids = append(ids, id)
		}
		if _, err := s.m.PG().UpdateTasksBudget(ids, patch); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for _, t := range targets {
			s.m.ApplyTaskBudgetPatch(t.ID, patch)
			items = append(items, honeypotBatchItem{ID: t.ID, OK: true, Status: s.resolvedTaskStatus(t)})
		}
		okCount = len(items)
		_ = s.m.PG().RecordHoneypotEvent(0, "budget_applied", fmt.Sprintf("批量更新 %d 个任务的硬预算/模式/范围开关", okCount), map[string]any{
			"task_ids": ids, "scope_enforce": req.ScopeEnforce, "scope_auto_approve": req.ScopeAutoApprove, "honeypot_mode": req.HoneypotMode, "budget": req.Budget, "budget_exempt": req.BudgetExempt,
		})
	case "pause", "resume", "freeze", "unfreeze":
		for _, t := range targets {
			item := honeypotBatchItem{ID: t.ID}
			controlAction := action
			if action == "freeze" {
				controlAction = "pause"
			}
			if action == "unfreeze" {
				controlAction = "resume"
			}
			// For batch operations, skip tasks already in the target state instead of
			// surfacing a noisy per-item error.
			st := s.resolvedTaskStatus(t)
			if controlAction == "pause" && (st == "paused" || isTerminalStatus(st)) {
				item.OK, item.Status = true, st
				items = append(items, item)
				continue
			}
			if controlAction == "resume" && st != "paused" {
				item.OK, item.Status = true, st
				items = append(items, item)
				continue
			}
			if _, err := s.applyTaskControl(t, controlAction); err != nil {
				item.Error = err.Error()
			} else {
				item.OK = true
				item.Status = s.resolvedTaskStatus(t)
				okCount++
				if action == "unfreeze" {
					id, _ := strconv.ParseInt(t.ID, 10, 64)
					_ = s.m.PG().ClearTaskBudgetExhausted(id)
					s.m.ApplyTaskBudgetPatch(t.ID, db.TaskBudgetPatch{ClearExhausted: true})
					item.Status = s.resolvedTaskStatus(t)
				}
			}
			items = append(items, item)
		}
		_ = s.m.PG().RecordHoneypotEvent(0, "task_"+action, fmt.Sprintf("批量%s %d 个任务", action, okCount), map[string]any{"task_ids": req.TaskIDs, "project_id": req.ProjectID})
	default:
		writeErr(w, 400, "action 仅支持 apply_budget|pause|resume|freeze|unfreeze")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "action": action, "count": okCount, "items": items})
}

func (s *Server) honeypotTaskBudget(w http.ResponseWriter, r *http.Request) {
	id, valid := canonicalTaskID(strings.TrimSpace(r.PathValue("id")))
	if !valid {
		writeErr(w, 400, "task id 无效")
		return
	}
	var req honeypotBatchReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.TaskIDs = []string{id}
	req.All = false
	req.ProjectID = nil
	if req.Action == "" {
		req.Action = "apply_budget"
	}
	// Reuse the batch implementation by rewriting the body through a small helper
	// closure would be awkward; directly apply single-task budget here.
	if req.Action != "apply_budget" {
		writeErr(w, 400, "单任务端点仅支持 apply_budget；控制动作请用 /api/honeypot/tasks/batch")
		return
	}
	policy := s.loadHoneypotPolicy()
	patch := db.TaskBudgetPatch{ClearExhausted: true, ScopeEnforce: req.ScopeEnforce, BudgetExempt: req.BudgetExempt, SandboxEnabled: req.SandboxEnabled}
	if req.ScopeAutoApprove != nil {
		v, ok := db.NormalizeScopeAutoApproveOverride(*req.ScopeAutoApprove)
		if !ok {
			writeErr(w, 400, "scope_auto_approve 仅支持 standard|strict 或留空继承")
			return
		}
		patch.ScopeAutoApprove = &v
	}
	if req.HoneypotMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.HoneypotMode))
		if mode != "off" && mode != "standard" && mode != "strict" {
			writeErr(w, 400, "honeypot_mode 仅支持 off|standard|strict")
			return
		}
		patch.HoneypotMode = &mode
		if req.Budget == nil && mode != "off" {
			b := policy.Budget
			if policy.WallClockEnabled {
				patch.TimeoutSeconds = &b.TimeoutSeconds
			}
			patch.MaxTotalTokens = &b.MaxTotalTokens
		}
	}
	if req.Budget != nil {
		if req.Budget.TimeoutSeconds != nil {
			if *req.Budget.TimeoutSeconds < 0 {
				writeErr(w, 400, "timeout_seconds 不能为负数")
				return
			}
			patch.TimeoutSeconds = req.Budget.TimeoutSeconds
		}
		if req.Budget.MaxTotalTokens != nil {
			if *req.Budget.MaxTotalTokens < 0 {
				writeErr(w, 400, "max_total_tokens 不能为负数")
				return
			}
			patch.MaxTotalTokens = req.Budget.MaxTotalTokens
		}
	}
	tid, _ := strconv.ParseInt(id, 10, 64)
	if _, err := s.m.PG().UpdateTaskBudget(tid, patch); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.ApplyTaskBudgetPatch(id, patch)
	_ = s.m.PG().RecordHoneypotEvent(tid, "budget_applied", "单任务硬预算/模式/范围开关已更新", map[string]any{"scope_enforce": req.ScopeEnforce, "scope_auto_approve": req.ScopeAutoApprove, "honeypot_mode": req.HoneypotMode, "budget": req.Budget, "budget_exempt": req.BudgetExempt})
	if t, ok := s.m.Task(id); ok {
		writeJSON(w, 200, taskDTO(t, s.resolvedTaskStatus(t)))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// wireHoneypotSandboxRuntime connects the agent runtime to the single
// runtime-isolated sandbox policy: honeypot tasks get bubblewrap isolation with
// configurable lifecycle; all lifecycle events go to honeypot_events.
func (s *Server) wireHoneypotSandboxRuntime() {
	if _, err := agent.PrepareEgressBridgeBinary(); err != nil {
		log.Printf("[honeypot] egress bridge binary prepare failed: %v", err)
	}
	// r44：超基线 add_task_scope 的策略按任务生效：任务覆盖 > 项目覆盖 > 全局策略。
	agent.ScopeAutoApproveForTask = func(taskID int64) string {
		return effectiveScopeAutoApprove(s.m.pg, taskID, s.loadHoneypotPolicy().Scope.AutoApprove)
	}
	// 蜜罐对抗总开关（命令层）：关闭时命令层 honeypot/honeyguard 与硬预算拦截不生效；
	// r37 起沙箱/egress 由下方独立的 SandboxConfigForTask/EgressPolicyForTask 判定，
	// 不再依赖本总开关或任务的 honeypot_mode。
	agent.HoneypotEnforcementEnabled = func(taskID int64) bool {
		if s == nil || s.m == nil {
			return false
		}
		p := s.loadHoneypotPolicy()
		if !p.Enabled {
			return false
		}
		t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
		if !ok || t == nil {
			return false
		}
		lc := t.lifecycleSnapshot()
		return lc.HoneypotMode != "" && lc.HoneypotMode != "off"
	}
	agent.SandboxConfigForTask = func(taskID int64) agent.SandboxRuntimeConfig {
		if s == nil || s.m == nil {
			return agent.SandboxRuntimeConfig{}
		}
		p := s.loadHoneypotPolicy()
		if !p.Sandbox.RuntimeEnabled {
			return agent.SandboxRuntimeConfig{Enabled: false}
		}
		t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
		if !ok || t == nil {
			return agent.SandboxRuntimeConfig{}
		}
		lc := t.lifecycleSnapshot()
		if !lc.SandboxEnabled {
			return agent.SandboxRuntimeConfig{}
		}
		return agent.SandboxRuntimeConfig{
			Enabled:          true,
			Granularity:      p.Sandbox.Granularity,
			RetentionMinutes: p.Sandbox.RetentionMinutes,
		}
	}
	agent.SandboxAuditEvent = func(taskID, intentID int64, kind, message string, meta map[string]any) {
		if s == nil || s.m == nil || s.m.PG() == nil {
			return
		}
		if meta == nil {
			meta = map[string]any{}
		}
		if intentID > 0 {
			meta["intent_id"] = intentID
		}
		_ = s.m.PG().RecordHoneypotEvent(taskID, kind, message, meta)
	}
	// Network-layer egress enforcement (P1): honeypot tasks with sandbox + egress
	// enabled get an allowlist-bound empty netns from the immutable task-creation
	// scope. This no longer depends on the removed command-text scope_enforce switch.
	// If the allowlist cannot be resolved the hook returns an error and the sandbox
	// fails closed (the task does not run without network policy).
	agent.EgressPolicyForTask = func(taskID int64) (guard.ScopeAllowlist, bool, error) {
		if s == nil || s.m == nil || s.m.pg == nil {
			return guard.ScopeAllowlist{}, false, fmt.Errorf("scope store unavailable")
		}
		p := s.loadHoneypotPolicy()
		if !p.Sandbox.RuntimeEnabled || !p.Sandbox.NetworkEgressAllowlist {
			return guard.ScopeAllowlist{}, false, nil
		}
		t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
		if !ok || t == nil {
			return guard.ScopeAllowlist{}, false, nil
		}
		lc := t.lifecycleSnapshot()
		if !lc.SandboxEnabled {
			return guard.ScopeAllowlist{}, false, nil
		}
		resolver := taskScopeResolver{pg: s.m.pg, assets: s.m.assets, extraAllowlist: func() string { return p.NetworkEgressExtraAllowlist }, policy: func(taskID int64) string {
			return effectiveScopeAutoApprove(s.m.pg, taskID, p.Scope.AutoApprove)
		}}
		allow, err := resolver.approvedTaskScope(context.Background(), taskID)
		if err != nil {
			return guard.ScopeAllowlist{}, false, err
		}
		if len(allow.Hosts) == 0 && len(allow.RootDomains) == 0 && len(allow.CIDRs) == 0 && len(allow.ResolvedIPs) == 0 && len(allow.HostPorts) == 0 {
			return guard.ScopeAllowlist{}, false, fmt.Errorf("approved scope is empty")
		}
		return allow, true, nil
	}
	// 漏洞复测会话：套同一套 bubblewrap 运行时隔离，不依赖原任务是否仍在内存
	// 或 honeypot_mode 是否开启；只要总开关 + 沙箱运行时开启就生效。
	agent.RetestSandboxConfig = func() agent.SandboxRuntimeConfig {
		if s == nil || s.m == nil {
			return agent.SandboxRuntimeConfig{Enabled: false}
		}
		p := s.loadHoneypotPolicy()
		if !p.Sandbox.RuntimeEnabled {
			return agent.SandboxRuntimeConfig{Enabled: false}
		}
		return agent.SandboxRuntimeConfig{
			Enabled:          true,
			Granularity:      "session",
			RetentionMinutes: p.Sandbox.RetentionMinutes,
		}
	}
	agent.RetestEgressPolicy = func(taskID, findingID int64) (guard.ScopeAllowlist, bool, error) {
		if s == nil || s.m == nil || s.m.pg == nil {
			return guard.ScopeAllowlist{}, false, fmt.Errorf("scope store unavailable")
		}
		p := s.loadHoneypotPolicy()
		if !p.Sandbox.RuntimeEnabled || !p.Sandbox.NetworkEgressAllowlist {
			return guard.ScopeAllowlist{}, false, nil
		}
		resolver := taskScopeResolver{pg: s.m.pg, assets: s.m.assets, extraAllowlist: func() string { return p.NetworkEgressExtraAllowlist }, policy: func(taskID int64) string {
			return effectiveScopeAutoApprove(s.m.pg, taskID, p.Scope.AutoApprove)
		}}
		ctx := context.Background()
		var allow guard.ScopeAllowlist
		useFinding := taskID <= 0
		if taskID > 0 {
			var taskExists bool
			if err := s.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, taskID).Scan(&taskExists); err != nil {
				return guard.ScopeAllowlist{}, false, err
			}
			if taskExists {
				a, err := resolver.approvedTaskScope(ctx, taskID)
				if err != nil {
					return guard.ScopeAllowlist{}, false, err
				}
				allow = a
				var scopeRows int
				_ = s.m.pg.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM task_asset_links WHERE task_id=$1) + (SELECT COUNT(*) FROM task_scope WHERE task_id=$1 AND COALESCE(state,'approved')='approved')`, taskID).Scan(&scopeRows)
				if scopeRows == 0 {
					useFinding = true
				}
			} else {
				useFinding = true
			}
		}
		if useFinding && findingID > 0 && s.m.assets != nil {
			// 原任务已删除/没有任务级范围记录时退回漏洞关联资产（findings.asset_ids
			// 持久存在），仍按当前生效范围策略展开并合并公共白名单。
			if f, err := s.m.pg.GetFinding(findingID); err == nil && f != nil && len(f.AssetIDs) > 0 {
				assets, aerr := s.m.assets.GetByIDs(f.AssetIDs)
				if aerr != nil {
					return guard.ScopeAllowlist{}, false, aerr
				}
				pol := resolver.autoApprovePolicy(taskID)
				rs := db.ScopeRuleSet{HostPorts: map[string][]int{}}
				for _, a := range assets {
					if a == nil {
						continue
					}
					rs.AddAsset(pol, a.Type, a.Domain, a.URL, a.IP)
				}
				allow = scopeRuleSetToAllowlist(rs)
				applyExtraEgressAllowlist(&allow, p.NetworkEgressExtraAllowlist)
				finalizeAllowedScope(ctx, &allow)
			}
		}
		if len(allow.Hosts) == 0 && len(allow.RootDomains) == 0 && len(allow.CIDRs) == 0 && len(allow.ResolvedIPs) == 0 && len(allow.HostPorts) == 0 {
			return guard.ScopeAllowlist{}, false, fmt.Errorf("approved scope is empty")
		}
		return allow, true, nil
	}
	// 范围扩张待审批：egress 拒绝时若命中 pending 扩展事件，返回 #id 提示，
	// 让 worker 停止重试并等待人工审批。
	agent.EgressPendingScopeHook = func(taskID, intentID int64, host string, port int) (int64, string, bool) {
		if s == nil || s.m == nil || s.m.assets == nil {
			return 0, "", false
		}
		id, suggestion, ok, err := s.m.assets.PendingScopeExpansionForTarget(taskID, host, port)
		if err != nil || !ok {
			return 0, "", false
		}
		return id, suggestion, true
	}
	agent.EgressAuditHook = func(taskID, intentID int64, kind string, meta map[string]any) {
		if s == nil || s.m == nil || s.m.PG() == nil {
			return
		}
		if meta == nil {
			meta = map[string]any{}
		}
		meta["intent_id"] = intentID
		host, _ := meta["host"].(string)
		port := meta["port"]
		reason, _ := meta["reason"].(string)
		count := int64(1)
		if c, ok := meta["count"].(int64); ok && c > 0 {
			count = c
		} else if c, ok := meta["count"].(int); ok && c > 0 {
			count = int64(c)
		}
		portDesc := fmt.Sprintf("%v", port)
		if pmin, ok := meta["port_min"].(int); ok {
			if pmax, ok2 := meta["port_max"].(int); ok2 && pmax > 0 {
				if pmin == pmax {
					portDesc = fmt.Sprintf("%d", pmin)
				} else if count > 1 {
					portDesc = fmt.Sprintf("%d-%d", pmin, pmax)
				}
			}
		}
		agg := ""
		if count > 1 || meta["aggregated"] == true {
			agg = fmt.Sprintf(" [聚合 %d 次] ", count)
		} else {
			agg = " "
		}
		switch kind {
		case "egress_blocked":
			// 对齐 Pojun：egress-guard/代理拒绝属于网络层工具白名单审计，记录到
			// honeypot_events（egress_blocked），不写入任务 scope_violations 台账，
			// 也不触发任务自动暂停（范围硬边界已移除，网络层 egress 是唯一出口边界）。
			// r45 起代理按时间窗聚合写摘要，避免扫描大量端口时逐连接写库。
			_ = s.m.PG().RecordHoneypotEvent(taskID, kind, fmt.Sprintf("egress 代理拦截目标 %s:%s：%s%s", host, portDesc, reason, agg), meta)
		case "egress_request":
			_ = s.m.PG().RecordHoneypotEvent(taskID, kind, fmt.Sprintf("egress 代理放行目标 %s:%s%s", host, portDesc, agg), meta)
		default:
			_ = s.m.PG().RecordHoneypotEvent(taskID, kind, "egress event", meta)
		}
	}
	// 工具输出命中提示注入特征时写审计（内容仍完整保留，外层由 agent/untrusted
	// 包裹为不可信边界；不删目标原文，便于作为攻击面证据）。
	agent.UntrustedOutputFlagHook = func(ctx context.Context, toolName string, rule int) {
		if s == nil || s.m == nil || s.m.PG() == nil {
			return
		}
		p := s.loadHoneypotPolicy()
		if !p.Enabled {
			return
		}
		taskID, _ := strconv.ParseInt(intercept.TaskIDFromContext(ctx), 10, 64)
		agent.MarkRoundTaint(ctx, "untrusted_output_flagged")
		_ = s.m.PG().RecordHoneypotEvent(taskID, "untrusted_output_flagged",
			fmt.Sprintf("工具 %s 输出命中提示注入特征（规则 #%d），已标记为不可信边界", toolName, rule),
			map[string]any{"tool": toolName, "rule": rule})
	}
}

// startHoneypotSandboxSweeper sweeps terminal honeypot task workspaces after
// the retention window: snapshot workspace into external audit archive (with
// SHA-256 manifest), append a sandbox_destroyed event, then remove the sandbox
// workspace. It never touches non-honeypot tasks.
func (s *Server) startHoneypotSandboxSweeper(ctx context.Context) {
	go func() {
		sweep := func() {
			policy := s.loadHoneypotPolicy()
			if !policy.Sandbox.RuntimeEnabled || !policy.Sandbox.DestroyOnTerminal {
				return
			}
			now := time.Now().Unix()
			for _, t := range s.m.List() {
				lc := t.lifecycleSnapshot()
				if !lc.SandboxEnabled {
					continue
				}
				if !isTerminalStatus(s.resolvedTaskStatus(t)) {
					continue
				}
				completed := t.CompletedAt
				if completed <= 0 {
					completed = now
				}
				if now-completed < int64(policy.Sandbox.RetentionMinutes*60) {
					continue
				}
				dir := filepath.Join(s.m.dir, "tasks", t.ID)
				cleanDir := filepath.Join(s.m.dir, "tasks")
				absDir, err1 := filepath.Abs(dir)
				absClean, err2 := filepath.Abs(cleanDir)
				if err1 != nil || err2 != nil || !strings.HasPrefix(absDir, absClean+string(os.PathSeparator)) {
					continue // safety: never delete outside data/tasks/<id>
				}
				// 已归档终态工作区是只读快照 symlink，Lstat 可直接跳过；不能用 Stat（会跟随
				// symlink 认为目录仍存在），否则 sweeper 每 30s 会重复生成空快照并刷审计事件。
				if st, err := os.Lstat(absDir); err != nil || st.Mode()&os.ModeSymlink != 0 {
					continue
				}
				if agent.WorkspaceUsesSnapshotLinks(s.m.dir, absDir) {
					continue // 已归档为只读快照链接视图，不再重复生成空快照/事件
				}
				id, _ := strconv.ParseInt(t.ID, 10, 64)
				if rerr := agent.RecoverPlannerRounds(s.m.dir, id); rerr != nil {
					log.Printf("[honeypot] 任务 %s 规划轮次恢复失败: %v", t.ID, rerr)
				}
				manifest, files, total, snapErr := agent.SnapshotSandbox(s.m.dir, id, 0, absDir)
				if snapErr == nil {
					// 落盘统一：保留 data/tasks/<id>/... 路径，但内容替换为指向只读隔离
					// 快照的符号链接；蜜罐开/关、意图/任务粒度下工作区浏览与复测都走同一路径。
					if linkErr := agent.ReplaceTaskWorkspaceWithSnapshotLinks(s.m.dir, id, absDir, manifest); linkErr != nil {
						log.Printf("[honeypot] 任务 %s 工作区替换快照链接失败，改为整体清理: %v", t.ID, linkErr)
						if err := os.RemoveAll(absDir); err != nil {
							log.Printf("[honeypot] 销毁任务 %s 工作区失败: %v", t.ID, err)
							continue
						}
					}
				} else if err := os.RemoveAll(absDir); err != nil {
					log.Printf("[honeypot] 销毁任务 %s 工作区失败: %v", t.ID, err)
					continue
				}
				meta := map[string]any{
					"workspace": "data/tasks/" + t.ID, "retention_minutes": policy.Sandbox.RetentionMinutes,
					"runtime": "bubblewrap", "granularity": policy.Sandbox.Granularity,
					"workspace_mode": "readonly_snapshot_links",
				}
				msg := fmt.Sprintf("任务终态，已将工作区 data/tasks/%s 归档并替换为只读快照链接（保留 %d 分钟）", t.ID, policy.Sandbox.RetentionMinutes)
				if snapErr == nil {
					meta["manifest"] = manifest
					meta["files"] = files
					meta["bytes"] = total
					msg += fmt.Sprintf("；已归档 %d 个文件 / %d 字节，清单 %s", files, total, manifest)
				} else {
					meta["snapshot_error"] = snapErr.Error()
					msg += fmt.Sprintf("；审计归档失败，已销毁工作区：%v", snapErr)
				}
				_ = s.m.PG().RecordHoneypotEvent(id, "sandbox_destroyed", msg, meta)
				log.Printf("[honeypot] 任务 %s 工作区已归档为只读快照链接（策略 destroy_on_terminal=true）", t.ID)
			}
		}
		sweep()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sweep()
			}
		}
	}()
}

// startHoneypotBudgetWatchdog evaluates every running task except tasks marked
// budget-exempt, and pauses it when total token usage reaches the effective hard
// limit (task-level override, else the global default). Pausing is a real task
// lifecycle pause (engine cancelled + paused=true + budget_exhausted_reason set),
// not just an add_intent refusal. Wall-clock timeout remains owned by the
// existing deadline coordinator so its settle sequence is not bypassed.
func (s *Server) startHoneypotBudgetWatchdog(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				hpPolicy := s.loadHoneypotPolicy()
				if !hpPolicy.Enabled {
					continue
				}
				for _, t := range s.m.List() {
					if s.resolvedTaskStatus(t) != "running" {
						continue
					}
					lc := t.lifecycleSnapshot()
					// 任务级预算豁免：跳过自动暂停（预算值仍可查看）。
					if lc.BudgetExempt {
						continue
					}
					id, err := strconv.ParseInt(t.ID, 10, 64)
					if err != nil {
						continue
					}
					// 范围硬边界（命令文本扫描 + scope_violations 自动暂停）已移除：
					// 网络层 egress 拦截记 egress_blocked 审计，不再按越界次数暂停任务。
					check, err := s.m.PG().TaskBudgetCheck(id)
					if err != nil || check == nil {
						continue
					}
					// 有效硬预算：任务级值优先；任务未设置（0）时跟随全局默认值。
					// 预算管理页对所有任务展示同一口径，因此这里也覆盖普通任务，
					// 不再限定 honeypot_mode != off；只需总开关开启且任务未豁免。
					maxTokens := lc.MaxTotalTokens
					if maxTokens <= 0 {
						maxTokens = hpPolicy.Budget.MaxTotalTokens
					}
					if maxTokens <= 0 || check.Usage.TotalTokens < maxTokens {
						continue
					}
					reason := fmt.Sprintf("总 Token 达到硬上限（输入+输出：%d/%d）", check.Usage.TotalTokens, maxTokens)
					check.Limits.MaxTotalTokens = maxTokens
					check.Exhausted, check.Reason = true, reason
					if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByBudget); err != nil {
						continue
					}
					if _, err := s.m.PG().Exec(`UPDATE tasks SET budget_exhausted_reason=$2 WHERE id=$1`, id, reason); err != nil {
						log.Printf("[honeypot] task %s 写入预算原因失败: %v", t.ID, err)
					}
					s.m.MarkTaskBudgetExhausted(t.ID, reason)
					_ = s.m.PG().RecordHoneypotEvent(id, "budget_paused", "硬预算耗尽，任务已自动暂停："+reason, map[string]any{
						"limits": check.Limits, "usage": check.Usage,
					})
					log.Printf("[honeypot] task %s 硬预算暂停: %s", t.ID, reason)
				}
			}
		}
	}()
}
