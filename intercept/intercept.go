// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// SessionScope 返回当前调用所属会话/任务的稳定标识，供调用方按「同一次会话」
// 分区缓存（见 guard 的判官结论缓存）。
//
// 会话 ID 优先；后台任务的 context 带 taskID/agentName 而没有会话 ID，用它们
// 兜底；两者皆无时返回空串 —— 由调用方决定空串的语义（缓存实现把它当作单一
// 分区，仍受 TTL 与容量上限约束）。
func SessionScope(ctx context.Context) string {
	if id := ConvIDFromContext(ctx); id != 0 {
		return "conv:" + strconv.FormatInt(id, 10)
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	if taskID != "" || agentName != "" {
		return "task:" + taskID + "/" + agentName
	}
	return ""
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

// TaskIDFromContext 返回 WithTaskContext 注入的任务 id（空串表示不在任务上下文，
// 如普通聊天会话）。供 guard 的内置规则按任务查外部资产范围。
func TaskIDFromContext(ctx context.Context) string {
	taskID, _ := taskInfoFromCtx(ctx)
	return taskID
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db            *db.DB
	mu            sync.RWMutex
	cached        []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools  map[string]bool // nil means not loaded yet
	pending       *pendingManager
	reviewer      Reviewer                             // nil = LLM fallback judge not wired
	clarifier     Clarifier                            // nil = 审批前自动澄清分支关闭（见 clarify.go）
	clarifySlot   func(context.Context) (func(), bool) // 可选：等待澄清并发槽位（排队不计超时）
	externalTools map[string]externalToolVerdict       // 工具是否必须送判官（TTL 60s，见 tool_external.go）
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.externalTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	// V12-RULES：规则里的平台地址用占位符写，编译时展开成本机实际地址集合
	// （回环 + 各网卡 + 设置项追加）。展开在编译期做一次，匹配路径零开销。
	extraIPs, platformPorts := i.platformScopeFromSettings()
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			pattern := ExpandPlatformPlaceholders(r.Pattern, extraIPs, platformPorts)
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue // skip rules with bad regex rather than crashing
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if json.Unmarshal([]byte(val), &names) != nil {
			i.enabledTools = map[string]bool{}
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		_ = i.loadLocked()
	}
	return i.enabledTools[name]
}

// JudgeAllToolsEnabled 报告白名单外的工具是否也要送判官
// （setting intercept_judge_all_tools，默认 true）。
//
// 读不到设置时按 true：漏判的代价是「MCP/自定义工具完全不受审查」这条安全
// 缺口，多调一次模型的代价只是 token；要省成本必须显式写 false。
func (i *Interceptor) JudgeAllToolsEnabled() bool {
	if i == nil || i.db == nil {
		return true
	}
	return i.db.GetBool(SettingJudgeAllTools, true)
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return []string{}, nil
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeIdleTimeoutSecs  = "llm_judge_idle_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingClarifyTimeoutSecs    = "clarify_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
	settingJudgeAskPolicy        = "intercept_judge_ask_policy"
)

// SettingJudgeAllTools 是「白名单外工具也送判官」的开关键（默认 true）。
//
// 默认开：intercept_enabled_tools 只列了内置的 8 个工具，MCP / 自定义工具
// 不在名单里 —— 关掉这个开关等于这些工具既不跑规则、也不过模型，两道防线
// 全部绕开。需要省 token 时才由管理员显式关掉，退回「白名单外直接放行」。
const SettingJudgeAllTools = "intercept_judge_all_tools"

// Judge default values.
//
// FailAction 默认 deny（红线吸收，T02）：判官不可用（超时、报错、输出不可
// 解析）时若回落 allow，等于「审批形同虚设」—— 只要让判官失效就能绕过全部
// 规则。管理员仍可在「系统 → 命令拦截」里显式改成 allow / ask，那是有意的放宽。
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeIdleTimeoutSecs  = 30
	defaultJudgeFailAction       = "deny"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled        bool   `json:"enabled"`
	ProfileID      int64  `json:"profile_id"` // 0 = follow active/default
	Prompt         string `json:"prompt"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	// IdleTimeoutSeconds 是模型判定「无响应超时」：流式调用连续这么久没有任何
	// 输出就中止本次判定（0/越界回落默认值）。
	IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
	FailAction         string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds  int    `json:"ask_timeout_seconds"`
	AskTimeoutAction   string `json:"ask_timeout_action"` // allow|deny
	// AskPolicy 决定判官自己给出 ask 时的收敛方式（V6-AUTO）：
	//   auto（默认）—— 立即按规则自带的 timeout_action 落定终局，不进人工；
	//   human       —— 保留旧行为，回落人工审批。
	AskPolicy string `json:"ask_policy"` // auto|human
}

// 判官 ask 的收敛策略值。
//
// auto 是默认：纯自主任务里人常常不在线，回落人工等于「无人处理 →
// 超时 deny」，大量本可放行的成果会被拦掉。判官拿不准时按规则自己的
// 超时动作收敛，既保持规则语义（rm -rf 类规则超时即拒），又不空等。
// human 留给确实需要人拍板的部署，显式切换后才生效。
const (
	judgeAskPolicyAuto  = "auto"
	judgeAskPolicyHuman = "human"
)

// judgeAskPolicyOf 归一化策略值：缺失/非法一律按 auto（fail-open 到自主）。
// 无库注入配置（测试、嵌入场景）里 AskPolicy 为空时同样落到 auto。
func judgeAskPolicyOf(v string) string {
	if strings.ToLower(strings.TrimSpace(v)) == judgeAskPolicyHuman {
		return judgeAskPolicyHuman
	}
	return judgeAskPolicyAuto
}

// judgeFailAction 解析 llm_judge_fail_action：缺失或非法值回落到
// defaultJudgeFailAction。
//
// 抽成纯函数是为了能在没有数据库的环境里确定性地测这条安全默认值 —— 它
// 是「判官不可用时到底放不放行」的唯一开关。
func judgeFailAction(stored string) string {
	switch v := strings.TrimSpace(stored); v {
	case "allow", "ask", "deny":
		return v
	}
	return defaultJudgeFailAction
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	failStored, _, _ := i.db.GetSetting(settingJudgeFailAction)
	c := JudgeConfig{
		Enabled:            i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:          int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:     i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		IdleTimeoutSeconds: i.getSettingInt(settingJudgeIdleTimeoutSecs, defaultJudgeIdleTimeoutSecs),
		FailAction:         judgeFailAction(failStored),
		AskTimeoutSeconds:  i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:   i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
		AskPolicy:          i.getSettingChoice(settingJudgeAskPolicy, judgeAskPolicyAuto, judgeAskPolicyAuto, judgeAskPolicyHuman),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.IdleTimeoutSeconds < 5 || c.IdleTimeoutSeconds > 600 {
		c.IdleTimeoutSeconds = defaultJudgeIdleTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	idle := c.IdleTimeoutSeconds
	if idle <= 0 {
		idle = defaultJudgeIdleTimeoutSecs
	}
	if idle < 5 {
		idle = 5
	}
	if idle > 600 {
		idle = 600
	}
	if err := i.db.SetSetting(settingJudgeIdleTimeoutSecs, strconv.Itoa(idle)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	// 空值来自尚未认识该字段的旧前端：保留既有设置，不要静默重置成 auto。
	policy := judgeAskPolicyOf(c.AskPolicy)
	if strings.TrimSpace(c.AskPolicy) == "" {
		if v, ok, _ := i.db.GetSetting(settingJudgeAskPolicy); ok {
			policy = judgeAskPolicyOf(v)
		}
	}
	if err := i.db.SetSetting(settingJudgeAskPolicy, policy); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). On model error or an unparseable reply it
// falls back to the configured FailAction. Ask verdicts carry the human-approval
// timeout so the existing HandleAsk consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	return i.judgeWithConfig(ctx, i.judgeConfig(), tool, arguments)
}

// judgeWithConfig 是 Judge 的无库可测核：配置由调用方传入，db 只在
// judgeConfig() 读设置时被触及。与 judgeFailAction/matchRule 同款抽法 ——
// 「交不交裁、按什么裁」是安全语义，必须能在没有库的环境里确定性测。
func (i *Interceptor) judgeWithConfig(ctx context.Context, cfg JudgeConfig, tool string, arguments json.RawMessage) (Decision, bool) {
	// 并发闸门：拿不到槽位就排队（不消耗判官超时），ctx 取消则放弃。
	select {
	case judgeSem <- struct{}{}:
		defer func() { <-judgeSem }()
	case <-ctx.Done():
		return Decision{}, false
	}
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "审查上下文不完整，需要人工确认：" + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		msg := "模型审批失败,按失败策略处理: " + err.Error()
		// 整体超时与无响应超时分开留痕：整体超时是判官总预算耗尽；无响应超时
		// 已在流式收集层写成明确错误，这里不覆盖。
		if errors.Is(cctx.Err(), context.DeadlineExceeded) && !strings.Contains(err.Error(), "无响应超时") {
			msg = fmt.Sprintf("模型审批失败,按失败策略处理: 整体超时（%d 秒）", cfg.TimeoutSeconds)
		}
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: msg}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "模型输出无法解析,按失败策略处理"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[模型] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[模型]") {
		out.Message = "[模型] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

// judgeAskOverridesHuman 纯函数：判官对 ask 规则交裁的 verdict 是否能直接终结
// 审批（true），还是必须回落人工审批（false）。
//
// 只有【模型真实给出的】allow/deny 才在这里终结；以下三种不终结：
//   - judged=false：判官未开启或 reviewer 未接线；
//   - ModelFallback=true：判官报错/超时/输出不可解析。失败时不走 FailAction
//     而交人工，是因为这里的上下文与无规则命中路径不同 —— ask 规则命中说明
//     人工通道必然可用，回落 deny 会白白晾着能拍板的人，回落 allow 等于
//     「让判官失效就必然放行」，交人工是唯一既不被绕过也不被卡死的语义。
//     fail-closed 不因此改变：人工通道自身仍是 pending+超时→deny。
//   - 模型给出 ask verdict：本函数返回 false；是否仍回落人工由 askVerdictWithConfig
//     按 intercept_judge_ask_policy 决定（V6-AUTO 起默认按规则超时动作自主落定，
//     不再空等人工）。
func judgeAskOverridesHuman(d Decision, judged bool) bool {
	return judged && !d.ModelFallback && (d.Action == "allow" || d.Action == "deny")
}

// JudgeAskVerdict 把一条命中 ask 规则的调用交给模型判官裁决（V4-D 修复1）。
// 此前 Judge() 只在【无任何规则命中】时运行，用户显式配置 action=ask 的规则
// 命中后直接进人工等待（实测 60s 超时即 deny）——判官开着时这不是预期语义。
//
// 返回 (verdict, true) 当判官开启、已接线且给出终局裁决。终局有两类：
//   - 模型真实给出 allow/deny —— [模型] 留痕；
//   - 模型给出 ask 且 intercept_judge_ask_policy=auto（默认）—— 按规则
//     timeout_action 立即合成 allow/deny —— [自主] 留痕，不进 pending。
//
// 返回 (Decision{}, false) 时调用方保持现 ask 语义转人工审批，仅剩两种情形：
// 判官未开启/未接线，或策略显式设为 human。
//
// RuleID 保持 Judge() 置的 0 → DB 行 decision_source 按 reason 的 [模型]/[自主]
// 前缀归为 model（见 db.interceptSource），规则归属仍记在 audit.RuleName 里。
func (i *Interceptor) JudgeAskVerdict(ctx context.Context, rule Decision, tool string, arguments json.RawMessage) (Decision, bool) {
	return i.askVerdictWithConfig(ctx, i.judgeConfig(), rule, tool, arguments)
}

// askVerdictWithConfig 是 JudgeAskVerdict 的无库可测核（配置注入版），与
// judgeWithConfig 同款抽法：设置读取留在外层，路由与留痕语义可脱离 DB 测。
// judgeSem 是判官的全局并发闸门（2026-12-07 用户要求）。
// 与澄清同理：acquire 之后才计时，排队不占判官 15s 预算。
var judgeSem = make(chan struct{}, 4)

// SetJudgeConcurrency 调整判官并发（设置项触发）。
func SetJudgeConcurrency(n int) {
	if n < 1 {
		n = 4 // 空/非法 → 默认 4（用户口径 2026-12-08）
	}
	if n > 8 {
		n = 8
	}
	close(judgeSem)
	judgeSem = make(chan struct{}, n)
}

func (i *Interceptor) askVerdictWithConfig(ctx context.Context, cfg JudgeConfig, rule Decision, tool string, arguments json.RawMessage) (Decision, bool) {
	d, judged := i.judgeWithConfig(ctx, cfg, tool, arguments)
	if judgeAskOverridesHuman(d, judged) {
		d.RuleName = rule.RuleName
		d.Message = "[模型] ask 规则[" + rule.RuleName + "]交模型裁决：" + strings.TrimPrefix(d.Message, "[模型] ")
		return d, true
	}
	// 判官自己也没有结论（真实给出 ask）且策略为 auto：立即按规则超时动作
	// 落定终局。这里【不】进 pending —— 自主任务里人不在线，回落人工只会
	// 等到超时再按同一个 timeout_action 拒掉，白耗一轮。
	// 判官故障（ModelFallback）不在此列：仍回落人工，见函数注释。
	if judged && !d.ModelFallback && d.Action == "ask" && judgeAskPolicyOf(cfg.AskPolicy) == judgeAskPolicyAuto {
		// 2026-12-07 用户口径：判官 ASK 必须进入「澄清支线」——先让澄清者带工具取证，
		// 澄清判不了才转人工。旧实现在 auto 策略下直接按 timeout_action 衰减（deny），
		// 等于整个澄清环节被跳过，这是「判官→askhuman→澄清」链路断掉的根因。
		// 返回 judged=false：上层按规则的 ask 处理（走 HandleAsk → 触发澄清）。
		d.RuleName = rule.RuleName
		if !strings.HasPrefix(d.Message, "[模型]") {
			d.Message = "[模型] " + d.Message
		}
		return d, false
	}
	return Decision{}, false
}

// autonomousJudgeAskDecision 把「判官不确定」合成为终局决策（V6-AUTO）。
//
// action 取规则自己的 timeout_action（空/非法按 deny）：判官拿不准不等于
// 放宽，规则的收敛意图仍然生效。RuleID 保持 0、reason 带 [自主] 前缀，
// db.interceptSource 据此归为 model；规则归属只留在 RuleName 上。
func autonomousJudgeAskDecision(rule, judged Decision) Decision {
	action := rule.TimeoutAction
	if action != "allow" && action != "deny" {
		action = "deny"
	}
	label := "拦截"
	if action == "allow" {
		label = "放行"
	}
	reason := strings.TrimSpace(strings.TrimPrefix(judged.Message, "[模型] "))
	if reason == "" {
		reason = "判官未给出理由"
	}
	return Decision{
		ModelInput:       judged.ModelInput,
		ModelInputDigest: judged.ModelInputDigest,
		ConfigDigest:     judged.ConfigDigest,
		ProfileID:        judged.ProfileID,
		Action:           action,
		RuleName:         rule.RuleName + "·判官不确定",
		Message: "[自主] 判官无法确定该操作，按规则的超时策略「" + label +
			"」直接执行（原判官理由：" + reason + "）",
	}
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "放行"
	case "deny":
		return "拦截"
	case "ask":
		return "转人工审批"
	default:
		return action
	}
}

// 审批防疲劳（可用性参数，故可热改；安全边界不在这里）。T02 红线吸收，照 reArtex。
const (
	settingAskBurstThreshold  = "intercept_ask_burst_threshold"
	settingAskBurstWindowSecs = "intercept_ask_burst_window_seconds"
)

const (
	// defaultAskBurstThreshold 是窗口内「允许进入人工审批」的最大次数。
	// 第 N+1 次起直接拒绝（不再打扰人），治「疲劳点 allow」的无限循环。
	defaultAskBurstThreshold = 5
	// defaultAskBurstWindowSecs 是计数窗口（秒）。
	defaultAskBurstWindowSecs = 600
)

// AskBurstExceeded 判断该 agent 在时间窗内对某工具的审批请求是否已达阈值。
//
// 只对【有 agent 归属】的请求计数：会话侧没有 agent 归属，计了会误伤人。
// 计数失败时返回 false（不升级）：这个计数是防疲劳措施、不是安全边界，
// 误拒的代价（正常任务被卡死）高于漏拒的代价（人多点一次 allow）。
func (i *Interceptor) AskBurstExceeded(ctx context.Context, toolName string) bool {
	_, agentName := taskInfoFromCtx(ctx)
	if agentName == "" {
		return false
	}
	threshold := i.getSettingInt(settingAskBurstThreshold, defaultAskBurstThreshold)
	if threshold <= 0 {
		return false
	}
	window := i.getSettingInt(settingAskBurstWindowSecs, defaultAskBurstWindowSecs)
	if window <= 0 {
		window = defaultAskBurstWindowSecs
	}
	since := time.Now().Add(-time.Duration(window) * time.Second)
	n, err := i.db.CountRecentInterceptAsks(agentName, toolName, since)
	if err != nil {
		return false
	}
	return n >= threshold
}

// defaultAskTimeoutSecs 是 DB 规则 ask 类的默认审批超时。
//
// 种子规则照抄了 timeout_enabled=false，照抄即「审批无限等待」——审批挂着
// 不回来，人不在的时候这条面就永远卡住。默认给 60s 且超时即拒：超时放行
// 等于「人不在就通过」。
const defaultAskTimeoutSecs = 60

// matchRule 把一条命中的 DB 规则变成 Decision。
//
// 抽成纯函数是为了能在没有数据库的环境里确定性地测「ask 类规则是否带默认
// 超时」——那是一条安全默认值，只能靠纯函数测（走 DB 的路径要库就绪）。
func matchRule(r db.InterceptRule) Decision {
	msg := r.Message
	if msg == "" {
		msg = defaultMessage(r.Action, r.Name)
	}
	configJSON, _ := json.Marshal(r)
	dec := Decision{
		RuleName: r.Name, ConfigDigest: digestInput(configJSON),
		Action:         r.Action,
		Message:        msg,
		RuleID:         r.ID,
		TimeoutEnabled: r.TimeoutEnabled,
		TimeoutSeconds: r.TimeoutSeconds,
		TimeoutAction:  r.TimeoutAction,
	}
	if dec.Action == "ask" && !dec.TimeoutEnabled {
		dec.TimeoutEnabled = true
		dec.TimeoutSeconds = defaultAskTimeoutSecs
		dec.TimeoutAction = "deny"
	}
	return dec
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil || len(rules) == 0 {
		return Decision{}, false
	}
	normalized := normalizeToolInput(input)
	for _, r := range rules {
		if ruleMatches(r, toolName, input, normalized) {
			return matchRule(r.InterceptRule), true
		}
	}
	return Decision{}, false
}

func ruleMatches(r compiledRule, toolName string, input []byte, normalized string) bool {
	var subjects []string
	switch r.MatchTarget {
	case "tool_name":
		subjects = []string{toolName}
	case "tool_input":
		// raw 与解码后的字段值都扫：raw 覆盖 normalized 没列进白名单的字段，
		// normalized 覆盖 \u002f 这类 JSON 转义绕过。任一命中即算命中。
		subjects = []string{string(input)}
		if normalized != "" {
			subjects = append(subjects, normalized)
		}
	default:
		return false
	}
	if r.MatchType == "regex" {
		if r.re == nil {
			return false
		}
		for _, s := range subjects {
			if r.re.MatchString(s) {
				return true
			}
		}
		return false
	}
	for _, s := range subjects {
		if strings.Contains(s, r.Pattern) {
			return true
		}
	}
	return false
}

// normalizeToolInput 对入参做 JSON 深解码。norma 流式路径原样透传入参、
// 不解码不重序列化，故 {"command":"\u0072m -rf /tmp"} 的字节里不存在字符
// 'r'，词表正则永不命中。返回空串表示非 JSON 对象，调用方应只匹配 raw。
func normalizeToolInput(input []byte) string {
	if len(input) == 0 || input[0] != '{' {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(input, &m); err != nil {
		return ""
	}
	fields := []string{"command", "text", "pattern", "file_path", "path", "query", "description", "content", "args"}
	var b strings.Builder
	for _, k := range fields {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch t := v.(type) {
		case string:
			b.WriteString(t)
			b.WriteByte('\n')
		default:
			enc, err := json.Marshal(t)
			if err == nil {
				b.Write(enc)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "拦截规则 [" + name + "] 禁止执行此工具"
	case "ask":
		return "拦截规则 [" + name + "] 要求用户审批，请等待"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
	// 被拦下的判定进审计链：intercept_pending 的行可以直接被改，链能报出断在第几条。
	if status == "denied" {
		i.appendAuditEvent(ctx, dec, toolName, input, "denied")
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}
	// 人工审批也是判定动作，进审计链（放行/拒绝/超时都在这张 pending 行上）。
	i.appendAuditEvent(ctx, dec, toolName, input, "ask")

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// 自动澄清（2026-12-06 重构为同步前置）：只在 ask 时接管，且必须在进入
	// 「人工等待 + 规则超时」之前完成，避免澄清与审批超时竞速导致 allow 晚到被丢。
	//   allow + in_scope → 立即放行（不进入人工等待）
	//   deny             → 立即拒绝
	//   ask_human/失败/超时 → 按 clarify_timeout_action 处置（默认转人工）
	if i.ClarifyEnabled() && i.clarifier != nil {
		// 澄清期间状态=clarifying：不出现在「待处置」、不发人工提示、不参与审批超时。
		_ = i.db.SetInterceptStatus(pendingID, "clarifying")
		res, ok := i.runClarifySync(ctx, pendingID, dec, taskID, agentName, toolName, input, taskEmit)
		if ok {
			switch strings.ToLower(res.Verdict) {
			case "allow":
				// verdict=allow 已由结构化字段合成（data_owner 非 target）；这里
				// 不再用 in_scope 卡一道——实测模型常把 in_scope 填 false（它理解成
				// 「是否需要人确认」），会把本该放行的澄清卡在人工队列（#236）。
				_, _ = i.db.ResolveIntercept(pendingID, "allowed", "allow",
					"澄清放行：执行者说明该操作只读/只动自建产物（见澄清记录）")
				return true
			case "deny":
				if resolved, err := i.db.ResolveIntercept(pendingID, "denied", "deny",
					"澄清拒绝：执行者判定该操作会改动目标原有数据或超出范围（见澄清记录）"); err == nil && resolved {
					_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "澄清拒绝，未执行", false)
				}
				return false
			}
		} else {
			// 澄清失败/超时：按独立策略处置
			switch i.ClarifyTimeoutAction() {
			case "allow":
				_, _ = i.db.ResolveIntercept(pendingID, "allowed", "allow", "澄清超时/失败，按策略放行")
				return true
			case "deny":
				_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "澄清超时/失败，按策略拒绝")
				return false
			}
			// ask_human：继续往下走人工等待
		}
		// 澄清未给出 allow/deny（上面两个 case 已 return）：恢复为待人工，
		// 此后才出现「待处置」、人工提示与审批超时。
		_ = i.db.SetInterceptStatus(pendingID, "pending")
	}
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("工具 %s 请求审批 (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "审批超时，按超时策略处理")
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("审批已处理或不存在，请刷新记录")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "人工拒绝执行"
	if allowed {
		action, reason = "allow", "人工允许执行"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}

// MatchToolName 只跑 match_target='tool_name' 的规则。
//
// 给「纯记录类工具」用：它们只写 DB、不执行命令，tool_input 规则扫它们等于
// 禁止在证据里引用被拦命令的原文（审计恰恰需要那段原文）。工具名本身仍是
// 判定对象——create_mcp 这类该禁的照禁。
func (i *Interceptor) MatchToolName(toolName string) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		return Decision{}, false
	}
	for _, r := range rules {
		if r.MatchTarget != "tool_name" {
			continue
		}
		if ruleMatches(r, toolName, nil, "") {
			return matchRule(r.InterceptRule), true
		}
	}
	return Decision{}, false
}
