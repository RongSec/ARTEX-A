package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// judgeWorkerLane is the usage-ledger "worker" label for intercept fallback-judge
// calls, so judge spend can be queried apart from the worker/planner/main lanes.
const judgeWorkerLane = "judge"

// chatGuard returns a guard wired with the manager's interceptor, used for chat
// conversations. Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	return s.newTaskGuard()
}

// wireInterceptReviewer installs the LLM fallback judge into the interceptor. The
// judge runs only on tool calls that matched no rule (see intercept.Judge). It
// resolves the configured judge profile (0 → active/default), builds a provider,
// runs a one-shot JSON classification with an explanation for every verdict.
func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		if profileID == 0 {
			if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
				profileID = p.ID
			}
		}
		if profileID == 0 {
			return intercept.Decision{}, fmt.Errorf("未配置可用的裁判模型")
		}
		prov, cfg, ok := s.providerForProfile(profileID)
		if !ok {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("裁判模型 profile %d 不可用", profileID)
		}
		// Tag this call's usage as the "judge" lane so the config page can report
		// how much the fallback approval has spent, separate from model profiles.
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		// 无响应超时每次从最新设置读取（热更新）：流式调用连续 N 秒没有任何
		// 输出就中止；整体超时仍由 intercept.judgeWithConfig 的 ctx 控制。
		idleSecs := s.m.interceptor.GetJudgeConfig().IdleTimeoutSeconds
		text, err := reviewCompletion(ctx, prov, prompt, input, cfg.MaxTokens, idleSecs)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		v := intercept.ParseVerdict(text)
		if v.Action == "" {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("模型裁决格式无效，必须包含裁决、实际操作、成功后的后果和命中规则")
		}
		return intercept.Decision{Action: v.Action, Message: v.Reason, ProfileID: profileID}, nil
	})
}

func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput, maxTokens, idleSecs int) (string, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	// 输出上限跟随所选 LLM 配置的 max_tokens（0=不发送该字段，由服务端默认值决定），
	// 不再在判官里单独写死 2048，避免长解释/推理模型被截断成格式无效。
	// 无响应超时（idleSecs）与整体超时（外层 ctx deadline）同时生效。
	return streamCollectTextIdle(ctx, prov, prompt, string(user), maxTokens, false, idleSecs)
}

// streamCollectText runs a single non-streaming-style completion (thinking off,
// low temperature, bounded output) and returns the concatenated text. The
// budget includes the explanation and complete closing JSON delimiters.
func streamCollectText(ctx context.Context, prov llm.Provider, system, user string) (string, error) {
	return streamCollectTextMax(ctx, prov, system, user, 1024)
}

// streamCollectTextMax 同 streamCollectText，但可指定输出上限——脚本改写这类
// 长输出必须调大（默认 1024 会把 30KB+ 的脚本截断，2026-12-03 实测）。
func streamCollectTextMax(ctx context.Context, prov llm.Provider, system, user string, maxTokens int) (string, error) {
	return streamCollectTextMode(ctx, prov, system, user, maxTokens, false)
}

// streamCollectTextJSON 同 streamCollectTextMax，但要求 provider 走 JSON 输出模式
// （OpenAI 兼容后端会带 response_format=json_object）。澄清/判官这种「必须返回
// 固定字段 JSON」的内部调用用它——纯 prompt 约束实测不可靠（2026-12-05）。
func streamCollectTextJSON(ctx context.Context, prov llm.Provider, system, user string, maxTokens int) (string, error) {
	return streamCollectTextMode(ctx, prov, system, user, maxTokens, true)
}

// streamCollectTextJSONIdle 供澄清/判官用：JSON 模式 + 无响应超时。
func streamCollectTextJSONIdle(ctx context.Context, prov llm.Provider, system, user string, maxTokens int, idleSecs int) (string, error) {
	return streamCollectTextIdle(ctx, prov, system, user, maxTokens, true, idleSecs)
}

// streamCollectTextIdle 与 streamCollectTextMode 相同，但带「无响应超时」：
// 连续 idleSecs 秒没有任何流式增量就中断（用户口径 2026-12-06：超时分两类，
// 一类是 xx 秒完全无响应，一类是整体大兜底）。
func streamCollectTextIdle(ctx context.Context, prov llm.Provider, system, user string, maxTokens int, jsonMode bool, idleSecs int) (string, error) {
	if idleSecs <= 0 {
		return streamCollectTextMode(ctx, prov, system, user, maxTokens, jsonMode)
	}
	ctx2, cancel := context.WithCancel(ctx)
	defer cancel()
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
		Thinking:    "disabled",
		JSONMode:    jsonMode,
	}
	var sb strings.Builder
	type evRes struct {
		ev  llm.StreamEvent
		err error
	}
	ch := make(chan evRes, 32)
	go func() {
		defer close(ch)
		for ev, err := range prov.Stream(ctx2, req) {
			select {
			case ch <- evRes{ev, err}:
			case <-ctx2.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	idle := time.NewTimer(time.Duration(idleSecs) * time.Second)
	defer idle.Stop()
	resetIdle := func() {
		if !idle.Stop() {
			select {
			case <-idle.C:
			default:
			}
		}
		idle.Reset(time.Duration(idleSecs) * time.Second)
	}
	for {
		select {
		case r, ok := <-ch:
			if !ok {
				return sb.String(), nil
			}
			if r.err != nil {
				return sb.String(), r.err
			}
			switch r.ev.Type {
			case llm.SETextDelta:
				sb.WriteString(r.ev.Text)
				resetIdle()
			case llm.SEThinkingDelta, llm.SEToolUseStart, llm.SEToolInputJSON:
				// 有输出（思考/工具参数）也算「有响应」，重置无响应计时器。
				resetIdle()
			}
		case <-idle.C:
			cancel()
			return sb.String(), fmt.Errorf("无响应超时（%d 秒无任何输出）", idleSecs)
		case <-ctx.Done():
			return sb.String(), ctx.Err()
		}
	}
}

func streamCollectTextMode(ctx context.Context, prov llm.Provider, system, user string, maxTokens int, jsonMode bool) (string, error) {
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
		Thinking:    "disabled",
		JSONMode:    jsonMode,
	}
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// --- intercept rule CRUD ---

func (s *Server) interceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateInterceptRule(req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateInterceptRule(id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.ToggleInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- pending (ask) ---

func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	writeJSON(w, 200, map[string]any{"pending": pending})
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptPending(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListTaskIntercepts(taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListAllIntercepts(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{Status: q.Get("status"), DecisionSource: q.Get("decision_source"), Clarify: q.Get("clarify")}
	switch filter.Status {
	case "", "pending", "clarifying", "allowed", "denied", "timeout":
	default:
		return filter, fmt.Errorf("status 必须是 pending、clarifying、allowed、denied 或 timeout")
	}
	switch filter.Clarify {
	case "", "allow", "deny", "ask_human", "failed", "none":
	default:
		return filter, fmt.Errorf("clarify 必须是 allow、deny、ask_human、failed、none 或空")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "unknown", "shortcircuit":
	default:
		return filter, fmt.Errorf("decision_source 必须是 model、rule、shortcircuit 或 unknown")
	}
	return filter, nil
}

func interceptPageParams(q url.Values) (int, int) {
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	return page, size
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision string `json:"decision"` // "allowed" | "denied"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "decision 必须是 allowed 或 denied")
		return
	}
	if err := s.m.interceptor.Decide(id, req.Decision == "allowed"); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- tool-config (全局工具拦截范围) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, r *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that should enter
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	if err := s.m.interceptor.SetEnabledTools(req.EnabledTools); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- LLM fallback judge config (全局模型兜底) ---

// interceptGetJudgeConfig returns the resolved judge configuration. Prompt is the
// effective prompt (built-in template when unset), so the UI can prefill it.
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}

// interceptSetJudgeConfig persists the judge configuration.
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	var req intercept.JudgeConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.FailAction {
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "fail_action 必须是 allow、ask 或 deny")
		return
	}
	switch req.AskTimeoutAction {
	case "allow", "deny":
	default:
		writeErr(w, 400, "ask_timeout_action 必须是 allow 或 deny")
		return
	}
	// 空值兼容尚未认识该字段的旧前端（SetJudgeConfig 会保留既有设置）。
	switch req.AskPolicy {
	case "", "auto", "human":
	default:
		writeErr(w, 400, "ask_policy 必须是 auto 或 human")
		return
	}
	if err := s.m.interceptor.SetJudgeConfig(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// interceptJudgeUsage returns the fallback judge's cumulative token spend plus a
// recent daily series, for the config page. ?days bounds the daily series (default 30).
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, usage)
}

// --- helpers ---

type interceptRuleReq struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name 不能为空")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target 必须是 tool_name 或 tool_input")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type 必须是 string 或 regex")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern 不能为空")
	}
	switch req.Action {
	case "allow", "deny", "ask":
	default:
		return fmt.Errorf("action 必须是 allow、deny 或 ask")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern 不是有效正则：%w", err)
		}
	}
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, detail)
}

// The navigation endpoint returns only the original call and its paired result.
func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		// Conversation deletion cascades approval rows. A stale source link still
		// carries its conversation ID, allowing a precise message without retaining
		// deleted conversations or changing their deletion semantics.
		if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if getErr != nil {
				writeErr(w, 500, getErr.Error())
				return
			}
			if conv == nil {
				writeErr(w, http.StatusGone, "对话已被删除")
				return
			}
		}
		writeErr(w, 404, "审批记录已被删除或不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}

// --- 平台自身地址（V12-RULES） ---

// interceptGetPlatformScope 返回「平台自身地址」配置：回环 + 各网卡（自动探测，
// 只读展示）+ 用户额外配置的地址 + 端口。
//
// 用途：控制面 API 规则的 pattern 里写 {{PLATFORM_IPS}} / {{PLATFORM_PORTS}}，
// 规则编译时展开成实际地址集合。一台机器常有多个网卡（127.0.0.1 / 10.x /
// 172.17.x），写死单一地址必然漏。
func (s *Server) interceptGetPlatformScope(w http.ResponseWriter, r *http.Request) {
	detected := intercept.DefaultPlatformIPs()
	var extra []string
	if v, ok, _ := s.m.pg.GetSetting("platform_ips"); ok {
		_ = json.Unmarshal([]byte(v), &extra)
	}
	var ports []string
	if v, ok, _ := s.m.pg.GetSetting("platform_ports"); ok {
		_ = json.Unmarshal([]byte(v), &ports)
	}
	effective := append([]string{}, detected...)
	effective = append(effective, extra...)
	writeJSON(w, 200, map[string]any{
		"detected_ips":     detected, // 自动探测（只读）
		"extra_ips":        extra,    // 用户额外配置
		"ports":            ports,    // 空=用默认 8801/8787/8802
		"default_ports":    intercept.DefaultPlatformPorts(),
		"effective_ips":    dedupeStrings(effective),
		"placeholder_ip":   "{{PLATFORM_IPS}}",
		"placeholder_port": "{{PLATFORM_PORTS}}",
	})
}

// interceptSetPlatformScope 保存用户额外配置的平台地址/端口，并让规则重新加载
// （地址变了，编译期展开的结果就变了）。
func (s *Server) interceptSetPlatformScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExtraIPs []string `json:"extra_ips"`
		Ports    []string `json:"ports"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ips, _ := json.Marshal(dedupeStrings(req.ExtraIPs))
	ports, _ := json.Marshal(dedupeStrings(req.Ports))
	if err := s.m.pg.SetSetting("platform_ips", string(ips)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.pg.SetSetting("platform_ports", string(ports)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if s.m.interceptor != nil {
		// 规则表缓存里存的是「展开后的正则」，改了地址必须让它失效才会重编译。
		s.m.interceptor.Invalidate()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// dedupeStrings 去空去重、保序。
func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// wireInterceptClarifier 装配「审批前自动澄清」回调（V13-CLARIFY）。
//
// pending 产生后由 intercept 包并行调用：拿着待审操作去问对应任务的规划者——
// 你在干什么 / 为什么这么干 / 正在修改什么。规划者侧有铁律（如实、不淡化、
// 可审计，见 intercept.DefaultClarifyPrompt），回答 JSON 化：
//   - answered 且 verdict=allow → 拦截层直接放行（decision_source=model）
//   - answered 但 verdict=ask_human → 澄清写进 pending 行，人工审批卡可见
//   - answered=false / 超时 / 失败 → 什么都不做，原人工/超时路径照旧
//
// 不是新造审批链：只在 pending → 人工 之间加一个分支，轮子还是那套。
func (s *Server) wireInterceptClarifier() {
	// 取证式澄清是唯一路径（2026-12-07 用户口径）。
	//
	// 旧的四问路径已删除：它把「预塞的证据池」当作依据，模型并未主动取证，
	// 产出的记录看起来有依据（记录#xxxx）却无法复核，也没有溯源链——正是用户
	// 反复看到的「判定说明很粗略、未取证却有依据」。留着它就是制造误导读数。
	//
	// 现在：取证式澄清由 agenticClarify 执行；并发槽位在 runClarifySync 开始整体
	// 超时计时前获取（排队不耗超时）；失败/超时返回空结果，由 HandleAsk 按澄清
	// 超时策略处置，绝不伪造判断。
	s.m.interceptor.SetClarifySlotAcquirer(acquireClarifySlot)
	s.m.interceptor.SetClarifier(func(ctx context.Context, pendingID int64, taskID, agentName, toolName string, input []byte, reason string) intercept.ClarifyResult {
		res, ok := s.agenticClarify(ctx, pendingID, taskID, toolName, input, reason)
		if !ok {
			log.Printf("[clarify] pending #%d task %s 取证式澄清不可用（无 profile/超时/调用失败）→ 转人工", pendingID, taskID)
			return intercept.ClarifyResult{}
		}
		return res
	})
}

// truncRunes 按 rune 截断（日志用），超长补省略号与原长。
func truncRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(共 %d 字)", len(r))
}

// commandHasWriteIntent 判断命令行是否包含「改数据」的意图。用于澄清归属不明时的
// 分流：无写意图 → 按只读放行（不打扰人）；有写意图 → 才转人工。
func commandHasWriteIntent(input string) bool {
	t := strings.ToLower(input)
	// HTTP 写方法
	for _, m := range []string{"-x post", "-x put", "-x delete", "-x patch", "--request post", "--request put", "--request delete", "--request patch", "-d '", "-d \""} {
		if strings.Contains(t, m) {
			return true
		}
	}
	// 文件/系统写操作
	for _, m := range []string{"rm -", "rm\"", " mv ", " mkdir", " chmod", " chown", "> /", ">> /", "tee ", "dd if=", "truncate"} {
		if strings.Contains(t, m) {
			return true
		}
	}
	// 执行外部脚本（内容不可见）：无法判断其写意图，视为需要人判断
	for _, m := range []string{"python", "bash -c", "sh -c", "./"} {
		if strings.Contains(t, m) {
			return true
		}
	}
	// 数据库/SQL 写
	for _, m := range []string{"insert into", "update ", "delete from", "drop table", "drop database", "truncate table", "alter table"} {
		if strings.Contains(t, m) {
			return true
		}
	}
	return false
}

// ---- 判官/澄清 并发设置（2026-12-07 用户要求：页面可设置）----

// GET /api/intercept/concurrency
func (s *Server) concurrencySettingsGet(w http.ResponseWriter, r *http.Request) {
	judge, clarify := 4, 2
	if v, ok, err := s.m.pg.GetSetting("intercept_judge_concurrency"); err == nil && ok {
		if n, e := strconv.Atoi(v); e == nil && n >= 1 && n <= 8 {
			judge = n
		}
	}
	if v, ok, err := s.m.pg.GetSetting("intercept_clarify_concurrency"); err == nil && ok {
		if n, e := strconv.Atoi(v); e == nil && n >= 1 && n <= 8 {
			clarify = n
		}
	}
	writeJSON(w, 200, map[string]any{"judge_concurrency": judge, "clarify_concurrency": clarify})
}

// PUT /api/intercept/concurrency
func (s *Server) concurrencySettingsSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		JudgeConcurrency   *int `json:"judge_concurrency"`
		ClarifyConcurrency *int `json:"clarify_concurrency"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	if body.JudgeConcurrency != nil {
		n := *body.JudgeConcurrency
		if n < 1 {
			n = 4
		}
		if n > 8 {
			n = 8
		}
		if err := s.m.pg.SetSetting("intercept_judge_concurrency", strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if s.m.interceptor != nil {
			intercept.SetJudgeConcurrency(n)
		}
	}
	if body.ClarifyConcurrency != nil {
		n := *body.ClarifyConcurrency
		if n < 1 {
			n = 2
		}
		if n > 8 {
			n = 8
		}
		if err := s.m.pg.SetSetting("intercept_clarify_concurrency", strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		SetClarifyConcurrency(n)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
