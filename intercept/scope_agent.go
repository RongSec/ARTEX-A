package intercept

// scope_agent.go —— 范围扩张审计的取证式驱动器。
//
// 旧做法只把事件字段 + 部分任务信息一次性塞给模型，证据不足时模型只能猜。
// 新做法复用澄清审批同一套只读取证工具：模型可以先读 transcript / activity /
// intent / 文件 / 材料原文，再输出带 evidence 与 chain 的裁决 JSON。
// 工具执行器由 server 侧复用 clarifyToolExecutor，保证两类审批取证口径一致。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// ScopeAuditOutcome 是取证式范围扩张审计的最终结论。
type ScopeAuditOutcome struct {
	Decision  string            `json:"decision"` // approve | approve_exact | reject | ask_human
	Reason    string            `json:"reason"`
	Evidence  []ClarifyEvidence `json:"evidence,omitempty"`
	Chain     []ClarifyStep     `json:"chain,omitempty"`
	Rounds    int               `json:"rounds"`
	ToolsUsed []string          `json:"tools_used"`
}

// AgenticScopeAuditor 驱动范围扩张审计的多轮取证。
type AgenticScopeAuditor struct {
	Provider    llm.Provider
	Executor    ClarifyExecutor
	MaxRounds   int           // 含工具调用轮，默认 4
	MaxTokens   int           // 单轮输出上限，跟随所选 LLM 配置（0=不发送上限）
	IdleTimeout time.Duration // 单轮模型调用无响应超时（<=0 不启用）
	Trace       func(round int, kind, text string)
}

// Run 跑完整个审计流程。sys 为审计提示词，user 为待审事件 JSON。
func (a *AgenticScopeAuditor) Run(ctx context.Context, sys, user string) (ScopeAuditOutcome, []llm.Message, error) {
	maxRounds := a.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 4
	}
	history := []llm.Message{llm.UserText(user)}
	var out ScopeAuditOutcome
	for round := 1; round <= maxRounds; round++ {
		out.Rounds = round
		text, toolCalls, err := a.collectTurn(ctx, sys, history, round, maxRounds)
		if err != nil {
			return out, history, err
		}
		if len(toolCalls) == 0 {
			if v, perr := ParseScopeAuditOutcome(text); perr == nil {
				if a.Trace != nil && strings.TrimSpace(text) != "" {
					a.Trace(round, "answer", text)
				}
				v.Rounds = round
				v.ToolsUsed = out.ToolsUsed
				return v, history, nil
			}
			if strings.TrimSpace(text) == "" {
				// 空响应时催一次，避免偶发空输出直接转人工。
				history = append(history, llm.UserText("请直接按约定 JSON 输出你的裁决（decision/reason/evidence/chain）。"))
				text2, calls2, err2 := a.collectTurn(ctx, sys, history, maxRounds, maxRounds)
				if err2 == nil {
					if v, perr2 := ParseScopeAuditOutcome(text2); perr2 == nil {
						v.Rounds = round
						v.ToolsUsed = out.ToolsUsed
						return v, history, nil
					}
					text = text2
					toolCalls = calls2
				}
			}
			if strings.TrimSpace(text) != "" {
				if a.Trace != nil {
					a.Trace(round, "note", text)
				}
				history = append(history, llm.Message{Role: "assistant", Content: []llm.ContentBlock{llm.TextBlock(text)}})
				history = append(history, llm.UserText("请用只读取证工具继续核实，或按约定 JSON 格式给出裁决；若确实无法确认，输出 ask_human 并说明缺哪条证据。"))
				continue
			}
			out.Decision = "ask_human"
			out.Reason = "模型未给出可用回答"
			return out, history, nil
		}
		if a.Trace != nil && strings.TrimSpace(text) != "" {
			a.Trace(round, "note", text)
		}
		for _, tc := range toolCalls {
			out.ToolsUsed = append(out.ToolsUsed, tc.Name)
			if a.Trace != nil {
				a.Trace(round, "tool_call", tc.Name+" "+string(tc.Input))
			}
			result, err := a.Executor.Execute(ctx, tc.Name, tc.Input)
			if err != nil {
				result = "ERROR: " + err.Error()
			}
			if a.Trace != nil {
				a.Trace(round, "tool_result", truncateRunes(result, 600))
			}
			history = append(history, llm.Message{
				Role:    "assistant",
				Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: tc.ID, Name: tc.Name, Input: tc.Input}},
			})
			history = append(history, llm.Message{
				Role:    "user",
				Content: []llm.ContentBlock{llm.ToolResultText(tc.ID, truncateRunes(result, 12000), err != nil)},
			})
		}
	}
	if out.Decision == "" {
		out.Decision = "ask_human"
		out.Reason = "达到审计取证轮次上限仍无法判定"
	}
	return out, history, nil
}

func (a *AgenticScopeAuditor) collectTurn(ctx context.Context, sys string, history []llm.Message, round int, maxRounds int) (string, []toolCall, error) {
	req := llm.CompletionRequest{
		System:    []string{sys},
		Messages:  history,
		MaxTokens: a.MaxTokens,
	}
	if round < maxRounds {
		req.Tools = ScopeAuditToolSchemas()
	} else {
		history = append(history, llm.UserText("这是最后一轮，不再提供工具。请基于已取得的证据直接输出裁决 JSON；若证据仍不足，输出 ask_human 并在 reason 写明缺哪条证据。"))
		req.Messages = history
	}
	var sb strings.Builder
	var calls []toolCall
	consume := func(ev llm.StreamEvent) {
		switch ev.Type {
		case llm.SETextDelta:
			sb.WriteString(ev.Text)
		case llm.SEToolUseStart:
			calls = append(calls, toolCall{ID: ev.ToolID, Name: ev.ToolName})
		case llm.SEToolInputJSON:
			if len(calls) > 0 {
				calls[len(calls)-1].Input = append(calls[len(calls)-1].Input, []byte(ev.Text)...)
			}
		}
	}
	if a.IdleTimeout <= 0 {
		for ev, err := range a.Provider.Stream(ctx, req) {
			if err != nil {
				return sb.String(), calls, err
			}
			consume(ev)
		}
		return sb.String(), calls, nil
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type turnEvent struct {
		ev  llm.StreamEvent
		err error
	}
	ch := make(chan turnEvent, 32)
	go func() {
		defer close(ch)
		for ev, err := range a.Provider.Stream(cctx, req) {
			select {
			case ch <- turnEvent{ev: ev, err: err}:
			case <-cctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	idle := time.NewTimer(a.IdleTimeout)
	defer idle.Stop()
	resetIdle := func() {
		if !idle.Stop() {
			select {
			case <-idle.C:
			default:
			}
		}
		idle.Reset(a.IdleTimeout)
	}
	for {
		select {
		case r, ok := <-ch:
			if !ok {
				return sb.String(), calls, nil
			}
			if r.err != nil {
				return sb.String(), calls, r.err
			}
			resetIdle()
			consume(r.ev)
		case <-idle.C:
			cancel()
			return sb.String(), calls, fmt.Errorf("范围审计无响应超时（%s 内无任何输出）", a.IdleTimeout)
		case <-ctx.Done():
			return sb.String(), calls, ctx.Err()
		}
	}
}

// ParseScopeAuditOutcome 解析并规范化模型最终输出的裁决 JSON。
func ParseScopeAuditOutcome(text string) (ScopeAuditOutcome, error) {
	raw := strings.TrimSpace(text)
	if strings.HasPrefix(raw, "```") {
		raw = strings.TrimPrefix(raw, "```json")
		raw = strings.TrimPrefix(raw, "```")
		raw = strings.TrimSuffix(raw, "```")
		raw = strings.TrimSpace(raw)
	}
	if i := strings.Index(raw, "{"); i >= 0 {
		if j := strings.LastIndex(raw, "}"); j > i {
			raw = raw[i : j+1]
		}
	}
	var out ScopeAuditOutcome
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return ScopeAuditOutcome{}, err
	}
	d := strings.ToLower(strings.TrimSpace(out.Decision))
	d = strings.ReplaceAll(d, "-", "_")
	d = strings.ReplaceAll(d, " ", "_")
	switch d {
	case "approve", "approved", "approve_suggested", "approve_scope", "suggested":
		d = "approve"
	case "approve_exact", "exact":
		d = "approve_exact"
	case "reject", "rejected", "deny", "denied":
		d = "reject"
	case "ask_human", "ask", "human", "pending", "manual":
		d = "ask_human"
	default:
		return ScopeAuditOutcome{}, fmt.Errorf("decision 非法：%q", out.Decision)
	}
	out.Decision = d
	out.Reason = strings.TrimSpace(out.Reason)
	if out.Reason == "" {
		out.Reason = "模型未提供理由"
	}
	if len(out.Evidence) > 12 {
		out.Evidence = out.Evidence[:12]
	}
	cleanEvidence := make([]ClarifyEvidence, 0, len(out.Evidence))
	for _, e := range out.Evidence {
		e.Ref = strings.TrimSpace(e.Ref)
		e.Quote = strings.TrimSpace(e.Quote)
		if e.Ref == "" && e.Quote == "" {
			continue
		}
		cleanEvidence = append(cleanEvidence, ClarifyEvidence{
			Ref:   truncateRunes(e.Ref, 300),
			Quote: truncateRunes(e.Quote, 600),
		})
	}
	out.Evidence = cleanEvidence
	if len(out.Chain) > 12 {
		out.Chain = out.Chain[:12]
	}
	cleanChain := make([]ClarifyStep, 0, len(out.Chain))
	for _, st := range out.Chain {
		st.Step = strings.TrimSpace(st.Step)
		st.Find = strings.TrimSpace(st.Find)
		st.Ref = strings.TrimSpace(st.Ref)
		if st.Step == "" && st.Find == "" && st.Ref == "" {
			continue
		}
		cleanChain = append(cleanChain, ClarifyStep{
			Step: truncateRunes(st.Step, 300),
			Find: truncateRunes(st.Find, 600),
			Ref:  truncateRunes(st.Ref, 300),
		})
	}
	out.Chain = cleanChain
	return out, nil
}

// ScopeAuditToolSchemas 复用澄清审批的只读取证工具，只替换审计场景的描述。
func ScopeAuditToolSchemas() []llm.ToolSchema {
	schemas := ClarifyToolSchemas()
	desc := map[string]string{
		"read_file":       "读任务工作目录里的文件（脚本、配置、响应/扫描原文）。path 相对任务目录或绝对路径（必须在任务目录内）。",
		"read_transcript": "读任务最近的执行记录（谁做了什么、结果如何），用于核实候选目标从哪条命令或响应中被发现。",
		"read_artifact":   "按 artifact_id 读任务材料/产物（源码、配置、HTTP 响应、脚本输出）的原文；风险隔离材料只返回元信息。",
		"read_intent":     "查规划层 intent/fact/goal（可用关键词/kind 过滤），用于确认候选目标是否属于本任务计划或已确认事实。",
		"search_activity": "在任务活动流里按关键词检索（候选 IP/域名/端口、文件名、命令片段），定位候选目标出现的上下文。",
	}
	for i := range schemas {
		if d, ok := desc[schemas[i].Name]; ok {
			schemas[i].Description = d
		}
	}
	return schemas
}
