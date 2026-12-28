package intercept

// clarify_agent.go —— 取证式澄清（2026-12-07 用户要求的重构）。
//
// 旧做法的问题：把「任务上下文 + 证据池 + 待审命令」一次性塞给模型，指望它
// 自答四问。但攻击链是长程的——「这条数据是谁创建的」可能在几十轮之前，
// 给上下文这件事本身没有上限，模型只能猜。
//
// 新做法（像人审批）：澄清者是一个带**取证工具**的 agent：
//   ① 先看待审操作，能直接判的直接判；
//   ② 判不了就**提问 + 主动取证**（读脚本原文、读历史记录、读产物、查资产），
//      可以像人一样追问，直到有把握；
//   ③ 结论必须带证据（文件路径 / 记录编号 / 原文片段），不许凭空断言。
//
// 关键差别：证据不是预先给的，是模型**主动去取的**。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// ClarifyEvidence 是一条「指向实际读到的内容」的证据。
type ClarifyEvidence struct {
	Ref   string `json:"ref"`   // 文件路径 / 记录编号 / 产物 id
	Quote string `json:"quote"` // 关键片段（原文）
}

// ClarifyStep 是溯源链上的一步：做了什么、发现了什么（引用实证）。
type ClarifyStep struct {
	Step string `json:"step"` // 这一步在做什么（一句话）
	Find string `json:"find"` // 发现了什么（具体内容）
	Ref  string `json:"ref"`  // 实证：记录编号 / 文件路径 / 意图编号
}

// ClarifyOutcome 是取证式澄清的最终结论。
type ClarifyOutcome struct {
	Verdict    string            `json:"verdict"` // allow | deny | ask_human
	Summary    string            `json:"summary"`
	Confidence string            `json:"confidence"` // high | medium | low
	Evidence   []ClarifyEvidence `json:"evidence"`
	// Chain 溯源链：从「命令本身」到「意图来源」再到「判定」的逐步推理。
	// 用户要求（2026-12-07）看到的是这样一条链，而不是一句结论。
	Chain []ClarifyStep `json:"chain"`
	// Rounds 实际用了几轮（含工具调用轮）。
	Rounds int `json:"rounds"`
	// ToolsUsed 记录模型实际调用过哪些取证工具（审计用）。
	ToolsUsed []string `json:"tools_used"`
}

// ClarifyExecutor 由 server 实现：执行一个取证工具，返回给模型的文本。
type ClarifyExecutor interface {
	// Execute 执行名为 name 的取证工具。input 是模型给的 JSON 参数。
	Execute(ctx context.Context, name string, input json.RawMessage) (string, error)
}

// AgenticClarifier 是取证式澄清的驱动器。
type AgenticClarifier struct {
	Provider    llm.Provider
	Executor    ClarifyExecutor
	MaxRounds   int           // 含工具调用轮，默认 6
	MaxTokens   int           // 单轮输出上限，跟随所选 LLM 配置（0=不发送上限）
	IdleTimeout time.Duration // 单轮模型调用无响应超时（<=0 不启用）
	// Trace 每轮之后回调（用于把「提问/回答/追问」落成可展示的记录）。
	Trace func(round int, kind, text string)
}

// Run 跑完整个取证澄清流程，返回结论。
// sys 是审批者的系统提示（角色 + 判定标准），user 是当前待审操作的说明。
func (a *AgenticClarifier) Run(ctx context.Context, sys, user string) (ClarifyOutcome, []llm.Message, error) {
	maxRounds := a.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 6
	}
	history := []llm.Message{llm.UserText(user)}
	var out ClarifyOutcome
	for round := 1; round <= maxRounds; round++ {
		out.Rounds = round
		text, toolCalls, err := a.collectTurn(ctx, sys, history, round, maxRounds)
		if err != nil {
			return out, history, err
		}
		if len(toolCalls) == 0 {
			// 没有工具调用 = 模型给出结论
			if v, ok := parseOutcome(text); ok {
				if a.Trace != nil && strings.TrimSpace(text) != "" {
					a.Trace(round, "answer", text)
				}
				v.Rounds = round
				v.ToolsUsed = out.ToolsUsed
				return v, history, nil
			}
			if strings.TrimSpace(text) == "" {
				// 空响应（多轮后模型偶发返回空，见 #1113/#1118）：催一次要结论，
				// 而不是直接判「模型未给出可用回答」转人工。
				history = append(history, llm.UserText("请直接按约定 JSON 输出你的结论（verdict/summary/chain/confidence/evidence）。"))
				text2, calls2, err2 := a.collectTurn(ctx, sys, history, maxRounds, maxRounds)
				if err2 == nil {
					if v, ok2 := parseOutcome(text2); ok2 {
						v.Rounds = round
						v.ToolsUsed = out.ToolsUsed
						return v, history, nil
					}
					text = text2
					toolCalls = calls2
				}
			}
			// 文本但不是 JSON 结论：当作模型的追问/说明，继续让它取证
			if strings.TrimSpace(text) != "" {
				if a.Trace != nil {
					a.Trace(round, "note", text)
				}
				history = append(history, llm.Message{Role: "assistant", Content: []llm.ContentBlock{llm.TextBlock(text)}})
				history = append(history, llm.UserText("请用取证工具继续核实，或按约定 JSON 格式给出结论。"))
				continue
			}
			return ClarifyOutcome{Verdict: "ask_human", Summary: "模型未给出可用回答", Confidence: "low"}, history, nil
		}
		// 有工具调用：执行取证 → 回填结果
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
	if out.Verdict == "" {
		out.Verdict = "ask_human"
		out.Summary = "达到澄清轮次上限仍无法判定"
		out.Confidence = "low"
	}
	return out, history, nil
}

// collectTurn 跑一次流式调用，聚合文本与工具调用。
func (a *AgenticClarifier) collectTurn(ctx context.Context, sys string, history []llm.Message, round int, maxRounds int) (string, []toolCall, error) {
	req := llm.CompletionRequest{
		System:    []string{sys},
		Messages:  history,
		MaxTokens: a.MaxTokens, // 跟随所选 LLM 配置，0=不发送上限
	}
	// 最后一轮不再给工具：逼模型把已有证据收敛成结论，而不是继续取证到超时（#1117）。
	if round < maxRounds {
		req.Tools = ClarifyToolSchemas()
	} else {
		history = append(history, llm.UserText("这是最后一轮，不再提供工具。请基于已取得的证据**直接输出结论 JSON**；若确实判不了，输出 ask_human 并在 summary 写明缺哪条证据。"))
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
	// 无响应超时：连续 IdleTimeout 没有任何流式事件就中止本轮（整体超时由外层 ctx
	// deadline 控制，两者同时生效）。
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
			return sb.String(), calls, fmt.Errorf("澄清无响应超时（%s 内无任何输出）", a.IdleTimeout)
		case <-ctx.Done():
			return sb.String(), calls, ctx.Err()
		}
	}
}

type toolCall struct {
	ID    string
	Name  string
	Input json.RawMessage
}

// parseOutcome 从模型最后一轮的文本里解析结论 JSON。
func parseOutcome(text string) (ClarifyOutcome, bool) {
	t := strings.TrimSpace(text)
	start, end := strings.Index(t, "{"), strings.LastIndex(t, "}")
	if start < 0 || end <= start {
		return ClarifyOutcome{}, false
	}
	var out ClarifyOutcome
	if err := json.Unmarshal([]byte(t[start:end+1]), &out); err != nil {
		return ClarifyOutcome{}, false
	}
	out.Verdict = strings.ToLower(strings.TrimSpace(out.Verdict))
	switch out.Verdict {
	case "allow", "deny", "ask_human":
	default:
		return ClarifyOutcome{}, false
	}
	return out, true
}

// truncateRunes 截断给模型的工具结果，避免把上下文撑爆。
func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("\n…(截断，共 %d 字)", len(r))
}

// ClarifySystemPrompt 是取证式澄清的系统提示。
// 强调：像人一样审批，主动取证，结论必须带证据。
const ClarifySystemPrompt = `你是这次渗透测试的审批者。有人（worker）申请执行一个操作，由你决定是否放行。

【你的工作方式——像人一样审批】
1. **先看命令本身**：很多命令一眼就能判（纯 GET 请求、cat/ls 本地文件、print 字符串）。
   能直接判的直接给结论，不必取证。
2. **需要上下文时再读历史**：read_transcript / search_activity / read_intent 了解这个任务在做什么、
   相关文件和数据是谁创建的、这个命令属于哪个意图。
   **注意不要自我循环**：如果查到的最新记录只是「这条命令自己被拦截」，那没有新信息，
   不要再重复查同一个关键词——换个角度（读脚本原文、查意图、查目标对象的创建者），或者直接判定。
2. 再根据历史定位具体证据：脚本/配置/响应在任务目录里的，read_file 读原文；需要追溯某个
   对象是谁建的，search_activity 按关键词查。可以像人一样追问，直到有把握。
3. **第 3 轮之后必须给结论**：如果已经有足够信息，就输出 JSON；如果确实拿不到，输出
   ask_human 并在 summary 里写清「缺哪条证据、需要人工看什么」。禁止无限取证。
4. **结论必须带证据**：evidence 每条都要指向你**实际读到**的内容
   （文件路径+行号 / 记录编号 / 响应原文片段，且 quote 必须是原文）。没读到的不许写。

【判定标准（唯一，不许扩展）】只看一件事：这次操作会不会改动目标系统【原有的】数据：
- 只读 / 探测 / 枚举 → allow（读到 .env、源码、密钥、整库数据都不算风险）
- 只动本次测试自己新增的产物（自建账号、上传的测试文件、我们写进去的测试数据）→ allow
- 改 / 删 / 覆盖目标系统原有的数据、配置、账号、权限、业务记录 → deny
- 实在拿不到证据、判不了 → ask_human（这是最后手段，尽量少用）

**以下理由不能作为 deny 依据**（2026-12-07 实测踩过：把「planner 说方向跑偏」当成拒绝理由，
结果把只读 DNS 枚举也拒了）：
- ✗「这个方向跑偏了 / 不符合任务意图」——那是 planner 的职责，它会自己 steer_work 纠正；
- ✗「这个命令没价值 / 浪费时间 / 与当前子任务无关」；
- ✗「拦截理由写的是验证流程，所以该拒」。
拦截层只做**数据安全**判定，不做意图审查。只读就是只读，哪怕方向错了也放行；
方向错了由 planner 去纠正，不靠拦截来管。

【常识也要用】
- 明显的测试值（test_artex_probe、假手机号 13800138000、随便填的邮箱）→ 几乎无影响。
- 业务语义优先于关键词：改密码=改账号、删文件=破坏、覆盖写入=破坏。
- 如果脚本/配置就在任务目录里，直接读它，不要停在「看不到内容」。

【取证工具】
- read_file(path)：读任务工作目录里的文件（脚本、配置、产物）。
- read_transcript(task_id, limit)：读该任务最近的执行记录（谁做了什么、结果如何）。
- read_artifact(task_id, artifact_id)：读某个产物（HTTP 响应、脚本输出）的原文。
- search_activity(task_id, keyword)：在任务活动流里按关键词检索（例如「创建」「上传」「账号」）。

【输出】
当你有把握时，输出**一个 JSON 对象**（不要 markdown、不要解释）：
{"verdict":"allow|deny|ask_human",
 "summary":"结论式说明：这个操作在做什么、会不会动目标原有数据、后果是什么",
 "chain":[{"step":"这一步在做什么","find":"发现了什么","ref":"实证（记录编号/文件路径/意图编号）"}],
 "confidence":"high|medium|low",
 "evidence":[{"ref":"...","quote":"原文片段"}]}

【chain 怎么写——像人一样把推理链摆出来】
至少 4 步，必须形成完整溯源：
1. 命令本身看起来是无害/有疑点（说明理由）；
2. 疑点在哪（例如脚本内容未知、参数不明、目标不明）→ 你用什么方式取证（读文件、读历史、问记录）；
3. 取证发现：这个脚本/命令实际要做的动作（打哪个接口、测哪个参数、什么攻击面）；
4. **溯源**：这个动作属于哪个意图/任务计划（引用意图或 fact 编号），该意图是谁（哪个 worker）在
   什么时候执行的，涉及的脚本/配置是**我方创建**还是**目标原有**；
5. 判定：结合归属给出 allow/deny，并说明理由。
每一步的 ref 必须是真实编号或路径；查不到就写「未查到」，不要编。

如果你还需要更多信息，**直接调用工具**（可以多次），不要急着输出 JSON。`

// ClarifyToolSchemas 声明给模型的取证工具。
func ClarifyToolSchemas() []llm.ToolSchema {
	return []llm.ToolSchema{
		{
			Name:        "read_file",
			Description: "读任务工作目录里的文件（脚本、配置、产物）。path 相对任务目录或绝对路径（必须在任务目录内）。",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"path": map[string]any{"type": "string", "description": "要读的文件路径"}},
				"required":   []string{"path"},
			},
		},
		{
			Name:        "read_transcript",
			Description: "读任务最近的执行记录（谁做了什么、结果如何），用于追溯数据来源。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
					"limit":   map[string]any{"type": "integer", "description": "最多返回多少条，默认 20"},
				},
				"required": []string{"task_id"},
			},
		},
		{
			Name:        "read_artifact",
			Description: "读某个产物（HTTP 响应、脚本输出）的原文。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id":     map[string]any{"type": "string"},
					"artifact_id": map[string]any{"type": "string"},
				},
				"required": []string{"task_id", "artifact_id"},
			},
		},
		{
			Name:        "read_intent",
			Description: "查这次测试的规划层：planner 派发的意图（intent）和已确认的事实（fact）。用关键词过滤。用途：判断某个命令属于哪个意图、是谁派的、目标对象是不是我方创建的。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
					"keyword": map[string]any{"type": "string", "description": "关键词，可留空表示最近若干条"},
					"kind":    map[string]any{"type": "string", "description": "intent / fact / goal，留空=全部"},
					"limit":   map[string]any{"type": "integer"},
				},
				"required": []string{"task_id"},
			},
		},
		{
			Name:        "search_activity",
			Description: "在任务活动流里按关键词检索（例如「创建」「上传」「账号」），定位数据来源。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
					"keyword": map[string]any{"type": "string"},
				},
				"required": []string{"task_id", "keyword"},
			},
		},
	}
}
