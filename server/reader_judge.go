package server

// V11-READER7：每个候选一个独立上下文的裁判。
//
// 背景（用户口径）：阅读者一轮里顺序读 N 个候选，把【发起方图】重复读 N 次，
// 且前一个候选的整张图会留在上下文里——但那些内容对后一个候选的判断没有帮助。
// 实测任务 #140 的阅读者会话 8 次调用、上下文从 6.6k 涨到 29.3k、累计 13.7 万
// 输入 token，墙上时间 113 秒。
//
// 这里把「读图」从 agent 会话里拿出来：judge_related_tasks 对每个候选各跑一次
// 独立 LLM 调用（上下文 = 发起方摘要 + 该候选摘要），并发 3，判完即弃。阅读者
// 主会话只拿到 N 条简短判定结果，不再累积图。adopt/dismiss 仍由阅读者调用，
// 审计口径（decided_by=reader、llm_records.worker=reader）不变。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// readerJudgeConcurrency 是单次 judge_related_tasks 的并发判定数。
// 3 是「不把本地模型打满」与「N=6 时两轮判完」的折中。
const readerJudgeConcurrency = 2

// readerJudgePrompt 是裁判的系统提示。它只判「测法能不能迁移」，不写洞察、
// 不做总结——那些是阅读者主会话的职责。
const readerJudgePrompt = `你是渗透测试平台的【阅读者·裁判】。输入是两张【有界证据视图】：发起方任务 A（正在测）与参考任务 B（历史/并行任务），由服务端从各自任务图里按机械重合线索与结论优先级选入代表节点、相关边、事实和接口表，并附全图统计与裁剪说明；它是【图摘要+代表证据】，不是全量图。
只做一件事：判断 B 里已验证/已暴露的测试方法和打法能否迁移到 A 的目标上，给出 0-100 相关性评分，并追溯事实依据、逐个接口/打法给出可借鉴点。

评分口径（两种范围同一个尺子，只是采纳门槛不同）：
- 85-100：同一利用链已闭环（B 前一步产出正好是 A 后一步输入，且 B 已验证），换 A 的资产就能复现；
- 70-84：≥2 条接口 method+path 同构且请求/鉴权形态一致，或同一已验证组件/凭据可直接复用；
- 60-69：同一攻击面、测法大体可迁移，但认证体系或参数形态有差异，需要改造；
- 40-59：只有部分可迁移（例如同 controller 不同动作、同组件不同版本）；
- <40：只是键相同、仅组件同名，或证据不足以判断（视图里没有能支撑结论的事实/发现节点）。

强弱信号口径：B 有已验证 finding + 可复现步骤 + 事实节点支撑 = 强信号；只有接口/组件同构但未验证 = 中信号；只有路径族相似/同主机 = 弱信号。分数必须与证据强度一致，不能因为键相同就抬高。

注意：视图是裁剪过的。未展示的节点/边/情报不代表不存在，但你只能依据视图里看到的正文与证据打分；证据不足以下结论时给低分，并在 missing 写明还需要补读哪些任务/节点/关键词（阅读者会用 read_task_graph 补读后再判）。不要猜，不要假设图外细节。

输出要求：
1. 只输出一个 JSON 对象，不要 markdown 代码块，不要解释文字。
2. 字段：
   {"score": 0-100,
    "signal_strength": "strong|medium|weak",
    "reason": "在两边视图里读到了什么（点名重合接口/组件/利用链、B 验证到哪一步、哪些事实节点支撑），不能只写键相同",
    "overlap": ["GET /api/x", "POST /api/y"],
    "evidence_trace": [{"node_id": 123, "note": "该节点证明：B 已确认 GET /api/x 越权读取他人订单"}],
    "chains": [{"entry":"GET /api/x","steps":["..."],"outcome":"...","verified":true,"node_ids":[123]}],
    "plays": [{"target_interface":"GET /api/x","play":"越权遍历（改订单ID）","rationale":"B 的 finding#12 已验证同形态接口可越权，A 的订单详情同构","steps":["替换 id 为相邻用户订单号","对比返回字段判断越权"],"outcome":"可遍历他人订单","verified":true,"node_ids":[123,456]}],
    "missing": "可选：若视图不足以支撑结论，写还需要补读什么证据；否则留空"}
3. overlap / plays.target_interface 只写 method+path，不写 host/IP/端口；chains 最多 4 条，plays 按「一个接口+一种打法」一条（最多 8 条，不要打包成一条），node_ids 只填视图里真实出现过的节点 id。
4. 如果 B 的同一接口/同一链路有多种可打法（例如越权遍历、批量导出、SQL注入），每种打法单独一条 play；不同接口也要拆开。
5. 证据不足以下结论时给低分（<40），missing 写清缺什么；如果分数达到采纳门槛，evidence_trace 至少给 1 条事实/发现节点，plays 至少 1 条且 node_ids 非空。
6. 判分要能解释：分数落在哪一档，就按那一档的条件逐条对照，reason 里写清满足/不满足。`

// 采纳阈值（2026-12-15 用户口径：原同项目 60 / 跨项目 75 偏低，62-74 这一档
// 大量无关 pair 被采纳 → 提到同项目 75 / 跨项目 85）。单一来源：judge 返回的
// threshold、adopt 的服务端校验、触发消息与工具描述都引用这里。
const (
	readerThresholdSameProject  = 75
	readerThresholdCrossProject = 85
)

// readerJudgePlay 是裁判给出的「某接口的某种打法」可借鉴点；阅读者采纳时
// 每条 play 写一条独立可消费 hint（不再把多接口/多打法打包成一条）。
type readerJudgePlay struct {
	TargetInterface string   `json:"target_interface"`
	Play            string   `json:"play"`
	Rationale       string   `json:"rationale"`
	Steps           []string `json:"steps,omitempty"`
	Outcome         string   `json:"outcome,omitempty"`
	Verified        bool     `json:"verified,omitempty"`
	NodeIDs         []int64  `json:"node_ids,omitempty"`
}

type readerJudgeFactRef struct {
	NodeID int64  `json:"node_id"`
	Note   string `json:"note"`
}

// readerJudgeVerdict 是单个候选的判定结果。
type readerJudgeVerdict struct {
	CandidateTaskID int64               `json:"candidate_task_id"`
	CandidateName   string              `json:"candidate_name,omitempty"`
	Score           int                 `json:"score"`
	SignalStrength  string              `json:"signal_strength,omitempty"`
	Reason          string              `json:"reason"`
	Overlap         []string            `json:"overlap,omitempty"`
	EvidenceTrace   []readerJudgeFactRef `json:"evidence_trace,omitempty"`
	Chains          []db.ReaderChain    `json:"chains,omitempty"`
	Plays           []readerJudgePlay   `json:"plays,omitempty"`
	Missing         string              `json:"missing,omitempty"`
	ViewDigest      string              `json:"view_digest,omitempty"`
	// Scope/Threshold 让阅读者不必自己记门槛：同项目 75、跨项目 85。
	// 裁判只给分，采纳与否仍由阅读者按门槛决定（门槛留在提示词里可改）。
	Scope     string `json:"scope,omitempty"`
	Threshold int    `json:"threshold,omitempty"`
	Error     string `json:"error,omitempty"`
}

// readerJudgeOutput 是裁判模型的 JSON 输出。
type readerJudgeOutput struct {
	Score         int                  `json:"score"`
	SignalStrength string              `json:"signal_strength"`
	Reason        string               `json:"reason"`
	Overlap       []string             `json:"overlap"`
	EvidenceTrace []readerJudgeFactRef `json:"evidence_trace"`
	Chains        []db.ReaderChain     `json:"chains"`
	Plays         []readerJudgePlay    `json:"plays"`
	Missing       string               `json:"missing"`
}

// stateSuffix 让节点状态进摘要但保持紧凑（unresolved 之类不必显示）。
func stateSuffix(state string) string {
	switch state {
	case "", "open", "done", "resolved":
		return ""
	}
	return "/" + state
}

// intelDetailText 从情报表 detail 里取一句人类可读的补充（purpose/title 等）。
func intelDetailText(it db.TaskIntel) string {
	if len(it.Detail) == 0 {
		return strings.TrimSpace(it.Value)
	}
	var d map[string]any
	if err := json.Unmarshal(it.Detail, &d); err != nil {
		return strings.TrimSpace(it.Value)
	}
	for _, k := range []string{"purpose", "title", "evidence", "note"} {
		if v, ok := d[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return strings.TrimSpace(it.Value)
}

// clipText 按 rune 截断并压掉换行（摘要必须单行，否则裁判上下文会膨胀）。
func clipText(s string, max int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// judgeCandidateIsolated 对单个候选做一次独立 LLM 判定。
// 每次调用只带「发起方摘要 + 该候选摘要」，与其它候选完全隔离。
func (s *Server) judgeCandidateIsolated(ctx context.Context, taskID, candID int64) readerJudgeVerdict {
	return s.judgeCandidateIsolatedExtra(ctx, taskID, candID, "")
}

// judgeCandidateIsolatedExtra 同 judgeCandidateIsolated，但允许阅读者先 read_task_graph
// 补读后把摘录作为 supplement 传入重判（有界视图不够时的补证通道）。
func (s *Server) judgeCandidateIsolatedExtra(ctx context.Context, taskID, candID int64, supplement string) readerJudgeVerdict {
	out := readerJudgeVerdict{CandidateTaskID: candID}
	rt := &taskLLMRuntime{s: s, taskID: strconv.FormatInt(taskID, 10), agentKey: "reader"}
	shared := s.readerJudgeSharedHits(ctx, taskID, candID)
	// 证据视图预算跟随阅读者角色实际解析到的 LLM 配置：上下文窗口先扣掉
	// 输出上限与裁判提示词，再按保守换算系数平分给双方；配置改了预算立即
	// 跟着变，不再写死 36k 字符。
	promptTokens := len([]rune(readerJudgePrompt)) + 600
	totalViewRunes := readerJudgeTotalRunesForConfig(rt.CompactionWindow(), rt.maxTokens(), promptTokens)
	perTaskRunes := totalViewRunes / 2
	if perTaskRunes < 3000 {
		perTaskRunes = 3000
	}
	a := s.readerTaskGraphTextWithBudget(ctx, taskID, shared, perTaskRunes)
	bb := s.readerTaskGraphTextWithBudget(ctx, candID, shared, perTaskRunes)
	if a == "" || bb == "" {
		out.Error = "任务图摘要为空（任务不存在或已删除）"
		return out
	}
	// 范围与门槛：同项目 60、跨项目 75（门槛可改，所以只在判定结果里标注，
	// 不在服务端硬拦——用户明确要求门槛放在提示词里可调）。
	out.Scope, out.Threshold = "cross_project", readerThresholdCrossProject
	if at, e1 := s.m.pg.GetTask(taskID); e1 == nil && at != nil && at.ProjectID != nil {
		if ct, e2 := s.m.pg.GetTask(candID); e2 == nil && ct != nil && ct.ProjectID != nil && *ct.ProjectID == *at.ProjectID {
			out.Scope, out.Threshold = "same_project", readerThresholdSameProject
		}
	}
	if t, err := s.m.pg.GetTask(candID); err == nil && t != nil {
		out.CandidateName = t.Name
	}
	user := "【发起方任务 A】\n" + a + "\n\n【参考任务 B】\n" + bb + "\n\n只输出 JSON。"
	if sup := strings.TrimSpace(supplement); sup != "" {
		if len([]rune(sup)) > 12000 {
			sup = string([]rune(sup)[:12000]) + "…"
		}
		user = "【发起方任务 A】\n" + a + "\n\n【参考任务 B】\n" + bb +
			"\n\n【阅读者补充读取的节点证据】\n" + sup + "\n\n只输出 JSON。"
	}
	out.ViewDigest = fmt.Sprintf("A视图%d字 / B视图%d字；A预览：%s", len([]rune(a)), len([]rune(bb)), clipText(a, 180))
	// 2026-12-15 用户口径：单候选「完整读双图判定」的预算 = 阅读者 agent 的
	// run_seconds（agents 表，当前 2400s），不再写死 180s（此前 1048 次判定
	// 都在 180s 被掐断）。并发维持 2。
	budget := time.Duration(s.agentRunSeconds("reader")) * time.Second
	if budget <= 0 {
		budget = 1200 * time.Second
	}
	started := time.Now()
	callCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	callCtx = llmrec.WithWorker(callCtx, "reader")
	msg, _, _, err := rt.Complete(callCtx, llm.CompletionRequest{
		System:   []string{readerJudgePrompt},
		Messages: []llm.Message{llm.UserText(user)},
		// 输出上限跟随阅读者角色所解析到的 LLM 配置（0=不发送上限，由服务端默认值决定），
		// 不再单独写死 8000；仍保留 thinking 文本兜底（见 readerJudgeRawText）。
		MaxTokens: rt.maxTokens(),
		Thinking:  "disabled",
	})
	if err != nil {
		out.Error = fmt.Sprintf("裁判模型调用失败（耗时 %.0fs）：%v", time.Since(started).Seconds(), err)
		return out
	}
	raw := readerJudgeRawText(msg)
	parsed, perr := parseReaderJudgeJSON(raw)
	if perr != nil {
		out.Error = perr.Error()
		return out
	}
	out.Score = parsed.Score
	if out.Score < 0 {
		out.Score = 0
	}
	if out.Score > 100 {
		out.Score = 100
	}
	out.Reason = strings.TrimSpace(parsed.Reason)
	if out.Reason == "" {
		out.Reason = "裁判未给出理由"
	}
	// 输出侧再脱敏一次：裁判可能把摘要里的占位符"还原"。
	out.Overlap = normalizeJudgeOverlap(parsed.Overlap, 6)
	out.Chains = normalizeJudgeChains(parsed.Chains, 4)
	out.Plays = normalizeJudgePlays(parsed.Plays, 8)
	out.EvidenceTrace = normalizeJudgeEvidence(parsed.EvidenceTrace, 16)
	out.Missing = clipText(redact.TestMethod(parsed.Missing), 200)
	out.SignalStrength = strings.ToLower(strings.TrimSpace(parsed.SignalStrength))
	switch out.SignalStrength {
	case "strong", "medium", "weak":
	default:
		out.SignalStrength = indexStrengthScoreText(out.Score)
	}
	// 兼容旧模型只给 chains 的情况：每条 chain 派生一条 play，仍保证逐接口挂 hint。
	if len(out.Plays) == 0 && len(out.Chains) > 0 {
		for _, c := range out.Chains {
			if strings.TrimSpace(c.Entry) == "" {
				continue
			}
			out.Plays = append(out.Plays, readerJudgePlay{
				TargetInterface: c.Entry, Play: "迁移验证",
				Rationale: strings.TrimSpace(c.Outcome), Steps: c.Steps, Outcome: c.Outcome,
				Verified: c.Verified, NodeIDs: c.NodeIDs,
			})
		}
	}
	// 持久化有界视图与判定，供验收/复盘核对「读的是什么图/摘要是什么」。
	if s.m != nil && s.m.pg != nil {
		var pid int64
		if t, e := s.m.pg.GetTask(taskID); e == nil && t != nil && t.ProjectID != nil {
			pid = *t.ProjectID
		}
		_ = s.m.pg.SaveReaderJudgeAudit(ctx, pid, taskID, candID, truncateRunes(a, 40000), truncateRunes(bb, 40000), out)
	}
	return out
}

func indexStrengthScoreText(score int) string {
	switch {
	case score >= 85:
		return "strong"
	case score >= 60:
		return "medium"
	default:
		return "weak"
	}
}

// normalizeJudgePlays 清洗裁判给的逐接口/逐打法可借鉴点：脱敏、要求接口形态
// 为 method+path、一个接口+一种打法一行、同键去重、限制条数。
func normalizeJudgePlays(in []readerJudgePlay, n int) []readerJudgePlay {
	out := make([]readerJudgePlay, 0, n)
	seen := map[string]bool{}
	for _, p := range in {
		p.TargetInterface = strings.Join(strings.Fields(redact.TestMethod(p.TargetInterface)), " ")
		if p.TargetInterface == "" || len([]rune(p.TargetInterface)) > 120 {
			continue
		}
		// 只接受 method+path 形态（不要整段自然语言或 URL/主机）。
		fields := strings.Fields(p.TargetInterface)
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "/") {
			continue
		}
		p.Play = strings.Join(strings.Fields(redact.TestMethod(p.Play)), " ")
		if p.Play == "" {
			p.Play = "迁移验证"
		}
		if len([]rune(p.Play)) > 40 {
			p.Play = string([]rune(p.Play)[:40])
		}
		p.Rationale = clipText(redact.TestMethod(p.Rationale), 240)
		p.Outcome = clipText(redact.TestMethod(p.Outcome), 120)
		if len(p.Steps) > 4 {
			p.Steps = p.Steps[:4]
		}
		for i := range p.Steps {
			p.Steps[i] = clipText(redact.TestMethod(p.Steps[i]), 120)
		}
		ids := make([]int64, 0, len(p.NodeIDs))
		seenID := map[int64]bool{}
		for _, id := range p.NodeIDs {
			if id > 0 && !seenID[id] && len(ids) < 12 {
				seenID[id] = true
				ids = append(ids, id)
			}
		}
		p.NodeIDs = ids
		key := strings.ToLower(p.TargetInterface) + "\x00" + strings.ToLower(p.Play)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
		if len(out) >= n {
			break
		}
	}
	return out
}

func normalizeJudgeEvidence(in []readerJudgeFactRef, n int) []readerJudgeFactRef {
	out := make([]readerJudgeFactRef, 0, n)
	seen := map[int64]bool{}
	for _, e := range in {
		if e.NodeID <= 0 || seen[e.NodeID] {
			continue
		}
		seen[e.NodeID] = true
		e.Note = clipText(redact.TestMethod(e.Note), 160)
		out = append(out, e)
		if len(out) >= n {
			break
		}
	}
	return out
}

// readerJudgeRawText 取裁判可解析的正文：优先 text 块；推理模型把内容全写进
// thinking（text 为空）时回退 thinking，避免「输出不是合法 JSON」的假失败。
func readerJudgeRawText(msg llm.Message) string {
	if text := strings.TrimSpace(msg.Text()); text != "" {
		return text
	}
	var b strings.Builder
	for _, c := range msg.Content {
		if c.Type == llm.BlockThinking && strings.TrimSpace(c.Thinking) != "" {
			b.WriteString(c.Thinking)
			b.WriteString("\n")
		}
	}
	return strings.TrimSpace(b.String())
}

// parseReaderJudgeJSON 从模型输出里取出裁判 JSON（2026-12-09 重写）。
//
// 旧实现只做「找 {"score" 起点 + 取最后一个 }」两刀，实测在推理模型上连挂三种情况：
//   - thinking 里先出现别的 JSON 片段 → 从错误位置开切（invalid character 'c'/'i'）
//   - 输出被 max_tokens 截断 → 取到半个对象（unexpected end of JSON input）
//   - 围栏/前后缀文字混在对象里
//
// 现在按括号配对扫描所有候选对象，逐个尝试反序列化，命中「有 score 或 reason」就返回；
// 截断导致最后一个对象不完整时，前面若已有完整对象仍能取到。
func parseReaderJudgeJSON(s string) (readerJudgeOutput, error) {
	s = strings.TrimSpace(s)
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		depth, inStr, esc := 0, false, false
	inner:
		for j := i; j < len(s); j++ {
			c := s[j]
			if inStr {
				switch {
				case esc:
					esc = false
				case c == '\\':
					esc = true
				case c == '"':
					inStr = false
				}
				continue
			}
			switch c {
			case '"':
				inStr = true
			case '{':
				depth++
			case '}':
				depth--
				if depth != 0 {
					continue
				}
				var out readerJudgeOutput
				if err := json.Unmarshal([]byte(s[i:j+1]), &out); err == nil &&
					(strings.TrimSpace(out.Reason) != "" || out.Score != 0 || out.Overlap != nil || out.Chains != nil || out.Plays != nil || out.SignalStrength != "") {
					return out, nil
				}
				i = j
				break inner
			}
		}
	}
	return readerJudgeOutput{}, fmt.Errorf("裁判输出里没有可解析的 JSON 对象（前 160 字：%s）", truncateRunes(s, 160))
}

// truncateRunes 按字符截断，避免把多字节汉字切成乱码。
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// normalizeJudgeOverlap 只保留 method+path 形态、去重、截断。
func normalizeJudgeOverlap(in []string, n int) []string {
	out := make([]string, 0, n)
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(redact.TestMethod(s))
		if s == "" || len(s) > 120 {
			continue
		}
		k := strings.ToLower(s)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
		if len(out) >= n {
			break
		}
	}
	return out
}

// normalizeJudgeChains 清洗裁判给的链摘要：脱敏、限条数、丢掉没有 entry 的。
func normalizeJudgeChains(in []db.ReaderChain, n int) []db.ReaderChain {
	out := make([]db.ReaderChain, 0, n)
	for _, c := range in {
		c.Entry = strings.TrimSpace(redact.TestMethod(c.Entry))
		if c.Entry == "" {
			continue
		}
		c.Outcome = strings.TrimSpace(redact.TestMethod(c.Outcome))
		if len(c.Steps) > 4 {
			c.Steps = c.Steps[:4]
		}
		for i := range c.Steps {
			c.Steps[i] = strings.TrimSpace(redact.TestMethod(c.Steps[i]))
		}
		out = append(out, c)
		if len(out) >= n {
			break
		}
	}
	return out
}

// toolJudgeRelatedTasks 是阅读者的批量判定入口：每个候选一个独立上下文，
// 并发 readerJudgeConcurrency。它不落库——adopt/dismiss 仍由阅读者决定并调用，
// 保证审计链（decided_by / reason / chains）只有一个写入点。
func (s *Server) toolJudgeRelatedTasks() actool.CoreTool {
	return wrTool("judge_related_tasks",
		"阅读者专用：一次判定多个候选，每个候选一个【独立上下文】（发起方与候选各自的有界证据视图：图摘要+代表节点+相关边+事实+接口表，带全图统计与裁剪说明），互不影响。"+
			fmt.Sprintf("返回每个候选的 score(0-100)/signal_strength/reason/overlap/evidence_trace/chains/plays/missing/view_digest，以及 scope/threshold（同项目 %d、跨项目 %d）；达到门槛的用 adopt_related_task 采纳（把 reason 与 plays 原样带上，每个 play 会写成一条独立可消费 hint），低于的用 dismiss_related_task。", readerThresholdSameProject, readerThresholdCrossProject)+
			"裁判返回 missing 非空或视图证据不足时，用 read_task_graph 按候选/节点 id 补读，把摘录放进 supplement 对那个候选重判一次（只传该候选 id）；不要拉全图。判定失败的候选留待下次重试，不要为了清队列 dismiss。此前判过但证据签名变化的配对被允许重新进入候选，仍按同一门槛处理。",
		objSchema(map[string]any{
			"task_id":       strParam("发起方任务 id（本轮图变更消息里的 task_id）"),
			"candidate_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "候选任务 id 数组（request_reader_links 返回的 candidates[].task_id），最多 8 个"},
			"supplement":    strParam("可选：先用 read_task_graph 补读得到的节点摘录（最多 12000 字），仅对单个候选重判时传，配合只含该候选的 candidate_ids"),
		}, "task_id", "candidate_ids"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID       json.RawMessage `json:"task_id"`
				CandidateIDs []int64         `json:"candidate_ids"`
				Supplement   string          `json:"supplement"`
			}
			_ = json.Unmarshal(in, &a)
			taskID, _, err := s.taskIntelLinkTarget(ctx, a.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ids := make([]int64, 0, len(a.CandidateIDs))
			seen := map[int64]bool{}
			for _, id := range a.CandidateIDs {
				if id <= 0 || id == taskID || seen[id] {
					continue
				}
				seen[id] = true
				ids = append(ids, id)
			}
			if len(ids) == 0 {
				return actool.Errorf("candidate_ids 不能为空（用 request_reader_links 返回的 task_id）"), nil
			}
			if len(ids) > 8 {
				ids = ids[:8]
			}
			verdicts := make([]readerJudgeVerdict, len(ids))
			sem := make(chan struct{}, readerJudgeConcurrency)
			var wg sync.WaitGroup
			for i, cand := range ids {
				wg.Add(1)
				go func(i int, cand int64) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					verdicts[i] = s.judgeCandidateIsolatedExtra(ctx, taskID, cand, a.Supplement)
					if verdicts[i].Error != "" {
						log.Printf("[reader-judge] 候选#%d 判定失败: %s", cand, verdicts[i].Error)
					}
				}(i, cand)
			}
			wg.Wait()
			// 按分数降序返回，阅读者先处理高分候选。
			sort.SliceStable(verdicts, func(i, j int) bool { return verdicts[i].Score > verdicts[j].Score })
			ok := 0
			for _, v := range verdicts {
				if v.Error == "" {
					ok++
				}
			}
			// 阅读者是项目级 agent（task_id=0），它的工具调用默认不进任务活动流；
			// 裁判这里显式补一条，任务审计页才看得到「这一轮判了哪些候选、给了多少分」。
			s.appendReaderJudgeActivity(ctx, taskID, verdicts, ok)
			return jsonResult(map[string]any{
				"task_id":  taskID,
				"verdicts": verdicts,
				"note": fmt.Sprintf("每个候选独立判定（%d/%d 成功）。score ≥ verdicts[].threshold（同项目 %d / 跨项目 %d）→ adopt_related_task 并带上 reason 与 plays（每个接口/打法一条）；低于门槛 → dismiss_related_task；missing 非空或证据不足 → 用 read_task_graph 补读后带 supplement 对该候选重判；error 项留待下轮重试，不要用 dismiss 清队列。同一证据签名判过才跳过，新证据允许重新进入候选。",
					ok, len(verdicts), readerThresholdSameProject, readerThresholdCrossProject),
			})
		})
}

// appendReaderJudgeActivity 把一次裁判的结论写进发起方任务的 activity（kind=tool_use），
// 让任务页能像其它工具一样看到「判了几条、分数多少、哪条失败」。失败只记日志。
func (s *Server) appendReaderJudgeActivity(ctx context.Context, taskID int64, verdicts []readerJudgeVerdict, ok int) {
	if s.m == nil || s.m.pg == nil || taskID <= 0 {
		return
	}
	var expID int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
		return
	}
	top := make([]string, 0, 4)
	for i, v := range verdicts {
		if i >= 4 {
			break
		}
		if v.Error != "" {
			top = append(top, fmt.Sprintf("#%d=ERR", v.CandidateTaskID))
			continue
		}
		top = append(top, fmt.Sprintf("#%d=%d", v.CandidateTaskID, v.Score))
	}
	raw, _ := json.Marshal(verdicts)
	detail := string(raw)
	if len([]rune(detail)) > 4000 {
		detail = string([]rune(detail)[:4000]) + "…"
	}
	if _, err := s.m.pg.Exploration(expID).AppendActivity(db.Activity{
		Worker:  "reader",
		Kind:    "tool_use",
		Tool:    "judge_related_tasks",
		Summary: fmt.Sprintf("裁判独立判定 %d 个候选（%d 成功）：%s", len(verdicts), ok, strings.Join(top, " ")),
		Detail:  detail,
	}); err != nil {
		log.Printf("[reader-judge] 写 activity 失败（不影响判定）: %v", err)
	}
}
