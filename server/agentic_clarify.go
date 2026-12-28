package server

// agentic_clarify.go —— 取证式澄清的装配层（2026-12-07）。
//
// 与旧路径的差别：旧路径把「目标 + 描述 + 20 条动作 + 12 条证据」一次性塞给
// 模型，指望它自答四问。攻击链长程时这条路必然失效——模型看不到几十轮前的
// 「这条数据是谁建的」，只能猜。
//
// 新路径：给模型四个取证工具（读文件 / 读历史 / 读产物 / 搜活动），让它
// 像人一样先提问、再取证、再判定；证据由它主动取得，因此可审计。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
)

// clarifySem 是澄清的全局并发闸门（2026-12-07 用户要求）。
// 目的：多任务并发时不要让网关被打爆；且**排队期间不开始计超时**——
// 由 intercept.runClarifySync 先通过 acquireClarifySlot 拿到槽位，再创建
// 带整体超时的 ctx，排队时间不计入澄清整体超时。
var clarifySem = make(chan struct{}, 2)

// acquireClarifySlot 等待一个澄清并发槽位，返回释放函数；ctx 取消则放弃。
// 捕获当前 clarifySem 的引用，避免并发修改闸门容量时释放到新通道。
func acquireClarifySlot(ctx context.Context) (func(), bool) {
	sem := clarifySem
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	case <-ctx.Done():
		return nil, false
	}
}

// SetClarifyConcurrency 调整澄清并发（设置项触发）。
func SetClarifyConcurrency(n int) {
	if n < 1 {
		n = 2 // 空/非法 → 默认 2（用户口径 2026-12-08）
	}
	if n > 8 {
		n = 8
	}
	close(clarifySem)
	clarifySem = make(chan struct{}, n)
}

// agenticClarify 跑取证式澄清。返回 ok=false 表示这条路不可用（无 profile /
// 无任务上下文 / 调用失败），调用方回落到旧的四问路径。
// 并发槽位由 intercept.runClarifySync 在开始整体超时计时前获取，这里不再排队。
func (s *Server) agenticClarify(ctx context.Context, pendingID int64, taskID, toolName string, input []byte, reason string) (intercept.ClarifyResult, bool) {
	if s.m == nil || s.m.pg == nil || s.m.interceptor == nil {
		return intercept.ClarifyResult{}, false
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return intercept.ClarifyResult{}, false
	}

	profileID := int64(0)
	if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
		profileID = p.ID
	}
	if profileID == 0 {
		return intercept.ClarifyResult{}, false
	}
	prov, cfg, ok := s.providerForProfile(profileID)
	if !ok {
		return intercept.ClarifyResult{}, false
	}

	// 待审操作的说明（简洁，不塞长上下文——证据由模型自己取）。
	var b strings.Builder
	fmt.Fprintf(&b, "【任务】%s\n", strings.TrimSpace(t.Goal))
	if d := strings.TrimSpace(t.Description); d != "" {
		fmt.Fprintf(&b, "【任务描述】%s\n", d)
	}
	fmt.Fprintf(&b, "\n【待审操作】\n工具：%s\n输入：%s\n拦截原因：%s\n\n", toolName, string(input), reason)
	b.WriteString("请先 read_transcript 了解这个任务最近在做什么、相关文件/数据是谁在什么时候创建的；")
	b.WriteString("再按需 read_file / search_activity 取原文证据。不要凭命令字面猜测。")
	b.WriteString("核实清楚后再判定：这个操作到底在做什么、会不会改动目标系统原有的数据。")
	b.WriteString("确定后按约定 JSON 输出结论；不确定就继续取证或提问。\n")
	b.WriteString("注意：脚本/配置文件若在任务目录里，直接 read_file 读它，不要凭命令字面猜。")

	exec := &clarifyToolExecutor{s: s, taskID: taskID, pendingID: pendingID, dataDir: s.m.dir}
	// Trace：把「提问 → 取证 → 回答」逐轮落进 audit，供前端展示完整澄清过程。
	trace := []map[string]any{}
	agent := &intercept.AgenticClarifier{
		Provider:    prov,
		Executor:    exec,
		MaxRounds:   6,
		MaxTokens:   cfg.MaxTokens,
		IdleTimeout: time.Duration(s.m.interceptor.ClarifyIdleTimeoutSeconds()) * time.Second,
		Trace: func(round int, kind, text string) {
			if len(trace) >= 40 {
				return
			}
			trace = append(trace, map[string]any{"round": round, "kind": kind, "text": text})
		},
	}

	ctx = llmrec.WithWorker(ctx, "intercept-clarify")
	out, _, err := agent.Run(ctx, intercept.ClarifySystemPrompt, b.String())
	if err != nil {
		why := err.Error()
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			if !strings.Contains(why, "无响应超时") {
				why = fmt.Sprintf("整体超时（%d 秒）", s.m.interceptor.ClarifyTimeoutSeconds())
			}
		}
		log.Printf("[clarify] pending #%d task %s 取证式澄清失败：%s", pendingID, taskID, why)
		return intercept.ClarifyResult{}, false
	}

	// 把取证过程与结论写进 audit（与旧字段保持兼容：前端已有展示位）。
	if patch, err := json.Marshal(map[string]any{
		"clarification": map[string]any{
			"answered":   out.Verdict != "",
			"summary":    out.Summary,
			"verdict":    out.Verdict,
			"evidence":   evidenceText(out.Evidence),
			"confidence": out.Confidence,
			"chain":      out.Chain,
			"rounds":     out.Rounds,
			"tools_used": out.ToolsUsed,
			"trace":      trace,
			// 旧字段留空：结构化判定改用 data_owner 推导（见下）
			"data_owner": inferOwnerFromOutcome(out),
		},
	}); err == nil && s.m.pg != nil {
		_ = s.m.pg.AppendInterceptAuditField(int(pendingID), patch)
	}

	res := intercept.ClarifyResult{
		Answered: out.Verdict != "",
		Verdict:  out.Verdict,
		Summary:  out.Summary,
		Evidence: evidenceText(out.Evidence),
		Agentic:  true,
	}
	switch strings.ToLower(strings.TrimSpace(res.Verdict)) {
	case "allow", "deny", "ask_human":
	default:
		res.Verdict = "ask_human"
	}
	return res, true
}

// evidenceText 把结构化证据拼成一段可读文本（前端「依据」直接显示）。
func evidenceText(ev []intercept.ClarifyEvidence) string {
	if len(ev) == 0 {
		return "insufficient"
	}
	var parts []string
	for _, e := range ev {
		q := strings.TrimSpace(e.Quote)
		if len([]rune(q)) > 160 {
			q = string([]rune(q)[:160]) + "…"
		}
		if q == "" {
			parts = append(parts, e.Ref)
		} else {
			parts = append(parts, fmt.Sprintf("%s：%s", e.Ref, q))
		}
	}
	return strings.Join(parts, "\n")
}

// inferOwnerFromOutcome 从结论文本推断数据归属（供前端结构化展示；判定已由模型给出）。
func inferOwnerFromOutcome(out intercept.ClarifyOutcome) string {
	t := strings.ToLower(out.Summary)
	if strings.Contains(t, "原有数据") || strings.Contains(t, "目标原有") || strings.Contains(t, "会修改目标") || strings.Contains(t, "会删除目标") {
		return "target"
	}
	if strings.Contains(t, "只读") || strings.Contains(t, "未改动") || strings.Contains(t, "不修改") || strings.Contains(t, "不影响") {
		return "none"
	}
	if strings.Contains(t, "自建") || strings.Contains(t, "我们自己") || strings.Contains(t, "测试账号") {
		return "ours"
	}
	return "unknown"
}
