package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 模板解析：把「描述（含 {target} 占位）」一次性拆成目标全文 + 目标列表，保存在
// 模板里。建任务时直接种入，第 0 轮不再调模型拆目标——确定性来自这里。
const templateParsePrompt = `你是渗透测试任务模板的目标编写器。

输入是操作员写的【任务描述】，可能包含 {target} 占位符（建任务时会被替换成具体资产）。
请输出 JSON（不要 markdown 代码块，不要解释）：

{
  "goal": "把描述收敛成一句可核验的目标全文，保留 {target} 占位",
  "goals": [
    {"text": "一条最终可交付/可核验的结果，保留 {target} 占位", "vulnclass": "可选，如 SQLi/IDOR"}
  ]
}

规则：
- goal 是任务级目标全文，规划者每轮都会读它；把描述里的范围、覆盖要求、收尾条件都收进去。
- goals 是验收条目，1..N 条，只写「最终结果」，不要把侦察、枚举、验证步骤当目标。
- 保留 {target} 占位符；不要臆造描述里没有的资产或要求。
- 描述为空/无有效信息时，返回 {"goal":"","goals":[]}。`

type templateParseReq struct {
	Description string `json:"description"`
}

func (s *Server) parseTemplateDescription(w http.ResponseWriter, r *http.Request) {
	var req templateParseReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		writeErr(w, 400, "请先填写描述")
		return
	}
	if len(desc) > 12000 {
		desc = desc[:12000]
	}
	prov, cfg, ok := s.globalProvider()
	if !ok || prov == nil {
		writeErr(w, 503, "LLM 未配置：请先在「系统 → LLM」配置模型")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{templateParsePrompt},
		Messages:  []llm.Message{llm.UserText("任务描述：\n" + desc)},
		MaxTokens: cfg.MaxTokens, // 跟随 LLM 配置，0=不发送上限
		Thinking:  "disabled",
	})
	if err != nil {
		writeErr(w, 502, "LLM 调用失败："+err.Error())
		return
	}
	goal, goals, derr := decodeTemplateParse(msg.Text())
	if derr != nil {
		writeErr(w, 502, "模型输出无法解析："+derr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"planner_goal": goal, "goals": goals})
}

// decodeTemplateParse 宽松解析：剥 markdown 围栏，取第一个 { 到最后一个 }。
func decodeTemplateParse(out string) (string, []db.TemplateGoal, error) {
	s := strings.TrimSpace(out)
	if i := strings.Index(s, "```"); i >= 0 {
		s = s[i+3:]
		s = strings.TrimPrefix(s, "json")
		if j := strings.Index(s, "```"); j >= 0 {
			s = s[:j]
		}
	}
	start, end := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		s = s[start : end+1]
	}
	var payload struct {
		Goal  string            `json:"goal"`
		Goals []db.TemplateGoal `json:"goals"`
	}
	if err := json.Unmarshal([]byte(s), &payload); err != nil {
		return "", nil, err
	}
	goals := make([]db.TemplateGoal, 0, len(payload.Goals))
	for _, g := range payload.Goals {
		if strings.TrimSpace(g.Text) != "" {
			goals = append(goals, g)
		}
	}
	return strings.TrimSpace(payload.Goal), goals, nil
}
