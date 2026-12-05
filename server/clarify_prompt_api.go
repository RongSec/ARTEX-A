package server

// clarify_prompt_api.go —— 澄清提示词的读取/保存/恢复默认（2026-12-05 用户要求：
// 在「审批提示词」旁并列一个「澄清提示词」，编辑与恢复默认的交互保持一致）。
//
// 存储：settings.llm_clarify_prompt；空字符串 = 用内置 DefaultClarifyPrompt，
// 与判官提示词（llm_judge_prompt）同一套约定。铁律尾巴由代码追加，无法被编辑掉。

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/intercept"
)

const settingClarifyPrompt = "llm_clarify_prompt"

// GET /api/intercept/clarify-prompt
func (s *Server) clarifyPromptGet(w http.ResponseWriter, r *http.Request) {
	cur := ""
	if v, has, err := s.m.pg.GetSetting(settingClarifyPrompt); err == nil && has {
		cur = v
	}
	writeJSON(w, 200, map[string]any{
		"prompt":         cur,                            // 空 = 使用内置模板
		"effective":      effectiveClarifyPrompt(cur),    // 实际生效的全文（含内置兜底）
		"default_prompt": intercept.DefaultClarifyPrompt, // 恢复默认用
		"iron_tail":      intercept.ClarifyIronTail,      // 只读展示：代码追加、不可编辑
		"is_default":     strings.TrimSpace(cur) == "",
	})
}

// PUT /api/intercept/clarify-prompt {prompt}
// prompt 传空字符串 = 恢复默认（删除该设置项）。
func (s *Server) clarifyPromptSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Prompt string `json:"prompt"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	p := strings.TrimSpace(body.Prompt)
	if p == "" {
		if err := s.m.pg.SetSetting(settingClarifyPrompt, ""); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.appendRunLog("设置", "澄清提示词已恢复默认模板")
		writeJSON(w, 200, map[string]any{"ok": true, "is_default": true, "effective": intercept.DefaultClarifyPrompt})
		return
	}
	if len([]rune(p)) > 20000 {
		writeErr(w, 400, "提示词过长（上限 20000 字）")
		return
	}
	if err := s.m.pg.SetSetting(settingClarifyPrompt, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.appendRunLog("设置", "澄清提示词已更新")
	writeJSON(w, 200, map[string]any{"ok": true, "is_default": false, "effective": effectiveClarifyPrompt(p)})
}

// effectiveClarifyPrompt 返回实际生效文本（用户值或内置默认）。
func effectiveClarifyPrompt(cur string) string {
	if strings.TrimSpace(cur) == "" {
		return intercept.DefaultClarifyPrompt
	}
	return cur
}
