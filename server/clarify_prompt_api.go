package server

// clarify_prompt_api.go —— 澄清提示词的读取/保存/恢复默认（2026-12-05 用户要求：
// 在「审批提示词」旁并列一个「澄清提示词」，编辑与恢复默认的交互保持一致）。
//
// 存储：settings.llm_clarify_prompt；空字符串 = 用内置 DefaultClarifyPrompt，
// 与判官提示词（llm_judge_prompt）同一套约定。铁律尾巴由代码追加，无法被编辑掉。

import (
	"net/http"
	"strconv"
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

// GET /api/intercept/clarify-settings —— 澄清行为的总开关 + 超时（无响应 + 整体）+ 超时处置。
// 两项超时：idle_timeout_seconds=无响应超时（5-300s，默认 30），
// timeout_seconds=整体超时（30-900s，默认 150）。
// 用户口径（2026-12-06）：这三项单独一块配置，不混在审批提示词里。
func (s *Server) clarifySettingsGet(w http.ResponseWriter, r *http.Request) {
	enabled := true
	if v, ok, err := s.m.pg.GetSetting(intercept.SettingClarifyEnabled); err == nil && ok {
		enabled = v == "1" || strings.EqualFold(v, "true")
	}
	secs := intercept.ClarifyTimeoutSecs
	if v, ok, err := s.m.pg.GetSetting("clarify_timeout_seconds"); err == nil && ok {
		if n, err2 := strconv.Atoi(strings.TrimSpace(v)); err2 == nil && n >= 30 && n <= 900 {
			secs = n
		}
	}
	action := "ask_human"
	if v, ok, err := s.m.pg.GetSetting(intercept.SettingClarifyTimeoutAction); err == nil && ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "allow", "deny":
			action = strings.ToLower(strings.TrimSpace(v))
		}
	}
	idle := intercept.ClarifyIdleTimeoutSecs
	if v, ok, err := s.m.pg.GetSetting("clarify_idle_timeout_seconds"); err == nil && ok {
		if n, err2 := strconv.Atoi(strings.TrimSpace(v)); err2 == nil && n >= 5 && n <= 300 {
			idle = n
		}
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled, "timeout_seconds": secs, "idle_timeout_seconds": idle, "timeout_action": action})
}

// PUT /api/intercept/clarify-settings {enabled, timeout_seconds, timeout_action}
func (s *Server) clarifySettingsSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled        *bool   `json:"enabled"`
		TimeoutSeconds *int    `json:"timeout_seconds"`
		IdleSeconds    *int    `json:"idle_timeout_seconds"`
		TimeoutAction  *string `json:"timeout_action"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	if body.Enabled != nil {
		v := "0"
		if *body.Enabled {
			v = "1"
		}
		if err := s.m.pg.SetSetting(intercept.SettingClarifyEnabled, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if body.TimeoutSeconds != nil {
		n := *body.TimeoutSeconds
		if n < 30 {
			n = 30
		}
		if n > 900 {
			n = 900
		}
		if err := s.m.pg.SetSetting("clarify_timeout_seconds", strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if body.IdleSeconds != nil {
		n := *body.IdleSeconds
		if n < 5 {
			n = 5
		}
		if n > 300 {
			n = 300
		}
		if err := s.m.pg.SetSetting("clarify_idle_timeout_seconds", strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if body.TimeoutAction != nil {
		a := strings.ToLower(strings.TrimSpace(*body.TimeoutAction))
		switch a {
		case "allow", "deny", "ask_human":
		default:
			writeErr(w, 400, "timeout_action 只能是 ask_human / allow / deny")
			return
		}
		if err := s.m.pg.SetSetting(intercept.SettingClarifyTimeoutAction, a); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.appendRunLog("设置", "澄清策略已更新")
	writeJSON(w, 200, map[string]any{"ok": true})
}
