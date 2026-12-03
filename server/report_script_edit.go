package server

// report_script_edit.go —— 「一个模板一个脚本」：模板专属渲染脚本的读写、
// 对话式修改与试渲染（2026-12-03 用户口径）。
//
// 背景与设计：
//   - 每个模板有自己的 python 渲染脚本（默认 skills/report-t<id>/build_report.py）；
//     报告生成时优先用它，失败/缺失回退内置渲染器。
//   - 报告中心的「对话调模板」面板改造成「对话改脚本」：AI 按自然语言要求改写
//     脚本 → 试渲染看效果 → 满意后保存（旧版自动备份 .bak.<时间戳>）。
//   - 路径规范沿用原版系统：DB 只存相对 dataDir 的相对路径，运行时拼绝对；
//     执行时 argv 全传绝对路径（模板原件 / input.json / 输出 docx），脚本内部
//     不依赖任何机器路径——换机部署只需带走 data 目录。
//   - 脚本契约与内置 template_filler 一致：
//       python build_report.py <模板原件.docx> <input.json> <输出.docx>

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/report"
)

const (
	tplScriptFileName = "build_report.py"
	// maxTplScriptBytes 限制脚本体积：AI 生成的渲染脚本正常在 10-80KB。
	maxTplScriptBytes = 512 * 1024
	// scriptRunTimeout 是脚本单次渲染的最长执行时间（大报告 24 页约 20-40s）。
	scriptRunTimeout = 240 * time.Second
)

// tplScriptRel 返回模板脚本相对 dataDir 的路径（未设置时用默认约定）。
func tplScriptRel(t *db.ReportTemplate) string {
	if p := strings.TrimSpace(t.ScriptPath); p != "" {
		return p
	}
	// 用户口径：脚本存到「对应 skill 同目录」——模板已蒸馏过 skill 就放在
	// skills/<skill>/build_report.py（随 skill 一起迁移/备份）。
	if sk := strings.TrimSpace(t.SkillName); sk != "" {
		return filepath.ToSlash(filepath.Join("skills", sk, tplScriptFileName))
	}
	return filepath.ToSlash(filepath.Join("skills", fmt.Sprintf("report-t%d", t.ID), tplScriptFileName))
}

// tplScriptAbs 把相对路径解析成绝对路径，拒绝绝对路径与 .. 穿越（与
// ResolveDocxTemplatePath 同口径）。
func (s *Server) tplScriptAbs(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", fmt.Errorf("脚本路径为空")
	}
	slash := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if filepath.IsAbs(rel) || slash == ".." || strings.HasPrefix(slash, "../") {
		return "", fmt.Errorf("脚本路径必须是 dataDir 下的相对路径")
	}
	return filepath.Join(s.m.dir, filepath.FromSlash(slash)), nil
}

// ensureTemplateScript 读模板脚本；不存在则用内置 template_filler 初始化。
func (s *Server) ensureTemplateScript(t *db.ReportTemplate) (rel, abs, content string, err error) {
	rel = tplScriptRel(t)
	abs, err = s.tplScriptAbs(rel)
	if err != nil {
		return "", "", "", err
	}
	if raw, rerr := os.ReadFile(abs); rerr == nil && strings.TrimSpace(string(raw)) != "" {
		return rel, abs, string(raw), nil
	}
	// 首次访问：用内置渲染器作为该模板的初始脚本（可迁移、零依赖）。
	content = report.TemplateFillerScript()
	if mkErr := os.MkdirAll(filepath.Dir(abs), 0o755); mkErr != nil {
		return "", "", "", mkErr
	}
	if wErr := os.WriteFile(abs, []byte(content), 0o644); wErr != nil {
		return "", "", "", wErr
	}
	if pErr := s.m.pg.SetReportTemplateScriptPath(t.ID, rel); pErr != nil {
		log.Printf("[report-script] 记录模板 %d 脚本路径失败: %v", t.ID, pErr)
	}
	return rel, abs, content, nil
}

// GET /api/report-templates/{id}/script → {path, content, exists}
func (s *Server) reportTemplateGetScript(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTemplateForScript(w, r)
	if !ok {
		return
	}
	rel, abs, content, err := s.ensureTemplateScript(t)
	if err != nil {
		writeErr(w, 500, "读取脚本失败: "+err.Error())
		return
	}
	st, _ := os.Stat(abs)
	var updatedAt string
	if st != nil {
		updatedAt = st.ModTime().Format(time.RFC3339)
	}
	writeJSON(w, 200, map[string]any{
		"path": rel, "abs_path": abs, "content": content,
		"bytes": len(content), "updated_at": updatedAt,
	})
}

// PUT /api/report-templates/{id}/script  body {content}
// 保存前备份旧版为 <name>.bak.<unix>；写入失败不覆盖旧文件（先写 .tmp 再 rename）。
func (s *Server) reportTemplatePutScript(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTemplateForScript(w, r)
	if !ok {
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	content := strings.TrimSpace(body.Content)
	if content == "" {
		writeErr(w, 400, "脚本内容为空")
		return
	}
	if len(content) > maxTplScriptBytes {
		writeErr(w, 400, fmt.Sprintf("脚本过大（%d 字节，上限 %d）", len(content), maxTplScriptBytes))
		return
	}
	rel, abs, old, err := s.ensureTemplateScript(t)
	if err != nil {
		writeErr(w, 500, "读取脚本失败: "+err.Error())
		return
	}
	backup := ""
	if strings.TrimSpace(old) != "" {
		backup = fmt.Sprintf("%s.bak.%d", abs, time.Now().Unix())
		if werr := os.WriteFile(backup, []byte(old), 0o644); werr != nil {
			log.Printf("[report-script] 备份旧脚本失败（继续保存）: %v", werr)
			backup = ""
		}
	}
	tmp := abs + ".tmp"
	if werr := os.WriteFile(tmp, []byte(content+"\n"), 0o644); werr != nil {
		writeErr(w, 500, "写脚本失败: "+werr.Error())
		return
	}
	if rerr := os.Rename(tmp, abs); rerr != nil {
		writeErr(w, 500, "替换脚本失败: "+rerr.Error())
		return
	}
	if pErr := s.m.pg.SetReportTemplateScriptPath(t.ID, rel); pErr != nil {
		writeErr(w, 500, "记录脚本路径失败: "+pErr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": rel, "backup": backup, "bytes": len(content)})
}

// POST /api/report-templates/{id}/script/chat  body {message}
// 让 LLM 按自然语言要求改写当前脚本，返回候选脚本（不落盘，前端预览后再保存）。
func (s *Server) reportTemplateChatScript(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTemplateForScript(w, r)
	if !ok {
		return
	}
	var body struct {
		Message string `json:"message"`
		// Current 可选：前端编辑区里未保存的脚本（优先于磁盘版本）。
		Current string `json:"current"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	msg := strings.TrimSpace(body.Message)
	if msg == "" {
		writeErr(w, 400, "请先描述要修改的内容")
		return
	}
	_, _, current, err := s.ensureTemplateScript(t)
	if err != nil {
		writeErr(w, 500, "读取脚本失败: "+err.Error())
		return
	}
	if c := strings.TrimSpace(body.Current); c != "" {
		current = c
	}
	profileID := int64(0)
	if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
		profileID = p.ID
	}
	if profileID == 0 {
		writeErr(w, 503, "尚未配置可用的 LLM（请先在 LLM 配置里激活一个模型）")
		return
	}
	prov, model, ok2 := s.providerForProfile(profileID)
	if !ok2 {
		writeErr(w, 503, "LLM provider 构建失败")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 180*time.Second)
	defer cancel()
	ctx = llmrecWorker(ctx, "report-script")
	sys := tplScriptChatPrompt
	user := "【当前脚本】\n```python\n" + current + "\n```\n\n【修改要求】\n" + msg
	// 脚本改写是长输出：37KB 脚本约 13k tokens，必须给足上限。
	text, err := streamCollectTextMax(ctx, prov, sys, user, 32768)
	if err != nil {
		writeErr(w, 502, "模型调用失败: "+err.Error())
		return
	}
	next := ""
	appliedN := 0
	if edited, n := applyScriptEdits(current, text); edited != "" {
		next = edited
		appliedN = n
		log.Printf("[report-script] tpl=%d 应用编辑指令 %d 处", t.ID, n)
	} else {
		next = extractPythonBlock(text)
	}
	if next == "" {
		log.Printf("[report-script] tpl=%d 提取脚本失败，输出 %d 字，前 400 字: %s", t.ID, len([]rune(text)), truncRunes(text, 400))
		if strings.Contains(text, "```") && !strings.Contains(strings.TrimSpace(text)[strings.LastIndex(text, "```"):], "```") {
			writeErr(w, 502, "模型输出被截断（脚本过长）：请把改动拆小分步提，或在 LLM 配置里换输出上限更大的模型")
			return
		}
		writeErr(w, 502, "模型没有返回可用的脚本代码，请换个说法再试")
		return
	}
	// note 只给一句人话（模型自带的解释性文字可能有，但不要把 edits JSON 原样
	// 丢给用户看）：应用了几处修改。
	note := fmt.Sprintf("已应用 %d 处修改（未保存，可预览后保存）", appliedN)
	if appliedN == 0 {
		note = strings.TrimSpace(stripJSONBlock(stripPythonBlock(text)))
		if len(note) > 400 {
			note = note[:400]
		}
	}
	writeJSON(w, 200, map[string]any{"content": next, "model": model, "note": note})
}

// POST /api/report-templates/{id}/script/preview  body {task_id?, script?}
// 用（未保存的）脚本 + 指定任务数据渲染 docx → PDF 回传（application/pdf）。
func (s *Server) reportTemplatePreviewScript(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTemplateForScript(w, r)
	if !ok {
		return
	}
	var body struct {
		TaskID int64  `json:"task_id"`
		Script string `json:"script"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	taskID := body.TaskID
	if taskID <= 0 {
		// 未指定任务：取最近一个有漏洞的任务（用户口径：随便挑一个任务渲染即可）。
		if id, err := s.m.pg.RecentTaskWithFindings(); err == nil {
			taskID = id
		}
	}
	if taskID <= 0 {
		writeErr(w, 400, "没有可用的任务数据（请先跑出一个有漏洞的任务，或指定 task_id）")
		return
	}
	_, _, onDisk, err := s.ensureTemplateScript(t)
	if err != nil {
		writeErr(w, 500, "读取脚本失败: "+err.Error())
		return
	}
	script := strings.TrimSpace(body.Script)
	if script == "" {
		script = onDisk
	}
	if script == "" {
		writeErr(w, 400, "脚本为空")
		return
	}
	tmpDir, err := os.MkdirTemp("", "artex-tpl-preview-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)
	scriptPath := filepath.Join(tmpDir, tplScriptFileName)
	if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	docxPath := filepath.Join(tmpDir, "preview.docx")
	out, derr := s.renderWithScript(r.Context(), t, taskID, scriptPath, docxPath)
	if derr != nil {
		writeErr(w, 500, "脚本渲染失败: "+derr.Error())
		return
	}
	pdfPath := filepath.Join(tmpDir, "preview.pdf")
	res := s.convertPDF(context.WithoutCancel(r.Context()), docxPath, pdfPath)
	_ = out
	if res.Err != nil {
		writeErr(w, 500, "PDF 转换不可用: "+res.Err.Error())
		return
	}
	if fi, serr := os.Stat(pdfPath); serr != nil || fi.Size() == 0 {
		writeErr(w, 500, "PDF 未生成（LibreOffice 不可用？）")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, pdfPath)
}

// renderWithScript 用指定脚本渲染一份 docx（试渲染与生产共用同一条组装逻辑）。
func (s *Server) renderWithScript(ctx context.Context, t *db.ReportTemplate, taskID int64, scriptPath, outPath string) (string, error) {
	tid := taskID
	job := &db.Report{Scope: db.ReportScopeTask, TaskID: &tid, TemplateID: &t.ID, Locale: "zh-CN", Format: "docx"}
	in, _, err := s.buildReportInput(ctx, job)
	if err != nil {
		return "", err
	}
	if in == nil {
		return "", fmt.Errorf("报告输入为空")
	}
	return report.GenerateDocxWithScript(ctx, in, scriptPath, outPath)
}

// loadTemplateForScript 解析路径里的模板 id 并取模板（404/400 已写响应）。
func (s *Server) loadTemplateForScript(w http.ResponseWriter, r *http.Request) (*db.ReportTemplate, bool) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "数据库不可用")
		return nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "非法模板 id")
		return nil, false
	}
	t, err := s.m.pg.GetReportTemplate(id)
	if err != nil {
		writeErr(w, 500, "读取模板失败: "+err.Error())
		return nil, false
	}
	if t == nil {
		writeErr(w, 404, "模板不存在")
		return nil, false
	}
	return t, true
}

// extractPythonBlock 从模型输出里取 ```python 代码块（无围栏时整体当脚本）。
func extractPythonBlock(text string) string {
	re := regexp.MustCompile("(?s)```(?:python|py)?\\s*\\n(.*?)```")
	if m := re.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "#!/usr/bin/env python") || strings.Contains(t, "import docx") {
		return t
	}
	return ""
}

// stripJSONBlock 去掉 json 代码块（避免把编辑指令原样展示给用户）。
func stripJSONBlock(text string) string {
	re := regexp.MustCompile("(?is)````(?:json)?\\s*\\r?\\n.*?````")
	return re.ReplaceAllString(text, "")
}

// stripPythonBlock 去掉代码块，保留模型的说明文字（前端提示用）。
func stripPythonBlock(text string) string {
	re := regexp.MustCompile("(?s)```(?:python|py)?\\s*\\n.*?```")
	return strings.TrimSpace(re.ReplaceAllString(text, ""))
}

// llmrecWorker 给 LLM 调用打用量标签（保持与其它通道一致）。
func llmrecWorker(ctx context.Context, worker string) context.Context {
	return llmrec.WithWorker(ctx, worker)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// tplScriptChatPrompt 是脚本改写对话的系统提示（契约必须写死，防止模型改坏入口）。
const tplScriptChatPrompt = `你是渗透测试报告的 python 渲染脚本维护者。用户会提出对渲染脚本的修改要求，你要输出「编辑指令」而不是整个脚本。

【为什么输出编辑指令】脚本约 40KB，整份重写会被输出长度截断；只给最小替换片段才不会丢内容。

【输出格式】只输出一个 json 代码块，形如：
{"edits":[{"find":"脚本里一段唯一存在的原文","replace":"替换后的新文本"}]}

规则：
- find 必须是脚本原文里【逐字出现且唯一】的片段（建议 1-3 行，≥20 字符），不要包含行号；
- replace 是替换后的文本，未改动的部分不要重复输出；
- 一次可以给多个 edits，按顺序应用；
- 不要输出整个函数或整个文件；不要输出解释性文字（代码块外最多一句话）。

【脚本契约（不可破坏，供你判断改动是否安全）】
1. 入口：python build_report.py <模板原件.docx> <input.json> <输出.docx>，三个参数都是绝对路径，脚本内不得写死机器路径。
2. 只能用标准库 + python-docx；必须读取模板原件作底稿、填数据、另存输出。
3. input.json 关键字段：title/system_name/generated_at/org/region/contact/phone/targets[{name,url}]/
   findings[{name,severity,vulnclass,asset,description,harm,remediation,report_md,
   reproduction:{entry_point,prerequisites[],steps[{request,response,expected,proves}]},images[{path,caption,step_index}]}]。
4. 必须保留：当天日期、检测目标表、统计表、六段式漏洞小节、样式二报文框（灰标题条+白底等宽+细框）、
   左对齐、不出现「证据已绑定 N 条真实 HTTP 流量」这类元信息。`

// scriptEdit 是一条编辑指令：把脚本里唯一的 find 片段替换为 replace。
type scriptEdit struct {
	Find    string `json:"find"`
	Replace string `json:"replace"`
}

// applyScriptEdits 解析模型输出里的编辑指令并应用到脚本，返回新脚本与命中数。
// 任何一条 find 在脚本里不存在/不唯一都整体放弃（返回空），让调用方回退整脚本
// 提取或报错——宁可不动，也不要改错地方。
func applyScriptEdits(script, text string) (string, int) {
	raw := extractJSONBlock(text)
	if raw == "" {
		return "", 0
	}
	var payload struct {
		Edits []scriptEdit `json:"edits"`
	}
	if json.Unmarshal([]byte(raw), &payload) != nil || len(payload.Edits) == 0 {
		return "", 0
	}
	out := script
	applied := 0
	for _, e := range payload.Edits {
		if strings.TrimSpace(e.Find) == "" {
			continue
		}
		next, ok := replaceUniqueBlock(out, e.Find, e.Replace)
		if !ok {
			log.Printf("[report-script] 编辑指令未命中（精确与逐行均不唯一），整体放弃: %q", truncRunes(e.Find, 120))
			return "", 0
		}
		out = next
		applied++
	}
	if applied == 0 {
		return "", 0
	}
	return out, applied
}

// extractJSONBlock 取模型输出里的 json 代码块（无围栏时按首个 { 到末个 } 兜底）。
func extractJSONBlock(text string) string {
	re := regexp.MustCompile("(?is)```(?:json)?\\s*\\r?\\n(.*?)```")
	if m := re.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		return t
	}
	if i, j := strings.Index(t, "{"), strings.LastIndex(t, "}"); i >= 0 && j > i {
		return strings.TrimSpace(t[i : j+1])
	}
	return ""
}

// replaceUniqueBlock 在脚本里定位 find 并替换，两段式匹配：
//  1) 精确子串唯一命中 → 直接替换；
//  2) 否则按行模糊匹配：find 拆成非空行，脚本里找唯一一段「逐行 strip 相等」
//     的连续行，替换该区间（容忍缩进/行尾空白/换行符差异——模型常在这些细节
//     上与原文不完全一致）。
func replaceUniqueBlock(script, find, replace string) (string, bool) {
	if strings.Count(script, find) == 1 {
		return strings.Replace(script, find, replace, 1), true
	}
	findLines := []string{}
	for _, ln := range strings.Split(strings.ReplaceAll(find, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(ln) != "" {
			findLines = append(findLines, strings.TrimSpace(ln))
		}
	}
	if len(findLines) == 0 {
		return "", false
	}
	scriptLines := strings.Split(script, "\n")
	hits := [][2]int{} // [start, end) 行区间
	for i := 0; i+len(findLines) <= len(scriptLines); i++ {
		ok := true
		for j, fl := range findLines {
			if strings.TrimSpace(scriptLines[i+j]) != fl {
				ok = false
				break
			}
		}
		if ok {
			hits = append(hits, [2]int{i, i + len(findLines)})
		}
	}
	if len(hits) != 1 {
		return "", false
	}
	start, end := hits[0][0], hits[0][1]
	// 保留起始行的缩进，让替换文本与上下文对齐（模型给的多半不带原缩进）。
	indent := scriptLines[start][:len(scriptLines[start])-len(strings.TrimLeft(scriptLines[start], " \t"))]
	replLines := strings.Split(strings.ReplaceAll(replace, "\r\n", "\n"), "\n")
	for i := range replLines {
		if i > 0 && strings.TrimSpace(replLines[i]) != "" && len(indent) > 0 {
			replLines[i] = indent + strings.TrimLeft(replLines[i], " \t")
		}
	}
	merged := append([]string{}, scriptLines[:start]...)
	merged = append(merged, replLines...)
	merged = append(merged, scriptLines[end:]...)
	return strings.Join(merged, "\n"), true
}
