package server

// 非 Web 目标材料 API（原第三方资产，2026-12-10 引入，2026-12-26 扩展）：
//   GET    /api/tasks/{id}/artifacts                  列表（测试中发现 + 人工上传 / 消费状态）
//   POST   /api/tasks/{id}/artifacts                  登记一条（agent/前端都能调）
//   POST   /api/tasks/{id}/artifacts/upload           上传文件（可选 kind）
//   PATCH  /api/tasks/{id}/artifacts/{aid}            更新消费状态 / 人工获取说明
//   POST   /api/tasks/{id}/artifacts/{aid}/supply     对未获得材料人工补充（文件 / 地址 / 文本线索）
//   DELETE /api/tasks/{id}/artifacts/{aid}            删除记录（不删落盘文件）
//
// 为什么不让它进 assets：assets 是【被测目标】，进范围与覆盖度分母；
// 这些是【材料】（源码 / APP / 小程序 / 固件 / 工控工程文件），是接口与密钥的来源，
// 不是攻击目标。网络可达的非 Web 目标仍走 assets + task_scope + 审批/egress。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/artifactcheck"
	"github.com/Autumn-27/artex/db"
)

// artifactTaskID 解析路径里的任务 id：复用 s.m.Task 的字符串 id 语义。
func (s *Server) artifactTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "任务不存在")
		return 0, false
	}
	n, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || n <= 0 {
		writeErr(w, 400, "无效的任务 id")
		return 0, false
	}
	return n, true
}

func (s *Server) taskArtifactsList(w http.ResponseWriter, r *http.Request) {
	tid, ok := s.artifactTaskID(w, r)
	if !ok {
		return
	}
	items, err := s.m.pg.ListTaskArtifacts(r.Context(), tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// notifyArtifactAdded 给 planner 记一条 hint 并唤醒，避免材料传了没人看见。
// 风险隔离材料不通知规划者进入消费流程，只保留在非 Web 目标页上供人工查看。
func (s *Server) notifyArtifactAdded(tid, id int64, kind, name, origin, status, riskStatus, riskReason string) {
	if riskStatus == db.TaskArtifactRiskRisky {
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(tid, 10))
	if !ok || t == nil {
		return
	}
	if status == "" {
		status = "pending"
	}
	extra := ""
	if riskStatus != "" {
		extra = fmt.Sprintf("，安全预检 %s", riskStatus)
	}
	_ = riskReason
	t.NotifyHint([]string{fmt.Sprintf(
		"非 Web 目标材料已登记/更新（%s）：%s（任务内 ID #%d，来源 %s，消费状态 %s%s）；"+
			"请调用 list_artifacts 查看，并按类型派专项审计意图：调用 add_intent 时必须传参数 artifact_ids=[%d]（仅写在 summary 文字里无效）。",
		kind, name, id, origin, status, extra, id)})
}

// evaluateArtifactRisk 对“非 Web 目标材料”做统一的安全预检决策：
//   - uploaded：人工上传/人工提供，不适用自动预检，记 skipped；
//   - discovered：仅本地文件走静态预检；URL/线索/unobtained 没有本地文件可检，记 skipped；
//   - 任何 risky 都必须由调用方隔离（consume_status 强制 pending、不通知消费）。
func evaluateArtifactRisk(origin, pathValue, name, kind, consumeStatus string) (riskStatus, riskReason string, riskDetail json.RawMessage, riskCheckedAt *time.Time) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	if origin != "discovered" {
		return db.TaskArtifactRiskSkipped, "人工上传/人工提供材料，不适用主动获取材料安全预检", nil, nil
	}
	p := strings.TrimSpace(pathValue)
	low := strings.ToLower(p)
	if consumeStatus == "unobtained" {
		return db.TaskArtifactRiskSkipped, "材料标记为未获得（仅线索），跳过内容安全预检", nil, nil
	}
	if p == "" || strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return db.TaskArtifactRiskSkipped, "材料为线索/URL（非本地文件），跳过内容安全预检", nil, nil
	}
	rep := artifactcheck.CheckPath(p, name, kind)
	now := time.Now()
	return rep.Status, rep.Summary, rep.JSON(), &now
}

func (s *Server) taskArtifactsCreate(w http.ResponseWriter, r *http.Request) {
	tid, ok := s.artifactTaskID(w, r)
	if !ok {
		return
	}
	var req db.SaveTaskArtifactReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.TaskID = tid
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, 400, "name 不能为空")
		return
	}
	req.Kind = db.NormalizeTaskArtifactKind(req.Kind)
	if req.Kind == "" {
		req.Kind = "other"
	}
	if !db.ValidTaskArtifactKind(req.Kind) {
		writeErr(w, 400, "kind 只能是 source / app / miniprogram / firmware / ics / other")
		return
	}
	if req.Origin == "" {
		req.Origin = "uploaded"
	}
	if req.Origin != "discovered" && req.Origin != "uploaded" {
		writeErr(w, 400, "origin 只能是 discovered / uploaded")
		return
	}
	status := db.NormalizeTaskArtifactConsumeStatus(req.ConsumeStatus)
	if status == "" {
		status = "pending"
	}
	if !db.ValidTaskArtifactConsumeStatus(status) {
		writeErr(w, 400, "consume_status 只能是 pending / consuming / consumed / unobtained")
		return
	}
	req.ObtainHint = strings.TrimSpace(req.ObtainHint)
	if status == "unobtained" && req.ObtainHint == "" {
		writeErr(w, 400, "consume_status=unobtained 时必须填写 obtain_hint（人工获取方式）")
		return
	}
	req.ConsumeStatus = status
	req.Path = strings.TrimSpace(req.Path)
	// 安全预检由服务端计算，不信任客户端传入的 risk_status。
	riskStatus, riskReason, riskDetail, riskCheckedAt := evaluateArtifactRisk(req.Origin, req.Path, req.Name, req.Kind, status)
	if riskStatus == db.TaskArtifactRiskRisky {
		status = "pending"
		req.ConsumeStatus = "pending"
		// 与 register_artifact 工具一致：风险材料移出任务共享工作区，落盘到
		// <dataDir>/untrusted/task-<id>/ 并去掉写/执行位；移动失败则失败关闭。
		if qpath, moved, qerr := artifactcheck.QuarantineTaskFile(s.m.dir, tid, req.Path, req.Name); qerr != nil {
			writeErr(w, 500, "风险材料隔离落盘失败："+qerr.Error())
			return
		} else if moved {
			req.Path = qpath
		}
	}
	req.RiskStatus, req.RiskReason, req.RiskDetail, req.RiskCheckedAt = riskStatus, riskReason, riskDetail, riskCheckedAt
	// meta 缺省：只有 URL/地址时记 partial，只有名字时记 pointer，方便 planner 判断是否补材料。
	if len(req.Meta) == 0 {
		meta := map[string]any{}
		switch {
		case status == "unobtained":
			meta["completeness"] = "pointer"
		case strings.HasPrefix(req.Path, "http://") || strings.HasPrefix(req.Path, "https://"):
			meta["url"] = req.Path
			meta["completeness"] = "partial"
		case req.Path == "":
			meta["completeness"] = "pointer"
		default:
			meta["completeness"] = "full"
		}
		if req.ObtainHint != "" {
			meta["obtain_hint"] = req.ObtainHint
		}
		req.Meta, _ = json.Marshal(meta)
	}
	id, err := s.m.pg.SaveTaskArtifact(r.Context(), req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.notifyArtifactAdded(tid, id, req.Kind, req.Name, req.Origin, status, riskStatus, riskReason)
	resp := map[string]any{
		"id": id, "kind": req.Kind, "name": req.Name, "consume_status": status,
		"risk_status": riskStatus, "risk_reason": riskReason, "risk_checked_at": riskCheckedAt,
		"quarantined": riskStatus == db.TaskArtifactRiskRisky,
	}
	if riskStatus == db.TaskArtifactRiskRisky {
		resp["message"] = "安全预检判定为风险内容，材料已隔离，不进入后续消费流程"
	}
	writeJSON(w, 201, resp)
}

func (s *Server) taskArtifactsDelete(w http.ResponseWriter, r *http.Request) {
	tid, ok := s.artifactTaskID(w, r)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "无效的资产 id")
		return
	}
	if err := s.m.pg.DeleteTaskArtifact(r.Context(), tid, aid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// taskArtifactUpload 上传材料文件：落盘到 <dataDir>/tasks/<id>/artifacts/，
// 按显式 kind 或扩展名推断类型，算 SHA-256；同任务相同 SHA 直接复用已有记录（去重）。
func (s *Server) taskArtifactUpload(w http.ResponseWriter, r *http.Request) {
	tid, ok := s.artifactTaskID(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(512 << 20); err != nil {
		writeErr(w, 400, "解析上传失败（单文件上限 512MB）: "+err.Error())
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "缺少 file 字段")
		return
	}
	defer f.Close()

	dir := filepath.Join(s.m.dir, "tasks", fmt.Sprintf("%d", tid), "artifacts")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, "创建目录失败: "+err.Error())
		return
	}
	name := filepath.Base(strings.TrimSpace(hdr.Filename))
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "artifact"
	}

	kind := db.NormalizeTaskArtifactKind(r.FormValue("kind"))
	if kind != "" && !db.ValidTaskArtifactKind(kind) {
		writeErr(w, 400, "kind 只能是 source / app / miniprogram / firmware / ics / other")
		return
	}
	if kind == "" {
		kind = inferArtifactKind(name)
	}
	status := db.NormalizeTaskArtifactConsumeStatus(r.FormValue("consume_status"))
	if status == "" {
		status = "pending"
	}
	if !db.ValidTaskArtifactConsumeStatus(status) {
		writeErr(w, 400, "consume_status 只能是 pending / consuming / consumed / unobtained")
		return
	}
	obtainHint := strings.TrimSpace(r.FormValue("obtain_hint"))
	if status == "unobtained" && obtainHint == "" {
		writeErr(w, 400, "consume_status=unobtained 时必须填写 obtain_hint（人工获取方式）")
		return
	}

	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		writeErr(w, 500, "创建临时文件失败: "+err.Error())
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), f)
	_ = tmp.Close()
	if err != nil {
		writeErr(w, 500, "写入失败: "+err.Error())
		return
	}
	sha := hex.EncodeToString(h.Sum(nil))

	if existing, err := s.m.pg.FindTaskArtifactBySHA(r.Context(), tid, sha); err == nil && existing != nil && existing.RiskStatus != db.TaskArtifactRiskRisky {
		writeJSON(w, 200, map[string]any{
			"id": existing.ID, "kind": existing.Kind, "name": existing.Name,
			"path": existing.Path, "size": existing.SizeBytes, "sha256": existing.SHA256,
			"consume_status": existing.ConsumeStatus, "obtain_hint": existing.ObtainHint,
			"risk_status": existing.RiskStatus, "risk_reason": existing.RiskReason,
			"deduped": true,
		})
		return
	}

	// 同任务同名但内容不同：用 sha 前缀避让，避免覆盖别人上传的文件。
	dstName := name
	dst := filepath.Join(dir, dstName)
	if _, statErr := os.Stat(dst); statErr == nil {
		dstName = sha[:8] + "-" + name
		dst = filepath.Join(dir, dstName)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		writeErr(w, 500, "落盘失败: "+err.Error())
		return
	}

	meta := map[string]any{
		"filename":     name,
		"ext":          strings.ToLower(filepath.Ext(name)),
		"completeness": "full",
	}
	if note := strings.TrimSpace(r.FormValue("note")); note != "" {
		meta["note"] = note
	}
	if obtainHint != "" {
		meta["obtain_hint"] = obtainHint
	}
	metaRaw, _ := json.Marshal(meta)
	id, err := s.m.pg.SaveTaskArtifact(r.Context(), db.SaveTaskArtifactReq{
		TaskID: tid, Kind: kind, Name: name, Origin: "uploaded",
		Path: dst, SizeBytes: n, SHA256: sha, Meta: metaRaw,
		ConsumeStatus: status, ObtainHint: obtainHint,
		RiskStatus: db.TaskArtifactRiskSkipped, RiskReason: "人工上传材料，不适用主动获取材料安全预检",
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.notifyArtifactAdded(tid, id, kind, name, "uploaded", status, db.TaskArtifactRiskSkipped, "")
	writeJSON(w, 201, map[string]any{
		"id": id, "kind": kind, "name": name, "path": dst, "size": n, "sha256": sha,
		"consume_status": status, "obtain_hint": obtainHint,
		"risk_status": db.TaskArtifactRiskSkipped, "risk_reason": "人工上传材料，不适用主动获取材料安全预检",
	})
}

// taskArtifactPatch 更新单条材料的消费状态 / 人工获取说明（页面详情或人工纠正）。
func (s *Server) taskArtifactPatch(w http.ResponseWriter, r *http.Request) {
	tid, ok := s.artifactTaskID(w, r)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "无效的材料 id")
		return
	}
	var req struct {
		ConsumeStatus string `json:"consume_status"`
		ObtainHint    string `json:"obtain_hint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	status := db.NormalizeTaskArtifactConsumeStatus(req.ConsumeStatus)
	if !db.ValidTaskArtifactConsumeStatus(status) {
		writeErr(w, 400, "consume_status 只能是 pending / consuming / consumed / unobtained")
		return
	}
	existing, err := s.m.pg.GetTaskArtifact(r.Context(), tid, aid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil {
		writeErr(w, 404, "材料不存在")
		return
	}
	if existing.RiskStatus == db.TaskArtifactRiskRisky {
		writeErr(w, 400, "该材料已被安全预检标记为风险并隔离，不能修改消费状态；如确认内容安全，请通过人工上传/人工补充替换材料后再处理")
		return
	}
	hint := strings.TrimSpace(req.ObtainHint)
	if status == "unobtained" && hint == "" {
		hint = existing.ObtainHint
	}
	if status == "unobtained" && hint == "" {
		writeErr(w, 400, "标记未获得时必须填写人工获取方式")
		return
	}
	if err := s.m.pg.UpdateTaskArtifactConsume(r.Context(), tid, aid, status, hint); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if status == "pending" {
		s.notifyArtifactAdded(tid, aid, existing.Kind, existing.Name, existing.Origin, status, existing.RiskStatus, existing.RiskReason)
	}
	updated, _ := s.m.pg.GetTaskArtifact(r.Context(), tid, aid)
	writeJSON(w, 200, map[string]any{"item": updated})
}

// taskArtifactSupply 对「未获得」或线索类材料做人工补充：
// 可上传文件、给下载地址或粘贴文本线索（二维码内容/AppID/说明），补充后默认回到未消费（pending）并通知规划者。
func (s *Server) taskArtifactSupply(w http.ResponseWriter, r *http.Request) {
	tid, ok := s.artifactTaskID(w, r)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "无效的材料 id")
		return
	}
	existing, err := s.m.pg.GetTaskArtifact(r.Context(), tid, aid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil {
		writeErr(w, 404, "材料不存在")
		return
	}

	var (
		text, urlVal, note, obtainHint string
		stillUnobtained                bool
		file                           io.Reader
		hdr                            = &multipartHeader{Name: ""}
	)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(512 << 20); err != nil {
			writeErr(w, 400, "解析上传失败（单文件上限 512MB）: "+err.Error())
			return
		}
		text = strings.TrimSpace(r.FormValue("text"))
		urlVal = strings.TrimSpace(r.FormValue("url"))
		note = strings.TrimSpace(r.FormValue("note"))
		obtainHint = strings.TrimSpace(r.FormValue("obtain_hint"))
		stillUnobtained = r.FormValue("still_unobtained") == "1" || r.FormValue("still_unobtained") == "true"
		if f, h, ferr := r.FormFile("file"); ferr == nil {
			defer f.Close()
			file = f
			hdr = &multipartHeader{Name: filepath.Base(strings.TrimSpace(h.Filename))}
		}
	} else {
		var body struct {
			Text            string `json:"text"`
			URL             string `json:"url"`
			Note            string `json:"note"`
			ObtainHint      string `json:"obtain_hint"`
			StillUnobtained bool   `json:"still_unobtained"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, 400, "bad json: "+err.Error())
			return
		}
		text, urlVal = strings.TrimSpace(body.Text), strings.TrimSpace(body.URL)
		note, obtainHint, stillUnobtained = strings.TrimSpace(body.Note), strings.TrimSpace(body.ObtainHint), body.StillUnobtained
	}
	if file == nil && text == "" && urlVal == "" && note == "" {
		writeErr(w, 400, "请提供要补充的文件、地址或文本线索")
		return
	}

	metaMap := map[string]any{}
	if len(existing.Meta) > 0 {
		_ = json.Unmarshal(existing.Meta, &metaMap)
	}
	supply := map[string]any{"at": time.Now().Format(time.RFC3339)}
	if text != "" {
		supply["text"] = text
		metaMap["manual_text"] = text
	}
	if urlVal != "" {
		supply["url"] = urlVal
		metaMap["url"] = urlVal
	}
	if note != "" {
		supply["note"] = note
	}
	if obtainHint != "" {
		metaMap["obtain_hint"] = obtainHint
	}

	newPath, newSize, newSHA := existing.Path, existing.SizeBytes, existing.SHA256
	fileProvided := file != nil && hdr != nil && hdr.Name != ""
	if fileProvided {
		dir := filepath.Join(s.m.dir, "tasks", fmt.Sprintf("%d", tid), "artifacts")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			writeErr(w, 500, "创建目录失败: "+err.Error())
			return
		}
		name := hdr.Name
		if name == "" || name == "." || name == string(filepath.Separator) {
			name = "artifact"
		}
		tmp, err := os.CreateTemp(dir, ".supply-*")
		if err != nil {
			writeErr(w, 500, "创建临时文件失败: "+err.Error())
			return
		}
		tmpPath := tmp.Name()
		defer os.Remove(tmpPath)
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(tmp, h), file)
		_ = tmp.Close()
		if err != nil {
			writeErr(w, 500, "写入失败: "+err.Error())
			return
		}
		sha := hex.EncodeToString(h.Sum(nil))
		dst := filepath.Join(dir, name)
		if _, statErr := os.Stat(dst); statErr == nil && existing.Path != dst {
			dst = filepath.Join(dir, sha[:8]+"-"+name)
		}
		if err := os.Rename(tmpPath, dst); err != nil {
			writeErr(w, 500, "落盘失败: "+err.Error())
			return
		}
		newPath, newSize, newSHA = dst, n, sha
		metaMap["completeness"] = "full"
		metaMap["filename"] = name
		supply["filename"] = name
	} else if urlVal != "" {
		if existing.Path == "" || strings.HasPrefix(existing.Path, "http://") || strings.HasPrefix(existing.Path, "https://") {
			newPath = urlVal
		}
		if comp, _ := metaMap["completeness"].(string); comp != "full" {
			metaMap["completeness"] = "partial"
		}
	} else if text != "" || note != "" {
		if comp, _ := metaMap["completeness"].(string); comp == "" || comp == "pointer" {
			metaMap["completeness"] = "partial"
		}
	}
	// 保留历史人工补充记录（最近 10 条）。
	hist, _ := metaMap["manual_supplies"].([]any)
	hist = append(hist, supply)
	if len(hist) > 10 {
		hist = hist[len(hist)-10:]
	}
	metaMap["manual_supplies"] = hist

	status := "pending"
	if stillUnobtained {
		status = "unobtained"
	}
	if status == "unobtained" && obtainHint == "" {
		obtainHint = existing.ObtainHint
	}
	if status == "unobtained" && obtainHint == "" {
		writeErr(w, 400, "仍标记未获得时必须填写人工获取方式")
		return
	}
	metaRaw, _ := json.Marshal(metaMap)
	// 人工补充文件属于操作者主动提供，按“人工上传”口径免自动预检，并清除原有风险隔离；
	// 仅补充地址/文本/备注时保持原风险判定不变（不绕过自动预检）。
	var (
		saveRiskStatus string
		saveRiskReason string
		saveRiskDetail json.RawMessage
		saveRiskAt     *time.Time
		effectiveRisk  = existing.RiskStatus
		effectiveWhy   = existing.RiskReason
	)
	if fileProvided {
		saveRiskStatus = db.TaskArtifactRiskSkipped
		saveRiskReason = "人工补充上传材料，不适用主动获取材料安全预检"
		saveRiskDetail = json.RawMessage(`{}`)
		now := time.Now()
		saveRiskAt = &now
		effectiveRisk = saveRiskStatus
		effectiveWhy = saveRiskReason
	}
	if effectiveRisk == db.TaskArtifactRiskRisky && status != "unobtained" {
		status = "pending"
	}
	if _, err := s.m.pg.SaveTaskArtifact(r.Context(), db.SaveTaskArtifactReq{
		TaskID: tid, Kind: existing.Kind, Name: existing.Name, Origin: existing.Origin,
		Path: newPath, SizeBytes: newSize, SHA256: newSHA, Meta: metaRaw,
		ConsumeStatus: status, ObtainHint: obtainHint,
		RiskStatus: saveRiskStatus, RiskReason: saveRiskReason, RiskDetail: saveRiskDetail, RiskCheckedAt: saveRiskAt,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.notifyArtifactAdded(tid, aid, existing.Kind, existing.Name, existing.Origin, status, effectiveRisk, effectiveWhy)
	updated, _ := s.m.pg.GetTaskArtifact(r.Context(), tid, aid)
	writeJSON(w, 200, map[string]any{"item": updated})
}

// multipartHeader 只保留人工补充需要的文件名。
type multipartHeader struct{ Name string }

func inferArtifactKind(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".apk", ".ipa", ".aab", ".hap":
		return "app"
	case ".wxapkg":
		return "miniprogram"
	case ".bin", ".img", ".trx", ".chk", ".hex", ".fw", ".rom":
		return "firmware"
	case ".l5x", ".l5k", ".zap", ".zap16", ".zap17", ".ap16", ".eds", ".gsd":
		return "ics"
	case ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".bundle":
		return "source"
	default:
		return "other"
	}
}

// ensure context import stays used when future edits drop it.
var _ = context.Background