package server

// 第三方资产 API（2026-12-10）：
//   GET    /api/tasks/{id}/artifacts          列表（测试中发现 + 人工上传）
//   POST   /api/tasks/{id}/artifacts          登记一条（agent/前端都能调）
//   DELETE /api/tasks/{id}/artifacts/{aid}    删除记录（不删落盘文件）
//
// 为什么不让它进 assets：assets 是【被测目标】，进范围与覆盖度分母；
// 这些是【材料】（APP/小程序/源码包），是接口与密钥的来源，不是攻击目标。

import (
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
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "name 不能为空")
		return
	}
	switch req.Kind {
	case "app", "miniprogram", "source", "other":
	default:
		writeErr(w, 400, "kind 只能是 app / miniprogram / source / other")
		return
	}
	if req.Origin == "" {
		req.Origin = "uploaded"
	}
	id, err := s.m.pg.SaveTaskArtifact(r.Context(), req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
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
// 按扩展名推断 kind，算 SHA-256，然后登记一行（origin=uploaded）。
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
	name := filepath.Base(hdr.Filename)
	dst := filepath.Join(dir, name)
	out, err := os.Create(dst)
	if err != nil {
		writeErr(w, 500, "写入失败: "+err.Error())
		return
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), f)
	_ = out.Close()
	if err != nil {
		writeErr(w, 500, "写入失败: "+err.Error())
		return
	}

	kind := inferArtifactKind(name)
	meta, _ := json.Marshal(map[string]any{"filename": name, "ext": strings.ToLower(filepath.Ext(name))})
	id, err := s.m.pg.SaveTaskArtifact(r.Context(), db.SaveTaskArtifactReq{
		TaskID: tid, Kind: kind, Name: name, Origin: "uploaded",
		Path: dst, SizeBytes: n, SHA256: hex.EncodeToString(h.Sum(nil)), Meta: meta,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "kind": kind, "path": dst, "size": n})
}

func inferArtifactKind(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".apk", ".xapk", ".aab", ".ipa":
		return "app"
	case ".wxapkg":
		return "miniprogram"
	case ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar":
		return "source"
	}
	return "other"
}
