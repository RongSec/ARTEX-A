package server

// 报告模块公共辅助（从已移除的 PDF 预览实现中保留下来）：
// run.log 追加、文件拷贝、报告产物路径解析、HTML 近似预览。
// PDF 预览（LibreOffice 转换 / 缓存 / 能力探测）已整体移除，预览统一走浏览器内 docx 渲染。

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// appendRunLog 把一行可定位摘要追加到 <dataDir>/run.log。
// 写日志失败只打标准日志，绝不影响响应本身。
func (s *Server) appendRunLog(kind, summary string) {
	dir := ""
	if s.m != nil {
		dir = s.m.dir
	}
	if dir == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "run.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Printf("[run.log] 打开失败: %v", err)
		return
	}
	defer f.Close()
	line := fmt.Sprintf("%s %s %s\n", time.Now().Format(time.RFC3339), kind, summary)
	if _, err := f.WriteString(line); err != nil {
		log.Printf("[run.log] 写入失败: %v", err)
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// reportArtifactPath 解析报告产物路径：DB 绝对路径失效时按 base name 回退
// <dataDir>/reports/（dataDir 迁移/恢复场景）。
func (s *Server) reportArtifactPath(job *db.Report) (string, bool) {
	if job == nil || strings.TrimSpace(job.FilePath) == "" {
		return "", false
	}
	path := job.FilePath
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(s.m.dir, "reports", filepath.Base(job.FilePath))
		if _, err := os.Stat(path); err != nil {
			return "", false
		}
	}
	return path, true
}

// pdfCachePath 返回 docx 同目录的历史 PDF 预览缓存路径（预览已移除，仅用于
// 删除/打包时识别并清理旧版遗留的 .pdf 缓存）。
func pdfCachePath(artifact string) string {
	return strings.TrimSuffix(artifact, filepath.Ext(artifact)) + ".pdf"
}

// writeReportHTMLPreview 是「按数据重建 HTML」的轻量预览（/api/reports/{id}/preview 用）。
func (s *Server) writeReportHTMLPreview(w http.ResponseWriter, r *http.Request, job *db.Report) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	in, _, err := s.buildReportInput(ctx, job)
	if err != nil {
		writeErr(w, 400, "重建报告数据失败: "+err.Error())
		return
	}
	html := report.HTMLPreviewFromInput(in, s.requestOrigin(r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}