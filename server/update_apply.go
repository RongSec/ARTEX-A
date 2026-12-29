package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/selfupdate"
)

// 页面「立即更新」：容器内进程无权重建自己，真正的升级仍由宿主机上的
// update.sh 完成。两边通过挂载的 /app/state/update-bus 目录通信：
//
//	浏览器 POST /api/update/apply
//	  → 服务端写 update-bus/request（id + 目标版本）
//	  → 宿主机 update.sh watch 轮询到请求，执行 ./update.sh to <版本>
//	  → 更新日志写 update-bus/update.log，状态写 update-bus/status
//	  → 页面轮询 /api/update/status 看到 running/done/failed
//
// 容器被重建后 /app/state 挂载卷不变，所以升级完成后的状态仍能被新容器读到。

const (
	updateHeartbeatFresh = 20 * time.Second
	updateStatusTTL      = 30 * time.Minute
	updateLogTailBytes   = 4096
)

var (
	updateTargetRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	updateApplyMu  sync.Mutex
)

type updateStatusResponse struct {
	Supported  bool   `json:"supported"`
	AgentAlive bool   `json:"agent_alive"`
	State      string `json:"state"` // idle | queued | running | done | failed | unsupported
	Target     string `json:"target,omitempty"`
	From       string `json:"from,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	Message    string `json:"message,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
	LogTail    string `json:"log_tail,omitempty"`
	Current    string `json:"current"`
	Hint       string `json:"hint,omitempty"`
}

func (s *Server) updateBusDir() string {
	base := strings.TrimSpace(s.keyDir)
	if base == "" {
		base = filepath.Join(s.dataDir, ".state")
	}
	return filepath.Join(base, "update-bus")
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parseStatusFile(path string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func readTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	size := st.Size()
	start := int64(0)
	if size > maxBytes {
		start = size - maxBytes
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	return strings.TrimSpace(string(buf))
}

func (s *Server) updateWatcherAlive(bus string) bool {
	st, err := os.Stat(filepath.Join(bus, "heartbeat"))
	if err != nil {
		return false
	}
	return time.Since(st.ModTime()) <= updateHeartbeatFresh
}

func (s *Server) buildUpdateStatus() updateStatusResponse {
	out := updateStatusResponse{Current: BuildVersion, State: "idle"}
	if !selfupdate.InDocker() {
		out.State = "unsupported"
		out.Hint = "当前不是容器部署，请在部署目录执行 ./update.sh"
		return out
	}
	out.Supported = true
	bus := s.updateBusDir()
	out.AgentAlive = s.updateWatcherAlive(bus)

	statusPath := filepath.Join(bus, "status")
	if st, err := os.Stat(statusPath); err == nil {
		// 很久以前的一次成功/失败不应该永久挂在页面上。
		if st.ModTime().IsZero() || time.Since(st.ModTime()) <= updateStatusTTL {
			kv := parseStatusFile(statusPath)
			if kv["state"] != "" {
				out.State = kv["state"]
			}
			out.Target = kv["target"]
			out.From = kv["from"]
			out.RequestID = kv["request_id"]
			out.Message = kv["message"]
			out.StartedAt = kv["started_at"]
			out.UpdatedAt = kv["updated_at"]
		}
	}
	if _, err := os.Stat(filepath.Join(bus, "request")); err == nil {
		out.State = "queued"
	}
	if _, err := os.Stat(filepath.Join(bus, "running")); err == nil {
		out.State = "running"
	} else if out.State == "queued" {
		// request 还没被消费
	} else if out.State == "idle" && out.AgentAlive {
		// 正常空闲
	}
	if out.State == "running" || out.State == "done" || out.State == "failed" {
		out.LogTail = readTail(filepath.Join(bus, "update.log"), updateLogTailBytes)
	}
	if !out.AgentAlive {
		if out.State == "running" || out.State == "queued" {
			// 容器已经在被更新，短暂停跳不必显示警告
		} else {
			out.Hint = "更新助手未运行：请在部署机执行 ./run.sh（会自动启动），或执行 ./update.sh watch"
		}
	}
	return out
}

func (s *Server) updateStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.buildUpdateStatus())
}

func newUpdateRequestID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err == nil {
		return hex.EncodeToString(buf)
	}
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

// updateApply 提交页面一键更新请求。服务端只校验版本号并写请求文件，真正的
// 升级由部署机上的 update.sh watch 完成（备份、拉镜像、重建容器、回滚）。
func (s *Server) updateApply(w http.ResponseWriter, r *http.Request) {
	if !selfupdate.InDocker() {
		writeErr(w, 400, "当前不是容器部署，不支持页面立即更新，请在部署目录执行 ./update.sh")
		return
	}
	updateApplyMu.Lock()
	defer updateApplyMu.Unlock()

	var req struct {
		Target string `json:"target"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		token := ""
		if v, ok, err := s.m.pg.GetSetting("vulnintel_github_token"); err == nil && ok {
			token = v
		}
		rel, err := relCache.get(r.Context(), selfupdate.NewClient(s.m.OutboundProxy(), token), true)
		if err != nil {
			writeErr(w, 502, "查询最新版本失败："+err.Error())
			return
		}
		target = strings.TrimSpace(rel.TagName)
	}
	if !updateTargetRe.MatchString(target) {
		writeErr(w, 400, "目标版本格式不合法")
		return
	}
	if cmp, comparable := selfupdate.CompareVersions(BuildVersion, target); !comparable {
		writeErr(w, 400, fmt.Sprintf("当前版本 %q 不是可比较的正式版本，无法页面升级，请使用 ./update.sh to %s", BuildVersion, target))
		return
	} else if cmp >= 0 {
		writeErr(w, 400, fmt.Sprintf("当前版本 %s 已是目标版本 %s 或更高，无需更新", BuildVersion, target))
		return
	}

	bus := s.updateBusDir()
	if err := os.MkdirAll(bus, 0o755); err != nil {
		writeErr(w, 500, "创建更新目录失败："+err.Error())
		return
	}
	if !s.updateWatcherAlive(bus) {
		writeErr(w, 503, "更新助手未运行：请在部署机执行 ./run.sh（会自动启动更新助手），或执行 ./update.sh watch")
		return
	}
	if _, err := os.Stat(filepath.Join(bus, "request")); err == nil {
		writeErr(w, 409, "已有更新请求等待处理，请稍候")
		return
	}
	if _, err := os.Stat(filepath.Join(bus, "running")); err == nil {
		writeErr(w, 409, "已有更新正在进行")
		return
	}
	if st := s.buildUpdateStatus(); st.State == "running" {
		writeErr(w, 409, "已有更新正在进行")
		return
	}

	id := newUpdateRequestID()
	body := "id=" + id + "\ntarget=" + target + "\n"
	if err := writeFileAtomic(filepath.Join(bus, "request"), []byte(body)); err != nil {
		writeErr(w, 500, "写入更新请求失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"accepted": true, "request_id": id, "target": target, "state": "queued"})
}
