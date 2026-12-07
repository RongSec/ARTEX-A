package server

// diskguard.go —— 磁盘水位守护（2026-12-04 用户口径）。
//
// 背景：这台机器的写入量很大（traffic 约 7G/天、LLM 录制约 4G/天、任务产物约
// 2G/天），200G 磁盘约两周写满；写满后 PostgreSQL 的 checkpoint 会写坏，
// 直接导致数据库无法启动（2026-12-04 就是这么挂的，数据只能重建）。
//
// 策略：定时检查 dataDir 所在分区可用空间，低于阈值时按固定顺序降级清理，
// 每级之后重新检查，够了就停：
//   ① LLM 录制的原始请求/响应字段置空（保留行、token、耗时——统计与页面仍在）
//   ② 删除超期审批记录（人工审批追溯价值随时间下降）
//   ③ 删除最久远的流量录制目录（traffic 是最大头，最后动它，因为它是漏洞证据来源）
// 三级都清完仍不足 MIN 时只告警，不再删除业务数据（避免把用户数据删光）。
//
// 配置（settings 表，均可在前端改）：
//   disk_guard_enabled        默认 true
//   disk_guard_min_free_gb    低于该值触发清理，默认 12
//   llm_record_retention_days LLM 原始报文保留天数，默认 3
//   pending_retention_days    审批记录保留天数，默认 14

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	diskGuardInterval   = 5 * time.Minute
	diskGuardMinFreeDef = 12
	llmRetentionDef     = 3
	pendingRetentionDef = 14
)

// diskStatus 是一次水位检查的结果（API 与日志共用）。
type diskStatus struct {
	Path       string  `json:"path"`
	TotalGB    float64 `json:"total_gb"`
	FreeGB     float64 `json:"free_gb"`
	UsedPct    float64 `json:"used_pct"`
	MinFreeGB  float64 `json:"min_free_gb"`
	Alarm      bool    `json:"alarm"`
	CheckedAt  string  `json:"checked_at"`
	LastAction string  `json:"last_action,omitempty"`
}

// startDiskGuard 在服务启动时拉起后台检查循环。
func (s *Server) startDiskGuard(ctx context.Context) {
	go func() {
		// 启动后先等 1 分钟（避开启动高峰），之后按间隔轮询。
		select {
		case <-ctx.Done():
			return
		case <-time.After(60 * time.Second):
		}
		s.diskGuardOnce(ctx)
		t := time.NewTicker(diskGuardInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.diskGuardOnce(ctx)
			}
		}
	}()
}

// diskGuardOnce 执行一次检查 + 必要的降级清理。
func (s *Server) diskGuardOnce(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if !s.settingBool("disk_guard_enabled", true) {
		return
	}
	minFree := s.settingFloat("disk_guard_min_free_gb", diskGuardMinFreeDef)
	st := diskUsage(s.m.dir, minFree)
	if !st.Alarm {
		return
	}
	log.Printf("[diskguard] 磁盘告警：%s 可用 %.1fG < 阈值 %.1fG，开始降级清理", st.Path, st.FreeGB, minFree)

	// ① LLM 录制原始报文（每天都在涨，最先清；元数据保留）
	days := int(s.settingFloat("llm_record_retention_days", llmRetentionDef))
	if n, freed, err := s.m.pg.TrimLLMRecordsRaw(days); err != nil {
		log.Printf("[diskguard] 清理 LLM 原始报文失败: %v", err)
	} else if n > 0 {
		st.LastAction = fmt.Sprintf("清理 LLM 原始报文 %d 条（约 %.1fG）", n, float64(freed)/1073741824)
		log.Printf("[diskguard] %s", st.LastAction)
		if st = s.recheck(st); !st.Alarm {
			s.recordDiskAction(st)
			return
		}
	}

	// ② 超期审批记录
	pdays := int(s.settingFloat("pending_retention_days", pendingRetentionDef))
	if n, err := s.m.pg.DeleteInterceptPendingOlderThan(pdays); err != nil {
		log.Printf("[diskguard] 清理审批记录失败: %v", err)
	} else if n > 0 {
		st = s.recheck(st)
		st.LastAction = fmt.Sprintf("清理超期审批记录 %d 条", n)
		log.Printf("[diskguard] %s", st.LastAction)
		if !st.Alarm {
			s.recordDiskAction(st)
			return
		}
	}

	// ③ 最久远的流量录制（最后手段：它是漏洞证据的来源）
	if freed, removed := s.purgeOldestTraffic(20); removed > 0 {
		st = s.recheck(st)
		st.LastAction = fmt.Sprintf("清理最久远流量录制 %d 个 host（约 %.1fG）", removed, float64(freed)/1073741824)
		log.Printf("[diskguard] %s", st.LastAction)
	}

	if st.Alarm {
		log.Printf("[diskguard] 三级清理后仍不足（可用 %.1fG），已停止删除业务数据，请人工处理", st.FreeGB)
	}
	s.recordDiskAction(st)

	// 存储自动清理：水位达到阈值时按各数据集保留天数清理（2026-12-07）。
	s.autoCleanupIfNeeded(ctx)
}

// recheck 重新读一次水位（保留 LastAction）。
func (s *Server) recheck(prev diskStatus) diskStatus {
	st := diskUsage(s.m.dir, prev.MinFreeGB)
	st.LastAction = prev.LastAction
	return st
}

// recordDiskAction 把最近一次清理写进 activity，便于事后追溯。
func (s *Server) recordDiskAction(st diskStatus) {
	if st.LastAction == "" {
		return
	}
	s.appendRunLog("diskguard", fmt.Sprintf("%s（清理后可用 %.1fG）", st.LastAction, st.FreeGB))
}

// settingBool / settingFloat 读设置项并兜默认值（设置缺失或格式不对都用默认）。
func (s *Server) settingBool(key string, def bool) bool {
	if v, has, err := s.m.pg.GetSetting(key); err == nil && has {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "on", "yes":
			return true
		case "0", "false", "off", "no":
			return false
		}
	}
	return def
}

func (s *Server) settingFloat(key string, def float64) float64 {
	if v, has, err := s.m.pg.GetSetting(key); err == nil && has {
		if f, perr := strconv.ParseFloat(strings.TrimSpace(v), 64); perr == nil && f > 0 {
			return f
		}
	}
	return def
}

// diskUsage 读路径所在分区的可用空间（平台实现见 disk_free_*.go）。
func diskUsage(path string, minFree float64) diskStatus {
	st := diskStatus{Path: path, MinFreeGB: minFree, CheckedAt: time.Now().Format(time.RFC3339)}
	total, free, err := diskFreeBytes(path)
	if err != nil {
		return st
	}
	st.TotalGB = float64(total) / 1073741824
	st.FreeGB = float64(free) / 1073741824
	if total > 0 {
		st.UsedPct = float64(total-free) / float64(total) * 100
	}
	st.Alarm = st.FreeGB < minFree
	return st
}

// purgeOldestTraffic 删除 data/traffic 下最久未更新的 host 目录，返回释放字节
// 与删除目录数。只删 host 子目录（index.sqlite 与 _index 目录保留），
// 这样索引仍可启动，只是历史报文缺失。
func (s *Server) purgeOldestTraffic(limit int) (int64, int) {
	root := filepath.Join(s.m.dir, "traffic")
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0
	}
	type cand struct {
		path string
		mod  time.Time
	}
	var cands []cand
	for _, e := range entries {
		if !e.IsDir() {
			continue // index.sqlite 等文件不动
		}
		name := e.Name()
		if strings.HasPrefix(name, "_") {
			continue // _index 等内部目录
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		cands = append(cands, cand{path: filepath.Join(root, name), mod: info.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.Before(cands[j].mod) })
	var freed int64
	removed := 0
	for _, c := range cands {
		if removed >= limit {
			break
		}
		var sz int64
		_ = filepath.Walk(c.path, func(_ string, fi os.FileInfo, err error) error {
			if err == nil && fi != nil && !fi.IsDir() {
				sz += fi.Size()
			}
			return nil
		})
		if err := os.RemoveAll(c.path); err != nil {
			log.Printf("[diskguard] 删除流量目录失败 %s: %v", c.path, err)
			continue
		}
		freed += sz
		removed++
	}
	return freed, removed
}

// diskGuardStatus 给前端用：当前水位 + 阈值 + 最近动作。
func (s *Server) diskGuardStatus() diskStatus {
	minFree := s.settingFloat("disk_guard_min_free_gb", diskGuardMinFreeDef)
	if s.m == nil {
		return diskStatus{}
	}
	return diskUsage(s.m.dir, minFree)
}

// 确保 db 包被引用（stats 用）。
var _ = (*db.LLMRecordsStats)(nil)
