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
//   ③ 删除最久远的流量录制分片（traffic 是最大头，最后动它，因为它是漏洞证据来源）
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
	log.Printf("[diskguard] 磁盘告警：%s 可用 %.1fG < 阈值 %.1fG，按存储策略清理", st.Path, st.FreeGB, minFree)

	// 2026-12-24 用户口径：水位告警不再无条件清 raw 字段/审批/当天流量分片，
	// 统一交给存储自动清理：先按各数据集保留天数清过期，再按占用从大到小
	// 依次清理每类约 50%，每次清理后重读水位，达标即停。
	if !s.settingBool(settingStorageAutoCleanup, true) {
		st.LastAction = "磁盘告警但「可用空间低于阈值时自动清理」未开启，未执行清理"
		log.Printf("[diskguard] %s", st.LastAction)
		s.recordDiskAction(st)
		return
	}
	final := s.autoCleanupIfNeeded(ctx)
	if final.Alarm {
		log.Printf("[diskguard] 存储自动清理后仍不足（可用 %.1fG < 阈值 %.1fG），本轮停止，等待下一轮/人工处理", final.FreeGB, minFree)
	}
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

// purgeOldestTraffic 删除最久远的流量日分片（按天分片后清理单位是整片目录），
// 返回释放字节与删除分片数。这是磁盘告急时的最后一级手段。
func (s *Server) purgeOldestTraffic(limit int) (int64, int) {
	tr := s.m.Traffic()
	if tr == nil {
		return 0, 0
	}
	var before int64
	for _, tbl := range storageTables {
		if tbl.Key == "traffic" {
			before = s.storageTypeSize(tbl)
			break
		}
	}
	b, n := tr.DeleteOldestShards(limit)
	if n > 0 && before > 0 {
		for _, tbl := range storageTables {
			if tbl.Key == "traffic" {
				if after := s.storageTypeSize(tbl); before > after {
					s.recordStorageCleanup("traffic", before-after, "磁盘告急清理流量分片")
				}
				break
			}
		}
	}
	return b, n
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
