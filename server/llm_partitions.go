package server

// llm_partitions.go —— 后台维护 llm_records 按自然日的分区。
// 启动时先补一次（today..today+7 + default），之后每小时检查一次；
// 跨天后自动建出新一天的分区，避免写入落到 default 分区。

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
)

const llmPartitionEnsureInterval = time.Hour

func (s *Server) startLLMPartitionMaintenance(ctx context.Context) {
	go func() {
		ensure := func() {
			if s == nil || s.m == nil || s.m.pg == nil {
				return
			}
			if err := s.m.pg.EnsureLLMPartitions(ctx, time.Now(), db.DefaultLLMPartitionDaysAhead); err != nil {
				if ctx.Err() == nil {
					log.Printf("[llm-partitions] 维护分区失败: %v", err)
				}
			}
		}
		ensure()
		t := time.NewTicker(llmPartitionEnsureInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ensure()
			}
		}
	}()
}
