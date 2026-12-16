// Command traffic-migrate 把旧版单库流量索引（data/traffic/_index/index.sqlite）
// 拆成按天分片（data/traffic/_shards/YYYYMMDD/）。一次性运维工具，也可用于
// 切版后的增量追平。
//
// 典型两步（业务不停机，切版窗口只有秒级）：
//
//	# 1) 全量：对旧库在线快照副本跑（旧服务继续写活库）
//	traffic-migrate -src /root/artex-migrate/src.sqlite \
//	  -legacy-blobs /root/artex-deploy/docker/data/traffic/_blobs \
//	  -traffic-dir /root/artex-deploy/docker/data/traffic -workers 3
//	# 2) 停旧容器后，对旧库本体补 rowid > 快照 MAX(rowid) 的新行：
//	traffic-migrate -src .../traffic/_index/index.sqlite -after-rowid 1929318 \
//	  -legacy-blobs .../_blobs -traffic-dir .../traffic -workers 2
//	# 然后把 _index 改名移走，启动新版 artex。
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func main() {
	var (
		src        = flag.String("src", "", "旧单库 index.sqlite 路径（全量阶段建议用在线快照副本）")
		legacyBlob = flag.String("legacy-blobs", "", "旧 traffic/_blobs 目录（默认 traffic-dir/_blobs）")
		trafficDir = flag.String("traffic-dir", "", "data/traffic 目录；分片写到其下的 _shards/YYYYMMDD/")
		workers    = flag.Int("workers", 2, "并行迁移的天数")
		afterRowID = flag.Int64("after-rowid", 0, ">0 时只补 rowid 更大的新行（停旧服务后的增量追平）")
	)
	flag.Parse()
	if *src == "" || *trafficDir == "" {
		flag.Usage()
		os.Exit(2)
	}
	blobDir := *legacyBlob
	if blobDir == "" {
		blobDir = filepath.Join(*trafficDir, "_blobs")
	}
	start := time.Now()
	res, err := traffic.MigrateLegacyIndex(traffic.MigrateOptions{
		SrcPath:    *src,
		LegacyBlob: blobDir,
		TrafficDir: *trafficDir,
		Workers:    *workers,
		AfterRowID: *afterRowID,
	})
	fmt.Printf("migrate done in %.0fs: days=%d rows=%d blobs=%d skipped=%d\n",
		time.Since(start).Seconds(), res.Days, res.Rows, res.Blobs, res.Skipped)
	if err != nil {
		fmt.Fprintf(os.Stderr, "migrate failed: %v\n", err)
		os.Exit(1)
	}
}
