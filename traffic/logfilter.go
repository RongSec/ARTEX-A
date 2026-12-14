package traffic

import (
	"bytes"
	"io"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
)

var mitmLogFilterOnce sync.Map

// mitmNoiseFilter 给 logrus 的全局输出套一层过滤，把 go-mitmproxy 的
// 「目标侧正常断连」错误从 ERROR 降到静默（DEBUG 级别本就默认丢弃）。
//
// 背景（2026-12-14 P8）：go-mitmproxy 的 proxy.logErr 维护了一份 normalErrMsgs
// 白名单（connection reset / broken pipe / i/o timeout / TLS handshake timeout 等），
// 命中就降 Debug；但面板实测 112 条 error/30 分钟里，大头是
//
//	Get "…": EOF
//	Get "…": context canceled
//
// 这两种不在白名单里 → 每条都按 Error 打印并附完整 goroutine stack（几十行），
// 把真正的 [planner] 规划出错 之类淹没，容器日志 1.9MB/30min。
//
// 不动第三方库（它在 module cache 里），改为在写出前按行判断：
//   - 含 "go-mitmproxy" 且（含 "EOF" 或 "context canceled" 或 "request canceled"）
//     → 丢弃
//   - 其余原样透传
//
// 只影响 logrus 的 stderr 输出；业务自己的 log.Printf 走标准库，不受影响。
type mitmNoiseFilter struct {
	mu  sync.Mutex
	dst io.Writer
	buf bytes.Buffer
}

// installMitmLogFilter 幂等挂载：多次调用只生效一次。
func installMitmLogFilter() {
	if _, ok := mitmLogFilterOnce.Load("installed"); ok {
		return
	}
	mitmLogFilterOnce.Store("installed", true)
	logrus.SetOutput(&mitmNoiseFilter{dst: logrus.StandardLogger().Out})
	// 让 mitmproxy 的 Debug 记录不输出（正常断连会走 Debug 分支）。
	if logrus.GetLevel() > logrus.InfoLevel {
		logrus.SetLevel(logrus.InfoLevel)
	}
}

func (f *mitmNoiseFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buf.Write(p)
	for {
		line, err := f.buf.ReadBytes('\n')
		if err != nil {
			// 半行：塞回缓冲，等下一次 Write 拼完整
			f.buf.Reset()
			f.buf.Write(line)
			return len(p), nil
		}
		if isMitmNoise(line) {
			continue
		}
		if _, werr := f.dst.Write(line); werr != nil {
			return len(p), werr
		}
	}
}

// isMitmNoise 判定这一行是否为「mitmproxy 的正常断连噪音」。
func isMitmNoise(line []byte) bool {
	s := string(line)
	if !strings.Contains(s, "go-mitmproxy") {
		return false
	}
	switch {
	case strings.Contains(s, ": EOF"),
		strings.Contains(s, "context canceled"),
		strings.Contains(s, "request canceled while waiting for connection"):
		return true
	}
	return false
}
