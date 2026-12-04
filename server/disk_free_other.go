//go:build !linux

package server

import (
	"errors"
	"os"
)

// diskFreeBytes 在非 Linux 平台不可靠实现（本项目的部署目标只有 Linux；
// 这个桩只为本地 go build/测试能过，返回错误让调用方跳过告警）。
func diskFreeBytes(path string) (int64, int64, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, 0, err
	}
	return 0, 0, errors.New("disk usage probe unsupported on this platform")
}
