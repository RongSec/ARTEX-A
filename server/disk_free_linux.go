//go:build linux

package server

import "syscall"

// diskFreeBytes 返回 path 所在分区的总容量与可用容量（字节）。
func diskFreeBytes(path string) (int64, int64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, 0, err
	}
	return int64(fs.Blocks) * int64(fs.Bsize), int64(fs.Bavail) * int64(fs.Bsize), nil
}
