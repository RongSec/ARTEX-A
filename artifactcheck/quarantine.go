package artifactcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// QuarantineRoot 返回某任务的风险材料隔离根目录。目录名包含 untrusted 段，
// 与 honeyguard 的「隔离目录不可执行」约定保持一致。
func QuarantineRoot(dataDir string, taskID int64) string {
	return filepath.Join(dataDir, "untrusted", "task-"+strconv.FormatInt(taskID, 10))
}

// QuarantineTaskFile 将位于任务工作区（<dataDir>/tasks/<taskID>/）内的风险材料
// 移动到任务工作区之外的隔离目录，并去除写/执行权限。返回 (新路径, 是否移动,
// 错误)。不在任务工作区、URL、不存在路径不移动，返回 moved=false（调用方仍应将
// 材料标记为 risky 且不向 agent 暴露路径）。
func QuarantineTaskFile(dataDir string, taskID int64, srcPath, fallbackName string) (string, bool, error) {
	if strings.TrimSpace(dataDir) == "" || taskID <= 0 {
		return "", false, nil
	}
	raw := strings.TrimSpace(srcPath)
	if raw == "" || isURL(raw) {
		return "", false, nil
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return "", false, err
	}
	absSrc, err := filepath.Abs(raw)
	if err != nil {
		return "", false, err
	}
	taskRoot := filepath.Join(absData, "tasks", strconv.FormatInt(taskID, 10))
	rel, err := filepath.Rel(taskRoot, absSrc)
	if err != nil {
		return "", false, nil
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		// 不在任务工作区内（或就是工作区根目录）：不擅自移动外部路径，但仍由调用方隔离消费。
		return "", false, nil
	}
	st, err := os.Lstat(absSrc)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	base := filepath.Base(absSrc)
	if base == "" || base == "." || base == string(os.PathSeparator) {
		base = filepath.Base(strings.TrimSpace(fallbackName))
	}
	if base == "" || base == "." || base == string(os.PathSeparator) {
		base = "artifact"
	}
	base = sanitizeBasename(base)
	key := "dir-" + strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + base
	if st.Mode().IsRegular() {
		sum, err := fileSHA256(absSrc)
		if err != nil {
			return "", false, err
		}
		key = "file-" + hex.EncodeToString(sum[:8]) + "-" + base
	}
	qroot := QuarantineRoot(absData, taskID)
	if err := os.MkdirAll(qroot, 0o700); err != nil {
		return "", false, fmt.Errorf("创建隔离根目录失败: %w", err)
	}
	destDir := filepath.Join(qroot, key)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", false, fmt.Errorf("创建隔离目录失败: %w", err)
	}
	dest := filepath.Join(destDir, base)
	if _, statErr := os.Lstat(dest); statErr == nil {
		if st.Mode().IsRegular() {
			// 同 SHA 的文件已经在隔离区：删除工作区中重复副本即可。
			if err := os.Remove(absSrc); err != nil {
				return "", false, err
			}
			_ = os.Chmod(dest, 0o400)
			return dest, true, nil
		}
		// 目录重名：追加唯一后缀。
		destDir = destDir + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		if err := os.MkdirAll(destDir, 0o700); err != nil {
			return "", false, err
		}
		dest = filepath.Join(destDir, base)
	}
	if err := os.Rename(absSrc, dest); err != nil {
		if !st.Mode().IsRegular() {
			return "", false, fmt.Errorf("移动隔离目录失败: %w", err)
		}
		if cerr := copyFile(absSrc, dest); cerr != nil {
			_ = os.Remove(dest)
			return "", false, fmt.Errorf("移动/复制隔离文件失败: %w", cerr)
		}
		if rerr := os.Remove(absSrc); rerr != nil {
			_ = os.Remove(dest)
			return "", false, fmt.Errorf("已复制隔离但删除原文件失败: %w", rerr)
		}
	}
	hardenQuarantinePath(dest)
	return dest, true, nil
}

func sanitizeBasename(name string) string {
	name = strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', '\x00', '\n', '\r', '\t':
			return '_'
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if len(name) > 120 {
		name = name[:120]
	}
	if name == "" || name == "." || name == ".." {
		return "artifact"
	}
	return name
}

func fileSHA256(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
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

func hardenQuarantinePath(p string) {
	st, err := os.Lstat(p)
	if err != nil {
		return
	}
	if !st.IsDir() {
		_ = os.Chmod(p, 0o400)
		return
	}
	_ = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(path, 0o700)
		} else {
			_ = os.Chmod(path, 0o400)
		}
		return nil
	})
}