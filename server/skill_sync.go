package server

// skill_sync.go —— 把镜像内置 skill 同步到运行目录（2026-12-08）。
//
// 背景：内置 skill 随镜像放在 /app/skills（只读源），而 skill.LoadDir 只读
// 运行目录 data/skills。清理 data 之后内置 skill 全部消失，UI 技能列表变成空的。
// 启动时把「运行目录里不存在」的内置 skill 拷过去，幂等且不覆盖用户改动。

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// SyncBuiltinSkills 把 builtin 目录下、dst 中尚不存在的 skill 子目录复制到 dst。
// 返回复制的数量。单个失败只跳过该 skill，不影响其它。
func SyncBuiltinSkills(builtin, dst string) (int, error) {
	entries, err := os.ReadDir(builtin)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		target := filepath.Join(dst, name)
		if _, err := os.Stat(target); err == nil {
			continue // 已存在：尊重用户改动，不覆盖
		}
		if err := copyTree(filepath.Join(builtin, name), target); err != nil {
			continue
		}
		n++
	}
	return n, nil
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("open %s: %w", p, err)
		}
		defer in.Close()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}
