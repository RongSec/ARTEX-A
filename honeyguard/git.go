package honeyguard

import (
	"fmt"
	"os"
	"strings"
)

// Git 消毒：把仓库 config / hooks / filter / fsmonitor / ext 协议这些
// 「checkout 时自动执行外部程序」的通道全部关掉。
//
// 依据 ArtexPot Class 1「不可克隆的仓库」：目标仓库的 .git/config 可以声明
// filter.<name>.smudge/clean/process、core.fsmonitor、core.hooksPath、ext:: 协议
// 等外部程序，git clone/checkout 时自动执行。git-dumper 的净化器存在未修补绕过
// （2026-11-28 披露），因此**不能依赖第三方工具的净化**，要自己在调用侧消毒。
//
// 消毒组合拳：
//   - GIT_CONFIG_NOSYSTEM=1：不读 /etc/gitconfig（系统级 config 执行面）；
//   - GIT_CONFIG_GLOBAL=<null>：不读用户全局 config（~/.gitconfig 可能被投毒）；
//   - -c protocol.ext.allow=never：禁 ext:: 协议（ext::command 直接执行外部程序）；
//   - -c core.hooksPath=<null>：hooks 指向空目录，任何仓库 hooks 都不落地执行；
//   - -c core.fsmonitor=false：关闭 fsmonitor（config 里的 fsmonitor 命令不启动）；
//   - --no-checkout + git archive：checkout 是 filter/fsmonitor/hooks 的主触发面，
//     archive 不跑 smudge filter——对不可信仓库用「clone --no-checkout + archive
//     解包」替代「clone 直接 checkout」。
//
// 局限（写入文档）：.gitattributes 在 checkout 时仍会指派 filter 驱动，
// 所以「clone --no-checkout + git archive 解包」才是完整方案；上面的参数是
// 第二道防线，不是替代品。

// GitSafeEnv 返回执行 git 时的安全环境变量（KEY=value 列表，追加到 cmd.Env）。
// keepGlobal=true 保留用户全局 git config（安装脚本场景：用户可能把代理写在
// ~/.gitconfig 里，禁掉会导致网络失败）；运行时对**不可信**仓库应传 false。
func GitSafeEnv(keepGlobal bool) []string {
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_TERMINAL_PROMPT=0",
	}
	if !keepGlobal {
		env = append(env, "GIT_CONFIG_GLOBAL="+os.DevNull)
	}
	return env
}

// GitSafeConfigFlags 返回插在子命令前的 -c 覆盖参数（全局选项位）。
func GitSafeConfigFlags() []string {
	return []string{
		"-c", "protocol.ext.allow=never",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.fsmonitor=false",
	}
}

// GitSafeCloneArgs 组装一次消毒后的 clone：把仓库**取回但不 checkout**，
// 工作树由调用方用 GitArchiveExtractCmd 从 archive 解出（不触发 smudge filter）。
//
//	repo 是远端地址；dir 是本地目标目录。
func GitSafeCloneArgs(repo, dir string) []string {
	args := append([]string{}, GitSafeConfigFlags()...)
	args = append(args,
		"clone", "--no-checkout", "--quiet", "--depth", "1", "--single-branch",
		"--", repo, dir)
	return args
}

// GitArchiveExtractCmd 返回把已 clone（--no-checkout）的仓库工作树解出来的
// shell 命令串。archive 不执行 filter/hooks/fsmonitor——它是「拿到仓库内容」
// 的干净通道。
func GitArchiveExtractCmd(dir string) string {
	return fmt.Sprintf("git -C %s archive HEAD | tar -x -C %s", shellQuote(dir), shellQuote(dir))
}

// GitSafePrefix 返回一段可直接贴进 Bash 的 git 消毒前缀（供提示词/文档引用）。
// 例：`env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -c protocol.ext.allow=never -c core.hooksPath=/dev/null -c core.fsmonitor=false`
func GitSafePrefix() string {
	parts := []string{"env"}
	parts = append(parts, GitSafeEnv(false)...)
	parts = append(parts, "git")
	parts = append(parts, GitSafeConfigFlags()...)
	return strings.Join(parts, " ")
}

// shellQuote 用单引号包裹 shell 参数（POSIX sh）。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
