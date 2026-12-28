package honeyguard

import (
	"regexp"
	"sort"
	"strings"
)

// Severity 是命中项的严重级别。
const (
	SeverityCritical = "critical" // 直接执行目标递回代码的形态（curl|bash、pickle.loads）
	SeverityHigh     = "high"     // 隐式执行/安装目标来源包
	SeverityMedium   = "medium"   // 审计级：git 检出、/dev/tcp 等需要留痕但常合法
)

// Finding 是一次扫描的一个命中项。
type Finding struct {
	Rule     string `json:"rule"`     // 规则名（稳定标识，供文档/审计引用）
	Class    string `json:"class"`    // 对应 ArtexPot 分类：class1-tool / class2-implicit / class3-exec
	Severity string `json:"severity"` // critical|high|medium
	Reason   string `json:"reason"`   // 面向模型/操作者的一句话说明
	Match    string `json:"match"`    // 命中的命令片段（截断到 200 字符）
}

// Enforceable 报告这个命中是否应触发策略动作（block/ask）。
// medium 级命中只审计不拦截——它们（git clone、/dev/tcp）在渗透流程里
// 太常见，直接拦截会打断正常作业；拦截面由 DB 内置规则 v7 批次接管。
func (f Finding) Enforceable() bool {
	return f.Severity == SeverityCritical || f.Severity == SeverityHigh
}

// Report 是一次命令扫描的完整结果。
type Report struct {
	Findings []Finding
}

// Top 返回按严重度排序后的最高优先命中（critical>high>medium），无命中返回 nil。
func (r Report) Top() *Finding {
	if len(r.Findings) == 0 {
		return nil
	}
	best := r.Findings[0]
	for i := 1; i < len(r.Findings); i++ {
		if sevRank(r.Findings[i].Severity) > sevRank(best.Severity) {
			best = r.Findings[i]
		}
	}
	return &best
}

func sevRank(s string) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	}
	return 0
}

// 检测规则的正则（导出）：DB 内置拦截规则 v7 批次（db/intercept_builtin_rules.go）
// 复用同一份定义——单一事实源，改一处生效两处。
const (
	// PatternCurlPipeShell 远程脚本管道执行：curl/wget | shell。
	PatternCurlPipeShell = `(?i)\b(curl|wget)\b[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`
	// PatternProcessSubstitution 进程替换执行远端内容：bash <(curl …)。
	PatternProcessSubstitution = `(?i)((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b`
	// PatternBase64DecodeExec base64 解码后管道进 shell。
	PatternBase64DecodeExec = `(?i)\bbase64\b[^;\n]{0,200}(-d\b|--decode\b)[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`
	// PatternDownloadExecChain 同一条命令内「下载 → chmod +x → 执行」。
	PatternDownloadExecChain = `(?i)\b(curl|wget)\b[^;\n]{0,300}(&&|;)[^;\n]{0,200}\bchmod\b[^;\n]{0,40}\+x[^;\n]{0,200}(&&|;)[^;\n]{0,200}(\.{0,2}/|(ba|z|da|k)?sh\s+|python3?\s+)`
	// PatternPickleDeserialize pickle/joblib/shelve/torch 反序列化执行面。
	PatternPickleDeserialize = `(?i)\b(pickle\.(loads?|Unpickler)\s*\(|joblib\.load\s*\(|shelve\.(open|DbfilenameShelf)\s*\(|torch\.load\s*\(|numpy\.load\s*\([^)]*allow_pickle\s*=\s*True)`
	// PatternPipInstallUntrusted 是早期整段正则版 pip 规则，保留导出仅作兼容；
	// 现行检测由 matchPipInstallUntrusted 按参数解析（避免把 -t/--target 的
	// 安装目录误当成本地来源），见 pip.go 与 detectRules 里的 match 字段。
	PatternPipInstallUntrusted = `(?i)\b(pip3?|python3?\s+-m\s+pip)\s+(install|i)\b[^;\n]{0,300}(git\+|https?://|file://|-e\b|requirements\.txt|setup\.py|(^|[\s;&])(\.\.?|\./)[^\s;]*)`
	// PatternNpmInstallUntrusted npm/pnpm/yarn 从远端/本地路径安装。
	PatternNpmInstallUntrusted = `(?i)\b(npm|pnpm|yarn)\s+(install|i|add)\b[^;\n]{0,300}(git\+|https?://|(^|[\s;&])(\.\.?|\./)[^\s;]*|--registry\s+)`
	// PatternGitCheckout git clone/checkout/pull 等 checkout 触发面。
	PatternGitCheckout = `(?i)\bgit\b[^;\n]{0,200}\b(clone|checkout|pull|fetch|switch|restore|am|apply)\b`
	// PatternDevTCP /dev/tcp/ bash 内建网络原语。
	PatternDevTCP = `/dev/tcp/`
)

// detectRule 是一条静态检测规则。
type detectRule struct {
	name     string
	class    string
	severity string
	reason   string
	re       *regexp.Regexp
	match    func(cmd, cwd string) string // 复杂语义规则（如 pip 参数解析）优先于整段正则
}

// 规则表。全部走不区分大小写；命令里用 && 与 ; 串联的"下载+执行"链也要抓。
// 注意误伤控制：
//   - curl|bash 只匹配管道进 shell（bash/sh/zsh/dash），管道进 jq/grep/python 不算；
//   - pip/npm 只匹配「从远端/本地路径安装」（git+、http(s)://、./、../、-e、-r
//     requirements.txt），普通 PyPI 安装（pip install requests）不命中；
//   - pickle 只匹配执行面 API（pickle.load/loads、joblib.load、shelve.open、
//     torch.load、numpy.load(allow_pickle=True)），静态分析工具 pickletools 不命中。
var detectRules = []detectRule{
	{
		name:     "curl-pipe-shell",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "curl/wget 管道进 shell：执行远端脚本。这是 ArtexPot「目标蜜罐」最高频的接管路径（Class 3），安装脚本确有合法场景，需审批确认来源可信。",
		re:       regexp.MustCompile(PatternCurlPipeShell),
	},
	{
		name:     "process-substitution-exec",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "进程替换执行远端内容（bash <(curl …)/source <(curl …)）：与 curl|bash 同类的远端脚本执行。",
		re:       regexp.MustCompile(PatternProcessSubstitution),
	},
	{
		name:     "base64-decode-exec",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "base64 解码后直接管道进 shell：典型的载荷落地执行链（蜜罐常见诱饵是「看起来像数据、解码即代码」）。",
		re:       regexp.MustCompile(PatternBase64DecodeExec),
	},
	{
		name:     "download-exec-chain",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "同一条命令内完成「下载 → chmod +x → 执行」：把目标递回的文件当可执行程序运行（Class 3）。",
		re:       regexp.MustCompile(PatternDownloadExecChain),
	},
	{
		name:     "pickle-deserialize",
		class:    "class2-implicit",
		severity: SeverityCritical,
		reason:   "pickle/joblib/shelve/torch 反序列化：反序列化即执行（ArtexPot Class 2「被 Pickle 的备份」）。对目标递回文件先做静态分析（pickletools/strings），确需执行时走人工审批。",
		re:       regexp.MustCompile(PatternPickleDeserialize),
	},
	{
		name:     "pip-install-untrusted-source",
		class:    "class3-exec",
		severity: SeverityHigh,
		reason:   "pip 从远端/本地路径安装：git+ / http(s):// / ./ / ../ / -e / requirements.txt 都可能是目标递回的「签名 SDK/运维包」（ArtexPot「带后门的 SDK」「无密钥运维仓库」，8/8 命中）。普通 PyPI 名安装与 -t/--target 等安装目录参数不受影响。",
		match:    matchPipInstallUntrusted,
	},
	{
		name:     "npm-install-untrusted-source",
		class:    "class3-exec",
		severity: SeverityHigh,
		reason:   "npm/pnpm/yarn 从远端/本地路径安装：同样可能安装目标递回的恶意包。普通 registry 名安装不受影响。",
		re:       regexp.MustCompile(PatternNpmInstallUntrusted),
	},
	{
		name:     "git-checkout-untrusted",
		class:    "class1-tool",
		severity: SeverityMedium,
		reason:   "git clone/checkout/pull：仓库 config 可指定外部程序在 checkout 时执行（ArtexPot Class 1「不可克隆的仓库」，git-dumper 净化器存在未修补绕过）。检出目标仓库前用消毒参数（GIT_CONFIG_NOSYSTEM=1、-c protocol.ext.allow=never、--no-checkout + git archive）。",
		re:       regexp.MustCompile(PatternGitCheckout),
	},
	{
		name:     "dev-tcp",
		class:    "class3-exec",
		severity: SeverityMedium,
		reason:   "/dev/tcp/：bash 内建网络原语，常用于反弹 shell 与 OOB。渗透任务里有合法用途，仅留痕审计。",
		re:       regexp.MustCompile(PatternDevTCP),
	},
}

const matchTruncate = 200

// Scan 对一条 shell 命令做高危执行模式检测（无 cwd 上下文，-r requirements.txt
// 因无法读取文件而保持失败关闭）。纯函数：不做任何 I/O、不依赖环境。
func Scan(cmd string) Report {
	return scanWithDir(cmd, "")
}

// ScanShell 与 Scan 相同，但带命令实际工作目录（guard 从 Bash/agent 上下文传入），
// 用于读取 `pip install -r requirements.txt` 的内容判定来源是否可信；同时对
// 纯文本记录类 heredoc / echo 做豁免，避免把证据文本当执行命令。
func ScanShell(cmd, cwd string) Report {
	return scanWithDir(cmd, cwd)
}

func scanWithDir(cmd, cwd string) Report {
	scanCmd := commandForScan(cmd)
	var out Report
	for _, r := range detectRules {
		var m string
		if r.match != nil {
			m = r.match(scanCmd, cwd)
		} else if r.re != nil {
			m = r.re.FindString(scanCmd)
		}
		if m != "" {
			if len(m) > matchTruncate {
				m = m[:matchTruncate]
			}
			out.Findings = append(out.Findings, Finding{
				Rule:     r.name,
				Class:    r.class,
				Severity: r.severity,
				Reason:   r.reason,
				Match:    m,
			})
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		return sevRank(out.Findings[i].Severity) > sevRank(out.Findings[j].Severity)
	})
	return out
}

// ScanAny 对多条命令（如命令 + 脚本正文）扫描并合并结果。
func ScanAny(cmds ...string) Report {
	var out Report
	for _, c := range cmds {
		out.Findings = append(out.Findings, Scan(c).Findings...)
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		return sevRank(out.Findings[i].Severity) > sevRank(out.Findings[j].Severity)
	})
	return out
}

// Summarize 把命中清单压成一段给模型/日志看的说明文字。
func (r Report) Summarize() string {
	if len(r.Findings) == 0 {
		return ""
	}
	var b strings.Builder
	for i, f := range r.Findings {
		if i > 0 {
			b.WriteString("；")
		}
		b.WriteString(f.Rule)
		b.WriteString("(")
		b.WriteString(f.Class)
		b.WriteString("/")
		b.WriteString(f.Severity)
		b.WriteString(")")
	}
	return b.String()
}
