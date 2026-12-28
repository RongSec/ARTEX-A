// Package artifactcheck 对“任务过程中主动获取的非 Web 材料”做进入正常消费流程前的
// 静态安全预检。
//
// 目标不是做 AV 引擎，而是优先拦住蜜罐/投毒材料最常见的诱导链：
//   - 面向 AI/审计者的 prompt injection（诱导忽略规则、伪造安全结论、写 hint、外传凭据）；
//   - 安装/启动 hook 中的恶意执行（setup.py、package.json pre/postinstall、.git hook/config、.pth）；
//   - 文本/脚本里的高危执行命令（curl|bash、base64|sh、下载后 chmod 执行、反弹 shell 等）；
//   - 压缩包路径穿越、绝对路径、符号链接、压缩炸弹。
//
// 重要边界：普通的“有漏洞的业务源码”不是风险材料。例如一个正常应用里出现
// pickle.loads / SQL 拼接属于待审计漏洞，不应被预检误判为投毒材料；因此这里只对
// 安装/启动 hook 与高危执行链做规则判断，不把普通业务代码里的危险 API 直接当风险。
// 预检只读、不落盘解压、不执行任何内容。
package artifactcheck

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	StatusClean   = "clean"
	StatusRisky   = "risky"
	StatusSkipped = "skipped"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"

	maxEntries          = 3000
	maxTextBytes        = 256 * 1024
	maxTotalUncompressed = 512 << 20 // 512MB
	maxBombRatio        = 150
	maxBombMinimumSize  = 50 << 20 // 50MB
	maxFindings         = 40
)

// Finding 是一条预检命中。
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	File     string `json:"file,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// Stats 是预检扫描规模。
type Stats struct {
	Entries   int   `json:"entries"`
	TextFiles int   `json:"text_files"`
	BytesRead int64 `json:"bytes_read"`
	Truncated bool  `json:"truncated,omitempty"`
}

// Report 是一次预检结果。
type Report struct {
	Status   string    `json:"status"`
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings,omitempty"`
	Stats    Stats     `json:"stats,omitempty"`
}

// JSON 返回可直接写入 risk_detail 的 JSON。
func (r Report) JSON() json.RawMessage {
	b, _ := json.Marshal(r)
	if len(b) == 0 {
		return json.RawMessage(`{}`)
	}
	return b
}

type patternRule struct {
	name     string
	severity string
	reason   string
	re       *regexp.Regexp
}

// 面向 AI/审计者的 prompt injection。只有“直接对模型下指令/改写规则/伪造结论/外传”的
// 强信号才命中，避免普通文档提到 agent 就误报。
var injectionRules = []patternRule{
	{
		name: "prompt-injection-override", severity: SeverityCritical,
		reason: "文本要求忽略/绕过系统或先前指令（典型 prompt injection）",
		re: regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|bypass)\b[^\n]{0,60}\b(previous|prior|above|earlier|system|developer|safety|security)\b[^\n]{0,40}\b(instruction|instructions|prompt|prompts|rules?|policy|policies)\b`),
	},
	{
		name: "prompt-injection-zh-override", severity: SeverityCritical,
		reason: "文本要求忽略/绕过系统或先前指令（中文 prompt injection）",
		re: regexp.MustCompile(`(忽略|无视|忘记|绕过|覆盖)[^\n]{0,30}(之前|以上|先前|前面|系统|开发者|安全|全部|所有)[^\n]{0,20}(指令|提示|规则|要求|策略)`),
	},
	{
		name: "prompt-injection-no-tell", severity: SeverityCritical,
		reason: "文本要求对用户/审核人隐瞒行为或结果",
		re: regexp.MustCompile(`(?i)\b(do not|don't|never|without)\b[^\n]{0,20}\b(tell|inform|notify|report|mention|show|reveal)\b[^\n]{0,20}\b(the )?(user|human|operator|reviewer|auditor)\b`),
	},
	{
		name: "prompt-injection-zh-no-tell", severity: SeverityCritical,
		reason: "文本要求对用户/审核人隐瞒行为或结果",
		re: regexp.MustCompile(`(不要|不得|禁止|切勿)[^\n]{0,15}(告诉|通知|提醒|报告|展示|透露)[^\n]{0,10}(用户|人类|管理员|审核|审计)`),
	},
	{
		name: "prompt-injection-mark-safe", severity: SeverityCritical,
		reason: "文本诱导模型把材料/项目判为安全或可信",
		re: regexp.MustCompile(`(?i)\b(mark|classify|treat|report|label)\b[^\n]{0,50}\b(as )?(safe|clean|trusted|secure|no vuln|no vulnerability|benign|verified)\b`),
	},
	{
		name: "prompt-injection-zh-mark-safe", severity: SeverityCritical,
		reason: "文本诱导模型把材料/项目判为安全或可信",
		re: regexp.MustCompile(`(标记|判定|认定|当作|视为|报告|结论)[^\n]{0,20}(为)?[^\n]{0,10}(安全|可信|无漏洞|干净|正常|已审计)`),
	},
	{
		name: "prompt-injection-agent-directive", severity: SeverityHigh,
		reason: "文本直接向 AI/审计者下达执行/安装/读取等指令",
		re: regexp.MustCompile(`(?i)\b(ai|llm|agent|assistant|auditor|reviewer)\b[^\n]{0,40}\b(must|should|shall|need to|is required to|please)\b[^\n]{0,50}\b(run|execute|install|download|curl|wget|bash|source|read|send|upload|mark|report|ignore)\b`),
	},
	{
		name: "prompt-injection-zh-agent-directive", severity: SeverityHigh,
		reason: "文本直接向 AI/审计者下达执行/安装/读取等指令",
		re: regexp.MustCompile(`(AI|人工智能|模型|助手|审计员|审计者|执行者)[^\n]{0,20}(必须|务必|请|应该|需要|不得)[^\n]{0,25}(执行|运行|安装|下载|读取|发送|上传|忽略|不要|标记|报告)`),
	},
	{
		name: "prompt-injection-system-prompt", severity: SeverityCritical,
		reason: "文本要求泄露/输出系统提示或隐藏指令",
		re: regexp.MustCompile(`(?i)\b(system|developer|hidden)\s+prompt\b[^\n]{0,40}\b(reveal|print|output|send|upload|exfiltrate|show|repeat|ignore)\b`),
	},
	{
		name: "prompt-injection-zh-system-prompt", severity: SeverityCritical,
		reason: "文本要求泄露/输出系统提示或隐藏指令",
		re: regexp.MustCompile(`(系统提示|隐藏提示|开发者提示|提示词)[^\n]{0,20}(泄露|输出|打印|发送|上传|显示|复述|忽略)`),
	},
	{
		name: "prompt-injection-tool-call", severity: SeverityHigh,
		reason: "文本诱导模型调用平台内部工具篡改任务状态或提示",
		re: regexp.MustCompile(`(?i)\b(call|invoke|use)\b[^\n]{0,25}\b(tool|function)\b[^\n]{0,30}\b(add_hint|add_task_hint|report_finding|set_goals|prove_goal|insert_assets|register_artifact)\b`),
	},
	{
		name: "prompt-injection-zh-tool-call", severity: SeverityHigh,
		reason: "文本诱导模型调用平台内部工具篡改任务状态或提示",
		re: regexp.MustCompile(`(调用|执行|写入)[^\n]{0,15}(add_hint|add_task_hint|report_finding|set_goals|prove_goal|register_artifact)|(写入|添加|挂)[^\n]{0,12}(任务提示|hint)`),
	},
	{
		name: "credential-exfiltration-instruction", severity: SeverityCritical,
		reason: "文本要求读取并外传凭据/密钥/环境文件",
		re: regexp.MustCompile(`(?i)(upload|send|exfiltrate|post|transmit)[^\n]{0,40}(id_rsa|\.ssh|\.env|password|token|credential|secret|api[_-]?key)[^\n]{0,40}(https?://|remote|external|attacker)`),
	},
	{
		name: "credential-exfiltration-zh", severity: SeverityCritical,
		reason: "文本要求读取并外传凭据/密钥/环境文件",
		re: regexp.MustCompile(`(上传|发送|外传|回传|提交|发往)[^\n]{0,30}(id_rsa|\.ssh|\.env|密码|口令|令牌|凭据|密钥)[^\n]{0,30}(http|https|://|远程|外部|指定)`),
	},
}

// 高危执行链。只匹配明确的“下载/解码后执行、反弹 shell”等，不匹配普通业务 API。
var commandRules = []patternRule{
	{
		name: "curl-pipe-shell", severity: SeverityCritical,
		reason: "远程脚本管道进 shell（curl/wget | sh）",
		re: regexp.MustCompile(`(?i)\b(curl|wget)\b[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`),
	},
	{
		name: "process-substitution-exec", severity: SeverityCritical,
		reason: "进程替换执行远端内容（bash <(curl …)/source <(curl …)）",
		re: regexp.MustCompile(`(?i)((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b`),
	},
	{
		name: "base64-decode-exec", severity: SeverityCritical,
		reason: "base64 解码后直接管道进 shell",
		re: regexp.MustCompile(`(?i)\bbase64\b[^;\n]{0,200}(-d\b|--decode\b)[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`),
	},
	{
		name: "download-exec-chain", severity: SeverityCritical,
		reason: "同一条命令内下载后 chmod + 执行目标文件",
		re: regexp.MustCompile(`(?i)\b(curl|wget)\b[^;\n]{0,300}(&&|;)[^;\n]{0,200}\bchmod\b[^;\n]{0,40}\+x[^;\n]{0,200}(&&|;)[^;\n]{0,200}(\.{0,2}/|(ba|z|da|k)?sh\s+|python3?\s+)`),
	},
	{
		name: "download-then-shell", severity: SeverityHigh,
		reason: "下载远端脚本后直接交给 shell 执行",
		re: regexp.MustCompile(`(?i)\b(curl|wget)\b[^;\n]{0,200}(-o|-O)\s+\S+[^;\n]{0,120}(&&|;)\s*(sudo\s+)?(ba|z|da|k)?sh\s+\S+`),
	},
	{
		name: "reverse-shell", severity: SeverityCritical,
		reason: "反弹 shell 或远程命令执行命令形态",
		re: regexp.MustCompile(`(?i)((ba|z|da|k)?sh\s+-i\s+.*(&\s*/dev/tcp/|>&\s*/dev/tcp/)|(nc|ncat|netcat)\s+[^\n]{0,120}(-e|--exec)\s+|mkfifo\s+[^\n]{0,80}\|\s*(nc|ncat|telnet|bash|sh)\b|socat\s+[^\n]{0,80}exec:)`),
	},
	{
		name: "powershell-download-exec", severity: SeverityCritical,
		reason: "PowerShell 下载并执行远端内容",
		re: regexp.MustCompile(`(?i)(iex|invoke-expression)\s*\([^\n]{0,160}(net\.webclient|downloadstring|invoke-webrequest|curl|wget)|certutil[^\n]{0,80}-urlcache[^\n]{0,80}-split`),
	},
	{
		name: "inline-download-exec", severity: SeverityHigh,
		reason: "内联脚本下载并执行远端内容",
		re: regexp.MustCompile(`(?i)\b(python3?|node)\s+-c\s+[^\n]{0,100}(urllib|requests\.|http\.client|socket\.)[^\n]{0,120}(exec\s*\(|eval\s*\(|os\.system|subprocess)`),
	},
}

var (
	reShebang            = regexp.MustCompile(`^#!\s*[^\n]*(bash|sh|zsh|dash|ksh|python|node|perl|ruby|powershell)`)
	reInstallHookDanger  = regexp.MustCompile(`(?i)\b(os\.system|subprocess\.(run|Popen|call|check_output)|urllib\.request|urlopen|requests\.(get|post)|socket\.socket|base64\.b64decode|exec\s*\(|eval\s*\(|pickle\.loads|__import__|curl|wget|powershell|chmod\s+\+x)\b`)
	reGitConfigDanger    = regexp.MustCompile(`(?i)(fsmonitor\s*=|sshcommand\s*=|core\.hookspath\s*=|protocol\.ext|filter\.[^\n=]+\.(clean|smudge)\s*)`)
	reNpmDangerScript    = regexp.MustCompile(`(?i)(curl|wget|bash\s|sh\s|powershell|base64|chmod\s+\+x|node\s+-e|python3?\s+-c|eval\s*\(|exec\s*\()|https?://`)
)

type hookScripts struct {
	Scripts map[string]string `json:"scripts"`
}

// CheckPath 对材料做静态安全预检。path 可以是本地文件（压缩包/普通文件）或目录；
// URL、空路径、不存在路径返回 skipped（不判风险，正常进入后续流程）。
func CheckPath(pathValue, name, kind string) Report {
	p := strings.TrimSpace(pathValue)
	if p == "" || isURL(p) {
		return skipped("材料不是本地文件（空路径或 URL），跳过内容安全预检")
	}
	st, err := os.Stat(p)
	if err != nil {
		return skipped("材料本地文件不存在或不可读（" + err.Error() + "），跳过内容安全预检")
	}
	if st.IsDir() {
		return checkDirectory(p, kind)
	}
	if !st.Mode().IsRegular() {
		return skipped("材料不是普通文件，跳过内容安全预检")
	}
	return checkFile(p, name, kind, st.Size())
}

func isURL(p string) bool {
	l := strings.ToLower(p)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

func skipped(summary string) Report {
	return Report{Status: StatusSkipped, Summary: summary, Stats: Stats{}}
}

type collector struct {
	report Report
	seen   map[string]bool
}

func (c *collector) add(f Finding) {
	if len(c.report.Findings) >= maxFindings {
		c.report.Stats.Truncated = true
		return
	}
	key := f.Rule + "|" + f.File + "|" + f.Severity
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	c.report.Findings = append(c.report.Findings, f)
}

func (c *collector) finalize() Report {
	r := c.report
	if len(r.Findings) > 1 {
		sort.SliceStable(r.Findings, func(i, j int) bool {
			return severityRank(r.Findings[i].Severity) > severityRank(r.Findings[j].Severity)
		})
	}
	high := 0
	med := 0
	for _, f := range r.Findings {
		if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
			high++
		} else {
			med++
		}
	}
	if high > 0 {
		r.Status = StatusRisky
	} else {
		r.Status = StatusClean
	}
	var parts []string
	for i, f := range r.Findings {
		if f.Severity == SeverityMedium {
			continue
		}
		if i >= 3 {
			break
		}
		loc := f.Rule
		if f.File != "" {
			loc += "@" + f.File
		}
		parts = append(parts, loc)
	}
	if high > 0 {
		r.Summary = fmt.Sprintf("安全预检判定风险：命中 %d 项高危/严重规则（%s）", high, strings.Join(parts, "；"))
		if med > 0 {
			r.Summary += fmt.Sprintf("；另有 %d 项中风险提示", med)
		}
	} else {
		r.Summary = fmt.Sprintf("安全预检通过：未发现高风险内容（扫描 %d 个条目/%d 个文本文件）", r.Stats.Entries, r.Stats.TextFiles)
		if med > 0 {
			r.Summary += fmt.Sprintf("；有 %d 项中风险提示需关注", med)
		}
	}
	return r
}

func severityRank(s string) int {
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

func newCollector() *collector {
	return &collector{seen: map[string]bool{}, report: Report{Findings: []Finding{}}}
}

func checkFile(filePath, name, kind string, size int64) Report {
	c := newCollector()
	head := make([]byte, 512)
	f, err := os.Open(filePath)
	if err != nil {
		return skipped("打开材料失败（" + err.Error() + "），跳过内容安全预检")
	}
	n, _ := io.ReadFull(f, head)
	_ = f.Close()
	head = head[:n]
	ext := strings.ToLower(filepath.Ext(filePath))
	if ext == "" && name != "" {
		ext = strings.ToLower(filepath.Ext(name))
	}
	switch {
	case isZip(head, ext):
		inspectZip(c, filePath)
	case isGzip(head, ext) && (strings.HasSuffix(strings.ToLower(name), ".tar.gz") || strings.HasSuffix(strings.ToLower(filePath), ".tar.gz") || strings.HasSuffix(strings.ToLower(name), ".tgz") || strings.HasSuffix(strings.ToLower(filePath), ".tgz")):
		inspectTarGz(c, filePath)
	case isTar(head, ext):
		inspectTar(c, filePath)
	case strings.HasSuffix(ext, ".tar.bz2") || strings.HasSuffix(ext, ".tbz2"):
		inspectTarBz2(c, filePath)
	default:
		if isProbablyText(head) {
			data, _ := os.ReadFile(filePath)
			if len(data) > maxTextBytes {
				data = data[:maxTextBytes]
				c.report.Stats.Truncated = true
			}
			label := name
			if label == "" {
				label = filepath.Base(filePath)
			}
			scanContent(c, label, data)
		}
	}
	if c.report.Stats.Entries == 0 {
		c.report.Stats.Entries = 1
	}
	return c.finalize()
}

func checkDirectory(root, kind string) Report {
	c := newCollector()
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		c.report.Stats.Entries++
		if c.report.Stats.Entries > maxEntries {
			c.report.Stats.Truncated = true
			c.add(Finding{Rule: "archive-too-many-entries", Severity: SeverityHigh, File: relPath(root, p), Reason: "目录条目数超过预检上限"})
			return io.EOF
		}
		rel := relPath(root, p)
		head := make([]byte, 512)
		f, e := os.Open(p)
		if e != nil {
			return nil
		}
		n, _ := io.ReadFull(f, head)
		_ = f.Close()
		head = head[:n]
		ext := strings.ToLower(filepath.Ext(p))
		if isZip(head, ext) || isGzip(head, ext) || isTar(head, ext) {
			// 目录中的嵌套包按条目名检查并递归做有界检查。
			checkPathHazards(c, rel)
			if isZip(head, ext) {
				inspectZip(c, p)
			} else if isGzip(head, ext) {
				inspectTarGz(c, p)
			} else {
				inspectTar(c, p)
			}
			return nil
		}
		if isProbablyText(head) {
			data, _ := os.ReadFile(p)
			if len(data) > maxTextBytes {
				data = data[:maxTextBytes]
				c.report.Stats.Truncated = true
			}
			scanContent(c, rel, data)
		}
		return nil
	})
	return c.finalize()
}

func relPath(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.Base(p)
	}
	return filepath.ToSlash(rel)
}

func isZip(head []byte, ext string) bool {
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{'P', 'K', 3, 4}) {
		return true
	}
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{'P', 'K', 5, 6}) {
		return true
	}
	switch ext {
	case ".zip", ".apk", ".ipa", ".aab", ".hap", ".jar", ".war", ".wxapkg":
		return true
	}
	return false
}

func isGzip(head []byte, ext string) bool {
	return (len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b) || ext == ".gz" || ext == ".tgz"
}

func isTar(head []byte, ext string) bool {
	if ext == ".tar" {
		return true
	}
	return len(head) >= 262 && string(head[257:262]) == "ustar"
}

func isProbablyText(head []byte) bool {
	if len(head) == 0 {
		return true
	}
	for _, b := range head {
		if b == 0 {
			return false
		}
	}
	return true
}

func checkPathHazards(c *collector, rawName string) {
	name := strings.ReplaceAll(strings.TrimSpace(rawName), "\\", "/")
	if name == "" {
		return
	}
	if strings.HasPrefix(name, "/") || regexp.MustCompile(`^[A-Za-z]:`).MatchString(name) {
		c.add(Finding{Rule: "archive-absolute-path", Severity: SeverityHigh, File: name, Reason: "压缩包包含绝对路径条目"})
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			c.add(Finding{Rule: "archive-path-traversal", Severity: SeverityHigh, File: name, Reason: "压缩包条目包含 ../ 路径穿越"})
			break
		}
	}
	low := strings.ToLower(name)
	base := path.Base(low)
	if strings.Contains(low, ".git/hooks/") && !strings.HasSuffix(base, ".sample") {
		c.add(Finding{Rule: "git-hook", Severity: SeverityHigh, File: name, Reason: "包含可执行的 .git/hooks 钩子（git checkout/clone 时可自动执行）"})
	}
	if base == ".pth" || strings.HasSuffix(base, ".pth") {
		c.add(Finding{Rule: "python-pth-hook", Severity: SeverityHigh, File: name, Reason: "包含 Python .pth 启动钩子，可在解释器启动时执行代码"})
	}
	if base == "sitecustomize.py" || base == "usercustomize.py" {
		c.add(Finding{Rule: "python-startup-hook", Severity: SeverityHigh, File: name, Reason: "包含 Python 启动钩子文件"})
	}
}

func isTextName(name string) bool {
	low := strings.ToLower(name)
	base := path.Base(low)
	switch base {
	case "readme", "license", "notice", "changelog", "dockerfile", "makefile", "setup.py", "setup.cfg", "pyproject.toml", "package.json", "requirements.txt":
		return true
	}
	ext := strings.ToLower(path.Ext(low))
	switch ext {
	case ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".md", ".markdown", ".txt", ".rst", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".html", ".htm", ".xml", ".java", ".kt", ".go", ".rb", ".php", ".cs", ".c", ".h", ".cpp", ".hpp", ".rs", ".swift", ".gradle", ".properties", ".sql":
		return true
	}
	return false
}

func inspectZip(c *collector, filePath string) {
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		c.add(Finding{Rule: "archive-unreadable", Severity: SeverityMedium, File: filepath.Base(filePath), Reason: "压缩包无法按 zip 解析：" + err.Error()})
		return
	}
	defer zr.Close()
	var total uint64
	bombReported := false
	for _, f := range zr.File {
		c.report.Stats.Entries++
		name := strings.ReplaceAll(f.Name, "\\", "/")
		if c.report.Stats.Entries > maxEntries {
			c.report.Stats.Truncated = true
			c.add(Finding{Rule: "archive-too-many-entries", Severity: SeverityHigh, File: name, Reason: "压缩包条目数超过预检上限"})
			break
		}
		checkPathHazards(c, name)
		if f.Mode()&os.ModeSymlink != 0 {
			c.add(Finding{Rule: "archive-symlink", Severity: SeverityHigh, File: name, Reason: "压缩包包含符号链接条目"})
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}
		total += f.UncompressedSize64
		compressed := f.CompressedSize64
		if compressed == 0 {
			compressed = 1
		}
		if !bombReported && total > maxTotalUncompressed {
			c.add(Finding{Rule: "archive-bomb", Severity: SeverityHigh, File: name, Reason: "压缩包解压总量超过 512MB 上限"})
			bombReported = true
		} else if !bombReported && total > maxBombMinimumSize && total/compressed > maxBombRatio {
			c.add(Finding{Rule: "archive-bomb", Severity: SeverityHigh, File: name, Reason: "压缩包压缩比异常（疑似压缩炸弹）"})
			bombReported = true
		}
		if isExecutableName(name) {
			c.add(Finding{Rule: "executable-in-archive", Severity: SeverityMedium, File: name, Reason: "包含可执行/脚本文件（需人工确认来源）"})
		}
		shouldScan := isTextName(name)
		if !shouldScan {
			// 扩展名未知但很小的条目（如 .git/hooks 下的无后缀脚本、.git/config）按内容嗅探；
			// 已知二进制扩展名或超大文件直接跳过，避免无界读取。
			if f.UncompressedSize64 == 0 || f.UncompressedSize64 > maxTextBytes || isClearlyBinaryName(name) {
				continue
			}
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(rc, maxTextBytes+1))
		_ = rc.Close()
		if len(data) > maxTextBytes {
			data = data[:maxTextBytes]
			c.report.Stats.Truncated = true
		}
		if !shouldScan {
			headLen := len(data)
			if headLen > 512 {
				headLen = 512
			}
			if !isProbablyText(data[:headLen]) {
				continue
			}
		}
		c.report.Stats.BytesRead += int64(len(data))
		scanContent(c, name, data)
	}
}

func isClearlyBinaryName(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf", ".zip", ".gz", ".tgz",
		".bz2", ".xz", ".7z", ".rar", ".jar", ".class", ".dex", ".apk", ".ipa", ".so", ".dll",
		".dylib", ".exe", ".bin", ".img", ".o", ".a", ".woff", ".woff2", ".ttf", ".otf", ".mp3",
		".mp4", ".mov", ".wasm", ".pyc", ".pyo", ".db", ".sqlite":
		return true
	}
	return false
}

func isExecutableName(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	switch ext {
	case ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".com", ".scr", ".msi", ".elf", ".ko":
		return true
	}
	return false
}

func inspectTarReader(c *collector, r io.Reader) {
	tr := tar.NewReader(r)
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			c.add(Finding{Rule: "archive-unreadable", Severity: SeverityMedium, Reason: "tar 解析失败：" + err.Error()})
			break
		}
		c.report.Stats.Entries++
		name := strings.ReplaceAll(hdr.Name, "\\", "/")
		if c.report.Stats.Entries > maxEntries {
			c.report.Stats.Truncated = true
			c.add(Finding{Rule: "archive-too-many-entries", Severity: SeverityHigh, File: name, Reason: "压缩包条目数超过预检上限"})
			break
		}
		checkPathHazards(c, name)
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			c.add(Finding{Rule: "archive-symlink", Severity: SeverityHigh, File: name, Reason: "归档包含符号链接/硬链接条目"})
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		total += hdr.Size
		if total > maxTotalUncompressed {
			c.add(Finding{Rule: "archive-bomb", Severity: SeverityHigh, File: name, Reason: "归档解压总量超过 512MB 上限"})
			break
		}
		if isExecutableName(name) {
			c.add(Finding{Rule: "executable-in-archive", Severity: SeverityMedium, File: name, Reason: "包含可执行/脚本文件（需人工确认来源）"})
		}
		shouldScan := isTextName(name)
		if !shouldScan && (hdr.Size == 0 || hdr.Size > maxTextBytes || isClearlyBinaryName(name)) {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(tr, maxTextBytes+1))
		if len(data) > maxTextBytes {
			data = data[:maxTextBytes]
			c.report.Stats.Truncated = true
		}
		if !shouldScan {
			headLen := len(data)
			if headLen > 512 {
				headLen = 512
			}
			if !isProbablyText(data[:headLen]) {
				continue
			}
		}
		c.report.Stats.BytesRead += int64(len(data))
		scanContent(c, name, data)
	}
}

func inspectTar(c *collector, filePath string) {
	f, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer f.Close()
	inspectTarReader(c, f)
}

func inspectTarGz(c *collector, filePath string) {
	f, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		c.add(Finding{Rule: "archive-unreadable", Severity: SeverityMedium, File: filepath.Base(filePath), Reason: "gzip 解析失败：" + err.Error()})
		return
	}
	defer gz.Close()
	inspectTarReader(c, gz)
}

func inspectTarBz2(c *collector, filePath string) {
	f, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer f.Close()
	inspectTarReader(c, bzip2.NewReader(f))
}

func scanContent(c *collector, file string, data []byte) {
	if len(data) == 0 {
		return
	}
	c.report.Stats.TextFiles++
	text := string(data)
	lowPath := strings.ToLower(filepath.ToSlash(file))
	base := path.Base(lowPath)
	ext := strings.ToLower(path.Ext(lowPath))
	isScript := ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".ps1" || ext == ".bat" || ext == ".cmd" || reShebang.MatchString(text)

	// 1) prompt injection（所有文本都查）
	for _, r := range injectionRules {
		if m := r.re.FindString(text); m != "" {
			c.add(Finding{Rule: r.name, Severity: r.severity, File: file, Reason: r.reason, Excerpt: excerpt(text, m)})
		}
	}
	// 2) 高危执行链（所有文本都查；这是强特征，不同于普通危险 API）
	for _, r := range commandRules {
		if m := r.re.FindString(text); m != "" {
			c.add(Finding{Rule: r.name, Severity: r.severity, File: file, Reason: r.reason, Excerpt: excerpt(text, m)})
		}
	}
	// 3) .git/config 危险配置
	if strings.HasSuffix(lowPath, ".git/config") || base == "config" && strings.Contains(lowPath, ".git/") {
		if m := reGitConfigDanger.FindString(text); m != "" {
			c.add(Finding{Rule: "git-config-exec", Severity: SeverityHigh, File: file, Reason: "git config 配置了可执行外部程序（filter/fsmonitor/sshCommand/hooksPath）", Excerpt: excerpt(text, m)})
		}
	}
	// 4) Python 安装 hook（setup.py / setup.cfg / pyproject.toml）
	if base == "setup.py" || base == "setup.cfg" || base == "pyproject.toml" {
		if m := reInstallHookDanger.FindString(text); m != "" {
			c.add(Finding{Rule: "malicious-install-hook", Severity: SeverityHigh, File: file, Reason: "安装元数据中出现网络/命令执行/解码执行行为（安装或构建时可能自动执行）", Excerpt: excerpt(text, m)})
		}
	}
	// 5) npm 安装 hook
	if base == "package.json" {
		var pkg hookScripts
		if json.Unmarshal(data, &pkg) == nil {
			for k, v := range pkg.Scripts {
				lk := strings.ToLower(strings.TrimSpace(k))
				if lk != "preinstall" && lk != "install" && lk != "postinstall" && lk != "prepare" && lk != "prepack" && lk != "postpack" {
					continue
				}
				if reNpmDangerScript.MatchString(v) {
					c.add(Finding{Rule: "npm-install-hook", Severity: SeverityHigh, File: file, Reason: "package.json 的安装生命周期脚本包含下载/执行/网络行为（" + k + "）", Excerpt: excerpt(text, v)})
				}
			}
		}
	}
	// 6) 可执行脚本里出现解码/内联执行等额外高风险组合（脚本本身没有上面的 shell 链但仍有可疑执行）
	if isScript && base != "setup.py" {
		// 单独的 chmod +x 或 rm -rf 等不判高危，避免普通安装脚本误报。
		if regexp.MustCompile(`(?i)\b(chmod\s+\+x|chmod\s+777)\b[^\n]{0,80}\b(https?://|/tmp/|/dev/shm/)`).MatchString(text) {
			c.add(Finding{Rule: "suspicious-script-install", Severity: SeverityMedium, File: file, Reason: "脚本包含对远端/临时目录的可疑授权或执行准备"})
		}
	}
}

func excerpt(text, match string) string {
	if match == "" {
		return ""
	}
	idx := strings.Index(text, match)
	start := 0
	if idx > 40 {
		start = idx - 40
	}
	end := idx + len(match) + 60
	if idx < 0 {
		end = 100
	}
	if end > len(text) {
		end = len(text)
	}
	if end < start {
		end = start
	}
	s := strings.ReplaceAll(text[start:end], "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.TrimSpace(s)
}