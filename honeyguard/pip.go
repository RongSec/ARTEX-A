package honeyguard

import (
	"net/url"
	"regexp"
	"strings"
)

// pipInstallHeadRE 找到一条 shell 命令里的 pip install 起点；后续参数由
// pipArgsUntrusted 按“选项/选项值/位置参数”解析，而不是在整段命令上撒网匹配
// 路径字符——后者会把 `pip install -t ./pylibs ddddocr` 的目标目录
// `./pylibs` 误当成安装来源。
var pipInstallHeadRE = regexp.MustCompile(`(?i)\b(?:pip3?|python3?\s+-m\s+pip)\s+(?:install|i)\b`)

// matchPipInstallUntrusted 返回第一条命中“不可信包来源”的 pip 片段；没有命中
// 返回空串。保留的拦截面：
//   - VCS/URL/file 协议来源（git+、http(s)://、file://、ssh://、git@）
//   - 可编辑安装（-e/--editable）与依赖清单（-r/--requirement、-c/--constraint）
//   - 位置参数里的本地路径（./、../、绝对路径、含 / 的路径、. 或 ..）与本地包文件
//   - 非官方 PyPI 的 --index-url/--extra-index-url/-i
//
// 不拦截：普通 PyPI 包名（pip install ddddocr），以及只作为安装目标目录/构建
// 参数的选项值（-t/--target ./pylibs、--prefix、--cache-dir 等）。
func matchPipInstallUntrusted(cmd string) string {
	locs := pipInstallHeadRE.FindAllStringIndex(cmd, -1)
	for _, loc := range locs {
		seg := cmd[loc[1]:]
		if i := pipSegmentEnd(seg); i >= 0 {
			seg = seg[:i]
		}
		tokens := splitShellTokens(seg)
		if bad, ok := pipArgsUntrusted(tokens); ok {
			return strings.TrimSpace(cmd[loc[0]:loc[1]] + " " + bad)
		}
	}
	return ""
}

// pipSegmentEnd 找到当前简单命令的结束位置（引号外的 ; & | 换行）。
func pipSegmentEnd(s string) int {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ';', '&', '|', '\n', '\r':
			return i
		}
	}
	return -1
}

// splitShellTokens 做够用的 shell 分词（单/双引号与反斜杠转义）。
func splitShellTokens(s string) []string {
	var (
		out     []string
		cur     strings.Builder
		quote   byte
		escaped bool
	)
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	if escaped {
		cur.WriteByte('\\')
	}
	flush()
	return out
}

// pipSafeValueOptions 是“后面跟的值是本地目标/构建配置，不是安装来源”的选项。
var pipSafeValueOptions = map[string]bool{
	"-t": true, "--target": true,
	"--prefix": true, "--root": true, "--src": true,
	"--cache-dir": true, "--log": true,
	"--timeout": true, "--default-timeout": true, "--retries": true,
	"--proxy": true, "--cert": true, "--client-cert": true, "--trusted-host": true,
	"--python-version": true, "--platform": true, "--implementation": true, "--abi": true,
	"--only-binary": true, "--no-binary": true, "--progress-bar": true, "--report": true,
	"-C": true, "--config-settings": true,
	"--global-option": true, "--install-option": true, "--build-option": true,
	"--exists-action": true,
}

func pipOptionKey(tok string) string {
	if strings.HasPrefix(tok, "--") {
		if i := strings.IndexByte(tok, '='); i > 0 {
			return strings.ToLower(tok[:i])
		}
		return strings.ToLower(tok)
	}
	if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
		return strings.ToLower(tok[:2])
	}
	return ""
}

func pipInlineValue(tok string) (string, bool) {
	if strings.HasPrefix(tok, "--") {
		if i := strings.IndexByte(tok, '='); i > 0 {
			return tok[i+1:], true
		}
		return "", false
	}
	if strings.HasPrefix(tok, "-") && len(tok) > 2 {
		rest := tok[2:]
		rest = strings.TrimPrefix(rest, "=")
		if rest != "" {
			return rest, true
		}
	}
	return "", false
}

func isUntrustedPipValue(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	if lv == "" {
		return false
	}
	for _, p := range []string{"git+", "hg+", "svn+", "bzr+", "http://", "https://", "file://", "ssh://", "ftp://", "git@"} {
		if strings.HasPrefix(lv, p) {
			return true
		}
	}
	if lv == "." || lv == ".." || lv == "~" ||
		strings.HasPrefix(lv, "./") || strings.HasPrefix(lv, "../") || strings.HasPrefix(lv, "/") ||
		strings.HasPrefix(lv, "~/") || strings.HasPrefix(lv, ".\\") || strings.HasPrefix(lv, "..\\") ||
		strings.ContainsAny(lv, `/\`) {
		return true
	}
	for _, suffix := range []string{"requirements.txt", "setup.py", "setup.cfg", "pyproject.toml", ".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2"} {
		if strings.HasSuffix(lv, suffix) {
			return true
		}
	}
	return false
}

func isOfficialPypiIndex(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		// --index-url pypi.org/simple 这类无 scheme 写法
		host = strings.ToLower(strings.SplitN(raw, "/", 2)[0])
		if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i]
		}
	}
	switch host {
	case "pypi.org", "pypi.python.org", "files.pythonhosted.org":
		return true
	}
	return false
}

func pipArgsUntrusted(tokens []string) (string, bool) {
	pending := "" // "skip" = 跳过下一 token；"index" = 下一 token 必须是官方 PyPI
	for _, tok := range tokens {
		if pending != "" {
			if pending == "index" && !isOfficialPypiIndex(tok) {
				return tok, true
			}
			pending = ""
			continue
		}
		key := pipOptionKey(tok)
		inline, hasInline := pipInlineValue(tok)
		// 可编辑安装 / 依赖与约束文件始终是目标来源面。
		switch key {
		case "-e", "--editable", "-r", "--requirement", "-c", "--constraint":
			return tok, true
		}
		if pipSafeValueOptions[key] {
			if !hasInline {
				pending = "skip"
			}
			continue
		}
		if key == "-i" || key == "--index-url" || key == "--extra-index-url" {
			if hasInline {
				if !isOfficialPypiIndex(inline) {
					return tok, true
				}
				continue
			}
			pending = "index"
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if hasInline && isUntrustedPipValue(inline) {
				return tok, true
			}
			continue
		}
		if isUntrustedPipValue(tok) {
			return tok, true
		}
	}
	return "", false
}
