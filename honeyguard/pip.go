package honeyguard

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// pipInstallHeadRE 找到一条 shell 命令里的 pip install 起点；后续参数由
// pipArgsUntrusted 按“选项/选项值/位置参数”解析，而不是在整段命令上撒网匹配
// 路径字符——后者会把 `pip install -t ./pylibs ddddocr` 的目标目录
// `./pylibs` 误当成安装来源。
var pipInstallHeadRE = regexp.MustCompile(`(?i)\b(?:pip3?|python3?\s+-m\s+pip)\s+(?:install|i)\b`)

// matchPipInstallUntrusted 是无 cwd 上下文的兼容入口：无法读取 requirements
// 文件时对 -r/-c 保持失败关闭（按不可信来源拦截），与 Scan 的行为一致。
func matchPipInstallUntrusted(cmd, cwd string) string {
	locs := pipInstallHeadRE.FindAllStringIndex(cmd, -1)
	for _, loc := range locs {
		seg := cmd[loc[1]:]
		if i := pipSegmentEnd(seg); i >= 0 {
			seg = seg[:i]
		}
		tokens := splitShellTokens(seg)
		pipCwd := pipEffectiveCwd(cmd[:loc[0]], cwd)
		if bad, ok := pipArgsUntrusted(tokens, pipCwd); ok {
			return strings.TrimSpace(cmd[loc[0]:loc[1]] + " " + bad)
		}
	}
	return ""
}

// pipEffectiveCwd 根据 pip 之前同一命令行里的 cd 片段计算有效工作目录。
// 例：`cd /tmp/repo && timeout 60 pip3 install -r requirements.txt` →
// 返回 /tmp/repo；无 cd 时沿用 baseCwd（agent Bash 的运行目录）。
var cdPrefixRE = regexp.MustCompile(`(?i)(?:^|[;&|({]\s*)cd\s+(?:"([^"]+)"|'([^']+)'|([^\s;&|)]+))`)

func pipEffectiveCwd(prefix, baseCwd string) string {
	cwd := strings.TrimSpace(baseCwd)
	matches := cdPrefixRE.FindAllStringSubmatch(prefix, -1)
	for _, m := range matches {
		dir := strings.TrimSpace(m[1])
		if dir == "" {
			dir = strings.TrimSpace(m[2])
		}
		if dir == "" {
			dir = strings.TrimSpace(m[3])
		}
		if dir == "" || dir == "-" || strings.HasPrefix(dir, "~") || strings.HasPrefix(dir, "$") {
			cwd = ""
			continue
		}
		if filepath.IsAbs(dir) {
			cwd = filepath.Clean(dir)
		} else if cwd != "" && filepath.IsAbs(cwd) {
			cwd = filepath.Join(cwd, dir)
		} else {
			cwd = ""
		}
	}
	return cwd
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

func pipArgsUntrusted(tokens []string, cwd string) (string, bool) {
	pending := "" // "skip" = 跳过下一 token；"index" = 下一 token 必须是官方 PyPI
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if pending != "" {
			if pending == "index" && !isOfficialPypiIndex(tok) {
				return tok, true
			}
			pending = ""
			continue
		}
		key := pipOptionKey(tok)
		inline, hasInline := pipInlineValue(tok)
		switch key {
		case "-e", "--editable":
			return tok, true
		case "-r", "--requirement", "-c", "--constraint":
			// requirements/constraints 文件：读取其内容判定来源。普通 PyPI
			// 包清单（如 flask==3.1.3）放行；含 git+/http/本地路径/-e 等仍拦截；
			// 无法读取（无上下文、缺文件、超限）时失败关闭。
			ref := inline
			if !hasInline {
				if i+1 >= len(tokens) {
					return tok, true
				}
				i++
				ref = tokens[i]
			}
			if bad, unsafe := requirementsFileUnsafe(cwd, ref, 0); unsafe {
				return tok + " " + bad, true
			}
			continue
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

const maxRequirementsBytes = 1 << 20

// requirementsFileUnsafe 递归检查 requirements/constraints 文件内容。
// 返回触发拦截的行/路径与 true；仅当文件可读且所有条目都是普通 PyPI 包及
// 安全选项（--hash 等）时返回 false。
func requirementsFileUnsafe(cwd, ref string, depth int) (string, bool) {
	ref = strings.TrimSpace(ref)
	if depth > 4 || ref == "" {
		return ref, true
	}
	if strings.TrimSpace(cwd) == "" || !filepath.IsAbs(cwd) {
		return ref, true
	}
	p := ref
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	p = filepath.Clean(p)
	st, err := os.Stat(p)
	if err != nil || st.IsDir() || st.Size() > maxRequirementsBytes {
		return ref, true
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ref, true
	}
	return requirementsContentUnsafe(filepath.Dir(p), string(b), depth)
}

func requirementsContentUnsafe(dir, content string, depth int) (string, bool) {
	// 合并反斜杠续行。
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var joined []string
	var cur strings.Builder
	for _, ln := range lines {
		t := strings.TrimRight(ln, " \t")
		if strings.HasSuffix(t, "\\") {
			cur.WriteString(strings.TrimSuffix(t, "\\"))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(ln)
		joined = append(joined, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		joined = append(joined, cur.String())
	}
	for _, raw := range joined {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitShellTokens(line)
		if len(fields) == 0 {
			continue
		}
		first := fields[0]
		key := pipOptionKey(first)
		inline, hasInline := pipInlineValue(first)
		switch key {
		case "-e", "--editable":
			return line, true
		case "-r", "--requirement", "-c", "--constraint":
			sub := inline
			if !hasInline {
				if len(fields) < 2 {
					return line, true
				}
				sub = fields[1]
			}
			if bad, unsafe := requirementsFileUnsafe(dir, sub, depth+1); unsafe {
				return bad, true
			}
			continue
		case "-i", "--index-url", "--extra-index-url":
			val := inline
			if !hasInline {
				if len(fields) < 2 {
					return line, true
				}
				val = fields[1]
			}
			if !isOfficialPypiIndex(val) {
				return line, true
			}
			continue
		case "-f", "--find-links", "--trusted-host":
			return line, true
		}
		if strings.HasPrefix(first, "-") {
			switch key {
			case "--hash", "--no-binary", "--only-binary", "--prefer-binary":
				if !hasInline && len(fields) > 1 && !strings.HasPrefix(fields[1], "-") {
					continue // 值在下一 token，整行没有安装来源
				}
				continue
			case "--require-hashes", "--pre", "--no-deps", "--no-index":
				continue
			}
			// 其余未知选项（例如 --extra-index-url 以外的来源类参数）保守拦截。
			if strings.HasPrefix(first, "--index-url=") || strings.HasPrefix(first, "--extra-index-url=") {
				if !isOfficialPypiIndex(inline) {
					return line, true
				}
				continue
			}
			return line, true
		}
		if requirementFieldsUnsafe(fields) {
			return line, true
		}
	}
	return "", false
}

func requirementFieldsUnsafe(fields []string) bool {
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if strings.HasPrefix(f, "#") {
			break
		}
		if strings.HasPrefix(f, "--hash") {
			if !strings.Contains(f, "=") {
				i++ // 跳过 hash 值
			}
			continue
		}
		lf := strings.ToLower(f)
		for _, p := range []string{"git+", "hg+", "svn+", "bzr+", "http://", "https://", "file://", "ssh://", "ftp://", "git@"} {
			if strings.Contains(lf, p) {
				return true
			}
		}
		if strings.ContainsAny(lf, `/\`) || strings.HasPrefix(lf, ".") || strings.HasPrefix(lf, "~") {
			return true
		}
		for _, suffix := range []string{".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2"} {
			if strings.HasSuffix(lf, suffix) {
				return true
			}
		}
	}
	return false
}