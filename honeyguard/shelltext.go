package honeyguard

import (
	"regexp"
	"strings"
)

// commandForScan 去掉「不会进入 shell 执行」的纯文本片段，避免把记录证据的
// heredoc / echo 文本误判为可执行命令（例如 cat > evidence.txt <<'EOF' 里记录
// 被拦截的 pip 命令）。真正的脚本执行形态（bash <<EOF、cat <<EOF | sh）不剥离。
func commandForScan(cmd string) string {
	if strings.TrimSpace(cmd) == "" {
		return cmd
	}
	return stripInertEchoPrintf(stripInertHeredocs(cmd))
}

var heredocDelimRE = regexp.MustCompile(`^[ \t]*-?[ \t]*['"]?([A-Za-z0-9_]+)['"]?`)

// stripInertHeredocs 移除 `cat/tee ... > file <<EOF ... EOF` 的正文；
// 管道接 shell/解释器、解释器直接读 heredoc（bash <<EOF / python <<EOF）
// 以及未找到结束符的情况一律保留原文继续扫描。
func stripInertHeredocs(cmd string) string {
	lines := strings.Split(cmd, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		idx := heredocOpIndex(line)
		if idx < 0 {
			out = append(out, line)
			continue
		}
		after := line[idx+2:]
		m := heredocDelimRE.FindStringSubmatch(after)
		if m == nil {
			out = append(out, line)
			continue
		}
		delim := m[1]
		header := line[:idx]
		segment := commandSegmentBefore(header)
		rest := after[len(m[0]):]
		if !inertHeredocConsumer(segment, rest) {
			out = append(out, line)
			continue
		}
		// 找结束行；找不到就不剥离，交回原扫描（保守）。
		end := -1
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == delim {
				end = j
				break
			}
		}
		if end < 0 {
			out = append(out, line)
			continue
		}
		// 仅保留 header 行（写文件命令本身），正文与结束行不进入规则扫描。
		out = append(out, line, "")
		i = end
	}
	return strings.Join(out, "\n")
}

func heredocOpIndex(line string) int {
	for i := 0; i+1 < len(line); i++ {
		if line[i] == '<' && line[i+1] == '<' {
			if i+2 < len(line) && line[i+2] == '<' {
				i += 2 // <<< here-string 不是 heredoc
				continue
			}
			return i
		}
	}
	return -1
}

func commandSegmentBefore(header string) string {
	// 求最后一个引号外命令分隔符（; && || |）之后的部分。
	var quote byte
	last := -1
	for i := 0; i < len(header); i++ {
		ch := header[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == ';' || ch == '|' || ch == '&' {
			last = i
		}
	}
	if last >= 0 {
		return strings.TrimSpace(header[last+1:])
	}
	return strings.TrimSpace(header)
}

func firstWord(segment string) string {
	fields := strings.Fields(segment)
	if len(fields) == 0 {
		return ""
	}
	word := fields[0]
	// 跳过环境变量前缀（FOO=bar cat ...）与常见命令前缀。
	for strings.Contains(word, "=") && !strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "/") {
		fields = fields[1:]
		if len(fields) == 0 {
			return ""
		}
		word = fields[0]
	}
	for _, p := range []string{"sudo", "command", "env", "timeout", "nohup", "nice"} {
		if word == p {
			fields = fields[1:]
			if p == "timeout" && len(fields) > 0 {
				fields = fields[1:]
			}
			if len(fields) == 0 {
				return ""
			}
			word = fields[0]
		}
	}
	return word
}

// inertHeredocConsumer 判断 heredoc 是否只是写入/展示文本而非交给解释器执行。
func inertHeredocConsumer(segment, rest string) bool {
	if strings.Contains(rest, "|") || strings.Contains(rest, "`") || strings.Contains(rest, "$(") {
		return false
	}
	if strings.Contains(segment, "|") {
		return false
	}
	switch firstWord(segment) {
	case "cat", "tee":
		return true
	}
	return false
}

// stripInertEchoPrintf 将纯 `echo ...` / `printf ...`（无管道、无命令替换）的
// 参数替换为空，避免记录命令文本被当成执行。如 `echo "pip install -r x" > e.txt`。
func stripInertEchoPrintf(cmd string) string {
	var b strings.Builder
	i := 0
	for i < len(cmd) {
		start := i
		var quote byte
		for i < len(cmd) {
			ch := cmd[i]
			if quote != 0 {
				if ch == '\\' && quote == '"' && i+1 < len(cmd) {
					i += 2
					continue
				}
				if ch == quote {
					quote = 0
				}
				i++
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				i++
				continue
			}
			if ch == ';' || ch == '\n' {
				break
			}
			if ch == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
				break
			}
			i++
		}
		seg := cmd[start:i]
		b.WriteString(maskEchoSegment(seg))
		if i < len(cmd) {
			if cmd[i] == '&' {
				b.WriteString("&&")
				i += 2
			} else {
				b.WriteByte(cmd[i])
				i++
			}
		}
	}
	return b.String()
}

func maskEchoSegment(seg string) string {
	trimmed := strings.TrimSpace(seg)
	word := strings.Fields(trimmed)
	if len(word) == 0 {
		return seg
	}
	if word[0] != "echo" && word[0] != "printf" {
		return seg
	}
	// echo/printf 的参数只是文本；但管道（echo ... | bash）会把文本交给
	// 解释器执行，顶部存在管道时保留原样继续扫描。
	if hasTopLevelPipe(seg) {
		return seg
	}
	lead := seg[:len(seg)-len(strings.TrimLeft(seg, " \t"))]
	argStart := len(lead) + len(word[0])
	if argStart > len(seg) {
		argStart = len(seg)
	}
	// 双引号/未加引号参数里的 $(...) 与反引号仍然会被 shell 执行，必须保留
	// 其内部命令继续扫描；字面文本里的危险命令不再进入规则匹配。
	// 例如 echo "cwd=$(pwd): pip install -r requirements.txt" 只保留 $(pwd)。
	return lead + word[0] + " <text>" + echoSubstitutions(seg[argStart:])
}

// hasTopLevelPipe 判断是否含有引号外、非 || 的单管道符号。
func hasTopLevelPipe(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '|' {
			if i+1 < len(s) && s[i+1] == '|' {
				i++
				continue
			}
			if i > 0 && s[i-1] == '|' {
				continue
			}
			return true
		}
	}
	return false
}

// echoSubstitutions 抽取 echo/printf 参数中会被 shell 执行的部分（$() 与
// 反引号），返回形如 " $(pwd)" 或 " `id`" 的片段；单引号内的内容不执行。
func echoSubstitutions(args string) string {
	var out strings.Builder
	var quote byte
	for i := 0; i < len(args); i++ {
		ch := args[i]
		if quote == '\'' {
			if ch == '\'' {
				quote = 0
			}
			continue
		}
		if ch == '\\' && i+1 < len(args) {
			i++
			continue
		}
		if ch == '\'' && quote == 0 {
			quote = '\''
			continue
		}
		if ch == '"' {
			if quote == '"' {
				quote = 0
			} else {
				quote = '"'
			}
			continue
		}
		if ch == '$' && i+1 < len(args) && args[i+1] == '(' {
			inner, end := readBalancedParen(args, i+2)
			if end > i {
				out.WriteString(" ")
				out.WriteString(inner)
				out.WriteString(" ")
				i = end
			}
			continue
		}
		if ch == '`' {
			end := i + 1
			for end < len(args) && args[end] != '`' {
				if args[end] == '\\' && end+1 < len(args) {
					end++
				}
				end++
			}
			if end < len(args) {
				out.WriteString(" ")
				out.WriteString(args[i+1 : end])
				out.WriteString(" ")
				i = end
			}
		}
	}
	return out.String()
}

func readBalancedParen(s string, start int) (string, int) {
	depth := 1
	var quote byte
	for i := start; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[start:i], i
			}
		}
	}
	return "", -1
}