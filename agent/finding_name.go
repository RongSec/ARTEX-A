package agent

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// normalizeFindingName 把模型生成的漏洞标题收敛成简洁格式：接口/组件 + 漏洞类型，
// 去掉完整 URL、参数、利用方式和数据影响等解释。新上报的 finding 会立即应用；
// 历史数据可由服务端一次性迁移回填（见 server.findingNameNormalizeV1）。
func normalizeFindingName(name string) string {
	orig := strings.TrimSpace(strings.ReplaceAll(name, "`", ""))
	if orig == "" {
		return ""
	}
	cve := fnCVERe.FindString(orig)
	typ := detectFindingType(orig)
	if cve != "" {
		comp := cveComponent(orig)
		if comp != "" && !badFindingEndpoint(comp) {
			if typ != "" {
				return comp + " " + strings.ToUpper(cve) + " " + typ
			}
			return comp + " " + strings.ToUpper(cve)
		}
	}

	var ep string
	if typ == "CORS 配置缺陷" {
		ep = leadingFindingToken(removeFindingParens(orig))
		if ep == "" {
			ep = findFindingEndpoint(orig)
		}
	} else {
		ep = findFindingEndpoint(orig)
	}
	if typ != "" {
		if ep != "" {
			return ep + " 接口 " + typ
		}
		switch typ {
		case "验证码复用":
			return "登录验证码可复用"
		case "验证码绕过":
			return "登录验证码可绕过"
		case "验证码缺陷":
			return "登录验证码缺陷"
		case "短信/语音验证码滥用":
			return "短信/语音验证码滥用"
		case "账号枚举":
			return "账号枚举"
		case "弱口令":
			return "弱口令/口令爆破"
		}
	}

	s := stripFindingParens(orig)
	s = fnSplitRe.Split(s, 2)[0]
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if r := []rune(s); len(r) > 28 {
		s = strings.TrimSpace(string(r[:28])) + "…"
	}
	return s
}

var (
	findingTrailParenRe = regexp.MustCompile(`\s*[（(]([^（）()]*)[）)]\s*$`)
	fnParenRe           = regexp.MustCompile(`（[^（）]*）|\([^()]*\)`)
	fnParenInnerRe      = regexp.MustCompile(`（([^（）]*?)）|\(([^()]*?)\)`)
	fnCVERe             = regexp.MustCompile(`CVE-\d{4}-\d+`)
	fnSplitRe           = regexp.MustCompile(`[：:，,；;。]|——|\s+-\s+`)
	fnLeadingPathRe     = regexp.MustCompile(`^/[A-Za-z0-9_\-./*]+(?:\?[A-Za-z0-9_=&%.\-]+)?`)
	fnPathInTextRe      = regexp.MustCompile(`(?:^|[\s，,、；;：:])(/[A-Za-z0-9_./*-]+)`)
	fnExtRe             = regexp.MustCompile(`(?i)[A-Za-z_][A-Za-z0-9_]*\.(?:jsp|do|action|php|aspx|json|html|htm|xml|wsdl)`)
	fnSlashTokenRe      = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.-]*(?:/[A-Za-z_][A-Za-z0-9_.-]+)+`)
	fnCamelRe           = regexp.MustCompile(`\b[A-Za-z][a-z]+(?:[A-Z][A-Za-z0-9]*)+\b`)
	fnAsciiTokenRe      = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_.-]+`)
	fnSpaceRe           = regexp.MustCompile(`\s+`)
)

type findingTypeRule struct {
	label string
	pats  []*regexp.Regexp
}

func fnTok(p string) string {
	return `(?:^|[^A-Za-z0-9])` + p + `(?:[^A-Za-z0-9]|$)`
}

func fnCompile(pats ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(pats))
	for _, p := range pats {
		out = append(out, regexp.MustCompile(`(?i)`+p))
	}
	return out
}

var findingTypeRules = []findingTypeRule{
	{"SQL 注入", fnCompile(`SQL\s*注入`, fnTok(`SQLi`))},
	{"HQL 注入", fnCompile(`HQL\s*注入`)},
	{"NoSQL 注入", fnCompile(`NoSQL.*注入`)},
	{"SSRF", fnCompile(fnTok(`SSRF`), `服务端请求伪造`)},
	{"反射型 XSS", fnCompile(`反射型\s*XSS`)},
	{"存储型 XSS", fnCompile(`存储型\s*XSS`)},
	{"XSS", fnCompile(fnTok(`XSS`), `跨站脚本`)},
	{"任意文件上传", fnCompile(`任意文件上传`, `任意类型文件上传`, `文件上传接口`)},
	{"任意文件读取", fnCompile(`任意文件下载`, `任意文件读取`, `任意文件预览`, `任意存储文件`, `读取任意.*文件`)},
	{"路径穿越", fnCompile(`路径穿越`, `目录穿越`, `任意路径读取`)},
	{"命令注入", fnCompile(`命令注入`, `命令执行`)},
	{"RCE", fnCompile(fnTok(`RCE`), `远程代码执行`, `任意\s*JavaScript\s*执行`, `任意JS执行`, `任意 JS 执行`, `代码执行`)},
	{"JWT 伪造", fnCompile(`JWT\s*伪造`, `伪造\s*JWT`, `appToken`, `app token`, `APP-token`)},
	{"硬编码凭据", fnCompile(`硬编码.*(?:凭据|密码|账号)`)},
	{"硬编码密钥", fnCompile(`硬编码\s*(?:JWT\s*)?密钥`, `硬编码\s*JWT`, `固定签名密钥`, `硬编码\s*AES`, `硬编码.*(?:密钥|Secret|Key)`)},
	{"短信/语音验证码滥用", fnCompile(`短信/语音验证码下发`, `短信.*轰炸`, `短信.*滥用`, `短信.*触发`, `验证码下发.*触发`)},
	{"验证码复用", fnCompile(`验证码.*复用`, `重复使用`)},
	{"验证码绕过", fnCompile(`验证码.*绕过`, `绕过.*验证码`, `跳过.*验证码`, `省略.*verifyCode`)},
	{"IDOR", fnCompile(fnTok(`IDOR`), fnTok(`BOLA`), `越权`)},
	{"CORS 配置缺陷", fnCompile(fnTok(`CORS`))},
	{"开放重定向", fnCompile(`开放重定向`)},
	{"主机头注入", fnCompile(`主机头注入`, `Host\s*头`)},
	{"CSRF", fnCompile(fnTok(`CSRF`))},
	{"DoS", fnCompile(fnTok(`DoS`), `拒绝服务`)},
	{"弱口令", fnCompile(`弱口令`, `默认口令`, `口令爆破`, `密码爆破`, `凭据填充`, `撞库`, `密码喷洒`)},
	{"账号枚举", fnCompile(`账号枚举`, `用户枚举`, `用户名枚举`, `存在性枚举`)},
	{"未授权访问", fnCompile(`未授权`, `未鉴权`, `无鉴权`, `无凭据`, `未认证`, `匿名`, `鉴权绕过`, `认证绕过`, `鉴权遗漏`, `绕过.*鉴权`, `绕过.*认证`, `弱静态\s*token`, `弱令牌`, `弱静态令牌`, `弱\s*token`, `token\s*鉴权遗漏`, `白名单漏配`, `签名.*绕过`, `校验.*绕过`)},
	{"验证码缺陷", fnCompile(`验证码`)},
	{"信息泄露", fnCompile(`泄露`, `泄漏`, `信息暴露`, `敏感信息`)},
}

var genericFindingSegs = map[string]bool{
	"rest": true, "api": true, "public": true, "v1": true, "v2": true, "v3": true, "*": true,
}

var badFindingEndpoints = map[string]bool{
	"IDOR": true, "BOLA": true, "XSS": true, "SQL": true, "HQL": true, "SSRF": true, "RCE": true,
	"JWT": true, "API": true, "REST": true, "HTTP": true, "HTTPS": true, "GET": true, "POST": true,
	"PUT": true, "DELETE": true, "TOKEN": true, "CVE": true, "CORS": true, "CSRF": true, "WAF": true,
	"PII": true, "PDF": true, "APP": true,
}

var findingFrameworkWords = map[string]bool{
	"Hibernate": true, "Spring": true, "Struts2": true, "Tomcat": true, "Jersey": true,
	"Jackson": true, "MyBatis": true, "Fastjson": true, "Log4j": true, "HttpServlet": true, "Servlet": true,
}

func detectFindingType(text string) string {
	for _, rule := range findingTypeRules {
		for _, p := range rule.pats {
			if p.MatchString(text) {
				return rule.label
			}
		}
	}
	return ""
}

func stripFindingParens(s string) string {
	for {
		m := findingTrailParenRe.FindStringSubmatch(s)
		if m == nil {
			break
		}
		inside := strings.TrimSpace(m[1])
		if inside != "" && utf8.RuneCountInString(inside) <= 16 && !strings.ContainsAny(inside, "，,；;。") {
			break
		}
		s = strings.TrimSpace(s[:len(s)-len(m[0])])
	}
	return s
}

func removeFindingParens(s string) string {
	return fnParenRe.ReplaceAllString(s, " ")
}

func badFindingEndpoint(ep string) bool {
	return ep == "" || badFindingEndpoints[strings.ToUpper(ep)] || genericFindingSegs[ep]
}

func endpointFromPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimRight(p, "/")
	segs := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return ""
	}
	for len(segs) > 0 && strings.Trim(segs[len(segs)-1], "*") == "" {
		segs = segs[:len(segs)-1]
	}
	if len(segs) == 0 {
		return ""
	}
	last := segs[len(segs)-1]
	if genericFindingSegs[last] && len(segs) >= 2 {
		idx := len(segs) - 1
		for idx > 0 && genericFindingSegs[segs[idx]] {
			idx--
		}
		start := idx - 1
		if start < 0 {
			start = 0
		}
		return strings.Join(segs[start:idx+1], "/")
	}
	if len(segs) == 1 {
		if genericFindingSegs[segs[0]] {
			return ""
		}
		return segs[0]
	}
	return last
}

func rawLeadingToken(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "`"))
	i := 0
	for i < len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			i++
			continue
		}
		break
	}
	if i < 3 {
		return ""
	}
	if i < len(s) {
		r, _ := utf8.DecodeRuneInString(s[i:])
		if r != ' ' && r != '\t' && !(r >= 0x4e00 && r <= 0x9fff) {
			return ""
		}
	}
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return ""
	}
	return strings.Trim(s[:i], ".,;:")
}

func leadingFindingToken(s string) string {
	t := rawLeadingToken(s)
	if t == "" || badFindingEndpoint(t) {
		return ""
	}
	return t
}

func findFindingEndpoint(original string) string {
	s := strings.TrimSpace(strings.Trim(original, "`"))
	if m := fnLeadingPathRe.FindString(s); m != "" {
		if ep := endpointFromPath(m); !badFindingEndpoint(ep) {
			return ep
		}
	}
	// 括号内的路径，如 Casdoor ... (/api/get-application)。
	for _, pm := range fnParenInnerRe.FindAllStringSubmatch(s, -1) {
		inside := pm[1]
		if inside == "" {
			inside = pm[2]
		}
		if mm := fnPathInTextRe.FindStringSubmatch(inside); len(mm) > 1 {
			if ep := endpointFromPath(mm[1]); !badFindingEndpoint(ep) {
				return ep
			}
		}
	}
	clean := removeFindingParens(s)
	for _, mm := range fnPathInTextRe.FindAllStringSubmatch(clean, -1) {
		if len(mm) > 1 {
			if ep := endpointFromPath(mm[1]); !badFindingEndpoint(ep) {
				return ep
			}
		}
	}
	if m := fnExtRe.FindString(clean); m != "" {
		return m
	}
	for _, tok := range fnSlashTokenRe.FindAllString(clean, -1) {
		if strings.HasPrefix(tok, "http:") || strings.HasPrefix(tok, "https:") {
			continue
		}
		tail := tok
		if i := strings.LastIndex(tail, "/"); i >= 0 {
			tail = tail[i+1:]
		}
		tail = strings.Trim(tail, ".,;:")
		if !badFindingEndpoint(tail) && !genericFindingSegs[tail] && !findingFrameworkWords[tail] {
			return tail
		}
	}
	for _, tok := range fnCamelRe.FindAllString(clean, -1) {
		if !badFindingEndpoint(tok) && len(tok) >= 6 && !findingFrameworkWords[tok] {
			return tok
		}
	}
	if tok := leadingFindingToken(clean); tok != "" {
		return tok
	}
	// 括号内的接口标识符，如（GetYigoInfo）。
	for _, pm := range fnParenInnerRe.FindAllStringSubmatch(s, -1) {
		inside := pm[1]
		if inside == "" {
			inside = pm[2]
		}
		for _, tok := range fnCamelRe.FindAllString(inside, -1) {
			if len(tok) >= 6 && !findingFrameworkWords[tok] && !badFindingEndpoint(tok) {
				return tok
			}
		}
	}
	return ""
}

func cveComponent(orig string) string {
	if t := rawLeadingToken(orig); t != "" {
		return t
	}
	for _, tok := range fnAsciiTokenRe.FindAllString(orig, -1) {
		if !badFindingEndpoints[strings.ToUpper(tok)] {
			return tok
		}
	}
	return ""
}

// CompactFindingName 是 normalizeFindingName 的导出包装，供服务端迁移回填历史标题。
func CompactFindingName(name string) string {
	return normalizeFindingName(name)
}

// findingNameAlreadyCompact 判断一个历史标题是否已经是「接口/组件 + 漏洞类型」的短格式，
// 迁移时据此做幂等，避免每次启动重复改写。
func findingNameAlreadyCompact(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return true
	}
	return n == normalizeFindingName(n)
}
