package agent

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// "匿名 SQL 注入 - /qpi/rest/userInfo/repairUserList?userName" 这类把完整路径/参数
	// 拼进标题的写法：保留接口末段 + 漏洞类型，其余细节归 summary/reproduction。
	findingSlugRe = regexp.MustCompile(`^(.*?)\s+[-—–]\s+(?:[A-Za-z]+\s+)?(https?://\S+|/\S+)(.*)$`)
	// 末尾的解释性括号，如「（拼接进原生 SQL LIKE 谓词，单引号+注释可读出全量员工姓名/手机号）」。
	findingTrailParenRe = regexp.MustCompile(`\s*[（(]([^（）()]*)[）)]\s*$`)
	findingNoisePrefix  = regexp.MustCompile(`^(?:匿名|未授权|无凭据|未认证|未鉴权)\s*`)
)

// normalizeFindingName 把模型生成的漏洞标题收敛成简洁格式，避免把 URL、参数、
// 利用方式和数据影响整段塞进标题。保守处理：简单标题（如 "XSS"、"SQL 注入"）
// 原样保留；只折叠明确的长路径式标题与末尾解释性括号。
func normalizeFindingName(name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(name, "`", ""))
	if name == "" {
		return ""
	}

	// 先剥掉末尾的解释性括号：短括号（如 CVE 编号）保留，长句/带标点的说明丢掉。
	for {
		m := findingTrailParenRe.FindStringSubmatch(name)
		if m == nil {
			break
		}
		inside := strings.TrimSpace(m[1])
		if inside != "" && utf8.RuneCountInString(inside) <= 16 && !strings.ContainsAny(inside, "，,；;。") {
			break
		}
		name = strings.TrimSpace(name[:len(name)-len(m[0])])
	}
	if name == "" {
		return ""
	}

	// "匿名 SQL 注入 - /a/b/repairUserList?userName" → "repairUserList 接口 SQL 注入"
	if m := findingSlugRe.FindStringSubmatch(name); m != nil {
		vuln := strings.TrimSpace(m[1])
		vuln = strings.TrimSpace(findingNoisePrefix.ReplaceAllString(vuln, ""))
		path := m[2]
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		path = strings.TrimRight(path, "/")
		if vuln != "" && path != "" {
			if i := strings.LastIndex(path, "/"); i >= 0 {
				path = path[i+1:]
			}
			if path != "" && !strings.Contains(vuln, path) {
				return path + " 接口 " + vuln
			}
		}
	}

	// 去掉多余空白（保留正常空格）。
	return strings.Join(strings.Fields(name), " ")
}
