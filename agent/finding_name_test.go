package agent

import "testing"

func TestNormalizeFindingName(t *testing.T) {
	cases := map[string]string{
		"匿名 SQL 注入 - /qpi/rest/userInfo/repairUserList?userName（拼接进原生 SQL LIKE 谓词，单引号+注释可读出全量员工姓名/手机号）": "repairUserList 接口 SQL 注入",
		"SQL 注入 - /api/user/list?id=1":    "list 接口 SQL 注入",
		"PDF 预览组件 pdf.jsp user 参数反射型 XSS": "PDF 预览组件 pdf.jsp user 参数反射型 XSS",
		"SQL 注入（CVE-2024-1234）":           "SQL 注入（CVE-2024-1234）",
		"  简单标题  ":                        "简单标题",
	}
	for in, want := range cases {
		if got := normalizeFindingName(in); got != want {
			t.Fatalf("normalizeFindingName(%q) = %q, want %q", in, got, want)
		}
	}
}
