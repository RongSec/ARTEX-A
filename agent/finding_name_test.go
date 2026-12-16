package agent

import "testing"

func TestNormalizeFindingName(t *testing.T) {
	cases := map[string]string{
		"匿名 SQL 注入 - /qpi/rest/userInfo/repairUserList?userName（拼接进原生 SQL LIKE 谓词，单引号+注释可读出全量员工姓名/手机号）": "repairUserList 接口 SQL 注入",
		"SQL 注入 - /api/user/list?id=1":                                   "list 接口 SQL 注入",
		"PDF 预览组件 pdf.jsp user 参数反射型 XSS":                                "pdf.jsp 接口 反射型 XSS",
		"SQL 注入（CVE-2024-1234）":                                              "SQL 注入（CVE-2024-1234）",
		"PDF.js 2.12.313 CVE-2024-4367 任意 JavaScript 执行（/pdfjs-pc/web/viewer.html 第二套 PDF.js）": "PDF.js CVE-2024-4367 RCE",
		"Tomcat 默认错误页未授权泄露完整异常堆栈（Struts2/Spring/Hibernate 内部类与过滤链）":                   "Tomcat 接口 未授权访问",
		"Yigo InvokeUnsafeService 未授权调用扩展服务（鉴权不一致）":                                           "InvokeUnsafeService 接口 未授权访问",
		"filemanager/previewFile 未授权按 fileId 读取任意已存文件（IDOR/BOLA，跨应用文件存储）":                 "previewFile 接口 任意文件读取",
		"Spring 后端 CORS 配置缺陷：反射任意 Origin 且允许携带凭据（/datacenter、/filemanager、/message）":     "Spring 接口 CORS 配置缺陷",
		"未授权获取远光 Yigo 版本与构建号（GetYigoInfo）":                                                "GetYigoInfo 接口 未授权访问",
		"visitor APP /app/** 硬编码JWT密钥(KEY=tsingyun)致未授权访问访客记录与员工PII": "visitor 接口 硬编码密钥",
		"网关 /public/ 子串整体放行致 /warning/public/* OT/ICS 台账与企业法人身份证等主数据未授权泄露（含逐 id IDOR）": "warning 接口 IDOR",
		"  简单标题  ": "简单标题",
	}
	for in, want := range cases {
		if got := normalizeFindingName(in); got != want {
			t.Fatalf("normalizeFindingName(%q) = %q, want %q", in, got, want)
		}
	}
}