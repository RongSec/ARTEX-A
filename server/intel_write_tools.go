package server

// 两个「由 agent 主动调用」的登记工具：
//
//	record_credential  发现真实可用凭据时登记（取代从散文/流量里正则猜凭据）
//	set_system_name    确认目标真实系统名时登记（报告封面/文件名用；未知则任务ID）
//
// 两者都挂在 hostTools()，再经 tools 表的 per-agent 绑定过滤；工具调用本身
// 会进 activity/tool_use，可审计。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ---------- record_credential ----------

func (s *Server) toolRecordCredential() actool.CoreTool {
	return wrTool("record_credential",
		"发现【真实可用】的凭据时调用：账号口令、token、Cookie、hash、私钥。只登记你实际验证过或明确可用于登录/复用的凭据；不要把字段名（password/cmd/status）、HTTP 头名（X-Forwarded-Host）、nmap 输出（shown: 65532）当凭据。服务填 host 或 host:port，不要带 scheme/路径。明文只用于计算掩码，任务小结只显示前2后2。",
		objSchema(map[string]any{
			"kind":       map[string]any{"type": "string", "enum": []string{"password", "token", "cookie", "hash", "key"}, "description": "凭据类型"},
			"username":   strParam("账号；hash/key 可为空；没有账号就留空"),
			"service":    strParam("归属服务，host 或 host:port（如 10.0.0.5:8080、crm.example.com）"),
			"secret":     strParam("凭据明文/密文原文；只用于计算掩码，不落明文"),
			"where_used": strParam("可选：该凭据可用的接口路径，逗号或换行分隔"),
			"evidence":   strParam("可选：一句话证据（登录成功/返回 200/可复用位置）"),
		}, "kind", "service", "secret", "evidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind      string `json:"kind"`
				Username  string `json:"username"`
				Service   string `json:"service"`
				Secret    string `json:"secret"`
				WhereUsed string `json:"where_used"`
				Evidence  string `json:"evidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf(fmt.Sprintf("当前不在任务上下文中，无法登记凭据")), nil
			}
			t, err := s.m.pg.GetTask(ri.TaskID)
			if err != nil || t == nil {
				return actool.Errorf(fmt.Sprintf("任务 %d 不存在", ri.TaskID)), nil
			}
			if t.ProjectID == nil || *t.ProjectID <= 0 {
				return actool.Errorf(fmt.Sprintf("任务未挂项目，情报表无法写入（先挂项目再登记）")), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			svc, ok := intelValidService(a.Service)
			if !ok {
				return actool.Errorf(fmt.Sprintf("service 必须是 host 或 host:port（不要带 http:// 或路径）: %q", a.Service)), nil
			}
			user := strings.TrimSpace(a.Username)
			if user != "" {
				u, ok := intelValidUsername(user)
				if !ok {
					return actool.Errorf(fmt.Sprintf("username 不像账号（字段名/头名不算）: %q", user)), nil
				}
				user = u
			}
			evidence := strings.TrimSpace(a.Evidence)
			if len([]rune(evidence)) < 6 {
				return actool.Errorf(fmt.Sprintf("evidence 必填：写清怎么验证的（登录成功/返回 200/可复用位置），不接受猜测")), nil
			}
			secret := strings.TrimSpace(a.Secret)
			if secret == "" {
				return actool.Errorf(fmt.Sprintf("secret 不能为空")), nil
			}
			if len([]rune(secret)) > 4096 {
				return actool.Errorf(fmt.Sprintf("secret 过长（>4096 字符）")), nil
			}
			masked := maskIntelSecret(secret)
			if masked == "" {
				if kind != "key" {
					return actool.Errorf(fmt.Sprintf("secret 不像可用凭据（散文/头部碎片不登记）")), nil
				}
				masked = "****"
			}
			key, value := db.NormalizeCredential(kind, user, svc)
			if key == "" {
				return actool.Errorf(fmt.Sprintf("kind 必须是 password/token/cookie/hash/key")), nil
			}
			var where []string
			for _, p := range strings.FieldsFunc(a.WhereUsed, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
				if p = strings.TrimSpace(p); p != "" {
					where = append(where, p)
				}
				if len(where) >= 8 {
					break
				}
			}
			detail, _ := json.Marshal(map[string]any{
				"count": 1, "patterns": []string{"tool"}, "secret_masked": masked,
				"where_used": where, "evidence": evidence,
			})
			res, err := s.m.pg.UpsertTaskIntel(ctx, *t.ProjectID, int64(ri.TaskID), []db.TaskIntel{{
				Kind: db.IntelKindCredential, Key: key,
				MatchKey: db.IntelMatchKey(db.IntelKindCredential, key),
				Value:    value, Detail: detail, Source: "manual",
			}})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("写入凭据失败: %v", err)), nil
			}
			return actool.Text(fmt.Sprintf("credential recorded: %s（%s，掩码 %s；新增 %d / 更新 %d）",
				key, value, masked, res.Inserted, res.Updated)), nil
		})
}

// ---------- set_system_name ----------

func (s *Server) toolSetSystemName() actool.CoreTool {
	return wrTool("set_system_name",
		"当你在测试中【确认】了目标的真实系统名称（登录页标题、产品名、版权页、首页大标题）时调用，登记后报告封面/文件名使用它。禁止用域名、IP、端口、任务描述、页面 URL 当系统名；不确定就不要调用，报告会自动回退「任务ID」。同一任务重复调用以最后一次为准。",
		objSchema(map[string]any{
			"name":     strParam("系统名称，如「经销商门户」「XX考试系统」，2-40 字"),
			"evidence": strParam("可选：在哪里确认的（页面标题/版权/登录框文案）"),
		}, "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf(fmt.Sprintf("当前不在任务上下文中")), nil
			}
			name := strings.TrimSpace(a.Name)
			if len([]rune(name)) < 2 {
				return actool.Errorf(fmt.Sprintf("系统名至少 2 个字")), nil
			}
			if !isUsableSystemName(name) {
				return actool.Errorf(fmt.Sprintf("不像系统名（域名/IP/默认任务描述/过长文本都不行）: %q", name)), nil
			}
			lower := strings.ToLower(name)
			if lower == "unknown" || name == "未知" || name == "未知系统" || name == "目标系统" {
				return actool.Errorf(fmt.Sprintf("不确定就不要登记；报告会用任务 ID")), nil
			}
			if _, err := s.m.pg.SetTaskSystemName(ri.TaskID, name); err != nil {
				return actool.Errorf(fmt.Sprintf("写入失败: %v", err)), nil
			}
			return actool.Text(fmt.Sprintf("system name recorded: %s (task#%d)", name, ri.TaskID)), nil
		})
}

func (s *Server) seedIntelWriteTools() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	seed := func(t actool.CoreTool, agents []string) {
		schema, _ := json.Marshal(t.InputSchema())
		list, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, list); err != nil {
			log.Printf("[tools] seed %s 失败: %v", t.Name(), err)
		}
	}
	seed(s.toolRecordCredential(), []string{"worker", "mainagent", "pentest", "auto"})
	seed(s.toolSetSystemName(), []string{"worker", "planner", "mainagent", "pentest", "auto"})
	// 消费阅读者 hint：规划者读完就标掉，别让它每轮重复进上下文。
	seed(s.toolCompleteHint(), []string{"planner", "worker", "mainagent"})
}
