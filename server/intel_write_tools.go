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

// ---------- record_interface ----------

// toolRecordInterface 让 Worker/Planner 在完成意图时把确认过的业务接口按主机
// 拆行写入 task_interfaces（供阅读者轻量特征索引做机械比对）。支持单条与批量
// interfaces 数组；校验失败逐条回传原因，不静默丢弃。
func (s *Server) toolRecordInterface() actool.CoreTool {
	ifaceSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"host":    strParam("主机或 host:port（不带 scheme/路径；不接受 localhost/example.com 等占位主机）"),
			"method":  map[string]any{"type": "string", "description": "GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS"},
			"path":    strParam("接口路径，以 / 开头（可带 query；不要写静态资源/探测变体）"),
			"url":     strParam("可选：完整 URL"),
			"purpose": strParam("必填：4-40 字自然中文业务用途，如“查询订单列表”“提交报销申请”"),
			"params":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "参数名列表（简版；有完整参数说明时会被自动合并出名称）"},
			"param_details": map[string]any{
				"type": "array",
				"items": objSchema(map[string]any{
					"name":        strParam("参数名"),
					"in":          strParam("参数位置：path/query/body/header/cookie/form"),
					"type":        strParam("类型：string/integer/boolean/array/object 等"),
					"required":    map[string]any{"type": "boolean", "description": "是否必填"},
					"description": strParam("参数业务含义（一句话）"),
					"example":     strParam("示例值"),
				}, "name"),
				"description": "参数完整说明（推荐）：从 OpenAPI/Swagger 的 parameters/requestBody 整理，不要只写参数名",
			},
			"request_example":  strParam("完整调用示例（curl 或 HTTP 请求模板：方法/URL/必填头/请求体示例；敏感值写占位符，≤600 字）"),
			"response_example": strParam("响应示例/关键返回字段（状态码 + 精简 JSON 或字段列表，≤500 字）"),
			"auth_detail":      strParam("鉴权方式说明（如 Header X-Auth-Token；无令牌 401、任意值 200 等实测差异，≤200 字）"),
			"usage_notes":      strParam("使用注意/业务规则（前置条件、分页过滤规则、实测坑点，1-3 句，≤400 字）"),
			"status_codes":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "实际见过的状态码"},
			"auth_required":    map[string]any{"type": "boolean", "description": "是否需要登录/鉴权（实际观察为准）"},
			"evidence":         strParam("一句话证据（如“OpenAPI 清单”“curl 返回订单 JSON 200”）"),
			"confidence":       map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "observed=实际请求确认 / inferred=从文档推断"},
			"intent_id":        map[string]any{"type": "integer", "description": "当前意图 id（可选，用于关联意图）"},
		},
	}
	return wrTool("record_interface",
		"把你在本意图里确认过的【业务接口】按主机拆行登记到任务接口表。完成意图前调用（可一次传 interfaces 数组批量登记）：每个 host+method+path 一行，写清用途、参数、状态码、是否登录和证据。"+
			"接口表要能脱离原始 Swagger 文档独立看懂怎么调用：除参数名外，尽量写全 param_details（位置/类型/必填/含义/示例）、request_example（调用示例）、response_example（响应关键字段）、auth_detail（鉴权方式与实测差异）、usage_notes（使用注意）。不要整段粘贴 Swagger，只留可复用调用所需的最小完整信息。"+
			"什么该进：有明确业务用途的接口（登录、列表、详情、提交、导出、回调等）；什么不该进：静态资源（.js/.css/图片/字体/map）、根路径、目录爆破/fuzz/路径穿越/编码绕过等探测变体、占位主机、无业务语义的路径。"+
			"同一接口重复登记会补全字段，不会重复；purpose 禁止写“用途不明/未知”。只登记真实看到/文档确认的接口，不要编造。",
		objSchema(map[string]any{
			"host":             ifaceSchema["properties"].(map[string]any)["host"],
			"method":           ifaceSchema["properties"].(map[string]any)["method"],
			"path":             ifaceSchema["properties"].(map[string]any)["path"],
			"url":              ifaceSchema["properties"].(map[string]any)["url"],
			"purpose":          ifaceSchema["properties"].(map[string]any)["purpose"],
			"params":           ifaceSchema["properties"].(map[string]any)["params"],
			"param_details":    ifaceSchema["properties"].(map[string]any)["param_details"],
			"request_example":  ifaceSchema["properties"].(map[string]any)["request_example"],
			"response_example": ifaceSchema["properties"].(map[string]any)["response_example"],
			"auth_detail":      ifaceSchema["properties"].(map[string]any)["auth_detail"],
			"usage_notes":      ifaceSchema["properties"].(map[string]any)["usage_notes"],
			"status_codes":     ifaceSchema["properties"].(map[string]any)["status_codes"],
			"auth_required":    ifaceSchema["properties"].(map[string]any)["auth_required"],
			"evidence":         ifaceSchema["properties"].(map[string]any)["evidence"],
			"confidence":       ifaceSchema["properties"].(map[string]any)["confidence"],
			"intent_id":        ifaceSchema["properties"].(map[string]any)["intent_id"],
			"interfaces": map[string]any{"type": "array", "items": ifaceSchema,
				"description": "批量登记：接口对象数组（最多 100 条），字段同单条"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			type ifaceIn struct {
				Host            string                    `json:"host"`
				Method          string                    `json:"method"`
				Path            string                    `json:"path"`
				URL             string                    `json:"url"`
				Purpose         string                    `json:"purpose"`
				Params          []string                  `json:"params"`
				ParamDetails    []db.TaskInterfaceParam   `json:"param_details"`
				RequestExample  string                    `json:"request_example"`
				ResponseExample string                    `json:"response_example"`
				AuthDetail      string                    `json:"auth_detail"`
				UsageNotes      string                    `json:"usage_notes"`
				StatusCodes     []int                     `json:"status_codes"`
				AuthRequired    *bool                     `json:"auth_required"`
				Evidence        string                    `json:"evidence"`
				Confidence      string                    `json:"confidence"`
				IntentID        json.RawMessage           `json:"intent_id"`
			}
			var a ifaceIn
			var wrapper struct {
				Interfaces []json.RawMessage `json:"interfaces"`
			}
			if err := json.Unmarshal(in, &wrapper); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			_ = json.Unmarshal(in, &a)
			items := make([]ifaceIn, 0, 1+len(wrapper.Interfaces))
			if len(wrapper.Interfaces) > 0 {
				if len(wrapper.Interfaces) > 100 {
					return actool.Errorf("单次最多批量登记 100 条接口，请分批调用"), nil
				}
				for i, raw := range wrapper.Interfaces {
					var it ifaceIn
					if err := json.Unmarshal(raw, &it); err != nil {
						return actool.Errorf(fmt.Sprintf("interfaces[%d] 解析失败: %v", i, err)), nil
					}
					items = append(items, it)
				}
			} else {
				items = append(items, a)
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("当前不在任务上下文中，无法登记接口"), nil
			}
			t, err := s.m.pg.GetTask(ri.TaskID)
			if err != nil || t == nil {
				return actool.Errorf(fmt.Sprintf("任务 %d 不存在", ri.TaskID)), nil
			}
			if t.ProjectID == nil || *t.ProjectID <= 0 {
				return actool.Errorf("任务未挂项目，接口表无法写入（先挂项目再登记）"), nil
			}
			pid := *t.ProjectID
			inserted, updated := 0, 0
			fails := make([]string, 0, 4)
			for i, it := range items {
				rec := db.TaskInterface{
					ProjectID: pid, TaskID: ri.TaskID, Host: it.Host, Method: it.Method, Path: it.Path, URL: it.URL,
					Purpose: it.Purpose, Params: it.Params, ParamDetails: it.ParamDetails,
					RequestExample: it.RequestExample, ResponseExample: it.ResponseExample,
					AuthDetail: it.AuthDetail, UsageNotes: it.UsageNotes,
					StatusCodes: it.StatusCodes, AuthRequired: it.AuthRequired,
					Evidence: it.Evidence, Source: "agent", Confidence: it.Confidence,
				}
				if iid := parseProfileID(it.IntentID); iid > 0 {
					var ok bool
					_ = s.m.pg.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM exploration_nodes en JOIN tasks t ON t.exploration_id=en.exploration_id
              WHERE t.id=$1 AND en.id=$2 AND en.kind='intent')`, ri.TaskID, iid).Scan(&ok)
					if !ok {
						fails = append(fails, fmt.Sprintf("第%d条：intent_id #%d 不是本任务的意图", i+1, iid))
						continue
					}
					rec.IntentID = &iid
				}
				_, isNew, uerr := s.m.pg.UpsertTaskInterface(ctx, pid, ri.TaskID, rec)
				if uerr != nil {
					if len(fails) < 5 {
						fails = append(fails, fmt.Sprintf("第%d条：%v", i+1, uerr))
					}
					continue
				}
				if isNew {
					inserted++
				} else {
					updated++
				}
			}
			if inserted+updated > 0 {
				// 执行侧一旦用 record_interface 维护了接口表，之前由描述抽取器兜底
				// 写入的 source='extractor' 行立即清掉：它们字段粗糙、路径常带探测
				// 噪声，如果留到下次重建，会在整个运行期间污染机械比对和阅读者视图。
				if _, derr := s.m.pg.ReplaceExtractedTaskInterfaces(ctx, pid, ri.TaskID, nil); derr != nil {
					log.Printf("[task-intel] task %d 清理抽取器兜底接口行失败: %v", ri.TaskID, derr)
				}
				s.invalidateTaskMatchIndex()
			}
			msg := fmt.Sprintf("接口表已更新：新增 %d 条，补全/更新 %d 条", inserted, updated)
			if len(fails) > 0 {
				msg += fmt.Sprintf("，失败 %d 条", len(items)-inserted-updated)
				msg += "；失败原因：" + strings.Join(fails, "；")
			}
			if inserted+updated == 0 && len(fails) > 0 {
				return actool.Errorf(msg), nil
			}
			return actool.Text(msg), nil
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
	// 接口表由 Worker/Planner 在完成意图时维护（按主机拆行）；其余执行角色也可补录。
	seed(s.toolRecordInterface(), []string{"worker", "planner", "mainagent", "pentest", "auto"})
	// 消费阅读者 hint：规划者读完就标掉，别让它每轮重复进上下文。
	seed(s.toolCompleteHint(), []string{"planner", "worker", "mainagent"})
}
