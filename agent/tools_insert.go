package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// declaredAssetKey 是「同一个资产」的比对键：类型 + 该类型的主键值。
// 用于判断 agent 这次 upsert 会不会碰到人工维护的测试资产。
func declaredAssetKey(typ, ip, url, domain string) string {
	switch typ {
	case "ip":
		return "ip|" + strings.TrimSpace(ip)
	case "service", "endpoint":
		return "service|" + strings.TrimRight(strings.TrimSpace(url), "/")
	case "root_domain", "subdomain":
		return "domain|" + strings.ToLower(strings.TrimSpace(domain))
	}
	return typ + "|"
}

// assetInterceptCandidates 提取一条待插入资产输入项的 域名/IP/URL 候选串，用于资产拦截匹配。
// URL 的 host 会拆出归类，使「只带 URL」的服务/端点资产也能被 域名/IP 规则命中。
func assetInterceptCandidates(item assetInputItem) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, item.Domain)
	for _, d := range item.BoundDomains {
		add(&domains, d)
	}
	add(&ips, item.IP)
	add(&ips, item.ServiceIP)
	add(&urls, item.URL)
	if item.URL != "" {
		if u, err := url.Parse(item.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// assetInputLabel 返回一条待插入资产的简短标识，用于拦截说明消息。
func assetInputLabel(item assetInputItem) string {
	typ := strings.TrimSpace(item.Type)
	var target string
	switch {
	case strings.TrimSpace(item.Domain) != "":
		target = strings.TrimSpace(item.Domain)
	case strings.TrimSpace(item.URL) != "":
		target = strings.TrimSpace(item.URL)
	case strings.TrimSpace(item.IP) != "":
		target = strings.TrimSpace(item.IP)
	case strings.TrimSpace(item.ServiceIP) != "":
		target = strings.TrimSpace(item.ServiceIP)
	default:
		target = "(未知)"
	}
	if typ != "" {
		return fmt.Sprintf("[%s] %s", typ, target)
	}
	return target
}

// =====================================================================
// Unified asset insertion tools
// =====================================================================

// SetAssetStore wires the asset store and company store onto this ToolSet
// so the insert_assets, add_company_scope, and list_assets tools are active.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	t.as = as
	t.cs = cs
}

// assetInputItem is one element of the insert_assets "assets" array.
type assetInputItem struct {
	Type string `json:"type"` // root_domain|ip|subdomain|app|service|endpoint

	// ---- root_domain / subdomain ----
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`

	// ---- ip ----
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`

	// ---- app ----
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	CompanyID   *int64 `json:"company_id"` // explicit company link (app only; others auto-attribute via scope)

	// ---- service (http) ----
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"` // optional enrichment IP

	// ---- service (other) ----
	Port  int    `json:"port"`
	Proto string `json:"proto"`

	// ---- endpoint ----
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`
}

// ScopeAutoApproveForTask 由 server 注入任务生效范围扩张策略（standard/strict）；
// 默认 standard。add_task_scope 按该策略决定 approved 或 pending，
// 由 egress/覆盖度只采信 state=approved 的行。
var ScopeAutoApproveForTask = func(taskID int64) string { return db.ScopeAutoApproveStandard }

// insertAssets is the unified insert_assets agent tool.
func (t *ToolSet) insertAssets() actool.CoreTool {
	return writeTool(
		"insert_assets",
		"批量登记新发现的资产，一次可混合多种类型（type 见枚举）。\n"+
			"★范围规则（r37）：已声明基线内的资产（同 root domain 的主机、基线 IP/CIDR 内的地址）会自动登记为已批准范围（精确 host / URL / IP，source=auto），无需再调 add_task_scope；超出基线的资产只进资产清单，不扩大授权范围，要测试它必须由规划者调用 add_task_scope 走策略审批（写明依据）。\n"+
			"各类型必填字段：root_domain→domain；ip→ip（须为 IPv4/IPv6，非主机名）；subdomain→domain；app→app_name；service(HTTP)→url；service(非HTTP)→service_name+port（ip/domain 至少填一个）；endpoint→url+method。其余字段含义见各自说明。\n"+
			"auth/technologies/params 为追加合并(append)，不覆盖原值。\n"+
			"返回：{results:[{index,id,type,scope_state}], errors:[{index,error}]}；scope_state=approved 表示已自动纳入已批准范围，out_of_baseline 表示超出基线需规划者审批，not_scope_asset 表示接口/应用不单独扩范围。",
		obj(map[string]any{
			// task_id 不暴露给模型：worker 归属哪个 task 由程序经 SetTaskID 权威赋值(见 handler)。
			"assets": map[string]any{
				"type":        "array",
				"description": "资产数组，每个元素对应一条资产记录",
				"items": obj(map[string]any{
					"type": map[string]any{
						"type":        "string",
						"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"},
						"description": "资产类型",
					},
					// root_domain / subdomain
					"domain":      str("根域名或子域名（root_domain/subdomain 必填）"),
					"icp":         str("ICP 备案号（可选）"),
					"record_type": str("DNS 解析类型：A/AAAA/CNAME/MX 等（subdomain 可选）"),
					"record_value": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "DNS 解析值列表（subdomain 可选，如 [\"1.2.3.4\",\"2.3.4.5\"]）",
					},
					// ip
					"ip": str("IP 地址，必须是 IPv4/IPv6 地址，不能填主机名（主机名请用 type=subdomain 的 domain 字段）；ip 类型必填；service/endpoint 类型可填，用于关联 IP"),
					"bound_domains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "该 IP 绑定的域名列表（ip 类型可选）",
					},
					"open_ports": map[string]any{
						"type":        "array",
						"description": "开放端口列表（ip 类型可选）",
						"items": obj(map[string]any{
							"port":    intp("端口号"),
							"service": str("服务名称，如 http/ssh/mysql 等（可选）"),
						}, "port"),
					},
					// app
					"app_name":    str("应用名称（app 类型必填）"),
					"bundle_id":   str("Bundle ID（app 类型可选）"),
					"category":    str("应用分类（可选）"),
					"description": str("应用描述（可选）"),
					"app_icp":     str("应用 ICP 备案（可选）"),
					"company_id":  intp("归属企业 id（app 类型可选；app 无法靠 scope 自动归因，需显式指定。id 由 add_company_scope 返回）"),
					// service (http)
					"url":         str("完整 URL，含协议和端口（HTTP 服务必填；service_type 自动设为 http）"),
					"status_code": intp("HTTP 响应状态码，如 200/301/403/404（可选）"),
					"content_length": map[string]any{
						"type":        "integer",
						"description": "HTTP 响应体字节数（可选）",
					},
					"page_title":   str("页面 <title> 内容（可选）"),
					"favicon_mmh3": str("favicon MMH3 哈希（可选）"),
					"technologies": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "指纹/技术栈列表，如 [\"Nginx\",\"Vue\",\"Bootstrap\"]（可选）",
					},
					"auth": map[string]any{
						"type":        "array",
						"description": "发现的认证信息列表，每条含 type/username/password 等字段（可选，追加不覆盖）",
						"items":       map[string]any{"type": "object"},
					},
					// service (other，非 HTTP)
					"service_name": str("服务名称，如 ssh/mysql/redis（service 非 HTTP 时必填）"),
					"port":         intp("端口号（service 非 HTTP 时必填）"),
					// endpoint
					"method": str("HTTP 方法：GET/POST/PUT/PATCH/DELETE 等（endpoint 必填）"),
					"params": map[string]any{
						"type":        "array",
						"description": "请求参数列表，每条含 location(query/body/header/path)/name/value/type（可选，追加不覆盖）",
						"items":       map[string]any{"type": "object"},
					},
				}, "type"),
			},
		}, "assets"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets 未启用: AssetStore 未初始化"), nil
			}
			var a struct {
				Assets []assetInputItem `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			// task_id 由程序权威赋值(worker: SetTaskID)，不接受模型传入——避免模型漏传/错传
			// 导致资产未归任务或归错任务。无任务上下文的调用方(auto/pentest/chat)其 t.taskID=0。
			taskID := t.taskID

			type result struct {
				Index      int    `json:"index"`
				ID         int64  `json:"id"`
				Type       string `json:"type"`
				ScopeState string `json:"scope_state,omitempty"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}

			var results []result
			var errs []errEntry

			// 「测试资产」是人工维护的授权边界：任务创建时登记 + 人工新增的资产，
			// agent 只能读、不能改（含追加凭据）。这里先把它们的 key 取出来，
			// 后面 upsert 时对这些资产不传 auth —— Upsert 的 auth 是合并语义，
			// 一旦传了就等于 agent 往人工填的账号密码里塞东西。
			declared := map[string]bool{}
			if taskID > 0 {
				if list, _, derr := t.as.QueryDeclaredTaskAssets(taskID, "", 500, 0); derr == nil {
					for _, as := range list {
						declared[declaredAssetKey(as.Type, as.IP, as.URL, as.Domain)] = true
					}
				}
			}
			isDeclared := func(typ string, it assetInputItem) bool {
				return declared[declaredAssetKey(typ, it.IP, it.URL, it.Domain)]
			}

			// 资产闸门规则一次性载入；读取失败则跳过判定（不阻断插入）。
			// 拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow。
			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			for i, item := range a.Assets {
				// 资产闸门：先拦截后允许，被拒的资产禁止插入（跳过 Upsert 及后续副作用）。
				domains, ips, urls := assetInterceptCandidates(item)
				if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
					errs = append(errs, errEntry{
						Index: i,
						Error: fmt.Sprintf("资产 %s %s，已禁止插入", assetInputLabel(item), d.Reason),
					})
					continue
				}

				typ := strings.TrimSpace(item.Type)
				var id int64
				var err error

				// 域名类资产不接受 IP / URL：模型偶尔把 140.207.94.177 当 subdomain、
				// 把 https://… 当 root_domain 塞进来，库里就多出一堆假域名。
				if typ == "root_domain" || typ == "subdomain" {
					d := strings.TrimSpace(item.Domain)
					if d == "" {
						errs = append(errs, errEntry{Index: i, Error: typ + " 缺少 domain"})
						continue
					}
					if net.ParseIP(d) != nil || strings.Contains(d, "://") {
						target := "ip"
						if strings.Contains(d, "://") {
							target = "service（url 传完整 URL）"
						}
						errs = append(errs, errEntry{
							Index: i,
							Error: fmt.Sprintf("%s 无效：%q 不是域名，应登记为 %s", typ, d, target),
						})
						continue
					}
				}

				switch typ {
				case "root_domain":
					id, err = t.as.UpsertRootDomain(db.UpsertRootDomainReq{
						Domain: item.Domain,
						ICP:    item.ICP,
						TaskID: taskID,
					})

				case "ip":
					id, err = t.as.UpsertIP(db.UpsertIPReq{
						IP:           item.IP,
						BoundDomains: item.BoundDomains,
						OpenPorts:    item.OpenPorts,
						TaskID:       taskID,
					})

				case "subdomain":
					id, err = t.as.UpsertSubdomain(db.UpsertSubdomainReq{
						Domain:      item.Domain,
						RecordType:  item.RecordType,
						RecordValue: item.RecordValue,
						ICP:         item.ICP,
						TaskID:      taskID,
					})

				case "app":
					id, err = t.as.UpsertApp(db.UpsertAppReq{
						Name:        item.AppName,
						BundleID:    item.BundleID,
						Category:    item.Category,
						Description: item.Description,
						ICP:         item.AppICP,
						CompanyID:   item.CompanyID,
						TaskID:      taskID,
					})

				case "service":
					// 测试资产（人工维护）只读：auth 不跟，避免 agent 往人工填的
					// 账号密码里合并条目。其余字段（技术栈/标题）照常丰富。
					auth := item.Auth
					if isDeclared(typ, item) {
						auth = nil
					}
					// distinguish HTTP vs other by presence of url
					if item.URL != "" {
						// agent may send "ip" or "service_ip" for the enrichment IP; accept both
						svcIP := item.ServiceIP
						if svcIP == "" {
							svcIP = item.IP
						}
						id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:           item.URL,
							Technologies:  item.Technologies,
							StatusCode:    item.StatusCode,
							ContentLength: item.ContentLength,
							PageTitle:     item.PageTitle,
							FaviconMMH3:   item.FaviconMMH3,
							Auth:          auth,
							IP:            svcIP,
							TaskID:        taskID,
						})
					} else {
						id, err = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
							Domain:      item.Domain,
							IP:          item.IP,
							Port:        item.Port,
							ServiceName: item.ServiceName,
							Auth:        auth,
							TaskID:      taskID,
						})
					}

				case "endpoint":
					id, err = t.as.UpsertEndpoint(db.UpsertEndpointReq{
						URL:    item.URL,
						Method: item.Method,
						Params: item.Params,
						IP:     item.ServiceIP,
						TaskID: taskID,
					})

				default:
					errs = append(errs, errEntry{Index: i, Error: "unknown type: " + typ})
					continue
				}

				if err != nil {
					errs = append(errs, errEntry{Index: i, Error: err.Error()})
					continue
				}
				t.writes.Assets++
				t.anchorOwner(id)
				scopeState := ""
				if taskID > 0 {
					var sourceNodeID *int64
					if t.ownerNode > 0 {
						nodeID := t.ownerNode
						sourceNodeID = &nodeID
					}
					summary := "Agent 通过 insert_assets 登记"
					if t.ownerNode > 0 {
						summary = fmt.Sprintf("Worker 意图 #%d 通过 insert_assets 登记", t.ownerNode)
					}
					_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
					// r37：基线内自动扩精确范围（同 root domain / 基线 IP/CIDR），
					// 超基线不写 task_scope，由 planner 调 add_task_scope 走策略审批。
					if !t.coverageDisabled && db.ScopeWorkerAutoExpandEnabled(ScopeAutoApproveForTask(taskID)) {
						scopeAssetType := typ
						scopeDomain := item.Domain
						scopeURL := item.URL
						scopeIP := item.IP
						if typ == "service" && scopeURL == "" {
							// 非 HTTP 服务没有完整 URL，不自动扩端口范围。
							scopeAssetType = "endpoint"
						}
						if _, added, state, aerr := t.as.AddAutoScopeIfBaseline(taskID, scopeAssetType, scopeDomain, scopeURL, scopeIP, ScopeAutoApproveForTask(taskID)); aerr == nil {
							if added {
								scopeState = state
							} else if state != "not_scope_asset" && state != "unsupported" && state != "empty" {
								scopeState = state
							}
						}
					}
				}
				results = append(results, result{Index: i, ID: id, Type: typ, ScopeState: scopeState})
			}

			return jsonResult(map[string]any{
				"results": results,
				"errors":  errs,
			})
		},
	)
}

// addCompanyScope writes to company_scope table and triggers asset attribution.
func (t *ToolSet) addCompanyScope() actool.CoreTool {
	return writeTool(
		"add_company_scope",
		"把域名/IP/CIDR/ICP备案/企业关键词加入某公司的【资产范围】——域名、网络和ICP会自动认领命中的资产，关键词只提供给Agent作为范围提示。\n"+
			"公司名唯一：company 不存在则新建，已存在则复用(只把范围并进去)。\n"+
			"scope 一行一条，系统自动识别：根域名 / URL / 单个 IP / CIDR 网段 / ICP备案 / 企业关键词。\n"+
			"务必给 reason 说明归属依据(whois/证书/ASN 等)。\n"+
			"护栏：拒绝裸 TLD 与过宽网段(IPv4前缀需为/16-/32、IPv6前缀需为/32-/128)，非法行会被跳过并在 errors 返回。",
		obj(map[string]any{
			"company": str("公司名(不存在则新建、存在则复用；名称唯一)"),
			"scope":   str("资产范围，一行一条：域名 / URL / IP / CIDR / ICP备案 / 企业关键词"),
			"reason":  str("归属依据(证据/来源)，务必填写"),
			"logo":    str("公司图标 URL(可选；仅新建公司时生效)"),
		}, "company", "scope"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope 未启用: CompanyStore 未初始化"), nil
			}
			var a struct {
				Company string `json:"company"`
				Scope   string `json:"scope"`
				Reason  string `json:"reason"`
				Logo    string `json:"logo"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company 不能为空"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("创建/获取公司失败: " + err.Error()), nil
			}
			lines := splitLines(a.Scope)
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, lines, a.Reason)
			out := map[string]any{
				"company_id": companyID,
				"added":      added,
				"skipped":    skipped,
				"invalid":    invalid,
			}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		},
	)
}

// listTaskScope returns the task's current scope rows so the planner can see
// the current authorization boundary and coverage denominator without guessing.
func (t *ToolSet) listTaskScope() actool.CoreTool {
	return readTool(
		"list_task_scope",
		"列出【本任务】当前的测试范围（授权边界 + 覆盖度分母）：kind/value/domain/net/state/source 与 id。\n"+
			"source=agent 的行是本 Agent 通过 add_task_scope 添加的；source=manual 的行由运营者手工登记；source=auto 的行由基线内自动发现登记；pending/rejected 不授权、不计入覆盖度。\n"+
			"删除测试范围后历史锚点仍保留但不再计入覆盖度；删除或拒绝范围会收到规划者事件，请据此复查 open/running 意图。",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_task_scope 未启用: AssetStore 未初始化"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("list_task_scope 需要任务上下文(当前无 task)"), nil
			}
			rows, err := t.as.ListTaskScope(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(rows))
			for _, ts := range rows {
				value := strings.TrimSpace(ts.Value)
				if value == "" {
					value = strings.TrimSpace(ts.Domain)
				}
				if value == "" {
					value = strings.TrimSpace(ts.Net)
				}
				if value == "" && ts.CompanyID != nil {
					value = fmt.Sprintf("company:%d", *ts.CompanyID)
				}
				out = append(out, map[string]any{
					"id": ts.ID, "kind": ts.Kind, "value": value, "domain": ts.Domain,
					"net": ts.Net, "company_id": ts.CompanyID, "company_name": ts.CompanyName,
					"state": ts.State, "source": ts.Source, "reason": ts.Reason,
				})
			}
			return jsonResult(map[string]any{"scopes": out, "total": len(out)})
		},
	)
}

// addTaskScope lets the plan agent add test scope to THE CURRENT TASK — the coverage
// denominator and the task's authorization edge. Worker discoveries are auto-scoped
// (precise host) by insertAssets; this tool is for DELIBERATELY WIDENING: pull a whole
// root domain or whole company into scope, or add a specific subdomain / ip.
func (t *ToolSet) addTaskScope() actool.CoreTool {
	return writeTool(
		"add_task_scope",
		"把测试范围加入【本任务】——这是本任务的授权边界，也是资产测试覆盖度的分母。\n"+
			"kind 支持：service(一个具体 URL) / company(整个公司名下资产) / root_domain(整个根域，含所有子域) / subdomain(单个精确子域) / ip / cidr / icp / keyword。\n"+
			"★最小范围：目标/描述给的是 URL（带 http(s):// 或端口/路径）时，必须用 service 传【完整 URL】，不要降级成 ip 或 subdomain——降级＝把「这个站点的这个入口」放大成「这个 IP/域名的所有端口所有路径」。\n"+
			"★仅规划者可用（worker 没有此工具）：发现超基线候选时由规划者直接调用，不要派意图让 worker 调用。\n"+
			"★范围扩张审批策略（r45，两档）+ AI 审计开关：standard=标准，基线内自动扩——域名扩到根域（eTLD+1），IPv4 单 IP 扩到 /24，显式 CIDR 原样；strict=严格，仅给定域名/当前 IP，显式 CIDR 原样。两种策略下：输入无显式端口时允许展开范围的全端口；输入带显式端口（http://host:port 或 host:port）时仅允许该 host:port。申请被当前策略基线覆盖则自动批准；超基线一律转 pending（不再存在旧 all 自动批准）。命中阅读者外部资产清单（foreign_hosts）的申请不会自动批准。pending 进入「审批/澄清 → 范围扩张」：若开启范围扩张 AI 审计，模型先审（approve/approve_exact/reject/ask_human），AI 无法判定、调用失败或超时留给人工审批；通过后自动生效。返回每条的 state（approved/pending/rejected）与 approval_pending；pending 期间不进入 egress allowlist 与覆盖度分母，也不得派意图测试。★批准≠已测：approved 的范围本身即可作为测试目标，但不会自动生成测试资产；范围内已有资产直接测试，没有匹配资产时用范围值派侦察/测试意图去发现并登记资产，再实际探测并写 fact 锚定对应资产；graph_overview.coverage.scope_gaps 非空时不能收官。\n"+
			"value：company 传公司名或 id(公司须已存在)；service 传完整 URL；root_domain/subdomain 传域名；ip/cidr 传 IP 或网段；icp/keyword 传备案号或企业关键词。\n"+
			"务必给 reason 说明依据(可审计)。多条用 entries 数组。\n"+
			"★范围扩张审批证据（超基线申请【必填】，缺项将被拒绝并要求补齐，供 AI 审计与人工审批判定）：artifact_id（来源非 Web 材料的任务内 ID，来自 list_artifacts，必须属于本任务；来自页面/命令等非材料发现可为 0）、intent_id（产生该发现的意图节点 ID，必须是本任务意图）、evidence（必填：文件:行 / 页面链接与原文片段 / 命令输出等证据，不得留空，也不得只写在 reason 里）、port（显式端口；通常 service 完整 URL 已自带端口）、candidate（原始候选值，默认取 value）、reason（必填：归属依据）。artifact_id 与 intent_id 至少提供一个。可在顶层统一提供，也可在 entries 每条里覆盖。超基线 pending 会生成「审批/澄清 → 范围扩张」事件，同一 pending 重复申请会自动合并去重。",
			obj(map[string]any{
				"entries": map[string]any{"type": "array", "description": "批量：[{kind, value, artifact_id?, intent_id?, evidence?, port?, candidate?, reason?}]。kind∈service/company/root_domain/subdomain/ip/cidr/icp/keyword。", "items": map[string]any{"type": "object"}},
				"kind":        str("[单条] service / company / root_domain / subdomain / ip / cidr / icp / keyword"),
				"value":       str("[单条] 完整URL / 公司名或id / 域名 / IP / CIDR / ICP / 关键词"),
				"reason":      str("加入依据(用于审计)，务必填写"),
				"artifact_id": intp("来源材料任务内 ID（可选，必须属于本任务）"),
				"intent_id":   intp("来源意图节点 ID（可选，必须属于本任务）"),
				"evidence":    str("必填：证据片段（页面 URL 与原文 / 文件:行 / 命令输出），不得为空"),
				"port":        intp("显式端口（可选；URL/host:port 自带端口时自动识别）"),
				"candidate":   str("原始候选值（可选，默认取 value）"),
			}),
			func(_ context.Context, in json.RawMessage) (actool.Result, error) {
				if t.as == nil {
					return actool.Errorf("add_task_scope 未启用: AssetStore 未初始化"), nil
				}
				if t.taskID <= 0 {
					return actool.Errorf("add_task_scope 需要任务上下文(当前无 task)"), nil
				}
				type scopeEntry struct {
					Kind       string `json:"kind"`
					Value      string `json:"value"`
					Reason     string `json:"reason"`
					ArtifactID int64  `json:"artifact_id"`
					IntentID   int64  `json:"intent_id"`
					Evidence   string `json:"evidence"`
					Port       int    `json:"port"`
					Candidate  string `json:"candidate"`
				}
				var a struct {
					Entries    []scopeEntry `json:"entries"`
					Kind       string       `json:"kind"`
					Value      string       `json:"value"`
					Reason     string       `json:"reason"`
					ArtifactID int64        `json:"artifact_id"`
					IntentID   int64        `json:"intent_id"`
					Evidence   string       `json:"evidence"`
					Port       int          `json:"port"`
					Candidate  string       `json:"candidate"`
				}
				_ = json.Unmarshal(in, &a)
				items := a.Entries
				if len(items) == 0 {
					items = []scopeEntry{{Kind: a.Kind, Value: a.Value, Reason: a.Reason, ArtifactID: a.ArtifactID, IntentID: a.IntentID, Evidence: a.Evidence, Port: a.Port, Candidate: a.Candidate}}
				}
				source := t.scopeSource
				if source == "" {
					source = "agent"
				}
				policy := db.ScopeAutoApproveStandard
				if source == "agent" && ScopeAutoApproveForTask != nil {
					policy = ScopeAutoApproveForTask(t.taskID)
				}
				var added []map[string]any
				errs := map[string]string{}
				for i, e := range items {
					kind := strings.TrimSpace(e.Kind)
					if kind == "" {
						kind = strings.TrimSpace(a.Kind)
					}
					val := e.Value
					reason := e.Reason
					if strings.TrimSpace(reason) == "" {
						reason = a.Reason
					}
					artifactID := e.ArtifactID
					if artifactID <= 0 {
						artifactID = a.ArtifactID
					}
					intentID := e.IntentID
					if intentID <= 0 {
						intentID = a.IntentID
					}
					evidence := e.Evidence
					if strings.TrimSpace(evidence) == "" {
						evidence = a.Evidence
					}
					port := e.Port
					if port <= 0 {
						port = a.Port
					}
					candidate := e.Candidate
					if strings.TrimSpace(candidate) == "" {
						candidate = a.Candidate
					}
					if source == "agent" {
						if strings.TrimSpace(evidence) == "" {
							errs[strconv.Itoa(i)] = "超基线范围申请的审计证据不完整：evidence 必填（页面链接与原文、文件:行或命令输出片段，不得只写在 reason），请补齐 artifact_id/intent_id/evidence 后重新调用"
							continue
						}
						if artifactID <= 0 && intentID <= 0 {
							errs[strconv.Itoa(i)] = "超基线范围申请的审计证据不完整：artifact_id（任务内材料 ID）与 intent_id（产生该发现的任务意图 ID）至少填一个，请补齐后重新调用"
							continue
						}
						if artifactID > 0 {
							exists, err := t.as.TaskArtifactExists(t.taskID, artifactID)
							if err != nil {
								errs[strconv.Itoa(i)] = "校验 artifact_id 失败: " + err.Error()
								continue
							}
							if !exists {
								errs[strconv.Itoa(i)] = fmt.Sprintf("artifact_id #%d 不属于本任务或不存在", artifactID)
								continue
							}
						}
						if intentID > 0 && t.ts != nil {
							node, err := t.ts.GetNodeWithSources(intentID)
							if err != nil {
								errs[strconv.Itoa(i)] = "校验 intent_id 失败: " + err.Error()
								continue
							}
							if node == nil || node.Kind != db.KindIntent {
								errs[strconv.Itoa(i)] = fmt.Sprintf("intent_id #%d 不是本任务的意图节点", intentID)
								continue
							}
						}
					}
					meta := db.ScopeExpansionMeta{
						ArtifactID: artifactID, IntentID: intentID, Evidence: evidence, Port: port, Candidate: candidate,
					}
					ts, err := t.as.AddAgentScopeWithPolicyMeta(t.taskID, kind, val, reason, source, policy, meta)
					if err != nil {
						errs[strconv.Itoa(i)] = err.Error()
						continue
					}
					added = append(added, map[string]any{
						"id": ts.ID, "kind": ts.Kind, "domain": ts.Domain, "net": ts.Net,
						"value": ts.Value, "company_id": ts.CompanyID,
						"state": ts.State, "approval_pending": ts.State == db.ScopeStatePending,
					})
				}
				out := map[string]any{"added": added, "policy": policy}
				if source == "agent" {
					out["note"] = "只有 state=approved 的范围进入 egress allowlist 与覆盖度分母（不会自动生成测试资产；没有匹配资产时直接把范围值作为侦察/测试目标），仍需 worker 实测并写 fact 锚定对应资产才算已测；pending 已在「审批/澄清 → 范围扩张」生成事件：开启范围扩张 AI 审计时模型先审（approve/approve_exact/reject/ask_human），AI 无法判定/失败/超时留给人工审批，批准后生效。"
				}
				if len(errs) > 0 {
					out["errors"] = errs
				}
				return jsonResult(out)
			},
		)
	}

// listUntestedAssets lets the plan agent pull the current + directly inherited
// scope's not-yet-tested assets on demand (filter by type, paginated).
func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	return readTool(
		"list_untested_assets",
		"查询【本任务及直接关联任务】范围内、还没被事实锚点覆盖的资产（关联范围只读，供你自己判断要不要补测，不代替你决策）。\n"+
			"可选按资产类型过滤：root_domain/subdomain/service/app/endpoint/ip。\n"+
			"分页：page 从 1 起、page_size 默认 10。返回 {assets:[{id,type,label}], total, page, page_size}。仅任务上下文可用。",
		obj(map[string]any{
			"type":      str("资产类型过滤（可选）：root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("页码，从 1 起（默认 1）"),
			"page_size": intp("每页数量（默认 10）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_untested_assets 未启用: AssetStore 未初始化"), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf("list_untested_assets 需要任务上下文"), nil
			}
			var a struct {
				Type     string `json:"type"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Page <= 0 {
				a.Page = 1
			}
			if a.PageSize <= 0 {
				a.PageSize = 10
			}
			offset := (a.Page - 1) * a.PageSize
			assets, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, strings.TrimSpace(a.Type), a.PageSize, offset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize,
			})
		},
	)
}

// listAssets lets an agent query the asset table.
func (t *ToolSet) listAssets() actool.CoreTool {
	return readTool(
		"list_assets",
		"查询资产库：DSL 表达式搜索，或按 id/ids 直取；支持分页。只返回【本任务及直接关联任务】测试范围内的资产。\n"+
			"返回的资产含 auth 字段（人工录入的凭据池，可能有多条 username/password/token/cookie）：执行者应先查看并优先用其中凭据尝试登录/认证授权目标，再测未授权面；凭据细节不要原样写入 finding/报告。\n"+
			"DSL：field=value 模糊(ILIKE) | field==value 精确 | field!=value 排除 | 数字字段支持 > >= < <= | 裸词=全文模糊；AND/OR 组合(AND 优先级高)，可用括号分组。资产类型用独立 type 参数，不写进 DSL。\n"+
			"未传 id/ids 时 dsl 必须非空（不允许无条件全量查询）。\n"+
			"可用字段：domain(根/子/服务域名)、root_domain、ip、url、page_title、icp、service_name、app_name、method(如 GET/POST)、service_type(http|other)、record_type(如 A/CNAME)、technology(数组，=模糊 ==精确)、port/status_code/company_id(整数)。\n"+
			"示例：status_code>=400 AND technology=shiro ；(port==80 OR port==443) AND technology=nginx",
		obj(map[string]any{
			"dsl":    str(`DSL 查询表达式（语法/字段见工具描述）。未传 id/ids 时必须非空。`),
			"type":   str("资产类型过滤：root_domain|ip|subdomain|app|service|endpoint（独立字段，可与 dsl 叠加；单独 type 不足以查询，仍需 dsl）"),
			"id":     intp("直接按单个资产 id 取（可选，与 dsl/type 互斥）"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "直接按多个资产 id 取（可选，与 dsl/type 互斥）"},
			"limit":  intp("返回上限，默认 10（可选）"),
			"offset": intp("分页偏移，默认 0（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets 未启用: AssetStore 未初始化"), nil
			}
			var a struct {
				DSL    string  `json:"dsl"`
				Type   string  `json:"type"`
				ID     int64   `json:"id"`
				IDs    []int64 `json:"ids"`
				Limit  int     `json:"limit"`
				Offset int     `json:"offset"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 10
			}

			var assets []*db.Asset
			var err error
			switch {
			case a.ID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case a.DSL != "":
				assets, err = t.as.QueryDSLInScope(a.DSL, a.Type, t.taskID, a.Limit, a.Offset)
			default:
				return actool.Errorf("未传 id/ids 时 dsl 不能为空：不允许无条件查询全部资产，请提供查询条件"), nil
			}
			if err != nil {
				return actool.Errorf("DSL 错误: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count":  len(assets),
				"assets": assets,
			})
		},
	)
}

// listCompanies lets an agent enumerate companies (企业) with their scope + asset count.
func (t *ToolSet) listCompanies() actool.CoreTool {
	return readTool(
		"list_companies",
		"列出资产库中的【企业/公司】及其资产范围(scope)与已归属资产数。用于查看有哪些公司、"+
			"拿到 company_id（insert_assets 关联 app、list_assets 按 company_id 过滤时用）。"+
			"可选 search 按公司名模糊过滤(不区分大小写)，留空返回全部。",
		obj(map[string]any{
			"search": str("按公司名模糊过滤(可选，不区分大小写)；留空返回全部"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies 未启用: CompanyStore 未初始化"), nil
			}
			var a struct {
				Search string `json:"search"`
			}
			_ = json.Unmarshal(in, &a)
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("查询公司失败: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		},
	)
}

// splitLines splits a multi-line string into non-empty trimmed lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	return []actool.CoreTool{
		// list_findings 保留：报漏洞前先查本任务已确认漏洞，避免重复上报同一漏洞。
		// r45：worker 工具集没有 list_facts，按角色覆盖描述，避免引导模型调用不存在的工具。
		withDescription(t.listFindings(), "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；worker 没有 list_facts，探索事实摘要可看 graph_overview，节点完整内容用 node_detail(id)。"),
		t.addFinding(), t.recordFact(),
		// asset management (handlers guard nil store internally)。
		// add_company_scope 不给 worker：定义企业资产范围属规划/主控/Auto 的职责，worker 只执行探索。
		t.insertAssets(), t.listAssets(),
		// register_artifact / list_artifacts：把源码/APP/固件/工控等「材料」登记并回看。
		t.registerArtifact(), t.listArtifacts(),
		// 跨 work 回看：worker 也可复用其他 work 的观察，避免重复劳动。
		// search_all_worker_traces：不必先知道 intent_id，按关键字全局捞命中步骤；
		// get_worker_trace：锁定某条 work 后列步骤/就地搜/取完整内容。
		t.searchAllWorkerTraces(), t.getWorkerTrace(),
		// node_detail：worker 拿到 intent_id/节点 id 后可查该节点完整详情（配合上面的回看）。
		// worker 无 list_facts：覆盖描述，去掉对不可见工具的引用。
		withDescription(t.nodeDetail(), "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。id 来自 graph_overview / list_findings / worker trace（worker 没有 list_facts）；资产请用 list_assets/asset_neighbors。"),
		// ask_reader：执行者也能向阅读者下钻参考任务的脱敏细节——只在“本条意图
		// 要测的接口/组件在采纳任务里出现过”时用，拿回请求构造/步骤/判据；
		// 工具在 worker 模式下会拒绝 host/IP/URL，并限制每意图调用次数。
		t.askReader(),
		// 以下工具仍【不给】worker，只留给 planner/main（读上下文、跨 work 复盘是规划职责，
		// worker 只做单条意图的执行与写回）：list_facts / list_companies / list_worker_traces。
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), // cold-digest §6.1
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		// steer_work：人可对某条正在运行的意图(work)实时注入纠偏指令（不打断、不丢进展）。
		t.steerWorkTool(),
		// set_goals：人可在运行时给本任务补一个新的最终目标（规划者据此重判是否达成）。
		t.setGoals(),
		// set_constraints：人可在运行时给本任务补/改操作约束（allow/deny），约束 planner/worker 的探索边界。
		t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(),
		t.addTaskScope(), t.listTaskScope(),
		// 非 Web 目标材料：人工上传/对话登记 + 查看；提交后会给规划者记 hint。
		t.registerArtifact(), t.listArtifacts(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
	}
}

// AllDomainTools returns the union of all domain tools across all agent types,
// deduped by name (mainagent order wins). Used by the server to build a registry
// for injecting domain tools into agents (Auto, custom) that don't own a per-task
// ToolSet. The caller provides real stores; tools are callable at taskID=0 scope.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
