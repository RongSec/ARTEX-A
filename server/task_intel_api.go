package server

// 任务情报表 API（V7-INTEL 第一层 / V8-INTEL3 任务小结）。
//
//   GET  /api/tasks/{id}/intel           任务小结：summary + 五类结构化分组
//   GET  /api/tasks/{id}/intel/coverage  覆盖率审计：正文见过的接口 vs 已入表
//   POST /api/tasks/{id}/intel/rebuild   立即重建（同步；管理员=登录态，见 auth.go
//        单管理员模型：/api/* 全部过 JWT，没有更细的角色维度）
//
// GET 只读不生成：情报表的生成时机是任务终态（或显式 rebuild），避免打开面板
// 就触发写库+发信号。
//
// 向后兼容：groups 在本版由「数组」改为「按 kind 的映射」（前端直接按组取值），
// 旧数组结构原样保留在 legacy_groups，字段与排序都不变。

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// IntelGroup 是旧版情报表的一个 kind 分组（legacy_groups 用，顺序固定：
// endpoint/credential/component/asset/vuln）。
type IntelGroup struct {
	Kind  string         `json:"kind"`
	Label string         `json:"label"`
	Count int            `json:"count"`
	Items []db.TaskIntel `json:"items"`
}

// intelGroupOrder 是分组展示顺序（与事件摘要同序）。
var intelGroupOrder = []string{
	db.IntelKindEndpoint, db.IntelKindCredential, db.IntelKindComponent,
	db.IntelKindAsset, db.IntelKindVuln,
}

// groupTaskIntel 纯函数：平铺行 → 按 kind 分组（空 kind 也保留分组，前端
// 渲染五张固定表头更稳；组内保持输入序=DB 的 kind,key 序）。
func groupTaskIntel(rows []db.TaskIntel) []IntelGroup {
	byKind := map[string][]db.TaskIntel{}
	for _, r := range rows {
		byKind[r.Kind] = append(byKind[r.Kind], r)
	}
	out := make([]IntelGroup, 0, len(intelGroupOrder))
	for _, k := range intelGroupOrder {
		items := byKind[k]
		if items == nil {
			items = []db.TaskIntel{}
		}
		out = append(out, IntelGroup{Kind: k, Label: db.IntelKindLabel(k), Count: len(items), Items: items})
	}
	return out
}

// ---------------------------------------------------------------------------
// 结构化条目（任务小结页直接用）
// ---------------------------------------------------------------------------

// intelEvidence 是一条情报的来源指针。同一次命中可能同时来自 finding 与
// fact（按序号对齐合并，单条来源时只出现一个字段）。
type intelEvidence struct {
	FindingID  *int64 `json:"finding_id,omitempty"`
	FactNodeID *int64 `json:"fact_node_id,omitempty"`
	AssetID    *int64 `json:"asset_id,omitempty"`
}

// intelEndpointItem 是一条接口情报：不只"打哪里"，还带用途/参数/状态码/鉴权。
type intelEndpointItem struct {
	Key             string                 `json:"key"`
	Method          string                 `json:"method"`
	Path            string                 `json:"path"`
	Hosts           []string               `json:"hosts"`
	Purpose         string                 `json:"purpose"`
	PurposeSource   string                 `json:"purpose_source"`
	Params          []string               `json:"params"`
	ParamDetails    []db.TaskInterfaceParam `json:"param_details"`
	RequestExample  string                 `json:"request_example"`
	ResponseExample string                 `json:"response_example"`
	AuthDetail      string                 `json:"auth_detail"`
	UsageNotes      string                 `json:"usage_notes"`
	SourceEvidence  string                 `json:"source_evidence"`
	StatusCodes     []int                  `json:"status_codes"`
	AuthRequired    bool                   `json:"auth_required"`
	HitCount        int                    `json:"hit_count"`
	Evidence        []intelEvidence        `json:"evidence"`
}

// intelCredentialItem 是一条凭据：value 恒为脱敏描述，密文只出现在
// secret_masked（前 2 后 2）。
type intelCredentialItem struct {
	Key            string   `json:"key"`
	CredentialType string   `json:"credential_type"`
	Username       string   `json:"username"`
	Service        string   `json:"service"`
	Value          string   `json:"value"`
	SecretMasked   string   `json:"secret_masked"`
	WhereUsed      []string `json:"where_used"`
	Source         string   `json:"source"`
}

type intelComponentItem struct {
	Key     string `json:"key"`
	Product string `json:"product"`
	Version string `json:"version"`
	Value   string `json:"value"`
}

type intelAssetItem struct {
	Key   string `json:"key"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Value string `json:"value"`
}

type intelVulnItem struct {
	Key       string `json:"key"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Asset     string `json:"asset"`
	FindingID int64  `json:"finding_id"`
}

// intelGroups 是五组固定键（空组返回 []，不返回 null）。
type intelGroups struct {
	Endpoint   []intelEndpointItem   `json:"endpoint"`
	Credential []intelCredentialItem `json:"credential"`
	Component  []intelComponentItem  `json:"component"`
	Asset      []intelAssetItem      `json:"asset"`
	Vuln       []intelVulnItem       `json:"vuln"`
}

// taskIntelSummary 是任务小结的头部（任务口径 + 各类计数）。
type taskIntelSummary struct {
	Name            string         `json:"name"`
	Goal            string         `json:"goal"`
	Status          string         `json:"status"`
	ProjectID       int64          `json:"project_id"`
	ProjectName     string         `json:"project_name"`
	StartedAt       *time.Time     `json:"started_at,omitempty"`
	EndedAt         *time.Time     `json:"ended_at,omitempty"`
	DurationSeconds int64          `json:"duration_seconds"`
	Counts          map[string]int `json:"counts"`
}

// taskIntelResp 是 GET /api/tasks/{id}/intel 的响应体。
type taskIntelResp struct {
	TaskID       int64             `json:"task_id"`
	Total        int               `json:"total"`
	Summary      *taskIntelSummary `json:"summary"`
	Groups       intelGroups       `json:"groups"`
	LegacyGroups []IntelGroup      `json:"legacy_groups"`
	Hint         string            `json:"hint,omitempty"`
}

// intelRowDetail 是 task_intel.detail 的解码投影（缺字段即零值）。
type intelRowDetail struct {
	Count         int      `json:"count"`
	Methods       []string `json:"methods"`
	Hosts         []string `json:"hosts"`
	Purpose       string   `json:"purpose"`
	PurposeRule   string   `json:"purpose_rule"`
	PurposeSource string   `json:"purpose_source"`
	Params        []string `json:"params"`
	StatusCodes   []int    `json:"status_codes"`
	AuthRequired  bool     `json:"auth_required"`
	FindingIDs    []int64  `json:"finding_ids"`
	FactNodeIDs   []int64  `json:"fact_node_ids"`
	AssetIDs      []int64  `json:"asset_ids"`
	SecretMasked  string   `json:"secret_masked"`
	Patterns      []string `json:"patterns"`
	WhereUsed     []string `json:"where_used"`
	Versions      []string `json:"versions"`
	Severity      string   `json:"severity"`
	VulnClass     string   `json:"vulnclass"`
	Title         string   `json:"title"`
	AssetType     string   `json:"asset_type"`
	URL           string   `json:"url"`
}

func decodeIntelDetail(raw json.RawMessage) intelRowDetail {
	var d intelRowDetail
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &d)
	}
	return d
}

// intelEffectivePurpose 取小结核对的用途：purpose 优先（build 时已把模型值写进
// purpose），为空才退回 purpose_rule（兼容 V9 之前只有规则值的旧行）。
func intelEffectivePurpose(d intelRowDetail) string {
	if p := strings.TrimSpace(d.Purpose); p != "" {
		return p
	}
	return strings.TrimSpace(d.PurposeRule)
}

// intelEffectivePurposeSource 标注用途来自 model 还是 rule；旧行没有来源字段，
// 有用途即视为规则值。
func intelEffectivePurposeSource(d intelRowDetail) string {
	if s := strings.TrimSpace(d.PurposeSource); s != "" {
		return s
	}
	if intelEffectivePurpose(d) != "" {
		return "rule"
	}
	return ""
}

// splitEndpointKey 拆 "method /path?params"：方法小写、路径去掉 query。
func splitEndpointKey(key string) (method, path string) {
	key = strings.TrimSpace(key)
	method = "get"
	if i := strings.IndexByte(key, ' '); i > 0 {
		method = strings.ToLower(strings.TrimSpace(key[:i]))
		key = strings.TrimSpace(key[i+1:])
	}
	if i := strings.IndexByte(key, '?'); i >= 0 {
		key = key[:i]
	}
	return method, key
}

// buildIntelEvidence 把来源 id 列表按序号对齐合并：
// 一条 finding + 一条 fact → [{finding_id, fact_node_id}]，与小结页的证据链一致。
func buildIntelEvidence(d intelRowDetail) []intelEvidence {
	n := len(d.FindingIDs)
	if len(d.FactNodeIDs) > n {
		n = len(d.FactNodeIDs)
	}
	if len(d.AssetIDs) > n {
		n = len(d.AssetIDs)
	}
	out := make([]intelEvidence, 0, n)
	for i := 0; i < n; i++ {
		var e intelEvidence
		if i < len(d.FindingIDs) {
			v := d.FindingIDs[i]
			e.FindingID = &v
		}
		if i < len(d.FactNodeIDs) {
			v := d.FactNodeIDs[i]
			e.FactNodeID = &v
		}
		if i < len(d.AssetIDs) {
			v := d.AssetIDs[i]
			e.AssetID = &v
		}
		out = append(out, e)
	}
	return out
}

func emptyIfNil[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

// intelCredentialIsNoise 过滤「不是凭据」的历史行：
//   - 没有 secret_masked（抽取时就没抓到真密文，只是把字段名当账号）；
//   - 用户名是字段名/头名（复用抽取侧停用词；带 "-" 的基本是 HTTP 头）。
//
// 只影响展示与计数，不删库；后续抽取侧已同步收紧，新数据不会再产生这类行。
func intelCredentialIsNoise(user, service, secretMasked string) bool {
	if strings.TrimSpace(secretMasked) == "" {
		return true
	}
	// 服务是配置键形态（value.status / data.length）时不是主机；这条与
	// username 是否为空无关（hash 行没有用户名）。
	svc := strings.ToLower(strings.TrimSpace(service))
	for _, suffix := range []string{".status", ".value", ".length", ".type", ".code", ".message", ".data", ".result"} {
		if strings.HasSuffix(svc, suffix) {
			return true
		}
	}
	u := strings.ToLower(strings.TrimSpace(user))
	if u == "" {
		return false
	}
	if intelUsernameStopwords[u] {
		return true
	}
	if strings.Contains(u, "-") {
		return true
	}
	// 配置键形态（value.status / userAuthStatus）不是账号；带 @ 的邮箱保留。
	if strings.Contains(u, ".") && !strings.Contains(u, "@") {
		return true
	}
	return false
}

// buildIntelGroups 纯函数：平铺行 → 五组结构化条目（空组是 []，顺序稳定）。
func buildIntelGroups(rows []db.TaskIntel) intelGroups {
	g := intelGroups{
		Endpoint:   []intelEndpointItem{},
		Credential: []intelCredentialItem{},
		Component:  []intelComponentItem{},
		Asset:      []intelAssetItem{},
		Vuln:       []intelVulnItem{},
	}
	for _, r := range rows {
		d := decodeIntelDetail(r.Detail)
		switch r.Kind {
		case db.IntelKindEndpoint:
			method, path := splitEndpointKey(r.Key)
			hit := d.Count
			if hit <= 0 {
				hit = 1
			}
			g.Endpoint = append(g.Endpoint, intelEndpointItem{
				Key: r.Key, Method: method, Path: path,
				Hosts:         emptyIfNil(d.Hosts),
				Purpose:       intelEffectivePurpose(d),
				PurposeSource: intelEffectivePurposeSource(d),
				Params:        emptyIfNil(d.Params),
				StatusCodes:   makeIntSlice(d.StatusCodes),
				AuthRequired:  d.AuthRequired,
				HitCount:      hit,
				Evidence:      emptyIfNil(buildIntelEvidence(d)),
			})
		case db.IntelKindCredential:
			parts := strings.SplitN(r.Key, "|", 3)
			ctype, user, svc := "", "", ""
			if len(parts) > 0 {
				ctype = parts[0]
			}
			if len(parts) > 1 && parts[1] != "-" {
				user = parts[1]
			}
			if len(parts) > 2 && parts[2] != "-" {
				svc = parts[2]
			}
			// 历史脏数据过滤：抽取器早期把 JS 变量名/HTTP 头名/nmap 输出词
			// 当成账号（shown、cmd、x-forwarded-host…），且没有密文掩码。
			// 展示层直接剔除，避免任务小结里出现「口令：password for shown@…」。
			if intelCredentialIsNoise(user, svc, d.SecretMasked) {
				continue
			}
			g.Credential = append(g.Credential, intelCredentialItem{
				Key: r.Key, CredentialType: ctype, Username: user, Service: svc,
				Value: r.Value, SecretMasked: d.SecretMasked,
				WhereUsed: emptyIfNil(d.WhereUsed), Source: r.Source,
			})
		case db.IntelKindComponent:
			product, version := r.Key, ""
			if i := strings.IndexByte(r.Key, '@'); i >= 0 {
				product = r.Key[:i]
				if v := r.Key[i+1:]; v != "*" {
					version = v
				}
			}
			g.Component = append(g.Component, intelComponentItem{
				Key: r.Key, Product: product, Version: version, Value: r.Value,
			})
		case db.IntelKindAsset:
			host, port := r.Key, 0
			if i := strings.LastIndex(r.Key, ":"); i > 0 {
				host = r.Key[:i]
				port = atoiSafe(r.Key[i+1:])
			}
			g.Asset = append(g.Asset, intelAssetItem{
				Key: r.Key, Host: host, Port: port, Value: r.Value,
			})
		case db.IntelKindVuln:
			key := r.Key
			asset := ""
			if i := strings.LastIndex(key, "|"); i >= 0 {
				asset = key[i+1:]
				key = key[:i]
			}
			title := d.Title
			if title == "" {
				title = key
			}
			var fid int64
			if len(d.FindingIDs) > 0 {
				fid = d.FindingIDs[0]
			}
			g.Vuln = append(g.Vuln, intelVulnItem{
				Key: r.Key, Title: title, Severity: d.Severity, Asset: asset, FindingID: fid,
			})
		}
	}
	return g
}

// endpointItemsFromInterfaces 把按主机拆行的接口表转成任务小结页的接口条目。
// 一行主机一条（不再把 24 个主机的同名路径合成一行）；前端列不变。
func endpointItemsFromInterfaces(list []db.TaskInterface) []intelEndpointItem {
	out := make([]intelEndpointItem, 0, len(list))
	for _, it := range list {
		hosts := []string{}
		if it.Host != "" {
			hosts = append(hosts, it.Host)
		}
		auth := false
		if it.AuthRequired != nil {
			auth = *it.AuthRequired
		}
		purposeSource := "extractor"
		if it.Source == "agent" || it.Source == "manual" {
			purposeSource = "agent"
		}
		params := it.Params
		if params == nil {
			params = []string{}
		}
		paramDetails := it.ParamDetails
		if paramDetails == nil {
			paramDetails = []db.TaskInterfaceParam{}
		}
		codes := it.StatusCodes
		if codes == nil {
			codes = []int{}
		}
		key := strings.ToLower(it.Method) + " " + it.Path
		if it.Host != "" {
			key += " @" + it.Host
		}
		out = append(out, intelEndpointItem{
			Key: key, Method: it.Method, Path: it.Path, Hosts: hosts, Purpose: it.Purpose,
			PurposeSource: purposeSource, Params: params, ParamDetails: paramDetails,
			RequestExample: it.RequestExample, ResponseExample: it.ResponseExample,
			AuthDetail: it.AuthDetail, UsageNotes: it.UsageNotes, SourceEvidence: it.Evidence,
			StatusCodes: codes, AuthRequired: auth, HitCount: 1, Evidence: []intelEvidence{},
		})
	}
	return out
}

func makeIntSlice(in []int) []int {
	if in == nil {
		return []int{}
	}
	return in
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// buildTaskIntelSummary 组装任务小结头部。project_name 取不到就留空（任务
// 未挂项目或项目已删），不阻断整个响应。
func (s *Server) buildTaskIntelSummary(ctx context.Context, t *db.Task, groups intelGroups) *taskIntelSummary {
	sum := &taskIntelSummary{
		Name:   t.Name,
		Goal:   t.Goal,
		Status: t.Status,
		Counts: map[string]int{
			db.IntelKindEndpoint:   len(groups.Endpoint),
			db.IntelKindCredential: len(groups.Credential),
			db.IntelKindComponent:  len(groups.Component),
			db.IntelKindAsset:      len(groups.Asset),
			db.IntelKindVuln:       len(groups.Vuln),
			"finding":              0,
			"intent":               0,
		},
	}
	if t.ProjectID != nil && *t.ProjectID > 0 {
		sum.ProjectID = *t.ProjectID
		if p, err := s.m.pg.GetProject(*t.ProjectID); err == nil && p != nil {
			sum.ProjectName = p.Name
		}
	}
	start := t.FirstRunAt
	if start == nil {
		created := t.CreatedAt
		start = &created
	}
	sum.StartedAt = start
	sum.EndedAt = t.CompletedAt
	end := time.Now()
	if t.CompletedAt != nil {
		end = *t.CompletedAt
	}
	if d := end.Sub(*start); d > 0 {
		sum.DurationSeconds = int64(d / time.Second)
	}
	if findings, intents, err := s.m.pg.TaskIntelScopeCounts(ctx, t.ID); err == nil {
		sum.Counts["finding"] = findings
		sum.Counts["intent"] = intents
	}
	return sum
}

// taskIntelList GET /api/tasks/{id}/intel。
func (s *Server) taskIntelList(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "任务 id 无效")
		return
	}
	t, err := s.m.pg.GetTask(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t == nil {
		writeErr(w, 404, "任务不存在")
		return
	}
	rows, err := s.m.pg.TaskIntelForTask(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	groups := buildIntelGroups(rows)
	// 接口表改读按主机拆行的 task_interfaces（Worker/Planner 维护 + 抽取器兜底）；
	// 该任务没有任何接口行时保留旧 task_intel 聚合结果，兼容老数据。
	if ifaces, ierr := s.m.pg.ListTaskInterfaces(r.Context(), taskID); ierr == nil && len(ifaces) > 0 {
		groups.Endpoint = endpointItemsFromInterfaces(ifaces)
	}
	resp := taskIntelResp{
		TaskID:       taskID,
		Total:        len(rows),
		Summary:      s.buildTaskIntelSummary(r.Context(), t, groups),
		Groups:       groups,
		LegacyGroups: groupTaskIntel(rows),
	}
	if t.ProjectID == nil || *t.ProjectID <= 0 {
		resp.Hint = "该任务未挂项目：情报表只在项目内生成（跨任务比对需要项目范围）。"
	} else if len(rows) == 0 {
		resp.Hint = "暂无情报：任务收官时自动生成，也可点「重建」立即抽取。"
	}
	writeJSON(w, 200, resp)
}

// taskIntelRebuild POST /api/tasks/{id}/intel/rebuild —— 同步重建。终态钩子
// 是异步尽力而为，这里是可重试的确定性入口：先删本任务由抽取生成的旧行再重建
// （source=manual 保留），因此历史上抽错的噪声行会在这里被清掉；重复调用行数
// 与 key 集合一致（幂等），只有相对旧表真正新增的 key 才发图变更信号。
func (s *Server) taskIntelRebuild(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "任务 id 无效")
		return
	}
	var st intelBuildStats
	var err error
	if forcePurposeQuery(r) {
		st, err = s.rebuildTaskIntelForcePurpose(r.Context(), taskID)
	} else {
		st, err = s.rebuildTaskIntel(r.Context(), taskID)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// forcePurposeQuery 判断 rebuild 是否显式要求重新请求模型生成接口用途。
// 默认 false：重复 rebuild 沿用已有 purpose_source=model，不重复烧模型调用。
func forcePurposeQuery(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("force_purpose"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// intelCredentialSecret 明文查询：按凭据行（username/service/kind）在该任务
// 「测试资产」的 auth 凭据池里匹配明文。只允许任务内已登记资产上的凭据回显，
// 且仅管理员侧 UI 使用；不落日志、不进审计正文（口令不该出现在日志里）。
//
// 为什么需要它：intel.credentials 的 value/secret_masked 恒为脱敏形态（前2后2），
// UI「显示」按钮点开还是看不全（2026-12-02 用户反馈）。明文只在 assets.auth
// 凭据池里有一份，这里按 username+service 精确匹配回显。
func (s *Server) intelCredentialSecret(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "taskID")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	username := strings.ToLower(strings.TrimSpace(q.Get("username")))
	service := strings.ToLower(strings.TrimSpace(q.Get("service")))
	kind := strings.ToLower(strings.TrimSpace(q.Get("kind")))
	if username == "" {
		writeJSON(w, 200, map[string]any{"secret": ""})
		return
	}
	as := s.m.pg.Assets()
	assets, _, err := as.QueryDeclaredTaskAssets(taskID, "", 500, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secret := ""
	for _, a := range assets {
		for _, entry := range a.Auth {
			u := strings.ToLower(strings.TrimSpace(strOf(entry["username"])))
			if u == "" {
				u = strings.ToLower(strings.TrimSpace(strOf(entry["user"])))
			}
			if u != "" && u != username {
				continue
			}
			// service 匹配：凭据行的 service（host/URL）应能在该资产的
			// url/ip/domain 里找到；资产上没写 host 信息时不作为排除条件。
			if service != "" {
				hay := strings.ToLower(strOf(a.URL) + " " + strOf(a.IP) + " " + strOf(a.Domain))
				if hay != "  " && !strings.Contains(hay, service) {
					continue
				}
			}
			for _, k := range []string{"password", "secret", "token", "key", "value"} {
				if v := strOf(entry[k]); v != "" {
					secret = v
					break
				}
			}
			if secret != "" {
				break
			}
		}
		if secret != "" {
			break
		}
	}
	_ = kind
	writeJSON(w, 200, map[string]any{"secret": secret})
}

// strOf 把 map 里可能的 string/数字取成字符串（nil → ""）。
func strOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return strings.Trim(string(b), `"`)
	}
}
