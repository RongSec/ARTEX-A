package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// TaskInterface 是 task_interfaces 的一行：某任务在一台主机上的一个接口。
// 唯一键 (project_id, task_id, host, method, path) 保证同名路径在不同主机上分行，
// 同一主机同一接口重复登记只更新细节，不会膨胀。
type TaskInterface struct {
	ID              int64                  `json:"id"`
	ProjectID       int64                  `json:"project_id"`
	TaskID          int64                  `json:"task_id"`
	Host            string                 `json:"host"`
	Method          string                 `json:"method"`
	Path            string                 `json:"path"`
	URL             string                 `json:"url"`
	Purpose         string                 `json:"purpose"`
	Params          []string               `json:"params"`
	ParamDetails    []TaskInterfaceParam   `json:"param_details"`
	RequestExample  string                 `json:"request_example"`
	ResponseExample string                 `json:"response_example"`
	AuthDetail      string                 `json:"auth_detail"`
	UsageNotes      string                 `json:"usage_notes"`
	StatusCodes     []int                  `json:"status_codes"`
	AuthRequired    *bool                  `json:"auth_required,omitempty"`
	Evidence        string                 `json:"evidence"`
	Source          string                 `json:"source"`
	SourceID        *int64                 `json:"source_id,omitempty"`
	IntentID        *int64                 `json:"intent_id,omitempty"`
	Confidence      string                 `json:"confidence"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// TaskInterfaceParam 是一条参数的完整说明（参数名之外还要写清位置、类型、是否必填、
// 业务含义和示例值），让接口表能脱离原始 Swagger 文档独立看懂怎么调用。
type TaskInterfaceParam struct {
	Name        string `json:"name"`
	In          string `json:"in,omitempty"`
	Type        string `json:"type,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Description string `json:"description,omitempty"`
	Example     string `json:"example,omitempty"`
}

// NormalizeInterfaceHost 规范化接口所属主机（小写、去 scheme/path/空白、校验端口）。
// 不接受占位域名/全角冒号/含空白的畸形主机；127.0.0.1 等内网主机允许保留。
func NormalizeInterfaceHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", false
	}
	if strings.ContainsAny(h, " \t\r\n/\\@，。；：;") {
		return "", false
	}
	for _, r := range h {
		if r > 127 {
			return "", false
		}
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil || u.Host == "" {
			return "", false
		}
		h = u.Host
	}
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if h == "" {
		return "", false
	}
	host := h
	if strings.Contains(h, ":") {
		var portStr string
		var err error
		host, portStr, err = net.SplitHostPort(h)
		if err != nil {
			// 裸 IPv6 不含端口：拒绝（接口表主机统一 host 或 host:port）。
			return "", false
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port <= 0 || port > 65535 {
			return "", false
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", false
	}
	low := strings.ToLower(host)
	if low == "localhost" || low == "example.com" || strings.HasSuffix(low, ".example.com") ||
		low == "evil.example" || strings.HasSuffix(low, ".example") || low == "test.com" {
		return "", false
	}
	if net.ParseIP(host) == nil {
		if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
			return "", false
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return "", false
			}
			for _, r := range label {
				if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
					return "", false
				}
			}
		}
	}
	return h, true
}

// NormalizeInterfacePath 校验并归一化接口路径模板：折叠数字/UUID 段为 {id}，
// 去掉 query/fragment（query 参数名并入 params），拒绝根路径/探测变体/静态资源。
// 返回 path、query 参数名列表、是否合法。
func NormalizeInterfacePath(raw string) (string, []string, bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil, false
	}
	if strings.HasPrefix(strings.ToLower(p), "http://") || strings.HasPrefix(strings.ToLower(p), "https://") {
		u, err := url.Parse(p)
		if err != nil || u.Path == "" {
			return "", nil, false
		}
		p = u.RequestURI()
	}
	// 拆 query/fragment。
	query := ""
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		query = p[i+1:]
		p = p[:i]
	}
	if p == "" || !strings.HasPrefix(p, "/") || p == "/" {
		return "", nil, false
	}
	low := strings.ToLower(p)
	if strings.Contains(low, "..") || strings.Contains(low, "%2e") || strings.Contains(low, "%2f") ||
		strings.Contains(low, "\\") || strings.ContainsAny(p, " \t\r\n;`\"'<>") || strings.Contains(p, "//") {
		return "", nil, false
	}
	for _, r := range p {
		if r < 0x21 || r > 0x7e {
			return "", nil, false
		}
	}
	// 静态资源不进接口表（JS/CSS/图片/字体/sourcemap 等）。
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".bmp", ".mp4", ".pdf"} {
		if strings.HasSuffix(low, ext) {
			return "", nil, false
		}
	}
	// 至少包含一个业务字符，排除纯占位路径。
	body := strings.Trim(p, "/")
	if body == "" {
		return "", nil, false
	}
	hasWord := false
	for _, r := range body {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			hasWord = true
			break
		}
	}
	if !hasWord {
		return "", nil, false
	}
	// 拒绝 OpenAPI/Swagger 等文档入口：它们不是业务接口，不应占据接口表。
	lowPath := strings.ToLower(strings.TrimRight(p, "/"))
	for _, doc := range []string{"/openapi.json", "/swagger.json", "/swagger-ui", "/v2/api-docs", "/v3/api-docs", "/api-docs", "/redoc"} {
		if lowPath == doc || strings.HasPrefix(lowPath, doc+"/") {
			return "", nil, false
		}
	}
	// 模板路径花括号必须成对（防止抽取器把 /api/orders/{id} 截成 /api/orders/{id）。
	if strings.Count(p, "{") != strings.Count(p, "}") {
		return "", nil, false
	}
	// 统一去掉末尾斜杠（根路径已在上面拒绝），再用既有折叠规则处理数字/UUID 段。
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "", nil, false
	}
	p = foldIDPathSegments(p)
	params := []string{}
	if query != "" {
		if vals, err := url.ParseQuery(query); err == nil {
			for k := range vals {
				if k = strings.TrimSpace(k); k != "" {
					params = append(params, k)
				}
			}
		}
	}
	return p, normalizeStringList(params, 16), true
}

func normalizeStringList(in []string, max int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || len([]rune(s)) > 40 || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
		if max > 0 && len(out) >= max {
			break
		}
	}
	sort.Strings(out)
	return out
}

func normalizeStatusCodeList(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, n := range in {
		if n < 100 || n > 599 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
		if len(out) >= 12 {
			break
		}
	}
	sort.Ints(out)
	return out
}

func clipInterfaceText(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

// normalizeParamDetails 清洗参数完整说明：只保留可独立理解的调用要素，限条数与
// 单字段长度，避免把整份 Swagger 原样塞进接口表。参数顺序按名称稳定排序。
func normalizeParamDetails(in []TaskInterfaceParam) []TaskInterfaceParam {
	if len(in) == 0 {
		return []TaskInterfaceParam{}
	}
	seen := map[string]bool{}
	out := make([]TaskInterfaceParam, 0, len(in))
	for _, p := range in {
		name := clipInterfaceText(p.Name, 64)
		if name == "" || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		where := strings.ToLower(clipInterfaceText(p.In, 16))
		switch where {
		case "path", "query", "body", "header", "cookie", "form", "formdata":
		default:
			where = ""
		}
		if where == "formdata" {
			where = "form"
		}
		typ := clipInterfaceText(p.Type, 32)
		desc := clipInterfaceText(p.Description, 160)
		example := clipInterfaceText(p.Example, 80)
		if where == "" && typ == "" && desc == "" && example == "" {
			continue
		}
		out = append(out, TaskInterfaceParam{
			Name: name, In: where, Type: typ, Required: p.Required,
			Description: desc, Example: example,
		})
		if len(out) >= 30 {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// ValidateTaskInterface 校验并归一化一条接口记录（纯函数）。错误信息给 agent 看，
// 说明具体哪个字段不合规，便于它修正后重新登记。
func ValidateTaskInterface(rec TaskInterface) (TaskInterface, error) {
	rec.Host = strings.TrimSpace(rec.Host)
	if h, ok := NormalizeInterfaceHost(rec.Host); ok {
		rec.Host = h
	} else if rec.URL != "" {
		if u, err := url.Parse(strings.TrimSpace(rec.URL)); err == nil && u.Host != "" {
			if h2, ok2 := NormalizeInterfaceHost(u.Host); ok2 {
				rec.Host = h2
			}
		}
	}
	if rec.Host == "" {
		return rec, fmt.Errorf("host 必填且必须是真实主机（IP 或域名，可带端口；不接受 localhost/example.com 等占位主机）")
	}
	m := strings.ToLower(strings.TrimSpace(rec.Method))
	switch m {
	case "get", "post", "put", "patch", "delete", "head", "options":
	default:
		return rec, fmt.Errorf("method 必须是 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS 之一（不接受 any 或组合写法）")
	}
	rec.Method = m
	path, queryParams, ok := NormalizeInterfacePath(rec.Path)
	if !ok {
		return rec, fmt.Errorf("path 不合规：需以 / 开头，不能是根路径、静态资源、路径穿越/探测变体或含全角/空白字符")
	}
	rec.Path = path
	if strings.TrimSpace(rec.URL) == "" {
		rec.URL = "http://" + rec.Host + rec.Path
	}
	if len([]rune(rec.URL)) > 500 {
		rec.URL = string([]rune(rec.URL)[:500])
	}
	purpose := strings.Join(strings.Fields(strings.TrimSpace(rec.Purpose)), " ")
	lowP := strings.ToLower(purpose)
	if purpose == "" || lowP == "用途不明" || lowP == "未知" || lowP == "unknown" || lowP == "n/a" {
		return rec, fmt.Errorf("purpose 必填：用 4-40 字自然中文说明这个接口的业务用途（如“查询订单列表”“提交报销申请”），不能写“用途不明/未知”")
	}
	if strings.Contains(lowP, "http://") || strings.Contains(lowP, "https://") || strings.Contains(lowP, "/") {
		return rec, fmt.Errorf("purpose 写业务用途，不要写 URL、路径或域名")
	}
	if n := utf8.RuneCountInString(purpose); n < 2 {
		return rec, fmt.Errorf("purpose 太短：至少 2 个汉字说明业务用途")
	} else if n > 60 {
		purpose = string([]rune(purpose)[:60])
	}
	rec.Purpose = purpose
	rec.ParamDetails = normalizeParamDetails(rec.ParamDetails)
	params := append([]string{}, rec.Params...)
	for _, p := range rec.ParamDetails {
		params = append(params, p.Name)
	}
	params = append(params, queryParams...)
	rec.Params = normalizeStringList(params, 16)
	rec.StatusCodes = normalizeStatusCodeList(rec.StatusCodes)
	rec.RequestExample = clipInterfaceText(rec.RequestExample, 600)
	rec.ResponseExample = clipInterfaceText(rec.ResponseExample, 500)
	rec.AuthDetail = clipInterfaceText(rec.AuthDetail, 200)
	rec.UsageNotes = clipInterfaceText(rec.UsageNotes, 400)
	ev := strings.Join(strings.Fields(strings.TrimSpace(rec.Evidence)), " ")
	if n := utf8.RuneCountInString(ev); n > 300 {
		ev = string([]rune(ev)[:300])
	}
	rec.Evidence = ev
	rec.Source = strings.ToLower(strings.TrimSpace(rec.Source))
	if rec.Source == "" {
		rec.Source = "agent"
	}
	rec.Confidence = strings.ToLower(strings.TrimSpace(rec.Confidence))
	switch rec.Confidence {
	case "observed", "inferred":
	default:
		rec.Confidence = "observed"
	}
	return rec, nil
}

const taskInterfaceCols = `id, project_id, task_id, host, method, path, url, purpose, params, param_details,
	request_example, response_example, auth_detail, usage_notes, status_codes,
	auth_required, evidence, source, source_id, intent_id, confidence, created_at, updated_at`

func scanTaskInterface(sc interface{ Scan(...any) error }) (TaskInterface, error) {
	var r TaskInterface
	var paramsRaw, paramDetailsRaw, statusRaw []byte
	var auth sql.NullBool
	var sourceID, intentID sql.NullInt64
	err := sc.Scan(&r.ID, &r.ProjectID, &r.TaskID, &r.Host, &r.Method, &r.Path, &r.URL, &r.Purpose,
		&paramsRaw, &paramDetailsRaw, &r.RequestExample, &r.ResponseExample, &r.AuthDetail, &r.UsageNotes,
		&statusRaw, &auth, &r.Evidence, &r.Source, &sourceID, &intentID, &r.Confidence,
		&r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	_ = json.Unmarshal(paramsRaw, &r.Params)
	_ = json.Unmarshal(paramDetailsRaw, &r.ParamDetails)
	_ = json.Unmarshal(statusRaw, &r.StatusCodes)
	if r.Params == nil {
		r.Params = []string{}
	}
	if r.ParamDetails == nil {
		r.ParamDetails = []TaskInterfaceParam{}
	}
	if r.StatusCodes == nil {
		r.StatusCodes = []int{}
	}
	if auth.Valid {
		v := auth.Bool
		r.AuthRequired = &v
	}
	if sourceID.Valid {
		v := sourceID.Int64
		r.SourceID = &v
	}
	if intentID.Valid {
		v := intentID.Int64
		r.IntentID = &v
	}
	return r, nil
}

// UpsertTaskInterface 幂等写入一条按主机拆行的接口；重复登记只补全/更新细节。
// 返回写入后的行、是否新插入。source=agent 的字段优先于抽取器自动补的行。
func (d *DB) UpsertTaskInterface(ctx context.Context, projectID, taskID int64, rec TaskInterface) (TaskInterface, bool, error) {
	if projectID <= 0 || taskID <= 0 {
		return rec, false, fmt.Errorf("task interface: project/task id required")
	}
	rec, err := ValidateTaskInterface(rec)
	if err != nil {
		return rec, false, err
	}
	paramsJSON, _ := json.Marshal(rec.Params)
	paramDetailsJSON, _ := json.Marshal(rec.ParamDetails)
	statusJSON, _ := json.Marshal(rec.StatusCodes)
	var authArg any
	if rec.AuthRequired != nil {
		authArg = *rec.AuthRequired
	}
	var srcID, intentArg any
	if rec.SourceID != nil {
		srcID = *rec.SourceID
	}
	if rec.IntentID != nil {
		intentArg = *rec.IntentID
	}
	var out TaskInterface
	var inserted bool
	err = d.QueryRowContext(ctx, `
INSERT INTO task_interfaces(project_id, task_id, host, method, path, url, purpose, params, param_details,
                           request_example, response_example, auth_detail, usage_notes, status_codes,
                           auth_required, evidence, source, source_id, intent_id, confidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
ON CONFLICT (project_id, task_id, host, method, path) DO UPDATE
SET url = CASE WHEN EXCLUDED.url <> '' THEN EXCLUDED.url ELSE task_interfaces.url END,
    purpose = CASE WHEN EXCLUDED.purpose <> '' AND (task_interfaces.purpose = '' OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.purpose ELSE task_interfaces.purpose END,
    params = CASE WHEN jsonb_array_length(EXCLUDED.params) > 0 AND (jsonb_array_length(task_interfaces.params) = 0 OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.params ELSE task_interfaces.params END,
    param_details = CASE WHEN jsonb_array_length(EXCLUDED.param_details) > 0 AND (jsonb_array_length(task_interfaces.param_details) = 0 OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.param_details ELSE task_interfaces.param_details END,
    request_example = CASE WHEN EXCLUDED.request_example <> '' AND (task_interfaces.request_example = '' OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.request_example ELSE task_interfaces.request_example END,
    response_example = CASE WHEN EXCLUDED.response_example <> '' AND (task_interfaces.response_example = '' OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.response_example ELSE task_interfaces.response_example END,
    auth_detail = CASE WHEN EXCLUDED.auth_detail <> '' AND (task_interfaces.auth_detail = '' OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.auth_detail ELSE task_interfaces.auth_detail END,
    usage_notes = CASE WHEN EXCLUDED.usage_notes <> '' AND (task_interfaces.usage_notes = '' OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.usage_notes ELSE task_interfaces.usage_notes END,
    status_codes = CASE WHEN jsonb_array_length(EXCLUDED.status_codes) > 0 AND (jsonb_array_length(task_interfaces.status_codes) = 0 OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.status_codes ELSE task_interfaces.status_codes END,
    auth_required = COALESCE(EXCLUDED.auth_required, task_interfaces.auth_required),
    evidence = CASE WHEN EXCLUDED.evidence <> '' AND (task_interfaces.evidence = '' OR task_interfaces.source <> 'agent' OR EXCLUDED.source = 'agent') THEN EXCLUDED.evidence ELSE task_interfaces.evidence END,
    source = CASE WHEN EXCLUDED.source = 'agent' AND task_interfaces.source <> 'agent' THEN 'agent' ELSE task_interfaces.source END,
    source_id = COALESCE(EXCLUDED.source_id, task_interfaces.source_id),
    intent_id = COALESCE(EXCLUDED.intent_id, task_interfaces.intent_id),
    confidence = CASE WHEN EXCLUDED.confidence <> '' THEN EXCLUDED.confidence ELSE task_interfaces.confidence END,
    updated_at = now()
RETURNING `+taskInterfaceCols+`, (xmax = 0)`, projectID, taskID, rec.Host, rec.Method, rec.Path, rec.URL, rec.Purpose,
		string(paramsJSON), string(paramDetailsJSON), rec.RequestExample, rec.ResponseExample, rec.AuthDetail, rec.UsageNotes,
		string(statusJSON), authArg, rec.Evidence, rec.Source, srcID, intentArg, rec.Confidence).
		Scan(&out.ID, &out.ProjectID, &out.TaskID, &out.Host, &out.Method, &out.Path, &out.URL, &out.Purpose,
			&paramsJSON, &paramDetailsJSON, &out.RequestExample, &out.ResponseExample, &out.AuthDetail, &out.UsageNotes,
			&statusJSON, &authArg, &out.Evidence, &out.Source, &srcID, &intentArg, &out.Confidence,
			&out.CreatedAt, &out.UpdatedAt, &inserted)
	if err != nil {
		return out, false, err
	}
	_ = json.Unmarshal(paramsJSON, &out.Params)
	_ = json.Unmarshal(paramDetailsJSON, &out.ParamDetails)
	_ = json.Unmarshal(statusJSON, &out.StatusCodes)
	if out.Params == nil {
		out.Params = []string{}
	}
	if out.ParamDetails == nil {
		out.ParamDetails = []TaskInterfaceParam{}
	}
	if out.StatusCodes == nil {
		out.StatusCodes = []int{}
	}
	if b, ok := authArg.(bool); ok {
		out.AuthRequired = &b
	}
	out.SourceID = rec.SourceID
	out.IntentID = rec.IntentID
	return out, inserted, nil
}

// ListTaskInterfaces 返回某任务的接口表（按主机、路径、方法排序）。
func (d *DB) ListTaskInterfaces(ctx context.Context, taskID int64) ([]TaskInterface, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT `+taskInterfaceCols+` FROM task_interfaces WHERE task_id=$1 ORDER BY host, path, method, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskInterface
	for rows.Next() {
		r, err := scanTaskInterface(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AllTaskInterfaces 返回全量接口表行（构建内存特征索引用）。
func (d *DB) AllTaskInterfaces(ctx context.Context) ([]TaskInterface, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+taskInterfaceCols+` FROM task_interfaces ORDER BY task_id, host, path, method, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskInterface
	for rows.Next() {
		r, err := scanTaskInterface(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceExtractedTaskInterfaces 用抽取结果重建某任务的自动接口行：删 source='extractor'
// 的旧行后写入新行；source='agent' 的登记行保留且字段优先（Upsert 冲突规则兜底）。
func (d *DB) ReplaceExtractedTaskInterfaces(ctx context.Context, projectID, taskID int64, recs []TaskInterface) (int, error) {
	if projectID <= 0 || taskID <= 0 {
		return 0, nil
	}
	if _, err := d.ExecContext(ctx, `DELETE FROM task_interfaces WHERE project_id=$1 AND task_id=$2 AND source='extractor'`, projectID, taskID); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range recs {
		r.Source = "extractor"
		if _, _, err := d.UpsertTaskInterface(ctx, projectID, taskID, r); err == nil {
			n++
		}
	}
	return n, nil
}

// FindHintNodeByKey 按 hint_key 查任务图上已写入的提示节点（幂等去重用）。
func (d *DB) FindHintNodeByKey(ctx context.Context, taskID int64, hintKey string) (int64, error) {
	if taskID <= 0 || strings.TrimSpace(hintKey) == "" {
		return 0, nil
	}
	var id int64
	err := d.QueryRowContext(ctx, `
SELECT en.id FROM exploration_nodes en
JOIN tasks t ON t.exploration_id = en.exploration_id
WHERE t.id=$1 AND en.kind='hint'
  AND COALESCE(en.state,'') NOT IN ('deleted','dismissed')
  AND en.payload->>'hint_key' = $2
ORDER BY en.id DESC LIMIT 1`, taskID, hintKey).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// SaveReaderJudgeAudit 留存一次裁判的有界视图与判定，供验收/复盘追溯。
func (d *DB) SaveReaderJudgeAudit(ctx context.Context, projectID, taskID, candID int64, viewA, viewB string, verdict any) error {
	raw, _ := json.Marshal(verdict)
	_, err := d.ExecContext(ctx, `
INSERT INTO reader_judge_audits(project_id, task_id, candidate_task_id, view_a, view_b, verdict)
VALUES ($1,$2,$3,$4,$5,$6)`, projectID, taskID, candID, viewA, viewB, string(raw))
	return err
}
