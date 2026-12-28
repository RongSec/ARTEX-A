package db

import (
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// TaskScope is one row of a task's test scope — the coverage denominator and the
// per-task authorization edge. Rows come either from insertAssets (source='auto',
// conservative, one per explicitly-inserted asset) or from the add_task_scope tool
// (source='agent', for company / domain / network / ICP / keyword scope).
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	// State 是范围审批状态：approved 才进入 egress allowlist 与覆盖度分母；
	// pending 等待人工审批；rejected 被拒绝。存量行默认 approved。
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// ExactOnly 为 true 表示人工只批准了“精确值”（不按 standard 策略扩根域 /24）。
	ExactOnly bool `json:"exact_only,omitempty"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.0.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored. taskID<=0 or empty kind → no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	state := ts.State
	if state == "" {
		state = ScopeStateApproved
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason, state)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''),$9)
ON CONFLICT DO NOTHING`
	var (
		result sql.Result
		err    error
	)
	if s.tx != nil {
		result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason, state)
	} else {
		result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason, state)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// AddAutoScope records the conservative task scope implied by ONE explicitly-inserted
// asset item (source='auto'). MUST be called only from insertAssets' top-level loop —
// never from a db-layer side effect (linkHostAssets), so派生资产不会盲目扩大范围。
// Rule: scope granularity follows the asset's own type. taskID<=0 → no-op.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	switch assetType {
	case "root_domain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "root_domain", Domain: d})
		}
	case "subdomain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: d})
		}
	case "service":
		// 服务＝一个具体 URL（scheme+host+port+path）。它就是「最小范围」本身：
		// 把它降级成 IP/子域等于放大授权面。scope 里保留完整 URL。
		host := domain
		u := normalizeURL(rawURL)
		if host == "" && u != "" {
			host, _, _ = parseURL(u)
		}
		host = DomainKey(host)
		if host == "" {
			return nil
		}
		return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "service", Domain: host, Value: u})
	case "endpoint":
		// 接口不是授权边界：扫到一个路径就写一行 scope，会把 1000 个接口变成
		// 1000 行「范围」，也会让人误以为每个路径都是独立授权。接口归情报表。
		return nil
	case "ip":
		if c := ipToHostCIDR(ip); c != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
		}
	}
	return nil
}

// buildAgentScope 解析并归一化一条 (kind,value) 范围但不写库。source 为空按 agent。
func (s *AssetStore) buildAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID <= 0 {
		return ts, fmt.Errorf("需要 task_id")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value 不能为空")
	}
	switch kind {
	case "company":
		if s.company == nil {
			return ts, fmt.Errorf("company store 未启用")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company 不存在: %s（先用 list_companies 确认，或建好企业）", value)
		}
		ts.CompanyID = &comp.ID
		ts.CompanyName = comp.Name
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return ts, fmt.Errorf("无效根域: %s", value)
		}
		ts.Domain = root
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return ts, fmt.Errorf("无效子域: %s", value)
		}
		ts.Domain = d
	case "ip", "cidr":
		v := value
		if !strings.Contains(v, "/") {
			v = ipToHostCIDR(stripHostPort(v))
			ts.Kind = "ip"
		} else {
			ts.Kind = "cidr"
		}
		if v == "" {
			return ts, fmt.Errorf("无效 ip/cidr: %s", value)
		}
		if _, _, err := net.ParseCIDR(v); err != nil {
			return ts, fmt.Errorf("无效 ip/cidr: %s", value)
		}
		ts.Net = v
	case "service", "url":
		// 目标是 URL 时必须按 URL 登记：scheme/host/port/path 都是用户明确给出的
		// 边界，降级成 ip 会把范围放大到「这个 IP 的所有端口和路径」。
		u := normalizeURL(value)
		host, _, _ := parseURL(u)
		if host == "" {
			return ts, fmt.Errorf("无效 URL: %s（示例 https://host:8443/path）", value)
		}
		ts.Kind = "service"
		ts.Domain = DomainKey(host)
		ts.Value = u
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	default:
		return ts, fmt.Errorf("不支持的 kind: %s（company/root_domain/subdomain/service/ip/cidr/icp/keyword）", kind)
	}
	return ts, nil
}

// AddAgentScope parses a (kind,value) pair and records it as task scope.
// source is "agent" when called from an LLM tool, "manual" from the UI.
// 这是不经过审批策略的兼容入口（直接 approved）；需要基线/策略判定的调用方使用 AddAgentScopeWithPolicy。
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	ts, err := s.buildAgentScope(taskID, kind, value, reason, source)
	if err != nil {
		return ts, err
	}
	ts.State = ScopeStateApproved
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	if _, err := s.EnsureScopeTargetAsset(taskID, &ts); err != nil {
		return ts, err
	}
	return ts, nil
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Returns whether a row was actually deleted.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.state,'approved'), COALESCE(ts.reason,''), COALESCE(ts.exact_only,false)
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.State, &t.Reason, &t.ExactOnly); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's rough asset test coverage — a reference figure for the agent,
// NOT a precise metric. Denominator = assets matching any active task_scope row;
// Tested = those anchored to at least one fact node in the exploration.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // 资产覆盖度功能是否开启；false 时其余字段为零值
	ScopeRows   int              `json:"scope_rows"`  // 0 → 范围未锚定
	Denominator int              `json:"denominator"` // 范围内资产数
	Tested      int              `json:"tested"`      // 已测(约)
	Pct         *float64         `json:"pct"`         // 覆盖度；分母 0 时 null
	ByType      []CoverageByType `json:"by_type"`     // 按资产类型的 总数/已测
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). Missing row / error → true (fail open to the default),
// so unknown/legacy tasks keep the historical behavior. taskID<=0 → true.
func (s *AssetStore) CoverageEnabled(taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	var enabled bool
	if err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return true
	}
	return enabled
}

// taskScopeServicePortSQL extracts the effective port of a URL-shaped task_scope.value.
// Explicit :port wins; http/https default to 80/443; other schemes without a port are 0.
const taskScopeServicePortSQL = `COALESCE(
	NULLIF(substring(COALESCE(ts.value,'') FROM '://(?:\\[[^]]+\\]|[^/:?#]+):([0-9]+)'), '')::int,
	CASE
		WHEN lower(COALESCE(ts.value,'')) LIKE 'https://%' THEN 443
		WHEN lower(COALESCE(ts.value,'')) LIKE 'http://%' THEN 80
		ELSE 0
	END
)`

// taskScopeAssetMatchSQL is the single scope→asset membership predicate shared by
// coverage, untested backlog, list_assets, graph views and scope-gap checks.
// In particular, kind='service' matches the exact URL or any service/endpoint on
// the same host:port (and path prefix when the URL carries a path) — this is the
// "approved URL/port scope actually enters test coverage" contract.
const taskScopeAssetMatchSQL = `(
	 (ts.kind='company'     AND a.company_id = ts.company_id)
  OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
  OR (ts.kind='subdomain'   AND a.domain = ts.domain)
  OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain)))
  OR (ts.kind IN ('service','url') AND (
       lower(COALESCE(a.url,'')) = lower(COALESCE(ts.value,''))
    OR (
         a.type IN ('service','endpoint')
         AND (a.domain = ts.domain OR a.ip = ts.domain)
         AND a.port = ` + taskScopeServicePortSQL + `
         AND (
              COALESCE(ts.value,'') !~ '^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+/.+'
           OR lower(COALESCE(a.url,'')) LIKE lower(rtrim(COALESCE(ts.value,''),'/')) || '/%'
         )
       )
  ))
  OR (ts.kind='icp' AND (
       lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
       OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
     ))
)`

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID.
const covTargetCTE = `
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND COALESCE(ts.state,'approved')='approved' AND ` + taskScopeAssetMatchSQL + `
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND COALESCE(state,'approved')='approved'`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p, _ := parseURL(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{} // root domain → node key
	subByDomain := map[string]string{}  // subdomain    → node key
	ipByAddr := map[string]string{}     // ip literal   → node key
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}
	companyIDs := map[int64]bool{} // referenced company ids (need a node)

	add := func(n CoverageGraphNode) *CoverageGraphNode {
		if _, ok := byKey[n.Key]; ok {
			return byKey[n.Key]
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	for rows.Next() {
		var n CoverageGraphNode
		var companyID int64
		if err := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		p := add(n)
		switch n.Kind {
		case "root_domain":
			if n.Domain != "" {
				rootByDomain[n.Domain] = p.Key
			}
		case "subdomain":
			if n.Domain != "" {
				subByDomain[n.Domain] = p.Key
			}
		case "ip":
			if n.IP != "" {
				ipByAddr[n.IP] = p.Key
			}
		case "service":
			host, port := hostPortOf(p)
			if host != "" {
				svcByHost[host] = p.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
			}
		}
		if companyID > 0 {
			companyIDs[companyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Connector root domains: any subdomain whose root domain is not itself an
	// in-scope node. Pull the real asset row if one exists (so the drawer shows
	// real detail), else synthesize a bare "r:<domain>" placeholder. Both gray.
	missingRoots := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var id, companyID int64
		err := s.db.QueryRow(`SELECT id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=$1 LIMIT 1`, root).Scan(&id, &companyID)
		var node CoverageGraphNode
		if err == nil && id > 0 {
			node = CoverageGraphNode{Key: assetKey(id), Kind: "root_domain", AssetID: id,
				CompanyID: companyID, Domain: root, Label: root}
			if companyID > 0 {
				companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		add(node)
		rootByDomain[root] = node.Key
	}

	// Company nodes for every referenced company id — always gray context.
	for id := range companyIDs {
		key := companyKey(id)
		if _, ok := byKey[key]; ok {
			continue
		}
		var name string
		if err := s.db.QueryRow(`SELECT name FROM companies WHERE id=$1`, id).Scan(&name); err != nil {
			continue
		}
		add(CoverageGraphNode{Key: key, Kind: "company", CompanyID: id,
			Label: name, AssetID: 0})
	}

	// Derived containment edges (only when the parent node exists).
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := byKey[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			link(n.Key, firstOf(subByDomain[n.Domain], ipByAddr[n.IP], rootByDomain[n.RootDomain]))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := firstOf(
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], subByDomain[n.Domain], ipByAddr[host], ipByAddr[n.IP],
				rootByDomain[n.RootDomain])
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	_ = s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total)
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			return nil, total, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// ---------------------------------------------------------------------------
// Approved scope → concrete asset materialization and scope-gap detection
// (aligned with Pojun's RegisterTaskAssetScopes: an approved scope must become
// a real, countable coverage target instead of a table-only allowlist row).
// ---------------------------------------------------------------------------

// ScopeGap is an explicitly approved task_scope row (added by the planner or a
// human — not auto-expanded from baseline) that still has zero in-scope assets
// or zero fact-anchored tested assets in this task.
type ScopeGap struct {
	ScopeID int64  `json:"scope_id"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Total   int    `json:"total"`
	Tested  int    `json:"tested"`
}

// EnsureScopeTargetAsset makes sure an approved concrete scope has an asset row
// that the shared scope→asset predicate can match, so it enters coverage,
// list_assets/list_untested_assets and the planner's scope-gap view. Idempotent;
// returns the newly created asset id (0 when already matched or not applicable).
func (s *AssetStore) EnsureScopeTargetAsset(taskID int64, ts *TaskScope) (int64, error) {
	if taskID <= 0 || ts == nil {
		return 0, nil
	}
	if ts.State == "" {
		ts.State = ScopeStateApproved
	}
	if ts.State != ScopeStateApproved {
		return 0, nil
	}
	switch ts.Kind {
	case "service", "url", "root_domain", "subdomain", "ip":
	default:
		return 0, nil
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.ensureScopeTargetAsset(taskID, ts)
		})
	}
	return s.ensureScopeTargetAsset(taskID, ts)
}

func (s *AssetStore) scopeQueryRow(query string, args ...any) *sql.Row {
	if s.tx != nil {
		return s.tx.QueryRow(query, args...)
	}
	return s.db.QueryRow(query, args...)
}

func (s *AssetStore) ensureScopeTargetAsset(taskID int64, ts *TaskScope) (int64, error) {
	if ts.ID <= 0 {
		// Legacy AddAgentScope callers may pass a struct without its row id; resolve
		// it from the identity columns so the same predicate can be evaluated.
		var id int64
		err := s.scopeQueryRow(`SELECT id FROM task_scope
WHERE task_id=$1 AND kind=$2
  AND COALESCE(domain,'')=$3 AND COALESCE(net::text,'')=$4 AND COALESCE(value,'')=$5
ORDER BY id LIMIT 1`,
			taskID, ts.Kind, ts.Domain, ts.Net, ts.Value).Scan(&id)
		if err != nil {
			if err == sql.ErrNoRows {
				return 0, nil
			}
			return 0, err
		}
		ts.ID = id
	}
	var assetID int64
	var err error
	switch ts.Kind {
	case "service", "url":
		raw := normalizeURL(strings.TrimSpace(ts.Value))
		if raw == "" {
			return 0, nil
		}
		host, port, _ := parseURL(raw)
		if host == "" || port <= 0 {
			return 0, nil
		}
		scheme := ""
		if i := strings.Index(raw, "://"); i > 0 {
			scheme = strings.ToLower(raw[:i])
		}
		if scheme == "http" || scheme == "https" {
			// Do not pass IP here: UpsertHTTPService would record the scope-declared
			// port as an open port on the IP asset before any probe confirms it.
			assetID, err = s.UpsertHTTPService(UpsertHTTPServiceReq{URL: raw, TaskID: taskID})
		} else if scheme != "" {
			assetID, err = s.UpsertOtherService(UpsertOtherServiceReq{
				Domain: host, Port: port, ServiceName: scheme, URL: raw, TaskID: taskID,
			})
		}
	case "root_domain":
		domain := DomainKey(ts.Domain)
		if domain == "" {
			return 0, nil
		}
		assetID, err = s.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: taskID})
	case "subdomain":
		domain := DomainKey(ts.Domain)
		if domain == "" {
			return 0, nil
		}
		assetID, err = s.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, TaskID: taskID})
	case "ip":
		ip := strings.TrimSpace(ts.Net)
		if i := strings.IndexByte(ip, '/'); i >= 0 {
			ip = ip[:i]
		}
		if ip == "" {
			ip = strings.TrimSpace(ts.Domain)
		}
		if net.ParseIP(ip) == nil {
			return 0, nil
		}
		assetID, err = s.UpsertIP(UpsertIPReq{IP: ip, TaskID: taskID})
	}
	if err != nil || assetID <= 0 {
		return 0, err
	}
	// Make the approved scope target visible in the task's "测试资产" card:
	// attach the concrete asset to the task and mark the link source='scope'.
	// Existing task/manual/scope links are left untouched (idempotent); generic
	// system/agent links are upgraded so approved auto/manual scope targets show
	// up here just like planner add_task_scope additions in Pojun.
	var linked bool
	var source string
	err = s.scopeQueryRow(`SELECT $2 = ANY(a.task_ids), COALESCE(l.source,'')
FROM assets a
LEFT JOIN task_asset_links l ON l.task_id=$2 AND l.asset_id=a.id
WHERE a.id=$1`, assetID, taskID).Scan(&linked, &source)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, nil
		}
		return 0, err
	}
	if linked && (source == "task" || source == "manual" || source == scopeTaskAssetSource) {
		return 0, nil
	}
	if !linked {
		if _, err := s.scopeExec(`UPDATE assets
SET task_ids = CASE WHEN $1 = ANY(task_ids) THEN task_ids ELSE array_append(task_ids, $1) END
WHERE id=$2`, taskID, assetID); err != nil {
			return 0, err
		}
	}
	if err := s.SetTaskAssetSource(taskID, assetID, scopeTaskAssetSource, scopeTaskAssetSummary, nil); err != nil {
		return 0, err
	}
	return assetID, nil
}

func (s *AssetStore) scopeExec(query string, args ...any) (sql.Result, error) {
	if s.tx != nil {
		return s.tx.Exec(query, args...)
	}
	return s.db.Exec(query, args...)
}

// ListApprovedScopeGaps returns explicitly approved scopes (source agent/manual)
// with zero matched assets or zero fact-anchored tested assets for taskID.
// Auto/baseline scopes are excluded: routine discovery expansion must not block
// goal completion, while planner/human-approved scope rows must be exercised.
func (s *AssetStore) ListApprovedScopeGaps(taskID int64, limit int) ([]ScopeGap, int, error) {
	if taskID <= 0 {
		return nil, 0, nil
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`
WITH tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id AND en.kind = 'fact'
  JOIN tasks t ON t.exploration_id = en.exploration_id AND t.id = $1
)
SELECT ts.id, ts.kind,
       COALESCE(NULLIF(ts.value,''), NULLIF(ts.domain,''), COALESCE(ts.net::text,''), '') AS label,
       count(a.id) AS total,
       count(a.id) FILTER (WHERE a.id IN (SELECT asset_id FROM tested)) AS tested,
       count(*) OVER () AS gap_total
FROM task_scope ts
LEFT JOIN assets a ON `+taskScopeAssetMatchSQL+`
WHERE ts.task_id = $1
  AND COALESCE(ts.state,'approved') = 'approved'
  AND COALESCE(ts.source,'') IN ('agent','manual')
  AND ts.kind IN ('service','url','root_domain','subdomain','ip','cidr')
GROUP BY ts.id, ts.kind, ts.value, ts.domain, ts.net
HAVING count(a.id) = 0
    OR count(a.id) FILTER (WHERE a.id IN (SELECT asset_id FROM tested)) = 0
ORDER BY ts.id
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	gaps := []ScopeGap{}
	total := 0
	for rows.Next() {
		var g ScopeGap
		var gapTotal int
		if err := rows.Scan(&g.ScopeID, &g.Kind, &g.Value, &g.Total, &g.Tested, &gapTotal); err != nil {
			return nil, 0, err
		}
		total = gapTotal
		gaps = append(gaps, g)
	}
	return gaps, total, rows.Err()
}

// EnsureApprovedScopeAssets backfills concrete target assets for explicit
// approved scopes created before scope materialization existed (e.g. #1066's
// ten service URL scopes). Safe to call on every startup: matched scopes are
// no-ops; only missing assets are created.
func (s *AssetStore) EnsureApprovedScopeAssets() (int, error) {
	rows, err := s.db.Query(`SELECT ts.id, ts.task_id, ts.kind,
       COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.value,''),
       COALESCE(ts.state,'approved'), COALESCE(ts.source,''), COALESCE(ts.reason,'')
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id AND t.deleted_at IS NULL
WHERE COALESCE(ts.state,'approved') = 'approved'
  AND COALESCE(ts.source,'') IN ('agent','manual')
  AND ts.kind IN ('service','url','root_domain','subdomain','ip')
ORDER BY ts.id`)
	if err != nil {
		return 0, err
	}
	var scopes []TaskScope
	for rows.Next() {
		var ts TaskScope
		if err := rows.Scan(&ts.ID, &ts.TaskID, &ts.Kind, &ts.Domain, &ts.Net, &ts.Value, &ts.State, &ts.Source, &ts.Reason); err != nil {
			rows.Close()
			return 0, err
		}
		scopes = append(scopes, ts)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	created := 0
	for i := range scopes {
		id, err := s.EnsureScopeTargetAsset(scopes[i].TaskID, &scopes[i])
		if err != nil {
			return created, err
		}
		if id > 0 {
			created++
		}
	}
	return created, nil
}
