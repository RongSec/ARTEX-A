package db

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// 范围审批状态（task_scope.state）。
const (
	ScopeStateApproved = "approved"
	ScopeStatePending  = "pending"
	ScopeStateRejected = "rejected"
)

// 范围扩张审批策略（scope_auto_approve）。
//   - standard（标准，默认）：基线内自动扩张；域名扩张到根域，IPv4 单 IP 扩张到 /24，
//     显式 CIDR 原样保留；无显式端口时允许全端口。
//   - strict（严格）：仅给定域名 / 当前 IP；显式 CIDR 原样保留；无显式端口时允许全端口。
//   - 两种策略下，输入若带显式端口（http://host:port 或 host:port），仅允许该 host:port。
const (
	ScopeAutoApproveStandard = "standard"
	ScopeAutoApproveStrict   = "strict"
)

// 兼容别名：只用于旧代码引用编译过渡，实际值已收敛到 standard/strict。
const (
	ScopeAutoApproveCovered = ScopeAutoApproveStandard
	ScopeAutoApproveOff     = ScopeAutoApproveStrict
	ScopeAutoApproveAll     = ScopeAutoApproveStandard
)

// ScopeWorkerAutoExpandEnabled 报告该策略下 worker 是否允许按基线自动登记资产。
// standard/strict 都只允许登记“基线内”的目标；区别在于基线扩张宽度，而不是是否允许登记。
func ScopeWorkerAutoExpandEnabled(policy string) bool {
	_ = policy
	return true
}

// NormalizeScopeAutoApprove 归一化策略枚举；旧存储值按语义迁移：
// all/covered -> standard，off -> strict；空值/未知值默认 standard。
func NormalizeScopeAutoApprove(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ScopeAutoApproveStrict, "off":
		return ScopeAutoApproveStrict
	case ScopeAutoApproveStandard, "covered", "all":
		return ScopeAutoApproveStandard
	default:
		return ScopeAutoApproveStandard
	}
}

// NormalizeScopeAutoApproveOverride 归一化任务/项目级覆盖值。
// 空串表示继承上层（任务→项目→系统全局）；仅接受 standard/strict，旧 all/covered/off 明确拒绝。
func NormalizeScopeAutoApproveOverride(raw string) (value string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", true
	case ScopeAutoApproveStandard:
		return ScopeAutoApproveStandard, true
	case ScopeAutoApproveStrict:
		return ScopeAutoApproveStrict, true
	default:
		return "", false
	}
}

// ScopeRuleSet 是任务允许范围展开后的网络规则集合（由显式端口规则与无端口
// 扩张规则组成）。语义：Hosts/RootDomains/CIDRs 为无端口限制（全端口）；
// HostPorts 为显式端口限制（只允许列出的端口）。同一 host 同时命中无限制
// 规则与端口限制时，无限制规则优先（例如任务单独给出 IP 1.1.1.1 时，不应
// 被另一个 service URL 的端口钉死）。
type ScopeRuleSet struct {
	Hosts       []string
	RootDomains []string
	CIDRs       []string
	HostPorts   map[string][]int
}

func (rs *ScopeRuleSet) ensure() {
	if rs.HostPorts == nil {
		rs.HostPorts = map[string][]int{}
	}
}

// AddAsset 按策略展开一条资产记录。
func (rs *ScopeRuleSet) AddAsset(policy, typ, domain, rawURL, ip string) {
	rs.addInput(policy, typ, domain, rawURL, ip, "")
}

// AddScope 按策略展开一条 task_scope 记录。
func (rs *ScopeRuleSet) AddScope(policy, kind, domain, netStr, value string) {
	rs.addInput(policy, kind, domain, value, "", netStr)
}

func (rs *ScopeRuleSet) addInput(policy, kind, domain, rawURL, ip, netStr string) {
	if rs == nil {
		return
	}
	rs.ensure()
	pol := NormalizeScopeAutoApprove(policy)
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "root_domain", "subdomain", "domain":
		raw := strings.TrimSpace(domain)
		if raw == "" {
			raw = strings.TrimSpace(rawURL)
		}
		host, port, hasPort := parseScopeTarget(raw, "")
		if host == "" {
			return
		}
		rs.addHostRule(host, port, hasPort, pol)
	case "service", "url":
		raw := strings.TrimSpace(rawURL)
		if raw == "" {
			raw = strings.TrimSpace(domain)
		}
		host, port, hasPort := parseScopeTarget(raw, domain)
		if host == "" {
			return
		}
		rs.addHostRule(host, port, hasPort, pol)
	case "ip":
		raw := strings.TrimSpace(netStr)
		if raw == "" {
			raw = strings.TrimSpace(ip)
		}
		rs.addNetworkRule(raw, pol, false)
	case "cidr":
		raw := strings.TrimSpace(netStr)
		if raw == "" {
			raw = strings.TrimSpace(ip)
		}
		rs.addNetworkRule(raw, pol, true)
	}
}

// parseScopeTarget 提取 host 和显式端口。只有输入本身带显式端口才算 hasPort
// （http://host 不隐式补 80/443；IP 字面量不走 DNS，但这里只做语法拆分）。
func parseScopeTarget(raw, fallbackDomain string) (host string, port int, hasPort bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = strings.TrimSpace(fallbackDomain)
	}
	if raw == "" {
		return "", 0, false
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u == nil {
			return "", 0, false
		}
		h := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if p := strings.TrimSpace(u.Port()); p != "" {
			n, perr := strconv.Atoi(p)
			if perr == nil && n > 0 && n <= 65535 {
				port, hasPort = n, true
			}
		}
		h = strings.Trim(h, "[]")
		if h == "" {
			h, _, _ = parseScopeTarget(fallbackDomain, "")
		}
		return canonicalScopeHost(h), port, hasPort
	}
	// 去掉可能的 path/query（非 URL 的 host:port/path 输入）。
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		n, _ := strconv.Atoi(strings.TrimSpace(p))
		h = strings.Trim(h, "[]")
		if n > 0 && n <= 65535 {
			return canonicalScopeHost(h), n, true
		}
		return canonicalScopeHost(h), 0, false
	}
	raw = strings.Trim(raw, "[]")
	return canonicalScopeHost(raw), 0, false
}

func canonicalScopeHost(raw string) string {
	h := DomainKey(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

func (rs *ScopeRuleSet) addHostRule(host string, port int, hasPort bool, policy string) {
	host = canonicalScopeHost(host)
	if host == "" || strings.Contains(host, "*") {
		return
	}
	if hasPort {
		rs.addHostPort(host, port)
		return
	}
	if ip := net.ParseIP(host); ip != nil {
		rs.addNetworkRule(ip.String(), policy, false)
		return
	}
	if policy == ScopeAutoApproveStrict {
		rs.addUnrestrictedHost(host)
		return
	}
	root, _ := RootDomain(host)
	if root == "" {
		root = host
	}
	if suf, icann := publicsuffix.PublicSuffix(root); icann && suf == root {
		// 公共后缀本身不能作为根域范围（防止放行整个 TLD）。
		return
	}
	rs.RootDomains = append(rs.RootDomains, root)
}

func (rs *ScopeRuleSet) addUnrestrictedHost(host string) {
	host = canonicalScopeHost(host)
	if host == "" {
		return
	}
	rs.Hosts = append(rs.Hosts, host)
	delete(rs.HostPorts, host)
}

func (rs *ScopeRuleSet) addHostPort(host string, port int) {
	if host == "" || port <= 0 || port > 65535 {
		return
	}
	// 已有无端口限制规则覆盖同一 host 时，不降级为端口钉死。
	if rs.hostUnrestricted(host) {
		return
	}
	ports := rs.HostPorts[host]
	for _, p := range ports {
		if p == port {
			return
		}
	}
	rs.HostPorts[host] = append(ports, port)
	sort.Ints(rs.HostPorts[host])
}

func (rs *ScopeRuleSet) hostUnrestricted(host string) bool {
	host = canonicalScopeHost(host)
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range rs.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
				return true
			}
		}
	}
	for _, h := range rs.Hosts {
		if canonicalScopeHost(h) == host {
			return true
		}
	}
	for _, r := range rs.RootDomains {
		r = canonicalScopeHost(r)
		if r != "" && (host == r || strings.HasSuffix(host, "."+r)) {
			return true
		}
	}
	return false
}

func (rs *ScopeRuleSet) addNetworkRule(raw, policy string, explicitCIDR bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	hadSlash := strings.Contains(raw, "/")
	if !hadSlash {
		raw = ipToHostCIDR(raw)
	}
	_, n, err := net.ParseCIDR(raw)
	if err != nil || n == nil {
		return
	}
	// 显式 CIDR 原样保留；标准模式把单个 IPv4（包括数据库里存成 /32 的
	// kind=ip 行）扩张到 /24，严格模式保持单 IP。
	if !explicitCIDR && policy == ScopeAutoApproveStandard {
		if ip4 := n.IP.To4(); ip4 != nil {
			if ones, bits := n.Mask.Size(); bits == 32 && ones == 32 {
				_, expanded, e := net.ParseCIDR(ip4.String() + "/24")
				if e == nil && expanded != nil {
					n = expanded
				}
			}
		}
	}
	rs.CIDRs = append(rs.CIDRs, n.String())
}

// Normalize 去重并执行“无限制规则优先于显式端口限制”的收敛；服务端转换为
// guard.ScopeAllowlist 前调用。返回规范化后的副本。
func (rs ScopeRuleSet) Normalize() ScopeRuleSet {
	out := ScopeRuleSet{HostPorts: map[string][]int{}}
	seenHost := map[string]bool{}
	for _, h := range rs.Hosts {
		h = canonicalScopeHost(h)
		if h == "" || seenHost[h] {
			continue
		}
		seenHost[h] = true
		out.Hosts = append(out.Hosts, h)
	}
	seenRoot := map[string]bool{}
	for _, r := range rs.RootDomains {
		r = canonicalScopeHost(r)
		if r == "" || seenRoot[r] {
			continue
		}
		seenRoot[r] = true
		out.RootDomains = append(out.RootDomains, r)
	}
	seenCIDR := map[string]bool{}
	for _, c := range rs.CIDRs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil || n == nil {
			continue
		}
		k := n.String()
		if seenCIDR[k] {
			continue
		}
		seenCIDR[k] = true
		out.CIDRs = append(out.CIDRs, k)
	}
	for h, ports := range rs.HostPorts {
		h = canonicalScopeHost(h)
		if h == "" {
			continue
		}
		if out.hostUnrestricted(h) {
			continue
		}
		seen := map[int]bool{}
		var clean []int
		for _, p := range ports {
			if p > 0 && p <= 65535 && !seen[p] {
				seen[p] = true
				clean = append(clean, p)
			}
		}
		if len(clean) == 0 {
			continue
		}
		sort.Ints(clean)
		out.HostPorts[h] = clean
	}
	sort.Strings(out.Hosts)
	sort.Strings(out.RootDomains)
	sort.Strings(out.CIDRs)
	return out
}

// ScopeBaseline 是任务已声明基线（按任务生效策略展开后）的网络摘要：
//   - standard：域名按根域、IPv4 单 IP 扩 /24、显式 CIDR 原样；
//   - strict：域名/IP 仅精确值、显式 CIDR 原样；
//   - 两种策略下显式端口输入只允许该 host:port（不被无端口规则覆盖时才保留限制）；
//   - 公司只匹配任务已批准的 company scope，不因公司名自动放行任意域名/网段。
type ScopeBaseline struct {
	Policy    string
	Domains   map[string]struct{} // 根域后缀（standard 无端口域名）
	Hosts     map[string]struct{} // 精确无限制 host（strict 无端口域名等）
	HostPorts map[string]map[int]struct{}
	Nets      []*net.IPNet
	Companies map[int64]struct{}
}

func newScopeBaselineFromRules(policy string, rs ScopeRuleSet, companies []int64) *ScopeBaseline {
	rs = rs.Normalize()
	b := &ScopeBaseline{
		Policy:    NormalizeScopeAutoApprove(policy),
		Domains:   map[string]struct{}{},
		Hosts:     map[string]struct{}{},
		HostPorts: map[string]map[int]struct{}{},
		Companies: map[int64]struct{}{},
	}
	for _, r := range rs.RootDomains {
		b.Domains[r] = struct{}{}
	}
	for _, h := range rs.Hosts {
		b.Hosts[h] = struct{}{}
	}
	for h, ports := range rs.HostPorts {
		set := map[int]struct{}{}
		for _, p := range ports {
			set[p] = struct{}{}
		}
		b.HostPorts[h] = set
	}
	for _, c := range rs.CIDRs {
		_, n, err := net.ParseCIDR(c)
		if err == nil && n != nil {
			b.Nets = append(b.Nets, n)
		}
	}
	for _, id := range companies {
		if id > 0 {
			b.Companies[id] = struct{}{}
		}
	}
	return b
}

// LoadScopeBaseline 兼容旧调用：默认按 standard 构建基线。
func (s *AssetStore) LoadScopeBaseline(taskID int64) (*ScopeBaseline, error) {
	return s.LoadScopeBaselineForPolicy(taskID, ScopeAutoApproveStandard)
}

// LoadScopeBaselineForPolicy 从任务创建/人工声明的资产链接（task/manual）与
// 已批准的非 auto task_scope 行，按生效策略展开后构建基线。查询失败返回 error，
// 调用方按待审批/fail-closed 处理。
func (s *AssetStore) LoadScopeBaselineForPolicy(taskID int64, policy string) (*ScopeBaseline, error) {
	pol := NormalizeScopeAutoApprove(policy)
	rs, companies, err := s.LoadTaskScopeRuleSet(taskID, pol, false)
	if err != nil {
		return nil, err
	}
	return newScopeBaselineFromRules(pol, rs, companies), nil
}

// LoadTaskScopeRuleSet 读取任务已批准/声明的范围并按策略展开为规则集合。
// includeAuto=false 用于基线（排除 source=auto，避免自动登记递归放大基线）；
// includeAuto=true 用于 egress allowlist（包含基线内自动登记与人工批准的全部行）。
func (s *AssetStore) LoadTaskScopeRuleSet(taskID int64, policy string, includeAuto bool) (ScopeRuleSet, []int64, error) {
	rs := ScopeRuleSet{HostPorts: map[string][]int{}}
	var companies []int64
	if taskID <= 0 {
		return rs, companies, nil
	}
	pol := NormalizeScopeAutoApprove(policy)
	rows, err := s.db.Query(`
SELECT COALESCE(a.type,''), COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM task_asset_links l JOIN assets a ON a.id=l.asset_id
WHERE l.task_id=$1 AND l.source IN ('task','manual')`, taskID)
	if err != nil {
		return rs, companies, err
	}
	for rows.Next() {
		var typ, domain, ip, rawURL string
		if err := rows.Scan(&typ, &domain, &ip, &rawURL); err != nil {
			rows.Close()
			return rs, companies, err
		}
		rs.AddAsset(pol, typ, domain, rawURL, ip)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return rs, companies, err
	}
	rows.Close()

	query := `
SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0), COALESCE(exact_only,false)
FROM task_scope
WHERE task_id=$1 AND COALESCE(state,'approved')='approved'`
	if !includeAuto {
		query += ` AND COALESCE(source,'') <> 'auto'`
	}
	srows, err := s.db.Query(query, taskID)
	if err != nil {
		return rs, companies, err
	}
	for srows.Next() {
		var kind, domain, netStr, value string
		var companyID int64
		var exactOnly bool
		if err := srows.Scan(&kind, &domain, &netStr, &value, &companyID, &exactOnly); err != nil {
			srows.Close()
			return rs, companies, err
		}
		rowPolicy := pol
		if exactOnly {
			// 人工「仅批准精确值」：该条只按严格策略展开，不再按任务策略扩根域 /24。
			rowPolicy = ScopeAutoApproveStrict
		}
		switch kind {
		case "root_domain", "subdomain", "domain", "service", "url", "ip", "cidr":
			rs.AddScope(rowPolicy, kind, domain, netStr, value)
		case "company":
			if companyID > 0 {
				companies = append(companies, companyID)
			}
		}
	}
	if err := srows.Err(); err != nil {
		srows.Close()
		return rs, companies, err
	}
	srows.Close()
	return rs, companies, nil
}

func dbURLHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	host, _, _ := parseURL(normalizeURL(raw))
	return strings.TrimSpace(host)
}

// AllowsDomain 判断域名是否属于基线（standard 按根域后缀，strict 精确 host）。
func (b *ScopeBaseline) AllowsDomain(host string) bool {
	return b.AllowsHostAllPorts(host)
}

func (b *ScopeBaseline) AllowsHostAllPorts(host string) bool {
	if b == nil {
		return false
	}
	host = canonicalScopeHost(host)
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range b.Nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	if _, ok := b.Hosts[host]; ok {
		return true
	}
	for root := range b.Domains {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

// AllowsHostPort 判断 host:port 是否在基线内（无限制规则优先；否则检查显式端口集）。
func (b *ScopeBaseline) AllowsHostPort(host string, port int) bool {
	if b == nil {
		return false
	}
	if b.AllowsHostAllPorts(host) {
		return true
	}
	h := canonicalScopeHost(host)
	if h == "" || port <= 0 {
		return false
	}
	if ports, ok := b.HostPorts[h]; ok {
		_, ok := ports[port]
		return ok
	}
	return false
}

// AllowsIP 判断单个 IP 是否落在基线已声明的任意无端口限制网段内。
func (b *ScopeBaseline) AllowsIP(ip string) bool {
	if b == nil {
		return false
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	for _, n := range b.Nets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// AllowsCIDR 判断候选网段是否被基线网段完全覆盖。
func (b *ScopeBaseline) AllowsCIDR(cidr string) bool {
	if b == nil {
		return false
	}
	_, cand, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || cand == nil {
		return false
	}
	cOnes, cBits := cand.Mask.Size()
	for _, base := range b.Nets {
		bOnes, bBits := base.Mask.Size()
		if bBits != cBits || cOnes < bOnes {
			continue
		}
		if base.Contains(cand.IP) {
			return true
		}
	}
	return false
}

// scopeCandidateHostPort 解析候选 TaskScope 的目标 host 与显式端口。
func scopeCandidateHostPort(ts *TaskScope) (host string, port int, hasPort bool) {
	if ts == nil {
		return "", 0, false
	}
	switch ts.Kind {
	case "root_domain", "subdomain", "domain":
		raw := strings.TrimSpace(ts.Domain)
		if raw == "" {
			raw = strings.TrimSpace(ts.Value)
		}
		return parseScopeTarget(raw, "")
	case "service", "url":
		raw := strings.TrimSpace(ts.Value)
		if raw == "" {
			raw = strings.TrimSpace(ts.Domain)
		}
		return parseScopeTarget(raw, ts.Domain)
	}
	return "", 0, false
}

// CoversScope 判断一条候选范围是否已被基线覆盖（含显式端口规则）。
func (b *ScopeBaseline) CoversScope(ts *TaskScope) bool {
	if b == nil || ts == nil {
		return false
	}
	switch ts.Kind {
	case "root_domain", "subdomain", "domain", "service", "url":
		host, port, hasPort := scopeCandidateHostPort(ts)
		if host == "" {
			return false
		}
		if hasPort {
			return b.AllowsHostPort(host, port)
		}
		return b.AllowsHostAllPorts(host)
	case "ip", "cidr":
		return b.AllowsCIDR(ts.Net)
	case "icp", "keyword":
		// ICP/关键词不是同根域/显式 IP 基线的一部分，按超基线走审批策略。
		return false
	case "company":
		if ts.CompanyID == nil {
			return false
		}
		_, ok := b.Companies[*ts.CompanyID]
		return ok
	}
	return false
}

// 公共基础设施域名：agent 超出基线扩张时拒绝（人工/task 声明在基线内不受影响）。
var scopeInfraRoots = map[string]struct{}{
	"github.com": {}, "githubusercontent.com": {}, "github.io": {}, "gitlab.com": {},
	"cloudflare.com": {}, "cloudflare.net": {}, "amazonaws.com": {}, "aws.amazon.com": {},
	"google.com": {}, "googleapis.com": {}, "gstatic.com": {},
	"microsoft.com": {}, "azure.com": {}, "live.com": {}, "office.com": {},
	"apple.com": {}, "akamai.net": {}, "fastly.net": {}, "jsdelivr.net": {}, "unpkg.com": {},
	"npmjs.org": {}, "npmjs.com": {}, "pypi.org": {}, "pythonhosted.org": {},
	"golang.org": {}, "go.dev": {}, "debian.org": {}, "ubuntu.com": {},
	"docker.com": {}, "docker.io": {}, "hub.docker.com": {},
}

func scopeInfraHost(host string) bool {
	host = DomainKey(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	// 逐级后缀匹配，兼容 PSL private 段导致 EffectiveTLDPlusOne 停在
	// raw.githubusercontent.com 这类多级主机的情况。
	for h := host; h != ""; {
		if _, ok := scopeInfraRoots[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return false
}

func scopeIsInfra(ts *TaskScope) bool {
	if ts == nil {
		return false
	}
	switch ts.Kind {
	case "root_domain", "subdomain", "domain":
		return scopeInfraHost(ts.Domain)
	case "service", "url":
		host := dbURLHost(ts.Value)
		if host == "" {
			host = ts.Domain
		}
		return scopeInfraHost(host)
	}
	return false
}

// scopeForeignConflict 判断候选范围是否命中阅读者采纳时记录的
// task_foreign_assets（被勾连任务的外部资产负向清单）。命中时不允许
// 自动审批，必须转人工确认，避免范围自动扩张绕过阅读者的访问限制。
func scopeForeignConflict(ts *TaskScope, foreignHosts []string) string {
	if ts == nil || len(foreignHosts) == 0 {
		return ""
	}
	if strings.TrimSpace(ts.Net) != "" {
		_, cand, err := net.ParseCIDR(strings.TrimSpace(ts.Net))
		if err != nil || cand == nil {
			return ""
		}
		for _, raw := range foreignHosts {
			f := strings.TrimSpace(raw)
			if f == "" {
				continue
			}
			if _, fn, err := net.ParseCIDR(f); err == nil && fn != nil {
				if cand.Contains(fn.IP) || fn.Contains(cand.IP) {
					return raw
				}
				continue
			}
			if ip := net.ParseIP(f); ip != nil && cand.Contains(ip) {
				return raw
			}
		}
		return ""
	}
	host := ""
	switch ts.Kind {
	case "root_domain", "subdomain", "domain":
		host = DomainKey(ts.Domain)
	case "service", "url":
		host = DomainKey(dbURLHost(ts.Value))
		if host == "" {
			host = DomainKey(ts.Domain)
		}
	default:
		return ""
	}
	if host == "" {
		return ""
	}
	hostIP := net.ParseIP(host)
	for _, raw := range foreignHosts {
		f := strings.TrimSpace(raw)
		if f == "" {
			continue
		}
		if _, fn, err := net.ParseCIDR(f); err == nil && fn != nil {
			if hostIP != nil && fn.Contains(hostIP) {
				return raw
			}
			continue
		}
		if fIP := net.ParseIP(f); fIP != nil {
			if hostIP != nil && hostIP.Equal(fIP) {
				return raw
			}
			continue
		}
		fd := DomainKey(f)
		if fd == "" || hostIP != nil {
			continue
		}
		// 双向后缀匹配：申请整根域包含外部子域，或申请外部域下的子域都算命中。
		if host == fd || strings.HasSuffix(host, "."+fd) || strings.HasSuffix(fd, "."+host) {
			return raw
		}
	}
	return ""
}

func (s *AssetStore) scopeForeignMatch(taskID int64, ts *TaskScope) (string, error) {
	rows, err := s.db.Query(`SELECT host FROM task_foreign_assets WHERE task_id=$1`, taskID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return "", err
		}
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return scopeForeignConflict(ts, hosts), nil
}

// validateAgentScope 拒绝裸公共后缀、过宽网段与明显非法目标（仅用于超基线自动扩张）。
func validateAgentScope(ts *TaskScope) error {
	if ts == nil {
		return fmt.Errorf("空范围")
	}
	switch ts.Kind {
	case "root_domain", "subdomain", "domain":
		host, err := scopeHostname(ts.Domain)
		if err != nil {
			return err
		}
		if net.ParseIP(host) != nil {
			return fmt.Errorf("域名范围不能是 IP: %s", ts.Domain)
		}
		if suf, icann := publicsuffix.PublicSuffix(host); icann && suf == host {
			return fmt.Errorf("不能用裸 TLD/公共后缀作为范围: %s", ts.Domain)
		}
	case "service", "url":
		host := dbURLHost(ts.Value)
		if host == "" {
			host = ts.Domain
		}
		if net.ParseIP(host) == nil {
			if _, err := scopeHostname(host); err != nil {
				return err
			}
			if suf, icann := publicsuffix.PublicSuffix(DomainKey(host)); icann && suf == DomainKey(host) {
				return fmt.Errorf("服务主机不能是裸公共后缀: %s", host)
			}
		}
	case "ip", "cidr":
		_, ipnet, err := net.ParseCIDR(ts.Net)
		if err != nil || ipnet == nil {
			return fmt.Errorf("无效 ip/cidr: %s", ts.Net)
		}
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones < 16 {
			return fmt.Errorf("网段过宽(IPv4 需 >= /16): %s", ts.Net)
		}
		if bits == 128 && ones < 32 {
			return fmt.Errorf("网段过宽(IPv6 需 >= /32): %s", ts.Net)
		}
	}
	return nil
}

// upsertTaskScopeState 写入或更新一条带审批状态的范围行，返回库中实际状态。
// 规则：已 approved 不会被降级；manual 可把 pending/rejected 提升为 approved；
// agent 的 approved 只能把 pending 提升为 approved，不能覆盖人工 rejected。
func (s *AssetStore) upsertTaskScopeState(ts TaskScope) (TaskScope, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return ts, fmt.Errorf("缺少 task_id 或 kind")
	}
	if ts.State == "" {
		ts.State = ScopeStateApproved
	}
	if ts.Source == "" {
		ts.Source = "auto"
	}
	var domainVal, netVal, companyVal, valueVal any
	domainStr, netStr := "", ""
	if ts.Domain != "" {
		domainVal = ts.Domain
		domainStr = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
		netStr = ts.Net
	}
	var companyID int64
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
		companyID = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	var (
		id    int64
		state string
	)
	err := s.db.QueryRow(`
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason, state)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''),$9)
ON CONFLICT DO NOTHING
RETURNING id, COALESCE(state,'approved')`,
		ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Source, ts.Reason, ts.State).Scan(&id, &state)
	if err == nil {
		ts.ID = id
		ts.State = state
		return ts, nil
	}
	if err != sql.ErrNoRows {
		return ts, err
	}
	var curID int64
	var curState, curSource, curReason string
	err = s.db.QueryRow(`
SELECT id, COALESCE(state,'approved'), COALESCE(source,''), COALESCE(reason,'')
FROM task_scope
WHERE task_id=$1 AND kind=$2
  AND COALESCE(domain,'')=$3 AND COALESCE(net::text,'')=$4
  AND COALESCE(company_id,0)=$5 AND COALESCE(value,'')=$6
ORDER BY id LIMIT 1`, ts.TaskID, ts.Kind, domainStr, netStr, companyID, ts.Value).Scan(&curID, &curState, &curSource, &curReason)
	if err != nil {
		return ts, err
	}
	nextState := curState
	nextSource := curSource
	nextReason := curReason
	if curState != ScopeStateApproved {
		if ts.Source == "manual" {
			nextState = ScopeStateApproved
			nextSource = "manual"
		} else if ts.State == ScopeStateApproved && curState == ScopeStatePending {
			nextState = ScopeStateApproved
		}
	}
	if ts.Source == "manual" || curState != ScopeStateApproved {
		if strings.TrimSpace(ts.Reason) != "" {
			nextReason = ts.Reason
		}
	}
	if nextState != curState || nextSource != curSource || nextReason != curReason {
		if err := s.db.QueryRow(`
UPDATE task_scope SET state=$2, source=$3, reason=NULLIF($4,'')
WHERE id=$1
RETURNING id, COALESCE(state,'approved'), source, COALESCE(reason,'')`, curID, nextState, nextSource, nextReason).Scan(&curID, &curState, &curSource, &curReason); err != nil {
			return ts, err
		}
	}
	ts.ID = curID
	ts.State = curState
	ts.Source = curSource
	ts.Reason = curReason
	return ts, nil
}

// AddAgentScopeWithPolicy 解析范围并按 two 档策略写入：
//   - manual（用户/目标拆解第 0 轮）：始终 approved；
//   - 命中 task_foreign_assets（阅读者外部资产负向清单）：转 pending，不自动批准；
//   - standard/strict：被当前策略展开后的基线覆盖则自动 approved，超基线一律 pending
//     （不再存在“任意合法申请直接批准”的旧 all 档；已有 approved 行不降级）。
func (s *AssetStore) AddAgentScopeWithPolicy(taskID int64, kind, value, reason, source, policy string) (TaskScope, error) {
	return s.AddAgentScopeWithPolicyMeta(taskID, kind, value, reason, source, policy, ScopeExpansionMeta{})
}

// AddAgentScopeWithPolicyMeta 与 AddAgentScopeWithPolicy 相同，但额外携带范围扩张
// 事件的证据字段；当结果转为 pending 时同步生成/合并 scope_expansion_requests 记录。
func (s *AssetStore) AddAgentScopeWithPolicyMeta(taskID int64, kind, value, reason, source, policy string, meta ScopeExpansionMeta) (TaskScope, error) {
	ts, err := s.buildAgentScope(taskID, kind, value, reason, source)
	if err != nil {
		return ts, err
	}
	persist := func() (TaskScope, error) {
		stored, err := s.upsertTaskScopeState(ts)
		if err != nil {
			return stored, err
		}
		if stored.State == ScopeStatePending && stored.Source != "manual" {
			if err := s.upsertScopeExpansionRequest(stored, meta, policy); err != nil {
				return stored, err
			}
		}
		if stored.State == ScopeStateApproved {
			if _, err := s.EnsureScopeTargetAsset(taskID, &stored); err != nil {
				return stored, err
			}
		}
		return stored, nil
	}
	if ts.Source == "manual" {
		ts.State = ScopeStateApproved
		return persist()
	}
	baseline, err := s.LoadScopeBaselineForPolicy(taskID, policy)
	if err != nil {
		return ts, err
	}
	covered := baseline.CoversScope(&ts)
	if !covered {
		if err := validateAgentScope(&ts); err != nil {
			return ts, err
		}
		if scopeIsInfra(&ts) {
			return ts, fmt.Errorf("范围超出基线且属于公共基础设施域名，拒绝自动扩张: %s", ts.Domain)
		}
	}
	foreign, err := s.scopeForeignMatch(taskID, &ts)
	if err != nil {
		return ts, fmt.Errorf("读取阅读者外部资产清单失败: %w", err)
	}
	if foreign != "" {
		ts.State = ScopeStatePending
		ts.Reason = "命中阅读者外部资产禁止访问清单(" + foreign + ")，等待人工审批"
		return persist()
	}
	if covered {
		ts.State = ScopeStateApproved
		if strings.TrimSpace(ts.Reason) == "" {
			ts.Reason = "基线内自动扩范围"
		}
	} else {
		ts.State = ScopeStatePending
		if strings.TrimSpace(ts.Reason) == "" {
			ts.Reason = "超出基线，等待人工审批"
		}
	}
	return persist()
}

// AddAutoScopeIfBaseline 是 worker 发现资产时的自动扩范围入口：只登记当前策略
// 基线内覆盖的目标；超基线返回 added=false，不写 task_scope（需要扩大范围时由
// planner 调用 add_task_scope 走策略审批）。
func (s *AssetStore) AddAutoScopeIfBaseline(taskID int64, assetType, domain, rawURL, ip, policy string) (TaskScope, bool, string, error) {
	if taskID <= 0 {
		return TaskScope{}, false, "no_task", nil
	}
	var kind, value string
	switch strings.ToLower(strings.TrimSpace(assetType)) {
	case "root_domain":
		kind, value = "root_domain", domain
	case "subdomain":
		kind, value = "subdomain", domain
	case "service":
		kind, value = "service", rawURL
	case "ip":
		kind, value = "ip", ip
	case "endpoint", "app":
		return TaskScope{}, false, "not_scope_asset", nil
	default:
		return TaskScope{}, false, "unsupported", nil
	}
	if strings.TrimSpace(value) == "" {
		return TaskScope{}, false, "empty", nil
	}
	ts, err := s.buildAgentScope(taskID, kind, value, "基线内自动扩范围（worker 发现资产）", "auto")
	if err != nil {
		return ts, false, "invalid", nil
	}
	baseline, err := s.LoadScopeBaselineForPolicy(taskID, policy)
	if err != nil {
		return ts, false, "baseline_error", err
	}
	if !baseline.CoversScope(&ts) {
		return ts, false, "out_of_baseline", nil
	}
	if err := validateAgentScope(&ts); err != nil {
		return ts, false, "invalid", nil
	}
	ts.State = ScopeStateApproved
	stored, err := s.upsertTaskScopeState(ts)
	if err != nil {
		return ts, false, "error", err
	}
	return stored, true, stored.State, nil
}

// SetTaskScopeState 人工审批一条 pending 范围：state 只能是 approved / rejected。
// 非 pending 或不属于该 task 的行返回 ok=false。
func (s *AssetStore) SetTaskScopeState(taskID, scopeID int64, state string) (TaskScope, bool, error) {
	state = strings.ToLower(strings.TrimSpace(state))
	if state != ScopeStateApproved && state != ScopeStateRejected {
		return TaskScope{}, false, fmt.Errorf("state 仅支持 approved/rejected")
	}
	var ts TaskScope
	var companyID int64
	err := s.db.QueryRow(`
UPDATE task_scope SET state=$3
WHERE id=$1 AND task_id=$2 AND state='pending'
RETURNING id, task_id, kind, COALESCE(company_id,0), COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), source, state, COALESCE(reason,''), COALESCE(exact_only,false)`,
		scopeID, taskID, state).Scan(&ts.ID, &ts.TaskID, &ts.Kind, &companyID, &ts.Domain, &ts.Net, &ts.Value, &ts.Source, &ts.State, &ts.Reason, &ts.ExactOnly)
	if err == sql.ErrNoRows {
		return TaskScope{}, false, nil
	}
	if err != nil {
		return TaskScope{}, false, err
	}
	if companyID > 0 {
		ts.CompanyID = &companyID
	}
	// 旧范围卡片接口与新的范围扩张审批路线共用同一份 task_scope；这里同步把
	// 待审事件标记为已处理，避免同一请求在两个入口重复出现。
	approvalMode := "suggested"
	if state == ScopeStateRejected {
		approvalMode = ""
	}
	_, _ = s.db.Exec(`
UPDATE scope_expansion_requests
SET state=$3, approval_mode=$4, decided_at=now(), updated_at=now()
WHERE task_id=$1 AND scope_id=$2 AND state='pending'`, taskID, scopeID, state, approvalMode)
	if ts.State == ScopeStateApproved {
		if _, err := s.EnsureScopeTargetAsset(taskID, &ts); err != nil {
			return ts, true, err
		}
	}
	return ts, true, nil
}
