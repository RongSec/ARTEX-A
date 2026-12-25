package db

import (
	"database/sql"
	"fmt"
	"net"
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
const (
	ScopeAutoApproveAll     = "all"     // 合法 Agent 申请一律 approved
	ScopeAutoApproveCovered = "covered" // 仅基线覆盖自动 approved，其余 pending
	ScopeAutoApproveOff     = "off"     // 严格范围：仅显式声明/人工批准；不自动扩，申请一律 pending
)

// ScopeWorkerAutoExpandEnabled 报告该策略下 worker 是否允许按基线自动登记资产。
// off 模式下只有任务创建/人工声明的目标与人工批准的范围有效，不再按同根域/
// 网段自动扩展，也不自动批准 Agent 申请。
func ScopeWorkerAutoExpandEnabled(policy string) bool {
	return NormalizeScopeAutoApprove(policy) != ScopeAutoApproveOff
}

// NormalizeScopeAutoApprove 归一化策略枚举；空值/未知值按 all（默认）。
func NormalizeScopeAutoApprove(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ScopeAutoApproveCovered:
		return ScopeAutoApproveCovered
	case ScopeAutoApproveOff:
		return ScopeAutoApproveOff
	default:
		return ScopeAutoApproveAll
	}
}

// NormalizeScopeAutoApproveOverride 归一化任务/项目级覆盖值。
// 空串表示继承上层（任务→项目→系统全局）；未知值返回 ok=false 供 API 拒绝。
func NormalizeScopeAutoApproveOverride(raw string) (value string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", true
	case ScopeAutoApproveAll:
		return ScopeAutoApproveAll, true
	case ScopeAutoApproveCovered:
		return ScopeAutoApproveCovered, true
	case ScopeAutoApproveOff:
		return ScopeAutoApproveOff, true
	default:
		return "", false
	}
}

// ScopeBaseline 是任务已声明基线的网络摘要：
//   - 域名按同 root domain（eTLD+1）比较；
//   - IP 只按已显式声明的 IP/CIDR 比较（单 IP 即 /32，不自动扩同 C 段）；
//   - 公司只匹配任务已批准的 company scope，不因公司名自动放行任意域名/网段。
type ScopeBaseline struct {
	Domains   map[string]struct{}
	Nets      []*net.IPNet
	Companies map[int64]struct{}
}

// LoadScopeBaseline 从任务创建/人工声明的资产链接（task/manual）、已批准的
// 非 auto task_scope 行构建基线。查询失败返回 error，调用方按待审批/fail-closed 处理。
func (s *AssetStore) LoadScopeBaseline(taskID int64) (*ScopeBaseline, error) {
	b := &ScopeBaseline{
		Domains:   map[string]struct{}{},
		Companies: map[int64]struct{}{},
	}
	if taskID <= 0 {
		return b, nil
	}
	rows, err := s.db.Query(`
SELECT COALESCE(a.type,''), COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM task_asset_links l JOIN assets a ON a.id=l.asset_id
WHERE l.task_id=$1 AND l.source IN ('task','manual')`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var typ, domain, ip, rawURL string
		if err := rows.Scan(&typ, &domain, &ip, &rawURL); err != nil {
			rows.Close()
			return nil, err
		}
		switch strings.ToLower(strings.TrimSpace(typ)) {
		case "root_domain", "subdomain":
			b.addHost(domain)
			if strings.TrimSpace(domain) == "" {
				b.addHost(dbURLHost(rawURL))
			}
		case "service", "url":
			host := dbURLHost(rawURL)
			if host == "" {
				host = domain
			}
			b.addHost(host)
		case "ip":
			b.addNet(ip)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	srows, err := s.db.Query(`
SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0)
FROM task_scope
WHERE task_id=$1 AND COALESCE(state,'approved')='approved' AND COALESCE(source,'') <> 'auto'`, taskID)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var kind, domain, netStr, value string
		var companyID int64
		if err := srows.Scan(&kind, &domain, &netStr, &value, &companyID); err != nil {
			srows.Close()
			return nil, err
		}
		switch kind {
		case "root_domain", "subdomain":
			b.addHost(domain)
		case "service", "url":
			host := dbURLHost(value)
			if host == "" {
				host = domain
			}
			b.addHost(host)
		case "ip", "cidr":
			b.addNet(netStr)
		case "company":
			if companyID > 0 {
				b.Companies[companyID] = struct{}{}
			}
		}
	}
	if err := srows.Err(); err != nil {
		srows.Close()
		return nil, err
	}
	srows.Close()
	return b, nil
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

func (b *ScopeBaseline) addHost(host string) {
	host = DomainKey(strings.TrimSpace(host))
	if host == "" || strings.Contains(host, "*") {
		return
	}
	if ip := net.ParseIP(host); ip != nil {
		b.addNet(ip.String())
		return
	}
	root, _ := RootDomain(host)
	if root == "" {
		root = host
	}
	if suf, icann := publicsuffix.PublicSuffix(root); icann && suf == root {
		// 公共后缀本身不能作为基线域名（防止放行整个 TLD）。
		return
	}
	b.Domains[root] = struct{}{}
}

func (b *ScopeBaseline) addNet(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	if !strings.Contains(raw, "/") {
		raw = ipToHostCIDR(raw)
	}
	_, n, err := net.ParseCIDR(raw)
	if err != nil || n == nil {
		return
	}
	b.Nets = append(b.Nets, n)
}

// AllowsDomain 判断域名的 root domain 是否属于基线。
func (b *ScopeBaseline) AllowsDomain(host string) bool {
	if b == nil {
		return false
	}
	host = DomainKey(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	root, _ := RootDomain(host)
	if root == "" {
		root = host
	}
	_, ok := b.Domains[root]
	return ok
}

// AllowsIP 判断单个 IP 是否落在基线已声明的任意网段内。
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

// AllowsCIDR 判断候选网段是否被基线网段完全覆盖（不允许由 /32 自动放大到 /24）。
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

// CoversScope 判断一条候选范围是否已被基线覆盖。
func (b *ScopeBaseline) CoversScope(ts *TaskScope) bool {
	if b == nil || ts == nil {
		return false
	}
	switch ts.Kind {
	case "root_domain", "subdomain", "domain":
		host := ts.Domain
		if ip := net.ParseIP(host); ip != nil {
			return b.AllowsIP(host)
		}
		return b.AllowsDomain(host)
	case "service", "url":
		host := dbURLHost(ts.Value)
		if host == "" {
			host = ts.Domain
		}
		if ip := net.ParseIP(host); ip != nil {
			return b.AllowsIP(host)
		}
		return b.AllowsDomain(host)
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

// AddAgentScopeWithPolicy 解析范围并按三档策略写入：
//   - manual（用户/目标拆解第 0 轮）：始终 approved；
//   - 命中 task_foreign_assets（阅读者外部资产负向清单）：转 pending，不自动批准；
//   - all：合法 Agent 申请直接 approved；
//   - covered：已被基线覆盖自动 approved，超基线 pending；
//   - off：Agent 申请一律 pending（已有 approved 行不降级）。
func (s *AssetStore) AddAgentScopeWithPolicy(taskID int64, kind, value, reason, source, policy string) (TaskScope, error) {
	ts, err := s.buildAgentScope(taskID, kind, value, reason, source)
	if err != nil {
		return ts, err
	}
	persist := func() (TaskScope, error) {
		stored, err := s.upsertTaskScopeState(ts)
		if err != nil {
			return stored, err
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
	baseline, err := s.LoadScopeBaseline(taskID)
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
	pol := NormalizeScopeAutoApprove(policy)
	switch pol {
	case ScopeAutoApproveOff:
		ts.State = ScopeStatePending
		if strings.TrimSpace(ts.Reason) == "" {
			ts.Reason = "策略 off：Agent 申请等待人工审批"
		}
	case ScopeAutoApproveCovered:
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
	default: // all
		ts.State = ScopeStateApproved
	}
	return persist()
}

// AddAutoScopeIfBaseline 是 worker 发现资产时的自动扩范围入口：只登记基线内
// 精确目标（同 root domain / 基线网段内的 IP 或 service）；超基线返回 added=false，
// 不写 task_scope（需要扩大范围时由 planner 调用 add_task_scope 走策略审批）。
func (s *AssetStore) AddAutoScopeIfBaseline(taskID int64, assetType, domain, rawURL, ip string) (TaskScope, bool, string, error) {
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
	baseline, err := s.LoadScopeBaseline(taskID)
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
RETURNING id, task_id, kind, COALESCE(company_id,0), COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), source, state, COALESCE(reason,'')`,
		scopeID, taskID, state).Scan(&ts.ID, &ts.TaskID, &ts.Kind, &companyID, &ts.Domain, &ts.Net, &ts.Value, &ts.Source, &ts.State, &ts.Reason)
	if err == sql.ErrNoRows {
		return TaskScope{}, false, nil
	}
	if err != nil {
		return TaskScope{}, false, err
	}
	if companyID > 0 {
		ts.CompanyID = &companyID
	}
	if ts.State == ScopeStateApproved {
		if _, err := s.EnsureScopeTargetAsset(taskID, &ts); err != nil {
			return ts, true, err
		}
	}
	return ts, true, nil
}
