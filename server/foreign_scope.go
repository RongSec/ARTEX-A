package server

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/intercept"
)

// taskScopeResolver 提供任务已批准范围 allowlist（egress 代理与宿主侧 WebFetch
// 窄校验共用）。外部任务资产登记表 task_foreign_assets 仍用于阅读者 hint 展示，
// 但不再参与执行期命令文本拦截（范围硬边界已移除）。
//
// 查询失败一律向上返回 error，由调用方按 fail-closed 处理。
type taskScopeResolver struct {
	pg     *db.DB
	assets *db.AssetStore
	// extraAllowlist 返回公共外网白名单（github/NVD 等），由蜜罐策略提供。
	extraAllowlist func() string
	// policy 返回指定任务的生效范围扩张策略（all/covered/off，按任务覆盖→项目覆盖→
	// 系统全局解析）；off 时旧 source=auto 的自动扩张行不再进入 allowlist，保证 off
	// 只放行显式声明与人工批准的范围。
	policy func(taskID int64) string
}

func (r taskScopeResolver) autoApprovePolicy(taskID int64) string {
	if r.policy == nil {
		return db.ScopeAutoApproveAll
	}
	return db.NormalizeScopeAutoApprove(r.policy(taskID))
}

// AllowedScope implements guard.AllowlistResolver (v0.4.48 fail-closed scope):
// approved allowlist = task's linked asset hosts + task_scope rows (root_domain /
// subdomain / service / ip / cidr / company assets). Any query error is returned
// and the guard fails closed.
// ScopeEnforced implements guard.ScopeEnforcementGate: fail-closed allowlist
// enforcement applies only to tasks whose independent runtime sandbox switch is on
// (tasks.sandbox_enabled；与 honeypot_mode 解耦) or forced retest sessions.
// Ordinary tasks without sandbox keep the original foreign-scope behavior so benign
// probes such as 127.0.0.1/8.8.8.8 or redirects to www do not pause unrelated work.
func (r taskScopeResolver) ScopeEnforced(ctx context.Context, taskID int64) (bool, error) {
	// 漏洞复测会话强制启用范围 allowlist。
	if guard.HoneypotGuardForced(ctx) {
		return true, nil
	}
	if r.pg == nil {
		return false, errors.New("scope resolver unavailable")
	}
	var enforced bool
	if err := r.pg.QueryRowContext(ctx,
		`SELECT COALESCE(sandbox_enabled, COALESCE(honeypot_mode,'off') <> 'off')
		   FROM tasks WHERE id=$1`, taskID).Scan(&enforced); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return enforced, nil
}

func (r taskScopeResolver) AllowedScope(ctx context.Context, taskID int64) (guard.ScopeAllowlist, error) {
	if r.assets == nil || r.pg == nil {
		return guard.ScopeAllowlist{}, errors.New("scope resolver unavailable")
	}
	enforced, err := r.ScopeEnforced(ctx, taskID)
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	if enforced {
		// 沙箱任务：使用「已批准基线」（task/manual 资产 + task_scope state=approved，
		// 含基线内自动扩与人工批准的 agent 行）；pending/rejected 一律不进入 allowlist。
		return r.approvedTaskScope(ctx, taskID)
	}
	own, err := r.assets.HostsByTask(taskID)
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	out := guard.ScopeAllowlist{Hosts: append([]string(nil), own...), HostPorts: map[string][]int{}}
	rows, err := r.pg.QueryContext(ctx, `
SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,'')
FROM task_scope
WHERE task_id=$1 AND COALESCE(state,'approved')='approved'
  AND ($2 <> 'off' OR COALESCE(source,'') <> 'auto')`, taskID, r.autoApprovePolicy(taskID))
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	defer rows.Close()
	var companyIDs []int64
	for rows.Next() {
		var kind, domain, netStr, value string
		var companyID int64
		if err := rows.Scan(&kind, &domain, &netStr, &companyID, &value); err != nil {
			return guard.ScopeAllowlist{}, err
		}
		switch kind {
		case "root_domain":
			if domain != "" {
				out.RootDomains = append(out.RootDomains, domain)
			}
		case "subdomain", "service", "domain":
			if domain != "" {
				out.Hosts = append(out.Hosts, domain)
			}
			if kind == "service" && value != "" {
				addScopeURLPorts(&out, value)
			}
		case "ip", "cidr":
			if netStr != "" {
				out.CIDRs = append(out.CIDRs, netStr)
			}
		case "company":
			if companyID > 0 {
				companyIDs = append(companyIDs, companyID)
			}
		case "url":
			if value != "" {
				out.Hosts = append(out.Hosts, value)
				addScopeURLPorts(&out, value)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return guard.ScopeAllowlist{}, err
	}
	for _, cid := range companyIDs {
		crows, err := r.pg.QueryContext(ctx, `SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'') FROM assets WHERE company_id=$1`, cid)
		if err != nil {
			return guard.ScopeAllowlist{}, err
		}
		for crows.Next() {
			var domain, ip, assetURL string
			if err := crows.Scan(&domain, &ip, &assetURL); err != nil {
				crows.Close()
				return guard.ScopeAllowlist{}, err
			}
			if domain != "" {
				out.Hosts = append(out.Hosts, domain)
			}
			if ip != "" {
				out.Hosts = append(out.Hosts, ip)
			}
			if assetURL != "" {
				addScopeURLPorts(&out, assetURL)
			}
		}
		if err := crows.Err(); err != nil {
			crows.Close()
			return guard.ScopeAllowlist{}, err
		}
		crows.Close()
	}
	// Asset URLs carry port information (e.g. http://192.168.225.28:8080):
	// collect them so the allowlist can pin that host to its approved ports and
	// refuse same-host admin ports such as :8443.
	arows, err := r.pg.QueryContext(ctx, `
SELECT COALESCE(a.url,'') FROM assets a
JOIN task_asset_links l ON l.asset_id=a.id
WHERE l.task_id=$1 AND COALESCE(a.url,'') <> ''`, taskID)
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	for arows.Next() {
		var u string
		if err := arows.Scan(&u); err != nil {
			arows.Close()
			return guard.ScopeAllowlist{}, err
		}
		addScopeURLPorts(&out, u)
	}
	if err := arows.Err(); err != nil {
		arows.Close()
		return guard.ScopeAllowlist{}, err
	}
	arows.Close()

	// Also allow the resolved IPs of explicitly approved hosts (agents often
	// resolve the target domain and then connect to its IP; without this, the
	// host-string allowlist blocks the target's own address). Now includes both
	// current-environment DNS and public DNS answers plus the policy's public
	// internet whitelist (github/NVD...).
	_ = r.finalizeScope(ctx, taskID, &out)
	return out, nil
}

// finalizeScope merges the public internet whitelist, persisted DNS records and
// fresh dual-DNS answers into the allowlist, binding resolved IPs to the same
// port restrictions as their hostname.
func (r taskScopeResolver) finalizeScope(ctx context.Context, taskID int64, out *guard.ScopeAllowlist) error {
	if r.extraAllowlist != nil {
		applyExtraEgressAllowlist(out, r.extraAllowlist())
	}
	var recorded map[string][]int
	if r.pg != nil {
		if rows, err := r.pg.ListTaskNetworkResolvedIPs(taskID); err == nil {
			recorded = rows
		}
	}
	finalizeAllowedScope(ctx, recorded, out)
	return nil
}

// approvedTaskScope builds the allowlist for a sandbox-enabled task from the
// approved scope baseline: task-creation targets (task_asset_links.source='task'),
// manual asset additions (source='manual'), and task_scope rows with state='approved'
// (manual + baseline auto-expansion + approved agent additions). Pending/rejected
// scope rows are excluded; ports come from URLs so :8080 cannot reach :8443.
func (r taskScopeResolver) approvedTaskScope(ctx context.Context, taskID int64) (guard.ScopeAllowlist, error) {
	out := guard.ScopeAllowlist{HostPorts: map[string][]int{}}
	rows, err := r.pg.QueryContext(ctx, `
SELECT COALESCE(a.type,''), COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM task_asset_links l JOIN assets a ON a.id=l.asset_id
WHERE l.task_id=$1 AND l.source IN ('task','manual')`, taskID)
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	for rows.Next() {
		var kind, domain, ip, rawURL string
		if err := rows.Scan(&kind, &domain, &ip, &rawURL); err != nil {
			rows.Close()
			return guard.ScopeAllowlist{}, err
		}
		if kind == "root_domain" && domain != "" {
			out.RootDomains = append(out.RootDomains, domain)
		} else if domain != "" {
			out.Hosts = append(out.Hosts, domain)
		}
		if ip != "" {
			out.Hosts = append(out.Hosts, ip)
		}
		if rawURL != "" {
			out.Hosts = append(out.Hosts, rawURL)
			addScopeURLPorts(&out, rawURL)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return guard.ScopeAllowlist{}, err
	}
	rows.Close()

	srows, err := r.pg.QueryContext(ctx, `
SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0)
FROM task_scope
WHERE task_id=$1 AND COALESCE(state,'approved')='approved'
  AND ($2 <> 'off' OR COALESCE(source,'') <> 'auto')`, taskID, r.autoApprovePolicy(taskID))
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	defer srows.Close()
	var companyIDs []int64
	for srows.Next() {
		var kind, domain, netStr, value string
		var companyID int64
		if err := srows.Scan(&kind, &domain, &netStr, &value, &companyID); err != nil {
			return guard.ScopeAllowlist{}, err
		}
		switch kind {
		case "root_domain":
			if domain != "" {
				out.RootDomains = append(out.RootDomains, domain)
			}
		case "subdomain", "service", "domain":
			if domain != "" {
				out.Hosts = append(out.Hosts, domain)
			}
			if kind == "service" && value != "" {
				addScopeURLPorts(&out, value)
			}
		case "ip", "cidr":
			if netStr != "" {
				out.CIDRs = append(out.CIDRs, netStr)
			}
		case "url":
			if value != "" {
				out.Hosts = append(out.Hosts, value)
				addScopeURLPorts(&out, value)
			}
		case "company":
			if companyID > 0 {
				companyIDs = append(companyIDs, companyID)
			}
		}
	}
	if err := srows.Err(); err != nil {
		return guard.ScopeAllowlist{}, err
	}
	for _, cid := range companyIDs {
		crows, err := r.pg.QueryContext(ctx, `SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'') FROM assets WHERE company_id=$1`, cid)
		if err != nil {
			return guard.ScopeAllowlist{}, err
		}
		for crows.Next() {
			var domain, ip, assetURL string
			if err := crows.Scan(&domain, &ip, &assetURL); err != nil {
				crows.Close()
				return guard.ScopeAllowlist{}, err
			}
			if domain != "" {
				out.Hosts = append(out.Hosts, domain)
			}
			if ip != "" {
				out.Hosts = append(out.Hosts, ip)
			}
			if assetURL != "" {
				out.Hosts = append(out.Hosts, assetURL)
				addScopeURLPorts(&out, assetURL)
			}
		}
		if err := crows.Err(); err != nil {
			crows.Close()
			return guard.ScopeAllowlist{}, err
		}
		crows.Close()
	}
	_ = r.finalizeScope(ctx, taskID, &out)
	return out, nil
}

// addScopeURLPorts parses a scoped service/url value and records its host:port.
// Missing explicit port is derived from http/https so default ports are pinned.
func addScopeURLPorts(out *guard.ScopeAllowlist, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.Contains(raw, "://") {
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	host := guard.NormalizeHost(u.Hostname())
	if host == "" {
		return
	}
	port := 0
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	} else {
		switch strings.ToLower(u.Scheme) {
		case "http", "ws":
			port = 80
		case "https", "wss":
			port = 443
		}
	}
	if port <= 0 || port > 65535 {
		return
	}
	if out.HostPorts == nil {
		out.HostPorts = map[string][]int{}
	}
	for _, existing := range out.HostPorts[host] {
		if existing == port {
			return
		}
	}
	out.HostPorts[host] = append(out.HostPorts[host], port)
}

type resolvedIPCacheEntry struct {
	ips []string
	exp time.Time
}

var resolvedIPCache sync.Map // host -> resolvedIPCacheEntry

func resolveApprovedHostIPs(hosts []string) []string {
	seenHost := map[string]struct{}{}
	seenIP := map[string]struct{}{}
	var out []string
	for _, raw := range hosts {
		host := guard.NormalizeHost(raw)
		if host == "" || strings.Contains(host, "*") {
			continue
		}
		if _, ok := seenHost[host]; ok {
			continue
		}
		seenHost[host] = struct{}{}
		var ips []string
		if ip := net.ParseIP(host); ip != nil {
			ips = []string{ip.String()}
		} else {
			if len(seenHost) > 32 {
				break
			}
			ips = lookupHostIPs(host)
		}
		for _, ip := range ips {
			if _, ok := seenIP[ip]; ok {
				continue
			}
			seenIP[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

func lookupHostIPs(host string) []string {
	if v, ok := resolvedIPCache.Load(host); ok {
		if entry, ok := v.(resolvedIPCacheEntry); ok && time.Now().Before(entry.exp) {
			return entry.ips
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	var ips []string
	seen := map[string]struct{}{}
	if err == nil {
		for _, a := range addrs {
			if a.IP == nil {
				continue
			}
			ip := a.IP.String()
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}
	exp := time.Now().Add(5 * time.Minute)
	if err != nil || len(ips) == 0 {
		exp = time.Now().Add(30 * time.Second)
	}
	resolvedIPCache.Store(host, resolvedIPCacheEntry{ips: ips, exp: exp})
	return ips
}

// newTaskGuard 构造任务/聊天 Guard：接入 DB 规则/判官与蜜罐硬拦截，并为宿主侧
// WebFetch 注入任务 allowlist 窄校验数据源（命令文本不再做范围扫描）。
func (s *Server) newTaskGuard() *guard.Guard {
	g := guard.NewWithInterceptor(s.m.interceptor)
	g.SetScopeResolver(taskScopeResolver{pg: s.m.pg, assets: s.m.assets, extraAllowlist: func() string { return s.loadHoneypotPolicy().NetworkEgressExtraAllowlist }, policy: func(taskID int64) string {
		return effectiveScopeAutoApprove(s.m.pg, taskID, s.loadHoneypotPolicy().Scope.AutoApprove)
	}})
	wireHoneypotGuard(g, s.loadHoneypotPolicy, func(id int64) string {
		if s.m != nil {
			if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok && t != nil {
				return t.lifecycleSnapshot().HoneypotMode
			}
		}
		return ""
	}, s.m.pg)
	return g
}

// newPlannerGuard 是规划者专用 Guard：跳过 DB 规则/判官（避免 add_intent 正文里
// 的命令样例被误拦），保留蜜罐命令硬拦截与宿主侧 WebFetch 窄校验。
func (s *Server) newPlannerGuard() *guard.Guard {
	g := guard.NewWithInterceptor(s.m.interceptor)
	g.SetScopeResolver(taskScopeResolver{pg: s.m.pg, assets: s.m.assets, extraAllowlist: func() string { return s.loadHoneypotPolicy().NetworkEgressExtraAllowlist }, policy: func(taskID int64) string {
		return effectiveScopeAutoApprove(s.m.pg, taskID, s.loadHoneypotPolicy().Scope.AutoApprove)
	}})
	g.SetBypassIntercept(true)
	wireHoneypotGuard(g, s.loadHoneypotPolicy, func(id int64) string {
		if s.m != nil {
			if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok && t != nil {
				return t.lifecycleSnapshot().HoneypotMode
			}
		}
		return ""
	}, s.m.pg)
	return g
}

// guardForManager 是 taskFromPG 用的包级版本（Manager 初始化阶段还没有 *Server）。
func guardForManager(m *Manager, ic *intercept.Interceptor) *guard.Guard {
	g := guard.NewWithInterceptor(ic)
	g.SetScopeResolver(taskScopeResolver{pg: m.pg, assets: m.assets, extraAllowlist: func() string { return loadHoneypotPolicyFromPG(m.pg).NetworkEgressExtraAllowlist }, policy: func(taskID int64) string {
		return effectiveScopeAutoApprove(m.pg, taskID, loadHoneypotPolicyFromPG(m.pg).Scope.AutoApprove)
	}})
	wireHoneypotGuard(g, func() HoneypotPolicy { return loadHoneypotPolicyFromPG(m.pg) }, func(id int64) string {
		if m != nil {
			if t, ok := m.Task(strconv.FormatInt(id, 10)); ok && t != nil {
				return t.lifecycleSnapshot().HoneypotMode
			}
		}
		return ""
	}, m.pg)
	return g
}

// wireHoneypotGuard installs the code-owned honeypot hard guard on a Guard.
// Effective only when 蜜罐对抗总开关 is enabled AND (ctx is a forced retest
// session OR the task itself is in a honeypot mode != off). When the master
// switch is off, all scanning is skipped so ordinary tasks are untouched.
func wireHoneypotGuard(g *guard.Guard, loadPolicy func() HoneypotPolicy, taskMode func(int64) string, pg *db.DB) {
	if g == nil {
		return
	}
	g.SetHoneypotPolicy(honeyguard.Policy{
		Enabled:        true,
		Mode:           honeyguard.ActionBlock,
		QuarantineMode: honeyguard.ActionBlock,
	})
	g.SetHoneypotGate(func(ctx context.Context) bool {
		if !loadPolicy().Enabled {
			return false
		}
		if guard.HoneypotGuardForced(ctx) {
			return true
		}
		id, err := strconv.ParseInt(intercept.TaskIDFromContext(ctx), 10, 64)
		if err != nil || id <= 0 {
			return false
		}
		mode := ""
		if taskMode != nil {
			mode = taskMode(id)
		}
		if mode == "" && pg != nil {
			_ = pg.QueryRowContext(ctx, `SELECT COALESCE(honeypot_mode,'off') FROM tasks WHERE id=$1`, id).Scan(&mode)
		}
		return mode != "" && mode != "off"
	})
	g.SetHoneypotBlockedHook(func(ctx context.Context, taskID int64, rule, reason, cmd string) {
		agent.MarkRoundTaint(ctx, "honeypot_guard_blocked")
		if pg == nil {
			return
		}
		head := cmd
		if len(head) > 500 {
			head = head[:500]
		}
		_ = pg.RecordHoneypotEvent(taskID, "honeypot_guard_blocked", "命令被蜜罐反制硬规则拦截（"+rule+"）："+reason, map[string]any{
			"rule": rule, "command": head, "tool": "Bash/shell",
		})
	})
	// WebFetch 情报通道（搜索→看详情）：与蜜罐硬约束同一门控；仅在蜜罐任务/
	// 复测且总开关开启时生效，只放行公网 http(s):80/443，审计记为
	// web_research_request；私网/回环/元数据地址不走该通道。
	webGate := func(ctx context.Context) bool {
		if !loadPolicy().Enabled {
			return false
		}
		if guard.HoneypotGuardForced(ctx) {
			return true
		}
		tid, err := strconv.ParseInt(intercept.TaskIDFromContext(ctx), 10, 64)
		if err != nil || tid <= 0 {
			return false
		}
		mode := ""
		if taskMode != nil {
			mode = taskMode(tid)
		}
		if mode == "" && pg != nil {
			_ = pg.QueryRowContext(ctx, `SELECT COALESCE(honeypot_mode,'off') FROM tasks WHERE id=$1`, tid).Scan(&mode)
		}
		return mode != "" && mode != "off"
	}
	g.SetWebResearchGate(webGate)
	g.SetWebResearchHook(func(ctx context.Context, taskID int64, host string) {
		if pg == nil {
			return
		}
		meta := map[string]any{"host": host, "tool": "WebFetch", "channel": "intel"}
		if tid, err := strconv.ParseInt(intercept.TaskIDFromContext(ctx), 10, 64); err == nil && tid > 0 && taskID <= 0 {
			taskID = tid
		}
		_ = pg.RecordHoneypotEvent(taskID, "web_research_request", "WebFetch 情报通道放行公网详情页："+host, meta)
	})
}
