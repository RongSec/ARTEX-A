package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// publicDNSServers returns the public resolvers used for the second DNS lookup.
// ARTEX_PUBLIC_DNS (comma separated host:port or bare host) overrides defaults.
func publicDNSServers() []string {
	raw := strings.TrimSpace(os.Getenv("ARTEX_PUBLIC_DNS"))
	if raw == "" {
		raw = "223.5.5.5:53,119.29.29.29:53,1.1.1.1:53,8.8.8.8:53"
	}
	var out []string
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(tok); err != nil {
			tok = net.JoinHostPort(strings.Trim(tok, "[]"), "53")
		}
		if seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	if len(out) == 0 {
		out = []string{"223.5.5.5:53", "119.29.29.29:53"}
	}
	return out
}

type dualDNSResult struct {
	Local          []string
	LocalResolver  string
	Public         []string
	PublicResolver string
	Exp            time.Time
}

var dualDNSCache sync.Map // host -> dualDNSResult

func ipAddrsToStrings(addrs []net.IPAddr) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		ip := a.IP.String()
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func lookupLocalDNS(ctx context.Context, host string) ([]string, string, error) {
	lctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lctx, host)
	if err != nil {
		return nil, "system", err
	}
	ips := ipAddrsToStrings(addrs)
	if len(ips) == 0 {
		return nil, "system", fmt.Errorf("no local A/AAAA records")
	}
	return ips, "system", nil
}

func lookupPublicDNS(ctx context.Context, host string) ([]string, string, error) {
	var lastErr error
	for _, server := range publicDNSServers() {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		server := server
		sctx, cancel := context.WithTimeout(ctx, 1000*time.Millisecond)
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 800 * time.Millisecond}
				return d.DialContext(dctx, "udp", server)
			},
		}
		addrs, err := r.LookupIPAddr(sctx, host)
		cancel()
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", server, err)
			continue
		}
		ips := ipAddrsToStrings(addrs)
		if len(ips) == 0 {
			lastErr = fmt.Errorf("%s: no A/AAAA records", server)
			continue
		}
		return ips, "udp://" + server, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public DNS servers configured")
	}
	return nil, "", lastErr
}

// dualResolveHost returns cached 当前环境 DNS + 公网 DNS answers for host.
// IP literals are returned directly without querying DNS.
func dualResolveHost(host string) dualDNSResult {
	h := guard.NormalizeHost(host)
	if h == "" {
		return dualDNSResult{Exp: time.Now().Add(20 * time.Second)}
	}
	if ip := net.ParseIP(h); ip != nil {
		return dualDNSResult{Local: []string{ip.String()}, LocalResolver: "literal", Exp: time.Now().Add(10 * time.Minute)}
	}
	if v, ok := dualDNSCache.Load(h); ok {
		if e, ok := v.(dualDNSResult); ok && time.Now().Before(e.Exp) {
			return e
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2600*time.Millisecond)
	defer cancel()
	res := dualDNSResult{}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ips, resolver, err := lookupLocalDNS(ctx, h)
		if err == nil {
			res.Local, res.LocalResolver = ips, resolver
		}
	}()
	go func() {
		defer wg.Done()
		ips, resolver, err := lookupPublicDNS(ctx, h)
		if err == nil {
			res.Public, res.PublicResolver = ips, resolver
		}
	}()
	wg.Wait()
	ttl := 5 * time.Minute
	if len(res.Local) == 0 && len(res.Public) == 0 {
		ttl = 20 * time.Second
	}
	res.Exp = time.Now().Add(ttl)
	dualDNSCache.Store(h, res)
	return res
}

type parsedAllowEntry struct {
	Host  string
	Root  string
	CIDR  string
	Ports []int
}

// parseExtraAllowlistEntry parses one line/token from network_egress_extra_allowlist.
// Pojun base-domain 语义：裸域名 = 该域名及子域后缀（全端口），*.domain 同义；
// 只有显式 host:port / http(s)://host:port 才限制端口；裸 IP/CIDR 全端口。
func parseExtraAllowlistEntry(raw string) (parsedAllowEntry, bool) {
	tok := strings.TrimSpace(raw)
	if tok == "" || strings.HasPrefix(tok, "#") {
		return parsedAllowEntry{}, false
	}
	if strings.Contains(tok, "://") {
		u, err := url.Parse(tok)
		if err != nil || u == nil {
			return parsedAllowEntry{}, false
		}
		h := guard.NormalizeHost(u.Hostname())
		if h == "" {
			return parsedAllowEntry{}, false
		}
		if p := strings.TrimSpace(u.Port()); p != "" {
			port, perr := strconv.Atoi(p)
			if perr != nil || port <= 0 || port > 65535 {
				return parsedAllowEntry{}, false
			}
			return parsedAllowEntry{Host: h, Ports: []int{port}}, true
		}
		if net.ParseIP(h) != nil {
			return parsedAllowEntry{Host: h}, true
		}
		return parsedAllowEntry{Root: h}, true
	}
	if strings.HasPrefix(tok, "*.") {
		root := guard.NormalizeHost(strings.TrimPrefix(tok, "*."))
		if root == "" || net.ParseIP(root) != nil || !strings.Contains(root, ".") {
			return parsedAllowEntry{}, false
		}
		return parsedAllowEntry{Root: root}, true
	}
	if strings.Contains(tok, "/") {
		if _, n, err := net.ParseCIDR(tok); err == nil && n != nil {
			return parsedAllowEntry{CIDR: n.String()}, true
		}
		return parsedAllowEntry{}, false
	}
	if h, p, err := net.SplitHostPort(tok); err == nil {
		host := guard.NormalizeHost(h)
		port, perr := strconv.Atoi(p)
		if host == "" || perr != nil || port <= 0 || port > 65535 {
			return parsedAllowEntry{}, false
		}
		return parsedAllowEntry{Host: host, Ports: []int{port}}, true
	}
	host := guard.NormalizeHost(tok)
	if host == "" {
		return parsedAllowEntry{}, false
	}
	if net.ParseIP(host) != nil {
		return parsedAllowEntry{Host: host}, true
	}
	if !strings.Contains(host, ".") {
		return parsedAllowEntry{}, false
	}
	// 裸域名按 Pojun base-domain 处理：自身及子域后缀、全端口。
	return parsedAllowEntry{Root: host}, true
}

func unionPorts(dst []int, ports []int) []int {
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		found := false
		for _, e := range dst {
			if e == p {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, p)
		}
	}
	sort.Ints(dst)
	return dst
}

func hostPortsFor(host string, hostPorts map[string][]int) ([]int, bool) {
	if len(hostPorts) == 0 {
		return nil, false
	}
	norm := guard.NormalizeHost(host)
	for k, ports := range hostPorts {
		if guard.NormalizeHost(k) == norm {
			return ports, len(ports) > 0
		}
	}
	return nil, false
}

// scopeRuleUnrestrictedHost 检查 host 是否已被无端口限制规则覆盖（Hosts/
// RootDomains/CIDRs/ResolvedIPs）。命中时显式端口限制不生效（并集语义）。
func scopeRuleUnrestrictedHost(out *guard.ScopeAllowlist, host string) bool {
	if out == nil {
		return false
	}
	h := guard.NormalizeHost(host)
	if h == "" {
		return false
	}
	for _, x := range out.Hosts {
		if guard.NormalizeHost(x) == h {
			return true
		}
	}
	for _, r := range out.RootDomains {
		nr := strings.ToLower(strings.Trim(strings.TrimSpace(r), "."))
		if nr != "" && (h == nr || strings.HasSuffix(h, "."+nr)) {
			return true
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		for _, c := range out.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
				return true
			}
		}
		for _, rip := range out.ResolvedIPs {
			if guard.NormalizeHost(rip) == h {
				return true
			}
		}
	}
	return false
}

// scopeHostRestriction returns the effective port rule for an allowed host:
// restricted=false means all ports; allowed=false means host is not in scope.
func scopeHostRestriction(out *guard.ScopeAllowlist, host string) (ports []int, restricted bool, allowed bool) {
	if out == nil {
		return nil, false, false
	}
	h := guard.NormalizeHost(host)
	if h == "" {
		return nil, false, false
	}
	if scopeRuleUnrestrictedHost(out, h) {
		return nil, false, true
	}
	if ports, ok := hostPortsFor(h, out.HostPorts); ok {
		return ports, true, true
	}
	return nil, false, false
}

// applyExtraEgressAllowlist merges the policy's preset public whitelist (Pojun
// base-domain semantics) into the task allowlist.
func applyExtraEgressAllowlist(out *guard.ScopeAllowlist, raw string) {
	if out == nil || strings.TrimSpace(raw) == "" {
		return
	}
	if out.HostPorts == nil {
		out.HostPorts = map[string][]int{}
	}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		ent, ok := parseExtraAllowlistEntry(tok)
		if !ok {
			continue
		}
		switch {
		case ent.CIDR != "":
			out.CIDRs = append(out.CIDRs, ent.CIDR)
		case ent.Root != "":
			out.RootDomains = append(out.RootDomains, ent.Root)
		case ent.Host != "":
			if len(ent.Ports) == 0 {
				if !scopeRuleUnrestrictedHost(out, ent.Host) {
					out.Hosts = append(out.Hosts, ent.Host)
				}
				delete(out.HostPorts, ent.Host)
			} else if !scopeRuleUnrestrictedHost(out, ent.Host) {
				out.HostPorts[ent.Host] = unionPorts(out.HostPorts[ent.Host], ent.Ports)
			}
		}
	}
}

func scopeIPInCIDRs(out *guard.ScopeAllowlist, ip net.IP) bool {
	if out == nil || ip == nil {
		return false
	}
	for _, c := range out.CIDRs {
		if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// applyRecordedScopeResolutions 把持久化的 host→IP 记录纳入 allowlist；端口规则
// 只按当前 host 的 allowlist 规则决定（不信任旧 asset_network_resolutions.port，
// 避免历史 service URL 的端口把同 IP/同域名的其他端口钉死）。
func applyRecordedScopeResolutions(out *guard.ScopeAllowlist, records []db.TaskNetworkResolutionRecord) {
	if out == nil || len(records) == 0 {
		return
	}
	if out.HostPorts == nil {
		out.HostPorts = map[string][]int{}
	}
	for _, rec := range records {
		ip := net.ParseIP(strings.TrimSpace(rec.IP))
		if ip == nil || rec.IP == "" {
			continue
		}
		host := guard.NormalizeHost(rec.Host)
		if host == "" {
			continue
		}
		ports, restricted, allowed := scopeHostRestriction(out, host)
		if !allowed {
			continue
		}
		s := ip.String()
		if restricted {
			if scopeRuleUnrestrictedHost(out, s) || scopeIPInCIDRs(out, ip) {
				continue
			}
			out.HostPorts[s] = unionPorts(out.HostPorts[s], ports)
		} else {
			dup := false
			for _, rip := range out.ResolvedIPs {
				if guard.NormalizeHost(rip) == s {
					dup = true
					break
				}
			}
			if !dup {
				out.ResolvedIPs = append(out.ResolvedIPs, s)
			}
			delete(out.HostPorts, s)
		}
	}
}

// finalizeAllowedScope canonicalizes the allowlist, resolves approved domain
// hosts (and base-domain roots) with current environment + public DNS, and
// applies the host's unrestricted/restricted rule to their resolved IPs.
func finalizeAllowedScope(ctx context.Context, out *guard.ScopeAllowlist) {
	if out == nil {
		return
	}
	// 1) Normalize host / root / CIDR.
	hostSeen := map[string]bool{}
	hosts := make([]string, 0, len(out.Hosts))
	for _, h := range out.Hosts {
		nh := guard.NormalizeHost(h)
		if nh == "" || hostSeen[nh] {
			continue
		}
		hostSeen[nh] = true
		hosts = append(hosts, nh)
	}
	rootSeen := map[string]bool{}
	roots := make([]string, 0, len(out.RootDomains))
	for _, r := range out.RootDomains {
		nr := guard.NormalizeHost(r)
		if nr == "" || rootSeen[nr] {
			continue
		}
		rootSeen[nr] = true
		roots = append(roots, nr)
	}
	cidrSeen := map[string]bool{}
	cidrs := make([]string, 0, len(out.CIDRs))
	for _, c := range out.CIDRs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil || n == nil {
			continue
		}
		key := n.String()
		if cidrSeen[key] {
			continue
		}
		cidrSeen[key] = true
		cidrs = append(cidrs, key)
	}
	sort.Strings(hosts)
	sort.Strings(roots)
	sort.Strings(cidrs)
	out.Hosts, out.RootDomains, out.CIDRs = hosts, roots, cidrs

	// 2) Split existing HostPorts into hostname restrictions and already-resolved
	// IP restrictions; unrestricted rules win over explicit-port pins.
	hostRestricted := map[string][]int{}
	ipRestricted := map[string][]int{}
	for k, ports := range out.HostPorts {
		nk := guard.NormalizeHost(k)
		if nk == "" {
			continue
		}
		ports = unionPorts(nil, ports)
		if len(ports) == 0 {
			continue
		}
		if ip := net.ParseIP(nk); ip != nil {
			if scopeIPInCIDRs(out, ip) || scopeRuleUnrestrictedHost(out, nk) {
				continue
			}
			ipRestricted[nk] = unionPorts(ipRestricted[nk], ports)
		} else {
			if scopeRuleUnrestrictedHost(out, nk) {
				continue
			}
			hostRestricted[nk] = unionPorts(hostRestricted[nk], ports)
		}
	}

	// 3) Seed unrestricted resolved IPs from recorded / existing ResolvedIPs.
	unrestrictedIP := map[string]bool{}
	for _, rip := range out.ResolvedIPs {
		ip := net.ParseIP(strings.TrimSpace(rip))
		if ip == nil {
			continue
		}
		s := ip.String()
		unrestrictedIP[s] = true
		delete(ipRestricted, s)
	}
	for s := range ipRestricted {
		if ip := net.ParseIP(s); ip != nil && scopeIPInCIDRs(out, ip) {
			delete(ipRestricted, s)
		}
	}

	// 4) Resolve unrestricted hosts/roots and restricted hostnames with both
	// current-environment and public DNS; IP literals short-circuit in dualResolveHost.
	type resolveOutcome struct {
		host       string
		ports      []int
		restricted bool
		res        dualDNSResult
	}
	tasks := make([]resolveOutcome, 0, len(out.Hosts)+len(out.RootDomains)+len(hostRestricted))
	for _, h := range out.Hosts {
		if containsWildcard(h) {
			continue
		}
		tasks = append(tasks, resolveOutcome{host: h})
	}
	for _, r := range out.RootDomains {
		if containsWildcard(r) {
			continue
		}
		tasks = append(tasks, resolveOutcome{host: r})
	}
	for h, ports := range hostRestricted {
		if containsWildcard(h) || scopeRuleUnrestrictedHost(out, h) {
			continue
		}
		tasks = append(tasks, resolveOutcome{host: h, ports: ports, restricted: true})
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].host < tasks[j].host })
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range tasks {
		i := i
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			tasks[i].res = dualResolveHost(tasks[i].host)
		}()
	}
	wg.Wait()

	applyIP := func(rawIP string, ports []int, restricted bool) {
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip == nil {
			return
		}
		s := ip.String()
		if restricted {
			if unrestrictedIP[s] || scopeIPInCIDRs(out, ip) {
				return
			}
			ipRestricted[s] = unionPorts(ipRestricted[s], ports)
			return
		}
		unrestrictedIP[s] = true
		delete(ipRestricted, s)
	}
	for _, oc := range tasks {
		for _, ip := range append(append([]string{}, oc.res.Local...), oc.res.Public...) {
			applyIP(ip, oc.ports, oc.restricted)
		}
	}

	resolved := make([]string, 0, len(unrestrictedIP))
	for ip := range unrestrictedIP {
		resolved = append(resolved, ip)
	}
	sort.Strings(resolved)
	out.ResolvedIPs = resolved

	cleaned := map[string][]int{}
	for h, ports := range hostRestricted {
		ports = unionPorts(nil, ports)
		if len(ports) > 0 && !scopeRuleUnrestrictedHost(out, h) {
			cleaned[h] = ports
		}
	}
	for ip, ports := range ipRestricted {
		if unrestrictedIP[ip] {
			continue
		}
		if parsed := net.ParseIP(ip); parsed != nil && scopeIPInCIDRs(out, parsed) {
			continue
		}
		ports = unionPorts(nil, ports)
		if len(ports) > 0 {
			cleaned[ip] = ports
		}
	}
	out.HostPorts = cleaned
}

func containsWildcard(s string) bool {
	return strings.Contains(s, "*")
}

// refreshTaskAssetResolutions resolves every task-creation/manual asset host with
// both current environment DNS and public DNS, and stores the answers in
// asset_network_resolutions (allowed-request-scope records; never new assets).
func (s *Server) refreshTaskAssetResolutions(ctx context.Context, taskID int64) error {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	rows, err := s.m.pg.QueryContext(ctx, `
		SELECT a.id, COALESCE(a.domain,''), COALESCE(a.url,'')
		FROM task_asset_links l JOIN assets a ON a.id=l.asset_id
		WHERE l.task_id=$1 AND l.source IN ('task','manual')
		ORDER BY a.id`, taskID)
	if err != nil {
		return err
	}
	type resolveTarget struct {
		assetID int64
		host    string
		port    int
	}
	seen := map[string]bool{}
	var targets []resolveTarget
	for rows.Next() {
		var id int64
		var domain, rawURL string
		if err := rows.Scan(&id, &domain, &rawURL); err != nil {
			rows.Close()
			return err
		}
		host := ""
		// port 仅用于页面展示“允许请求范围”；只有输入带显式端口才记录端口，
		// 无端口输入的端口策略是全端口，记录 0 表示 any。
		hport := 0
		if rawURL != "" {
			if u, perr := url.Parse(rawURL); perr == nil {
				host = guard.NormalizeHost(u.Hostname())
				if p := strings.TrimSpace(u.Port()); p != "" {
					if n, e := strconv.Atoi(p); e == nil && n > 0 && n <= 65535 {
						hport = n
					}
				}
			}
		}
		if host == "" && domain != "" {
			host = guard.NormalizeHost(domain)
		}
		if host == "" {
			continue
		}
		// IP 字面量也写入“允许请求范围”（resolver=literal，仅当前环境列显示），
		// 这样页面上对直接 IP 目标也能看到放行范围，而不是空白。
		key := fmt.Sprintf("%s|%d", host, hport)
		if seen[key] {
			continue
		}
		seen[key] = true
		targets = append(targets, resolveTarget{assetID: id, host: host, port: hport})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(targets) == 0 {
		return nil
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, t := range targets {
		t := t
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := dualResolveHost(t.host)
			if len(res.Local) == 0 && len(res.Public) == 0 {
				return
			}
			var recs []db.AssetNetworkResolution
			for _, ip := range res.Local {
				recs = append(recs, db.AssetNetworkResolution{IP: ip, Source: "local", Resolver: res.LocalResolver})
			}
			for _, ip := range res.Public {
				recs = append(recs, db.AssetNetworkResolution{IP: ip, Source: "public", Resolver: res.PublicResolver})
			}
			if err := s.m.pg.ReplaceAssetNetworkResolutions(taskID, t.assetID, t.host, t.port, recs); err != nil {
				log.Printf("[egress-scope] task %d asset %d (%s:%d) 保存 DNS 记录失败: %v", taskID, t.assetID, t.host, t.port, err)
			}
		}()
	}
	wg.Wait()
	return nil
}

func (s *Server) refreshTaskAssetResolutionsAsync(taskID int64) {
	if taskID <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := s.refreshTaskAssetResolutions(ctx, taskID); err != nil {
			log.Printf("[egress-scope] task %d DNS 解析记录刷新失败: %v", taskID, err)
		}
	}()
}

var egressScopeRefreshMu sync.Mutex
var egressScopeRefreshLast = map[int64]time.Time{}

// triggerEgressScopeRefresh keeps the assets page poll from rewriting DNS rows
// every 10s; manual asset changes / task start call refreshTaskAssetResolutionsAsync directly.
func (s *Server) triggerEgressScopeRefresh(taskID int64) {
	egressScopeRefreshMu.Lock()
	last := egressScopeRefreshLast[taskID]
	if time.Since(last) < time.Minute {
		egressScopeRefreshMu.Unlock()
		return
	}
	egressScopeRefreshLast[taskID] = time.Now()
	egressScopeRefreshMu.Unlock()
	s.refreshTaskAssetResolutionsAsync(taskID)
}

// taskEgressScope serves GET /api/tasks/{id}/egress-scope: the asset hosts with
// their dual-DNS answers and the active external allowlist.
func (s *Server) taskEgressScope(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	// Refresh in the background (at most once/minute per task); return current records immediately.
	s.triggerEgressScopeRefresh(id)
	rows, err := s.m.pg.ListTaskAssetResolutions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p := s.loadHoneypotPolicy()
	writeJSON(w, 200, map[string]any{
		"task_id":                  id,
		"items":                    rows,
		"public_dns":               publicDNSServers(),
		"extra_allowlist":          p.NetworkEgressExtraAllowlist,
		"master_enabled":           p.Enabled,
		"egress_allowlist_enabled": p.Enabled && p.Sandbox.RuntimeEnabled && p.Sandbox.NetworkEgressAllowlist,
	})
}
