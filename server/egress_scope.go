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

// parseExtraAllowlistEntry parses one line/token from network_egress_extra_allowlist.
// Supported: host, host:port, http(s)://host[:port], and *.rootdomain.
func parseExtraAllowlistEntry(raw string) (host string, root string, ports []int, ok bool) {
	tok := strings.TrimSpace(raw)
	if tok == "" || strings.HasPrefix(tok, "#") {
		return "", "", nil, false
	}
	if strings.HasPrefix(strings.ToLower(tok), "http://") || strings.HasPrefix(strings.ToLower(tok), "https://") {
		u, err := url.Parse(tok)
		if err != nil {
			return "", "", nil, false
		}
		h := guard.NormalizeHost(u.Hostname())
		if h == "" {
			return "", "", nil, false
		}
		port := 0
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		if port <= 0 {
			if strings.EqualFold(u.Scheme, "https") {
				port = 443
			} else {
				port = 80
			}
		}
		return h, "", []int{port}, true
	}
	if strings.HasPrefix(tok, "*.") {
		root := strings.ToLower(strings.Trim(strings.TrimPrefix(tok, "*."), "."))
		if root == "" || !strings.Contains(root, ".") {
			return "", "", nil, false
		}
		return "", root, nil, true
	}
	if h, p, err := net.SplitHostPort(tok); err == nil {
		host = guard.NormalizeHost(h)
		port, _ := strconv.Atoi(p)
		if host == "" || port <= 0 || port > 65535 {
			return "", "", nil, false
		}
		return host, "", []int{port}, true
	}
	host = guard.NormalizeHost(tok)
	if host == "" || net.ParseIP(host) != nil {
		return host, "", nil, host != "" // IP literal: allow all ports
	}
	if !strings.Contains(host, ".") {
		return "", "", nil, false
	}
	return host, "", []int{80, 443}, true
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

// applyExtraEgressAllowlist merges the policy's public internet whitelist (github,
// NVD, CVE...) into the task allowlist. Entries are exact hosts unless prefixed
// with "*." (root-domain wildcard). Default ports are 80/443 unless explicitly
// pinned with :port. Host and resolved-IP restrictions are applied in finalize.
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
		host, root, ports, ok := parseExtraAllowlistEntry(tok)
		if !ok {
			continue
		}
		if root != "" {
			out.RootDomains = append(out.RootDomains, root)
			continue
		}
		if host == "" {
			continue
		}
		out.Hosts = append(out.Hosts, host)
		if len(ports) > 0 {
			out.HostPorts[host] = unionPorts(out.HostPorts[host], ports)
		} else {
			// Explicit IP literal without port: unrestricted, remove any pin.
			delete(out.HostPorts, host)
		}
	}
}

// finalizeAllowedScope resolves every approved hostname with both the current
// environment DNS and public DNS, merges recorded resolutions, and binds each
// resolved IP to the same port restrictions as its host (e.g. a target pinned to
// :8801 allows only 10.x:8801 and public-ip:8801, never :8443 on that host).
func finalizeAllowedScope(ctx context.Context, recorded map[string][]int, out *guard.ScopeAllowlist) {
	if out == nil {
		return
	}
	if out.HostPorts == nil {
		out.HostPorts = map[string][]int{}
	}
	// Remove duplicate/empty Hosts and RootDomains first.
	hostSeen := map[string]bool{}
	hosts := make([]string, 0, len(out.Hosts)+len(out.HostPorts))
	for _, h := range out.Hosts {
		nh := guard.NormalizeHost(h)
		if nh == "" || hostSeen[nh] {
			continue
		}
		hostSeen[nh] = true
		hosts = append(hosts, nh)
	}
	// Every port-pinned host must also be an allowed host (some legacy assets
	// stored only url without domain).
	hpKeys := make([]string, 0, len(out.HostPorts))
	for k := range out.HostPorts {
		hpKeys = append(hpKeys, guard.NormalizeHost(k))
	}
	for _, h := range hpKeys {
		if h == "" || hostSeen[h] {
			continue
		}
		hostSeen[h] = true
		hosts = append(hosts, h)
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
		c = strings.TrimSpace(c)
		if c == "" || cidrSeen[c] {
			continue
		}
		cidrSeen[c] = true
		cidrs = append(cidrs, c)
	}
	out.Hosts, out.RootDomains, out.CIDRs = hosts, roots, cidrs

	resolvedSeen := map[string]bool{}
	unrestrictedIP := map[string]bool{}
	var resolved []string
	applyIP := func(rawIP string, ports []int, restricted bool) {
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip == nil {
			return
		}
		s := ip.String()
		if !resolvedSeen[s] {
			resolvedSeen[s] = true
			resolved = append(resolved, s)
		}
		if restricted {
			if unrestrictedIP[s] {
				return
			}
			out.HostPorts[s] = unionPorts(out.HostPorts[s], ports)
		} else {
			unrestrictedIP[s] = true
			delete(out.HostPorts, s)
		}
	}
	// 1) Persisted records (also survive transient DNS failure).
	recordedKeys := make([]string, 0, len(recorded))
	for ip := range recorded {
		recordedKeys = append(recordedKeys, ip)
	}
	sort.Strings(recordedKeys)
	for _, ip := range recordedKeys {
		ports := recorded[ip]
		any := false
		var concrete []int
		for _, p := range ports {
			if p <= 0 {
				any = true
			} else {
				concrete = append(concrete, p)
			}
		}
		if any {
			applyIP(ip, nil, false)
		} else if len(concrete) > 0 {
			applyIP(ip, concrete, true)
		}
	}
	// 2) Fresh dual DNS resolution for every approved hostname. 并发解析并限制
	// 并发度：guard 每次工具调用都会走到这里（有 5min 缓存），串行解析 15+ 个
	// 外网白名单域名在 DNS 慢时会明显拖慢工具调用。
	type resolveOutcome struct {
		host       string
		ports      []int
		restricted bool
		res        dualDNSResult
	}
	outcomes := make([]resolveOutcome, 0, len(out.Hosts))
	var omu sync.Mutex
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, h := range out.Hosts {
		if containsWildcard(h) {
			continue
		}
		h := h
		ports, restricted := hostPortsFor(h, out.HostPorts)
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := dualResolveHost(h)
			omu.Lock()
			outcomes = append(outcomes, resolveOutcome{host: h, ports: ports, restricted: restricted, res: res})
			omu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(outcomes, func(i, j int) bool { return outcomes[i].host < outcomes[j].host })
	for _, oc := range outcomes {
		for _, ip := range append(append([]string{}, oc.res.Local...), oc.res.Public...) {
			applyIP(ip, oc.ports, oc.restricted)
		}
	}
	sort.Strings(resolved)
	out.ResolvedIPs = resolved
	// Clean HostPorts keys normalized and dedupe ports.
	cleaned := map[string][]int{}
	for k, ports := range out.HostPorts {
		nk := guard.NormalizeHost(k)
		if nk == "" {
			nk = strings.TrimSpace(k)
		}
		if nk == "" {
			continue
		}
		ports = unionPorts(nil, ports)
		if len(ports) == 0 {
			continue
		}
		cleaned[nk] = unionPorts(cleaned[nk], ports)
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
		SELECT a.id, COALESCE(a.domain,''), COALESCE(a.url,''), COALESCE(a.port,0)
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
		var port int
		if err := rows.Scan(&id, &domain, &rawURL, &port); err != nil {
			rows.Close()
			return err
		}
		host := ""
		hport := port
		if rawURL != "" {
			if u, perr := url.Parse(rawURL); perr == nil {
				host = guard.NormalizeHost(u.Hostname())
				if p := u.Port(); p != "" {
					if n, e := strconv.Atoi(p); e == nil {
						hport = n
					}
				} else if hport <= 0 {
					if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") {
						hport = 443
					} else if strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "ws") {
						hport = 80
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
