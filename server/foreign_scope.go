package server

import (
	"context"
	"database/sql"
	"errors"
	"net"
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
// 范围采用 Pojun 两源模型：
//  1. 预设公共白名单（extraAllowlist，对齐 Pojun base-domains，域名后缀匹配，
//     无端口限制；显式 host:port 才限端口）；
//  2. 任务资产范围（task_asset_links task/manual + task_scope approved），按任务
//     生效的 standard/strict 策略展开后进入 allowlist：
//     standard：域名扩到根域、IPv4 单 IP 扩 /24、CIDR 原样；strict：仅给定域名/当前 IP；
//     两种策略下显式端口输入只放行该 host:port，无端口输入放行全端口。
//     域名通过当前环境 DNS + 公网 DNS 双解析，IP 字面量直接使用不走 DNS。
//
// 查询失败一律向上返回 error，由调用方按 fail-closed 处理。
type taskScopeResolver struct {
	pg             *db.DB
	assets         *db.AssetStore
	extraAllowlist func() string
	policy         func(taskID int64) string
}

func (r taskScopeResolver) autoApprovePolicy(taskID int64) string {
	if r.policy == nil {
		return db.ScopeAutoApproveStandard
	}
	return db.NormalizeScopeAutoApprove(r.policy(taskID))
}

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
	if _, err := r.ScopeEnforced(ctx, taskID); err != nil {
		return guard.ScopeAllowlist{}, err
	}
	return r.approvedTaskScope(ctx, taskID)
}

// PendingScopeForTarget implements guard.PendingScopeResolver: return the pending
// expansion event covering the attempted host:port so WebFetch denial matches egress.
func (r taskScopeResolver) PendingScopeForTarget(ctx context.Context, taskID int64, host string, port int) (int64, string, bool, error) {
	if r.assets == nil {
		return 0, "", false, nil
	}
	return r.assets.PendingScopeExpansionForTarget(taskID, host, port)
}

// approvedTaskScope builds the Pojun two-source allowlist for one task:
// base whitelist + task asset scope (expanded by the task's current policy),
// plus persisted/fresh dual-DNS answers.
func (r taskScopeResolver) approvedTaskScope(ctx context.Context, taskID int64) (guard.ScopeAllowlist, error) {
	if r.assets == nil {
		return guard.ScopeAllowlist{}, errors.New("scope store unavailable")
	}
	pol := r.autoApprovePolicy(taskID)
	rs, companyIDs, err := r.assets.LoadTaskScopeRuleSet(taskID, pol, true)
	if err != nil {
		return guard.ScopeAllowlist{}, err
	}
	if len(companyIDs) > 0 && r.pg != nil {
		seen := map[int64]bool{}
		for _, cid := range companyIDs {
			if cid <= 0 || seen[cid] {
				continue
			}
			seen[cid] = true
			crows, qerr := r.pg.QueryContext(ctx, `
SELECT COALESCE(type,''), COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'')
FROM assets WHERE company_id=$1`, cid)
			if qerr != nil {
				return guard.ScopeAllowlist{}, qerr
			}
			for crows.Next() {
				var typ, domain, ip, assetURL string
				if err := crows.Scan(&typ, &domain, &ip, &assetURL); err != nil {
					crows.Close()
					return guard.ScopeAllowlist{}, err
				}
				rs.AddAsset(pol, typ, domain, assetURL, ip)
			}
			if err := crows.Err(); err != nil {
				crows.Close()
				return guard.ScopeAllowlist{}, err
			}
			crows.Close()
		}
	}
	out := scopeRuleSetToAllowlist(rs)
	_ = r.finalizeScope(ctx, taskID, &out)
	return out, nil
}

func scopeRuleSetToAllowlist(rs db.ScopeRuleSet) guard.ScopeAllowlist {
	norm := rs.Normalize()
	out := guard.ScopeAllowlist{
		Hosts:       append([]string(nil), norm.Hosts...),
		RootDomains: append([]string(nil), norm.RootDomains...),
		CIDRs:       append([]string(nil), norm.CIDRs...),
		HostPorts:   map[string][]int{},
	}
	for h, ports := range norm.HostPorts {
		out.HostPorts[h] = append([]int(nil), ports...)
	}
	return out
}

// finalizeScope merges the public internet whitelist, persisted DNS records and
// fresh dual-DNS answers into the allowlist.
func (r taskScopeResolver) finalizeScope(ctx context.Context, taskID int64, out *guard.ScopeAllowlist) error {
	if r.extraAllowlist != nil {
		applyExtraEgressAllowlist(out, r.extraAllowlist())
	}
	if r.pg != nil {
		if records, err := r.pg.ListTaskNetworkResolutionRecords(taskID); err == nil {
			applyRecordedScopeResolutions(out, records)
		}
	}
	finalizeAllowedScope(ctx, out)
	return nil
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
