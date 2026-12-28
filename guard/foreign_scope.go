package guard

// 范围硬边界已按产品决定移除：不再在 guard 层扫描 Bash/shell 命令文本里的
// host/URL 去拦截“越界访问”，任务网络的唯一出口边界是沙箱 egress 代理（网络层
// 按真实连接目标 host:port 校验 allowlist 并 exact 记账）。
//
// 本文件仅保留两件仍需宿主侧处理的事情：
//  1. ScopeAllowlist 数据结构及匹配函数（egress 代理和 WebFetch 宿主机目标校验
//     共用同一套 host/root-domain/CIDR/resolved-IP/port 口径）；
//  2. WebFetch 窄校验：WebFetch 在宿主侧执行、不经过 bwrap/egress 网络命名空间，
//     因此继续校验其目标是否在任务 allowlist（蜜罐任务/复测启用时），否则可能
//     被用于内网 SSRF。公网 http(s):80/443 详情页可走原有的 web_research 情报
//     通道并记审计。WebFetch 拦截不写 scope_violations、不触发任务暂停、不改变
//     命令文本工具的放行语义。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// ScopeAllowlist 是 fail-closed 授权范围白名单（Pojun 两源模型）：
//   - Hosts 精确主机无端口限制（全端口）；
//   - RootDomains 匹配自身及子域（无端口限制）；
//   - CIDRs 匹配网段（无端口限制）；
//   - ResolvedIPs 是批准 host 的解析产物（无端口限制，允许直接访问目标自身解析出的 IP）；
//   - HostPorts 仅用于策略明确给出的 host:port（显式端口输入/显式端口白名单），
//     只允许列出的端口。同一 host 命中无限制规则时无限制规则优先。
type ScopeAllowlist struct {
	Hosts       []string
	RootDomains []string
	CIDRs       []string
	ResolvedIPs []string
	HostPorts   map[string][]int
}

// AllowlistResolver 提供任务已批准范围（egress 代理与 WebFetch 宿主侧校验共用）。
type AllowlistResolver interface {
	AllowedScope(ctx context.Context, taskID int64) (ScopeAllowlist, error)
}

// ScopeEnforcementGate 可选扩展：声明当前任务是否启用宿主侧 WebFetch 目标校验。
// 只对 honeypot_mode != off 的任务/复测生效，普通扫描任务保持原行为。
type ScopeEnforcementGate interface {
	ScopeEnforced(ctx context.Context, taskID int64) (bool, error)
}

// PendingScopeResolver 可选扩展：若目标命中待审批的范围扩张事件，返回事件 ID
// 与建议范围，让 WebFetch/egress 给出一致的“范围扩张待审批 #id”提示。
type PendingScopeResolver interface {
	PendingScopeForTarget(ctx context.Context, taskID int64, host string, port int) (requestID int64, suggestion string, ok bool, err error)
}

// SetScopeResolver 安装宿主侧 WebFetch 目标校验（及 egress 共用 allowlist 读取）的
// 数据源。Bash/命令文本不再受它影响。
func (g *Guard) SetScopeResolver(r AllowlistResolver) { g.scope = r }

// SetBypassIntercept 让该 Guard 跳过 DB 拦截规则与判官（规划者专用：规划者在
// 旧实现中不挂规则/判官 hooks，避免 add_intent 正文里的命令样例被误拦）。
// 蜜罐命令硬拦截仍由 applyHoneypot 独立执行，不受此开关影响。
func (g *Guard) SetBypassIntercept(v bool) { g.bypassIntercept = v }

type scopeEndpoint struct {
	Host string
	Port int
}

// checkWebFetch 是宿主侧 WebFetch 的窄目标校验：仅校验 WebFetch 的 URL 参数，
// 不扫描任何命令文本/其它工具参数。公网情报通道优先放行并记审计；其余目标
// 在蜜罐任务/复测启用时按任务 allowlist 校验，避免宿主侧 SSRF。拦截只产生普通
// block 记录，不写 scope_violations、不触发暂停。
func (g *Guard) checkWebFetch(ctx context.Context, ev hook.Event) *hook.Result {
	if ev.ToolName != "WebFetch" || g.scope == nil {
		return nil
	}
	taskID, err := strconv.ParseInt(intercept.TaskIDFromContext(ctx), 10, 64)
	if err != nil || taskID <= 0 {
		return nil
	}
	if g.allowPublicWebResearch(ctx, taskID, ev.ToolName, ev.Input) {
		return nil
	}
	resolver, ok := g.scope.(AllowlistResolver)
	if !ok {
		return nil
	}
	enforce := true
	if gate, ok := g.scope.(ScopeEnforcementGate); ok {
		enabled, gerr := gate.ScopeEnforced(ctx, taskID)
		if gerr != nil {
			return g.denyWebFetch(ev, "WebFetch 目标范围查询失败，已按 fail-closed 拒绝执行")
		}
		enforce = enabled
	}
	if !enforce {
		return nil
	}
	var in struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(ev.Input, &in); err != nil || strings.TrimSpace(in.URL) == "" {
		return g.denyWebFetch(ev, "WebFetch 缺少合法目标 URL")
	}
	ep, ok := endpointFromURL(in.URL)
	if !ok {
		return g.denyWebFetch(ev, "WebFetch 仅允许访问已批准的 http(s) 目标")
	}
	allow, err := resolver.AllowedScope(ctx, taskID)
	if err != nil {
		return g.denyWebFetch(ev, "授权范围查询失败，已按 fail-closed 拒绝执行")
	}
	if len(allow.Hosts) == 0 && len(allow.RootDomains) == 0 && len(allow.CIDRs) == 0 && len(allow.ResolvedIPs) == 0 && len(allow.HostPorts) == 0 {
		return g.denyWebFetch(ev, "当前任务没有已批准测试范围，已按 fail-closed 拒绝执行")
	}
	if !hostAllowedByScope(ep.Host, allow) {
		if msg, ok := g.pendingScopeMessage(ctx, taskID, ep.Host, ep.Port); ok {
			return g.denyWebFetch(ev, msg)
		}
		return g.denyWebFetch(ev, "WebFetch 目标 host 不在本任务已批准范围内： "+ep.Host)
	}
	if ok, reason := allow.CheckHostPort(ep.Host, ep.Port); !ok {
		if msg, ok := g.pendingScopeMessage(ctx, taskID, ep.Host, ep.Port); ok {
			return g.denyWebFetch(ev, msg)
		}
		if reason == "port_not_allowed" {
			return g.denyWebFetch(ev, "WebFetch 目标端口不在本任务已批准范围内："+ep.Host+":"+strconv.Itoa(ep.Port))
		}
		return g.denyWebFetch(ev, "WebFetch 目标 host 不在本任务已批准范围内： "+ep.Host)
	}
	return nil
}

func (g *Guard) pendingScopeMessage(ctx context.Context, taskID int64, host string, port int) (string, bool) {
	resolver, ok := g.scope.(PendingScopeResolver)
	if !ok {
		return "", false
	}
	id, suggestion, found, err := resolver.PendingScopeForTarget(ctx, taskID, host, port)
	if err != nil || !found || id <= 0 {
		return "", false
	}
	return fmt.Sprintf("范围扩张待审批 #%d，已记录事件，请勿重试：%s:%d（建议范围：%s）", id, host, port, suggestion), true
}

func (g *Guard) denyWebFetch(ev hook.Event, msg string) *hook.Result {
	g.record(ev.ToolName, "block", msg, "")
	res := g.block(ev.ToolName, systemBlockMessage(msg), "")
	return &res
}

func hostAllowedByScope(host string, allow ScopeAllowlist) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return true
	}
	bare := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		bare = strings.ToLower(strings.Trim(h, "[]"))
	} else {
		bare = strings.Trim(bare, "[]")
	}
	bare = normalizeHost(bare)
	for _, h := range allow.Hosts {
		hh := normalizeHost(h)
		if hh == "" {
			continue
		}
		if hh == bare || hh == host {
			return true
		}
	}
	// HostPorts 的 key 也是被允许的 host（仅端口受限）。
	for h := range allow.HostPorts {
		if normalizeHost(h) == bare {
			return true
		}
	}
	for _, root := range allow.RootDomains {
		r := strings.ToLower(strings.Trim(strings.TrimSpace(root), "."))
		if r == "" {
			continue
		}
		if bare == r || strings.HasSuffix(bare, "."+r) {
			return true
		}
	}
	if ip := net.ParseIP(bare); ip != nil {
		for _, c := range allow.CIDRs {
			_, n, err := net.ParseCIDR(c)
			if err == nil && n != nil && n.Contains(ip) {
				return true
			}
		}
		for _, rip := range allow.ResolvedIPs {
			if normalizeHost(rip) == bare {
				return true
			}
		}
	}
	return false
}

// hostUnrestrictedByScope 判断 host 是否命中“无端口限制”的规则（全端口）。
func hostUnrestrictedByScope(host string, allow ScopeAllowlist) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, h := range allow.Hosts {
		if normalizeHost(h) == host {
			return true
		}
	}
	for _, root := range allow.RootDomains {
		r := strings.ToLower(strings.Trim(strings.TrimSpace(root), "."))
		if r != "" && (host == r || strings.HasSuffix(host, "."+r)) {
			return true
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range allow.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
				return true
			}
		}
		for _, rip := range allow.ResolvedIPs {
			if normalizeHost(rip) == host {
				return true
			}
		}
	}
	return false
}

func allowedPortsForHost(host string, hostPorts map[string][]int) ([]int, bool) {
	if len(hostPorts) == 0 {
		return nil, false
	}
	for k, ports := range hostPorts {
		if normalizeHost(k) == host {
			return ports, true
		}
	}
	return nil, false
}

// PermitsHostPort 是网络层 egress 代理的核心判定：按真实连接目标 host:port
// 回答是否在已批准范围内（不再信任命令文本）。无端口限制规则（Host/RootDomain/
// CIDR/ResolvedIP）优先；仅 HostPorts 命中的 host 才按端口列表限制。
func (a ScopeAllowlist) PermitsHostPort(host string, port int) bool {
	ok, _ := a.CheckHostPort(host, port)
	return ok
}

// CheckHostPort 返回拒绝原因，便于 egress 事件按 host_not_in_scope /
// port_not_allowed 聚合。
func (a ScopeAllowlist) CheckHostPort(host string, port int) (bool, string) {
	h := normalizeHost(host)
	if h == "" {
		return false, "invalid_host"
	}
	if !hostAllowedByScope(h, a) {
		return false, "host_not_in_scope"
	}
	if hostUnrestrictedByScope(h, a) {
		return true, ""
	}
	if port <= 0 {
		return portInList(0, a.HostPorts[normalizeHostKey(h, a.HostPorts)]), "port_not_allowed"
	}
	if ports, restricted := allowedPortsForHost(h, a.HostPorts); restricted {
		if !portInList(port, ports) {
			return false, "port_not_allowed"
		}
		return true, ""
	}
	return true, ""
}

func normalizeHostKey(h string, m map[string][]int) string {
	for k := range m {
		if normalizeHost(k) == h {
			return k
		}
	}
	return h
}

func portInList(port int, ports []int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// NormalizeHost 把各种写法收敛成可比较的 host：小写、去端口、去括号、
// IPv6 压缩形式；解析失败返回空串。egress 代理、资产登记与 WebFetch 校验
// 共用这一口径。
func NormalizeHost(raw string) string { return normalizeHost(raw) }

func normalizeHost(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, tokenTrim))
	if s == "" {
		return ""
	}
	if h := hostFromURL(s); h != "" {
		return h
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if h := hostFromHostPort(s); h != "" {
		return h
	}
	s = strings.ToLower(strings.Trim(s, "[]"))
	s = strings.TrimSuffix(s, ".")
	if ip := net.ParseIP(s); ip != nil {
		// 未指定地址（:: / 0.0.0.0）是监听占位/脚本分隔符，不是可访问目标。
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	}
	if looksLikeHostname(s) || s == "localhost" {
		return s
	}
	return ""
}

func endpointFromURL(raw string) (scopeEndpoint, bool) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return scopeEndpoint{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return scopeEndpoint{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return scopeEndpoint{}, false
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return scopeEndpoint{}, false
	}
	port := 0
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return scopeEndpoint{}, false
		}
		port = n
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return scopeEndpoint{Host: host, Port: port}, true
}

func hostFromURL(s string) string {
	if !strings.Contains(s, "://") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return normalizeHost(u.Hostname())
}

func hostFromHostPort(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return normalizeHost(host)
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return normalizeHost(s[1 : len(s)-1])
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	}
	return ""
}

const tokenTrim = "\"'\x60,;()<>|&"

var hostnameRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func looksLikeHostname(s string) bool {
	if len(s) > 253 {
		return false
	}
	return hostnameRe.MatchString(s)
}
