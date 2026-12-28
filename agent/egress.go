package agent

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/guard"
)

// EgressPolicyForTask resolves the network-layer allowlist for a task. Wired by
// the server; returns ok=false to disable egress enforcement for the task, or
// an error to fail closed.
var EgressPolicyForTask func(taskID int64) (guard.ScopeAllowlist, bool, error)

// EgressAuditHook records every allowed/blocked target connection outside the
// sandbox (honeypot_events / scope_violations).
var EgressAuditHook func(taskID, intentID int64, kind string, meta map[string]any)

// EgressPendingScopeHook returns the pending scope-expansion request covering an
// attempted host:port, so a blocked request can tell the worker "范围扩张待审批
// #id，已记录事件，请勿重试" instead of a generic out-of-scope message.
var EgressPendingScopeHook func(taskID, intentID int64, host string, port int) (requestID int64, suggestion string, ok bool)

// EgressBridgeBinary is the host path of the helper executable that is
// bind-mounted read-only into the sandbox as /run/artex/egress-bridge.
var EgressBridgeBinary string

// PrepareEgressBridgeBinary copies the running executable to a stable,
// root-owned location visible inside the bwrap root (paths under /root or the
// data dir are hidden by tmpfs, so the helper cannot live there).
func PrepareEgressBridgeBinary() (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("egress bridge only supported on linux")
	}
	dst := "/usr/local/lib/artex/egress-bridge"
	src, err := os.Executable()
	if err != nil {
		return "", err
	}
	if src == dst {
		EgressBridgeBinary = dst
		return dst, nil
	}
	if st, err := os.Stat(dst); err == nil && st.Size() > 0 && sameExecutableContent(src, dst) {
		EgressBridgeBinary = dst
		return dst, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	EgressBridgeBinary = dst
	return dst, nil
}

func sameExecutableContent(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return sa.Size() == sb.Size() && sa.ModTime().Unix() <= sb.ModTime().Unix()
}

// EgressProxy is a per-intent HTTP/CONNECT proxy exposed to the isolated
// network namespace over a Unix socket. Every target is checked against the
// task's approved allowlist; direct network routes do not exist inside the
// sandbox, so a script cannot bypass it by ignoring HTTP_PROXY.
type EgressProxy struct {
	taskID   int64
	intentID int64
	path     string
	ln       net.Listener
	upstream string

	allowMu     sync.RWMutex
	allow       guard.ScopeAllowlist
	lastRefresh time.Time
	// policyFn overrides EgressPolicyForTask for retest proxies (same task,
	// finding-scoped allowlist). nil → use global EgressPolicyForTask.
	policyFn func(taskID int64) (guard.ScopeAllowlist, bool, error)

	metaMu    sync.RWMutex
	auditMeta map[string]any

	// 事件聚合限流：每个 proxy 在内存按 (kind, host, method, reason) 聚合一个
	// 时间窗内的连接，再低频写一条摘要；阻塞扫描数万端口也只产生少数审计行。
	auditMu   sync.Mutex
	auditAgg  map[egressAuditAggKey]*egressAuditBucket
	auditStop chan struct{}
	auditDone chan struct{}

	once sync.Once
}

const egressAuditMaxBuckets = 64

// EgressAuditFlushInterval 控制 egress 审计事件聚合后写库的窗口；测试可调小。
var EgressAuditFlushInterval = 10 * time.Second

type egressAuditAggKey struct {
	kind   string
	host   string
	method string
	reason string
}

type egressAuditBucket struct {
	count       int64
	first       time.Time
	last        time.Time
	portMin     int
	portMax     int
	samplePorts []int
	sampleHosts []string
}

// permitReason checks host:port and returns the deny reason for aggregation.
func (p *EgressProxy) permitReason(host string, port int) (bool, string) {
	p.maybeRefreshAllow()
	p.allowMu.RLock()
	allow := p.allow
	p.allowMu.RUnlock()
	return allow.CheckHostPort(host, port)
}

func (p *EgressProxy) permits(host string, port int) bool {
	ok, _ := p.permitReason(host, port)
	return ok
}

func (p *EgressProxy) maybeRefreshAllow() {
	p.allowMu.RLock()
	need := time.Since(p.lastRefresh) >= 30*time.Second
	policyFn := p.policyFn
	p.allowMu.RUnlock()
	if !need {
		return
	}
	if policyFn == nil {
		policyFn = EgressPolicyForTask
	}
	if policyFn == nil {
		return
	}
	allow, enabled, err := policyFn(p.taskID)
	p.allowMu.Lock()
	defer p.allowMu.Unlock()
	p.lastRefresh = time.Now()
	if err == nil && enabled {
		p.allow = allow
	}
}

func normalizeUpstreamProxy(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimSuffix(s, "/")
	return s
}

// StartEgressProxy creates the listener and starts serving accepted
// connections. sockPath is on the host under the workspace (bound into the
// sandbox); upstream is the existing recording proxy address (host:port).
func StartEgressProxy(taskID, intentID int64, sockPath, upstream string, allow guard.ScopeAllowlist) (*EgressProxy, error) {
	return startEgressProxy(taskID, intentID, sockPath, upstream, allow, nil)
}

// StartEgressProxyWithPolicy starts an egress proxy that refreshes its allowlist
// via policyFn (used by漏洞复测会话 to resolve finding/task scope without
// falling back to global task policy).
func StartEgressProxyWithPolicy(taskID, intentID int64, sockPath, upstream string, allow guard.ScopeAllowlist, policyFn func(int64) (guard.ScopeAllowlist, bool, error)) (*EgressProxy, error) {
	return startEgressProxy(taskID, intentID, sockPath, upstream, allow, policyFn)
}

func startEgressProxy(taskID, intentID int64, sockPath, upstream string, allow guard.ScopeAllowlist, policyFn func(int64) (guard.ScopeAllowlist, bool, error)) (*EgressProxy, error) {
	upstream = normalizeUpstreamProxy(upstream)
	// upstream == "" means traffic capture is disabled: the egress proxy dials
	// the already-validated target directly (still allowlist-bound + counted).
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o600)
	p := &EgressProxy{taskID: taskID, intentID: intentID, path: sockPath, ln: ln, allow: allow, upstream: upstream, lastRefresh: time.Now(), policyFn: policyFn,
		auditAgg: map[egressAuditAggKey]*egressAuditBucket{}, auditStop: make(chan struct{}), auditDone: make(chan struct{})}
	go p.auditLoop()
	go p.serve()
	return p, nil
}

// SetAuditMeta attaches extra metadata (e.g. purpose=retest, conversation_id)
// to every egress audit event emitted by this proxy.
func (p *EgressProxy) SetAuditMeta(meta map[string]any) {
	if p == nil || len(meta) == 0 {
		return
	}
	p.metaMu.Lock()
	if p.auditMeta == nil {
		p.auditMeta = map[string]any{}
	}
	for k, v := range meta {
		p.auditMeta[k] = v
	}
	p.metaMu.Unlock()
}

// Close stops the listener and removes the socket file, flushing pending
// aggregated egress audit events first.
func (p *EgressProxy) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		if p.auditStop != nil {
			close(p.auditStop)
			select {
			case <-p.auditDone:
			case <-time.After(2 * time.Second):
			}
		}
		_ = p.ln.Close()
		_ = os.Remove(p.path)
	})
}

func (p *EgressProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *EgressProxy) auditLoop() {
	interval := EgressAuditFlushInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	defer close(p.auditDone)
	for {
		select {
		case <-t.C:
			p.flushAudit()
		case <-p.auditStop:
			p.flushAudit()
			return
		}
	}
}

// audit records one allowed/blocked connection into the in-memory window
// aggregate. Never blocks the proxy path on DB/hook I/O.
func (p *EgressProxy) audit(kind, host string, port int, method string, reason string) {
	if EgressAuditHook == nil {
		return
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "<unknown>"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "OTHER"
	}
	now := time.Now()
	p.auditMu.Lock()
	if p.auditAgg == nil {
		p.auditAgg = map[egressAuditAggKey]*egressAuditBucket{}
	}
	key := egressAuditAggKey{kind: kind, host: host, method: method, reason: reason}
	b := p.auditAgg[key]
	overflowHost := false
	if b == nil && len(p.auditAgg) >= egressAuditMaxBuckets {
		// 限制单窗口基数：多余 host 归入 overflow bucket，避免扫描随机网段把内存
		// 撑爆；保留 sample_hosts 供取证。
		key = egressAuditAggKey{kind: kind, host: "__overflow__", method: method, reason: reason}
		b = p.auditAgg[key]
		overflowHost = true
	}
	if b == nil {
		b = &egressAuditBucket{first: now}
		p.auditAgg[key] = b
	}
	b.count++
	b.last = now
	if port > 0 {
		if b.portMin == 0 || port < b.portMin {
			b.portMin = port
		}
		if port > b.portMax {
			b.portMax = port
		}
		if len(b.samplePorts) < 16 && !intInSlice(b.samplePorts, port) {
			b.samplePorts = append(b.samplePorts, port)
		}
	}
	if overflowHost {
		if len(b.sampleHosts) < 8 && !stringInSlice(b.sampleHosts, host) {
			b.sampleHosts = append(b.sampleHosts, host)
		}
	}
	p.auditMu.Unlock()
}

func intInSlice(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func stringInSlice(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// flushAudit writes one aggregated event per bucket for the current window.
func (p *EgressProxy) flushAudit() {
	if EgressAuditHook == nil {
		return
	}
	p.auditMu.Lock()
	buckets := p.auditAgg
	p.auditAgg = map[egressAuditAggKey]*egressAuditBucket{}
	p.auditMu.Unlock()
	if len(buckets) == 0 {
		return
	}
	p.metaMu.RLock()
	baseMeta := make(map[string]any, len(p.auditMeta)+10)
	for k, v := range p.auditMeta {
		baseMeta[k] = v
	}
	p.metaMu.RUnlock()

	keys := make([]egressAuditAggKey, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.method != b.method {
			return a.method < b.method
		}
		return a.reason < b.reason
	})
	for _, k := range keys {
		b := buckets[k]
		meta := make(map[string]any, len(baseMeta)+14)
		for mk, mv := range baseMeta {
			meta[mk] = mv
		}
		meta["host"] = k.host
		meta["method"] = k.method
		meta["runtime"] = "bubblewrap-egress"
		if k.reason != "" {
			meta["reason"] = k.reason
		}
		meta["count"] = b.count
		meta["aggregated"] = true
		meta["first_seen"] = b.first.UTC().Format(time.RFC3339Nano)
		meta["last_seen"] = b.last.UTC().Format(time.RFC3339Nano)
		port := 0
		if b.portMin > 0 {
			if b.portMin == b.portMax {
				port = b.portMin
			}
			meta["port_min"] = b.portMin
			meta["port_max"] = b.portMax
		}
		meta["port"] = port
		if len(b.samplePorts) > 1 {
			meta["ports_sample"] = append([]int(nil), b.samplePorts...)
		}
		if len(b.sampleHosts) > 0 {
			meta["hosts_sample"] = append([]string(nil), b.sampleHosts...)
		}
		EgressAuditHook(p.taskID, p.intentID, k.kind, meta)
	}
}

func splitTarget(req *http.Request) (host string, port int, hostport string) {
	hostport = ""
	if req.URL != nil && req.URL.Host != "" {
		hostport = req.URL.Host
	}
	if hostport == "" {
		hostport = req.Host
	}
	hostport = strings.TrimSpace(hostport)
	host = hostport
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = strings.Trim(h, "[]")
		fmt.Sscanf(p, "%d", &port)
	} else {
		host = strings.Trim(host, "[]")
	}
	if port == 0 {
		switch {
		case req.Method == http.MethodConnect:
			port = 443
		case req.URL != nil && strings.EqualFold(req.URL.Scheme, "https"):
			port = 443
		default:
			port = 80
		}
		hostport = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	}
	return host, port, hostport
}

func (p *EgressProxy) dialTarget(hostport string) (net.Conn, error) {
	if p.upstream != "" {
		return net.DialTimeout("tcp", p.upstream, 10*time.Second)
	}
	return net.DialTimeout("tcp", hostport, 10*time.Second)
}

func (p *EgressProxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host, port, hostport := splitTarget(req)
	if ok, reason := p.permitReason(host, port); !ok {
		if reason == "" {
			reason = "host_not_in_scope"
		}
		pendingID, suggestion := int64(0), ""
		if EgressPendingScopeHook != nil {
			if id, sug, ok := EgressPendingScopeHook(p.taskID, p.intentID, host, port); ok && id > 0 {
				pendingID, suggestion = id, sug
				reason = fmt.Sprintf("pending_scope_expansion#%d", id)
			}
		}
		p.audit("egress_blocked", host, port, req.Method, reason)
		var body string
		if pendingID > 0 {
			body = fmt.Sprintf("范围扩张待审批 #%d，已记录事件，请勿重试：%s:%d（建议范围：%s）\n", pendingID, host, port, suggestion)
		} else {
			body = fmt.Sprintf("egress blocked: %s:%d not in task scope (%s)\n", host, port, reason)
		}
		_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	p.audit("egress_request", host, port, req.Method, "")

	up, err := p.dialTarget(hostport)
	if err != nil {
		body := "egress upstream/target unavailable\n"
		_, _ = fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	defer up.Close()

	if req.Method == http.MethodConnect {
		var ubr *bufio.Reader
		if p.upstream != "" {
			if _, err := fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostport, hostport); err != nil {
				return
			}
			ubr = bufio.NewReader(up)
			resp, err := http.ReadResponse(ubr, req)
			if err != nil {
				return
			}
			if resp.StatusCode != http.StatusOK {
				_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nConnection: close\r\n\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
				return
			}
		} else {
			ubr = bufio.NewReader(up)
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(up, br)
		}()
		_, _ = io.Copy(c, ubr)
		return
	}

	req.RequestURI = ""
	if p.upstream != "" {
		if err := req.WriteProxy(up); err != nil {
			return
		}
	} else {
		if err := req.Write(up); err != nil {
			return
		}
	}
	ubr := bufio.NewReader(up)
	resp, err := http.ReadResponse(ubr, req)
	if err != nil {
		return
	}
	resp.Close = true
	_ = resp.Write(c)
}

// RunEgressBridge is invoked inside the sandbox network namespace as:
//
//	artex egress-bridge --listen 127.0.0.1:18888 --unix /run/artex-egress.sock -- <command...>
//
// It listens on loopback TCP (the only reachable network endpoint in the
// isolated netns), forwards to the host-side Unix-socket egress proxy, and runs
// the requested shell command as a child.
func RunEgressBridge(args []string) int {
	fs := flag.NewFlagSet("egress-bridge", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18888", "loopback listen address")
	unixPath := fs.String("unix", "/run/artex-egress.sock", "host egress proxy unix socket")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "egress-bridge: missing command")
		return 2
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "egress-bridge: listen %s: %v\n", *listen, err)
		return 1
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				u, err := net.DialTimeout("unix", *unixPath, 5*time.Second)
				if err != nil {
					return
				}
				defer u.Close()
				go func() { _, _ = io.Copy(u, c) }()
				_, _ = io.Copy(c, u)
			}(c)
		}
	}()
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "egress-bridge: run command: %v\n", err)
		return 1
	}
	return 0
}
