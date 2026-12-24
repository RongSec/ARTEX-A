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

	once sync.Once
}

// permits checks host:port against the current allowlist. Every 30s it refreshes
// the allowlist from the server callback so DNS changes and newly added task
// assets become usable during a long-running sandbox without restarting it.
// Refresh failures keep the previous allowlist (fail-closed against widening).
func (p *EgressProxy) permits(host string, port int) bool {
	p.maybeRefreshAllow()
	p.allowMu.RLock()
	allow := p.allow
	p.allowMu.RUnlock()
	return allow.PermitsHostPort(host, port)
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
	p := &EgressProxy{taskID: taskID, intentID: intentID, path: sockPath, ln: ln, allow: allow, upstream: upstream, lastRefresh: time.Now(), policyFn: policyFn}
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

// Close stops the listener and removes the socket file.
func (p *EgressProxy) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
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

func (p *EgressProxy) audit(kind, host string, port int, method string, reason string) {
	if EgressAuditHook == nil {
		return
	}
	meta := map[string]any{"host": host, "port": port, "method": method, "runtime": "bubblewrap-egress"}
	if reason != "" {
		meta["reason"] = reason
	}
	p.metaMu.RLock()
	for k, v := range p.auditMeta {
		if _, exists := meta[k]; !exists {
			meta[k] = v
		}
	}
	p.metaMu.RUnlock()
	EgressAuditHook(p.taskID, p.intentID, kind, meta)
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
	if !p.permits(host, port) {
		p.audit("egress_blocked", host, port, req.Method, "target not in task scope")
		body := fmt.Sprintf("egress blocked: %s:%d not in task scope\n", host, port)
		_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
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
