package tool

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ExecSandbox wraps shell execution in a runtime-isolated sandbox. The current
// implementation uses bubblewrap (bwrap): read-only host root, isolated PID/
// mount/UTS/IPC/cgroup namespaces, tmpfs /tmp, and exactly one writable bind
// mount (WorkDir, at the same absolute path as on the host so file tools and
// agent prompts keep working). Host secrets (/root outside WorkDir, /home,
// /var, /run, /srv, /mnt, /media) are hidden with empty tmpfs mounts.
type ExecSandbox struct {
	ID       string
	Runtime  string // "bwrap"
	WorkDir  string // host path of the single writable sandbox directory
	ProxyEnv []string

	// EgressBridge/EgressSocket, when set, enable network-layer egress
	// enforcement: the sandbox gets its own empty network namespace (only
	// loopback), the bridge binary is bind-mounted read-only, and all traffic
	// must go through the loopback bridge -> host Unix-socket egress proxy.
	EgressBridge string
	EgressSocket string
	// ReadOnlyBinds are extra read-only bind mounts used to expose historical
	// task workspaces / quarantined snapshots to the agent without making them
	// writable or executable-host paths. Mounted before WorkDir so WorkDir stays
	// the only writable bind.
	ReadOnlyBinds []ReadOnlyBind
	cleanup       func()
	cleanupOnce   sync.Once
}

// ReadOnlyBind is a source->dest read-only bind mount for the sandbox.
type ReadOnlyBind struct {
	Source string
	Dest   string
}

// AddReadOnlyBind adds a read-only bind mount (skipped at launch if source is
// missing). Source and Dest are usually the same absolute path so agent-visible
// absolute paths in prompts keep working inside the sandbox.
func (s *ExecSandbox) AddReadOnlyBind(source, dest string) {
	if s == nil || source == "" || dest == "" {
		return
	}
	s.ReadOnlyBinds = append(s.ReadOnlyBinds, ReadOnlyBind{Source: source, Dest: dest})
}

// SetCleanup registers a callback invoked by Close (used to stop the egress
// proxy and remove its Unix socket).
func (s *ExecSandbox) SetCleanup(fn func()) { s.cleanup = fn }

// Close releases runtime resources attached to the sandbox. Safe to call
// multiple times and on a nil receiver.
func (s *ExecSandbox) Close() {
	if s == nil {
		return
	}
	s.cleanupOnce.Do(func() {
		if s.cleanup != nil {
			s.cleanup()
		}
	})
}

// EnableEgress attachers the helper bridge + unix socket paths to this sandbox.
func (s *ExecSandbox) EnableEgress(bridge, socket string) {
	s.EgressBridge = bridge
	s.EgressSocket = socket
}

func (s *ExecSandbox) EgressEnabled() bool {
	return s != nil && s.EgressBridge != "" && s.EgressSocket != ""
}

// SandboxRuntimeAvailable reports whether the bwrap runtime is installed.
func SandboxRuntimeAvailable() bool {
	_, err := exec.LookPath("bwrap")
	return err == nil
}

// NewBwrapSandbox builds a bwrap-backed sandbox rooted at workDir. Returns an
// error when bwrap is missing so callers can fail closed.
func NewBwrapSandbox(id, workDir string, env []string) (*ExecSandbox, error) {
	if !SandboxRuntimeAvailable() {
		return nil, errors.New("bwrap runtime not found (install bubblewrap)")
	}
	abs, err := filepath.Abs(workDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, err
	}
	return &ExecSandbox{ID: id, Runtime: "bwrap", WorkDir: abs, ProxyEnv: append([]string(nil), env...)}, nil
}

// Active reports whether this sandbox should wrap process launches.
func (s *ExecSandbox) Active() bool {
	return s != nil && s.Runtime == "bwrap" && s.WorkDir != ""
}

var sandboxEnvAllowed = map[string]bool{
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	"NODE_USE_ENV_PROXY": true, "SSL_CERT_FILE": true, "CURL_CA_BUNDLE": true,
	"REQUESTS_CA_BUNDLE": true, "GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
	"LANG": true, "LC_ALL": true, "TERM": true,
}

var sandboxCertEnvKeys = map[string]bool{
	"SSL_CERT_FILE": true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true,
	"GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
}

// sandboxEnv returns the minimal environment forwarded into bwrap. Host env is
// NOT inherited (--clearenv): only proxy/CA/TLS/locale keys from ProxyEnv plus
// safe defaults. CA cert files outside the sandbox are copied into the sandbox
// workdir and env paths rewritten so hidden host paths stay hidden.
func (s *ExecSandbox) sandboxEnv() [][]string {
	vals := map[string]string{
		"PATH":            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME":            "/tmp",
		"TMPDIR":          "/tmp",
		"LANG":            "C.UTF-8",
		"PAGER":           "cat",
		"GIT_PAGER":       "cat",
		"SYSTEMD_PAGER":   "cat",
		"DEBIAN_FRONTEND": "noninteractive",
	}
	caCopied := ""
	for _, kv := range s.ProxyEnv {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		k, v := kv[:i], kv[i+1:]
		if !sandboxEnvAllowed[k] || v == "" {
			continue
		}
		if sandboxCertEnvKeys[k] {
			if caCopied == "" {
				if raw, err := os.ReadFile(v); err == nil {
					caCopied = filepath.Join(s.WorkDir, ".sandbox-ca.pem")
					_ = os.WriteFile(caCopied, raw, 0o444)
				}
			}
			if caCopied != "" {
				v = caCopied
			} else {
				continue
			}
		}
		vals[k] = v
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, []string{k, vals[k]})
	}
	if s.EgressEnabled() {
		// Force every proxy-speaking tool to the in-sandbox loopback bridge;
		// there is no other route in the isolated network namespace.
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			vals[k] = "http://127.0.0.1:18888"
		}
		vals["NO_PROXY"] = ""
		vals["no_proxy"] = ""
		keys = keys[:0]
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out = out[:0]
		for _, k := range keys {
			out = append(out, []string{k, vals[k]})
		}
	}
	return out
}

// bwrapArgs builds the bwrap argument vector up to (not including) "--".
func (s *ExecSandbox) bwrapArgs() []string {
	args := []string{
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
		"--unshare-uts",
		"--unshare-ipc",
		"--unshare-cgroup-try",
		"--ro-bind", "/", "/",
		"--tmpfs", "/root",
		"--tmpfs", "/home",
		"--tmpfs", "/var",
		"--tmpfs", "/run",
		"--tmpfs", "/srv",
		"--tmpfs", "/mnt",
		"--tmpfs", "/media",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
	}
	// Expose historical task workspaces and quarantined snapshot directories as
	// read-only mounts first (inside hidden tmpfs parents, so paths are visible
	// in both /root/... and /app/... deployments).
	for _, rb := range s.ReadOnlyBinds {
		if rb.Source == "" || rb.Dest == "" {
			continue
		}
		if _, err := os.Stat(rb.Source); err != nil {
			continue
		}
		args = append(args, parentDirArgs(rb.Dest)...)
		args = append(args, "--ro-bind", rb.Source, rb.Dest)
	}
	// Recreate parent dirs under hidden tmpfs and bind the single writable dir.
	// Resolve symlinks for the real path so /root -> /home style layouts work.
	wd := s.WorkDir
	if real, err := filepath.EvalSymlinks(wd); err == nil {
		wd = real
	}
	args = append(args, parentDirArgs(wd)...)
	args = append(args, "--bind", wd, wd)
	if s.EgressEnabled() {
		// Empty network namespace: only loopback exists, so direct egress
		// (raw sockets, non-proxy tools, DNS) fails closed. The bridge and
		// egress socket are bind-mounted into /run.
		args = append(args, "--unshare-net",
			"--dir", "/run/artex",
			"--ro-bind", s.EgressBridge, "/run/artex/egress-bridge",
			"--bind", s.EgressSocket, "/run/artex-egress.sock")
	}
	args = append(args, "--chdir", wd, "--clearenv")
	for _, kv := range s.sandboxEnv() {
		args = append(args, "--setenv", kv[0], kv[1])
	}
	args = append(args, "--")
	return args
}

func parentDirArgs(abs string) []string {
	clean := filepath.Clean(abs)
	var dirs []string
	for d := filepath.Dir(clean); d != "/" && d != "."; d = filepath.Dir(d) {
		dirs = append([]string{d}, dirs...)
	}
	var out []string
	for _, d := range dirs {
		out = append(out, "--dir", d)
	}
	return out
}

// shellCommand returns the executable and argv for running `shell flags... command`
// inside the sandbox. When the sandbox is inactive it returns the original values.
func (s *ExecSandbox) shellCommand(shell string, flags []string, command string) (string, []string) {
	if !s.Active() {
		return shell, append(flags, command)
	}
	args := s.bwrapArgs()
	if s.EgressEnabled() {
		args = append(args, "/run/artex/egress-bridge", "egress-bridge",
			"--listen", "127.0.0.1:18888", "--unix", "/run/artex-egress.sock", "--")
	}
	args = append(args, shell)
	args = append(args, flags...)
	args = append(args, command)
	return "bwrap", args
}

// shellPTYCommand returns the executable and argv for launching an interactive
// command inside the sandbox (wrapped through bash -lc so compound commands work).
func (s *ExecSandbox) shellPTYCommand(command string) (string, []string) {
	shell, flags := shellCmd()
	if !s.Active() {
		return shell, append(flags, command)
	}
	args := s.bwrapArgs()
	if s.EgressEnabled() {
		args = append(args, "/run/artex/egress-bridge", "egress-bridge",
			"--listen", "127.0.0.1:18888", "--unix", "/run/artex-egress.sock", "--")
	}
	args = append(args, shell)
	args = append(args, flags...)
	args = append(args, command)
	return "bwrap", args
}

// Status returns a short human-readable runtime status for the UI. Looking up
// the binary is not enough: inside a container bwrap can be installed but still
// fail to create namespaces unless SYS_ADMIN/NET_ADMIN and seccomp/AppArmor
// allow it, so probe a minimal real sandbox invocation as well.
func SandboxRuntimeStatus() map[string]any {
	bin, err := exec.LookPath("bwrap")
	if err != nil {
		return map[string]any{"runtime": "bubblewrap", "available": false, "detail": "bwrap 未安装（容器内缺少 bubblewrap）"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin,
		"--die-with-parent", "--new-session",
		"--unshare-pid", "--unshare-uts", "--unshare-ipc", "--unshare-cgroup-try", "--unshare-net",
		"--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"--", "/bin/sh", "-c", "true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = err.Error()
		}
		detail = strings.Join(strings.Fields(detail), " ")
		if len(detail) > 200 {
			detail = detail[:200] + "…"
		}
		return map[string]any{
			"runtime": "bubblewrap", "available": false, "binary": bin,
			"detail": "bwrap 存在但无法创建隔离沙箱（容器需要 SYS_ADMIN + NET_ADMIN，且 seccomp/AppArmor 需放行命名空间）：" + detail,
		}
	}
	return map[string]any{"runtime": "bubblewrap", "available": true, "binary": bin, "detail": fmt.Sprintf("bwrap runtime ready: %s", bin)}
}
