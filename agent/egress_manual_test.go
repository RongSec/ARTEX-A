package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestEgressManual(t *testing.T) {
	if os.Getenv("EGRESS_MANUAL") != "1" {
		t.Skip("manual")
	}
	dir := "/tmp/egresscheck"
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "egress.sock")
	allow := guard.ScopeAllowlist{
		Hosts:     []string{"192.168.225.28"},
		HostPorts: map[string][]int{"192.168.225.28": {8080}},
	}
	p, err := StartEgressProxy(1, 2, sock, "", allow)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	script := `
export HTTP_PROXY=http://127.0.0.1:18888 HTTPS_PROXY=http://127.0.0.1:18888 http_proxy=http://127.0.0.1:18888 https_proxy=http://127.0.0.1:18888
echo "-- allowed curl --"
curl -sS -m 8 -o /dev/null -w "code=%{http_code}\n" http://192.168.225.28:8080/
echo "-- blocked curl port --"
curl -sS -m 5 -o /dev/null -w "code=%{http_code}\n" http://192.168.225.28:8801/ || echo "curl_rc=$?"
echo "-- blocked host --"
curl -sS -m 5 -o /dev/null -w "code=%{http_code}\n" http://1.1.1.1/ || echo "curl_rc=$?"
echo "-- direct raw socket 1.1.1.1:80 --"
python3 -c "import socket;socket.setdefaulttimeout(3);s=socket.create_connection(('1.1.1.1',80));print('CONNECTED_BAD')" 2>&1 | tail -1
echo "-- direct raw socket to allowed target without proxy --"
python3 -c "import socket;socket.setdefaulttimeout(3);s=socket.create_connection(('192.168.225.28',8080));print('CONNECTED_BAD')" 2>&1 | tail -1
`
	cmd := exec.Command("bwrap",
		"--die-with-parent", "--new-session", "--unshare-pid", "--unshare-uts", "--unshare-ipc",
		"--unshare-net",
		"--ro-bind", "/", "/",
		"--tmpfs", "/root", "--tmpfs", "/home", "--tmpfs", "/var", "--tmpfs", "/run",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"--dir", "/tmp/egresscheck", "--bind", dir, dir,
		"--dir", "/run/artex",
		"--ro-bind", "/usr/local/lib/artex/egress-bridge", "/run/artex/egress-bridge",
		"--bind", sock, "/run/artex-egress.sock",
		"--chdir", dir, "--clearenv",
		"--", "/run/artex/egress-bridge", "egress-bridge",
		"--listen", "127.0.0.1:18888", "--unix", "/run/artex-egress.sock", "--",
		"/bin/bash", "-c", script,
	)
	out, err := cmd.CombinedOutput()
	t.Logf("output:\n%s\nerr=%v", string(out), err)
	if err != nil {
		t.Fatalf("bwrap run failed: %v", err)
	}
}
