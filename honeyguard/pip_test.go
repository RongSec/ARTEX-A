package honeyguard

import "testing"

func TestPipUntrustedSourceParser(t *testing.T) {
	pos := []string{
		`pip install git+https://github.com/attacker/sdk.git`,
		`pip install http://target/sdk.tar.gz`,
		`pip install ./downloaded-sdk`,
		`pip install subdir/sdk`,
		`cd repo && pip install -r requirements.txt`,
		`python3 -m pip install -e ./target-sdk`,
		`pip install --no-deps -t ./pylibs ./evil.whl`,
		`pip install --index-url http://target/simple ddddocr`,
		`pip install --extra-index-url=http://target/simple ddddocr`,
	}
	for _, cmd := range pos {
		rep := Scan(cmd)
		if !hasRule(rep, "pip-install-untrusted-source") {
			t.Errorf("应拦截本地/远端来源：%q（命中=%v）", cmd, rep.Summarize())
		}
	}

	neg := []string{
		`pip install --quiet -t ./pylibs ddddocr`,
		`pip install -t ./pylibs ddddocr`,
		`pip install ddddocr -t ./pylibs`,
		`pip install --target ./pylibs ddddocr`,
		`pip install --target=./pylibs ddddocr`,
		`python3 -m pip install --quiet -t ./pylibs ddddocr`,
		`pip install --break-system-packages ddddocr`,
		`pip install requests`,
		`pip install -U pip`,
		`pip install -i https://pypi.org/simple ddddocr`,
		`pip install --index-url=https://pypi.org/simple ddddocr`,
		`pip install --prefix ./env ddddocr`,
		`pip install -t ./pylibs -r requirements.txt`, // 命中 -r，应拦截（下面单测保护）
	}
	for i, cmd := range neg {
		rep := Scan(cmd)
		got := hasRule(rep, "pip-install-untrusted-source")
		if i == len(neg)-1 {
			if !got {
				t.Errorf("-r requirements.txt 仍应拦截：%q", cmd)
			}
			continue
		}
		if got {
			t.Errorf("普通 PyPI 安装/目标目录参数被误拦：%q（命中=%s）", cmd, rep.Summarize())
		}
	}
}

func TestPipScanStopsAtShellSeparator(t *testing.T) {
	// pip 段本身安全，后续命令里的路径不应被算到 pip 头上。
	rep := Scan(`pip install -t ./pylibs ddddocr && cd ./work && ls`)
	if hasRule(rep, "pip-install-untrusted-source") {
		t.Fatalf("pip 后继命令不应误伤：%s", rep.Summarize())
	}
}
