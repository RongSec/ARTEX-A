package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// builtinMCPSpec 描述一个内置 MCP 的连接方式和依赖。
//
// 以前这里只在容器里 /opt/artex-mcp/nuclei_mcp.py 存在时才播种，裸机 Release
// 包解压后既没有这个目录，也不会自动注册任何内置 MCP。现在 Release 包会把
// 五个 Python 脚本放在可执行文件旁的 mcp/ 目录，播种逻辑按下面顺序查找脚本：
//
//	ARTEX_MCP_DIR > <可执行文件目录>/mcp > /opt/artex-mcp（容器镜像）
//
// Python 解释器、数据目录、nuclei/subfinder/rea 等外部程序也都按“环境变量 >
// 包内/常见安装路径 > PATH”解析，容器和裸机使用同一套逻辑。每个 MCP 单独记录
// 播种完成标记：缺依赖的（例如裸机没有 node/REA）不会阻塞其他 MCP，也不会被
// 误记为完成，后续补齐依赖重启后会自动补播。
func (d *DB) seedBuiltinMCPs(dataDir string) error {
	if v, _, _ := d.GetSetting("builtin_mcp_seed_v1"); v == "done" {
		return nil
	}
	mcpDir := resolveBuiltinMCPDir()
	if mcpDir == "" {
		return nil // 非内置/无脚本环境（例如单元测试）：不播种
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = filepath.Join(config.BaseDir(), "data")
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("seed mcp data dir: %w", err)
	}

	py := resolveMCPPython()
	specs := buildBuiltinMCPSpecs(mcpDir, dataDir, py)
	allDone := true
	for _, s := range specs {
		if s.skipReason != "" {
			log.Printf("[mcp] 内置 MCP %s 暂未播种：%s", s.name, s.skipReason)
			allDone = false
			continue
		}
		doneKey := "builtin_mcp_seed_v2_" + s.key
		if v, _, _ := d.GetSetting(doneKey); v == "done" {
			continue
		}
		argsJSON, err := json.Marshal(s.args)
		if err != nil {
			return fmt.Errorf("seed mcp %s args: %w", s.name, err)
		}
		envJSON, err := json.Marshal(s.env)
		if err != nil {
			return fmt.Errorf("seed mcp %s env: %w", s.name, err)
		}
		var id int64
		inserted := false
		err = d.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1`, s.name).Scan(&id)
		if err == sql.ErrNoRows {
			if err := d.QueryRow(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled, insecure, breaker_enabled, breaker_threshold, breaker_cooldown_seconds)
VALUES ($1, 'stdio', $2, $3, $4, true, false, true, 2, 300)
RETURNING id`, s.name, s.command, argsJSON, envJSON).Scan(&id); err != nil {
				return fmt.Errorf("seed mcp %s: %w", s.name, err)
			}
			inserted = true
		} else if err != nil {
			return fmt.Errorf("seed mcp %s lookup: %w", s.name, err)
		}
		if inserted {
			rows, err := d.Query(`SELECT id, key FROM agents`)
			if err != nil {
				return fmt.Errorf("seed mcp %s agents: %w", s.name, err)
			}
			type ag struct {
				id  int64
				key string
			}
			var agents []ag
			for rows.Next() {
				var a ag
				if err := rows.Scan(&a.id, &a.key); err != nil {
					rows.Close()
					return err
				}
				agents = append(agents, a)
			}
			rows.Close()
			for _, a := range agents {
				if s.agents != nil && !s.agents[a.key] {
					continue
				}
				if _, err := d.Exec(`INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
VALUES ($1, 'mcp', $2, '', true)
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`, a.id, id); err != nil {
					return fmt.Errorf("seed mcp %s visibility agent=%d: %w", s.name, a.id, err)
				}
			}
			log.Printf("[mcp] 已自动播种内置 MCP %s（%s）", s.name, s.command)
		} else {
			log.Printf("[mcp] 内置 MCP %s 已存在，保留现有配置", s.name)
		}
		if err := d.SetSetting(doneKey, "done"); err != nil {
			return fmt.Errorf("seed mcp %s mark: %w", s.name, err)
		}
	}
	if allDone {
		if err := d.SetSetting("builtin_mcp_seed_v1", "done"); err != nil {
			return err
		}
	}
	return nil
}

type builtinMCPSpec struct {
	key        string
	name       string
	command    string
	args       []string
	env        map[string]string
	agents     map[string]bool // nil=全部 agent
	skipReason string
}

func buildBuiltinMCPSpecs(mcpDir, dataDir, py string) []builtinMCPSpec {
	reaAgents := map[string]bool{"mainagent": true, "worker": true, "auto": true, "pentest": true}
	specs := []builtinMCPSpec{
		{
			key:  "nuclei",
			name: "Nuclei",
		},
		{
			key:  "subfinder",
			name: "Subfinder",
		},
		{
			key:  "webshell",
			name: "Webshell",
		},
		{
			key:  "webpath",
			name: "WebPath",
		},
		{
			key:  "oob",
			name: "OOB",
		},
		{
			key:    "rea",
			name:   "rea",
			agents: reaAgents,
		},
	}

	// 1) Nuclei
	if py == "" {
		for i := range specs {
			if specs[i].key != "rea" {
				specs[i].skipReason = "未找到 python3 解释器"
			}
		}
	} else {
		for i := range specs {
			switch specs[i].key {
			case "nuclei":
				script := filepath.Join(mcpDir, "nuclei_mcp.py")
				if !fileExists(script) {
					specs[i].skipReason = "缺少脚本 " + script
					continue
				}
				specs[i].command = py
				specs[i].args = []string{script}
				env := map[string]string{}
				if bin := resolveFirstFile("ARTEX_NUCLEI_BIN",
					filepath.Join(mcpDir, "nuclei"),
					"/opt/artex/bin/nuclei",
					lookPath("nuclei"),
					"/usr/local/bin/nuclei",
				); bin != "" {
					env["ARTEX_NUCLEI_BIN"] = bin
				}
				if dir := resolveFirstDir("ARTEX_NUCLEI_TEMPLATES",
					filepath.Join(mcpDir, "nuclei-templates"),
					filepath.Join(filepath.Dir(mcpDir), "nuclei-templates"),
					"/app/nuclei-templates",
					"/opt/artex/nuclei-templates",
					"/root/nuclei-templates",
				); dir != "" {
					env["ARTEX_NUCLEI_TEMPLATES"] = dir
				}
				specs[i].env = env

			case "subfinder":
				script := filepath.Join(mcpDir, "recon_mcp.py")
				if !fileExists(script) {
					specs[i].skipReason = "缺少脚本 " + script
					continue
				}
				specs[i].command = py
				specs[i].args = []string{script}
				env := map[string]string{}
				if bin := resolveFirstFile("ARTEX_SUBFINDER_BIN",
					filepath.Join(mcpDir, "subfinder"),
					"/opt/artex/bin/subfinder",
					lookPath("subfinder"),
					"/usr/local/bin/subfinder",
				); bin != "" {
					env["ARTEX_SUBFINDER_BIN"] = bin
				}
				if f := resolveFirstFile("ARTEX_WORDLIST",
					filepath.Join(mcpDir, "subs.txt"),
					"/opt/artex/bin/subs.txt",
				); f != "" {
					env["ARTEX_WORDLIST"] = f
				}
				if f := resolveFirstFile("ARTEX_SUBFINDER_PC",
					filepath.Join(dataDir, "home", ".config", "subfinder", "provider-config.yaml"),
					"/app/data/home/.config/subfinder/provider-config.yaml",
					"/root/.config/subfinder/provider-config.yaml",
				); f != "" {
					env["ARTEX_SUBFINDER_PC"] = f
				}
				specs[i].env = env

			case "webshell":
				script := filepath.Join(mcpDir, "webshell_mcp.py")
				if !fileExists(script) {
					specs[i].skipReason = "缺少脚本 " + script
					continue
				}
				specs[i].command = py
				specs[i].args = []string{script}
				env := map[string]string{
					"ARTEX_DATA_DIR":       dataDir,
					"ARTEX_WEBSHELL_STORE": filepath.Join(dataDir, "webshells.json"),
				}
				if dir := resolveFirstDir("ARTEX_WEBSHELL_PAYLOAD_DIR",
					"/app/payloads/webshell",
					filepath.Join(config.BaseDir(), "payloads", "webshell"),
					filepath.Join(dataDir, "payloads", "webshell"),
					"/opt/artex/payloads/webshell",
				); dir != "" {
					env["ARTEX_WEBSHELL_PAYLOAD_DIR"] = dir
				}
				specs[i].env = env

			case "webpath":
				script := filepath.Join(mcpDir, "webpath_mcp.py")
				if !fileExists(script) {
					specs[i].skipReason = "缺少脚本 " + script
					continue
				}
				specs[i].command = py
				specs[i].args = []string{script}
				specs[i].env = map[string]string{
					"WEBPATH_LOG": filepath.Join(dataDir, "webpath_mcp.py.log"),
				}

			case "oob":
				script := filepath.Join(mcpDir, "oob_mcp.py")
				if !fileExists(script) {
					specs[i].skipReason = "缺少脚本 " + script
					continue
				}
				specs[i].command = py
				specs[i].args = []string{script}
				oobDir := filepath.Join(dataDir, "oob")
				if err := os.MkdirAll(oobDir, 0o755); err != nil {
					specs[i].skipReason = "无法创建 OOB 数据目录: " + err.Error()
					continue
				}
				specs[i].env = map[string]string{
					"OOB_DB":   filepath.Join(oobDir, "oob.db"),
					"OOB_CONF": filepath.Join(oobDir, "oob.conf"),
				}
			}
		}
	}

	// 2) REA：需要独立的 node 与 REA 安装（容器 /opt/rea，裸机 /opt/node 等）。
	reaIdx := -1
	for i := range specs {
		if specs[i].key == "rea" {
			reaIdx = i
			break
		}
	}
	if reaIdx >= 0 {
		reaScript := resolveFirstFile("ARTEX_REA_MCP_SCRIPT",
			"/opt/rea/lib/node_modules/rea-agents/scripts/rea.mjs",
			"/opt/node/lib/node_modules/rea-agents/scripts/rea.mjs",
			"/usr/local/lib/node_modules/rea-agents/scripts/rea.mjs",
			"/usr/lib/node_modules/rea-agents/scripts/rea.mjs",
		)
		nodeBin := resolveFirstFile("ARTEX_NODE_BIN",
			lookPath("node"),
			"/usr/bin/node",
			"/usr/local/bin/node",
		)
		switch {
		case reaScript == "":
			specs[reaIdx].skipReason = "未找到 REA 脚本（需安装 rea-agents 或设置 ARTEX_REA_MCP_SCRIPT）"
		case nodeBin == "":
			specs[reaIdx].skipReason = "未找到 node 可执行文件"
		default:
			specs[reaIdx].command = nodeBin
			specs[reaIdx].args = []string{reaScript, "mcp"}
			env := map[string]string{
				"REA_ANALYSIS_PROVIDER": "ghidra",
				"REA_MCP_TOOL_FAMILIES": "session,artifact,android,apktool,managed,firmware,uefi,pcap,flutter,electron,javascript-runtime,browser,application",
				"PATH":                  "/opt/jdk-25/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			}
			if v := os.Getenv("PATH"); v != "" {
				env["PATH"] = env["PATH"] + ":" + v
			}
			if d := resolveFirstDir("", "/opt/jdk-25"); d != "" {
				env["JAVA_HOME"] = d
			}
			if f := resolveFirstFile("", "/opt/tools/jadx-headless-mcp-0.8.0-all.jar"); f != "" {
				env["REA_JADX_MCP_JAR"] = f
			}
			if d := resolveFirstDir("", "/opt/ghidra-current", "/opt/ghidra/ghidra_12.2_PUBLIC"); d != "" {
				env["GHIDRA_INSTALL_DIR"] = d
			}
			if f := resolveFirstFile("", "/usr/local/bin/unblob", lookPath("unblob")); f != "" {
				env["REA_UNBLOB_COMMAND"] = f
			}
			if f := resolveFirstFile("", "/usr/bin/binwalk", lookPath("binwalk")); f != "" {
				env["REA_BINWALK_COMMAND"] = f
			}
			specs[reaIdx].env = env
		}
	}
	return specs
}

func resolveBuiltinMCPDir() string {
	marker := "nuclei_mcp.py"
	var candidates []string
	if v := strings.TrimSpace(os.Getenv("ARTEX_MCP_DIR")); v != "" {
		candidates = append(candidates, v)
	}
	candidates = append(candidates,
		filepath.Join(config.BaseDir(), "mcp"),
		"/opt/artex-mcp",
	)
	for _, dir := range candidates {
		if fileExists(filepath.Join(dir, marker)) {
			return dir
		}
	}
	return ""
}

func resolveMCPPython() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_MCP_PYTHON")); v != "" {
		return v
	}
	if p := lookPath("python3"); p != "" {
		return p
	}
	return resolveFirstFile("", "/usr/bin/python3", "/usr/local/bin/python3")
}

func lookPath(name string) string {
	if name == "" {
		return ""
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

// resolveFirstFile 优先返回显式环境变量（保留部署方手工配置），否则返回第一个存在的候选路径。
func resolveFirstFile(envKey string, candidates ...string) string {
	if envKey != "" {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
	}
	for _, p := range candidates {
		if p != "" && fileExists(p) {
			return p
		}
	}
	return ""
}

func resolveFirstDir(envKey string, candidates ...string) string {
	if envKey != "" {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return ""
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
