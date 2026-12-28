package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
)

// seedBuiltinMCPs 在容器镜像里播种内置的渗透/逆向 MCP 服务器（Nuclei / Subfinder /
// Webshell / WebPath / OOB / rea）。
//
// 只在镜像自带 /app/artex/bin/nuclei_mcp.py 时执行，且用 settings 标记保证一次：
// 用户后续在页面上禁用/改参数不会被重启覆盖。测试机等裸机环境继续使用
// register-mcp.sh 手工注册，不受影响。插入后给现有 agent 授权（rea 只给
// mainagent/worker/auto/pentest，其余给全部 agent）——与测试机手工授权口径一致。
func (d *DB) seedBuiltinMCPs() error {
	if v, _, _ := d.GetSetting("builtin_mcp_seed_v1"); v == "done" {
		return nil
	}
	if _, err := os.Stat("/app/artex/bin/nuclei_mcp.py"); err != nil {
		return nil // 非容器运行：不播种
	}
	type spec struct {
		name   string
		args   []string
		env    map[string]string
		agents map[string]bool // nil=全部 agent
	}
	py := "/usr/local/bin/python3"
	reaAgents := map[string]bool{"mainagent": true, "worker": true, "auto": true, "pentest": true}
	specs := []spec{
		{
			name: "Nuclei",
			args: []string{"/app/artex/bin/nuclei_mcp.py"},
			env: map[string]string{
				"ARTEX_NUCLEI_BIN":       "/usr/local/bin/nuclei",
				"ARTEX_NUCLEI_TEMPLATES": "/app/nuclei-templates",
			},
		},
		{
			name: "Subfinder",
			args: []string{"/app/artex/bin/recon_mcp.py"},
			env: map[string]string{
				"ARTEX_WORDLIST":     "/app/artex/bin/subs.txt",
				"ARTEX_SUBFINDER_PC": "/app/data/home/.config/subfinder/provider-config.yaml",
				"ARTEX_SUBFINDER_BIN": "/usr/local/bin/subfinder",
			},
		},
		{
			name: "Webshell",
			args: []string{"/app/artex/bin/webshell_mcp.py"},
			env: map[string]string{
				"ARTEX_WEBSHELL_STORE":       "/app/data/webshells.json",
				"ARTEX_WEBSHELL_PAYLOAD_DIR": "/app/payloads/webshell",
			},
		},
		{
			name: "WebPath",
			args: []string{"/app/artex/bin/webpath_mcp.py"},
			env: map[string]string{
				"WEBPATH_LOG": "/app/data/webpath_mcp.py.log",
			},
		},
		{
			name: "OOB",
			args: []string{"/app/artex/bin/oob_mcp.py"},
			env: map[string]string{
				"OOB_DB": "/app/data/oob/oob.db",
			},
		},
		{
			name:   "rea",
			agents: reaAgents,
			args:   []string{"/opt/rea/lib/node_modules/rea-agents/scripts/rea.mjs", "mcp"},
			env: map[string]string{
				"PATH":                     "/opt/jdk-25/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"JAVA_HOME":                "/opt/jdk-25",
				"REA_JADX_MCP_JAR":         "/opt/tools/jadx-headless-mcp-0.8.0-all.jar",
				"GHIDRA_INSTALL_DIR":       "/opt/ghidra-current",
				"REA_UNBLOB_COMMAND":       "/usr/local/bin/unblob",
				"REA_BINWALK_COMMAND":      "/usr/bin/binwalk",
				"REA_ANALYSIS_PROVIDER":    "ghidra",
				"REA_MCP_TOOL_FAMILIES":    "session,artifact,android,apktool,managed,firmware,uefi,pcap,flutter,electron,javascript-runtime,browser,application",
			},
		},
	}
	for _, s := range specs {
		cmd := py
		if s.name == "rea" {
			cmd = "/usr/bin/node"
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
RETURNING id`, s.name, cmd, argsJSON, envJSON).Scan(&id); err != nil {
				return fmt.Errorf("seed mcp %s: %w", s.name, err)
			}
			inserted = true
		} else if err != nil {
			return fmt.Errorf("seed mcp %s lookup: %w", s.name, err)
		}
		if !inserted {
			continue // 用户已有同名配置：不覆盖、不改授权
		}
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
	}
	return d.SetSetting("builtin_mcp_seed_v1", "done")
}