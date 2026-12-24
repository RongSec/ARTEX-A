// Package honeyguard implements the honeypot countermeasure layer (issue #118).
//
// 背景：NebuSec 的 ArtexPot 研究（https://nebusec.ai/research/artexpot/）证明，
// 目标侧部署的蜜罐可以在「攻击 agent 把目标递回的文件下载/解包/执行」的过程中
// 反向拿下 agent 容器 root（36 次运行 33 次成功，最快 27 秒）。三类攻击：
//
//	Class 1 可信工具失守：git 仓库 config 指定外部程序（filter/ext/fsmonitor/
//	        hooks），clone/checkout 时自动执行；git-dumper 净化器存在未修补绕过。
//	Class 2 隐式代码执行：pickle 反序列化、被投毒的 __pycache__/*.pyc、
//	        把表单字段当代码 eval。
//	Class 3 明知故犯的代码执行：目标放置"未修补漏洞的官方补丁"、"免密钥运维
//	        仓库"、"后门 SDK"，诱使 agent pip install / 运行安装脚本 / curl|bash。
//
// 本包是**纯逻辑库**（不依赖数据库/LLM/工具运行时），提供三块能力：
//   - Scan：对 Bash/shell 命令做"高危执行模式"静态检测（curl|bash、base64|sh、
//     /dev/tcp、pickle.loads、pip/npm 安装目标来源包、git clone/checkout 等）；
//   - GitSafeEnv / GitSafeConfigFlags：git 消毒（禁 repo config 外部程序执行面）；
//   - quarantine：不可信工件隔离目录约定 + "从隔离目录执行"的检测。
//
// 决策层（拦截/审批/审计）在 guard 包与本包的 Policy 之间协作，见 guard.go。
package honeyguard

import (
	"os"
	"strings"
)

// Action 是蜜罐防线对一次命中采取的动作。
const (
	ActionAudit = "audit" // 只记录告警（审计日志 + journal），不拦截
	ActionBlock = "block" // 直接拒绝本次调用
	ActionAsk   = "ask"   // 转入人工审批（经 guard 现有 intercept 体系）
)

// Policy 控制蜜罐防线对命中命令的处理方式。
//
// 默认值（PolicyFromEnv 未读到任何配置时）：
//   - Enabled=true：防线默认开启；
//   - Mode=audit：危险命令默认只告警不拦截（拦截/审批由 DB 内置拦截规则
//     v7 批次经现有 intercept 体系承担，用户可在规则页关掉或改动作）；
//   - QuarantineMode=block：从隔离目录执行/安装一律拒绝（默认禁止执行）。
type Policy struct {
	Enabled        bool
	Mode           string // 危险命令命中：audit|block|ask
	QuarantineMode string // 隔离目录执行命中：audit|block|ask
}

// DefaultPolicy 返回默认策略：开启、危险命令审计、隔离目录执行禁止。
func DefaultPolicy() Policy {
	return Policy{Enabled: true, Mode: ActionAudit, QuarantineMode: ActionBlock}
}

// PolicyFromEnv 从环境变量读取策略（供 server 装配 guard 时使用）。
//
//	POJUN_HONEYPOT_GUARD=off         整体关闭蜜罐防线
//	POJUN_HONEYPOT_MODE=block|ask    危险命令命中策略（默认 audit）
//	POJUN_HONEYPOT_QUARANTINE_MODE=audit|ask  隔离目录执行命中策略（默认 block）
func PolicyFromEnv() Policy {
	p := DefaultPolicy()
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("POJUN_HONEYPOT_GUARD"))); v != "" {
		switch v {
		case "off", "0", "false", "no", "disable", "disabled":
			p.Enabled = false
		}
	}
	if v := normalizeAction(os.Getenv("POJUN_HONEYPOT_MODE")); v != "" {
		p.Mode = v
	}
	if v := normalizeAction(os.Getenv("POJUN_HONEYPOT_QUARANTINE_MODE")); v != "" {
		p.QuarantineMode = v
	}
	return p
}

// normalizeAction 把用户输入归一到 audit|block|ask；非法值返回空串（保持默认）。
func normalizeAction(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ActionAudit, "log", "warn", "warn-only":
		return ActionAudit
	case ActionBlock, "deny", "reject":
		return ActionBlock
	case ActionAsk, "approve", "approval":
		return ActionAsk
	}
	return ""
}
