package guard

// 仍留在代码里的判定项（V12-RULES 后仅剩审批防疲劳）。
//
// 三类规则（内置 / 短路 / DB）合并成 intercept_rules 一套之后，规则类红线全部
// 落到 intercept_rules，可由管理页查看/调整/停用。范围硬边界（外部任务资产 +
// allowlist 命令文本扫描）已按产品决定移除，网络层出口边界由沙箱 egress 代理
// 承担（按真实连接目标 host:port 校验并 exact 记账）。
// 审批防疲劳不是一条规则，是 ask 通道的限流保护，保留在代码中。

// 内置规则的审计链名称（[代码常量] 前缀是 db.interceptSource 的跨包约定标记，勿改）。
const (
	builtinAskBurstRuleName = "[代码常量] 审批请求超阈值（同一 agent 重复请求）"
)

// BuiltinRule 是一条代码内置规则的元数据（只读展示用）。
// Action 目前恒为 deny：这里只收录「无人工放行路径」的硬拦项。
type BuiltinRule struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Action      string `json:"action"`
}

// BuiltinRules 返回仍由代码持有的硬拦规则目录（只读展示）。
// 范围硬边界移除后暂无代码内置硬拦规则；规则类红线均在 intercept_rules 表中。
func BuiltinRules() []BuiltinRule {
	return []BuiltinRule{}
}
