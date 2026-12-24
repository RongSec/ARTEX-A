package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHoneypotPolicyBudgetAndLegacyJSON(t *testing.T) {
	p := defaultHoneypotPolicy()
	if !p.WallClockEnabled {
		t.Fatal("默认墙钟策略开关应为开启")
	}
	if p.Budget.MaxTotalTokens != 10_000_000 {
		t.Fatalf("默认总 Token 上限 = %d, want 10000000", p.Budget.MaxTotalTokens)
	}

	// 旧版本持久化的 policy JSON 没有 wall_clock_enabled，并把总 Token 上限存成
	// budget.max_input_tokens（同时带已废弃的 max_intents/请求/无进展字段）。
	// 解码到默认 policy 上必须保留墙钟默认开启，并把旧 token 上限迁移到新字段。
	legacy := []byte(`{"enabled":true,"mode":"standard","budget_warn_pct":70,"budget_block_intent_pct":90,"budget":{"timeout_seconds":1800,"max_intents":8,"max_input_tokens":1234567,"max_target_requests":500,"max_no_progress_seconds":600}}`)
	if err := json.Unmarshal(legacy, &p); err != nil {
		t.Fatalf("legacy policy unmarshal: %v", err)
	}
	if !p.WallClockEnabled {
		t.Fatal("旧 policy 缺少 wall_clock_enabled 时不应关闭墙钟")
	}
	if p.Budget.TimeoutSeconds != 1800 {
		t.Fatalf("budget timeout = %d, want 1800", p.Budget.TimeoutSeconds)
	}
	if p.Budget.MaxTotalTokens != 1234567 {
		t.Fatalf("legacy max_input_tokens 未迁移：got %d, want 1234567", p.Budget.MaxTotalTokens)
	}

	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, legacyKey := range []string{`"max_input_tokens"`, `"max_intents"`, `"max_target_requests"`, `"max_no_progress_seconds"`, `"budget_warn_pct"`, `"budget_block_intent_pct"`} {
		if strings.Contains(string(raw), legacyKey) {
			t.Fatalf("新 policy JSON 不应再输出旧字段 %s: %s", legacyKey, raw)
		}
	}

	// 新字段显式关闭/修改后保存、读取都要保持。
	if err := json.Unmarshal([]byte(`{"wall_clock_enabled":false,"budget":{"max_total_tokens":2000000}}`), &p); err != nil {
		t.Fatalf("explicit policy unmarshal: %v", err)
	}
	if p.WallClockEnabled {
		t.Fatal("显式 wall_clock_enabled=false 未生效")
	}
	if p.Budget.MaxTotalTokens != 2_000_000 {
		t.Fatalf("max_total_tokens = %d, want 2000000", p.Budget.MaxTotalTokens)
	}
	raw, err = json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal round-trip: %v", err)
	}
	var roundTrip HoneypotPolicy = defaultHoneypotPolicy()
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if roundTrip.WallClockEnabled {
		t.Fatal("显式关闭的墙钟策略在保存/读取后变回开启")
	}
	if roundTrip.Budget.MaxTotalTokens != 2_000_000 {
		t.Fatalf("max_total_tokens round-trip = %d, want 2000000", roundTrip.Budget.MaxTotalTokens)
	}
}

func TestEgressExtraAllowlistDefaultAndLegacyMigration(t *testing.T) {
	p := defaultHoneypotPolicy()
	for _, want := range []string{"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "proxy.golang.org", "deb.debian.org", "security.debian.org"} {
		if !allowlistTokenSet(p.NetworkEgressExtraAllowlist)[want] {
			t.Fatalf("默认外网白名单缺少 %s: %s", want, p.NetworkEgressExtraAllowlist)
		}
	}
	// r31 持久化的旧默认值应自动升级，补上包源和漏洞情报工具站。
	p.NetworkEgressExtraAllowlist = legacyDefaultEgressExtraAllowlist()
	if err := normalizeHoneypotPolicy(&p); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if !allowlistTokenSet(p.NetworkEgressExtraAllowlist)["pypi.org"] {
		t.Fatalf("旧默认白名单未升级: %s", p.NetworkEgressExtraAllowlist)
	}
	// 用户手工改过的列表不能被默认值覆盖。
	custom := "example.com, api.example.com:8443"
	p.NetworkEgressExtraAllowlist = custom
	if err := normalizeHoneypotPolicy(&p); err != nil {
		t.Fatalf("normalize custom: %v", err)
	}
	if p.NetworkEgressExtraAllowlist != custom {
		t.Fatalf("自定义外网白名单被改写: %q", p.NetworkEgressExtraAllowlist)
	}
}

func TestResolveTaskSecuritySettings(t *testing.T) {
	policy := defaultHoneypotPolicy()
	policy.Enabled = true
	policy.Budget.TimeoutSeconds = 86400
	on, off := true, false

	mode, sandbox, timeout := resolveTaskSecuritySettings(policy, "", &on, &on, 0)
	if mode != "standard" || !sandbox || timeout != 86400 {
		t.Fatalf("默认双开应得到 standard/sandbox=true/86400，实际 %s/%v/%d", mode, sandbox, timeout)
	}
	mode, sandbox, timeout = resolveTaskSecuritySettings(policy, "", &off, &on, 0)
	if mode != "off" || sandbox || timeout != 86400 {
		t.Fatalf("仅关沙箱应得到 off/false/86400，实际 %s/%v/%d", mode, sandbox, timeout)
	}
	mode, sandbox, timeout = resolveTaskSecuritySettings(policy, "", &on, &off, 1800)
	if mode != "standard" || !sandbox || timeout != 0 {
		t.Fatalf("墙钟关闭应强制 0，实际 %s/%v/%d", mode, sandbox, timeout)
	}
	mode, sandbox, timeout = resolveTaskSecuritySettings(policy, "", &on, &on, 1800)
	if mode != "standard" || !sandbox || timeout != 1800 {
		t.Fatalf("显式自定义墙钟应保留，实际 %s/%v/%d", mode, sandbox, timeout)
	}
	// r37 解耦：显式传 honeypot_mode 时与 sandbox_enabled 各自独立、互不覆盖。
	mode, sandbox, _ = resolveTaskSecuritySettings(policy, "off", &on, &on, 0)
	if mode != "off" || !sandbox {
		t.Fatalf("关蜜罐+开沙箱应保持 off/true，实际 %s/%v", mode, sandbox)
	}
	mode, sandbox, _ = resolveTaskSecuritySettings(policy, "standard", &off, &on, 0)
	if mode != "standard" || sandbox {
		t.Fatalf("开蜜罐+关沙箱应保持 standard/false，实际 %s/%v", mode, sandbox)
	}
	mode, sandbox, _ = resolveTaskSecuritySettings(policy, "", &on, &on, 0)
	if mode != "standard" || !sandbox {
		t.Fatalf("旧 API 只传 sandbox=true 仍推导 standard/true，实际 %s/%v", mode, sandbox)
	}
	policy.Enabled = false
	mode, sandbox, timeout = resolveTaskSecuritySettings(policy, "", &on, &on, 0)
	if mode != "standard" || !sandbox || timeout != 0 {
		t.Fatalf("蜜罐总开关关闭时不追随全局墙钟，实际 %s/%v/%d", mode, sandbox, timeout)
	}
}
