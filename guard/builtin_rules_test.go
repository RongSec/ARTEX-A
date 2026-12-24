package guard

import "testing"

// 范围硬边界移除后，guard.BuiltinRules 不再包含 foreign_task_assets；规则类
// 红线全部在 intercept_rules 表中。这里守住目录结构契约（允许为空，但字段若
// 存在必须完整且为 deny，名称必须保留来源前缀）。
func TestBuiltinRulesShapeAndPrefix(t *testing.T) {
	for _, r := range BuiltinRules() {
		if r.Key == "" || r.Name == "" || r.Description == "" {
			t.Fatalf("内置规则字段不完整: %+v", r)
		}
		if r.Action != "deny" {
			t.Fatalf("%s 的动作应为 deny，得到 %q", r.Key, r.Action)
		}
		if !hasBuiltinPrefix(r.Name) {
			t.Fatalf("%s 的 RuleName %q 缺少来源前缀", r.Key, r.Name)
		}
	}
}

func hasBuiltinPrefix(name string) bool {
	for _, p := range []string{"[代码常量]", "[代码内置]"} {
		if len(name) >= len(p) && name[:len(p)] == p {
			return true
		}
	}
	return false
}
