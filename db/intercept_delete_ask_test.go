package db

import (
	"database/sql"
	"errors"
	"testing"
)

// 删除类接口规则默认从 deny 改为 ask（人工审批），存量库用
// downgradeDeleteEndpointToAsk 幂等迁移；只改仍是出厂形态的行。
func TestDowngradeDeleteEndpointToAsk(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	var origAction, origPattern, origMessage, origTimeoutAction string
	var origTimeout bool
	var origSecs int
	err = d.QueryRow(`SELECT action, pattern, message, timeout_enabled, timeout_seconds, timeout_action FROM intercept_rules WHERE name=$1 ORDER BY id LIMIT 1`,
		deleteEndpointRuleName).Scan(&origAction, &origPattern, &origMessage, &origTimeout, &origSecs, &origTimeoutAction)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny')`,
			deleteEndpointRuleName, deleteEndpointPathPattern, deleteEndpointOldMessage); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, deleteEndpointRuleName)
		})
	case err != nil:
		t.Fatal(err)
	default:
		t.Cleanup(func() {
			_, _ = d.Exec(`UPDATE intercept_rules SET action=$1, pattern=$2, message=$3, timeout_enabled=$4, timeout_seconds=$5, timeout_action=$6 WHERE name=$7`,
				origAction, origPattern, origMessage, origTimeout, origSecs, origTimeoutAction, deleteEndpointRuleName)
		})
	}

	set := func(t *testing.T, action, pattern, message string, timeout bool, secs int) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET action=$1, pattern=$2, message=$3, timeout_enabled=$4, timeout_seconds=$5, timeout_action='deny' WHERE name=$6`,
			action, pattern, message, timeout, secs, deleteEndpointRuleName); err != nil {
			t.Fatal(err)
		}
	}
	state := func(t *testing.T) (action, pattern, message string, timeout bool, secs int) {
		t.Helper()
		if err := d.QueryRow(`SELECT action, pattern, message, timeout_enabled, timeout_seconds FROM intercept_rules WHERE name=$1 ORDER BY id LIMIT 1`,
			deleteEndpointRuleName).Scan(&action, &pattern, &message, &timeout, &secs); err != nil {
			t.Fatal(err)
		}
		return
	}

	t.Run("出厂 deny+旧文案 → ask+审批超时60s", func(t *testing.T) {
		set(t, "deny", deleteEndpointPathPattern, deleteEndpointOldMessage, false, 60)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		action, pattern, msg, timeout, secs := state(t)
		if action != "ask" || pattern != deleteEndpointPathPattern || !timeout || secs != 60 || msg != deleteEndpointAskMessage {
			t.Fatalf("迁移结果不符: action=%q timeout=%v secs=%d msg=%q", action, timeout, secs, msg)
		}
	})

	t.Run("已被用户手动改 ask 但超时仍关闭 → 补开审批超时并规范默认文案", func(t *testing.T) {
		set(t, "ask", deleteEndpointPathPattern, deleteEndpointOldMessage, false, 60)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		action, _, msg, timeout, secs := state(t)
		if action != "ask" || !timeout || secs != 60 || msg != deleteEndpointAskMessage {
			t.Fatalf("迁移结果不符: action=%q timeout=%v secs=%d msg=%q", action, timeout, secs, msg)
		}
	})

	t.Run("用户改过动作 → 不动", func(t *testing.T) {
		set(t, "allow", deleteEndpointPathPattern, deleteEndpointOldMessage, false, 60)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		if action, _, _, _, _ := state(t); action != "allow" {
			t.Fatalf("用户动作被覆盖: %q", action)
		}
	})

	t.Run("用户改过超时时间 → 不动", func(t *testing.T) {
		set(t, "deny", deleteEndpointPathPattern, deleteEndpointOldMessage, false, 30)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		action, _, _, _, secs := state(t)
		if action != "deny" || secs != 30 {
			t.Fatalf("用户超时配置被覆盖: action=%q secs=%d", action, secs)
		}
	})

	t.Run("已启用审批超时 → 不动", func(t *testing.T) {
		set(t, "ask", deleteEndpointPathPattern, deleteEndpointAskMessage, true, 120)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		action, _, _, timeout, secs := state(t)
		if action != "ask" || !timeout || secs != 120 {
			t.Fatalf("已启用超时的配置不应被覆盖: action=%q timeout=%v secs=%d", action, timeout, secs)
		}
	})

	t.Run("用户改过文案 → 不动", func(t *testing.T) {
		set(t, "deny", deleteEndpointPathPattern, "自定义文案", false, 60)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		action, _, msg, _, _ := state(t)
		if action != "deny" || msg != "自定义文案" {
			t.Fatalf("用户文案/动作被覆盖: action=%q msg=%q", action, msg)
		}
	})

	t.Run("用户改过正则 → 不动", func(t *testing.T) {
		const custom = `(?i)/delete-order`
		set(t, "deny", custom, deleteEndpointOldMessage, false, 60)
		if err := d.downgradeDeleteEndpointToAsk(); err != nil {
			t.Fatal(err)
		}
		action, pattern, _, _, _ := state(t)
		if action != "deny" || pattern != custom {
			t.Fatalf("用户正则被覆盖: action=%q pattern=%q", action, pattern)
		}
	})
}