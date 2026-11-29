package db

// 「同构接口」的判定：base 不同但语义相同（/apiv2/user/login vs /api/user/login）。
// 这是 V15 机械分里 analog 档（6 分/条）的依据——用户明确点名要这类命中。

import "testing"

func TestFuzzyPathScoreVersionPrefix(t *testing.T) {
	cases := []struct {
		a, b string
		want float64
	}{
		// 版本前缀写在基名里（apiv2）或单独一段（/v2/），都应视为同一模板。
		{"/apiv2/user/login", "/api/user/login", 1},
		{"/restv2/order/list", "/rest/order/list", 1},
		{"/api/v2/user/login", "/api/user/login", 1},
		// 参数段不同但模板相同：也是 1（策略同旧版）。
		{"/api/user/{id}", "/api/user/123", 1},
		// 同 controller 不同动作：不是 1，但必须 ≥0.65（模糊命中）。
		{"/api/user/list", "/api/user/info", 0.65},
	}
	for _, c := range cases {
		got := FuzzyPathScore(c.a, c.b)
		if c.want == 1 {
			if got != 1 {
				t.Fatalf("FuzzyPathScore(%q,%q)=%.2f，期望 1（版本前缀归一后应完全相等）", c.a, c.b, got)
			}
			continue
		}
		if got < c.want {
			t.Fatalf("FuzzyPathScore(%q,%q)=%.2f，期望 ≥%.2f", c.a, c.b, got, c.want)
		}
	}
}

func TestSegmentPrefixOf(t *testing.T) {
	// SQL 粗筛用的前缀必须让两条版本前缀不同的路径落到同一个 LIKE 里，
	// 否则 Go 侧打分再准也匹配不到（SQL 先筛掉了）。
	if got := segmentPrefixOf("/apiv2/user/login", 2); got != "/api/user%" {
		t.Fatalf("/apiv2/user/login 的粗筛前缀应为 /api/user%%，得到 %q", got)
	}
	if got := segmentPrefixOf("/api/user/login", 2); got != "/api/user%" {
		t.Fatalf("/api/user/login 的粗筛前缀应为 /api/user%%，得到 %q", got)
	}
	if got := segmentPrefixOf("/v3/order", 2); got != "/order%" {
		t.Fatalf("/v3/order 的粗筛前缀应为 /order%%，得到 %q", got)
	}
}
