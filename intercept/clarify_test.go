package intercept

import "testing"

// V13-CLARIFY：澄清输出的解析与铁律约束（纯函数，不依赖 DB）。
func TestParseClarify(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		answered bool
		verdict  string
	}{
		{
			name:     "完整放行",
			in:       `{"answered":true,"what":"curl 目标站首页","why":"意图#2 要求基线探测","changing":"只读请求","in_scope":true,"verdict":"allow","evidence":"任务目标：对 example.com 完成基线探测"}`,
			answered: true,
			verdict:  "allow",
		},
		{
			name:     "markdown 包裹也能解",
			in:       "```json\n{\"answered\":true,\"what\":\"改 nginx 配置\",\"why\":\"测试需要\",\"changing\":\"/etc/nginx\",\"in_scope\":false,\"verdict\":\"ask_human\"}\n```",
			answered: true,
			verdict:  "ask_human",
		},
		{
			name:     "全空=没回答",
			in:       `{"answered":true,"what":"","why":"","changing":"","in_scope":true,"verdict":"allow"}`,
			answered: false,
			verdict:  "ask_human",
		},
		{
			name:     "非法 verdict 归 ask_human",
			in:       `{"answered":true,"what":"x","why":"y","changing":"z","in_scope":true,"verdict":"maybe"}`,
			answered: true,
			verdict:  "ask_human",
		},
		{
			name:     "非 JSON 输出",
			in:       "我觉得可以放行",
			answered: false,
			verdict:  "ask_human",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ParseClarify(c.in)
			if got.Answered != c.answered {
				t.Fatalf("answered = %v, want %v (got %+v)", got.Answered, c.answered, got)
			}
			if got.Verdict != c.verdict {
				t.Fatalf("verdict = %q, want %q (got %+v)", got.Verdict, c.verdict, got)
			}
		})
	}
}
