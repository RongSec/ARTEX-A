package server

import "testing"

// 最小范围的第一道闸：任务创建时把目标登记成什么类型。
// 用户原话：「https://140.207.94.177 最小范围不应该是登记 url 而不是 IP 吗」。
func TestSeedAssetKind(t *testing.T) {
	cases := []struct {
		name        string
		text        string
		scheme      string
		host        string
		fallbackURL string
		wantKind    string
		wantValue   string
	}{
		{
			name: "URL 带路径原样保留",
			text: "https://140.207.94.177/api/platform",
			// parseTarget 解析出来的东西可能丢 path，所以这里故意给不带 path 的 fallback
			scheme: "https", host: "140.207.94.177",
			fallbackURL: "https://140.207.94.177",
			wantKind:    "service", wantValue: "https://140.207.94.177/api/platform",
		},
		{
			// 线上真实形态：seed 文本 = 描述 + " " + 目标，前面还有中文。
			// 对整个 text 做 url.Parse 会失败并退化成 ip，必须从文本里抠 URL。
			name:   "中文描述拼在 URL 前面也要认出来",
			text:   "seed 类型自检 确认 https://127.0.0.1:9/probe-path 的登记类型",
			scheme: "https", host: "127.0.0.1", fallbackURL: "https://127.0.0.1:9",
			wantKind: "service", wantValue: "https://127.0.0.1:9/probe-path",
		},
		{
			name:   "URL 带端口原样保留",
			text:   "https://a1b2c3.lab.example.net:8443/portal",
			scheme: "https", host: "a1b2c3.lab.example.net",
			fallbackURL: "https://a1b2c3.lab.example.net:8443",
			wantKind:    "service", wantValue: "https://a1b2c3.lab.example.net:8443/portal",
		},
		{
			name:   "裸 IP 才是 ip",
			text:   "140.207.32.207",
			scheme: "http", host: "140.207.32.207",
			fallbackURL: "http://140.207.32.207",
			wantKind:    "ip", wantValue: "140.207.32.207",
		},
		{
			name:   "裸域名走 service",
			text:   "app.example.com",
			scheme: "https", host: "app.example.com",
			fallbackURL: "https://app.example.com",
			wantKind:    "service", wantValue: "https://app.example.com",
		},
		{
			name:   "无法解析协议时退回 root_domain",
			text:   "example.com",
			scheme: "", host: "example.com",
			fallbackURL: "example.com",
			wantKind:    "root_domain", wantValue: "example.com",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kind, value := seedAssetKind(c.text, c.scheme, c.host, c.fallbackURL)
			if kind != c.wantKind || value != c.wantValue {
				t.Fatalf("seedAssetKind(%q) = (%q,%q)，期望 (%q,%q)", c.text, kind, value, c.wantKind, c.wantValue)
			}
		})
	}
}
