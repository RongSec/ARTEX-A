package guard

import (
	"context"
	"encoding/json"
	"testing"
)

func TestPublicResearchHostPolicy(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://93.184.216.34/advisory", true},
		{"http://93.184.216.34:80/x", true},
		{"https://93.184.216.34:443/x", true},
		{"https://127.0.0.1/x", false},
		{"http://10.0.0.5:8080/x", false},
		{"http://169.254.169.254/latest/meta-data", false},
		{"http://192.168.1.1/", false},
		{"http://100.64.0.1/", false},
		{"http://[::1]/", false},
		{"http://localhost/", false},
		{"ftp://93.184.216.34/x", false},
		{"https://93.184.216.34:8443/x", false},
	}
	for _, c := range cases {
		_, got := publicResearchHost(c.url)
		if got != c.want {
			t.Errorf("publicResearchHost(%q)=%v want %v", c.url, got, c.want)
		}
	}
}

func TestWebResearchGateAllowsOnlyPublicWebFetch(t *testing.T) {
	g := New()
	g.SetWebResearchGate(func(context.Context) bool { return true })
	var gotTask int64
	var gotHost string
	g.SetWebResearchHook(func(_ context.Context, taskID int64, host string) {
		gotTask, gotHost = taskID, host
	})
	in, _ := json.Marshal(map[string]any{"url": "https://93.184.216.34/advisory/123"})
	if !g.allowPublicWebResearch(context.Background(), 7, "WebFetch", in) {
		t.Fatal("public WebFetch should be allowed by intel channel")
	}
	if gotTask != 7 || gotHost != "93.184.216.34" {
		t.Fatalf("hook got task=%d host=%q", gotTask, gotHost)
	}
	// Non-WebFetch tool does not use this channel.
	if g.allowPublicWebResearch(context.Background(), 7, "Bash", in) {
		t.Fatal("Bash must not use web research channel")
	}
	// Private target is never exempted.
	priv, _ := json.Marshal(map[string]any{"url": "http://10.0.0.5/advisory"})
	if g.allowPublicWebResearch(context.Background(), 7, "WebFetch", priv) {
		t.Fatal("private WebFetch must not use intel channel")
	}
	// Gate off => denied.
	g.SetWebResearchGate(func(context.Context) bool { return false })
	if g.allowPublicWebResearch(context.Background(), 7, "WebFetch", in) {
		t.Fatal("gate off must deny intel channel")
	}
}
