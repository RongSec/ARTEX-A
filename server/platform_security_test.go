package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizePlatformEntrancePath(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"/8jh443ns", "/8jh443ns", false},
		{"a1b2c3d4e5f6", "/a1b2c3d4e5f6", false},
		{"/Entry2026Ops", "/Entry2026Ops", false},
		{"", "", false},
		{"/", "", true},
		{"/entry-verify", "", true}, // hyphen/non-random legacy path rejected
		{"/short1", "", true},
		{"/abcdefgh", "", true}, // missing digit
		{"/12345678", "", true}, // missing letter
		{"/a1/b2c3d4e5", "", true},
		{"/bad path1", "", true},
	}
	for _, c := range cases {
		got, err := normalizePlatformEntrancePath(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Fatalf("normalize(%q) = (%q, %v), want (%q, err=%v)", c.in, got, err, c.want, c.wantErr)
		}
	}
}

func TestSecurityGateNoRedirectNoCookie(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	s.secCfg = platformSecurityConfig{Enabled: true, EntrancePath: "/8jh443ns", FingerprintOK: true}
	var seenPath string
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("platform"))
	})
	h := s.securityGate(ok)

	// 1) Direct root request from a remote scanner: IIS 404 decoy, no redirect/cookie.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("root status=%d, want 404", rec.Code)
	}
	if rec.Header().Get("Location") != "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("root must not redirect or set cookies: Location=%q cookies=%v", rec.Header().Get("Location"), rec.Result().Cookies())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "404 - 找不到文件或目录") {
		t.Fatalf("decoy body missing IIS 404 text")
	}
	if !strings.Contains(rec.Header().Get("Server"), "Microsoft-IIS") || rec.Header().Get("X-Powered-By") != "ASP.NET" {
		t.Fatalf("decoy headers not IIS-like: Server=%q X-Powered-By=%q", rec.Header().Get("Server"), rec.Header().Get("X-Powered-By"))
	}
	lower := strings.ToLower(body + rec.Header().Get("Server"))
	if strings.Contains(lower, "artex") || strings.Contains(lower, "pojun") {
		t.Fatalf("decoy leaks product fingerprint: %s", body)
	}

	// 2) Direct /login is also disguised.
	for _, path := range []string{"/login", "/api/projects", "/function/tasks"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		req.RemoteAddr = "203.0.113.9:4567"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s without session status=%d, want 404", path, rec.Code)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s must not set cookies", path)
		}
	}

	// 3) Secret entrance serves the login page in-place: no redirect, no cookie.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/8jh443ns?x=1", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || seenPath != "/login" {
		t.Fatalf("entrance status=%d rewrittenPath=%q, want 200 /login", rec.Code, seenPath)
	}
	if rec.Header().Get("Location") != "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("entrance must not redirect or set cookies: Location=%q cookies=%v", rec.Header().Get("Location"), rec.Result().Cookies())
	}

	// 4) Login-needed API and static assets are reachable without a session.
	for _, path := range []string{"/api/auth/status", "/api/auth/login", "/_next/static/chunks/app.js", "/favicon.ico"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		req.RemoteAddr = "203.0.113.9:4567"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s public path status=%d, want 200", path, rec.Code)
		}
	}

	// 5) Health from loopback is allowed for local health checks.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/api/health", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback health status=%d, want 200", rec.Code)
	}

	// 6) Logged-in session (app_session cookie with valid login JWT) may use app
	//    pages and APIs, but root/login remain disguised.
	token, err := signJWTFor(s.jwtKey, "ARTEX")
	if err != nil {
		t.Fatalf("signJWTFor: %v", err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/function/tasks", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	req.AddCookie(&http.Cookie{Name: "app_session", Value: token})
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || seenPath != "/function/tasks" {
		t.Fatalf("authenticated page status=%d path=%q", rec.Code, seenPath)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/api/projects", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated API status=%d", rec.Code)
	}
	for _, path := range []string{"/", "/login"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		req.RemoteAddr = "203.0.113.9:4567"
		req.AddCookie(&http.Cookie{Name: "app_session", Value: token})
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("authenticated %s status=%d, want disguised 404", path, rec.Code)
		}
	}

	// 7) API caller presenting a (stale) token reaches the API layer for a clean 401.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/api/projects", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	req.Header.Set("Authorization", "Bearer stale-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stale-token API should pass to API layer, status=%d", rec.Code)
	}

	// 8) No ASP.NET_SessionId entrance cookie is ever issued.
	if strings.Contains(rec.Header().Get("Set-Cookie"), "ASP.NET_SessionId") {
		t.Fatalf("unexpected ASP.NET_SessionId gate cookie")
	}
}

func TestSecurityGateDisabledPassesThrough(t *testing.T) {
	s := &Server{}
	s.secCfg = platformSecurityConfig{}
	h := s.securityGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("disabled gate root status=%d location=%q, want 302 /login", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/login", nil)
	req.RemoteAddr = "203.0.113.9:4567"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disabled gate /login status=%d, want 200", rec.Code)
	}
}