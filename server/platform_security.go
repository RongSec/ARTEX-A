package server

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

const platformSecuritySettingKey = "platform_security"

// platformSecurityConfig is the persisted platform self-protection configuration.
// Only enabled + entrance_path are stored; fingerprint removal is always on and
// deliberately has no switch (user requirement: default behavior, not shown).
type platformSecurityConfig struct {
	Enabled       bool   `json:"enabled"`
	EntrancePath  string `json:"entrance_path"`
	FingerprintOK bool   `json:"fingerprint_protection"`
}

type platformSecurityInput struct {
	Enabled      bool   `json:"enabled"`
	EntrancePath string `json:"entrance_path"`
}

var entranceSegmentRe = regexp.MustCompile(`^[A-Za-z0-9]{8,64}$`)

// normalizePlatformEntrancePath accepts a single random-looking path segment,
// e.g. /8jh443ns. It must be 8-64 letters/digits and mix at least one letter
// and one digit so operators cannot leave a guessable dictionary word as the
// only way into the platform. No slashes, dots, hyphens or spaces.
func normalizePlatformEntrancePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/" {
		return "", fmt.Errorf("安全入口不能是根路径 /")
	}
	seg := strings.TrimPrefix(p, "/")
	if strings.Contains(seg, "/") {
		return "", fmt.Errorf("安全入口只能是单段路径，不能包含 /")
	}
	if !entranceSegmentRe.MatchString(seg) {
		return "", fmt.Errorf("安全入口必须是 8-64 位字母与数字组合（随机字符串，如 8jh443ns），不能使用符号")
	}
	hasLetter, hasDigit := false, false
	for _, c := range seg {
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
		}
	}
	if !hasLetter || !hasDigit {
		return "", fmt.Errorf("安全入口必须同时包含字母和数字（随机字符串，如 8jh443ns）")
	}
	return "/" + seg, nil
}

func newPlatformRandomEntrance() string {
	return fmt.Sprintf("/%s", randomSlug(12))
}

// randomSlug returns a mixed letters+digits string (always contains both).
func randomSlug(n int) string {
	const letters = "abcdefghijkmnpqrstuvwxyz"
	const digits = "23456789"
	const all = letters + digits
	if n < 4 {
		n = 4
	}
	buf := make([]byte, n)
	randByte := func() byte {
		var b [1]byte
		if _, err := rand.Read(b[:]); err != nil {
			return byte(time.Now().UnixNano() >> 16)
		}
		return b[0]
	}
	// Guarantee at least one letter and one digit.
	buf[0] = letters[int(randByte())%len(letters)]
	buf[1] = digits[int(randByte())%len(digits)]
	for i := 2; i < n; i++ {
		buf[i] = all[int(randByte())%len(all)]
	}
	// Fisher-Yates shuffle so the letter/digit positions are not predictable.
	for i := n - 1; i > 0; i-- {
		j := int(randByte()) % (i + 1)
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf)
}

func (s *Server) loadPlatformSecurity() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(platformSecuritySettingKey)
	cfg := platformSecurityConfig{}
	if err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if p, err := normalizePlatformEntrancePath(cfg.EntrancePath); err == nil {
		cfg.EntrancePath = p
	} else {
		cfg.EntrancePath = ""
		cfg.Enabled = false
	}
	if cfg.Enabled && cfg.EntrancePath == "" {
		cfg.Enabled = false
	}
	cfg.FingerprintOK = true
	s.secMu.Lock()
	s.secCfg = cfg
	s.secMu.Unlock()
}

func (s *Server) platformSecurity() platformSecurityConfig {
	s.secMu.RLock()
	cfg := s.secCfg
	s.secMu.RUnlock()
	cfg.FingerprintOK = true
	return cfg
}

// platformSecurityView is the API response for the settings page/API.
func (s *Server) platformSecurityView() map[string]any {
	cfg := s.platformSecurity()
	return map[string]any{
		"enabled":                cfg.Enabled,
		"entrance_path":          cfg.EntrancePath,
		"fingerprint_protection": true,
	}
}

func (s *Server) systemSecurityGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.platformSecurityView())
}

func (s *Server) systemSecuritySet(w http.ResponseWriter, r *http.Request) {
	var in platformSecurityInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体格式错误")
		return
	}
	p, err := normalizePlatformEntrancePath(in.EntrancePath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Enabled && p == "" {
		writeErr(w, http.StatusBadRequest, "开启页面伪装前必须先设置安全入口")
		return
	}
	cfg := platformSecurityConfig{Enabled: in.Enabled, EntrancePath: p, FingerprintOK: true}
	raw, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "配置序列化失败")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	if err := s.m.pg.SetSetting(platformSecuritySettingKey, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存平台安全配置失败: "+err.Error())
		return
	}
	s.secMu.Lock()
	s.secCfg = cfg
	s.secMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": s.platformSecurityView()})
}

// platformSPAPage reports whether clean is a known authenticated app page
// route from the static export (login/setup/root are intentionally excluded).
func platformSPAPage(clean string) bool {
	for _, prefix := range []string{"/function", "/system", "/dashboard", "/chat"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

// platformStaticAsset whitelists the files the login page needs to render.
// The hashed Next chunks are unreachable without reading the login HTML first.
func platformStaticAsset(clean string) bool {
	if strings.HasPrefix(clean, "/_next/") {
		return true
	}
	switch clean {
	case "/favicon.ico", "/icon.png", "/logo.png", "/logo.svg", "/robots.txt":
		return true
	}
	return false
}

// securityGate enforces the optional hidden entrance.
//
// Design (2026-12-27, per user requirement):
//   - Direct access to the port / any unknown path always shows a plain IIS
//     404 decoy page. No redirect, no gate cookie, no Set-Cookie.
//   - The exact configured secret path (a random letters+digits slug such as
//     /8jh443ns) serves the login page directly on that same URL.
//   - After login the normal app pages/API work using the existing login JWT
//     (Authorization header or the app_session cookie written by the login
//     page); no separate "ASP.NET_SessionId" entrance cookie exists.
func (s *Server) securityGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.platformSecurity()
		if !cfg.Enabled || cfg.EntrancePath == "" {
			// 默认未开启安全入口时，根地址引导到登录页；/login 本身正常放行。
			// 安全入口开启后根地址走下面的 IIS 404 伪装，不再跳转。
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if p := path.Clean("/" + r.URL.Path); p == "/" || p == "/index.html" {
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		// Local health probes (docker healthcheck / host scripts) must keep
		// working without disclosing anything to remote scanners.
		if r.URL.Path == "/api/health" && isLoopbackRemote(r.RemoteAddr) {
			next.ServeHTTP(w, r)
			return
		}
		clean := path.Clean("/" + r.URL.Path)

		// 1) Secret entrance: render the login page in-place (no redirect, no cookie).
		if clean == cfg.EntrancePath && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			rr := r.Clone(r.Context())
			rr.URL.Path = "/login"
			rr.URL.RawPath = ""
			next.ServeHTTP(w, rr)
			return
		}

		// 2) Already authenticated browser/app requests (login JWT) pass through
		//    to the normal SPA routes and API handlers. Root/login are always
		//    treated as disguised hosts below, even with a session cookie.
		if s.hasValidPlatformSession(r) {
			if platformSPAPage(clean) || strings.HasPrefix(clean, "/api/") {
				next.ServeHTTP(w, r)
				return
			}
		}

		// 3) Public login endpoints needed by the login page itself.
		if strings.HasPrefix(clean, "/api/auth/") {
			next.ServeHTTP(w, r)
			return
		}

		// 4) API callers that presented a token get a proper 401 from the API
		//    layer (so the SPA can clear the stale token); anonymous callers see
		//    the disguised 404 just like every other unknown path.
		if strings.HasPrefix(clean, "/api/") {
			if extractToken(r) != "" {
				next.ServeHTTP(w, r)
				return
			}
			writeIISDecoy404(w)
			return
		}

		// 5) Static assets needed by the login page / app shell.
		if platformStaticAsset(clean) {
			next.ServeHTTP(w, r)
			return
		}

		// 6) Direct root, /login, /setup and everything else: IIS 404 decoy.
		writeIISDecoy404(w)
	})
}

// hasValidPlatformSession checks the normal login JWT from Authorization or the
// app_session cookie set by the login page after a successful login.
func (s *Server) hasValidPlatformSession(r *http.Request) bool {
	tok := extractToken(r)
	if tok == "" {
		return false
	}
	return verifyJWT(tok, s.currentJWTKey())
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

const iisDecoy404HTML = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<title>404 - 找不到文件或目录。</title>
<style type="text/css">
<!--
body{margin:0;font-size:.7em;font-family:Verdana,Arial,Helvetica,sans-serif;background:#FFFFFF;}
.content-container{background:#FFFFFF;padding:8px 15px 15px 15px;}
fieldset{padding:0 0 0 4px;margin:0;border:0;width:100%;}
h1{margin:0;font-size:1.4em;color:#000000;font-family:Verdana,Arial,Helvetica,sans-serif;font-weight:bold;}
h2{margin:0;font-size:1.1em;color:#000000;font-family:Verdana,Arial,Helvetica,sans-serif;font-weight:bold;}
h3{margin:0;font-size:1.0em;color:#000000;font-family:Verdana,Arial,Helvetica,sans-serif;font-weight:bold;}
#header{background:#E0E0E0;color:#000000;padding:4px 8px;border-bottom:1px solid #C0C0C0;}
#content{background:#FFFFFF;color:#000000;padding:8px 0 0 0;}
body.error h1{font-weight:normal;}
-->
</style>
</head>
<body class="error">
<div id="header"><h1>服务器错误</h1></div>
<div id="content"><div class="content-container"><fieldset>
<h2>404 - 找不到文件或目录。</h2>
<h3>您要查找的资源可能已被删除，已更改名称或者暂时不可用。</h3>
</fieldset></div></div>
</body>
</html>
`

// writeIISDecoy404 returns a generic Microsoft IIS 404 page. No framework,
// product, version or build marker is included anywhere in the response.
func writeIISDecoy404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", "Microsoft-IIS/10.0")
	w.Header().Set("X-Powered-By", "ASP.NET")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(iisDecoy404HTML))
}