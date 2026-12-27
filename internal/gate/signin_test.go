package gate

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func (e *env) post(path string, body any, session string, headers ...string) *http.Response {
	e.t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, strings.NewReader(string(b)))
	r.Header.Set("Origin", public)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	if session != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-albumgate", Value: session})
	}
	w := httptest.NewRecorder()
	e.gate.ServeHTTP(w, r)
	return w.Result()
}

type m = map[string]string

func (e *env) requestCode(email string) (id string, res *http.Response) {
	e.t.Helper()
	res = e.post("/_gate/code", m{"email": email}, "")
	var out struct{ ID string }
	json.NewDecoder(res.Body).Decode(&out)
	return out.ID, res
}

func (e *env) mailed() (string, string) {
	e.t.Helper()
	select {
	case c := <-e.codes:
		return c[0], c[1]
	case <-time.After(2 * time.Second):
		e.t.Fatal("no email sent")
		return "", ""
	}
}

func text(res *http.Response) string { b, _ := io.ReadAll(res.Body); return string(b) }

func TestSignInWithCode(t *testing.T) {
	e := newEnv(t)
	id, _ := e.requestCode(" Ann@X.com ")
	to, code := e.mailed()
	if to != "ann@x.com" {
		t.Fatalf("mailed %q", to)
	}
	if res := e.post("/_gate/verify", m{"id": id, "code": wrong(code)}, ""); res.StatusCode != 401 || len(res.Cookies()) != 0 {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
	res := e.post("/_gate/verify", m{"id": id, "code": code}, "")
	if res.StatusCode != 204 || len(res.Cookies()) != 1 {
		t.Fatalf("right code: %d", res.StatusCode)
	}
	c := res.Cookies()[0]
	if c.Name != "__Host-albumgate" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 3600 {
		t.Fatalf("cookie %+v", c)
	}
	if s := e.do("GET", info, c.Value, tokenHeader, tokenA).StatusCode; s != 200 {
		t.Fatalf("signed in but %d", s)
	}
	if s := e.post("/_gate/signout", nil, c.Value); s.StatusCode != 204 || s.Cookies()[0].MaxAge != -1 {
		t.Fatalf("sign-out %d", s.StatusCode)
	}
	if s := e.do("GET", info, c.Value, tokenHeader, tokenA).StatusCode; s != 403 {
		t.Fatalf("session survived sign-out: %d", s)
	}
}

func TestUnknownEmailIsNotRevealed(t *testing.T) {
	e := newEnv(t)
	id, res := e.requestCode("ann@x.com")
	e.mailed()
	id2, res2 := e.requestCode("stranger@x.com")
	if res.StatusCode != 200 || res2.StatusCode != 200 || len(id) != len(id2) || id2 == "" {
		t.Fatalf("known %d %q, unknown %d %q", res.StatusCode, id, res2.StatusCode, id2)
	}
	select {
	case c := <-e.codes:
		t.Fatalf("mailed a stranger: %v", c)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestMailFailureIsNotRevealed(t *testing.T) {
	called := make(chan bool, 1)
	e := newEnv(t, func(c *Config) {
		c.SendCode = func(string, string) error { called <- true; return errors.New("smtp down") }
	})
	if _, res := e.requestCode("ann@x.com"); res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	<-called
}

func TestSignInRejects(t *testing.T) {
	e := newEnv(t)
	for name, res := range map[string]*http.Response{
		"cross-site":     e.post("/_gate/code", m{"email": "ann@x.com"}, "", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"),
		"other port":     e.post("/_gate/signout", nil, e.ann, "Origin", public+":10000", "Sec-Fetch-Site", "same-site"),
		"old browser":    e.post("/_gate/verify", m{}, "", "Origin", "https://evil.example", "Sec-Fetch-Site", ""),
		"GET sign-out":   e.do("GET", "/_gate/signout", e.ann),
		"bad email":      e.post("/_gate/code", m{"email": "ann@x.com\r\nBcc: z@z.com"}, ""),
		"no email":       e.post("/_gate/code", nil, ""),
		"huge body":      e.post("/_gate/code", m{"email": strings.Repeat("a", 1<<20)}, ""),
		"unknown action": e.post("/_gate/other", nil, ""),
	} {
		if res.StatusCode < 400 || res.StatusCode > 499 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if s := e.do("GET", info, e.ann, tokenHeader, tokenA).StatusCode; s != 200 {
		t.Error("a refused sign-out ended the session")
	}
	var last int
	for range 7 {
		_, res := e.requestCode("ann@x.com")
		last = res.StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("no rate limit: %d", last)
	}
}

func TestAlbumPage(t *testing.T) {
	e := newEnv(t)
	for _, tt := range []struct {
		name, target, session string
		status                int
		contains              string
	}{
		{"visitor", "/?t=" + tokenA, "", 401, "Sign in"},
		{"visitor, token in path", "/" + tokenA, "", 401, "Sign in"},
		{"visitor, unknown link", "/?t=UNKNOWN123", "", 401, "Sign in"},
		{"approved", "/?t=" + tokenA, e.ann, 200, "web"},
		{"refused", "/?t=" + tokenA, e.bob, 403, "This album is private. Ask the owner to add you."},
		{"refused, unknown link", "/?t=UNKNOWN123", e.bob, 403, "This album is private. Ask the owner to add you."},
		{"assets", "/_next/static/chunks/main.js", "", 200, "web"},
		{"root asset", "/robots.txt", "", 200, "web"},
		{"account page signed out", "/_gate/", "", 200, "Sign in"},
		{"account page signed in", "/_gate/", e.ann, 200, "ann@x.com"},
		{"health", "/healthz", "", 200, "ok"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := e.do("GET", tt.target, tt.session)
			if b := text(res); res.StatusCode != tt.status || !strings.Contains(b, tt.contains) {
				t.Fatalf("%d %s", res.StatusCode, b)
			}
		})
	}
	known, unknown := text(e.do("GET", "/?t="+tokenA, e.bob)), text(e.do("GET", "/?t=UNKNOWN123", e.bob))
	if known != unknown {
		t.Error("refusal reveals whether the album exists")
	}
}

func TestHealthFollowsDatabase(t *testing.T) {
	e := newEnv(t)
	e.store.Close()
	if s := e.do("GET", "/healthz", "").StatusCode; s != 503 {
		t.Fatalf("status %d", s)
	}
}

func TestOwnPagesHaveSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	res := e.do("GET", "/?t="+tokenA, "")
	csp := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %s", csp, want)
		}
	}
	for h, want := range map[string]string{"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"} {
		if got := res.Header.Get(h); got != want {
			t.Errorf("%s = %q", h, got)
		}
	}
	// Ente's own pages keep their headers.
	if got := e.do("GET", "/?t="+tokenA, e.ann).Header.Get("Content-Security-Policy"); got != "" {
		t.Errorf("added CSP to Ente's page: %q", got)
	}
	for _, f := range []string{"/_gate/gate.js", "/_gate/gate.css"} {
		if s := e.do("GET", f, "").StatusCode; s != 200 {
			t.Errorf("%s: %d", f, s)
		}
	}
}

// Otherwise a browser reopens the album page from its cache after access ends.
func TestAlbumPageIsNotCached(t *testing.T) {
	e := newEnv(t)
	for _, target := range []string{"/?t=" + tokenA, "/" + tokenA} {
		if got := e.do("GET", target, e.ann).Header.Values("Cache-Control"); len(got) != 1 || got[0] != "no-store" {
			t.Errorf("%s: Cache-Control = %q", target, got)
		}
	}
	if got := e.do("GET", "/_next/static/a.js", "").Header.Get("Cache-Control"); got != "public" {
		t.Errorf("asset caching changed: %q", got)
	}
}
