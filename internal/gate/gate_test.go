package gate

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/store"
)

const (
	tokenA = "TOKENAAAAA"
	tokenB = "TOKENBBBBB"
	public = "https://photos.example.com"
)

// env is a gate in front of a fake museum and a fake albums app that record
// what reached them.
type env struct {
	t      *testing.T
	gate   *Gate
	store  *store.Store
	museum []*http.Request
	web    []*http.Request
	linkA  int64
	ann    string // session of ann, allowed on link A only
	bob    string // session of bob, allowed on link B only
	codes  chan [2]string
}

func newEnv(t *testing.T, change ...func(*Config)) *env {
	t.Helper()
	e := &env{t: t, codes: make(chan [2]string, 100)}
	record := func(to *[]*http.Request, name string) *url.URL {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*to = append(*to, r)
			switch r.URL.Path {
			case "/redirect":
				w.Header().Set("Location", "https://storage.example/obj?sig=1")
				w.WriteHeader(http.StatusTemporaryRedirect)
			case "/range":
				http.ServeContent(w, r, "", time.Time{}, strings.NewReader("0123456789"))
			default:
				w.Header().Set("Cache-Control", "public")
				w.Header().Set("X-Upstream", name)
				io.WriteString(w, name)
			}
		}))
		t.Cleanup(s.Close)
		u, _ := url.Parse(s.URL)
		return u
	}
	var err error
	if e.store, err = store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.store.Close() })
	pub, _ := url.Parse(public)
	cfg := Config{
		PublicURL: pub, MuseumURL: record(&e.museum, "museum"), WebURL: record(&e.web, "web"),
		SessionTTL:     time.Hour,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, // httptest's peer address
		SendCode:       func(email, code string) error { e.codes <- [2]string{email, code}; return nil },
	}
	for _, c := range change {
		c(&cfg)
	}
	e.gate = New(cfg, e.store)
	e.linkA, err = e.store.AddLink(tokenA, "A", time.Time{}, []string{"ann@x.com"})
	if err == nil {
		_, err = e.store.AddLink(tokenB, "B", time.Time{}, []string{"bob@x.com"})
	}
	if err == nil {
		e.ann, err = e.store.CreateSession("ann@x.com", time.Hour)
	}
	if err == nil {
		e.bob, err = e.store.CreateSession("bob@x.com", time.Hour)
	}
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) do(method, target, session string, headers ...string) *http.Response {
	e.t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	if session != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-albumgate", Value: session})
	}
	w := httptest.NewRecorder()
	e.gate.ServeHTTP(w, r)
	return w.Result()
}

const info = "/api/public-collection/info"

func TestLinkPolicy(t *testing.T) {
	e := newEnv(t)
	for _, tt := range []struct {
		name, method, target, session string
		headers                       []string
		want                          int
	}{
		{"approved", "GET", info, e.ann, []string{tokenHeader, tokenA}, 200},
		{"approved, token in query", "GET", info + "?accessToken=" + tokenA, e.ann, nil, 200},
		{"approved, same-origin", "POST", "/api/public-collection/file", e.ann, []string{tokenHeader, tokenA, "Origin", public, "Sec-Fetch-Site", "same-origin"}, 200},
		{"encoded path", "GET", "/api/%70ublic-collection/info", e.ann, []string{tokenHeader, tokenA}, 200},

		{"no session", "GET", info, "", []string{tokenHeader, tokenA}, 403},
		{"made-up session", "GET", info, "guess", []string{tokenHeader, tokenA}, 403},
		{"session for another link", "GET", info, e.bob, []string{tokenHeader, tokenA}, 403},
		{"unregistered link", "GET", info, e.ann, []string{tokenHeader, "UNKNOWN123"}, 403},
		{"no token", "GET", info, e.ann, nil, 403},
		{"own token in header, other in query", "GET", info + "?accessToken=" + tokenB, e.ann, []string{tokenHeader, tokenA}, 403},
		{"two token headers", "GET", info, e.ann, []string{tokenHeader, tokenA, tokenHeader, tokenB}, 403},
		{"foreign origin", "GET", info, e.ann, []string{tokenHeader, tokenA, "Origin", "https://evil.example"}, 403},
		{"other port of our host", "GET", info, e.ann, []string{tokenHeader, tokenA, "Origin", public + ":10000"}, 403},
		{"cross-site without origin", "GET", info + "?accessToken=" + tokenA, e.ann, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"encoded slash", "GET", "/api/public-collection%2finfo", e.ann, []string{tokenHeader, tokenA}, 404},
		{"unknown public route", "GET", "/api/public-collection/new", e.ann, []string{tokenHeader, tokenA}, 404},
		{"encoded api prefix", "GET", "/%61pi/public-collection/info", "", []string{tokenHeader, tokenA}, 403},
		{"join without session", "POST", "/api/collections/join-link", "", []string{tokenHeader, tokenA}, 403},
		{"future public route", "GET", "/api/public-something/info", "", []string{tokenHeader, tokenA}, 403},
		{"account route with a token pair", "GET", "/api/files?accessToken=x", "", []string{tokenHeader, tokenA}, 403},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e.museum = nil
			res := e.do(tt.method, tt.target, tt.session, tt.headers...)
			if res.StatusCode != tt.want {
				t.Fatalf("status %d, want %d", res.StatusCode, tt.want)
			}
			if reached := len(e.museum) > 0; reached != (tt.want == 200) {
				t.Fatalf("reached museum: %v", reached)
			}
		})
	}
}

// Every gated route, with no session, must stop at the gate.
func TestEveryLinkRouteNeedsASession(t *testing.T) {
	e := newEnv(t)
	for _, r := range linkRoutes {
		target := "/api/" + strings.ReplaceAll(strings.Join(r.segments, "/"), ":id", "1")
		if res := e.do(r.method, target, "", tokenHeader, tokenA); res.StatusCode != 403 {
			t.Errorf("%s %s: %d without a session", r.method, target, res.StatusCode)
		}
		if res := e.do(r.method, target, e.ann, tokenHeader, tokenA); res.StatusCode != 200 {
			t.Errorf("%s %s: %d for an approved visitor", r.method, target, res.StatusCode)
		}
	}
	if len(e.museum) != len(linkRoutes) {
		t.Errorf("museum saw %d requests, want %d", len(e.museum), len(linkRoutes))
	}
}

func TestRemovalCutsAccessOnNextRequest(t *testing.T) {
	e := newEnv(t)
	get := func() int { return e.do("GET", info, e.ann, tokenHeader, tokenA).StatusCode }
	if get() != 200 {
		t.Fatal("not allowed at first")
	}
	e.store.Deny(e.linkA, "ann@x.com")
	if get() != 403 {
		t.Fatal("removed email still allowed")
	}
	e.store.Allow(e.linkA, "ann@x.com")
	e.store.SetEnabled(e.linkA, false)
	if get() != 403 {
		t.Fatal("disabled link still open")
	}
}

func TestRefusalsLookTheSame(t *testing.T) {
	e := newEnv(t)
	body := func(token string) string {
		res := e.do("GET", info, e.bob, tokenHeader, token)
		b, _ := io.ReadAll(res.Body)
		return res.Status + string(b)
	}
	if a, b := body(tokenA), body("UNKNOWN123"); a != b {
		t.Fatalf("existing link %q, unknown link %q", a, b)
	}
}

func TestAllowUnregistered(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowUnregistered = true })
	if s := e.do("GET", info, "", tokenHeader, "UNKNOWN123").StatusCode; s != 200 {
		t.Fatalf("unregistered link: %d", s)
	}
	if s := e.do("GET", info, "", tokenHeader, tokenA).StatusCode; s != 403 {
		t.Fatalf("registered link: %d", s)
	}
	e.store.SetEnabled(e.linkA, false)
	if s := e.do("GET", info, "", tokenHeader, tokenA).StatusCode; s != 403 {
		t.Fatalf("disabled link became public: %d", s)
	}
}

func TestFailsClosed(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowUnregistered = true })
	e.store.Close()
	for _, token := range []string{tokenA, "UNKNOWN123"} {
		if s := e.do("GET", info, e.ann, tokenHeader, token).StatusCode; s != 503 {
			t.Fatalf("status %d with a broken database", s)
		}
	}
	if len(e.museum) != 0 {
		t.Fatal("reached museum")
	}
}

func TestAccountAPI(t *testing.T) {
	e := newEnv(t)
	res := e.do("PATCH", "/api/users/x?a=1&b=%20", "", "X-Auth-Token", "acct", "Origin", "https://elsewhere.example")
	if res.StatusCode != 200 || len(e.museum) != 1 {
		t.Fatalf("status %d", res.StatusCode)
	}
	got := e.museum[0]
	if got.Method != "PATCH" || got.URL.Path != "/users/x" || got.URL.RawQuery != "a=1&b=%20" || got.Header.Get("X-Auth-Token") != "acct" {
		t.Fatalf("%s %s %v", got.Method, got.URL, got.Header)
	}
	if s := e.do("OPTIONS", "/api/users/ott", "", "Origin", "https://elsewhere.example").StatusCode; s != 200 {
		t.Fatalf("preflight %d", s)
	}

	closed := newEnv(t, func(c *Config) { c.DenyAccountAPI = true })
	for _, p := range []string{"/api/ping", "/api/users/ott", "/api/collections/join-link", "/api/", "/api"} {
		if s := closed.do("GET", p, closed.ann, tokenHeader, tokenA).StatusCode; s != 404 {
			t.Errorf("%s: %d with the account API closed", p, s)
		}
	}
	if s := closed.do("GET", info, closed.ann, tokenHeader, tokenA).StatusCode; s != 200 {
		t.Errorf("link route: %d with the account API closed", s)
	}
}

func TestResponsesPassThrough(t *testing.T) {
	e := newEnv(t)
	res := e.do("GET", "/api/redirect", "")
	if res.StatusCode != 307 || res.Header.Get("Location") != "https://storage.example/obj?sig=1" {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res = e.do("GET", "/api/range", "", "Range", "bytes=2-4")
	if b, _ := io.ReadAll(res.Body); res.StatusCode != 206 || string(b) != "234" {
		t.Fatalf("%d %q", res.StatusCode, b)
	}
}

func TestForwardedHeaders(t *testing.T) {
	e := newEnv(t)
	send := func(headers ...string) *http.Request {
		e.museum = nil
		e.do("GET", info+"?accessToken="+tokenA, e.ann, headers...)
		if len(e.museum) != 1 {
			t.Fatal("did not reach museum")
		}
		return e.museum[0]
	}
	// Museum's rate and device limits rely on the client address.
	got := send("X-Forwarded-For", "6.6.6.6, 203.0.113.9", "X-Real-IP", "6.6.6.6", "CF-Connecting-IP", "6.6.6.6", "X-Forwarded-Prefix", "/evil", "Forwarded", "for=6.6.6.6")
	if xff := got.Header.Values("X-Forwarded-For"); len(xff) != 1 || xff[0] != "203.0.113.9" {
		t.Errorf("X-Forwarded-For = %q", xff)
	}
	for h, want := range map[string]string{"X-Real-IP": "", "CF-Connecting-IP": "", "Forwarded": "", "X-Forwarded-Prefix": "/api", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "photos.example.com"} {
		if v := got.Header.Get(h); v != want {
			t.Errorf("%s = %q, want %q", h, v, want)
		}
	}
	if strings.Contains(got.Header.Get("Cookie"), "albumgate") {
		t.Error("session cookie forwarded")
	}
	// A hop-by-hop trick must not remove the token that was checked.
	got = send(tokenHeader, tokenA, "Connection", tokenHeader, "Cookie", "other=1")
	if got.Header.Get(tokenHeader) != tokenA {
		t.Errorf("token header = %q", got.Header.Get(tokenHeader))
	}
	if got.Header.Get("Cookie") != "other=1" {
		t.Errorf("Cookie = %q", got.Header.Get("Cookie"))
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("fd00::/8")}
	for _, tt := range []struct{ name, peer, xff, want string }{
		{"direct", "203.0.113.9:1", "6.6.6.6", "203.0.113.9"},
		{"via proxy", "172.18.0.1:1", "203.0.113.9", "203.0.113.9"},
		{"spoofed first entry", "172.18.0.1:1", "6.6.6.6, 203.0.113.9", "203.0.113.9"},
		{"two proxies", "172.18.0.1:1", "203.0.113.9, 172.18.0.5", "203.0.113.9"},
		{"garbage", "172.18.0.1:1", "203.0.113.9, junk", "172.18.0.1"},
		{"no header", "172.18.0.1:1", "", "172.18.0.1"},
		{"mapped v4", "[::ffff:172.18.0.1]:1", "203.0.113.9", "203.0.113.9"},
		{"v6", "[fd00::1]:1", "2001:db8::1", "2001:db8::1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.peer
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			if got := clientIP(r, trusted).String(); got != tt.want {
				t.Fatalf("got %s", got)
			}
		})
	}
}

// A long upload must reach museum while it is still being sent.
func TestBodiesStream(t *testing.T) {
	first := make(chan string)
	museum := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 5)
		io.ReadFull(r.Body, b)
		first <- string(b)
		io.Copy(io.Discard, r.Body)
	}))
	defer museum.Close()
	e := newEnv(t, func(c *Config) { c.MuseumURL, _ = url.Parse(museum.URL) })
	front := httptest.NewServer(e.gate)
	defer front.Close()
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		res, err := http.Post(front.URL+"/api/upload", "application/octet-stream", pr)
		if err == nil {
			res.Body.Close()
		}
		done <- err
	}()
	pw.Write([]byte("hello"))
	select {
	case got := <-first:
		if got != "hello" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("body was buffered")
	}
	pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNoTokensInLogs(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	e := newEnv(t, func(c *Config) { c.MuseumURL, _ = url.Parse("http://127.0.0.1:1") })
	if s := e.do("GET", info+"?accessToken="+tokenA, e.ann).StatusCode; s != 502 {
		t.Fatalf("status %d", s)
	}
	if logs.Len() == 0 || strings.Contains(logs.String(), tokenA) || strings.Contains(logs.String(), e.ann) {
		t.Fatalf("log: %q", logs.String())
	}
}
