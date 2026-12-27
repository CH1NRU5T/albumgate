package gate

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Tests for attacks found in the security review before v0.1.0.

// Museum trims spaces around a header, so a padded token must not look like a
// different, unknown link.
func TestPaddedTokenIsNotAnUnknownLink(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowUnregistered = true })
	const query = "/api/public-collection/info?accessToken="
	unknown := strings.ToLower(tokenA) // tokens are case-sensitive
	if s := e.do("GET", query+unknown, "").StatusCode; s != 200 {
		t.Fatalf("control: unknown link: %d", s)
	}
	for _, pad := range []string{"%20", "%09", "+", "%0a", "%00", "%c2%a0", ",", "%22"} {
		for _, q := range []string{tokenA + pad, pad + tokenA} {
			if s := e.do("GET", query+q, "").StatusCode; s != 403 {
				t.Errorf("%q: %d", q, s)
			}
		}
	}
	if s := e.do("GET", info, "", tokenHeader, tokenA+","+tokenA).StatusCode; s != 403 {
		t.Errorf("joined header: %d", s)
	}
}

// A switch to another protocol would open a tunnel that is no longer checked.
func TestNoProtocolUpgrade(t *testing.T) {
	e := newEnv(t)
	for path, seen := range map[string]*[]*http.Request{"/api/ping": &e.museum, "/some.js": &e.web} {
		e.do("GET", path, "", "Connection", "Upgrade, HTTP2-Settings", "Upgrade", "h2c", "HTTP2-Settings", "AAMAAABkAAQAoAAAAAIAAAAA")
		if h := (*seen)[len(*seen)-1].Header; h.Get("Upgrade") != "" || h.Get("Connection") != "" || h.Get("Http2-Settings") != "" {
			t.Errorf("%s: upgrade passed on: %v", path, h)
		}
	}
}

// Museum shares our origin, so a page it serves must not run as ours.
func TestMuseumPagesCannotRunScripts(t *testing.T) {
	e := newEnv(t)
	h := e.do("GET", "/api/ping", "").Header
	if !strings.Contains(strings.Join(h.Values("Content-Security-Policy"), ","), "sandbox") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%v", h)
	}
	if h := e.do("GET", "/some.js", "").Header; h.Get("Content-Security-Policy") != "" {
		t.Errorf("the albums app got a policy: %v", h)
	}
}

// A flood must neither fill the memory nor lock everyone else out.
func TestFloodOfSignIns(t *testing.T) {
	defer func(n int) { maxPending = n }(maxPending)
	maxPending = 200
	c := newCodes(time.Now)
	p, err := newPasskeys("photos.example.com", public)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxPending * 3 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		c.request(fmt.Sprintf("u%d@x.com", i), ip, unknownEmail)
		if p.allow(ipKey(ip)) {
			p.put("", &webauthn.SessionData{})
		}
	}
	if len(c.pending) > maxPending || len(c.byIP.seen) > maxPending || len(c.byEmail.seen) > maxPending ||
		len(p.pending) > maxPending || len(p.byIP.seen) > maxPending {
		t.Fatalf("%d codes, %d %d counters, %d passkeys, %d counters", len(c.pending), len(c.byIP.seen), len(c.byEmail.seen), len(p.pending), len(p.byIP.seen))
	}
	visitor := netip.MustParseAddr("203.0.113.9")
	id, code, ok := c.request("ann@x.com", visitor, listedEmail)
	if !ok || c.verify(id, code) != "ann@x.com" || !p.allow(ipKey(visitor)) {
		t.Fatal("a visitor cannot sign in after the flood")
	}
}

// Anyone can invent addresses at an allowed domain, and each gets its own
// guesses, so those codes must be too long to guess.
func TestDomainRuleCodesAreLong(t *testing.T) {
	e := newEnv(t)
	if err := e.store.Allow(e.linkA, "*@corp.com"); err != nil {
		t.Fatal(err)
	}
	digits := func(email string) (id, code string) {
		id, _ = e.requestCode(email)
		_, code = e.mailed()
		return id, code
	}
	if _, code := digits("ann@x.com"); len(code) != 6 {
		t.Errorf("listed address got %q", code)
	}
	id, code := digits("someone@corp.com")
	if len(strings.ReplaceAll(code, " ", "")) != 12 {
		t.Fatalf("domain address got %q", code)
	}
	if res := e.post("/_gate/verify", m{"id": id, "code": strings.ReplaceAll(code, " ", "")}, ""); res.StatusCode != 204 {
		t.Errorf("typed without spaces: %d", res.StatusCode)
	}
	id, code = digits("other@corp.com")
	if res := e.post("/_gate/verify", m{"id": id, "code": " " + code}, ""); res.StatusCode != 204 {
		t.Errorf("typed as shown: %d", res.StatusCode)
	}
}

func TestDailyMailLimit(t *testing.T) {
	now := time.Now()
	c := newCodes(func() time.Time { return now })
	sent := 0
	for h := range 23 {
		for i := range 20 {
			if _, _, ok := c.request(fmt.Sprintf("u%d-%d@corp.com", h, i), netip.MustParseAddr("203.0.113.9"), domainEmail); ok {
				sent++
			}
		}
		now = now.Add(time.Hour)
	}
	if sent != 50 {
		t.Fatalf("one address caused %d mails in a day", sent)
	}
}

func TestSlowBodyIsCutOff(t *testing.T) {
	defer func(d time.Duration) { bodyTimeout = d }(bodyTimeout)
	bodyTimeout = 200 * time.Millisecond
	e := newEnv(t)
	srv := httptest.NewServer(e.gate)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /_gate/code HTTP/1.1\r\nHost: photos.example.com\r\nContent-Length: 100\r\n\r\n{")
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if b, err := bufio.NewReader(conn).ReadString('\n'); err != nil || !strings.Contains(b, "400") {
		t.Fatalf("still waiting for the body: %q %v", b, err)
	}
}

func TestProviderCallsAreLimited(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.OIDC = &OIDC{Name: "P", Issuer: "http://127.0.0.1:1", ClientID: "a"} })
	last := 0
	for range 80 {
		last = e.do("GET", "/_gate/oidc/callback?state=a&code=x", "", "Cookie", "__Host-albumgate-oidc=a.b.c").StatusCode
	}
	if last != 429 {
		t.Errorf("callback: %d", last)
	}
	if s := e.do("GET", "/_gate/oidc/start", "").StatusCode; s != 429 {
		t.Errorf("start: %d", s)
	}
}
