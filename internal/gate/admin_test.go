package gate

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

const owner = "owner@x.com"

func newAdminEnv(t *testing.T) (*env, string) {
	e := newEnv(t, func(c *Config) { c.Admins = []string{owner}; c.LogRetention = time.Hour })
	s, err := e.store.CreateSession(owner, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return e, s
}

func (e *env) form(path, session string, fields url.Values, headers ...string) *http.Response {
	r := httptest.NewRequest("POST", path, strings.NewReader(fields.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

// Every admin action, each of which would change link A.
var adminActions = map[string]url.Values{
	"/_gate/admin/links":           {"url": {public + "/?t=TOKENCCCCC#k"}, "label": {"C"}},
	"/_gate/admin/links/1/allow":   {"rule": {"eve@x.com"}},
	"/_gate/admin/links/1/deny":    {"rule": {"ann@x.com"}},
	"/_gate/admin/links/1/state":   {"enabled": {"no"}},
	"/_gate/admin/links/1/expires": {"expires": {"2001-01-01"}},
}

func TestAdminIsForAdmins(t *testing.T) {
	e, admin := newAdminEnv(t)
	unchanged := func(why string) {
		t.Helper()
		links, _ := e.store.Links()
		if len(links) != 2 || !links[0].Enabled || !links[0].Expires.IsZero() || !slices.Equal(links[0].Allow, []string{"ann@x.com"}) {
			t.Fatalf("%s changed something: %+v", why, links)
		}
	}
	for _, page := range []string{"/_gate/admin", "/_gate/admin/log"} {
		if res := e.do("GET", page, ""); res.StatusCode != 401 || !strings.Contains(text(res), "Sign in") {
			t.Errorf("%s signed out: %d", page, res.StatusCode)
		}
		if res := e.do("GET", page, e.ann); res.StatusCode != 403 || strings.Contains(text(res), "bob@x.com") {
			t.Errorf("%s for a visitor: %d", page, res.StatusCode)
		}
		if res := e.do("GET", page, admin); res.StatusCode != 200 {
			t.Errorf("%s for the admin: %d", page, res.StatusCode)
		}
	}
	for path, fields := range adminActions {
		for who, session := range map[string]string{"nobody": "", "a visitor": e.ann} {
			if s := e.form(path, session, fields).StatusCode; s != 401 && s != 403 {
				t.Errorf("%s by %s: %d", path, who, s)
			}
			unchanged(who)
		}
		for _, h := range [][]string{{"Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"}, {"Origin", public + ":10000", "Sec-Fetch-Site", "same-site"}} {
			if s := e.form(path, admin, fields, h...).StatusCode; s != 403 {
				t.Errorf("%s from %s: %d", path, h[1], s)
			}
			unchanged(h[1])
		}
		if s := e.do("GET", path, admin).StatusCode; s != 404 && s != 405 {
			t.Errorf("GET %s: %d", path, s)
		}
		unchanged("GET")
	}
	// A month-old visitor session is not enough to manage links.
	e.gate.freshFor = -time.Second
	if res := e.do("GET", "/_gate/admin", admin); res.StatusCode != 401 || !strings.Contains(text(res), "Sign in") {
		t.Errorf("old session: %d", res.StatusCode)
	}
	for path, fields := range adminActions {
		if s := e.form(path, admin, fields).StatusCode; s != 401 {
			t.Errorf("%s with an old session: %d", path, s)
		}
	}
	unchanged("an old session")

	off := newEnv(t)
	if s := off.do("GET", "/_gate/admin", off.ann).StatusCode; s != 404 {
		t.Errorf("no admins configured: %d", s)
	}
}

func TestAdminManagesLinks(t *testing.T) {
	e, admin := newAdminEnv(t)
	post := func(path string, fields url.Values) {
		t.Helper()
		if res := e.form(path, admin, fields); res.StatusCode != 303 || res.Header.Get("Location") != "/_gate/admin" {
			t.Fatalf("%s: %d %s", path, res.StatusCode, text(res))
		}
	}
	can := func(token, email string) bool { ok, _ := e.store.Allowed(token, email); return ok }

	post("/_gate/admin/links", url.Values{"url": {public + "/?t=TOKENCCCCC#secretKey"}, "label": {"<script>x"}, "allow": {"cat@x.com, dan@x.com\r\n*@f.example"}, "expires": {"2099-01-31"}})
	if !can("TOKENCCCCC", "cat@x.com") || !can("TOKENCCCCC", "dan@x.com") || !can("TOKENCCCCC", "z@f.example") {
		t.Fatal("new link does not work")
	}
	page := text(e.do("GET", "/_gate/admin", admin))
	for _, want := range []string{"&lt;script&gt;x", "cat@x.com", "*@f.example", "2099-01-31", "ann@x.com"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, bad := range []string{"<script>x", "secretKey", "TOKENCCCCC"} {
		if strings.Contains(page, bad) {
			t.Errorf("page contains %q", bad)
		}
	}

	post("/_gate/admin/links/1/allow", url.Values{"rule": {"new@x.com"}})
	post("/_gate/admin/links/1/deny", url.Values{"rule": {"ann@x.com"}})
	if !can(tokenA, "new@x.com") || can(tokenA, "ann@x.com") {
		t.Fatal("allow or deny had no effect")
	}
	post("/_gate/admin/links/1/state", url.Values{"enabled": {"no"}})
	if can(tokenA, "new@x.com") {
		t.Fatal("still on")
	}
	post("/_gate/admin/links/1/state", url.Values{"enabled": {"yes"}})
	post("/_gate/admin/links/1/expires", url.Values{"expires": {"2001-01-01"}})
	if can(tokenA, "new@x.com") {
		t.Fatal("not expired")
	}
	post("/_gate/admin/links/1/expires", url.Values{"expires": {""}})
	if !can(tokenA, "new@x.com") {
		t.Fatal("expiry not lifted")
	}

	for name, res := range map[string]*http.Response{
		"not a link":   e.form("/_gate/admin/links", admin, url.Values{"url": {"nonsense#secretKey"}}),
		"known link":   e.form("/_gate/admin/links", admin, url.Values{"url": {public + "/?t=" + tokenA + "#secretKey"}}),
		"bad email":    e.form("/_gate/admin/links/1/allow", admin, url.Values{"rule": {"ann"}}),
		"bad date":     e.form("/_gate/admin/links/1/expires", admin, url.Values{"expires": {"soon"}}),
		"bad state":    e.form("/_gate/admin/links/1/state", admin, url.Values{}),
		"missing link": e.form("/_gate/admin/links/99/state", admin, url.Values{"enabled": {"no"}}),
		"bad id":       e.form("/_gate/admin/links/x/state", admin, url.Values{"enabled": {"no"}}),
	} {
		b := text(res)
		if res.StatusCode != 400 || !strings.Contains(b, `role="alert"`) || strings.Contains(b, "secretKey") || strings.Contains(b, tokenA) {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
}

func TestAdminSignsInLikeAnyoneElse(t *testing.T) {
	e, admin := newAdminEnv(t)
	e.requestCode("Owner@x.com") // on no album's list
	if to, _ := e.mailed(); to != owner {
		t.Fatalf("mailed %q", to)
	}
	if s := e.do("GET", info, admin, tokenHeader, tokenA).StatusCode; s != 403 {
		t.Errorf("being an admin opened an album: %d", s)
	}
}

func TestAccessLog(t *testing.T) {
	e, admin := newAdminEnv(t)
	from := []string{"X-Forwarded-For", "203.0.113.9"}
	e.do("GET", "/?t="+tokenA, e.ann, from...)
	e.do("GET", info, e.ann, append(from, tokenHeader, tokenA)...)
	e.do("GET", "/api/public-collection/diff", e.ann, append(from, tokenHeader, tokenA)...)
	e.do("GET", "/?t="+tokenA, e.bob, from...)
	e.do("GET", "/?t="+tokenA, "", from...)
	id, _ := e.requestCode("ann@x.com")
	_, code := e.mailed()
	e.post("/_gate/verify", m{"id": id, "code": code}, "", from...)

	got, err := e.store.LogEntries(10)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, l := range got {
		seen = append(seen, strings.Join([]string{l.Link, l.Email, l.Action, l.IP}, " "))
	}
	want := []string{" ann@x.com sign_in 203.0.113.9", "A bob@x.com refused 203.0.113.9", "A ann@x.com open 203.0.113.9"}
	if !slices.Equal(seen, want) {
		t.Fatalf("log %q", seen)
	}
	page := text(e.do("GET", "/_gate/admin/log", admin))
	for _, s := range []string{"ann@x.com", "bob@x.com", "203.0.113.9", "Refused", "Opened", "Signed in"} {
		if !strings.Contains(page, s) {
			t.Errorf("log page lacks %q", s)
		}
	}
}

func TestShareToken(t *testing.T) {
	for in, want := range map[string]string{
		"https://photos.example.com/?t=TOKENAAAAA#secretKey":     "TOKENAAAAA",
		"  https://photos.example.com/?t=TOKENAAAAA#secretKey\n": "TOKENAAAAA",
		"https://photos.example.com/TOKENAAAAA#secretKey":        "TOKENAAAAA",
		"https://photos.example.com/file/?t=TOKENAAAAA#k":        "TOKENAAAAA",
		"https://photos.example.com/c/TOKENAAAAA#k":              "TOKENAAAAA",
		"https://photos.example.com/?t=TOKENAAAAA":               "TOKENAAAAA",
		"https://photos.example.com/#k":                          "",
		"https://photos.example.com/?t=a%20b#k":                  "",
		"TOKENAAAAA":                                             "",
		"":                                                       "",
		"https://photos.example.com/%zz?t=TOKENAAAAA#secretKey":  "",
	} {
		got, err := ShareToken(in)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("ShareToken(%q) = %q, %v", in, got, err)
		}
		if err != nil && (strings.Contains(err.Error(), "secretKey") || strings.Contains(err.Error(), "TOKENAAAAA")) {
			t.Errorf("error leaks the link: %v", err)
		}
	}
}
