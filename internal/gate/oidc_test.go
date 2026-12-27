package gate

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fakeIDP is an identity provider whose answers a test can bend.
type fakeIDP struct {
	*httptest.Server
	key       *rsa.PrivateKey
	signWith  *rsa.PrivateKey
	down      bool
	challenge string
	claims    map[string]any // merged over a valid ID token
	userinfo  map[string]any
	clientKey func() string // random for each test
}

var idpCode = rand.Text()

func newIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIDP{key: key, signWith: key, claims: map[string]any{}, clientKey: sync.OnceValue(rand.Text)}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if p.down {
			w.WriteHeader(503)
			return
		}
		reply(w, map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: p.key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) { reply(w, p.userinfo) })
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		var got [2]string
		var ok bool
		if got[0], got[1], ok = r.BasicAuth(); !ok {
			got = [2]string{r.FormValue("client_id"), r.FormValue("client_secret")}
		}
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if got != [2]string{"client", p.clientKey()} || r.FormValue("code") != idpCode ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			w.WriteHeader(400)
			reply(w, map[string]string{"error": "invalid_grant"})
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.signWith}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		token, _ := jwt.Signed(signer).Claims(p.claims).Serialize()
		reply(w, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": token})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func newOIDCEnv(t *testing.T, change ...func(*Config)) (*env, *fakeIDP) {
	idp := newIDP(t)
	return newEnv(t, append([]func(*Config){func(c *Config) {
		c.OIDC = &OIDC{Name: "Example ID", Issuer: idp.URL, ClientID: "client", ClientSecret: idp.clientKey()}
	}}, change...)...), idp
}

func cookieNamed(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

const flowName = "__Host-albumgate-oidc"

// start begins a sign-in the way a browser does and makes the provider ready
// to answer it. It returns the flow cookie and the state.
func (e *env) start(idp *fakeIDP) (*http.Cookie, url.Values) {
	e.t.Helper()
	res := e.do("GET", "/_gate/oidc/start", "")
	to, err := res.Location()
	flow := cookieNamed(res, flowName)
	if err != nil || res.StatusCode != 303 || flow == nil {
		e.t.Fatalf("start: %d %v", res.StatusCode, err)
	}
	q := to.Query()
	idp.challenge = q.Get("code_challenge")
	base := map[string]any{
		"iss": idp.URL, "aud": "client", "sub": "s1", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"nonce": q.Get("nonce"), "email": "Ann@X.com", "email_verified": true,
	}
	for k, v := range idp.claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	idp.claims = base
	return flow, q
}

func (e *env) callback(flow *http.Cookie, q url.Values) *http.Response {
	r := httptest.NewRequest("GET", "/_gate/oidc/callback?"+q.Encode(), nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if flow != nil {
		r.AddCookie(flow)
	}
	w := httptest.NewRecorder()
	e.gate.ServeHTTP(w, r)
	return w.Result()
}

func answer(state string) url.Values { return url.Values{"code": {idpCode}, "state": {state}} }

func TestOIDCSignIn(t *testing.T) {
	e, idp := newOIDCEnv(t)
	flow, q := e.start(idp)
	for k, want := range map[string]string{
		"response_type": "code", "client_id": "client", "scope": "openid email", "code_challenge_method": "S256",
		"redirect_uri": public + "/_gate/oidc/callback",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q", k, q.Get(k))
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if len(q.Get(k)) < 20 {
			t.Errorf("%s = %q", k, q.Get(k))
		}
	}
	if !flow.HttpOnly || !flow.Secure || flow.SameSite != http.SameSiteLaxMode || flow.Path != "/" || flow.MaxAge != 600 {
		t.Errorf("flow cookie %+v", flow)
	}

	res := e.callback(flow, answer(q.Get("state")))
	session := cookieNamed(res, "__Host-albumgate")
	if res.StatusCode != 303 || res.Header.Get("Location") != "/_gate/return" || session == nil {
		t.Fatalf("callback: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if c := cookieNamed(res, flowName); c == nil || c.MaxAge != -1 {
		t.Error("flow cookie not cleared")
	}
	if s := e.do("GET", info, session.Value, tokenHeader, tokenA).StatusCode; s != 200 {
		t.Fatalf("signed in but %d", s)
	}
	if _, q2 := e.start(idp); q2.Get("state") == q.Get("state") || q2.Get("nonce") == q.Get("nonce") {
		t.Error("state or nonce repeated")
	}
}

func TestOIDCRejects(t *testing.T) {
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, bend := range map[string]func(*fakeIDP, *http.Cookie, url.Values){
		"wrong state":  func(_ *fakeIDP, _ *http.Cookie, q url.Values) { q.Set("state", "x") },
		"no state":     func(_ *fakeIDP, _ *http.Cookie, q url.Values) { q.Del("state") },
		"empty cookie": func(_ *fakeIDP, c *http.Cookie, q url.Values) { c.Value = ""; q.Set("state", "") },
		"dots cookie":  func(_ *fakeIDP, c *http.Cookie, q url.Values) { c.Value = ".."; q.Set("state", "") },
		"empty state": func(_ *fakeIDP, c *http.Cookie, q url.Values) {
			_, rest, _ := strings.Cut(c.Value, ".")
			c.Value = "." + rest
			q.Set("state", "")
		},
		"no code":            func(_ *fakeIDP, _ *http.Cookie, q url.Values) { q.Del("code") },
		"wrong code":         func(_ *fakeIDP, _ *http.Cookie, q url.Values) { q.Set("code", "zz") },
		"cancelled":          func(_ *fakeIDP, _ *http.Cookie, q url.Values) { q.Del("code"); q.Set("error", "access_denied") },
		"other challenge":    func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.challenge = "x" },
		"wrong nonce":        func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["nonce"] = "x" },
		"no nonce":           func(p *fakeIDP, _ *http.Cookie, _ url.Values) { delete(p.claims, "nonce") },
		"other audience":     func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["aud"] = "someone-else" },
		"other issuer":       func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["iss"] = "https://evil.example" },
		"expired":            func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["exp"] = time.Now().Add(-time.Hour).Unix() },
		"foreign signature":  func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.signWith = stranger },
		"email not verified": func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["email_verified"] = false },
		"verified missing":   func(p *fakeIDP, _ *http.Cookie, _ url.Values) { delete(p.claims, "email_verified") },
		"verified is junk":   func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["email_verified"] = 1 },
		"bad email":          func(p *fakeIDP, _ *http.Cookie, _ url.Values) { p.claims["email"] = "ann" },
		"no email anywhere": func(p *fakeIDP, _ *http.Cookie, _ url.Values) {
			delete(p.claims, "email")
			p.userinfo = map[string]any{"sub": "s1"}
		},
		"userinfo of someone else": func(p *fakeIDP, _ *http.Cookie, _ url.Values) {
			delete(p.claims, "email")
			p.userinfo = map[string]any{"sub": "s2", "email": "ann@x.com", "email_verified": true}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, idp := newOIDCEnv(t)
			flow, q := e.start(idp)
			back := answer(q.Get("state"))
			bend(idp, flow, back)
			res := e.callback(flow, back)
			if cookieNamed(res, "__Host-albumgate") != nil || res.StatusCode < 400 {
				t.Fatalf("status %d, cookies %v", res.StatusCode, res.Cookies())
			}
			if b := text(res); !strings.Contains(b, "Try again") {
				t.Errorf("no way back: %s", b)
			}
		})
	}
	// Someone else's finished sign-in, pushed at a visitor who never started one.
	e, idp := newOIDCEnv(t)
	_, q := e.start(idp)
	if res := e.callback(nil, answer(q.Get("state"))); res.StatusCode < 400 || cookieNamed(res, "__Host-albumgate") != nil {
		t.Fatalf("no flow cookie: %d", res.StatusCode)
	}
}

func TestOIDCAccepts(t *testing.T) {
	for name, tt := range map[string]struct {
		trust  bool
		claims map[string]any
		info   map[string]any
	}{
		"verified as text":     {false, map[string]any{"email_verified": "true"}, nil},
		"trusted provider":     {true, map[string]any{"email_verified": nil}, nil},
		"email only from info": {false, map[string]any{"email": nil, "email_verified": nil}, map[string]any{"sub": "s1", "email": "ann@x.com", "email_verified": true}},
	} {
		t.Run(name, func(t *testing.T) {
			e, idp := newOIDCEnv(t, func(c *Config) { c.OIDC.TrustEmail = tt.trust })
			idp.claims, idp.userinfo = tt.claims, tt.info
			flow, q := e.start(idp)
			res := e.callback(flow, answer(q.Get("state")))
			c := cookieNamed(res, "__Host-albumgate")
			if c == nil {
				t.Fatalf("status %d", res.StatusCode)
			}
			if email, _ := e.store.SessionEmail(c.Value); email != "ann@x.com" {
				t.Fatalf("email %q", email)
			}
		})
	}
	// Trusting the provider does not override an explicit "not verified".
	e, idp := newOIDCEnv(t, func(c *Config) { c.OIDC.TrustEmail = true })
	idp.claims = map[string]any{"email_verified": false}
	flow, q := e.start(idp)
	if res := e.callback(flow, answer(q.Get("state"))); cookieNamed(res, "__Host-albumgate") != nil {
		t.Fatal("accepted an unverified email")
	}
}

func TestOIDCProviderOutage(t *testing.T) {
	e, idp := newOIDCEnv(t)
	idp.down = true
	if res := e.do("GET", "/_gate/oidc/start", ""); res.StatusCode != 502 || !strings.Contains(text(res), "Try again") {
		t.Fatalf("status %d", res.StatusCode)
	}
	idp.down = false
	e.start(idp) // recovers without a restart
}

func TestOIDCSecretsStayPrivate(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	e, idp := newOIDCEnv(t)
	flow, q := e.start(idp)
	idp.challenge = "x"
	e.callback(flow, answer(q.Get("state")))
	if logs.Len() == 0 {
		t.Error("failure not logged")
	}
	for _, secret := range []string{idp.clientKey(), idpCode, q.Get("state"), flow.Value} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logged a secret: %s", logs.String())
		}
	}
	e.do("GET", "/api/ping", "", "Cookie", "a=1; "+flowName+"="+flow.Value)
	if got := e.museum[0].Header.Get("Cookie"); got != "a=1" {
		t.Errorf("museum saw %q", got)
	}
}

func TestSignInChoices(t *testing.T) {
	page := func(e *env) string { return text(e.do("GET", "/?t="+tokenA, "")) }
	both, _ := newOIDCEnv(t)
	if b := page(both); !strings.Contains(b, "Continue with Example ID") || !strings.Contains(b, "Email me a code") {
		t.Errorf("both: %s", b)
	}
	mail := newEnv(t)
	if b := page(mail); strings.Contains(b, "Continue with") {
		t.Error("offers a provider that is not set up")
	}
	if s := mail.do("GET", "/_gate/oidc/start", "").StatusCode; s != 404 {
		t.Errorf("start without a provider: %d", s)
	}
	only, _ := newOIDCEnv(t, func(c *Config) { c.SendCode = nil })
	if b := page(only); strings.Contains(b, "Email me a code") || !strings.Contains(b, "Continue with Example ID") {
		t.Errorf("provider only: %s", b)
	}
	if _, res := only.requestCode("ann@x.com"); res.StatusCode != 404 {
		t.Errorf("code without mail: %d", res.StatusCode)
	}
	res := only.do("GET", "/_gate/return?next=https://evil.example", "")
	if b := text(res); res.StatusCode != 200 || strings.Contains(b, "evil") || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("return page: %d %s", res.StatusCode, b)
	}
}

func TestGoogleAsksWhichAccount(t *testing.T) {
	if len(authOptions("https://accounts.google.com")) != 1 || len(authOptions("https://id.example.com")) != 0 {
		t.Fatal("only Google gets the account chooser")
	}
}
