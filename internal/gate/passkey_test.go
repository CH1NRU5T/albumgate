package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vwa "github.com/descope/virtualwebauthn"
)

// device is a phone or laptop holding passkeys.
type device struct {
	rp   vwa.RelyingParty
	auth vwa.Authenticator
	key  vwa.Credential
}

func newDevice(origin string) *device {
	return &device{vwa.RelyingParty{Name: "x", ID: "photos.example.com", Origin: origin}, vwa.NewAuthenticator(), vwa.NewCredential(vwa.KeyTypeEC2)}
}

func (e *env) begin(path, session string) (id, options string, status int) {
	e.t.Helper()
	res := e.post(path, nil, session)
	var out struct {
		ID      string
		Options json.RawMessage
	}
	json.NewDecoder(res.Body).Decode(&out)
	return out.ID, string(out.Options), res.StatusCode
}

func (e *env) finish(path, id, body, session string) *http.Response {
	r := httptest.NewRequest("POST", path+"?id="+id, strings.NewReader(body))
	r.Header.Set("Origin", public)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if session != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-albumgate", Value: session})
	}
	w := httptest.NewRecorder()
	e.gate.ServeHTTP(w, r)
	return w.Result()
}

const register, registerEnd, login, loginEnd = "/_gate/passkey/register", "/_gate/passkey/register/finish", "/_gate/passkey/login", "/_gate/passkey/login/finish"

func (e *env) create(d *device, options string) string {
	e.t.Helper()
	opts, err := vwa.ParseAttestationOptions(options)
	if err != nil {
		e.t.Fatal(err)
	}
	d.auth.Options.UserHandle = []byte(opts.UserID)
	d.auth.AddCredential(d.key)
	return vwa.CreateAttestationResponse(d.rp, d.auth, d.key, *opts)
}

func (e *env) sign(d *device, options string) string {
	e.t.Helper()
	opts, err := vwa.ParseAssertionOptions(options)
	if err != nil {
		e.t.Fatal(err)
	}
	return vwa.CreateAssertionResponse(d.rp, d.auth, d.key, *opts)
}

// saved returns a device on which ann has saved a passkey.
func (e *env) saved() *device {
	e.t.Helper()
	d := newDevice(public)
	id, options, status := e.begin(register, e.ann)
	if status != 200 {
		e.t.Fatalf("register: %d", status)
	}
	if res := e.finish(registerEnd, id, e.create(d, options), e.ann); res.StatusCode != 204 {
		e.t.Fatalf("register finish: %d", res.StatusCode)
	}
	return d
}

func TestPasskeySignIn(t *testing.T) {
	e := newEnv(t)
	d := e.saved()
	for range 2 {
		id, options, _ := e.begin(login, "")
		if strings.Contains(options, "ann") || strings.Contains(options, "allowCredentials") {
			t.Fatalf("sign-in options say who has passkeys: %s", options)
		}
		res := e.finish(loginEnd, id, e.sign(d, options), "")
		c := cookieNamed(res, "__Host-albumgate")
		if res.StatusCode != 204 || c == nil {
			t.Fatalf("login: %d", res.StatusCode)
		}
		if s := e.do("GET", info, c.Value, tokenHeader, tokenA).StatusCode; s != 200 {
			t.Fatalf("signed in but %d", s)
		}
	}
	// A passkey is only a way to sign in; the album's list still decides.
	e.store.Deny(e.linkA, "ann@x.com")
	id, options, _ := e.begin(login, "")
	c := cookieNamed(e.finish(loginEnd, id, e.sign(d, options), ""), "__Host-albumgate")
	if s := e.do("GET", info, c.Value, tokenHeader, tokenA).StatusCode; s != 403 {
		t.Fatalf("removed visitor got in with a passkey: %d", s)
	}
}

func TestPasskeyLoginRejects(t *testing.T) {
	e := newEnv(t)
	d := e.saved()
	try := func(name string, d *device, change func(id, body *string)) {
		t.Helper()
		id, options, _ := e.begin(login, "")
		body := e.sign(d, options)
		change(&id, &body)
		if res := e.finish(loginEnd, id, body, ""); res.StatusCode != 401 || len(res.Cookies()) != 0 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	none := func(_, _ *string) {}
	unknown := newDevice(public)
	unknown.auth.Options.UserHandle = d.auth.Options.UserHandle
	unknown.auth.AddCredential(unknown.key)
	try("unknown passkey", unknown, none)

	phished := *d
	phished.rp.Origin = "https://photos-example.com"
	try("signed on another site", &phished, none)
	other := *d
	other.rp.ID = "evil.example"
	try("another site's passkey", &other, none)
	lost := *d
	lost.auth.Options.UserNotVerified = true
	try("no fingerprint or PIN", &lost, none)
	stranger := *d
	stranger.auth.Options.UserHandle = []byte("someone")
	try("unknown account", &stranger, none)

	try("made-up request", d, func(id, _ *string) { *id = "x" })
	try("junk", d, func(_, body *string) { *body = "{}" })
	id, options, _ := e.begin(login, "")
	body := e.sign(d, options)
	if e.finish(loginEnd, id, body, "").StatusCode != 204 {
		t.Fatal("control failed")
	}
	if s := e.finish(loginEnd, id, body, "").StatusCode; s != 401 {
		t.Errorf("replay: %d", s)
	}
	old, options, _ := e.begin(login, "")
	e.gate.passkeys.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if s := e.finish(loginEnd, old, e.sign(d, options), "").StatusCode; s != 401 {
		t.Errorf("late answer: %d", s)
	}
}

func TestPasskeyRegisterRejects(t *testing.T) {
	e := newEnv(t)
	if _, _, s := e.begin(register, ""); s != 401 {
		t.Errorf("signed out: %d", s)
	}
	id, options, _ := e.begin(register, e.ann)
	body := e.create(newDevice(public), options)
	if s := e.finish(registerEnd, id, body, e.bob).StatusCode; s == 204 {
		t.Error("bob finished ann's passkey")
	}
	id, options, _ = e.begin(register, e.ann)
	if s := e.finish(registerEnd, id, e.create(newDevice("https://evil.example"), options), e.ann).StatusCode; s == 204 {
		t.Error("made on another site")
	}
	id, _, _ = e.begin(login, "")
	if s := e.finish(registerEnd, id, body, e.ann).StatusCode; s == 204 {
		t.Error("sign-in request used to add a passkey")
	}
	if _, keys, _ := e.store.Passkeys("ann@x.com"); len(keys) != 0 {
		t.Fatalf("%d passkeys saved", len(keys))
	}
	// A stolen old session must not turn into a permanent way in.
	e.gate.freshFor = -time.Second
	if _, _, s := e.begin(register, e.ann); s != 401 {
		t.Errorf("old session: %d", s)
	}
}

func TestPasskeyRemoval(t *testing.T) {
	e := newEnv(t)
	d := e.saved()
	if b := text(e.do("GET", "/_gate/", e.ann)); !strings.Contains(b, "Remove my passkeys") {
		t.Error("account page does not offer removal")
	}
	if s := e.post("/_gate/passkey/remove", nil, "").StatusCode; s != 401 {
		t.Errorf("signed out: %d", s)
	}
	if s := e.post("/_gate/passkey/remove", nil, e.ann).StatusCode; s != 204 {
		t.Fatalf("remove: %d", s)
	}
	id, options, _ := e.begin(login, "")
	if s := e.finish(loginEnd, id, e.sign(d, options), "").StatusCode; s != 401 {
		t.Errorf("removed passkey still works: %d", s)
	}
}

func TestPasskeyRequestsAreLimited(t *testing.T) {
	e := newEnv(t)
	status := 0
	for range 40 {
		_, _, status = e.begin(login, "")
	}
	if status != 429 || len(e.gate.passkeys.pending) > 30 {
		t.Fatalf("status %d, %d pending", status, len(e.gate.passkeys.pending))
	}
}

// Two devices added at the same moment get different handles; both must work.
func TestPasskeysSavedTogether(t *testing.T) {
	e := newEnv(t)
	a, b := newDevice(public), newDevice(public)
	idA, optsA, _ := e.begin(register, e.ann)
	idB, optsB, _ := e.begin(register, e.ann)
	bodyA, bodyB := e.create(a, optsA), e.create(b, optsB)
	if e.finish(registerEnd, idA, bodyA, e.ann).StatusCode != 204 || e.finish(registerEnd, idB, bodyB, e.ann).StatusCode != 204 {
		t.Fatal("not saved")
	}
	for name, d := range map[string]*device{"first": a, "second": b} {
		id, options, _ := e.begin(login, "")
		if s := e.finish(loginEnd, id, e.sign(d, options), "").StatusCode; s != 204 {
			t.Errorf("%s device: %d", name, s)
		}
	}
}
