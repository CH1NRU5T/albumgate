package gate

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	passkeyTTL  = 5 * time.Minute
	maxPasskeys = 20 // per email
)

// passkeys let a visitor who proved their email once sign in again without a
// code. A passkey says "same person as before"; the allow lists still decide.
type passkeys struct {
	web *webauthn.WebAuthn

	mu      sync.Mutex
	now     func() time.Time
	pending map[string]pendingPasskey
	byIP    *limiter
}

type pendingPasskey struct {
	email   string // who is adding a passkey, "" for a sign-in
	data    webauthn.SessionData
	expires time.Time
}

func newPasskeys(host, origin string) (*passkeys, error) {
	web, err := webauthn.New(&webauthn.Config{RPID: host, RPDisplayName: host, RPOrigins: []string{origin}})
	if err != nil {
		return nil, err
	}
	return &passkeys{web: web, now: time.Now, pending: map[string]pendingPasskey{}, byIP: newLimiter(30, 10*time.Minute)}, nil
}

func (p *passkeys) allow(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.byIP.take(ip, p.now())
}

func (p *passkeys) put(email string, data *webauthn.SessionData) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for id, old := range p.pending {
		if !now.Before(old.expires) {
			delete(p.pending, id)
		}
	}
	id := rand.Text()
	evict(p.pending)
	p.pending[id] = pendingPasskey{email, *data, now.Add(passkeyTTL)}
	return id
}

// take returns a request once.
func (p *passkeys) take(id, email string) (webauthn.SessionData, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.pending[id]
	delete(p.pending, id)
	if !ok || !p.now().Before(req.expires) || req.email != email {
		return webauthn.SessionData{}, errors.New("unknown or expired passkey request")
	}
	return req.data, nil
}

type passkeyUser struct {
	email  string
	handle []byte
	keys   []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.email }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.email }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func (g *Gate) passkeyUser(email string) (*passkeyUser, error) {
	handle, stored, err := g.store.Passkeys(email)
	if err != nil {
		return nil, err
	}
	u := &passkeyUser{email: email, handle: handle}
	for _, data := range stored {
		var key webauthn.Credential
		if err := json.Unmarshal(data, &key); err != nil {
			return nil, err
		}
		u.keys = append(u.keys, key)
	}
	return u, nil
}

func sendOptions(w http.ResponseWriter, id string, options any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": id, "options": options})
}

// passkeyFailed logs the reason and tells the visitor only that it failed.
func passkeyFailed(w http.ResponseWriter, status int, err error) {
	log.Printf("passkey: %v", err)
	apiError(w, status)
}

// recentVisitor returns the email of someone who signed in lately, or answers
// with an error. An old session, if stolen, must not become a lasting way in.
func (g *Gate) recentVisitor(w http.ResponseWriter, r *http.Request) (string, bool) {
	email, err := g.recentEmail(r)
	switch {
	case err != nil:
		passkeyFailed(w, http.StatusServiceUnavailable, err)
	case email == "":
		apiError(w, http.StatusUnauthorized)
	default:
		return email, true
	}
	return "", false
}

func (g *Gate) registerPasskey(w http.ResponseWriter, r *http.Request) {
	email, ok := g.recentVisitor(w, r)
	if !ok {
		return
	}
	if !g.passkeys.allow(ipKey(clientIP(r, g.cfg.TrustedProxies))) {
		apiError(w, http.StatusTooManyRequests)
		return
	}
	user, err := g.passkeyUser(email)
	if err != nil {
		passkeyFailed(w, http.StatusServiceUnavailable, err)
		return
	}
	if len(user.keys) >= maxPasskeys {
		apiError(w, http.StatusConflict)
		return
	}
	options, data, err := g.passkeys.web.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(webauthn.Credentials(user.keys).CredentialDescriptors()))
	if err != nil {
		passkeyFailed(w, http.StatusInternalServerError, err)
		return
	}
	sendOptions(w, g.passkeys.put(email, data), options)
}

func (g *Gate) finishRegisterPasskey(w http.ResponseWriter, r *http.Request) {
	email, ok := g.recentVisitor(w, r)
	if !ok {
		return
	}
	data, err := g.passkeys.take(r.URL.Query().Get("id"), email)
	if err != nil {
		passkeyFailed(w, http.StatusBadRequest, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	// The user must carry the handle this request was made with.
	key, err := g.passkeys.web.FinishRegistration(&passkeyUser{email: email, handle: data.UserID}, data, r)
	if err != nil {
		passkeyFailed(w, http.StatusBadRequest, err)
		return
	}
	stored, err := json.Marshal(key)
	if err == nil {
		err = g.store.AddPasskey(email, data.UserID, key.ID, stored)
	}
	if err != nil {
		passkeyFailed(w, http.StatusServiceUnavailable, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gate) passkeySignIn(w http.ResponseWriter, r *http.Request) {
	if !g.passkeys.allow(ipKey(clientIP(r, g.cfg.TrustedProxies))) {
		apiError(w, http.StatusTooManyRequests)
		return
	}
	options, data, err := g.passkeys.web.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		passkeyFailed(w, http.StatusInternalServerError, err)
		return
	}
	sendOptions(w, g.passkeys.put("", data), options)
}

func (g *Gate) finishPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	data, err := g.passkeys.take(r.URL.Query().Get("id"), "")
	if err != nil {
		passkeyFailed(w, http.StatusUnauthorized, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var user *passkeyUser
	key, err := g.passkeys.web.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		email, err := g.store.PasskeyOwner(handle)
		if err != nil {
			return nil, err
		}
		if email == "" {
			return nil, errors.New("not registered here")
		}
		if user, err = g.passkeyUser(email); err != nil {
			return nil, err
		}
		user.handle = handle // an email can have several
		return user, nil
	}, data, r)
	if err == nil && key.Authenticator.CloneWarning {
		err = errors.New("the passkey seems to have been copied")
	}
	if err != nil {
		passkeyFailed(w, http.StatusUnauthorized, err)
		return
	}
	stored, err := json.Marshal(key)
	if err == nil {
		err = g.store.UpdatePasskey(key.ID, stored)
	}
	if err != nil {
		passkeyFailed(w, http.StatusServiceUnavailable, err)
		return
	}
	if g.startSession(w, r, user.email) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (g *Gate) removePasskeys(w http.ResponseWriter, r *http.Request) {
	email, err := g.visitor(r)
	if err == nil && email == "" {
		apiError(w, http.StatusUnauthorized)
		return
	}
	if err == nil {
		err = g.store.DeletePasskeys(email)
	}
	if err != nil {
		passkeyFailed(w, http.StatusServiceUnavailable, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
