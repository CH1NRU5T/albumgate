package gate

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/CH1NRU5T/albumgate/internal/store"
)

// OIDC is the identity provider visitors may sign in with.
type OIDC struct {
	Name         string // shown on the button
	Issuer       string
	ClientID     string
	ClientSecret string
	TrustEmail   bool // accept emails the provider does not say are verified
}

const flowTTL = 10 * time.Minute

type oidcLogin struct {
	OIDC
	redirectURL string
	client      *http.Client

	mu       sync.Mutex
	provider *oidc.Provider

	limitMu sync.Mutex
	byIP    *limiter
}

func newOIDCLogin(cfg OIDC, origin string) *oidcLogin {
	return &oidcLogin{OIDC: cfg, redirectURL: origin + "/_gate/oidc/callback", client: &http.Client{Timeout: 15 * time.Second}, byIP: newLimiter(60, 10*time.Minute)}
}

// discover reads the provider's settings on first use, so that albumgate can
// start while the provider is down.
func (o *oidcLogin) discover() (*oidc.Provider, *oauth2.Config, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider == nil {
		// Not the request's context: the provider keeps it to refresh keys.
		p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), o.client), o.Issuer)
		if err != nil {
			return nil, nil, err
		}
		o.provider = p
	}
	return o.provider, &oauth2.Config{
		ClientID: o.ClientID, ClientSecret: o.ClientSecret, RedirectURL: o.redirectURL,
		Endpoint: o.provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email"},
	}, nil
}

// authOptions lets a visitor who was refused pick another Google account.
// Other providers may reject the option.
func authOptions(issuer string) []oauth2.AuthCodeOption {
	if issuer == "https://accounts.google.com" {
		return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "select_account")}
	}
	return nil
}

type emailClaims struct {
	Email    string `json:"email"`
	Verified any    `json:"email_verified"` // some providers send "true" as text
}

// email finishes a sign-in and returns the visitor's address.
func (o *oidcLogin) email(ctx context.Context, code, nonce, verifier string) (string, error) {
	provider, conf, err := o.discover()
	if err != nil {
		return "", err
	}
	ctx = oidc.ClientContext(ctx, o.client)
	token, err := conf.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return "", err
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := provider.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 {
		return "", errors.New("nonce does not match")
	}
	var claims emailClaims
	if err := id.Claims(&claims); err != nil {
		return "", err
	}
	if claims.Email == "" {
		// Some providers give the address only here.
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return "", err
		}
		if info.Subject != id.Subject {
			return "", errors.New("user info is for another account")
		}
		if err := info.Claims(&claims); err != nil {
			return "", err
		}
	}
	if claims.Verified != true && claims.Verified != "true" && !(claims.Verified == nil && o.TrustEmail) {
		return "", errors.New("the provider does not say the email address is verified")
	}
	return store.NormalizeEmail(claims.Email)
}

// tooMany limits how often one address can make us call the provider, which
// might otherwise block us.
func (g *Gate) tooMany(w http.ResponseWriter, r *http.Request) bool {
	g.oidc.limitMu.Lock()
	ok := g.oidc.byIP.take(ipKey(clientIP(r, g.cfg.TrustedProxies)), time.Now())
	g.oidc.limitMu.Unlock()
	if !ok {
		g.render(w, http.StatusTooManyRequests, pageData{Problem: "Too many attempts. Try again later."})
	}
	return !ok
}

func (g *Gate) oidcStart(w http.ResponseWriter, r *http.Request) {
	if g.tooMany(w, r) {
		return
	}
	_, conf, err := g.oidc.discover()
	if err != nil {
		log.Printf("identity provider: %v", err)
		g.render(w, http.StatusBadGateway, pageData{Problem: "Could not reach " + g.oidc.Name + "."})
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	g.setCookie(w, g.flowCookie, state+"."+nonce+"."+verifier, int(flowTTL.Seconds()))
	options := append(authOptions(g.oidc.Issuer), oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, conf.AuthCodeURL(state, options...), http.StatusSeeOther)
}

func (g *Gate) oidcCallback(w http.ResponseWriter, r *http.Request) {
	g.setCookie(w, g.flowCookie, "", -1)
	if g.tooMany(w, r) {
		return
	}
	fail := func(status int, err error) {
		log.Printf("sign-in with %s failed: %v", g.oidc.Name, err)
		g.render(w, status, pageData{Problem: "Signing in with " + g.oidc.Name + " did not work."})
	}
	var flow []string
	if c, err := r.Cookie(g.flowCookie); err == nil {
		flow = strings.Split(c.Value, ".")
	}
	if len(flow) != 3 || flow[0] == "" || flow[1] == "" || flow[2] == "" ||
		subtle.ConstantTimeCompare([]byte(flow[0]), []byte(r.FormValue("state"))) != 1 {
		fail(http.StatusBadRequest, errors.New("it was not started in this browser, or took too long"))
		return
	}
	code := r.FormValue("code")
	if code == "" {
		fail(http.StatusBadRequest, errors.New("cancelled or refused by the provider"))
		return
	}
	email, err := g.oidc.email(r.Context(), code, flow[1], flow[2])
	if err != nil {
		fail(http.StatusForbidden, err)
		return
	}
	if !g.startSession(w, r, email) {
		return
	}
	http.Redirect(w, r, "/_gate/return", http.StatusSeeOther)
}
