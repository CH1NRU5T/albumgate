// Package gate is the reverse proxy in front of Ente. It decides, on every
// request, whether a visitor may use a public link.
package gate

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/store"
)

type Config struct {
	PublicURL         *url.URL // scheme and host only
	WebURL            *url.URL // Ente's albums app
	MuseumURL         *url.URL
	AllowUnregistered bool // let links albumgate does not know through
	DenyAccountAPI    bool // serve only public link routes under /api
	SessionTTL        time.Duration
	Admins            []string                       // emails that may manage links
	LogRetention      time.Duration                  // 0 keeps no access log
	TrustedProxies    []netip.Prefix                 // may set X-Forwarded-For
	SendCode          func(email, code string) error // nil: no emailed codes
	OIDC              *OIDC                          // nil: no identity provider
}

type Gate struct {
	cfg        Config
	store      *store.Store
	origin     string
	cookieName string
	flowCookie string // an OIDC sign-in in progress
	oidc       *oidcLogin
	codes      *codes
	passkeys   *passkeys
	freshFor   time.Duration // how old a sign-in may be to manage links or add a passkey
	ownPages   http.Handler
	web        http.Handler
	museum     http.Handler
}

func New(cfg Config, s *store.Store) *Gate {
	g := &Gate{cfg: cfg, store: s, origin: cfg.PublicURL.Scheme + "://" + cfg.PublicURL.Host, cookieName: "albumgate"}
	if cfg.PublicURL.Scheme == "https" {
		g.cookieName = "__Host-albumgate"
	}
	g.flowCookie = g.cookieName + "-oidc"
	if cfg.OIDC != nil {
		g.oidc = newOIDCLogin(*cfg.OIDC, g.origin)
	}
	g.freshFor = 24 * time.Hour
	var err error
	if g.passkeys, err = newPasskeys(cfg.PublicURL.Hostname(), g.origin); err != nil {
		log.Printf("passkeys are unavailable: %v", err)
	}
	g.codes = newCodes(time.Now)
	g.ownPages = g.own()
	g.web = g.proxy(cfg.WebURL, "")
	g.museum = g.proxy(cfg.MuseumURL, "/api")
	return g
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch path := r.URL.Path; {
	case path == "/api" || strings.HasPrefix(path, "/api/"):
		g.serveAPI(w, r)
	case strings.HasPrefix(path, "/_gate/"):
		g.ownPages.ServeHTTP(w, r)
	case path == "/healthz":
		if _, err := g.store.Registered(""); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	case r.Method == http.MethodGet && isAlbumPage(r.URL):
		g.serveAlbumPage(w, r)
	default:
		g.web.ServeHTTP(w, r)
	}
}

func (g *Gate) serveAPI(w http.ResponseWriter, r *http.Request) {
	// The prefix may itself be percent-encoded, so cut it by segment.
	_, rest, found := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	if found {
		rest = "/" + rest
	}
	path, c := classify(r.Method, rest)
	if c == classRefuse || c == classAccount && g.cfg.DenyAccountAPI {
		apiError(w, http.StatusNotFound)
		return
	}
	token, err := linkToken(r)
	if err != nil {
		apiError(w, http.StatusForbidden)
		return
	}
	// A link token on any other route (joining an album, or a public route a
	// newer Ente added) needs the same approval.
	if c == classLink || token != "" {
		if !g.sameOrigin(r) {
			apiError(w, http.StatusForbidden)
			return
		}
		ok, email, err := g.mayOpen(r, token)
		if err != nil {
			log.Printf("access check failed: %v", err)
			apiError(w, http.StatusServiceUnavailable)
			return
		}
		if !ok {
			apiError(w, http.StatusForbidden)
			return
		}
		// The album page asks for this once each time it is opened.
		if email != "" && strings.HasSuffix(path, "/info") {
			g.record(r, token, email, actionOpen)
		}
	}
	out := r.Clone(r.Context())
	out.URL.Path, out.URL.RawPath = path, ""
	g.museum.ServeHTTP(w, out)
}

// mayOpen is the link policy. It also returns who is asking, or "".
func (g *Gate) mayOpen(r *http.Request, token string) (ok bool, email string, err error) {
	if token == "" {
		return false, "", nil
	}
	if g.cfg.AllowUnregistered {
		if known, err := g.store.Registered(token); err != nil || !known {
			return err == nil, "", err
		}
	}
	email, err = g.visitor(r)
	if err != nil || email == "" {
		return false, "", err
	}
	ok, err = g.store.Allowed(token, email)
	return ok, email, err
}

// visitor returns the signed-in email, or "".
func (g *Gate) visitor(r *http.Request) (string, error) {
	c, err := r.Cookie(g.cookieName)
	if err != nil {
		return "", nil
	}
	return g.store.SessionEmail(c.Value)
}

// recentEmail is visitor for someone who signed in lately.
func (g *Gate) recentEmail(r *http.Request) (string, error) {
	c, err := r.Cookie(g.cookieName)
	if err != nil {
		return "", nil
	}
	return g.store.RecentSession(c.Value, g.freshFor)
}

// sameOrigin refuses pages on other sites and on other ports of our host,
// because museum itself allows every origin with credentials.
func (g *Gate) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" && o != g.origin {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site != "cross-site" && site != "same-site"
}

func apiError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write([]byte(`{"error":"` + strings.ToLower(http.StatusText(status)) + `"}`))
}

func (g *Gate) proxy(target *url.URL, prefix string) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true // pass encodings through untouched
	transport.MaxIdleConnsPerHost = 32
	return &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			h := p.Out.Header
			for _, name := range []string{"X-Real-Ip", "Cf-Connecting-Ip", "True-Client-Ip", "X-Forwarded-Prefix",
				// Ente uses no other protocols, and an upgraded connection would no longer be checked.
				"Connection", "Upgrade"} {
				h.Del(name)
			}
			h.Set("X-Forwarded-For", clientIP(p.In, g.cfg.TrustedProxies).String())
			h.Set("X-Forwarded-Host", g.cfg.PublicURL.Host)
			h.Set("X-Forwarded-Proto", g.cfg.PublicURL.Scheme)
			if prefix != "" {
				h.Set("X-Forwarded-Prefix", prefix)
				// Museum must see exactly the token that was checked.
				if token, _ := linkToken(p.In); token != "" {
					h.Set(tokenHeader, token)
				}
			}
			dropCookies(h, g.cookieName, g.flowCookie)
		},
		ModifyResponse: func(res *http.Response) error {
			// Ente's page must not reopen from the browser cache once access ends.
			// Museum shares our origin; a page it serves must not run as ours.
			if prefix != "" {
				res.Header.Add("Content-Security-Policy", "sandbox allow-forms")
				res.Header.Set("X-Content-Type-Options", "nosniff")
			}
			if prefix == "" && isAlbumPage(res.Request.URL) {
				res.Header.Set("Cache-Control", "no-store")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				log.Printf("upstream %s: %v", target.Host, err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

func dropCookies(h http.Header, names ...string) {
	var keep []string
	for _, line := range h.Values("Cookie") {
		for part := range strings.SplitSeq(line, ";") {
			part = strings.TrimSpace(part)
			if n, _, _ := strings.Cut(part, "="); part != "" && !slices.Contains(names, strings.TrimSpace(n)) {
				keep = append(keep, part)
			}
		}
	}
	h.Del("Cookie")
	if len(keep) > 0 {
		h.Set("Cookie", strings.Join(keep, "; "))
	}
}

// clientIP walks X-Forwarded-For from the right, past trusted proxies.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	ip := peer.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && isTrusted(ip, trusted); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = next.Unmap()
	}
	return ip
}

func isTrusted(ip netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
