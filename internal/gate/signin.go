package gate

import (
	"embed"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/CH1NRU5T/albumgate/internal/store"
)

//go:embed static
var static embed.FS

var page = template.Must(template.ParseFS(static, "static/page.html"))

type pageData struct {
	Email    string // signed-in visitor
	Refused  bool
	Problem  string // why signing in failed
	Return   bool   // send the browser back to the album it came from
	Mail     bool   // offer an emailed code
	Provider string // offer this identity provider
}

// albumPath matches the "/TOKEN" form of a link, but not files like robots.txt.
var albumPath = regexp.MustCompile(`^/[A-Za-z0-9_-]+/?$`)

func isAlbumPage(u *url.URL) bool {
	return u.Query().Get("t") != "" || albumPath.MatchString(u.Path)
}

func albumToken(u *url.URL) string {
	if t := u.Query().Get("t"); t != "" {
		return t
	}
	return strings.Trim(u.Path, "/")
}

// serveAlbumPage shows Ente's page, or ours in its place at the same address so
// that the browser keeps the #key. The page holds no album data; the API is
// what is protected.
func (g *Gate) serveAlbumPage(w http.ResponseWriter, r *http.Request) {
	ok, err := g.mayOpen(r, albumToken(r.URL))
	var email string
	if err == nil && !ok {
		email, err = g.visitor(r)
	}
	switch {
	case err != nil:
		log.Printf("access check failed: %v", err)
		http.Error(w, "Something went wrong. Try again later.", http.StatusServiceUnavailable)
	case ok:
		g.web.ServeHTTP(w, r)
	case email == "":
		g.render(w, http.StatusUnauthorized, pageData{})
	default:
		g.render(w, http.StatusForbidden, pageData{Email: email, Refused: true})
	}
}

func (g *Gate) render(w http.ResponseWriter, status int, data pageData) {
	data.Mail = g.cfg.SendCode != nil
	if g.oidc != nil {
		data.Provider = g.oidc.Name
	}
	ownHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}

func ownHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
}

// own builds the handler for albumgate's pages under /_gate/.
func (g *Gate) own() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_gate/{$}", func(w http.ResponseWriter, r *http.Request) {
		email, err := g.visitor(r)
		if err != nil {
			http.Error(w, "Something went wrong. Try again later.", http.StatusServiceUnavailable)
			return
		}
		g.render(w, http.StatusOK, pageData{Email: email})
	})
	for _, name := range []string{"gate.js", "gate.css"} {
		mux.HandleFunc("GET /_gate/"+name, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFileFS(w, r, static, "static/"+name)
		})
	}
	if g.cfg.SendCode != nil {
		mux.HandleFunc("POST /_gate/code", g.requestCode)
		mux.HandleFunc("POST /_gate/verify", g.verifyCode)
	}
	if g.oidc != nil {
		mux.HandleFunc("GET /_gate/oidc/start", g.oidcStart)
		mux.HandleFunc("GET /_gate/oidc/callback", g.oidcCallback)
	}
	mux.HandleFunc("GET /_gate/return", func(w http.ResponseWriter, r *http.Request) {
		g.render(w, http.StatusOK, pageData{Return: true})
	})
	mux.HandleFunc("POST /_gate/signout", g.signOut)

	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(g.origin); err != nil {
		panic(err) // the public URL is validated at startup
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ownHeaders(w.Header())
		csrf.Handler(mux).ServeHTTP(w, r)
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(v); err != nil {
		apiError(w, http.StatusBadRequest)
		return false
	}
	return true
}

func (g *Gate) requestCode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email string }
	if !readJSON(w, r, &in) {
		return
	}
	email, err := store.NormalizeEmail(in.Email)
	if err != nil {
		apiError(w, http.StatusBadRequest)
		return
	}
	known, err := g.store.KnownEmail(email)
	if err != nil {
		log.Printf("sign-in failed: %v", err)
		apiError(w, http.StatusServiceUnavailable)
		return
	}
	id, code, ok := g.codes.request(email, clientIP(r, g.cfg.TrustedProxies), known)
	if !ok {
		apiError(w, http.StatusTooManyRequests)
		return
	}
	if code != "" {
		// In the background, so that timing does not reveal who is known.
		go func() {
			if err := g.cfg.SendCode(email, code); err != nil {
				log.Printf("could not send a sign-in code: %v", err)
			}
		}()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func (g *Gate) verifyCode(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	email := g.codes.verify(in.ID, strings.TrimSpace(in.Code))
	if email == "" {
		apiError(w, http.StatusUnauthorized)
		return
	}
	if g.startSession(w, email) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// startSession signs the visitor in, or answers with an error.
func (g *Gate) startSession(w http.ResponseWriter, email string) bool {
	id, err := g.store.CreateSession(email, g.cfg.SessionTTL)
	if err != nil {
		log.Printf("sign-in failed: %v", err)
		apiError(w, http.StatusServiceUnavailable)
		return false
	}
	g.setCookie(w, g.cookieName, id, int(g.cfg.SessionTTL.Seconds()))
	return true
}

func (g *Gate) signOut(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(g.cookieName); err == nil {
		if err := g.store.DeleteSession(c.Value); err != nil {
			log.Printf("sign-out failed: %v", err)
			apiError(w, http.StatusServiceUnavailable)
			return
		}
	}
	g.setCookie(w, g.cookieName, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gate) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: g.cfg.PublicURL.Scheme == "https",
	})
}
