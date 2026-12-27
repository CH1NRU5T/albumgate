package gate

import (
	"bytes"
	"errors"
	"html/template"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/store"
)

const logPageSize = 500

var adminPage = template.Must(template.New("admin.html").Funcs(template.FuncMap{
	"lastDay": LastDay,
	"expired": func(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) },
	"action": func(a string) string {
		return map[string]string{actionOpen: "Opened", actionRefused: "Refused", actionSignIn: "Signed in"}[a]
	},
}).ParseFS(static, "static/admin.html"))

type adminData struct {
	Email   string
	Problem string
	ShowLog bool
	Links   []store.Link
	Log     []store.LogEntry
	LogDays int
}

func (g *Gate) isAdmin(email string) bool { return email != "" && slices.Contains(g.cfg.Admins, email) }

// admin lets only administrators with a recent sign-in through.
func (g *Gate) admin(next func(w http.ResponseWriter, r *http.Request, email string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, err := g.visitor(r)
		var recent string
		if err == nil {
			recent, err = g.recentEmail(r)
		}
		switch {
		case err != nil:
			serverError(w, err)
		case email != "" && !g.isAdmin(email):
			g.render(w, http.StatusForbidden, pageData{Email: email, NotAdmin: true})
		case recent == "":
			g.render(w, http.StatusUnauthorized, pageData{})
		default:
			next(w, r, recent)
		}
	}
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("request failed: %v", err)
	http.Error(w, "Something went wrong. Try again later.", http.StatusServiceUnavailable)
}

func (g *Gate) showAdmin(w http.ResponseWriter, status int, data adminData) {
	var err error
	if data.ShowLog {
		data.LogDays = int(g.cfg.LogRetention.Hours() / 24)
		data.Log, err = g.store.LogEntries(logPageSize)
	} else {
		data.Links, err = g.store.Links()
	}
	var out bytes.Buffer
	if err == nil {
		err = adminPage.Execute(&out, data)
	}
	if err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(out.Bytes())
}

// adminAction runs a change from a form and shows the page again.
func (g *Gate) adminAction(change func(r *http.Request) error) http.HandlerFunc {
	return g.admin(func(w http.ResponseWriter, r *http.Request, email string) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		err := r.ParseForm()
		if err == nil {
			err = change(r)
		}
		if err != nil {
			g.showAdmin(w, http.StatusBadRequest, adminData{Email: email, Problem: sentence(err)})
			return
		}
		http.Redirect(w, r, "/_gate/admin", http.StatusSeeOther)
	})
}

func sentence(err error) string {
	s := err.Error()
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// linkAction is an adminAction on the link in the path.
func (g *Gate) linkAction(change func(id int64, r *http.Request) error) http.HandlerFunc {
	return g.adminAction(func(r *http.Request) error {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			return store.ErrNotFound
		}
		return change(id, r)
	})
}

func (g *Gate) adminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /_gate/admin", g.admin(func(w http.ResponseWriter, r *http.Request, email string) {
		g.showAdmin(w, http.StatusOK, adminData{Email: email})
	}))
	mux.HandleFunc("GET /_gate/admin/log", g.admin(func(w http.ResponseWriter, r *http.Request, email string) {
		g.showAdmin(w, http.StatusOK, adminData{Email: email, ShowLog: true})
	}))
	mux.HandleFunc("POST /_gate/admin/links", g.adminAction(func(r *http.Request) error {
		token, err := ShareToken(r.PostFormValue("url"))
		if err != nil {
			return err
		}
		expires, err := ParseExpiry(r.PostFormValue("expires"))
		if err != nil {
			return err
		}
		label := strings.TrimSpace(r.PostFormValue("label"))
		if label == "" {
			label = "Untitled"
		}
		allow := strings.FieldsFunc(r.PostFormValue("allow"), func(c rune) bool { return strings.ContainsRune(", ;\r\n\t", c) })
		_, err = g.store.AddLink(token, label, expires, allow)
		return err
	}))
	mux.HandleFunc("POST /_gate/admin/links/{id}/allow", g.linkAction(func(id int64, r *http.Request) error {
		return g.store.Allow(id, r.PostFormValue("rule"))
	}))
	mux.HandleFunc("POST /_gate/admin/links/{id}/deny", g.linkAction(func(id int64, r *http.Request) error {
		return g.store.Deny(id, r.PostFormValue("rule"))
	}))
	mux.HandleFunc("POST /_gate/admin/links/{id}/state", g.linkAction(func(id int64, r *http.Request) error {
		on := r.PostFormValue("enabled")
		if on != "yes" && on != "no" {
			return errors.New("the link must be turned on or off")
		}
		return g.store.SetEnabled(id, on == "yes")
	}))
	mux.HandleFunc("POST /_gate/admin/links/{id}/expires", g.linkAction(func(id int64, r *http.Request) error {
		expires, err := ParseExpiry(r.PostFormValue("expires"))
		if err != nil {
			return err
		}
		return g.store.SetExpiry(id, expires)
	}))
}
