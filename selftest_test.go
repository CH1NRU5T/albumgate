package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/CH1NRU5T/albumgate/internal/gate"
	"github.com/CH1NRU5T/albumgate/internal/store"
)

// fakeMuseum answers like Ente's server: no link has the selftest's token.
func fakeMuseum(t *testing.T, prefix string) *httptest.Server {
	srv := httptest.NewServer(http.StripPrefix(prefix, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/ping":
			w.Write([]byte(`{"message":"pong"}`))
		case r.URL.Path == "/public-collection/info" && r.Header.Get("X-Auth-Access-Token") != "":
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"invalid token"}`))
		default:
			http.Error(w, "404 page not found", 404)
		}
	})))
	t.Cleanup(srv.Close)
	return srv
}

type selftestEnv struct {
	selftester
	gate, museum *httptest.Server
}

func newSelftest(t *testing.T, allowUnregistered bool) selftestEnv {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	museum := fakeMuseum(t, "")
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("albums")) }))
	t.Cleanup(web.Close)
	var g http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	cfg := gate.Config{WebURL: parse(web.URL), MuseumURL: parse(museum.URL), AllowUnregistered: allowUnregistered}
	cfg.PublicURL = parse("http://photos.test:" + parse(srv.URL).Port())
	g = gate.New(cfg, s)
	return selftestEnv{selftester{
		cfg:   cfg,
		ports: []string{"1"},
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "photos.test" || host == "other.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, errors.New("no such host")
		},
	}, srv, museum}
}

func parse(s string) *url.URL { u, _ := url.Parse(s); return u }

func (e selftestEnv) try(probes ...string) (string, bool) {
	var out bytes.Buffer
	err := e.run(context.Background(), probes, &out)
	return out.String(), err == nil
}

func TestSelftestPasses(t *testing.T) {
	for _, allow := range []bool{false, true} {
		e := newSelftest(t, allow)
		// The gate itself, met again on another port, is not a way around it.
		e.ports = append(e.ports, e.cfg.PublicURL.Port())
		out, ok := e.try(e.gate.URL, "http://127.0.0.1:1")
		if !ok || strings.Contains(out, "FAIL") {
			t.Errorf("allow=%v:\n%s", allow, out)
		}
		if strings.Contains(out, "ALBUMGATE_UNREGISTERED_LINKS") != allow {
			t.Errorf("allow=%v, warning wrong:\n%s", allow, out)
		}
	}
}

func TestSelftestFindsMuseum(t *testing.T) {
	e := newSelftest(t, false)
	port := parse(e.museum.URL).Port()
	fails := func(name string, e selftestEnv, probes ...string) {
		t.Helper()
		if out, ok := e.try(probes...); ok || !strings.Contains(out, "FAIL") || !strings.Contains(out, "bypass") {
			t.Errorf("%s not reported:\n%s", name, out)
		}
	}
	fails("museum by address", e, e.museum.URL)
	fails("museum by address, slash", e, e.museum.URL+"/")
	fails("museum by name", e, "http://other.test:"+port)
	fails("museum under /api", e, fakeMuseum(t, "/api").URL)
	open := e
	open.ports = []string{port}
	fails("museum on a common port", open)
	fails("museum on a common port of a probed host", open, "other.test")

	secure := httptest.NewTLSServer(e.museum.Config.Handler)
	defer secure.Close()
	fails("museum with a bad certificate", e, secure.URL)

	direct := e
	direct.cfg.PublicURL = parse("http://photos.test:" + port)
	if out, ok := direct.try(); ok || !strings.Contains(out, "FAIL") {
		t.Errorf("public address is museum:\n%s", out)
	}
	beside := e // one origin: the gate at /api, museum at /
	mux := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			e.gate.Config.Handler.ServeHTTP(w, r)
			return
		}
		e.museum.Config.Handler.ServeHTTP(w, r)
	}))
	defer mux.Close()
	beside.cfg.PublicURL = parse("http://photos.test:" + parse(mux.URL).Port())
	fails("museum beside the gate", beside)
}

func TestSelftestBrokenSetups(t *testing.T) {
	for name, change := range map[string]func(*selftestEnv){
		"unknown public name": func(e *selftestEnv) { e.cfg.PublicURL = parse("http://nowhere.test") },
		"nothing listening":   func(e *selftestEnv) { e.cfg.PublicURL = parse("http://photos.test:1") },
		"not albumgate":       func(e *selftestEnv) { e.cfg.PublicURL.Host = "photos.test:" + e.cfg.WebURL.Port() },
		"museum down":         func(e *selftestEnv) { e.cfg.MuseumURL = parse("http://127.0.0.1:1") },
		"web down":            func(e *selftestEnv) { e.cfg.WebURL = parse("http://127.0.0.1:1") },
	} {
		e := newSelftest(t, false)
		change(&e)
		out, ok := e.try()
		if ok || !strings.Contains(out, "FAIL") {
			t.Errorf("%s passed:\n%s", name, out)
		}
		if name == "unknown public name" && strings.Contains(out, "no way around") {
			t.Errorf("called safe without trying anything:\n%s", out)
		}
	}
	local := newSelftest(t, false) // a trial install; public DNS has no such name
	local.cfg.PublicURL = parse("http://localhost:" + local.cfg.PublicURL.Port())
	if out, ok := local.try(); !ok {
		t.Errorf("localhost:\n%s", out)
	}
	e := newSelftest(t, false)
	for _, probe := range []string{"nowhere.test", "ftp://x", "http://", ""} {
		if out, ok := e.try(probe); ok {
			t.Errorf("probe %q passed without being checked:\n%s", probe, out)
		}
	}
	// One of two addresses cannot be reached: say so, instead of calling it safe.
	e.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::ffff:0:1")}, nil
	}
	if out, _ := e.try(); !strings.Contains(out, "not checked") {
		t.Errorf("unreachable address not mentioned:\n%s", out)
	}
}
