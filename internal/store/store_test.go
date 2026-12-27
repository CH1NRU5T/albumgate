package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func add(t *testing.T, s *Store, token string, expires time.Time, allow ...string) int64 {
	t.Helper()
	id, err := s.AddLink(token, "Trip", expires, allow)
	must(t, err)
	return id
}

func allowed(t *testing.T, s *Store, token, email string) bool {
	t.Helper()
	ok, err := s.Allowed(token, email)
	must(t, err)
	return ok
}

func TestAllowed(t *testing.T) {
	s, _ := open(t)
	add(t, s, "TOKENAAAAA", time.Time{}, "Ann@X.com", "*@family.example")
	add(t, s, "TOKENBBBBB", time.Time{}, "bob@x.com")
	add(t, s, "TOKENEXPIR", time.Now().Add(-time.Minute), "ann@x.com")
	for _, tt := range []struct {
		name, token, email string
		want               bool
	}{
		{"listed email", "TOKENAAAAA", "ann@x.com", true},
		{"domain", "TOKENAAAAA", "kid@family.example", true},
		{"subdomain is not the domain", "TOKENAAAAA", "kid@evil.family.example", false},
		{"domain suffix trick", "TOKENAAAAA", "kid@notfamily.example", false},
		{"other link's visitor", "TOKENAAAAA", "bob@x.com", false},
		{"not signed in", "TOKENAAAAA", "", false},
		{"literal wildcard", "TOKENAAAAA", "*@family.example.com", false},
		{"token is case-sensitive", "tokenaaaaa", "ann@x.com", false},
		{"unknown link", "NOPE", "ann@x.com", false},
		{"expired", "TOKENEXPIR", "ann@x.com", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := allowed(t, s, tt.token, tt.email); got != tt.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestChangesApplyImmediately(t *testing.T) {
	s, _ := open(t)
	id := add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com")
	must(t, s.Deny(id, "ANN@x.com"))
	if allowed(t, s, "TOKENAAAAA", "ann@x.com") {
		t.Fatal("still allowed after removal")
	}
	must(t, s.Allow(id, "ann@x.com"))
	must(t, s.SetEnabled(id, false))
	if allowed(t, s, "TOKENAAAAA", "ann@x.com") {
		t.Fatal("still allowed while disabled")
	}
	must(t, s.SetEnabled(id, true))
	if !allowed(t, s, "TOKENAAAAA", "ann@x.com") {
		t.Fatal("not allowed after enabling")
	}
}

func TestRegistered(t *testing.T) {
	s, _ := open(t)
	id := add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com")
	must(t, s.SetEnabled(id, false))
	for token, want := range map[string]bool{"TOKENAAAAA": true, "OTHER": false} {
		got, err := s.Registered(token)
		must(t, err)
		if got != want {
			t.Fatalf("%s registered = %v", token, got)
		}
	}
}

func TestErrors(t *testing.T) {
	s, _ := open(t)
	id := add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com")
	if _, err := s.AddLink("TOKENAAAAA", "again", time.Time{}, nil); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	if err := s.Allow(99, "a@x.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("allow on missing link: %v", err)
	}
	if err := s.SetEnabled(99, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("enable missing link: %v", err)
	}
	if err := s.Deny(id, "nobody@x.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deny of unlisted email: %v", err)
	}
	for _, bad := range []string{"", "ann", "*@", "*", "a b@x.com", "Ann <ann@x.com>", "ann@x.com\r\nBcc: z@z.com", "*@a@b.com"} {
		if err := s.Allow(id, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := s.AddLink("TOKENBBBBB", "x", time.Time{}, []string{"ok@x.com", "bad"}); err == nil {
		t.Fatal("accepted a bad rule")
	}
	if reg, _ := s.Registered("TOKENBBBBB"); reg {
		t.Fatal("half-created link left behind")
	}
}

func TestLinks(t *testing.T) {
	s, _ := open(t)
	add(t, s, "TOKENAAAAA", time.Time{}, "b@x.com", "*@f.example", "a@x.com")
	add(t, s, "TOKENBBBBB", time.Unix(4000000000, 0))
	links, err := s.Links()
	must(t, err)
	if len(links) != 2 || len(links[0].Allow) != 3 || links[0].Allow[0] != "*@f.example" || !links[0].Enabled ||
		!links[0].Expires.IsZero() || links[1].Expires.Unix() != 4000000000 || len(links[1].Allow) != 0 {
		t.Fatalf("%+v", links)
	}
}

func TestKnownEmail(t *testing.T) {
	s, _ := open(t)
	add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com", "*@f.example")
	off := add(t, s, "TOKENBBBBB", time.Time{}, "off@x.com")
	must(t, s.SetEnabled(off, false))
	for email, want := range map[string]bool{"ann@x.com": true, "z@f.example": true, "who@x.com": false, "off@x.com": false} {
		got, listed, err := s.KnownEmail(email)
		if listed && (!got || strings.HasSuffix(email, "@f.example")) {
			t.Errorf("%s counts as listed by address", email)
		}
		must(t, err)
		if got != want {
			t.Errorf("%s known = %v", email, got)
		}
	}
}

func TestSessions(t *testing.T) {
	s, _ := open(t)
	id, err := s.CreateSession("ann@x.com", time.Hour)
	must(t, err)
	if len(id) < 43 {
		t.Fatalf("short session id %q", id)
	}
	old, err := s.CreateSession("old@x.com", -time.Second)
	must(t, err)
	for in, want := range map[string]string{id: "ann@x.com", old: "", "": "", "guess": ""} {
		got, err := s.SessionEmail(in)
		must(t, err)
		if got != want {
			t.Errorf("session %q = %q", in, got)
		}
	}
	must(t, s.DeleteSession(id))
	if got, _ := s.SessionEmail(id); got != "" {
		t.Fatal("session survived sign-out")
	}
}

func TestNothingSecretOnDisk(t *testing.T) {
	s, dir := open(t)
	add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com")
	id, err := s.CreateSession("ann@x.com", time.Hour)
	must(t, err)
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		must(t, err)
		if bytes.Contains(b, []byte("TOKENAAAAA")) || bytes.Contains(b, []byte(id)) {
			t.Errorf("secret in clear in %s", f)
		}
		if info, _ := os.Stat(f); info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v", f, info.Mode())
		}
	}
}

// The CLI changes the database while the server has it open.
func TestTwoProcesses(t *testing.T) {
	s, dir := open(t)
	id := add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com")
	cli, err := Open(dir)
	must(t, err)
	must(t, cli.Deny(id, "ann@x.com"))
	must(t, cli.Close())
	if allowed(t, s, "TOKENAAAAA", "ann@x.com") {
		t.Fatal("server did not see the change")
	}
}
