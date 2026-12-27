package main

import (
	"bytes"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/store"
)

type cli struct {
	t   *testing.T
	dir string
}

func (c cli) run(stdin string, args ...string) (string, error) {
	var out bytes.Buffer
	err := run(args, strings.NewReader(stdin), &out, func(k string) string {
		if k == "ALBUMGATE_DATA_DIR" {
			return c.dir
		}
		return ""
	})
	return out.String(), err
}

func (c cli) ok(stdin string, args ...string) string {
	c.t.Helper()
	out, err := c.run(stdin, args...)
	if err != nil {
		c.t.Fatalf("%v: %v", args, err)
	}
	return out
}

func TestLinkCommands(t *testing.T) {
	c := cli{t, t.TempDir()}
	const url = "https://photos.example.com/?t=TOKENAAAAA#secretKey"
	out := c.ok("", "link", "add", url, "--label", "Goa trip", "--allow", "ann@x.com", "--allow", "*@f.example,bob@x.com", "--expires", "2099-01-31")
	if !strings.Contains(out, "never stored") || strings.Contains(out, "secretKey") || strings.Contains(out, "TOKENAAAAA") {
		t.Fatalf("add printed %q", out)
	}
	// From a prompt, which keeps the link out of the shell history.
	c.ok("https://photos.example.com/?t=TOKENBBBBB#k2\n", "link", "add", "--label", "Prompted")

	list := c.ok("", "link", "list")
	for _, want := range []string{"Goa trip", "Prompted", "ann@x.com", "bob@x.com", "*@f.example", "2099-01-31"} {
		if !strings.Contains(list, want) {
			t.Errorf("list lacks %q:\n%s", want, list)
		}
	}

	s, err := store.Open(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(email string, want bool) {
		t.Helper()
		if got, _ := s.Allowed("TOKENAAAAA", email); got != want {
			t.Errorf("%s allowed = %v", email, got)
		}
	}
	check("ann@x.com", true)
	c.ok("", "link", "deny", "1", "ann@x.com")
	check("ann@x.com", false)
	c.ok("", "link", "allow", "1", "eve@x.com", "zed@x.com")
	check("zed@x.com", true)
	c.ok("", "link", "disable", "1")
	check("zed@x.com", false)
	c.ok("", "link", "enable", "1")
	check("zed@x.com", true)

	c.ok("", "link", "expire", "1", "2001-01-01")
	check("zed@x.com", false)
	c.ok("", "link", "expire", "1", "never")
	check("zed@x.com", true)

	// Removing one person does nothing while their whole domain is allowed.
	c.ok("", "link", "allow", "1", "kid@f.example")
	if out := c.ok("", "link", "deny", "1", "kid@f.example"); !strings.Contains(out, "still allowed") {
		t.Errorf("no warning about the domain rule: %q", out)
	}
	if _, err := c.run("", "link", "deny", "1", "pat@f.example"); err == nil || !strings.Contains(err.Error(), "still allowed") {
		t.Errorf("denying someone covered by a domain rule: %v", err)
	}
}

func TestCommandErrors(t *testing.T) {
	c := cli{t, t.TempDir()}
	for _, args := range [][]string{
		{}, {"bogus"}, {"link"}, {"link", "bogus"}, {"link", "allow", "1"}, {"link", "allow", "x", "a@x.com"},
		{"link", "allow", "7", "a@x.com"}, {"link", "disable", "7"}, {"link", "expire", "1"}, {"link", "expire", "7", "never"},
		{"link", "add", "not-a-link"},
		{"link", "add", "https://h/?t=TOKENCCCCC", "--allow", "bad"},
		{"link", "add", "https://h/?t=TOKENCCCCC", "--expires", "soon"},
		{"link", "add", "https://h/?t=TOKENCCCCC", "stray"},
	} {
		if _, err := c.run("", args...); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
}

func TestConfig(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(secret, []byte("hunter2\n"), 0o600)
	good := map[string]string{
		"ALBUMGATE_PUBLIC_URL": "https://photos.example.com", "ALBUMGATE_SMTP_HOST": "smtp.x.com",
		"ALBUMGATE_SMTP_FROM": "gate@x.com", "ALBUMGATE_SMTP_USER": "u", "ALBUMGATE_SMTP_PASSWORD_FILE": secret,
	}
	load := func(change map[string]string) (config, error) {
		env := map[string]string{}
		for k, v := range good {
			env[k] = v
		}
		for k, v := range change {
			env["ALBUMGATE_"+k] = v
		}
		return loadConfig(func(k string) string { return env[k] })
	}
	c, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.gate.AllowUnregistered || c.gate.DenyAccountAPI || c.gate.SessionTTL.Hours() != 720 || c.listen != ":8000" ||
		c.mail.Password != "hunter2" || c.mail.Port != "587" || c.gate.WebURL.String() != "http://web:3002" || c.gate.MuseumURL.String() != "http://museum:8080" {
		t.Fatalf("%+v", c)
	}
	c, err = load(map[string]string{"UNREGISTERED_LINKS": "allow", "ACCOUNT_API": "deny", "SESSION_DAYS": "7", "TRUSTED_PROXIES": "172.16.0.0/12, 10.0.0.1"})
	if err != nil || !c.gate.AllowUnregistered || !c.gate.DenyAccountAPI || c.gate.SessionTTL.Hours() != 168 || len(c.gate.TrustedProxies) != 2 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := load(map[string]string{"PUBLIC_URL": "http://localhost:28000"}); err != nil {
		t.Errorf("http on localhost: %v", err)
	}
	oidc := map[string]string{"OIDC_ISSUER": "https://accounts.google.com", "OIDC_CLIENT_ID": "id", "OIDC_CLIENT_SECRET_FILE": secret}
	with := func(change map[string]string) map[string]string {
		all := maps.Clone(oidc)
		maps.Copy(all, change)
		return all
	}
	c, err = load(oidc)
	if err != nil || c.gate.OIDC.Name != "Google" || c.gate.OIDC.ClientSecret != "hunter2" || c.gate.OIDC.TrustEmail || c.gate.SendCode == nil {
		t.Fatalf("%+v %v", c.gate.OIDC, err)
	}
	c, err = load(with(map[string]string{"SMTP_HOST": "", "SMTP_FROM": "", "OIDC_ISSUER": "https://id.example.com/app/", "OIDC_NAME": "Home ID", "OIDC_TRUST_EMAIL": "yes"}))
	if err != nil || c.gate.SendCode != nil || c.gate.OIDC.Issuer != "https://id.example.com/app/" || c.gate.OIDC.Name != "Home ID" || !c.gate.OIDC.TrustEmail {
		t.Fatalf("provider only: %+v %v", c.gate, err)
	}
	c, err = load(map[string]string{"ADMIN_EMAILS": "Owner@X.com, b@x.com", "LOG_DAYS": "7"})
	if err != nil || !slices.Equal(c.gate.Admins, []string{"owner@x.com", "b@x.com"}) || c.gate.LogRetention.Hours() != 168 {
		t.Fatalf("%+v %v", c.gate, err)
	}
	if c, _ := load(nil); len(c.gate.Admins) != 0 || c.gate.LogRetention.Hours() != 90*24 {
		t.Errorf("defaults: %+v", c.gate)
	}
	if c, err := load(map[string]string{"LOG_DAYS": "0"}); err != nil || c.gate.LogRetention != 0 {
		t.Errorf("log off: %v", err)
	}
	if c, _ := load(nil); c.gate.OIDC != nil {
		t.Error("provider without settings")
	}
	for _, bad := range []map[string]string{
		with(map[string]string{"OIDC_ISSUER": "http://id.example.com"}), with(map[string]string{"OIDC_ISSUER": "accounts.google.com"}),
		with(map[string]string{"OIDC_CLIENT_ID": ""}), with(map[string]string{"OIDC_CLIENT_SECRET_FILE": ""}),
		with(map[string]string{"OIDC_TRUST_EMAIL": "maybe"}), {"OIDC_CLIENT_ID": "id"},
		{"PUBLIC_URL": ""}, {"PUBLIC_URL": "http://photos.example.com"}, {"PUBLIC_URL": "https://photos.example.com/api"},
		{"UNREGISTERED_LINKS": "maybe"}, {"ACCOUNT_API": "no"}, {"SESSION_DAYS": "0"}, {"SESSION_DAYS": "x"}, {"LOG_DAYS": "-1"}, {"ADMIN_EMAILS": "owner"}, {"ADMIN_EMAILS": "*@x.com"},
		{"TRUSTED_PROXIES": "docker"}, {"SMTP_HOST": ""}, {"SMTP_FROM": "nobody"}, {"SMTP_PASSWORD_FILE": "/missing"},
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// Past the limit, connections wait their turn instead of taking memory.
func TestConnectionLimit(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &limitListener{Listener: inner, slots: make(chan struct{}, 2)}
	defer l.Close()
	accepted := make(chan net.Conn, 5)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for range 3 {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	first := <-accepted
	<-accepted
	select {
	case <-accepted:
		t.Fatal("a third connection got in")
	case <-time.After(100 * time.Millisecond):
	}
	first.Close()
	first.Close() // must not free a second place
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("no place was freed")
	}
	if len(l.slots) != 2 {
		t.Fatalf("%d places taken", len(l.slots))
	}
}
