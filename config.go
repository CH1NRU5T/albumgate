package main

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/gate"
	"github.com/CH1NRU5T/albumgate/internal/mailer"
	"github.com/CH1NRU5T/albumgate/internal/store"
)

type config struct {
	gate   gate.Config
	mail   mailer.Mailer
	listen string
}

func dataDir(getenv func(string) string) string {
	if dir := getenv("ALBUMGATE_DATA_DIR"); dir != "" {
		return dir
	}
	return "/data"
}

func loadConfig(getenv func(string) string) (config, error) {
	var errs []error
	fail := func(name, why string) { errs = append(errs, fmt.Errorf("ALBUMGATE_%s %s", name, why)) }
	get := func(name, fallback string) string {
		if v := getenv("ALBUMGATE_" + name); v != "" {
			return v
		}
		return fallback
	}
	origin := func(name, fallback string) *url.URL {
		u, err := url.Parse(strings.TrimSuffix(get(name, fallback), "/"))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			fail(name, "must look like https://host, with no path")
			return &url.URL{}
		}
		u.Host = strings.ToLower(u.Host)
		return u
	}
	choice := func(name, fallback, other string) bool {
		v := get(name, fallback)
		if v != fallback && v != other {
			fail(name, fmt.Sprintf("must be %q or %q", fallback, other))
		}
		return v == other
	}

	secret := func(name string) string {
		file := get(name+"_FILE", "")
		if file == "" {
			return get(name, "")
		}
		b, err := os.ReadFile(file)
		if err != nil {
			fail(name+"_FILE", "could not be read")
		}
		return strings.TrimSpace(string(b))
	}

	public := origin("PUBLIC_URL", "")
	if public.Scheme == "http" && public.Hostname() != "localhost" {
		fail("PUBLIC_URL", "must use https")
	}
	c := config{
		listen: get("LISTEN", ":8000"),
		gate: gate.Config{
			PublicURL:         public,
			WebURL:            origin("WEB_URL", "http://web:3002"),
			MuseumURL:         origin("MUSEUM_URL", "http://museum:8080"),
			AllowUnregistered: choice("UNREGISTERED_LINKS", "deny", "allow"),
			DenyAccountAPI:    choice("ACCOUNT_API", "allow", "deny"),
		},
		mail: mailer.Mailer{
			Host: get("SMTP_HOST", ""), Port: get("SMTP_PORT", "587"),
			User: get("SMTP_USER", ""), Password: secret("SMTP_PASSWORD"),
			From: get("SMTP_FROM", ""), Site: public.Host,
		},
	}
	days, err := strconv.Atoi(get("SESSION_DAYS", "30"))
	if err != nil || days < 1 || days > 400 {
		fail("SESSION_DAYS", "must be between 1 and 400")
	}
	c.gate.SessionTTL = time.Duration(days) * 24 * time.Hour
	logDays, err := strconv.Atoi(get("LOG_DAYS", "90"))
	if err != nil || logDays < 0 || logDays > 3650 {
		fail("LOG_DAYS", "must be between 0 and 3650")
	}
	c.gate.LogRetention = time.Duration(logDays) * 24 * time.Hour
	for s := range strings.SplitSeq(get("ADMIN_EMAILS", ""), ",") {
		if strings.TrimSpace(s) == "" {
			continue
		}
		email, err := store.NormalizeEmail(s)
		if err != nil || strings.HasPrefix(email, "*") {
			fail("ADMIN_EMAILS", "must be email addresses separated by commas")
			break
		}
		c.gate.Admins = append(c.gate.Admins, email)
	}
	for s := range strings.SplitSeq(get("TRUSTED_PROXIES", ""), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if a, addrErr := netip.ParseAddr(s); addrErr == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			fail("TRUSTED_PROXIES", "must be addresses or ranges such as 172.16.0.0/12")
			break
		}
		c.gate.TrustedProxies = append(c.gate.TrustedProxies, p)
	}
	if c.mail.Host != "" {
		if _, err := mail.ParseAddress(c.mail.From); err != nil {
			fail("SMTP_FROM", "must be an email address")
		}
		c.gate.SendCode = c.mail.SendCode
	}
	if get("OIDC_ISSUER", "")+get("OIDC_CLIENT_ID", "") != "" {
		c.gate.OIDC = loadOIDC(get, secret, choice, fail)
	}
	if c.gate.SendCode == nil && c.gate.OIDC == nil {
		fail("SMTP_HOST", "or ALBUMGATE_OIDC_ISSUER is required, so that visitors can sign in")
	}
	return c, errors.Join(errs...)
}

func loadOIDC(get func(string, string) string, secret func(string) string, choice func(string, string, string) bool, fail func(string, string)) *gate.OIDC {
	o := &gate.OIDC{
		// Kept exactly as given: the provider's tokens must carry the same text.
		Issuer: get("OIDC_ISSUER", ""), ClientID: get("OIDC_CLIENT_ID", ""), ClientSecret: secret("OIDC_CLIENT_SECRET"),
		TrustEmail: choice("OIDC_TRUST_EMAIL", "no", "yes"),
	}
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost") {
		fail("OIDC_ISSUER", "must be an https address, such as https://accounts.google.com")
		return nil
	}
	if o.ClientID == "" {
		fail("OIDC_CLIENT_ID", "is required")
	}
	if o.ClientSecret == "" {
		fail("OIDC_CLIENT_SECRET", "is required")
	}
	name := u.Hostname()
	if name == "accounts.google.com" {
		name = "Google"
	}
	o.Name = get("OIDC_NAME", name)
	return o
}
