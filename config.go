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
			User: get("SMTP_USER", ""), Password: get("SMTP_PASSWORD", ""),
			From: get("SMTP_FROM", ""), Site: public.Host,
		},
	}
	days, err := strconv.Atoi(get("SESSION_DAYS", "30"))
	if err != nil || days < 1 || days > 400 {
		fail("SESSION_DAYS", "must be between 1 and 400")
	}
	c.gate.SessionTTL = time.Duration(days) * 24 * time.Hour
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
	if c.mail.Host == "" {
		fail("SMTP_HOST", "is required")
	}
	if _, err := mail.ParseAddress(c.mail.From); err != nil {
		fail("SMTP_FROM", "must be an email address")
	}
	if file := get("SMTP_PASSWORD_FILE", ""); file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			fail("SMTP_PASSWORD_FILE", "could not be read")
		}
		c.mail.Password = strings.TrimSpace(string(b))
	}
	c.gate.SendCode = c.mail.SendCode
	return c, errors.Join(errs...)
}
