package gate

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var validToken = regexp.MustCompile(`^[A-Za-z0-9_-]{6,64}$`)

// ShareToken takes the token out of a share link and drops the #key first.
// Errors never quote the link.
func ShareToken(link string) (string, error) {
	link, _, _ = strings.Cut(strings.TrimSpace(link), "#")
	bad := errors.New("that is not an Ente share link (expected https://host/?t=...)")
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return "", bad
	}
	token := u.Query().Get("t")
	if token == "" {
		token = strings.TrimPrefix(strings.Trim(u.Path, "/"), "c/")
	}
	if !validToken.MatchString(token) {
		return "", bad
	}
	return token, nil
}

// ParseExpiry reads the last day a link works. Nothing means forever.
func ParseExpiry(day string) (time.Time, error) {
	if day == "" {
		return time.Time{}, nil
	}
	t, err := time.ParseInLocation(time.DateOnly, day, time.Local)
	if err != nil {
		return t, errors.New("the expiry must be a date such as 2027-01-31")
	}
	return t.AddDate(0, 0, 1), nil
}

// LastDay is the reverse of ParseExpiry.
func LastDay(expires time.Time) string {
	if expires.IsZero() {
		return ""
	}
	return expires.Add(-time.Second).In(time.Local).Format(time.DateOnly)
}
