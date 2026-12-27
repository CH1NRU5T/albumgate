package gate

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

type class int

const (
	classRefuse  class = iota // never forwarded
	classLink                 // public link route: needs an approved visitor
	classAccount              // everything else in museum's API
)

const tokenHeader = "X-Auth-Access-Token"

// Public link routes in museum's server/cmd/museum/main.go. A route Ente adds
// later is refused until it is listed here.
var linkRoutes = parseRoutes(`
GET /public-collection/info
GET /public-collection/diff
GET /public-collection/files/preview/:id
GET /public-collection/files/thumbnail/v3/:id
GET /public-collection/files/download/:id
GET /public-collection/files/download/v3/:id
GET /public-collection/files/data/fetch
GET /public-collection/files/data/preview
GET /public-collection/social/diff
GET /public-collection/comments/diff
GET /public-collection/reactions/diff
GET /public-collection/participants/masked-emails
GET /public-collection/anon-profiles
POST /public-collection/upload-url
POST /public-collection/multipart-upload-url
POST /public-collection/file
POST /public-collection/verify-password
POST /public-collection/comments
POST /public-collection/reactions
POST /public-collection/anon-identity
PUT /public-collection/comments/:id
DELETE /public-collection/comments/:id
DELETE /public-collection/reactions/:id
DELETE /public-collection/pending-files/:id
GET /file-link/info
GET /file-link/pass-info
GET /file-link/thumbnail
GET /file-link/thumbnail/v3
GET /file-link/file
GET /file-link/file/v3
POST /file-link/verify-password
GET /public-memory/info
GET /public-memory/files
GET /public-memory/files/preview/:id
GET /public-memory/files/thumbnail/v3/:id
GET /public-memory/files/download/:id
GET /public-memory/files/download/v3/:id
GET /public-memory/file-data
GET /public-memory/files/data/preview
`)

// First path segments that serve shared content without an account.
var gatedPrefixes = []string{"public-collection", "file-link", "public-memory", "photobook", "spaces"}

type route struct {
	method   string
	segments []string
}

func parseRoutes(s string) []route {
	var routes []route
	for line := range strings.Lines(strings.TrimSpace(s)) {
		method, path, _ := strings.Cut(strings.TrimSpace(line), " ")
		routes = append(routes, route{method, strings.Split(path, "/")[1:]})
	}
	return routes
}

func (r route) matches(method string, segments []string) bool {
	return r.method == method && slices.EqualFunc(r.segments, segments, func(want, got string) bool {
		return want == got || want == ":id" && got != ""
	})
}

// classify decides how a museum path (without the /api prefix) is treated and
// returns the decoded path to forward. Museum routes on the decoded path, so
// anything whose decoded form is ambiguous is refused.
func classify(method, escapedPath string) (string, class) {
	path, err := url.PathUnescape(escapedPath)
	if err != nil || !strings.HasPrefix(path, "/") || strings.Contains(strings.ToLower(escapedPath), "%2f") ||
		strings.ContainsFunc(path, func(c rune) bool { return c < ' ' || c == 0x7f || c == '\\' }) {
		return "", classRefuse
	}
	segments := strings.Split(path, "/")[1:]
	for i, s := range segments {
		if s == "." || s == ".." || s == "" && i < len(segments)-1 {
			return "", classRefuse
		}
	}
	gated := slices.ContainsFunc(gatedPrefixes, func(p string) bool { return strings.EqualFold(p, segments[0]) }) ||
		len(segments) > 1 && strings.EqualFold(segments[0], "space") && strings.EqualFold(segments[1], "public")
	if !gated {
		return path, classAccount
	}
	if slices.ContainsFunc(linkRoutes, func(r route) bool { return r.matches(method, segments) }) {
		return path, classLink
	}
	return "", classRefuse
}

var tokenChars = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

var errAmbiguousToken = errors.New("ambiguous link token")

// linkToken returns the link token of a request, wherever museum might read it
// from, or an error when museum and albumgate could disagree about which it is.
func linkToken(r *http.Request) (string, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", errAmbiguousToken
	}
	var token string
	for _, v := range slices.Concat(r.Header.Values(tokenHeader), query["accessToken"]) {
		if v == "" || v == token {
			continue
		}
		// Museum trims spaces from a header, so "TOKEN " would reach it as TOKEN.
		if token != "" || !tokenChars.MatchString(v) {
			return "", errAmbiguousToken
		}
		token = v
	}
	return token, nil
}
