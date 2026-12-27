package gate

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name, method, path string
		wantPath           string
		want               class
	}{
		// Every public link route found in museum's main.go.
		{"album info", "GET", "/public-collection/info", "/public-collection/info", classLink},
		{"album diff", "GET", "/public-collection/diff", "/public-collection/diff", classLink},
		{"preview", "GET", "/public-collection/files/preview/12", "/public-collection/files/preview/12", classLink},
		{"thumbnail v3", "GET", "/public-collection/files/thumbnail/v3/12", "/public-collection/files/thumbnail/v3/12", classLink},
		{"download", "GET", "/public-collection/files/download/12", "/public-collection/files/download/12", classLink},
		{"download v3", "GET", "/public-collection/files/download/v3/12", "/public-collection/files/download/v3/12", classLink},
		{"upload url", "POST", "/public-collection/upload-url", "/public-collection/upload-url", classLink},
		{"multipart", "POST", "/public-collection/multipart-upload-url", "/public-collection/multipart-upload-url", classLink},
		{"create file", "POST", "/public-collection/file", "/public-collection/file", classLink},
		{"password", "POST", "/public-collection/verify-password", "/public-collection/verify-password", classLink},
		{"edit comment", "PUT", "/public-collection/comments/abc", "/public-collection/comments/abc", classLink},
		{"delete reaction", "DELETE", "/public-collection/reactions/abc", "/public-collection/reactions/abc", classLink},
		{"file link", "GET", "/file-link/file/v3", "/file-link/file/v3", classLink},
		{"memory", "GET", "/public-memory/files/download/v3/9", "/public-memory/files/download/v3/9", classLink},

		// Museum decodes these, so they are the same route.
		{"encoded letter", "GET", "/%70ublic-collection/info", "/public-collection/info", classLink},

		// Unknown things under a gated prefix.
		{"unknown route", "GET", "/public-collection/new-thing", "", classRefuse},
		{"bare prefix", "GET", "/public-collection", "", classRefuse},
		{"wrong method", "POST", "/public-collection/info", "", classRefuse},
		{"head", "HEAD", "/public-collection/info", "", classRefuse},
		{"options", "OPTIONS", "/public-collection/info", "", classRefuse},
		{"trailing slash", "GET", "/public-collection/info/", "", classRefuse},
		{"extra segment", "GET", "/public-collection/files/download/v3/1/2", "", classRefuse},
		{"empty id", "GET", "/public-collection/files/download/v3/", "", classRefuse},
		{"case change", "GET", "/Public-Collection/info", "", classRefuse},
		{"unicode case fold", "GET", "/\u017fpaces/1/posts", "", classRefuse},
		{"file-link case", "GET", "/FILE-LINK/info", "", classRefuse},

		// Path tricks, on any prefix.
		{"encoded slash", "GET", "/public-collection%2finfo", "", classRefuse},
		{"encoded slash upper", "GET", "/public-collection%2Finfo", "", classRefuse},
		{"encoded slash on account route", "GET", "/users%2f..%2fpublic-collection/info", "", classRefuse},
		{"double slash", "GET", "//public-collection/info", "", classRefuse},
		{"inner double slash", "GET", "/public-collection//info", "", classRefuse},
		{"dot dot", "GET", "/ping/../public-collection/info", "", classRefuse},
		{"encoded dot dot", "GET", "/ping/%2e%2e/public-collection/info", "", classRefuse},
		{"single dot", "GET", "/./public-collection/info", "", classRefuse},
		{"backslash", "GET", "/ping%5c..%5cpublic-collection/info", "", classRefuse},
		{"nul", "GET", "/public-collection/info%00", "", classRefuse},
		{"control char", "GET", "/ping%0d%0a", "", classRefuse},
		{"not absolute", "OPTIONS", "*", "", classRefuse},
		{"empty", "GET", "", "", classRefuse},

		// Public surfaces that are not served through the gate.
		{"photobook", "GET", "/photobook/diff", "", classRefuse},
		{"photobook redeem", "POST", "/photobook/redeem", "", classRefuse},
		{"space", "GET", "/spaces/1/posts", "", classRefuse},
		{"space link", "GET", "/space/public/by-slug/x/link/posts", "", classRefuse},

		// Account API is left alone.
		{"ping", "GET", "/ping", "/ping", classAccount},
		{"login", "POST", "/users/srp/create-session", "/users/srp/create-session", classAccount},
		{"trailing slash account", "POST", "/cast/device-info/", "/cast/device-info/", classAccount},
		{"preflight account", "OPTIONS", "/users/ott", "/users/ott", classAccount},
		{"similar name", "GET", "/public-collections", "/public-collections", classAccount},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, got := classify(tt.method, tt.path)
			if got != tt.want || path != tt.wantPath {
				t.Fatalf("classify(%s %s) = %q, %v; want %q, %v", tt.method, tt.path, path, got, tt.wantPath, tt.want)
			}
		})
	}
}

// Whatever the input, a path that museum could route to a gated prefix must
// never be treated as an account route.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{"/public-collection/info", "/%70ublic-collection%2finfo", "//file-link/info", "/a/../public-memory/info"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		path, c := classify("GET", p)
		if c != classAccount {
			return
		}
		if strings.Contains(path, "//") || strings.Contains(path, "..") && strings.Contains(path, "/../") {
			t.Fatalf("unclean account path %q", path)
		}
		first := strings.ToLower(strings.Split(strings.TrimPrefix(path, "/"), "/")[0])
		for _, g := range []string{"public-collection", "file-link", "public-memory", "photobook"} {
			if first == g {
				t.Fatalf("%q classified as account", p)
			}
		}
	})
}

func TestLinkToken(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		headers []string
		want    string
		wantErr bool
	}{
		{"none", "", nil, "", false},
		{"header", "", []string{"GOOD"}, "GOOD", false},
		{"query", "accessToken=GOOD", nil, "GOOD", false},
		{"encoded query key", "access%54oken=GOOD", nil, "GOOD", false},
		{"both same", "accessToken=GOOD", []string{"GOOD"}, "GOOD", false},
		{"empty header falls back to query", "accessToken=GOOD", []string{""}, "GOOD", false},
		{"header and query differ", "accessToken=BAD", []string{"GOOD"}, "", true},
		{"duplicate headers differ", "", []string{"GOOD", "BAD"}, "", true},
		{"duplicate queries differ", "accessToken=GOOD&accessToken=BAD", nil, "", true},
		{"empty first query hides second", "accessToken=&accessToken=GOOD", nil, "GOOD", false},
		{"case matters", "accessToken=good", []string{"GOOD"}, "", true},
		{"unparsable query", "accessToken=GOOD;x=1", nil, "", true},
		{"bad escape", "a=%zz&accessToken=GOOD", nil, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/x?"+tt.query, nil)
			for _, h := range tt.headers {
				r.Header.Add("X-Auth-Access-Token", h)
			}
			got, err := linkToken(r)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
