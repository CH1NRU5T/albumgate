package gate

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Everything museum serves without an account, by first path segment. Each was
// looked at and is either gated or part of the account API. (/account is Ente
// signing its own users in to Spaces.)
const knownPublic = `/ /account /admin /billing /cast /custom-domain /discount /email /events /family /file-link /files /fire
/legacy-kits /paste /photobook /ping /public-collection /public-memory /space /spaces /users`

// TestEnteRoutes compares our route list with Ente's source. CI runs it every
// week with ENTE_SRC set, so that a new kind of share link does not go unseen.
func TestEnteRoutes(t *testing.T) {
	src := os.Getenv("ENTE_SRC")
	if src == "" {
		t.Skip("ENTE_SRC is not set")
	}
	var code string
	for _, f := range []string{"server/cmd/museum/main.go", "server/space/api/register.go"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		code += string(b)
	}
	prefixes := map[string]string{"publicCollectionAPI": "/public-collection", "fileLinkApi": "/file-link", "publicMemoryAPI": "/public-memory"}
	var theirs, ours, public []string
	for _, m := range regexp.MustCompile(`(\w+)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Handle|Group)\("([^"]*)"`).FindAllStringSubmatch(code, -1) {
		group, method, path := m[1], m[2], m[3]
		if prefix, ok := prefixes[group]; ok {
			theirs = append(theirs, method+" "+prefix+regexp.MustCompile(`:\w+`).ReplaceAllString(path, ":id"))
		} else if group == "server" || group == "publicAPI" {
			public = append(public, "/"+strings.Split(path, "/")[1])
		}
	}
	for _, r := range linkRoutes {
		ours = append(ours, r.method+" /"+strings.Join(r.segments, "/"))
	}
	if len(theirs) < 30 || len(public) < 30 {
		t.Fatalf("only %d link and %d public routes found: Ente's source has changed shape", len(theirs), len(public))
	}
	for _, r := range theirs {
		if !slices.Contains(ours, r) {
			t.Errorf("new link route in Ente, refused until listed: %s", r)
		}
	}
	for _, r := range ours {
		if !slices.Contains(theirs, r) {
			t.Errorf("no longer in Ente: %s", r)
		}
	}
	for _, p := range public {
		if !slices.Contains(strings.Fields(knownPublic), p) {
			t.Errorf("new public path in Ente, decide whether to gate it: %s", p)
		}
	}
}
