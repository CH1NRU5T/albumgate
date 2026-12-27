package gate

import (
	"fmt"
	"net/netip"
	"regexp"
	"testing"
	"time"
)

type codesEnv struct {
	*codes
	now  time.Time
	sent map[string]string
}

func newCodesEnv() *codesEnv {
	e := &codesEnv{now: time.Unix(1_800_000_000, 0), sent: map[string]string{}}
	e.codes = newCodes(func() time.Time { return e.now })
	return e
}

var home = netip.MustParseAddr("203.0.113.9")

func (e *codesEnv) ask(t *testing.T, email string, ip netip.Addr) string {
	t.Helper()
	id, code, ok := e.request(email, ip, listedEmail)
	if !ok {
		t.Fatal("refused")
	}
	e.sent[id] = code
	return id
}

func wrong(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func TestCodeWorksOnce(t *testing.T) {
	e := newCodesEnv()
	id := e.ask(t, "ann@x.com", home)
	if !regexp.MustCompile(`^\d{6}$`).MatchString(e.sent[id]) {
		t.Fatalf("code %q", e.sent[id])
	}
	if got := e.verify(id, e.sent[id]); got != "ann@x.com" {
		t.Fatalf("got %q", got)
	}
	if got := e.verify(id, e.sent[id]); got != "" {
		t.Fatal("code reused")
	}
}

func TestCodeExpires(t *testing.T) {
	e := newCodesEnv()
	id := e.ask(t, "ann@x.com", home)
	e.now = e.now.Add(10*time.Minute + time.Second)
	if e.verify(id, e.sent[id]) != "" {
		t.Fatal("expired code accepted")
	}
}

func TestCodeAttempts(t *testing.T) {
	e := newCodesEnv()
	id := e.ask(t, "ann@x.com", home)
	for range 5 {
		e.verify(id, wrong(e.sent[id]))
	}
	if e.verify(id, e.sent[id]) != "" {
		t.Fatal("accepted after five wrong tries")
	}
}

func TestCodeBelongsToItsRequest(t *testing.T) {
	e := newCodesEnv()
	a, b := e.ask(t, "ann@x.com", home), e.ask(t, "bob@x.com", home)
	if e.sent[a] == e.sent[b] {
		t.Skip("equal codes by chance")
	}
	if e.verify(a, e.sent[b]) != "" || e.verify("", e.sent[a]) != "" || e.verify(a, "") != "" {
		t.Fatal("code accepted for another request")
	}
	// Someone else asking for ann's code must not cancel hers.
	e.ask(t, "ann@x.com", netip.MustParseAddr("198.51.100.1"))
	if e.verify(a, e.sent[a]) != "ann@x.com" {
		t.Fatal("ann's code was cancelled")
	}
}

func TestUnknownEmailNeverVerifies(t *testing.T) {
	e := newCodesEnv()
	id, code, ok := e.request("who@x.com", home, unknownEmail)
	if !ok || id == "" || code != "" {
		t.Fatalf("%q %q %v", id, code, ok)
	}
	if e.verify(id, "") != "" {
		t.Fatal("signed in without a code")
	}
}

func TestRequestLimits(t *testing.T) {
	e := newCodesEnv()
	ip := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i)) }
	for i := range 5 {
		e.ask(t, "ann@x.com", ip(i))
	}
	if _, _, ok := e.request("ann@x.com", ip(9), listedEmail); ok {
		t.Fatal("no limit per email")
	}
	e.now = e.now.Add(time.Hour + time.Second)
	e.ask(t, "ann@x.com", ip(9))

	for i := range 20 {
		e.ask(t, fmt.Sprintf("p%d@x.com", i), home)
	}
	if _, _, ok := e.request("z@x.com", home, listedEmail); ok {
		t.Fatal("no limit per address")
	}
	// One IPv6 customer has a whole /64.
	for i := range 20 {
		e.ask(t, fmt.Sprintf("q%d@x.com", i), netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+1)))
	}
	if _, _, ok := e.request("y@x.com", netip.MustParseAddr("2001:db8::ffff"), listedEmail); ok {
		t.Fatal("IPv6 limit is per address")
	}
}

// Guessing with fresh codes from many addresses must hit a daily wall.
func TestGuessingIsLockedOut(t *testing.T) {
	e := newCodesEnv()
	guesses := 0
	for i := range 50 {
		e.now = e.now.Add(20 * time.Minute)
		addr := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		id, code, ok := e.request("ann@x.com", addr, listedEmail)
		if !ok {
			continue
		}
		for range 5 {
			if e.locked("ann@x.com") {
				break
			}
			e.verify(id, wrong(code))
			guesses++
		}
		if e.locked("ann@x.com") && e.verify(id, code) != "" {
			t.Fatal("right code accepted during lockout")
		}
	}
	if guesses > 15 {
		t.Fatalf("%d guesses in under a day", guesses)
	}
	e.now = e.now.Add(24 * time.Hour)
	id := e.ask(t, "ann@x.com", home)
	if e.verify(id, e.sent[id]) != "ann@x.com" {
		t.Fatal("still locked the next day")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	e := newCodesEnv()
	for i := range 3000 {
		e.now = e.now.Add(time.Second)
		e.request(fmt.Sprintf("p%d@x.com", i), netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), listedEmail)
	}
	e.now = e.now.Add(25 * time.Hour)
	e.request("ann@x.com", home, listedEmail)
	if n := len(e.pending) + len(e.byEmail.seen) + len(e.byIP.seen) + len(e.failures.seen); n > 10 {
		t.Fatalf("%d entries kept", n)
	}
}
