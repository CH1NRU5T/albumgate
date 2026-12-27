package gate

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"net/netip"
	"sync"
	"time"
)

const (
	codeTTL  = 10 * time.Minute
	maxTries = 5
)

// maxPending bounds the sign-ins and counters kept in memory at once.
var maxPending = 10_000

// codes holds emailed sign-in codes. They live in memory only: a restart just
// means asking for a new one.
type codes struct {
	mu       sync.Mutex
	now      func() time.Time
	pending  map[string]*pendingCode // by the ID given to the asking browser
	byEmail  *limiter
	byIP     *limiter
	byIPDay  *limiter // mail accounts have daily limits
	failures *limiter // wrong codes per email
}

type pendingCode struct {
	email, code string // no code: the email is not on any list
	expires     time.Time
	tries       int
}

func newCodes(now func() time.Time) *codes {
	return &codes{
		now:     now,
		pending: map[string]*pendingCode{},
		byEmail: newLimiter(5, time.Hour),
		byIP:    newLimiter(20, time.Hour),
		byIPDay: newLimiter(50, 24*time.Hour),
		// About 1 in 180 per year for an attacker who never stops guessing.
		failures: newLimiter(15, 24*time.Hour),
	}
}

// How many digits the code for an address has. Anyone can invent addresses for a
// *@domain rule and collect guesses with each, so those codes are longer.
const (
	unknownEmail = 0
	listedEmail  = 6
	domainEmail  = 12
)

// request starts a sign-in. The code is empty when the email is not known; the
// caller must answer the visitor the same way in both cases.
func (c *codes) request(email string, ip netip.Addr, digits int) (id, code string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for id, p := range c.pending {
		if !now.Before(p.expires) {
			delete(c.pending, id)
		}
	}
	c.failures.prune(now)
	if !c.byIP.take(ipKey(ip), now) || !c.byIPDay.take(ipKey(ip), now) || !c.byEmail.take(email, now) {
		return "", "", false
	}
	if digits > 0 {
		n, err := rand.Int(rand.Reader, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil))
		if err != nil {
			return "", "", false
		}
		code = fmt.Sprintf("%0*d", digits, n)
	}
	id = rand.Text()
	evict(c.pending)
	c.pending[id] = &pendingCode{email: email, code: code, expires: now.Add(codeTTL)}
	return id, code, true
}

// verify returns the email that owns the code, or "".
func (c *codes) verify(id, code string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	p := c.pending[id]
	if p == nil || !now.Before(p.expires) || c.failures.full(p.email, now) {
		return ""
	}
	if p.code != "" && subtle.ConstantTimeCompare([]byte(p.code), []byte(code)) == 1 {
		delete(c.pending, id)
		return p.email
	}
	// Only a short code can be guessed. Counting the others would let invented
	// addresses fill the memory for a day.
	if len(p.code) == listedEmail {
		c.failures.take(p.email, now)
	}
	if p.tries++; p.tries >= maxTries {
		delete(c.pending, id)
	}
	return ""
}

func (c *codes) locked(email string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failures.full(email, c.now())
}

// evict makes room by dropping some entry when a map is full. Refusing new ones
// instead would let one flood lock everybody out.
func evict[V any](m map[string]V) {
	if len(m) < maxPending {
		return
	}
	for k := range m {
		delete(m, k)
		return
	}
}

// ipKey groups IPv6 by /64, which is what one customer usually gets.
func ipKey(ip netip.Addr) string {
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// limiter allows max events per key in a window that starts at the first one.
type limiter struct {
	max    int
	window time.Duration
	seen   map[string]*count
}

type count struct {
	n     int
	until time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max, window, map[string]*count{}}
}

func (l *limiter) prune(now time.Time) {
	for k, c := range l.seen {
		if !now.Before(c.until) {
			delete(l.seen, k)
		}
	}
}

func (l *limiter) full(key string, now time.Time) bool {
	c := l.seen[key]
	return c != nil && now.Before(c.until) && c.n >= l.max
}

func (l *limiter) take(key string, now time.Time) bool {
	l.prune(now)
	if l.full(key, now) {
		return false
	}
	if l.seen[key] == nil {
		evict(l.seen)
		l.seen[key] = &count{until: now.Add(l.window)}
	}
	l.seen[key].n++
	return true
}
