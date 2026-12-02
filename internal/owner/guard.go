// Package owner decides whether a request may take the owner pass-through: whether it carries the
// sharer's own StashApp api key, and whether whoever is sending it has failed too often to be asked.
package owner

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The throttle on failed attempts: FreeFailures failures go unpunished, after which every further
// failure locks the client out for twice as long as the one before, starting at FirstLockout and
// never longer than MaxLockout. A client that has not failed for ForgetAfter starts afresh, and so
// does one that presents the right key.
const (
	FreeFailures = 5
	FirstLockout = time.Second
	MaxLockout   = 15 * time.Minute
	ForgetAfter  = time.Hour
)

// maxClients bounds how many clients the throttle remembers. Beyond it, every client the throttle
// has not seen before shares one record, so that an attacker spread over many addresses is still
// throttled, at worst together with other new clients, until older clients are forgotten.
const maxClients = 1 << 16

// sweepInterval is the least time between two sweeps of forgotten clients.
const sweepInterval = time.Minute

// Verdict is what Guard.Check decides about a request on the owner path.
type Verdict int

const (
	// Match means the request carries the configured api key, once, and may be forwarded.
	Match Verdict = iota

	// Mismatch means the request carries any other api key, or more than one. It counts as a failure.
	Mismatch

	// Throttled means the client has failed too often recently, and the key was not looked at.
	Throttled
)

// Guard checks the api key of requests on the owner path against the configured one, and
// throttles clients that keep presenting the wrong one.
type Guard struct {
	digest  [sha256.Size]byte
	trusted []netip.Prefix
	now     func() time.Time

	mu        sync.Mutex
	clients   map[netip.Addr]*client
	overflow  client
	lastSweep time.Time
}

// client is what the throttle remembers about one client.
type client struct {
	failures    int
	lastFailure time.Time
	lockedUntil time.Time
}

// NewGuard returns a guard for apiKey, which must not be empty. A request whose immediate peer is
// in one of trusted is a reverse proxy's, and its client is read from X-Forwarded-For instead. now
// tells the time, or is time.Now when nil.
func NewGuard(apiKey string, trusted []netip.Prefix, now func() time.Time) *Guard {
	if now == nil {
		now = time.Now
	}
	return &Guard{
		digest:  sha256.Sum256([]byte(apiKey)),
		trusted: trusted,
		now:     now,
		clients: map[netip.Addr]*client{},
	}
}

// Check decides whether r, which carries at least one ApiKey header, may take the owner path.
// It returns how long the client must wait when it is Throttled.
//
// A throttled client is refused before its key is compared, so that it learns nothing about the
// key while it waits. Otherwise the key is compared in constant time: both sides are hashed first,
// so not even the configured key's length shows in the time a comparison takes. A request with
// more than one ApiKey header is a mismatch, whatever the headers hold.
func (g *Guard) Check(r *http.Request, header string) (Verdict, time.Duration) {
	addr := g.ClientAddr(r)
	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweep(now)

	c := g.clients[addr]
	if c == nil && len(g.clients) >= maxClients {
		c = &g.overflow
	}
	if c != nil && now.Before(c.lockedUntil) {
		return Throttled, c.lockedUntil.Sub(now)
	}

	values := r.Header.Values(header)
	presented := sha256.Sum256([]byte(values[0]))
	if len(values) == 1 && subtle.ConstantTimeCompare(presented[:], g.digest[:]) == 1 {
		if c != &g.overflow {
			delete(g.clients, addr)
		}
		return Match, 0
	}

	if c == nil {
		c = &client{}
		g.clients[addr] = c
	}
	c.failures++
	c.lastFailure = now
	if over := c.failures - FreeFailures; over > 0 {
		c.lockedUntil = now.Add(lockout(over))
	}
	return Mismatch, 0
}

// lockout is how long the over-th failure beyond FreeFailures locks a client out.
func lockout(over int) time.Duration {
	d := FirstLockout
	for i := 1; i < over && d < MaxLockout; i++ {
		d *= 2
	}
	return min(d, MaxLockout)
}

// sweep forgets the clients that are not locked out and have not failed for ForgetAfter, at most
// once per sweepInterval. The caller holds mu.
func (g *Guard) sweep(now time.Time) {
	if now.Sub(g.lastSweep) < sweepInterval {
		return
	}
	g.lastSweep = now
	for addr, c := range g.clients {
		if forgettable(c, now) {
			delete(g.clients, addr)
		}
	}
	if forgettable(&g.overflow, now) {
		g.overflow = client{}
	}
}

// forgettable reports whether c is not locked out and has not failed for ForgetAfter.
func forgettable(c *client, now time.Time) bool {
	return !now.Before(c.lockedUntil) && now.Sub(c.lastFailure) >= ForgetAfter
}

// ClientAddr returns the address the throttle knows r's client by.
//
// That is the request's immediate peer, unless the peer is a trusted proxy: then it is the
// rightmost address in X-Forwarded-For that is not itself a trusted proxy, since every proxy
// appends the address it received the request from and only the trusted ones can be believed. When
// the header is missing or holds something that is not an address, the last address that could be
// believed is used. An IPv6 client is known by its /64, which is what one subscriber is normally
// given, so that it cannot evade the throttle by moving within it.
func (g *Guard) ClientAddr(r *http.Request) netip.Addr {
	addr := remoteAddr(r.RemoteAddr)
	if g.isTrusted(addr) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			addr = hop.Unmap().WithZone("")
			if !g.isTrusted(addr) {
				break
			}
		}
	}
	if addr.Is6() {
		addr = netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr
}

func (g *Guard) isTrusted(addr netip.Addr) bool {
	for _, p := range g.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// remoteAddr returns the address of a request's RemoteAddr, or the zero address, which stands for
// every client whose address cannot be read, when it is not one.
func remoteAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}
