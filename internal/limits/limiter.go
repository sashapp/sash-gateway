// Package limits bounds what a sharer gives away: the bytes and simultaneous requests each lease
// allows, the number of leases streaming at once, and the bandwidth all of them share.
package limits

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrOverLimit is the cause of a refusal by Limiter.Acquire when the lease itself is at one of
// its limits: it has transferred all the bytes it allows, or as many of its requests are in flight
// as it permits at once.
var ErrOverLimit = errors.New("the lease is at its limits")

// ErrCapacity is the cause of a refusal by Limiter.Acquire when the gateway as a whole is at the
// sharer's cap: as many leases are streaming as the sharer permits.
var ErrCapacity = errors.New("the gateway is at the sharer's capacity")

// sweepInterval is how often, at most, Acquire forgets leases that can no longer be served.
const sweepInterval = time.Minute

// Lease is what Limiter.Acquire needs to know about a lease.
type Lease struct {
	// ID is the lease's unique id, its "jti". Its accounting is kept under it, so that every
	// request presenting the lease draws on the same allowance, however the token is spelled.
	ID string

	// Bytes is how many response body bytes the lease may transfer, over all its requests.
	Bytes int64

	// Requests is how many of the lease's requests may be in flight at once.
	Requests int

	// Until is the instant after which the lease is no longer served, and its accounting can be
	// forgotten.
	Until time.Time
}

// Limiter keeps the accounting of every lease the gateway is serving.
type Limiter struct {
	maxStreams int

	mu        sync.Mutex
	leases    map[string]*account
	streaming int
	swept     time.Time
}

// account is what one lease has used.
type account struct {
	sent     int64
	inFlight int
	streams  int
	until    time.Time
}

// NewLimiter returns a Limiter that lets at most maxStreams leases stream at once, or any number
// when maxStreams is 0.
func NewLimiter(maxStreams int) *Limiter {
	return &Limiter{maxStreams: maxStreams, leases: map[string]*account{}}
}

// Acquire admits one request under l at now, which streams the scene when stream is set, and
// returns the Ticket its response is metered by. The caller must Release the ticket once the response is done.
//
// It refuses with an error wrapping ErrOverLimit when the lease has no bytes left or has as many
// requests in flight as it permits, and with one wrapping ErrCapacity when the request would start
// a stream on a lease that holds none while the sharer's stream cap is reached. A lease holds a
// stream from its first stream request in flight until its last one ends, so the overlapping range
// requests a player makes while seeking count as one stream.
//
// now is the instant the caller checked the lease's expiry at, and must be the same reading of the
// clock: a lease is forgotten only once it is past serving at now, so a lease the caller found
// current never has its spent allowance forgotten under it. A lease already past serving at now
// is refused.
func (lim *Limiter) Acquire(l Lease, stream bool, now time.Time) (*Ticket, error) {
	lim.mu.Lock()
	defer lim.mu.Unlock()

	if !now.Before(l.Until) {
		return nil, fmt.Errorf("%w: it is past being served", ErrOverLimit)
	}
	lim.sweep(now)
	acc := lim.leases[l.ID]
	if acc == nil {
		acc = &account{until: l.Until}
		lim.leases[l.ID] = acc
	}
	switch {
	case acc.sent >= l.Bytes:
		return nil, fmt.Errorf("%w: it has transferred all the bytes it allows", ErrOverLimit)
	case acc.inFlight >= l.Requests:
		return nil, fmt.Errorf("%w: it has as many requests in flight as it permits", ErrOverLimit)
	case stream && acc.streams == 0 && lim.maxStreams > 0 && lim.streaming >= lim.maxStreams:
		return nil, fmt.Errorf("%w: as many leases are streaming as the sharer permits", ErrCapacity)
	}

	acc.inFlight++
	if stream {
		if acc.streams == 0 {
			lim.streaming++
		}
		acc.streams++
	}
	return &Ticket{lim: lim, acc: acc, allowed: l.Bytes, stream: stream}, nil
}

// Streaming returns how many leases are streaming.
func (lim *Limiter) Streaming() int {
	lim.mu.Lock()
	defer lim.mu.Unlock()
	return lim.streaming
}

// sweep forgets, at most once per sweepInterval, the leases that are past being served and have
// nothing in flight at now. It is called with mu held.
func (lim *Limiter) sweep(now time.Time) {
	if now.Sub(lim.swept) < sweepInterval {
		return
	}
	lim.swept = now
	for key, acc := range lim.leases {
		if acc.inFlight == 0 && !now.Before(acc.until) {
			delete(lim.leases, key)
		}
	}
}

// Ticket meters one admitted request's response against its lease's byte allowance.
type Ticket struct {
	lim      *Limiter
	acc      *account
	allowed  int64
	stream   bool
	released bool
}

// Take claims up to n bytes of the lease's allowance for the response and returns how many it
// claimed. It claims fewer than n only once the allowance runs out, which the lease's other
// requests in flight draw on too.
func (t *Ticket) Take(n int) int {
	t.lim.mu.Lock()
	defer t.lim.mu.Unlock()
	left := t.allowed - t.acc.sent
	if left <= 0 {
		return 0
	}
	taken := int64(n)
	if taken > left {
		taken = left
	}
	t.acc.sent += taken
	return int(taken)
}

// Release ends the request, giving back its place among the lease's requests in flight and, when
// it was the lease's last stream request, the lease's stream. Releasing twice does nothing.
func (t *Ticket) Release() {
	t.lim.mu.Lock()
	defer t.lim.mu.Unlock()
	if t.released {
		return
	}
	t.released = true
	t.acc.inFlight--
	if t.stream {
		t.acc.streams--
		if t.acc.streams == 0 {
			t.lim.streaming--
		}
	}
}
