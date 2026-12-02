package limits

import (
	"context"
	"sync"
	"time"
)

// tolerance is how far ahead of the configured rate the shaper lets traffic run, so that a single
// write is not delayed for having arrived a moment early.
const tolerance = 100 * time.Millisecond

// Shaper holds the bytes written through it, by every caller together, to a rate. Callers are
// served in the order they ask, so the leases streaming at once share the rate between them.
//
// It never refuses: a shaped rate is held, never exceeded, so reaching it only slows responses.
type Shaper struct {
	rate  int64
	now   func() time.Time
	sleep func(context.Context, time.Duration) error

	mu sync.Mutex
	// next is when the bytes reserved so far will have been sent at the rate.
	next time.Time
}

// NewShaper returns a Shaper holding traffic to bytesPerSecond, which must be positive.
func NewShaper(bytesPerSecond int64) *Shaper {
	return newShaper(bytesPerSecond, time.Now, sleepContext)
}

func newShaper(bytesPerSecond int64, now func() time.Time, sleep func(context.Context, time.Duration) error) *Shaper {
	return &Shaper{rate: bytesPerSecond, now: now, sleep: sleep}
}

// Wait returns once n more bytes may be written, or with ctx's error if ctx ends first. The bytes
// are counted against the rate whether or not the caller goes on to write them.
func (s *Shaper) Wait(ctx context.Context, n int) error {
	s.mu.Lock()
	now := s.now()
	if s.next.Before(now) {
		s.next = now
	}
	s.next = s.next.Add(time.Duration(int64(n) * int64(time.Second) / s.rate))
	delay := s.next.Sub(now) - tolerance
	s.mu.Unlock()

	if delay <= 0 {
		return nil
	}
	return s.sleep(ctx, delay)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
