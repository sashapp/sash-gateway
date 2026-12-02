package limits

import (
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func testLease(token string) Lease {
	return Lease{Token: token, Bytes: 100, Requests: 2, Until: start.Add(time.Hour)}
}

func mustAcquire(t *testing.T, lim *Limiter, l Lease, stream bool) *Ticket {
	t.Helper()
	ticket, err := lim.Acquire(l, stream)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	return ticket
}

func TestTakeDrawsOnTheLeasesAllowanceAcrossItsRequests(t *testing.T) {
	lim := NewLimiter(0, nil)
	l := testLease("a")
	first, second := mustAcquire(t, lim, l, false), mustAcquire(t, lim, l, false)

	if got := first.Take(60); got != 60 {
		t.Errorf("first took %d of 60", got)
	}
	if got := second.Take(60); got != 40 {
		t.Errorf("second took %d of 60, want the 40 left", got)
	}
	if got := first.Take(1); got != 0 {
		t.Errorf("took %d past the allowance", got)
	}
	first.Release()
	second.Release()

	if _, err := lim.Acquire(l, false); !errors.Is(err, ErrOverLimit) {
		t.Errorf("Acquire on a spent lease: %v, want ErrOverLimit", err)
	}
}

func TestAcquireRefusesBeyondTheLeasesSimultaneousRequests(t *testing.T) {
	lim := NewLimiter(0, nil)
	l := testLease("a")
	first := mustAcquire(t, lim, l, false)
	mustAcquire(t, lim, l, true)

	_, err := lim.Acquire(l, false)
	if !errors.Is(err, ErrOverLimit) || errors.Is(err, ErrCapacity) {
		t.Fatalf("Acquire = %v, want only ErrOverLimit", err)
	}
	first.Release()
	mustAcquire(t, lim, l, false)
}

func TestReleasingTwiceGivesBackOnePlace(t *testing.T) {
	lim := NewLimiter(1, nil)
	l := testLease("a")
	ticket := mustAcquire(t, lim, l, true)
	ticket.Release()
	ticket.Release()

	mustAcquire(t, lim, l, true)
	mustAcquire(t, lim, l, true)
	if _, err := lim.Acquire(l, false); !errors.Is(err, ErrOverLimit) {
		t.Errorf("a double release gave back two places: %v", err)
	}
	if got := lim.Streaming(); got != 1 {
		t.Errorf("Streaming = %d, want 1", got)
	}
}

func TestALeaseHoldsOneStreamWhileAnyOfItsStreamRequestsIsInFlight(t *testing.T) {
	lim := NewLimiter(1, nil)
	a, b := testLease("a"), testLease("b")
	first, second := mustAcquire(t, lim, a, true), mustAcquire(t, lim, a, true)

	if got := lim.Streaming(); got != 1 {
		t.Fatalf("Streaming = %d, want 1", got)
	}
	if _, err := lim.Acquire(b, true); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Acquire = %v, want ErrCapacity", err)
	}
	mustAcquire(t, lim, b, false).Release()

	first.Release()
	if _, err := lim.Acquire(b, true); !errors.Is(err, ErrCapacity) {
		t.Fatalf("the slot was freed while a stream request was still in flight: %v", err)
	}
	second.Release()
	mustAcquire(t, lim, b, true)
}

func TestNoStreamCapAdmitsEveryStream(t *testing.T) {
	lim := NewLimiter(0, nil)
	for _, token := range []string{"a", "b", "c", "d"} {
		mustAcquire(t, lim, testLease(token), true)
	}
	if got := lim.Streaming(); got != 4 {
		t.Errorf("Streaming = %d, want 4", got)
	}
}

// TestAcquireIsSafeUnderConcurrentRequests runs one lease's allowance down from many requests at
// once: together they take exactly the allowance, and a request arriving once it is spent is
// refused.
func TestAcquireIsSafeUnderConcurrentRequests(t *testing.T) {
	lim := NewLimiter(0, nil)
	l := Lease{Token: "a", Bytes: 10_000, Requests: 64, Until: start.Add(time.Hour)}
	var mu sync.Mutex
	taken := 0
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			ticket, err := lim.Acquire(l, true)
			if errors.Is(err, ErrOverLimit) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			defer ticket.Release()
			for {
				n := ticket.Take(7)
				mu.Lock()
				taken += n
				mu.Unlock()
				if n < 7 {
					return
				}
			}
		})
	}
	wg.Wait()

	if taken != 10_000 {
		t.Errorf("took %d bytes of a 10000 byte allowance", taken)
	}
	if got := lim.Streaming(); got != 0 {
		t.Errorf("Streaming = %d after every request ended", got)
	}
}

func TestALeaseIsForgottenOnlyOnceItIsPastServingAndIdle(t *testing.T) {
	now := start
	lim := NewLimiter(0, func() time.Time { return now })
	idle, busy := testLease("idle"), testLease("busy")
	mustAcquire(t, lim, idle, false).Release()
	mustAcquire(t, lim, busy, false)

	now = idle.Until.Add(sweepInterval)
	mustAcquire(t, lim, testLease("trigger"), false).Release()

	if _, ok := lim.leases[keyOf(idle)]; ok {
		t.Error("an idle lease past serving was kept")
	}
	if _, ok := lim.leases[keyOf(busy)]; !ok {
		t.Error("a lease with a request in flight was forgotten")
	}
}

func TestSweepingWaitsForItsInterval(t *testing.T) {
	now := start
	lim := NewLimiter(0, func() time.Time { return now })
	short := Lease{Token: "short", Bytes: 1, Requests: 1, Until: start.Add(time.Second)}
	mustAcquire(t, lim, testLease("first"), false).Release()
	mustAcquire(t, lim, short, false).Release()

	now = start.Add(sweepInterval - time.Second)
	mustAcquire(t, lim, testLease("trigger"), false).Release()
	if _, ok := lim.leases[keyOf(short)]; !ok {
		t.Error("swept before the interval passed")
	}
}

func keyOf(l Lease) [sha256.Size]byte {
	return sha256.Sum256([]byte(l.Token))
}
