package limits

import (
	"errors"
	"sync"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func testLease(token string) Lease {
	return Lease{ID: token, Bytes: 100, Requests: 2, Until: start.Add(time.Hour)}
}

func mustAcquire(t *testing.T, lim *Limiter, l Lease, stream bool) *Ticket {
	t.Helper()
	return mustAcquireAt(t, lim, l, stream, start)
}

func mustAcquireAt(t *testing.T, lim *Limiter, l Lease, stream bool, now time.Time) *Ticket {
	t.Helper()
	ticket, err := lim.Acquire(l, stream, now)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	return ticket
}

func TestTakeDrawsOnTheLeasesAllowanceAcrossItsRequests(t *testing.T) {
	lim := NewLimiter(0)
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

	if _, err := lim.Acquire(l, false, start); !errors.Is(err, ErrOverLimit) {
		t.Errorf("Acquire on a spent lease: %v, want ErrOverLimit", err)
	}
}

func TestAcquireRefusesBeyondTheLeasesSimultaneousRequests(t *testing.T) {
	lim := NewLimiter(0)
	l := testLease("a")
	first := mustAcquire(t, lim, l, false)
	mustAcquire(t, lim, l, true)

	_, err := lim.Acquire(l, false, start)
	if !errors.Is(err, ErrOverLimit) || errors.Is(err, ErrCapacity) {
		t.Fatalf("Acquire = %v, want only ErrOverLimit", err)
	}
	first.Release()
	mustAcquire(t, lim, l, false)
}

func TestReleasingTwiceGivesBackOnePlace(t *testing.T) {
	lim := NewLimiter(1)
	l := testLease("a")
	ticket := mustAcquire(t, lim, l, true)
	ticket.Release()
	ticket.Release()

	mustAcquire(t, lim, l, true)
	mustAcquire(t, lim, l, true)
	if _, err := lim.Acquire(l, false, start); !errors.Is(err, ErrOverLimit) {
		t.Errorf("a double release gave back two places: %v", err)
	}
	if got := lim.Streaming(); got != 1 {
		t.Errorf("Streaming = %d, want 1", got)
	}
}

func TestALeaseHoldsOneStreamWhileAnyOfItsStreamRequestsIsInFlight(t *testing.T) {
	lim := NewLimiter(1)
	a, b := testLease("a"), testLease("b")
	first, second := mustAcquire(t, lim, a, true), mustAcquire(t, lim, a, true)

	if got := lim.Streaming(); got != 1 {
		t.Fatalf("Streaming = %d, want 1", got)
	}
	if _, err := lim.Acquire(b, true, start); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Acquire = %v, want ErrCapacity", err)
	}
	mustAcquire(t, lim, b, false).Release()

	first.Release()
	if _, err := lim.Acquire(b, true, start); !errors.Is(err, ErrCapacity) {
		t.Fatalf("the slot was freed while a stream request was still in flight: %v", err)
	}
	second.Release()
	mustAcquire(t, lim, b, true)
}

func TestNoStreamCapAdmitsEveryStream(t *testing.T) {
	lim := NewLimiter(0)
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
	lim := NewLimiter(0)
	l := Lease{ID: "a", Bytes: 10_000, Requests: 64, Until: start.Add(time.Hour)}
	var mu sync.Mutex
	taken := 0
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			ticket, err := lim.Acquire(l, true, start)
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
	lim := NewLimiter(0)
	idle, busy := testLease("idle"), testLease("busy")
	mustAcquire(t, lim, idle, false).Release()
	mustAcquire(t, lim, busy, false)

	now := idle.Until.Add(sweepInterval)
	trigger := testLease("trigger")
	trigger.Until = now.Add(time.Hour)
	mustAcquireAt(t, lim, trigger, false, now).Release()

	if _, ok := lim.leases[keyOf(idle)]; ok {
		t.Error("an idle lease past serving was kept")
	}
	if _, ok := lim.leases[keyOf(busy)]; !ok {
		t.Error("a lease with a request in flight was forgotten")
	}
}

func TestSweepingWaitsForItsInterval(t *testing.T) {
	lim := NewLimiter(0)
	short := Lease{ID: "short", Bytes: 1, Requests: 1, Until: start.Add(time.Second)}
	mustAcquire(t, lim, testLease("first"), false).Release()
	mustAcquire(t, lim, short, false).Release()

	now := start.Add(sweepInterval - time.Second)
	mustAcquireAt(t, lim, testLease("trigger"), false, now).Release()
	if _, ok := lim.leases[keyOf(short)]; !ok {
		t.Error("swept before the interval passed")
	}
}

func keyOf(l Lease) string {
	return l.ID
}

// TestASpentLeaseIsNeverForgottenWhileItIsServed acquires at the last instant a lease is served,
// with a sweep due: the lease must keep its spent allowance, not be forgotten and start afresh.
func TestASpentLeaseIsNeverForgottenWhileItIsServed(t *testing.T) {
	lim := NewLimiter(0)
	spent := Lease{ID: "spent", Bytes: 5, Requests: 2, Until: start.Add(time.Second)}
	ticket := mustAcquire(t, lim, spent, false)
	ticket.Take(5)
	ticket.Release()

	last := spent.Until.Add(-time.Nanosecond)
	lim.swept = time.Time{}
	if _, err := lim.Acquire(spent, false, last); !errors.Is(err, ErrOverLimit) {
		t.Errorf("at the last instant it is served, error = %v, want ErrOverLimit", err)
	}
}

func TestALeasePastServingIsRefused(t *testing.T) {
	lim := NewLimiter(0)
	l := testLease("late")
	if _, err := lim.Acquire(l, false, l.Until); !errors.Is(err, ErrOverLimit) {
		t.Errorf("error = %v, want ErrOverLimit", err)
	}
	if _, ok := lim.leases[l.ID]; ok {
		t.Error("a lease past serving was given an account")
	}
}

func TestALeaseIsCountedByItsIDAlone(t *testing.T) {
	lim := NewLimiter(0)
	a := Lease{ID: "same", Bytes: 5, Requests: 1, Until: start.Add(time.Hour)}
	ticket := mustAcquire(t, lim, a, false)
	ticket.Take(5)
	ticket.Release()
	if _, err := lim.Acquire(a, false, start); !errors.Is(err, ErrOverLimit) {
		t.Errorf("error = %v, want ErrOverLimit", err)
	}
}
