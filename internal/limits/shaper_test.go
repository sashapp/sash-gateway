package limits

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeClock is a clock that only moves when the shaper sleeps on it or the test advances it.
type fakeClock struct {
	now    time.Time
	slept  []time.Duration
	refuse error
}

func (c *fakeClock) shaper(bytesPerSecond int64) *Shaper {
	return newShaper(bytesPerSecond, func() time.Time { return c.now }, func(_ context.Context, d time.Duration) error {
		if c.refuse != nil {
			return c.refuse
		}
		c.slept = append(c.slept, d)
		c.now = c.now.Add(d)
		return nil
	})
}

func TestTheShaperLetsTrafficRunAheadByItsToleranceOnly(t *testing.T) {
	clock := &fakeClock{now: start}
	s := clock.shaper(1000)

	if err := s.Wait(t.Context(), 100); err != nil || len(clock.slept) != 0 {
		t.Fatalf("100 bytes at 1000 B/s waited %v (%v)", clock.slept, err)
	}
	if err := s.Wait(t.Context(), 1000); err != nil {
		t.Fatal(err)
	}
	if want := []time.Duration{time.Second}; len(clock.slept) != 1 || clock.slept[0] != want[0] {
		t.Errorf("slept %v, want %v", clock.slept, want)
	}
}

// TestTheShaperHoldsManyWritersToItsRate interleaves writers the way leases streaming at once
// do, and checks that together they took as long as their bytes need at the rate.
func TestTheShaperHoldsManyWritersToItsRate(t *testing.T) {
	clock := &fakeClock{now: start}
	s := clock.shaper(2_500_000)

	total := 0
	for range 1000 {
		for range 3 {
			if err := s.Wait(t.Context(), 32<<10); err != nil {
				t.Fatal(err)
			}
			total += 32 << 10
		}
	}

	atRate := time.Duration(int64(total) * int64(time.Second) / 2_500_000)
	if elapsed := clock.now.Sub(start); elapsed < atRate-tolerance || elapsed > atRate {
		t.Errorf("%d bytes at 2.5 MB/s took %s, want %s less at most %s", total, elapsed, atRate, tolerance)
	}
}

// TestTheShaperBanksNoIdleTime checks that a pause does not let the next burst exceed the rate.
func TestTheShaperBanksNoIdleTime(t *testing.T) {
	clock := &fakeClock{now: start}
	s := clock.shaper(1000)
	_ = s.Wait(t.Context(), 1000)
	clock.now = clock.now.Add(time.Hour)
	clock.slept = nil

	if err := s.Wait(t.Context(), 1000); err != nil {
		t.Fatal(err)
	}
	if want := time.Second - tolerance; len(clock.slept) != 1 || clock.slept[0] != want {
		t.Errorf("after an hour idle, slept %v, want %s", clock.slept, want)
	}
}

func TestTheShaperStopsWaitingWhenTheRequestEnds(t *testing.T) {
	clock := &fakeClock{now: start, refuse: context.Canceled}
	s := clock.shaper(1000)

	if err := s.Wait(t.Context(), 10_000); !errors.Is(err, context.Canceled) {
		t.Errorf("Wait = %v, want the request's end", err)
	}
}

func TestSleepContextEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleepContext = %v", err)
	}
	if err := sleepContext(t.Context(), time.Millisecond); err != nil {
		t.Errorf("sleepContext = %v", err)
	}
}
