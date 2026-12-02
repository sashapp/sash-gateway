package owner

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

const (
	apiKey = "the-owner-api-key"
	header = "ApiKey"
)

var start = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// newGuard returns a guard for apiKey trusting the proxies in trusted, on a clock the test
// advances by hand.
func newGuard(t *testing.T, trusted ...string) (*Guard, *time.Time) {
	t.Helper()
	prefixes := make([]netip.Prefix, len(trusted))
	for i, p := range trusted {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	now := start
	return NewGuard(apiKey, prefixes, func() time.Time { return now }), &now
}

func request(t *testing.T, remote string, keys ...string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/graphql", nil)
	req.RemoteAddr = remote
	req.Header[http.CanonicalHeaderKey(header)] = keys
	return req
}

func check(t *testing.T, g *Guard, remote string, keys ...string) (Verdict, time.Duration) {
	t.Helper()
	return g.Check(request(t, remote, keys...), header)
}

func TestCheckMatchesOnlyTheConfiguredKeyPresentedOnce(t *testing.T) {
	g, now := newGuard(t)
	if v, _ := check(t, g, "198.51.100.9:1", apiKey); v != Match {
		t.Errorf("the configured key: verdict %d, want Match", v)
	}
	for _, keys := range [][]string{
		{"a-wrong-key"},
		{""},
		{apiKey + " "},
		{apiKey[:len(apiKey)-1]},
		{apiKey, apiKey},
		{apiKey, "a-wrong-key"},
		{"a-wrong-key", apiKey},
	} {
		if v, _ := check(t, g, "198.51.100.9:1", keys...); v != Mismatch {
			t.Errorf("%q: verdict %d, want Mismatch", keys, v)
		}
		*now = now.Add(ForgetAfter + sweepInterval)
	}
}

func TestTheFreeFailuresDoNotLockAClientOut(t *testing.T) {
	g, _ := newGuard(t)
	for i := range FreeFailures {
		if v, _ := check(t, g, "203.0.113.7:1", "wrong"); v != Mismatch {
			t.Fatalf("failure %d: verdict %d, want Mismatch", i+1, v)
		}
	}
	if v, _ := check(t, g, "203.0.113.7:1", apiKey); v != Match {
		t.Errorf("after %d failures the right key: verdict %d, want Match", FreeFailures, v)
	}
}

// TestEachFurtherFailureDoublesTheLockout fails once more each time the lockout ends, and checks
// that the right key is not looked at while it lasts.
func TestEachFurtherFailureDoublesTheLockout(t *testing.T) {
	g, now := newGuard(t)
	for range FreeFailures {
		check(t, g, "203.0.113.7:1", "wrong")
	}
	want := FirstLockout
	for i := range 14 {
		if v, _ := check(t, g, "203.0.113.7:1", "wrong"); v != Mismatch {
			t.Fatalf("failure %d: verdict %d, want Mismatch", FreeFailures+i+1, v)
		}
		v, wait := check(t, g, "203.0.113.7:1", apiKey)
		if v != Throttled || wait != want {
			t.Fatalf("after failure %d: verdict %d, wait %s; want Throttled, %s", FreeFailures+i+1, v, wait, want)
		}
		*now = now.Add(want - time.Nanosecond)
		if v, _ := check(t, g, "203.0.113.7:1", apiKey); v != Throttled {
			t.Fatalf("1 ns before the lockout ends: verdict %d, want Throttled", v)
		}
		*now = now.Add(time.Nanosecond)
		want = min(2*want, MaxLockout)
	}
	if want != MaxLockout {
		t.Errorf("the lockout reached %s, want it capped at %s", want, MaxLockout)
	}
}

func TestLockoutIsCappedWithoutOverflowing(t *testing.T) {
	for over, want := range map[int]time.Duration{
		1:       time.Second,
		2:       2 * time.Second,
		10:      512 * time.Second,
		11:      MaxLockout,
		100:     MaxLockout,
		1 << 30: MaxLockout,
	} {
		if got := lockout(over); got != want {
			t.Errorf("lockout(%d) = %s, want %s", over, got, want)
		}
	}
}

func TestTheRightKeyClearsAClientsFailures(t *testing.T) {
	g, _ := newGuard(t)
	for range FreeFailures {
		check(t, g, "203.0.113.7:1", "wrong")
	}
	check(t, g, "203.0.113.7:1", apiKey)

	for i := range FreeFailures {
		if v, _ := check(t, g, "203.0.113.7:1", "wrong"); v != Mismatch {
			t.Fatalf("failure %d: verdict %d", i+1, v)
		}
	}
	if v, _ := check(t, g, "203.0.113.7:1", apiKey); v != Match {
		t.Errorf("the failures before the right key were still counted: verdict %d", v)
	}
}

func TestAClientIsForgottenAnHourAfterItsLastFailure(t *testing.T) {
	g, now := newGuard(t)
	for range FreeFailures {
		check(t, g, "203.0.113.7:1", "wrong")
	}

	*now = now.Add(ForgetAfter - time.Nanosecond)
	check(t, g, "198.51.100.9:1", "wrong")
	if _, ok := g.clients[netip.MustParseAddr("203.0.113.7")]; !ok {
		t.Fatal("the client was forgotten too early")
	}
	*now = now.Add(sweepInterval)
	check(t, g, "198.51.100.9:1", "wrong")
	if _, ok := g.clients[netip.MustParseAddr("203.0.113.7")]; ok {
		t.Fatal("the client was not forgotten")
	}

	check(t, g, "203.0.113.7:1", "wrong")
	if v, _ := check(t, g, "203.0.113.7:1", apiKey); v != Match {
		t.Errorf("a forgotten client's failures were still counted: verdict %d", v)
	}
}

func TestALockedOutClientIsNotForgotten(t *testing.T) {
	g, _ := newGuard(t)
	addr := netip.MustParseAddr("203.0.113.7")
	g.clients[addr] = &client{failures: 20, lastFailure: start.Add(-2 * ForgetAfter), lockedUntil: start.Add(time.Minute)}

	if v, _ := check(t, g, "203.0.113.7:1", apiKey); v != Throttled {
		t.Errorf("a sweep released a locked-out client: verdict %d", v)
	}
}

// fill makes the throttle remember as many clients as it can, each with one failure.
func fill(t *testing.T, g *Guard) {
	t.Helper()
	for i := range maxClients {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		check(t, g, netip.AddrPortFrom(addr, 1).String(), "wrong")
	}
}

func TestClientsBeyondTheBoundShareOneThrottle(t *testing.T) {
	g, _ := newGuard(t)
	fill(t, g)
	for i := range FreeFailures + 1 {
		check(t, g, "203.0.113."+strconv.Itoa(i)+":1", "wrong")
	}

	if n := len(g.clients); n != maxClients {
		t.Errorf("%d clients remembered, want %d", n, maxClients)
	}
	if v, _ := check(t, g, "198.51.100.200:1", apiKey); v != Throttled {
		t.Errorf("a new client beyond the bound: verdict %d, want Throttled", v)
	}
	if v, _ := check(t, g, "10.0.0.1:1", apiKey); v != Match {
		t.Errorf("a remembered client: verdict %d, want Match", v)
	}
}

func TestTheRightKeyDoesNotClearTheSharedThrottle(t *testing.T) {
	g, now := newGuard(t)
	fill(t, g)
	for range FreeFailures {
		check(t, g, "203.0.113.7:1", "wrong")
	}
	if v, _ := check(t, g, "198.51.100.200:1", apiKey); v != Match {
		t.Fatalf("verdict %d, want Match", v)
	}
	check(t, g, "203.0.113.8:1", "wrong")
	if v, _ := check(t, g, "203.0.113.9:1", apiKey); v != Throttled {
		t.Errorf("the right key cleared the shared record: verdict %d", v)
	}

	*now = now.Add(ForgetAfter + MaxLockout)
	check(t, g, "10.0.0.1:1", apiKey)
	if g.overflow != (client{}) {
		t.Errorf("the shared record was not forgotten: %+v", g.overflow)
	}
}

func TestClientAddr(t *testing.T) {
	g, _ := newGuard(t, "172.18.0.0/16", "10.0.0.1/32", "fd00::/8")
	tests := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"direct", "198.51.100.9:1234", nil, "198.51.100.9"},
		{"direct, forwarding header ignored", "198.51.100.9:1234", []string{"203.0.113.7"}, "198.51.100.9"},
		{"through a trusted proxy", "172.18.0.2:1234", []string{"203.0.113.7"}, "203.0.113.7"},
		{"a spoofed hop ignored", "172.18.0.2:1234", []string{"1.2.3.4, 203.0.113.7"}, "203.0.113.7"},
		{"two trusted proxies", "172.18.0.2:1234", []string{"203.0.113.7, 10.0.0.1"}, "203.0.113.7"},
		{"split across headers", "172.18.0.2:1234", []string{"1.2.3.4", "203.0.113.7"}, "203.0.113.7"},
		{"untrusted proxy in the chain", "172.18.0.2:1234", []string{"203.0.113.7, 198.51.100.1"}, "198.51.100.1"},
		{"no header from a trusted proxy", "172.18.0.2:1234", nil, "172.18.0.2"},
		{"a malformed hop", "172.18.0.2:1234", []string{"203.0.113.7, unknown"}, "172.18.0.2"},
		{"a malformed hop behind a trusted one", "172.18.0.2:1234", []string{"garbage, 10.0.0.1"}, "10.0.0.1"},
		{"only trusted hops", "172.18.0.2:1234", []string{"10.0.0.1"}, "10.0.0.1"},
		{"a port in the header is malformed", "172.18.0.2:1234", []string{"203.0.113.7:5"}, "172.18.0.2"},
		{"IPv6 by its /64", "[2001:db8:1:2:3:4:5:6]:1234", nil, "2001:db8:1:2::"},
		{"IPv6 neighbours share it", "[2001:db8:1:2:ffff::1]:1234", nil, "2001:db8:1:2::"},
		{"IPv6 behind a trusted proxy", "[fd00::2]:1234", []string{"2001:db8:1:2:3:4:5:6"}, "2001:db8:1:2::"},
		{"IPv6 with a zone", "[2001:db8:1:2::1%eth0]:1234", nil, "2001:db8:1:2::"},
		{"IPv4-mapped", "[::ffff:198.51.100.9]:1234", nil, "198.51.100.9"},
		{"IPv4-mapped trusted proxy", "[::ffff:172.18.0.2]:1234", []string{"203.0.113.7"}, "203.0.113.7"},
		{"unreadable remote", "@", nil, "invalid IP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := g.ClientAddr(req).String(); got != tt.want {
				t.Errorf("ClientAddr = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestClientsWithUnreadableAddressesShareOneThrottle(t *testing.T) {
	g, _ := newGuard(t)
	for i := range FreeFailures + 1 {
		check(t, g, "unreadable-"+strconv.Itoa(i), "wrong")
	}
	if v, _ := check(t, g, "unreadable-other", apiKey); v != Throttled {
		t.Errorf("verdict %d, want Throttled", v)
	}
}
