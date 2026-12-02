package gateway

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/limits"
	"github.com/sashapp/sash-gateway/internal/proxy"
)

// limited returns the claims of a lease for scene permitting actions, with the given byte and
// request allowance.
func limited(allowance, requests int, actions ...lease.Action) map[string]any {
	c := claims(actions...)
	c["limits"] = map[string]any{"bytes": allowance, "requests": requests}
	return c
}

// held is a set of requests the test gateway's StashApp is keeping in flight.
type held struct {
	g    *testGateway
	recs []*httptest.ResponseRecorder
	wg   sync.WaitGroup
}

// holdRequests makes StashApp keep every request it receives in flight until the returned set is
// let go.
func (g *testGateway) holdRequests() *held {
	g.mu.Lock()
	g.hold = make(chan struct{})
	g.arrived = make(chan struct{}, 16)
	g.mu.Unlock()
	return &held{g: g}
}

// start serves req in the background and returns once it is in flight at StashApp.
func (h *held) start(req *http.Request) {
	h.g.t.Helper()
	rec := httptest.NewRecorder()
	h.recs = append(h.recs, rec)
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		h.g.handler.ServeHTTP(rec, req)
	}()
	select {
	case <-h.g.arrived:
	case <-time.After(5 * time.Second):
		h.g.t.Fatal("the request never reached StashApp")
	}
}

// release lets every held request finish, stops holding new ones and checks each was served.
func (h *held) release() {
	h.g.t.Helper()
	h.g.mu.Lock()
	close(h.g.hold)
	h.g.hold, h.g.arrived = nil, nil
	h.g.mu.Unlock()
	h.wg.Wait()
	for _, rec := range h.recs {
		if rec.Code != http.StatusOK {
			h.g.t.Errorf("a held request finished with %d", rec.Code)
		}
	}
}

// assertRefusedNow is assertRefused for a gateway that has already forwarded other requests: it
// checks that the refused request added none. A request that is forwarded instead may be held at
// StashApp, so it fails after a timeout rather than waiting for it.
func (g *testGateway) assertRefusedNow(req *http.Request, status int, reason string) {
	g.t.Helper()
	before := g.reached()
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.handler.ServeHTTP(rec, req)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		g.t.Fatal("the request was forwarded to StashApp instead of being refused")
	}
	if rec.Code != status || rec.Header().Get(RefusalHeader) != reason {
		g.t.Errorf("status %d, %s %q; want %d, %q", rec.Code, RefusalHeader, rec.Header().Get(RefusalHeader), status, reason)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "" {
		g.t.Errorf("WWW-Authenticate = %q, want none", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		g.t.Errorf("Cache-Control = %q", got)
	}
	if n := g.reached() - before; n != 0 {
		g.t.Errorf("%d refused requests reached StashApp", n)
	}
}

func TestALeaseIsRefusedOnceItHasTransferredItsBytes(t *testing.T) {
	g := newGateway(t)
	token := g.sign(limited(10, 4, allActions...))

	for range 2 {
		if rec := g.serve(get(t, streamPath, token)); rec.Code != http.StatusOK || rec.Body.String() != "media" {
			t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
		}
	}
	g.assertRefusedNow(get(t, streamPath, token), http.StatusTooManyRequests, RefusalOverLimit)
	g.assertRefusedNow(get(t, "/scene/"+scene+"/vtt/sprite", token), http.StatusTooManyRequests, RefusalOverLimit)
}

// TestTheByteAllowanceIsTheLeasesNotTheRequests checks that the allowance is kept per lease: a
// fresh lease for the same scene gets its own, and the spent lease stays refused.
func TestTheByteAllowanceIsTheLeasesNotTheRequests(t *testing.T) {
	g := newGateway(t)
	spent := g.sign(limited(5, 4, lease.ActionStream))
	g.serve(get(t, streamPath, spent))

	renewed := limited(5, 4, lease.ActionStream)
	renewed["jti"] = "lease-2"
	if rec := g.serve(get(t, streamPath, g.sign(renewed))); rec.Code != http.StatusOK {
		t.Errorf("a fresh lease was refused with %d", rec.Code)
	}
	g.assertRefusedNow(get(t, streamPath, spent), http.StatusTooManyRequests, RefusalOverLimit)
}

// TestAResponseIsCutOffWhereTheAllowanceRunsOut runs the gateway behind a real server, so the
// abort reaches the client: it receives exactly the bytes the lease allowed, then a broken
// transfer rather than a complete-looking short body.
func TestAResponseIsCutOffWhereTheAllowanceRunsOut(t *testing.T) {
	g := newGateway(t)
	g.body = bytes.Repeat([]byte("0123456789"), 10_000)
	srv := httptest.NewServer(g.handler)
	defer srv.Close()
	token := g.sign(limited(40_000, 4, lease.ActionStream))

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+streamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(res.Body)
	_ = res.Body.Close()

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reading the body ended with %v, want an unexpected EOF", err)
	}
	if !bytes.Equal(got, g.body[:40_000]) {
		t.Errorf("received %d bytes, want the first 40000", len(got))
	}
	g.mu.Lock()
	logs := g.logs.String()
	g.mu.Unlock()
	if !strings.Contains(logs, "cut off a response") {
		t.Errorf("the cut was not logged: %s", logs)
	}

	req2 := get(t, streamPath, token)
	g.assertRefusedNow(req2, http.StatusTooManyRequests, RefusalOverLimit)
}

// TestAResponseFromStashAppIsCutOffWhereTheAllowanceRunsOut is the cut through the real proxy,
// which aborts the connection itself when a write fails, so the gateway's own code after it never
// runs.
func TestAResponseFromStashAppIsCutOffWhereTheAllowanceRunsOut(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789"), 10_000)
	stashApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer stashApp.Close()
	target, err := url.Parse(stashApp.URL)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &sync.Mutex{}}, nil))
	g := newGatewayWith(t, func(c *Config) {
		c.StashApp = proxy.New(target, "", logger)
		c.Logger = logger
	})
	srv := httptest.NewServer(g.handler)
	defer srv.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+streamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+g.sign(limited(40_000, 4, lease.ActionStream)))
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	srv.Close()

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reading the body ended with %v, want an unexpected EOF", err)
	}
	if !bytes.Equal(got, body[:40_000]) {
		t.Errorf("received %d bytes, want the first 40000", len(got))
	}
	if !strings.Contains(logs.String(), "cut off a response") {
		t.Errorf("the cut was not logged: %s", logs.String())
	}
}

func TestALeaseIsRefusedBeyondItsSimultaneousRequests(t *testing.T) {
	g := newGateway(t)
	token := g.sign(limited(1<<30, 2, allActions...))
	h := g.holdRequests()
	h.start(get(t, streamPath, token))
	h.start(get(t, "/scene/"+scene+"/vtt/sprite", token))

	g.assertRefusedNow(get(t, "/scene/"+scene+"/vtt/thumbs", token), http.StatusTooManyRequests, RefusalOverLimit)

	h.release()
	if rec := g.serve(get(t, "/scene/"+scene+"/vtt/thumbs", token)); rec.Code != http.StatusOK {
		t.Errorf("once the requests in flight ended, the lease was refused with %d", rec.Code)
	}
}

func TestOneLeasesRequestsDoNotCountAgainstAnother(t *testing.T) {
	g := newGateway(t)
	busy := g.sign(limited(1<<30, 1, lease.ActionStream))
	other := limited(1<<30, 1, lease.ActionStream)
	other["jti"] = "lease-2"
	h := g.holdRequests()
	h.start(get(t, streamPath, busy))

	g.assertRefusedNow(get(t, streamPath, busy), http.StatusTooManyRequests, RefusalOverLimit)
	h.start(get(t, streamPath, g.sign(other)))
	h.release()
}

// streamingLease returns a lease for scene permitting every action, told apart from the gateway's
// other leases by id.
func (g *testGateway) streamingLease(id string) string {
	c := claims(allActions...)
	c["jti"] = id
	return g.sign(c)
}

func TestTheSharersStreamCapRefusesAFurtherStream(t *testing.T) {
	g := newGatewayWith(t, func(c *Config) { c.MaxStreams = 2 })
	first, second, third := g.streamingLease("lease-1"), g.streamingLease("lease-2"), g.streamingLease("lease-3")
	h := g.holdRequests()
	h.start(get(t, streamPath, first))
	h.start(get(t, streamPath, second))

	g.assertRefusedNow(get(t, streamPath, third), http.StatusServiceUnavailable, RefusalCapacity)

	h.release()
	if rec := g.serve(get(t, streamPath, third)); rec.Code != http.StatusOK {
		t.Errorf("once the streams ended, a new one was refused with %d", rec.Code)
	}
}

// TestAStreamingLeaseHoldsOneSlot checks that the overlapping stream requests a player makes while
// seeking, and its sprite and thumbnail requests, are served at the cap, where a new stream is not.
func TestAStreamingLeaseHoldsOneSlot(t *testing.T) {
	g := newGatewayWith(t, func(c *Config) { c.MaxStreams = 1 })
	viewer, other := g.streamingLease("lease-1"), g.streamingLease("lease-2")
	h := g.holdRequests()
	h.start(get(t, streamPath, viewer))
	h.start(get(t, streamPath, viewer))
	h.start(get(t, "/scene/"+scene+"/vtt/sprite", other))

	g.assertRefusedNow(get(t, streamPath, other), http.StatusServiceUnavailable, RefusalCapacity)
	h.release()
}

func TestAStreamSlotIsFreedWhenItsLastRequestEnds(t *testing.T) {
	g := newGatewayWith(t, func(c *Config) { c.MaxStreams = 1 })
	viewer, other := g.streamingLease("lease-1"), g.streamingLease("lease-2")
	g.serve(get(t, streamPath, viewer))

	if rec := g.serve(get(t, streamPath, other)); rec.Code != http.StatusOK {
		t.Errorf("a finished stream still held the slot: %d", rec.Code)
	}
}

func TestNoStreamCapLetsAnyNumberStream(t *testing.T) {
	g := newGateway(t)
	h := g.holdRequests()
	for i := range 10 {
		h.start(get(t, streamPath, g.streamingLease("lease-"+string(rune('a'+i)))))
	}
	h.release()
}

// TestTheLeasesLimitsAreCheckedBeforeTheSharersCap checks that a lease at its own limits is told
// so, rather than to wait for capacity a retry would not help it with.
func TestTheLeasesLimitsAreCheckedBeforeTheSharersCap(t *testing.T) {
	g := newGatewayWith(t, func(c *Config) { c.MaxStreams = 1 })
	spentClaims := limited(5, 4, allActions...)
	spentClaims["jti"] = "lease-spent"
	spent := g.sign(spentClaims)
	g.serve(get(t, "/scene/"+scene+"/vtt/sprite", spent))
	h := g.holdRequests()
	h.start(get(t, streamPath, g.streamingLease("lease-1")))

	g.assertRefusedNow(get(t, streamPath, spent), http.StatusTooManyRequests, RefusalOverLimit)
	h.release()
}

// TestTheSharersBandwidthIsSharedByEveryLease fetches from two leases at once through a 1 MB/s
// cap. Only a lower bound on the time taken is asserted, which a slow machine cannot break.
func TestTheSharersBandwidthIsSharedByEveryLease(t *testing.T) {
	const rate = 1_000_000
	g := newGatewayWith(t, func(c *Config) { c.Bandwidth = limits.NewShaper(rate) })
	g.body = bytes.Repeat([]byte{'m'}, 300_000)
	tokens := []string{g.streamingLease("lease-1"), g.streamingLease("lease-2")}

	start := time.Now()
	var wg sync.WaitGroup
	for _, token := range tokens {
		wg.Go(func() {
			if rec := g.serve(get(t, streamPath, token)); rec.Code != http.StatusOK || rec.Body.Len() != len(g.body) {
				t.Errorf("status %d, %d bytes", rec.Code, rec.Body.Len())
			}
		})
	}
	wg.Wait()

	// 600 kB at 1 MB/s is 600ms, less the 100ms the shaper lets traffic run ahead.
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Errorf("600 kB went through a 1 MB/s cap in %s", elapsed)
	}
}
