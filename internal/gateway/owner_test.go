package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/limits"
	"github.com/sashapp/sash-gateway/internal/owner"
)

const ownerKey = "the-owner-api-key"

// ownerGateway is a test gateway with the owner pass-through enabled for ownerKey, whose throttle
// runs on a clock the test advances by hand.
type ownerGateway struct {
	*testGateway
	clock *time.Time
}

func newOwnerGateway(t *testing.T, trusted []netip.Prefix, configure func(*Config)) *ownerGateway {
	t.Helper()
	clock := issued
	g := newGatewayWith(t, func(cfg *Config) {
		cfg.Owner = owner.NewGuard(ownerKey, trusted, func() time.Time { return clock })
		configure(cfg)
	})
	return &ownerGateway{testGateway: g, clock: &clock}
}

// ownerRequest returns a request from the client at addr presenting key.
func ownerRequest(t *testing.T, method, target, key, addr string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	req.Header.Set("ApiKey", key)
	req.RemoteAddr = addr + ":40000"
	return req
}

// assertOwnerRefused checks that rec refused an owner request for reason, and that nothing reached
// StashApp.
func (g *testGateway) assertOwnerRefused(rec *httptest.ResponseRecorder, status int, reason string) {
	g.t.Helper()
	if rec.Code != status || rec.Header().Get(RefusalHeader) != reason {
		g.t.Errorf("status %d, %s %q; want %d, %q", rec.Code, RefusalHeader, rec.Header().Get(RefusalHeader), status, reason)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		g.t.Errorf("Cache-Control = %q", got)
	}
	if n := g.reached(); n != 0 {
		g.t.Errorf("%d requests reached StashApp", n)
	}
}

func TestTheOwnerIsForwardedToStashAppUnchanged(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	tests := []struct {
		method, target, body string
	}{
		{http.MethodPost, "/graphql", `{"query":"{ findScenes { count } }"}`},
		{http.MethodPost, "/graphql", `{"query":"mutation { sceneDestroy(input: {id: \"1\"}) }"}`},
		{http.MethodGet, "/graphql?query=%7Bversion%7Bversion%7D%7D", ""},
		{http.MethodGet, "/scene/1/stream.m3u8?resolution=ORIGINAL", ""},
		{http.MethodGet, "/scene/43/stream", ""},
		{http.MethodGet, "/settings", ""},
		{http.MethodDelete, "/scene/1", ""},
		{http.MethodGet, "/scene/1//stream?a=1&a=2;b", ""},
	}
	for i, tt := range tests {
		req := httptest.NewRequestWithContext(t.Context(), tt.method, tt.target, strings.NewReader(tt.body))
		req.Header.Set("ApiKey", ownerKey)
		req.Header.Set("Content-Type", "application/json")

		rec := g.serve(req)

		if rec.Code != http.StatusOK || rec.Body.String() != "media" {
			t.Errorf("%s %s: status = %d, body %q", tt.method, tt.target, rec.Code, rec.Body)
			continue
		}
		up := g.upstream[i]
		if up.Method != tt.method || up.URL.RequestURI() != tt.target {
			t.Errorf("StashApp was asked for %s %s, want %s %s", up.Method, up.URL.RequestURI(), tt.method, tt.target)
		}
		if body, _ := io.ReadAll(up.Body); string(body) != tt.body {
			t.Errorf("%s %s: StashApp received the body %q", tt.method, tt.target, body)
		}
		if up.Header.Get("ApiKey") != ownerKey || up.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s %s: StashApp received the headers %v", tt.method, tt.target, up.Header)
		}
	}
}

func TestTheOwnerIsRefusedWhileThePassThroughIsDisabled(t *testing.T) {
	g := newGateway(t)
	for _, req := range []*http.Request{
		ownerRequest(t, http.MethodPost, "/graphql", ownerKey, "198.51.100.9"),
		ownerRequest(t, http.MethodGet, streamPath, ownerKey, "198.51.100.9"),
		ownerRequest(t, http.MethodGet, streamPath, "a-wrong-key", "198.51.100.9"),
	} {
		rec := g.serve(req)
		g.assertOwnerRefused(rec, http.StatusForbidden, RefusalOwnerDisabled)
		if got := rec.Header().Get("WWW-Authenticate"); got != "" {
			t.Errorf("WWW-Authenticate = %q, want none", got)
		}
	}
}

func TestAnApiKeyBesideAValidLeaseIsRefusedWhileThePassThroughIsDisabled(t *testing.T) {
	g := newGateway(t)
	req := get(t, streamPath, g.sign(claims(allActions...)))
	req.Header.Set("ApiKey", ownerKey)

	g.assertOwnerRefused(g.serve(req), http.StatusForbidden, RefusalOwnerDisabled)
}

func TestAWrongApiKeyIsRefused(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	for _, key := range []string{"a-wrong-key", ownerKey + "x", ownerKey[:len(ownerKey)-1], "", strings.ToUpper(ownerKey)} {
		rec := g.serve(ownerRequest(t, http.MethodPost, "/graphql", key, "198.51.100.9"))
		g.assertOwnerRefused(rec, http.StatusUnauthorized, RefusalWrongAPIKey)
		if got := rec.Header().Get("WWW-Authenticate"); got != "ApiKey" {
			t.Errorf("WWW-Authenticate = %q", got)
		}
		*g.clock = g.clock.Add(time.Hour)
	}
}

func TestAWrongApiKeyIsRefusedEvenBesideAValidLease(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	req := get(t, streamPath, g.sign(claims(allActions...)))
	req.Header.Set("ApiKey", "a-wrong-key")

	g.assertOwnerRefused(g.serve(req), http.StatusUnauthorized, RefusalWrongAPIKey)
}

func TestTheRightApiKeyBesideAWrongOneIsRefused(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	for _, keys := range [][]string{{ownerKey, "a-wrong-key"}, {"a-wrong-key", ownerKey}, {ownerKey, ownerKey}} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/graphql", nil)
		req.Header["Apikey"] = keys

		g.assertOwnerRefused(g.serve(req), http.StatusUnauthorized, RefusalWrongAPIKey)
	}
}

// TestALeaseDoesNotUnlockThePassThrough sends, with the pass-through on, a valid lease and no api
// key header to routes outside the allowlist, including with the owner's key in the query string,
// which StashApp would accept but the gateway does not.
func TestEachPathForwardsThroughItsOwnForwarder(t *testing.T) {
	var lease, owner int
	g := newOwnerGateway(t, nil, func(cfg *Config) {
		stashApp, ownerStashApp := cfg.StashApp, cfg.OwnerStashApp
		cfg.StashApp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lease++
			stashApp.ServeHTTP(w, r)
		})
		cfg.OwnerStashApp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			owner++
			ownerStashApp.ServeHTTP(w, r)
		})
	})

	if rec := g.serve(ownerRequest(t, http.MethodGet, "/scene/"+scene+"/stream", ownerKey, "198.51.100.1")); rec.Code != http.StatusOK {
		t.Fatalf("owner request: status %d", rec.Code)
	}
	if lease != 0 || owner != 1 {
		t.Errorf("the owner's request went through the lease forwarder %d and the owner's %d times, want 0 and 1", lease, owner)
	}
	if rec := g.serve(get(t, "/scene/"+scene+"/stream", g.sign(claims(allActions...)))); rec.Code != http.StatusOK {
		t.Fatalf("lease request: status %d", rec.Code)
	}
	if lease != 1 || owner != 1 {
		t.Errorf("the lease's request went through the lease forwarder %d and the owner's %d times, want 1 and 0", lease, owner-1)
	}
}

func TestALeaseDoesNotUnlockThePassThrough(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	token := g.sign(claims(allActions...))
	for _, target := range []string{
		"/graphql",
		"/graphql?apikey=" + ownerKey,
		"/settings",
		"/scene/" + scene + "/stream.m3u8",
		"/scene/" + scene + "/stream?apikey=" + ownerKey,
	} {
		g.assertRefused(g.serve(get(t, target, token)), http.StatusForbidden, RefusalOutOfScope)
	}
	g.assertRefused(g.serve(get(t, "/graphql?apikey="+ownerKey, "")), http.StatusUnauthorized, RefusalMissing)
}

func TestRepeatedWrongApiKeysAreThrottled(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	attacker := "203.0.113.7"

	for range owner.FreeFailures + 1 {
		g.assertOwnerRefused(g.serve(ownerRequest(t, http.MethodPost, "/graphql", "a-wrong-key", attacker)),
			http.StatusUnauthorized, RefusalWrongAPIKey)
	}
	rec := g.serve(ownerRequest(t, http.MethodPost, "/graphql", ownerKey, attacker))
	g.assertOwnerRefused(rec, http.StatusTooManyRequests, RefusalThrottled)
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}

	*g.clock = g.clock.Add(owner.FirstLockout)
	if rec := g.serve(ownerRequest(t, http.MethodPost, "/graphql", ownerKey, attacker)); rec.Code != http.StatusOK {
		t.Errorf("once the lockout ended, the right key was refused with %d", rec.Code)
	}
}

func TestAThrottledClientDoesNotLockOutAnother(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	for range owner.FreeFailures + 1 {
		g.serve(ownerRequest(t, http.MethodPost, "/graphql", "a-wrong-key", "203.0.113.7"))
	}

	if rec := g.serve(ownerRequest(t, http.MethodPost, "/graphql", ownerKey, "198.51.100.9")); rec.Code != http.StatusOK {
		t.Errorf("the owner was refused with %d while another client was throttled", rec.Code)
	}
}

// TestAnAttackerBehindTheSharersProxyDoesNotLockOutTheOwner runs the gateway behind a trusted
// reverse proxy, through which both the owner and an attacker arrive from the same address.
func TestAnAttackerBehindTheSharersProxyDoesNotLockOutTheOwner(t *testing.T) {
	g := newOwnerGateway(t, []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}, func(*Config) {})
	via := func(key, client string) *http.Request {
		req := ownerRequest(t, http.MethodPost, "/graphql", key, "172.18.0.2")
		req.Header.Set("X-Forwarded-For", client)
		return req
	}
	for range owner.FreeFailures + 1 {
		g.serve(via("a-wrong-key", "203.0.113.7"))
	}
	g.assertOwnerRefused(g.serve(via(ownerKey, "203.0.113.7")), http.StatusTooManyRequests, RefusalThrottled)

	if rec := g.serve(via(ownerKey, "198.51.100.9")); rec.Code != http.StatusOK {
		t.Errorf("the owner was refused with %d while an attacker behind the same proxy was throttled", rec.Code)
	}
}

func TestNoApiKeyIsLogged(t *testing.T) {
	g := newOwnerGateway(t, nil, func(*Config) {})
	for range owner.FreeFailures + 2 {
		g.serve(ownerRequest(t, http.MethodPost, "/graphql", "a-presented-key", "203.0.113.7"))
	}
	g.serve(ownerRequest(t, http.MethodPost, "/graphql", ownerKey, "198.51.100.9"))

	for _, key := range []string{"a-presented-key", ownerKey} {
		if strings.Contains(g.logs.String(), key) {
			t.Errorf("the log contains %q:\n%s", key, g.logs)
		}
	}
	if !strings.Contains(g.logs.String(), "203.0.113.7") {
		t.Errorf("the refusals do not name the client:\n%s", g.logs)
	}
}

// TestTheSharersStreamCapDoesNotApplyToTheOwner fills the stream cap with a lease and checks the
// owner still streams, then checks the owner's stream takes no slot from a lease.
func TestTheSharersStreamCapDoesNotApplyToTheOwner(t *testing.T) {
	g := newOwnerGateway(t, nil, func(cfg *Config) { cfg.MaxStreams = 1 })
	h := g.holdRequests()
	h.start(get(t, streamPath, g.streamingLease("lease-1")))
	g.assertRefusedNow(get(t, streamPath, g.streamingLease("lease-2")), http.StatusServiceUnavailable, RefusalCapacity)

	h.start(ownerRequest(t, http.MethodGet, streamPath, ownerKey, "198.51.100.9"))
	h.start(ownerRequest(t, http.MethodGet, "/scene/43/stream", ownerKey, "198.51.100.9"))
	h.release()

	h = g.holdRequests()
	h.start(ownerRequest(t, http.MethodGet, streamPath, ownerKey, "198.51.100.9"))
	h.start(get(t, streamPath, g.streamingLease("lease-3")))
	h.release()
}

func TestTheSharersBandwidthDoesNotApplyToTheOwner(t *testing.T) {
	g := newOwnerGateway(t, nil, func(cfg *Config) { cfg.Bandwidth = limits.NewShaper(1000) })
	g.body = bytes.Repeat([]byte("m"), 1<<20)

	start := time.Now()
	rec := g.serve(ownerRequest(t, http.MethodGet, streamPath, ownerKey, "198.51.100.9"))

	if rec.Code != http.StatusOK || rec.Body.Len() != 1<<20 {
		t.Fatalf("status = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("1 MiB took %s at a 1000 B/s cap", elapsed)
	}
}
