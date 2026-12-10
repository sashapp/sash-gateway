package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/revocation"
)

// revoked is a fixed set of revoked lease ids.
type revoked map[string]bool

func (r revoked) Revoked(jti string) bool { return r[jti] }

func TestARevokedLeaseIsRefusedAsRevoked(t *testing.T) {
	g := newGatewayWith(t, func(cfg *Config) { cfg.Revocations = revoked{"lease-1": true} })
	token := g.sign(claims(allActions...))

	rec := g.serve(get(t, streamPath, token))

	g.assertRefused(rec, http.StatusUnauthorized, RefusalRevoked)
	if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
		t.Errorf("WWW-Authenticate = %q", got)
	}
}

func TestALeaseNotRevokedIsServed(t *testing.T) {
	g := newGatewayWith(t, func(cfg *Config) { cfg.Revocations = revoked{"lease-2": true} })
	token := g.sign(claims(allActions...))

	if rec := g.serve(get(t, streamPath, token)); rec.Code != http.StatusOK {
		t.Errorf("status = %d, %s = %q", rec.Code, RefusalHeader, rec.Header().Get(RefusalHeader))
	}
}

// TestARevokedLeaseIsRefusedAsRevokedWhateverElseIsWrong checks that revocation is reported ahead
// of scope and expiry, so that a client holding a revoked lease is told to stop rather than to
// fetch a fresh lease.
func TestARevokedLeaseIsRefusedAsRevokedWhateverElseIsWrong(t *testing.T) {
	g := newGatewayWith(t, func(cfg *Config) { cfg.Revocations = revoked{"lease-1": true} })
	token := g.sign(claims(lease.ActionStream))

	for _, target := range []string{"/scene/43/stream", "/scene/" + scene + "/preview", "/graphql"} {
		g.assertRefused(g.serve(get(t, target, token)), http.StatusUnauthorized, RefusalRevoked)
	}
	g.now = issued.Add(lifetime + time.Hour)
	g.assertRefused(g.serve(get(t, streamPath, token)), http.StatusUnauthorized, RefusalRevoked)
}

func TestARevokedLeaseIsDistinguishableFromAnExpiredAndAnInvalidOne(t *testing.T) {
	g := newGatewayWith(t, func(cfg *Config) { cfg.Revocations = revoked{"lease-revoked": true} })
	revokedClaims := claims(allActions...)
	revokedClaims["jti"] = "lease-revoked"
	expiredClaims := claims(allActions...)
	expiredClaims["exp"] = issued.Add(-time.Hour).Unix()
	forged := g.sign(claims(allActions...))
	forged = forged[:len(forged)-4] + "AAAA"

	responses := map[string]*httptest.ResponseRecorder{
		RefusalRevoked: g.serve(get(t, streamPath, g.sign(revokedClaims))),
		RefusalExpired: g.serve(get(t, streamPath, g.sign(expiredClaims))),
		RefusalInvalid: g.serve(get(t, streamPath, forged)),
	}

	bodies := map[string]string{}
	for reason, rec := range responses {
		if got := rec.Header().Get(RefusalHeader); got != reason {
			t.Errorf("%s = %q, want %q", RefusalHeader, got, reason)
		}
		if other, ok := bodies[rec.Body.String()]; ok {
			t.Errorf("%s and %s share the body %q", reason, other, rec.Body)
		}
		bodies[rec.Body.String()] = reason
	}
	if n := g.reached(); n != 0 {
		t.Errorf("%d requests reached StashApp", n)
	}
}

func TestALeaseWithoutAnIDIsInvalid(t *testing.T) {
	g := newGateway(t)
	c := claims(allActions...)
	delete(c, "jti")

	g.assertRefused(g.serve(get(t, streamPath, g.sign(c))), http.StatusUnauthorized, RefusalInvalid)
}

// feedServer serves a revocation feed a test can change or take down.
type feedServer struct {
	server *httptest.Server

	mu      sync.Mutex
	status  int
	body    string
	fetches int
}

func newFeedServer(t *testing.T) *feedServer {
	t.Helper()
	fs := &feedServer{status: http.StatusOK, body: `{"revoked":[]}`}
	fs.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		fs.fetches++
		w.WriteHeader(fs.status)
		_, _ = io.WriteString(w, fs.body)
	}))
	t.Cleanup(fs.server.Close)
	return fs
}

func (fs *feedServer) serve(status int, body string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.status, fs.body = status, body
}

func (fs *feedServer) fetchCount() int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.fetches
}

// run starts a revocation.Feed over fs, stopped when the test ends, and waits for its first fetch.
func (fs *feedServer) run(t *testing.T) *revocation.Feed {
	t.Helper()
	u, err := url.Parse(fs.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	feed := revocation.NewFeed(u, fs.server.Client(), slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go feed.Run(ctx)
	waitFor(t, func() bool { return fs.fetchCount() > 0 })
	return feed
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

// The feed keeps a revocation by the real clock, not the test gateway's, so the one it serves here
// expires an hour from now rather than when the test lease does: a fixed date would be dropped by
// the feed as soon as it had passed.
func TestALeaseOnTheFeedIsRefusedOnceTheGatewayHasFetchedIt(t *testing.T) {
	fs := newFeedServer(t)
	fs.serve(http.StatusOK, `{"revoked":[{"jti":"lease-1","exp":`+strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)+`}]}`)
	feed := fs.run(t)
	waitFor(t, func() bool { return feed.Revoked("lease-1") })
	g := newGatewayWith(t, func(cfg *Config) { cfg.Revocations = feed })

	g.assertRefused(g.serve(get(t, streamPath, g.sign(claims(allActions...)))), http.StatusUnauthorized, RefusalRevoked)
}

// TestALeaseIsServedOnItsSignatureWhileTheFeedIsFailing runs the gateway with a feed that has
// never been fetched successfully. That a failure keeps what was already held is the feed's own
// test.
func TestALeaseIsServedOnItsSignatureWhileTheFeedIsFailing(t *testing.T) {
	fs := newFeedServer(t)
	fs.serve(http.StatusServiceUnavailable, ``)
	feed := fs.run(t)
	g := newGatewayWith(t, func(cfg *Config) { cfg.Revocations = feed })

	rec := g.serve(get(t, streamPath, g.sign(claims(allActions...))))

	if rec.Code != http.StatusOK || rec.Body.String() != "media" {
		t.Errorf("status = %d, %s = %q", rec.Code, RefusalHeader, rec.Header().Get(RefusalHeader))
	}
}
