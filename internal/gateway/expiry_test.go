package gateway

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/lease"
)

const streamPath = "/scene/" + scene + "/stream"

func TestAnExpiredLeaseIsRefusedAsExpired(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(allActions...))
	g.now = issued.Add(lifetime + lease.ClockSkew)

	rec := g.serve(get(t, streamPath, token))

	g.assertRefused(rec, http.StatusUnauthorized, RefusalExpired)
	if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
		t.Errorf("WWW-Authenticate = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
}

// TestAnExpiredLeaseIsDistinguishableFromAnInvalidOne sends the same request with an expired lease
// and with a forged one, and checks that a client can tell the two refusals apart from the
// response alone, and from nothing but the reason header.
func TestAnExpiredLeaseIsDistinguishableFromAnInvalidOne(t *testing.T) {
	g := newGateway(t)
	expired := g.sign(claims(allActions...))
	g.now = issued.Add(lifetime + time.Hour)
	fresh := claims(allActions...)
	fresh["exp"] = g.now.Add(lifetime).Unix()
	forged := g.sign(fresh)
	forged = forged[:len(forged)-4] + "AAAA"

	exp := g.serve(get(t, streamPath, expired))
	inv := g.serve(get(t, streamPath, forged))

	if exp.Header().Get(RefusalHeader) != RefusalExpired || inv.Header().Get(RefusalHeader) != RefusalInvalid {
		t.Fatalf("reasons = %q and %q, want %q and %q",
			exp.Header().Get(RefusalHeader), inv.Header().Get(RefusalHeader), RefusalExpired, RefusalInvalid)
	}
	if exp.Body.String() == inv.Body.String() {
		t.Errorf("both refusals have the body %q", exp.Body)
	}
	if len(g.upstream) != 0 {
		t.Errorf("%d requests reached StashApp", len(g.upstream))
	}
}

func TestALeaseIsServedUntilClockSkewPastItsExpiry(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(lease.ActionStream))

	for _, now := range []time.Time{issued, issued.Add(lifetime), issued.Add(lifetime + lease.ClockSkew - time.Second)} {
		g.now = now
		if rec := g.serve(get(t, streamPath, token)); rec.Code != http.StatusOK {
			t.Errorf("at %s: status = %d, %s = %q", now, rec.Code, RefusalHeader, rec.Header().Get(RefusalHeader))
		}
	}
}

// TestExpiryIsCheckedOnEveryRequest uses one lease for a request before its expiry and one after,
// as a player fetching the next range of a stream would.
func TestExpiryIsCheckedOnEveryRequest(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(lease.ActionStream))

	if rec := g.serve(get(t, streamPath, token)); rec.Code != http.StatusOK {
		t.Fatalf("status = %d before expiry", rec.Code)
	}
	g.now = issued.Add(lifetime + lease.ClockSkew)
	g.upstream = nil

	g.assertRefused(g.serve(get(t, streamPath, token)), http.StatusUnauthorized, RefusalExpired)
}

// TestAnExpiredLeaseOutOfScopeIsRefusedAsOutOfScope checks that expiry never hides a refusal a
// fresh lease would not cure: told "expired", a client would ask for another lease in vain.
func TestAnExpiredLeaseOutOfScopeIsRefusedAsOutOfScope(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(lease.ActionStream))
	g.now = issued.Add(lifetime + time.Hour)

	for _, target := range []string{"/scene/43/stream", "/scene/" + scene + "/preview", "/graphql"} {
		g.assertRefused(g.serve(get(t, target, token)), http.StatusForbidden, RefusalOutOfScope)
	}
}

func TestAnExpiredLeaseIsLoggedWithoutTheLease(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(lease.ActionStream))
	g.now = issued.Add(lifetime + time.Hour)

	g.serve(get(t, streamPath, token))

	if !strings.Contains(g.logs.String(), "expired") {
		t.Errorf("the expiry was not logged: %s", g.logs)
	}
	for _, part := range strings.Split(token, ".") {
		if strings.Contains(g.logs.String(), part) {
			t.Errorf("the log contains part of the lease: %s", g.logs)
		}
	}
}
