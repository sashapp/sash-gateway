package gateway

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/identity"
	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/library"
	"github.com/sashapp/sash-gateway/internal/owner"
)

// libraryGateway is a test gateway whose library route answers "library" and records the requests
// handed to it.
type libraryGateway struct {
	*testGateway
	served []*http.Request
}

func newLibraryGateway(t *testing.T, configure func(*Config)) *libraryGateway {
	t.Helper()
	lg := &libraryGateway{}
	lg.testGateway = newGatewayWith(t, func(cfg *Config) {
		cfg.Library = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lg.served = append(lg.served, r.Clone(r.Context()))
			_, _ = w.Write([]byte("library"))
		})
		configure(cfg)
	})
	return lg
}

// libraryClaims returns the claims of a library token addressed to this gateway.
func libraryClaims() map[string]any {
	return map[string]any{
		"jti":  "library-1",
		"sub":  "account-1",
		"peer": identity.PeerID(pairingSecret),
		"use":  lease.LibraryUse,
		"iat":  issued.Unix(),
		"exp":  issued.Add(10 * time.Minute).Unix(),
	}
}

// assertNotServed checks that the library handler was not reached.
func (lg *libraryGateway) assertNotServed() {
	lg.t.Helper()
	if len(lg.served) != 0 {
		lg.t.Errorf("the library was served %d times", len(lg.served))
	}
}

// share/media-gateway, "Owner reads the library": a library token addressed to the gateway is
// answered the library, and the token goes no further.
func TestALibraryTokenReadsTheLibrary(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	token := g.sign(libraryClaims())

	rec := g.serve(get(t, LibraryPath, token))

	if rec.Code != http.StatusOK || rec.Body.String() != "library" {
		t.Fatalf("status = %d, body %q, %s = %q", rec.Code, rec.Body, RefusalHeader, rec.Header().Get(RefusalHeader))
	}
	if len(g.served) != 1 || g.served[0].Header.Get("Authorization") != "" {
		t.Errorf("the library handler was handed %d requests, the token still on them", len(g.served))
	}
	if n := g.reached(); n != 0 {
		t.Errorf("%d requests reached StashApp", n)
	}
}

// share/media-gateway, "A library token is presented on a media or GraphQL route": it is refused
// there and nothing is forwarded, so reading the library never grants playback.
func TestALibraryTokenIsRefusedOnEveryOtherRoute(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	token := g.sign(libraryClaims())

	targets := []string{"/graphql", "/graphql?query=%7BfindScenes%7Bcount%7D%7D", "/", "/scene/" + scene}
	for _, route := range allowlisted {
		targets = append(targets, route.target)
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			g.assertRefused(g.serve(get(t, target, token)), http.StatusForbidden, RefusalOutOfScope)
		})
	}
	post := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/graphql", nil)
	post.Header.Set("Authorization", "Bearer "+token)
	g.assertRefused(g.serve(post), http.StatusForbidden, RefusalOutOfScope)
	g.assertNotServed()
}

// A token stating a use is refused on a media route even when it carries everything a lease does.
func TestATokenStatingAUseIsNeverReadAsALease(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	for _, use := range []any{lease.LibraryUse, "stream", nil} {
		c := claims(allActions...)
		c["use"] = use
		g.assertRefused(g.serve(get(t, streamPath, g.sign(c))), http.StatusForbidden, RefusalOutOfScope)
	}
}

// share/media-gateway, "A lease is presented on the library route": a lease of any scene is refused
// there, so that no viewer can enumerate the library.
func TestALeaseIsRefusedOnTheLibraryRoute(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})

	g.assertRefused(g.serve(get(t, LibraryPath, g.sign(claims(allActions...)))), http.StatusForbidden, RefusalOutOfScope)
	g.assertNotServed()
}

// share/media-gateway, "A library token for another peer": one sharer's token cannot read another
// sharer's library.
func TestALibraryTokenForAnotherPeerIsRefused(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	c := libraryClaims()
	c["peer"] = identity.PeerID("another-pairing-secret")

	g.assertRefused(g.serve(get(t, LibraryPath, g.sign(c))), http.StatusForbidden, RefusalOutOfScope)
	g.assertNotServed()
}

// The library route is refused to every request without a library token, the owner's api key
// included, whether or not the owner pass-through is enabled.
func TestTheLibraryRouteIsRefusedWithoutALibraryToken(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	g.assertRefused(g.serve(get(t, LibraryPath, "")), http.StatusUnauthorized, RefusalMissing)

	for _, enabled := range []bool{false, true} {
		og := newOwnerGateway(t, []netip.Prefix{}, func(*Config) {})
		if !enabled {
			og.testGateway = newGateway(t)
		}
		withKey := ownerRequest(t, http.MethodGet, LibraryPath, ownerKey, "203.0.113.7")
		og.assertRefused(og.serve(withKey), http.StatusForbidden, RefusalOutOfScope)

		both := ownerRequest(t, http.MethodGet, LibraryPath, ownerKey, "203.0.113.7")
		both.Header.Set("Authorization", "Bearer "+og.sign(libraryClaims()))
		og.assertRefused(og.serve(both), http.StatusForbidden, RefusalOutOfScope)
	}
}

func TestALibraryTokenThatDoesNotVerifyIsRefusedAsInvalid(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	forged := signWith(t, g.priv, g.pub, libraryClaims())
	forged = forged[:len(forged)-4] + "AAAA"

	g.assertRefused(g.serve(get(t, LibraryPath, forged)), http.StatusUnauthorized, RefusalInvalid)
	c := libraryClaims()
	delete(c, "jti")
	g.assertRefused(g.serve(get(t, LibraryPath, g.sign(c))), http.StatusUnauthorized, RefusalInvalid)
	g.assertNotServed()
}

// An expired library token is told apart, so the client asks for another rather than giving up.
func TestAnExpiredLibraryTokenIsRefusedAsExpired(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	token := g.sign(libraryClaims())

	g.now = issued.Add(10*time.Minute + lease.ClockSkew)

	g.assertRefused(g.serve(get(t, LibraryPath, token)), http.StatusUnauthorized, RefusalExpired)
	g.assertNotServed()
}

// share/lease-protocol: a library token is revocable through the same feed as a lease.
func TestARevokedLibraryTokenIsRefusedAsRevoked(t *testing.T) {
	g := newLibraryGateway(t, func(cfg *Config) { cfg.Revocations = revoked{"library-1": true} })

	g.assertRefused(g.serve(get(t, LibraryPath, g.sign(libraryClaims()))), http.StatusUnauthorized, RefusalRevoked)
	g.assertNotServed()
}

// Paths are matched exactly, so no other spelling of the library route reaches the library.
func TestOnlyTheExactLibraryPathIsTheLibraryRoute(t *testing.T) {
	g := newLibraryGateway(t, func(*Config) {})
	token := g.sign(libraryClaims())

	for _, target := range []string{LibraryPath + "/", "/.well-known/sash-gateway/%6Cibrary", "/.well-known/sash-gateway/./library", "/.WELL-KNOWN/sash-gateway/library"} {
		rec := g.serve(get(t, target, token))
		if rec.Code == http.StatusOK {
			t.Errorf("%s was answered", target)
		}
	}
	g.assertNotServed()
}

// A gateway without a library handler still checks the token before saying so.
func TestAGatewayWithoutALibraryAnswersNotFoundAfterTheToken(t *testing.T) {
	g := newGateway(t)

	g.assertRefused(g.serve(get(t, LibraryPath, "")), http.StatusUnauthorized, RefusalMissing)
	if rec := g.serve(get(t, LibraryPath, g.sign(libraryClaims()))); rec.Code != http.StatusNotFound {
		t.Errorf("status = %d", rec.Code)
	}
}

// share/media-gateway, "The gateway answers its owner's library on a library token": the real
// library handler answers behind the token, with the owner pass-through off and on, and nothing but
// its own query reaches StashApp.
func TestTheLibraryIsAnsweredWithOrWithoutTheOwnerPassThrough(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var reached []*http.Request
		stashApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = append(reached, r.Clone(r.Context()))
			_, _ = w.Write([]byte(`{"data":{"findScenes":{"count":1,"scenes":[{"id":"42","stash_ids":[{"endpoint":"https://stashdb.org/graphql","stash_id":"5b0d1a7c-0000-4000-8000-000000000001"}],"files":[{"video_codec":"h264","audio_codec":"aac","format":"mp4","width":1,"height":1,"duration":1,"size":1}],"performers":[],"tags":[]}]}}}`))
		}))
		base, _ := url.Parse(stashApp.URL)
		g := newGatewayWith(t, func(cfg *Config) {
			cfg.Library = library.New(base, ownerKey, stashApp.Client(), slog.New(slog.DiscardHandler))
			if enabled {
				cfg.Owner = owner.NewGuard(ownerKey, nil, nil)
			}
		})

		rec := g.serve(get(t, LibraryPath+"?page=1", g.sign(libraryClaims())))
		stashApp.Close()

		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stashDbScene":"5b0d1a7c-0000-4000-8000-000000000001"`) {
			t.Errorf("pass-through %v: status = %d, body %q", enabled, rec.Code, rec.Body)
		}
		if len(reached) != 1 || reached[0].URL.Path != "/graphql" || reached[0].Header.Get("Authorization") != "" {
			t.Errorf("pass-through %v: StashApp was reached %d times", enabled, len(reached))
		}
		if n := g.reached(); n != 0 {
			t.Errorf("pass-through %v: %d requests went through the media proxy", enabled, n)
		}
	}
}
