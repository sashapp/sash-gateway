package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sashapp/sash-gateway/internal/identity"
)

const (
	pairingSecret = "pairing-secret-value"
	challenge     = "AAAAAAAAAAAAAAAAAAAAAA"
)

func serve(t *testing.T, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	return newGateway(t).serve(req)
}

func TestIdentityIsAnsweredWithoutALease(t *testing.T) {
	rec := serve(t, httptest.NewRequestWithContext(t.Context(), http.MethodGet, identity.Path+"?challenge="+challenge, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), identity.Proof(pairingSecret, challenge)) {
		t.Errorf("body %q does not answer the challenge", rec.Body)
	}
}

// TestIdentityIsTheOnlyRouteReachableWithoutALease sends what a stranger would try first: StashApp's
// own routes, the media routes a lease will unlock, the owner's api key, and other spellings of the
// identity path. Every one must be refused without being answered or redirected.
func TestIdentityIsTheOnlyRouteReachableWithoutALease(t *testing.T) {
	tests := []struct {
		method string
		target string
	}{
		{http.MethodGet, "/"},
		{http.MethodPost, "/graphql"},
		{http.MethodGet, "/graphql?query=%7Bversion%7Bversion%7D%7D"},
		{http.MethodGet, "/playground"},
		{http.MethodGet, "/login"},
		{http.MethodGet, "/settings"},
		{http.MethodGet, "/scene/1/stream"},
		{http.MethodGet, "/scene/1/stream.mp4?apikey=key"},
		{http.MethodGet, "/scene/1/preview"},
		{http.MethodGet, "/scene/1/screenshot"},
		{http.MethodGet, "/scene/1/vtt/thumbs"},
		{http.MethodGet, "/scene/1/stream.m3u8"},
		{http.MethodGet, "/plugin/x/javascript"},
		{http.MethodGet, "/.well-known/"},
		{http.MethodGet, identity.Path + "/"},
		{http.MethodGet, identity.Path + "/../../graphql"},
		{http.MethodGet, "/" + identity.Path},
		{http.MethodGet, "/.well-known/sash%2Dgateway?challenge=" + challenge},
		{http.MethodGet, strings.ToUpper(identity.Path) + "?challenge=" + challenge},
		{http.MethodGet, "/./.well-known/sash-gateway?challenge=" + challenge},
		{http.MethodPost, "/scene/1/stream"},
		{http.MethodDelete, "/scene/1"},
	}
	for _, tt := range tests {
		for _, withKey := range []bool{false, true} {
			name := tt.method + " " + tt.target
			if withKey {
				name += " with an api key"
			}
			t.Run(name, func(t *testing.T) {
				req := httptest.NewRequestWithContext(t.Context(), tt.method, tt.target, nil)
				if withKey {
					req.Header.Set("ApiKey", "the-owner-api-key")
				}
				rec := serve(t, req)

				// With the owner pass-through off, as it is by default, an api key is refused
				// without being looked at.
				status, want := http.StatusUnauthorized, RefusalMissing
				if withKey {
					status, want = http.StatusForbidden, RefusalOwnerDisabled
				}
				if rec.Code != status {
					t.Errorf("status = %d, want %d", rec.Code, status)
				}
				if reason := rec.Header().Get(RefusalHeader); reason != want {
					t.Errorf("%s = %q, want %q", RefusalHeader, reason, want)
				}
				if location := rec.Header().Get("Location"); location != "" {
					t.Errorf("redirected to %q", location)
				}
				if strings.Contains(rec.Body.String(), identity.PeerID(pairingSecret)) {
					t.Error("a refused request was answered with the identity")
				}
			})
		}
	}
}
