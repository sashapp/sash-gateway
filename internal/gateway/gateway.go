// Package gateway decides, for every request the gateway receives, whether it may be answered at
// all. It is the single entry point of the gateway's listener.
package gateway

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/sashapp/sash-gateway/internal/identity"
	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/proxy"
)

// RefusalHeader names the reason the gateway refused a request, so that a client can decide from
// the response alone whether a fresh lease would help.
const RefusalHeader = "Sash-Refusal"

// The reasons a request is refused, as RefusalHeader states them.
const (
	// RefusalMissing: the request carried no lease.
	RefusalMissing = "missing"

	// RefusalInvalid: the lease is malformed, names a key the issuer does not publish, or its
	// signature does not verify. Asking for the same lease again will not help.
	RefusalInvalid = "invalid"

	// RefusalOutOfScope: the lease is genuine but was issued for another peer, another scene or
	// other actions, or the request is not one a lease can permit at all.
	RefusalOutOfScope = "out-of-scope"

	// RefusalExpired: the lease is genuine and permits the request, but its expiry has passed. A
	// fresh lease for the same scene will be served.
	RefusalExpired = "expired"
)

// leaseScheme is the authentication scheme a lease is presented with: "Authorization: Bearer
// <lease>". The Authorization header keeps the lease out of access logs and query strings, and
// keeps a shared cache in front of the gateway from storing what it unlocked.
const leaseScheme = "Bearer"

// Config is what the gateway's handler needs.
type Config struct {
	// PairingSecret is the gateway's pairing secret, which the identity endpoint proves and which
	// the gateway's peer id is derived from.
	PairingSecret string

	// Version is the release the gateway was built as.
	Version string

	// Verifier checks that a lease was signed by the issuer.
	Verifier *lease.Verifier

	// StashApp forwards a permitted request to StashApp.
	StashApp http.Handler

	// Logger records refusals, never with the lease or any other credential.
	Logger *slog.Logger

	// Now tells the time leases are checked against for expiry. When nil, it is time.Now.
	Now func() time.Time
}

// New returns the gateway's handler.
//
// The identity endpoint is the one route it answers without credentials. A request carrying a
// lease takes the lease path: the lease must verify, be addressed to this gateway, cover the scene
// the request names, permit the media action it asks for and not have expired, and only then is
// the request forwarded to StashApp, without the lease and with its query rebuilt from the
// parameters that media route accepts. Expiry is checked after scope, so that a
// lease a fresh one could not replace is never reported as merely expired. Every other request is refused with a RefusalHeader
// and reaches nothing behind the gateway. A request carrying an ApiKey header is refused even with
// a lease, so that the owner's credential is never ignored in favour of one.
//
// Paths are matched exactly as received: a request is not cleaned or redirected, so no other
// spelling of a path is ever answered as that path.
func New(cfg Config) http.Handler {
	identityHandler := identity.Handler(cfg.PairingSecret, cfg.Version)
	peer := identity.PeerID(cfg.PairingSecret)
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == identity.Path && r.URL.RawPath == "" {
			identityHandler.ServeHTTP(w, r)
			return
		}
		if len(r.Header.Values(proxy.APIKeyHeader)) > 0 {
			refuse(w, http.StatusUnauthorized, RefusalMissing, "a lease is required")
			return
		}
		token, ok := bearerToken(r.Header)
		if !ok {
			refuse(w, http.StatusUnauthorized, RefusalMissing, "a lease is required")
			return
		}

		payload, err := cfg.Verifier.Verify(r.Context(), token)
		if err != nil {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusUnauthorized, RefusalInvalid, "the lease is invalid")
			return
		}
		claims, err := lease.ParseClaims(payload)
		if err != nil {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusUnauthorized, RefusalInvalid, "the lease is invalid")
			return
		}

		media, err := parseMediaRequest(r)
		if err == nil {
			err = claims.Permit(peer, media.scene, media.action)
		}
		if err != nil {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusForbidden, RefusalOutOfScope, "the lease does not permit this request")
			return
		}
		if err := claims.CheckExpiry(now()); err != nil {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusUnauthorized, RefusalExpired, "the lease has expired")
			return
		}

		r.Header.Del("Authorization")
		r.URL.RawQuery = media.query
		r.URL.ForceQuery = false
		cfg.StashApp.ServeHTTP(w, r)
	})
}

// bearerToken returns the lease of a request that carries exactly one Authorization header of the
// Bearer scheme, whose scheme name is matched without regard to case as HTTP requires.
func bearerToken(h http.Header) (string, bool) {
	values := h.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, leaseScheme) || token == "" {
		return "", false
	}
	return token, true
}

// refuse answers a refused request with status, the reason in RefusalHeader and a short
// explanation. A 401 and a 403 also carry the Bearer challenge HTTP and RFC 6750 call for.
func refuse(w http.ResponseWriter, status int, reason, explanation string) {
	switch reason {
	case RefusalMissing:
		w.Header().Set("WWW-Authenticate", leaseScheme)
	case RefusalInvalid, RefusalExpired:
		w.Header().Set("WWW-Authenticate", leaseScheme+` error="invalid_token"`)
	case RefusalOutOfScope:
		w.Header().Set("WWW-Authenticate", leaseScheme+` error="insufficient_scope"`)
	}
	w.Header().Set(RefusalHeader, reason)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, explanation, status)
}
