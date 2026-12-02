// Package gateway decides, for every request the gateway receives, whether it may be answered at
// all. It is the single entry point of the gateway's listener.
package gateway

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sashapp/sash-gateway/internal/identity"
	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/limits"
	"github.com/sashapp/sash-gateway/internal/owner"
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

	// RefusalRevoked: the lease is genuine, but the issuer has revoked it, because the lease was
	// compromised or this gateway's peer was suspended or withdrawn. Asking for another lease will
	// not help.
	RefusalRevoked = "revoked"

	// RefusalExpired: the lease is genuine and permits the request, but its expiry has passed. A
	// fresh lease for the same scene will be served.
	RefusalExpired = "expired"

	// RefusalOverLimit: the lease is genuine, current and permits the request, but it has
	// transferred all the bytes it allows or has as many requests in flight as it permits.
	RefusalOverLimit = "over-limit"

	// RefusalOwnerDisabled: the request carried an api key, but the sharer has not enabled the
	// owner pass-through. The key was not looked at.
	RefusalOwnerDisabled = "owner-disabled"

	// RefusalWrongAPIKey: the request carried an api key that is not the one the gateway was
	// configured with, or more than one.
	RefusalWrongAPIKey = "wrong-api-key"

	// RefusalThrottled: the client has presented wrong api keys too often, and must wait for as
	// many seconds as Retry-After states before its key is looked at again.
	RefusalThrottled = "throttled"

	// RefusalCapacity: the lease would be served, but the gateway is at the cap its sharer set on
	// simultaneous streams. It is served again once a stream ends.
	RefusalCapacity = "capacity"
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

	// Owner checks the api key of requests on the owner pass-through, or is nil when the sharer
	// has not enabled it.
	Owner *owner.Guard

	// Revocations tells which leases the issuer has revoked, or is nil to serve every lease on its
	// signature alone.
	Revocations Revocations

	// Logger records refusals, never with the lease or any other credential.
	Logger *slog.Logger

	// Now tells the time leases are checked against for expiry. When nil, it is time.Now.
	Now func() time.Time

	// MaxStreams is how many leases may stream at once, or 0 for any number.
	MaxStreams int

	// Bandwidth holds the responses to every lease together to the sharer's rate, or is nil to
	// leave them unshaped.
	Bandwidth *limits.Shaper
}

// Revocations tells which leases the issuer has revoked. revocation.Feed is the one the gateway
// runs with.
type Revocations interface {
	// Revoked reports whether the lease with the id jti has been revoked.
	Revoked(jti string) bool
}

// New returns the gateway's handler.
//
// The identity endpoint is the one route it answers without credentials. A request carrying a
// lease takes the lease path: the lease must verify, not have been revoked, be addressed to this
// gateway, cover the scene the request names, permit the media action it asks for and not have
// expired, and only then is the request forwarded to StashApp, without the lease and with its query rebuilt from the
// parameters that media route accepts. Revocation is checked before scope and expiry, because a
// revoked lease is refused whatever it asks for, and expiry after scope, so that a lease a fresh
// one could not replace is never reported as merely expired.
//
// A request that passes is then admitted against the lease's own limits and the sharer's stream
// cap, and its response is metered: it draws on the lease's byte allowance, is shaped to the
// sharer's bandwidth, and is cut off, its connection aborted, at the byte where the allowance runs
// out, so that the client sees a failed transfer rather than a short one.
//
// A request carrying an ApiKey header takes the owner path instead, whether or not it also carries
// a lease, so that the owner's credential is never ignored in favour of one. When the sharer has
// enabled the pass-through and the key is the configured one, the request is forwarded to StashApp
// as it is, with no allowlist, limit or cap; otherwise it is refused and nothing is forwarded.
//
// Every other request is refused with a RefusalHeader and reaches nothing behind the gateway.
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
	limiter := limits.NewLimiter(cfg.MaxStreams, now)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == identity.Path && r.URL.RawPath == "" {
			identityHandler.ServeHTTP(w, r)
			return
		}
		if len(r.Header.Values(proxy.APIKeyHeader)) > 0 {
			serveOwner(cfg, w, r)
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
		if cfg.Revocations != nil && cfg.Revocations.Revoked(claims.ID) {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", "the issuer has revoked it")
			refuse(w, http.StatusUnauthorized, RefusalRevoked, "the lease has been revoked")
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

		ticket, err := limiter.Acquire(limits.Lease{
			Token:    token,
			Bytes:    claims.Limits.Bytes,
			Requests: claims.Limits.Requests,
			Until:    claims.Expiry.Add(lease.ClockSkew),
		}, media.action == lease.ActionStream)
		switch {
		case errors.Is(err, limits.ErrCapacity):
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusServiceUnavailable, RefusalCapacity, "the gateway is serving as many streams as its sharer permits")
			return
		case err != nil:
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusTooManyRequests, RefusalOverLimit, "the lease is at its limits")
			return
		}
		defer ticket.Release()

		r.Header.Del("Authorization")
		r.URL.RawQuery = media.query
		r.URL.ForceQuery = false
		metered := &meteredWriter{ResponseWriter: w, ctx: r.Context(), ticket: ticket, bandwidth: cfg.Bandwidth}
		defer func() {
			if metered.cut {
				cfg.Logger.Info("cut off a response", "path", r.URL.Path, "error", errAllowanceSpent)
			}
		}()
		cfg.StashApp.ServeHTTP(metered, r)
		if metered.cut {
			panic(http.ErrAbortHandler)
		}
	})
}

// serveOwner answers a request on the owner path: it forwards it to StashApp when the pass-through
// is enabled and the request carries the configured api key, and refuses it otherwise.
func serveOwner(cfg Config, w http.ResponseWriter, r *http.Request) {
	if cfg.Owner == nil {
		cfg.Logger.Info("refused an api key", "path", r.URL.Path, "error", "the owner pass-through is not enabled")
		refuse(w, http.StatusForbidden, RefusalOwnerDisabled, "the owner pass-through is not enabled")
		return
	}
	switch verdict, wait := cfg.Owner.Check(r, proxy.APIKeyHeader); verdict {
	case owner.Match:
		cfg.StashApp.ServeHTTP(w, r)
	case owner.Throttled:
		cfg.Logger.Warn("refused an api key", "path", r.URL.Path, "client", cfg.Owner.ClientAddr(r),
			"error", "too many wrong api keys")
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		refuse(w, http.StatusTooManyRequests, RefusalThrottled, "too many wrong api keys; try again later")
	default:
		cfg.Logger.Warn("refused an api key", "path", r.URL.Path, "client", cfg.Owner.ClientAddr(r),
			"error", "it is not the configured one")
		refuse(w, http.StatusUnauthorized, RefusalWrongAPIKey, "the api key is wrong")
	}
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
	case RefusalInvalid, RefusalRevoked, RefusalExpired:
		w.Header().Set("WWW-Authenticate", leaseScheme+` error="invalid_token"`)
	case RefusalOutOfScope:
		w.Header().Set("WWW-Authenticate", leaseScheme+` error="insufficient_scope"`)
	case RefusalWrongAPIKey:
		w.Header().Set("WWW-Authenticate", proxy.APIKeyHeader)
	}
	w.Header().Set(RefusalHeader, reason)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, explanation, status)
}
