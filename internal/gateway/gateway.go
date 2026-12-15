// Package gateway decides, for every request the gateway receives, whether it may be answered at
// all. It is the single entry point of the gateway's listener.
package gateway

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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

	// RefusalKeysUnavailable: the lease names a key the gateway does not hold, and the gateway
	// could not fetch the issuer's keys to learn whether it is one of them. The same lease may be
	// served once it can; Retry-After says when to ask again.
	RefusalKeysUnavailable = "keys-unavailable"

	// RefusalCapacity: the lease would be served, but the gateway is at the cap its sharer set on
	// simultaneous streams. It is served again once a stream ends.
	RefusalCapacity = "capacity"
)

// LibraryPath is the library route: the one route a library token is accepted on, and on which
// nothing else is.
const LibraryPath = "/.well-known/sash-gateway/library"

// RequestReadTimeout bounds how long a client may take to send the rest of its request, its body
// included, until the gateway has accepted its lease or api key. Without it a client that sends
// headers and then nothing could hold a connection open forever.
const RequestReadTimeout = 15 * time.Second

// IdleWriteTimeout is how long one write of a lease-path response may block on a client that has
// stopped reading before its connection is closed, so that a stalled client cannot hold a stream
// slot forever.
const IdleWriteTimeout = time.Minute

// keysRetryAfter is the Retry-After of a RefusalKeysUnavailable, in seconds: the interval at which
// an unknown key prompts the issuer's keys to be fetched again.
const keysRetryAfter = "60"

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

	// StashApp forwards a permitted request on a lease to StashApp.
	StashApp http.Handler

	// OwnerStashApp forwards a request on the owner pass-through to StashApp, telling it the
	// address the owner reached the gateway by. It is only used when Owner is set.
	OwnerStashApp http.Handler

	// Library answers the library route once its library token has been accepted, or is nil to
	// answer it 404 after the token has been checked all the same.
	Library http.Handler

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

	// ReadTimeout is RequestReadTimeout, or another bound when not zero.
	ReadTimeout time.Duration

	// IdleWriteTimeout is the package's IdleWriteTimeout, or another bound when not zero.
	IdleWriteTimeout time.Duration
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
// expired, and only then is the request forwarded to StashApp, without the lease and with its
// query rebuilt from the parameters that media route accepts. Revocation is checked before scope and expiry, because a
// revoked lease is refused whatever it asks for, and expiry after scope, so that a lease a fresh
// one could not replace is never reported as merely expired.
//
// A request that passes is then admitted against the lease's own limits and the sharer's stream
// cap, and its response is metered: it draws on the lease's byte allowance, is shaped to the
// sharer's bandwidth, and is cut off, its connection aborted, at the byte where the allowance runs
// out, so that the client sees a failed transfer rather than a short one. A response is also cut
// off once its lease expires or is revoked, and when its client stops reading for
// IdleWriteTimeout, so that no response outlives the lease that admitted it.
//
// Until a request's lease or api key has been accepted, the client has RequestReadTimeout to send
// all of it.
//
// A request carrying an ApiKey header takes the owner path instead, whether or not it also carries
// a lease, so that the owner's credential is never ignored in favour of one. When the sharer has
// enabled the pass-through and the key is the configured one, the request is forwarded to StashApp
// as it is, with no allowlist, limit or cap; otherwise it is refused and nothing is forwarded.
//
// The library route is decided before either path: it is answered only on a library token, which
// must verify, not have been revoked, be addressed to this gateway and not have expired, and is
// refused to a lease, to an api key and to every other request. A library token is refused on every
// other route, as a token stating a "use" is never read as a lease.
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
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = RequestReadTimeout
	}
	if cfg.IdleWriteTimeout == 0 {
		cfg.IdleWriteTimeout = IdleWriteTimeout
	}
	limiter := limits.NewLimiter(cfg.MaxStreams)
	stashAppWarning := &rateLimitedLog{logger: cfg.Logger, every: time.Minute}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(cfg.ReadTimeout))
		if r.URL.Path == identity.Path && r.URL.RawPath == "" {
			identityHandler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == LibraryPath && r.URL.RawPath == "" {
			serveLibrary(cfg, peer, now, w, r)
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
		if errors.Is(err, lease.ErrKeysUnavailable) {
			cfg.Logger.Warn("refused a lease", "path", r.URL.Path, "error", err)
			w.Header().Set("Retry-After", keysRetryAfter)
			refuse(w, http.StatusServiceUnavailable, RefusalKeysUnavailable, "the issuer's keys could not be fetched; try again later")
			return
		}
		if err != nil {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusUnauthorized, RefusalInvalid, "the lease is invalid")
			return
		}
		claims, err := lease.ParseClaims(payload)
		if errors.Is(err, lease.ErrOutOfScope) {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusForbidden, RefusalOutOfScope, "the lease does not permit this request")
			return
		}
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
		at := now()
		if err := claims.CheckExpiry(at); err != nil {
			cfg.Logger.Info("refused a lease", "path", r.URL.Path, "error", err)
			refuse(w, http.StatusUnauthorized, RefusalExpired, "the lease has expired")
			return
		}

		until := claims.Expiry.Add(lease.ClockSkew)
		ticket, err := limiter.Acquire(limits.Lease{
			ID:       claims.ID,
			Bytes:    claims.Limits.Bytes,
			Requests: claims.Limits.Requests,
			Until:    until,
		}, media.action == lease.ActionStream, at)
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

		_ = rc.SetReadDeadline(time.Time{})
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
		r.Header.Del("Authorization")
		r.URL.RawQuery = media.query
		r.URL.ForceQuery = false
		metered := &meteredWriter{
			ResponseWriter: w,
			ctx:            r.Context(),
			ticket:         ticket,
			bandwidth:      cfg.Bandwidth,
			idle:           cfg.IdleWriteTimeout,
			remaining:      func() time.Duration { return until.Sub(now()) },
			revoked: func() bool {
				return cfg.Revocations != nil && cfg.Revocations.Revoked(claims.ID)
			},
			onStatus: func(status int, h http.Header) {
				if isStashAppRefusal(status, h) {
					stashAppWarning.warn("StashApp refused the gateway; check that SASH_GATEWAY_STASHAPP_API_KEY is StashApp's current api key",
						"status", status)
				}
			},
		}
		defer func() {
			if metered.cut != nil {
				cfg.Logger.Info("cut off a response", "path", r.URL.Path, "error", metered.cut)
			}
		}()
		cfg.StashApp.ServeHTTP(metered, r)
		if metered.cut != nil {
			panic(http.ErrAbortHandler)
		}
	})
}

// serveLibrary answers a request on the library route: it hands it to cfg.Library once it carries
// a library token addressed to peer that is genuine, not revoked and current at now(), and refuses
// it otherwise with the same reasons a lease is refused for, so that a client tells an expired
// token, which a fresh one replaces, from one that will not be served.
//
// An api key is refused here without being looked at, whether or not the owner pass-through is
// enabled: the library is read with a library token alone. Nothing the request carries is passed
// on, and nothing reaches StashApp but what cfg.Library asks of it.
func serveLibrary(cfg Config, peer string, now func() time.Time, w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values(proxy.APIKeyHeader)) > 0 {
		cfg.Logger.Info("refused an api key", "path", r.URL.Path, "error", "the library is read with a library token only")
		refuse(w, http.StatusForbidden, RefusalOutOfScope, "the library is read with a library token only")
		return
	}
	token, ok := bearerToken(r.Header)
	if !ok {
		refuse(w, http.StatusUnauthorized, RefusalMissing, "a library token is required")
		return
	}
	payload, err := cfg.Verifier.Verify(r.Context(), token)
	if errors.Is(err, lease.ErrKeysUnavailable) {
		cfg.Logger.Warn("refused a library token", "path", r.URL.Path, "error", err)
		w.Header().Set("Retry-After", keysRetryAfter)
		refuse(w, http.StatusServiceUnavailable, RefusalKeysUnavailable, "the issuer's keys could not be fetched; try again later")
		return
	}
	if err != nil {
		cfg.Logger.Info("refused a library token", "path", r.URL.Path, "error", err)
		refuse(w, http.StatusUnauthorized, RefusalInvalid, "the library token is invalid")
		return
	}
	claims, err := lease.ParseLibraryClaims(payload)
	if err == nil && cfg.Revocations != nil && cfg.Revocations.Revoked(claims.ID) {
		cfg.Logger.Info("refused a library token", "path", r.URL.Path, "error", "the issuer has revoked it")
		refuse(w, http.StatusUnauthorized, RefusalRevoked, "the library token has been revoked")
		return
	}
	if err == nil {
		err = claims.Permit(peer)
	}
	switch {
	case errors.Is(err, lease.ErrOutOfScope):
		cfg.Logger.Info("refused a library token", "path", r.URL.Path, "error", err)
		refuse(w, http.StatusForbidden, RefusalOutOfScope, "the token does not permit reading the library")
		return
	case err != nil:
		cfg.Logger.Info("refused a library token", "path", r.URL.Path, "error", err)
		refuse(w, http.StatusUnauthorized, RefusalInvalid, "the library token is invalid")
		return
	}
	if err := claims.CheckExpiry(now()); err != nil {
		cfg.Logger.Info("refused a library token", "path", r.URL.Path, "error", err)
		refuse(w, http.StatusUnauthorized, RefusalExpired, "the library token has expired")
		return
	}
	if cfg.Library == nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "this gateway does not serve its library", http.StatusNotFound)
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	r.Header.Del("Authorization")
	cfg.Library.ServeHTTP(w, r)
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
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		cfg.OwnerStashApp.ServeHTTP(w, r)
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

// isStashAppRefusal reports whether a response StashApp gave a permitted lease-path request means
// it did not accept the gateway: a 401 or 403, or a redirect to its login page.
func isStashAppRefusal(status int, h http.Header) bool {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return true
	case status >= 300 && status < 400:
		loc, err := url.Parse(h.Get("Location"))
		return err == nil && loc.Path == "/login"
	}
	return false
}

// rateLimitedLog logs a warning at most once per interval, so that a misconfiguration every request
// runs into is reported without flooding the log.
type rateLimitedLog struct {
	logger *slog.Logger
	every  time.Duration

	mu   sync.Mutex
	last time.Time
}

func (l *rateLimitedLog) warn(msg string, args ...any) {
	l.mu.Lock()
	now := time.Now()
	due := l.last.IsZero() || now.Sub(l.last) >= l.every
	if due {
		l.last = now
	}
	l.mu.Unlock()
	if due {
		l.logger.Warn(msg, args...)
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
