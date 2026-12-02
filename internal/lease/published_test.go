package lease

import (
	"context"
	"crypto/ed25519"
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
)

// issuer serves a key set that a test can change, and counts how often it is fetched.
type issuer struct {
	t      *testing.T
	server *httptest.Server

	mu      sync.Mutex
	status  int
	body    string
	fetches int
}

func newIssuer(t *testing.T, keys ...ed25519.PublicKey) *issuer {
	t.Helper()
	iss := &issuer{t: t, status: http.StatusOK}
	iss.publish(keys...)
	iss.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iss.mu.Lock()
		defer iss.mu.Unlock()
		iss.fetches++
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/keys", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.WriteHeader(iss.status)
		_, _ = io.WriteString(w, iss.body)
	}))
	t.Cleanup(iss.server.Close)
	return iss
}

func (iss *issuer) publish(keys ...ed25519.PublicKey) {
	members := make([]string, len(keys))
	for i, key := range keys {
		members[i] = jwkOf(key, `,"kid":"`+Thumbprint(key)+`","use":"sig","alg":"EdDSA"`)
	}
	iss.serve(http.StatusOK, jwks(members...))
}

func (iss *issuer) serve(status int, body string) {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	iss.status, iss.body = status, body
}

func (iss *issuer) fetchCount() int {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	return iss.fetches
}

// keys returns the issuer's key set at path, read with a clock the test advances by hand.
func (iss *issuer) keys(path string) (*Published, *time.Time) {
	u, err := url.Parse(iss.server.URL + path)
	if err != nil {
		iss.t.Fatal(err)
	}
	p := NewPublished(u, iss.server.Client(), slog.New(slog.DiscardHandler))
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }
	return p, &now
}

func verifies(t *testing.T, v *Verifier, token string) bool {
	t.Helper()
	_, err := v.Verify(t.Context(), token)
	return err == nil
}

func TestPublishedAcceptsAValidLease(t *testing.T) {
	pub, priv := newKey(t)
	iss := newIssuer(t, pub)
	keys, _ := iss.keys("/keys")

	if !verifies(t, NewVerifier(keys), sign(pub, priv, claims)) {
		t.Error("a lease signed with the published key is refused")
	}
}

func TestPublishedFollowsARotatedKeySet(t *testing.T) {
	oldPub, oldPriv := newKey(t)
	newPub, newPriv := newKey(t)
	iss := newIssuer(t, oldPub)
	keys, now := iss.keys("/keys")
	v := NewVerifier(keys)
	oldLease := sign(oldPub, oldPriv, claims)
	newLease := sign(newPub, newPriv, claims)

	if !verifies(t, v, oldLease) {
		t.Fatal("a lease signed with the published key is refused")
	}
	if verifies(t, v, newLease) {
		t.Fatal("a lease signed with a key not yet published is accepted")
	}

	*now = now.Add(MinRefetchInterval)
	iss.publish(oldPub, newPub)
	if !verifies(t, v, newLease) {
		t.Error("a lease signed with a newly published key is refused")
	}
	if !verifies(t, v, oldLease) {
		t.Error("a lease signed with a key still published is refused after rotation")
	}

	iss.publish(newPub)
	if err := keys.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if verifies(t, v, oldLease) {
		t.Error("a lease signed with a key no longer published is accepted")
	}
	if !verifies(t, v, newLease) {
		t.Error("a lease signed with the current key is refused")
	}
}

func TestPublishedRefetchesForAnUnknownKeyAtMostOncePerInterval(t *testing.T) {
	pub, _ := newKey(t)
	otherPub, otherPriv := newKey(t)
	iss := newIssuer(t, pub)
	keys, now := iss.keys("/keys")
	v := NewVerifier(keys)
	unknown := sign(otherPub, otherPriv, claims)

	for range 5 {
		verifies(t, v, unknown)
	}
	if got := iss.fetchCount(); got != 1 {
		t.Errorf("fetched %d times for repeated unknown keys, want 1", got)
	}

	*now = now.Add(MinRefetchInterval - time.Second)
	verifies(t, v, unknown)
	if got := iss.fetchCount(); got != 1 {
		t.Errorf("fetched %d times within the interval, want 1", got)
	}

	*now = now.Add(time.Second)
	verifies(t, v, unknown)
	if got := iss.fetchCount(); got != 2 {
		t.Errorf("fetched %d times once the interval passed, want 2", got)
	}
}

func TestPublishedKeepsVerifyingWhileTheIssuerIsUnreachable(t *testing.T) {
	pub, priv := newKey(t)
	iss := newIssuer(t, pub)
	keys, _ := iss.keys("/keys")
	v := NewVerifier(keys)
	lease := sign(pub, priv, claims)
	if !verifies(t, v, lease) {
		t.Fatal("a lease signed with the published key is refused")
	}

	failures := map[string]func(){
		"server error":   func() { iss.serve(http.StatusInternalServerError, "") },
		"malformed set":  func() { iss.serve(http.StatusOK, `{"keys":`) },
		"empty set":      func() { iss.serve(http.StatusOK, jwks()) },
		"oversized set":  func() { iss.serve(http.StatusOK, `{"keys":[],"pad":"`+strings.Repeat("a", maxKeySetSize)+`"}`) },
		"issuer offline": iss.server.Close,
	}
	for _, name := range []string{"server error", "malformed set", "empty set", "oversized set", "issuer offline"} {
		t.Run(name, func(t *testing.T) {
			failures[name]()
			if err := keys.refresh(t.Context()); err == nil {
				t.Fatal("the refresh succeeded")
			}
			if !verifies(t, v, lease) {
				t.Error("a lease signed with the last fetched key is refused")
			}
		})
	}
}

func TestPublishedRefusesEveryLeaseUntilAFetchSucceeds(t *testing.T) {
	pub, priv := newKey(t)
	iss := newIssuer(t, pub)
	iss.serve(http.StatusServiceUnavailable, "")
	keys, now := iss.keys("/keys")
	v := NewVerifier(keys)
	lease := sign(pub, priv, claims)

	if verifies(t, v, lease) {
		t.Fatal("a lease is accepted before any key set was fetched")
	}

	*now = now.Add(MinRefetchInterval)
	iss.publish(pub)
	if !verifies(t, v, lease) {
		t.Error("a lease is refused once the key set is available")
	}
}

func TestPublishedDoesNotFollowRedirects(t *testing.T) {
	pub, priv := newKey(t)
	iss := newIssuer(t, pub)
	keys, _ := iss.keys("/redirect")

	if err := keys.refresh(t.Context()); err == nil {
		t.Fatal("the refresh followed a redirect")
	}
	if got := iss.fetchCount(); got != 1 {
		t.Errorf("issuer was asked %d times, want 1", got)
	}
	if verifies(t, NewVerifier(keys), sign(pub, priv, claims)) {
		t.Error("a key set reached through a redirect is trusted")
	}
}

func TestPublishedRunFetchesAtOnceAndStopsWithItsContext(t *testing.T) {
	pub, _ := newKey(t)
	iss := newIssuer(t, pub)
	keys, _ := iss.keys("/keys")

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		keys.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := keys.lookup(Thumbprint(pub)); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not fetch the key set")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return once its context was done")
	}
}

func verifyError(t *testing.T, v *Verifier, token string) error {
	t.Helper()
	_, err := v.Verify(t.Context(), token)
	return err
}

// TestAnUnknownKeyIsUnavailableOnlyWhileFetchesFail checks that a lease naming a key the gateway
// does not hold is refused as invalid when the issuer's current set says it is not one of its
// keys, and as unavailable when the set could not be fetched to find out.
func TestAnUnknownKeyIsUnavailableOnlyWhileFetchesFail(t *testing.T) {
	pub, priv := newKey(t)
	other, otherPriv := newKey(t)
	iss := newIssuer(t, pub)
	iss.serve(http.StatusServiceUnavailable, "")
	keys, now := iss.keys("/keys")
	v := NewVerifier(keys)
	stranger := sign(other, otherPriv, claims)

	if err := verifyError(t, v, sign(pub, priv, claims)); !errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrInvalid) {
		t.Errorf("before any fetch succeeded: error %v, want ErrKeysUnavailable alone", err)
	}

	*now = now.Add(MinRefetchInterval)
	iss.publish(pub)
	if err := verifyError(t, v, stranger); !errors.Is(err, ErrInvalid) {
		t.Errorf("after a fetch succeeded: error %v, want ErrInvalid", err)
	}

	*now = now.Add(MinRefetchInterval)
	iss.serve(http.StatusServiceUnavailable, "")
	if err := verifyError(t, v, stranger); !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("once a fetch failed: error %v, want ErrKeysUnavailable", err)
	}
	if err := verifyError(t, v, sign(pub, priv, claims)); err != nil {
		t.Errorf("a held key while fetches fail: %v", err)
	}
}

func TestAnUnknownPinnedKeyIsInvalid(t *testing.T) {
	pub, _ := newKey(t)
	other, otherPriv := newKey(t)
	if err := verifyError(t, NewVerifier(Pinned(pub)), sign(other, otherPriv, claims)); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("error %v, want ErrInvalid", err)
	}
}
