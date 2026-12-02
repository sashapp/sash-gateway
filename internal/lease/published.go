package lease

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	// RefreshInterval is how often the published key set is fetched again, so that a key the
	// issuer withdraws stops being trusted within this long.
	RefreshInterval = 10 * time.Minute

	// MinRefetchInterval is the least time between two fetches prompted by a lease naming a key
	// the gateway does not know. It keeps a stream of made-up key ids from turning the gateway
	// into a client hammering the issuer.
	MinRefetchInterval = time.Minute

	// fetchTimeout bounds a single fetch of the key set.
	fetchTimeout = 10 * time.Second

	// maxKeySetSize is the largest key set document the gateway reads.
	maxKeySetSize = 64 << 10
)

// Published is the key set the issuer publishes at a URL, fetched again every RefreshInterval and
// whenever a lease names a key it does not hold, at most once per MinRefetchInterval.
//
// Each successful fetch replaces the whole set: a key the issuer has stopped publishing is no
// longer trusted, and one it has started publishing is. A failed fetch leaves the set as it was,
// so an unreachable issuer does not stop the gateway from verifying leases. Until a fetch has
// succeeded the set is empty and every lease is refused.
type Published struct {
	url    *url.URL
	client *http.Client
	logger *slog.Logger
	now    func() time.Time

	fetchMu sync.Mutex

	mu          sync.RWMutex
	keys        KeySet
	lastAttempt time.Time
	lastFailed  bool
}

// NewPublished returns the key set published at u, fetched with client, or with
// http.DefaultClient's transport when client is nil. Redirects are never followed, because
// whoever answers for the key set can mint leases. Failed fetches are logged to logger.
func NewPublished(u *url.URL, client *http.Client, logger *slog.Logger) *Published {
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("the key set URL redirects; redirects are not followed")
	}
	return &Published{url: u, client: &c, logger: logger, now: time.Now}
}

// Run fetches the key set at once and then every RefreshInterval, until ctx is done.
func (p *Published) Run(ctx context.Context) {
	ticker := time.NewTicker(RefreshInterval)
	defer ticker.Stop()
	for {
		_ = p.refresh(ctx)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Key returns the published key with the id kid. When the set does not hold it, the set is
// fetched again first, unless the last fetch was less than MinRefetchInterval ago.
//
// A key the set still does not hold is refused as unknown, with an error wrapping ErrInvalid, when
// the last fetch succeeded, and with ErrKeysUnavailable when it failed or none has been made, since
// the issuer may then publish a key the gateway has not seen.
func (p *Published) Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	if key, ok := p.lookup(kid); ok {
		return key, nil
	}

	p.fetchMu.Lock()
	defer p.fetchMu.Unlock()
	if key, ok := p.lookup(kid); ok {
		return key, nil
	}
	p.mu.RLock()
	recent := !p.lastAttempt.IsZero() && p.now().Sub(p.lastAttempt) < MinRefetchInterval
	p.mu.RUnlock()
	if !recent {
		_ = p.refreshLocked(ctx)
		if key, ok := p.lookup(kid); ok {
			return key, nil
		}
	}

	p.mu.RLock()
	unavailable := p.lastAttempt.IsZero() || p.lastFailed
	p.mu.RUnlock()
	if unavailable {
		return nil, ErrKeysUnavailable
	}
	return nil, errUnknownKey
}

// refresh fetches the key set and, when that succeeds, replaces the one held.
func (p *Published) refresh(ctx context.Context) error {
	p.fetchMu.Lock()
	defer p.fetchMu.Unlock()
	return p.refreshLocked(ctx)
}

func (p *Published) lookup(kid string) (ed25519.PublicKey, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	key, ok := p.keys[kid]
	return key, ok
}

// refreshLocked fetches the key set and, when that succeeds, replaces the one held. The caller
// holds fetchMu, so that fetches never overlap.
func (p *Published) refreshLocked(ctx context.Context) error {
	keys, err := p.fetch(ctx)

	p.mu.Lock()
	p.lastAttempt = p.now()
	p.lastFailed = err != nil
	if err == nil {
		p.keys = keys
	}
	p.mu.Unlock()

	if err != nil {
		p.logger.Warn("could not fetch the issuer's key set; keeping the keys already held", "error", err)
		return err
	}
	p.logger.Info("fetched the issuer's key set", "keys", len(keys))
	return nil
}

func (p *Published) fetch(ctx context.Context) (KeySet, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the key set URL answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeySetSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxKeySetSize {
		return nil, fmt.Errorf("the key set is larger than %d bytes", maxKeySetSize)
	}
	return ParseKeySet(body)
}
