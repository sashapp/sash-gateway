// Package revocation keeps the gateway's copy of the leases the issuer has revoked before they
// expire.
package revocation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/sashapp/sash-gateway/internal/lease"
)

const (
	// PollInterval is how often the feed is fetched, and so about how long a revocation takes to
	// reach the gateway.
	PollInterval = time.Minute

	// fetchTimeout bounds a single fetch of the feed.
	fetchTimeout = 10 * time.Second

	// maxFeedSize is the largest feed document the gateway reads.
	maxFeedSize = 4 << 20

	// maxLeaseID is the longest lease id the feed may name.
	maxLeaseID = 256
)

// Feed is the issuer's revocation feed: the ids of the leases it has revoked that have not yet
// expired, fetched every PollInterval.
//
// Each successful fetch is merged into the revocations already held, rather than replacing them,
// and a revocation is dropped only once the lease it names has expired, ClockSkew included. A
// revocation therefore holds for as long as it could matter, however the feed changes, and an
// empty or failed fetch never brings a revoked lease back. A failed fetch leaves what is held as it
// was, so a gateway that cannot reach the feed keeps serving leases on their signature alone.
type Feed struct {
	url    *url.URL
	client *http.Client
	logger *slog.Logger
	now    func() time.Time

	fetchMu sync.Mutex
	failing bool

	mu      sync.RWMutex
	revoked map[string]time.Time
}

// NewFeed returns the feed published at u, fetched with client, or with http.DefaultClient's
// transport when client is nil. Redirects are never followed, so the feed is read only from the
// address the sharer configured. Failed fetches are logged to logger.
func NewFeed(u *url.URL, client *http.Client, logger *slog.Logger) *Feed {
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("the revocation feed URL redirects; redirects are not followed")
	}
	return &Feed{url: u, client: &c, logger: logger, now: time.Now, revoked: map[string]time.Time{}}
}

// Run fetches the feed at once and then every PollInterval, until ctx is done.
func (f *Feed) Run(ctx context.Context) {
	ticker := time.NewTicker(PollInterval)
	defer ticker.Stop()
	for {
		_ = f.refresh(ctx)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Revoked reports whether the lease with the id jti has been revoked.
func (f *Feed) Revoked(jti string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, ok := f.revoked[jti]
	return ok
}

// refresh fetches the feed and merges it into the revocations held, then drops those whose lease
// has expired. A failure is logged when the feed starts failing, and its recovery when it stops,
// so that an unreachable issuer does not fill the log once a minute.
func (f *Feed) refresh(ctx context.Context) error {
	f.fetchMu.Lock()
	defer f.fetchMu.Unlock()

	fetched, err := f.fetch(ctx)
	if err != nil {
		if !f.failing {
			f.logger.Warn("could not fetch the revocation feed; serving on the revocations already held", "error", err)
		}
		f.failing = true
		return err
	}

	now := f.now()
	f.mu.Lock()
	for id, until := range fetched {
		f.revoked[id] = until
	}
	for id, until := range f.revoked {
		if !now.Before(until) {
			delete(f.revoked, id)
		}
	}
	held := len(f.revoked)
	f.mu.Unlock()

	if f.failing {
		f.logger.Info("fetched the revocation feed again", "revoked", held)
	}
	f.failing = false
	return nil
}

// feedJSON is the wire form of the feed.
type feedJSON struct {
	Revoked *[]entryJSON `json:"revoked"`
}

// entryJSON is one revoked lease: its id and its expiry, as the lease states them.
type entryJSON struct {
	ID  *string         `json:"jti"`
	Exp json.RawMessage `json:"exp"`
}

// fetch returns the revocations the feed publishes, each mapped to the instant it stops
// mattering: the lease's expiry plus ClockSkew.
func (f *Feed) fetch(ctx context.Context) (map[string]time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the revocation feed URL answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFeedSize {
		return nil, fmt.Errorf("the revocation feed is larger than %d bytes", maxFeedSize)
	}
	return Parse(body)
}

// Parse reads a feed document, {"revoked": [{"jti": "<lease id>", "exp": <expiry>}, …]}, where
// each entry names a revoked lease by its id and repeats its expiry, a NumericDate written in plain
// digits. It returns each id mapped to its expiry plus ClockSkew. A document with any unusable
// entry is refused as a whole, as a failed fetch is.
func Parse(body []byte) (map[string]time.Time, error) {
	var raw feedJSON
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, errors.New("the revocation feed is not a JSON object")
	}
	if raw.Revoked == nil {
		return nil, errors.New(`the revocation feed has no "revoked" list`)
	}
	revoked := make(map[string]time.Time, len(*raw.Revoked))
	for i, entry := range *raw.Revoked {
		if entry.ID == nil || *entry.ID == "" || len(*entry.ID) > maxLeaseID {
			return nil, fmt.Errorf("revocation %d names no usable lease id", i)
		}
		exp, ok := parseExpiry(entry.Exp)
		if !ok {
			return nil, fmt.Errorf("revocation %d has no usable expiry", i)
		}
		until := exp.Add(lease.ClockSkew)
		if held, ok := revoked[*entry.ID]; !ok || until.After(held) {
			revoked[*entry.ID] = until
		}
	}
	return revoked, nil
}

// parseExpiry returns the instant of raw, a NumericDate as lease.ParseClaims accepts it.
func parseExpiry(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 {
		return time.Time{}, false
	}
	for _, b := range raw {
		if b < '0' || b > '9' {
			return time.Time{}, false
		}
	}
	seconds, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || seconds > lease.MaxNumericDate {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}
