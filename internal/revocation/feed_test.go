package revocation

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/lease"
)

// start is where the tests' clock starts.
var start = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// exp is the expiry of the test leases, an hour after start.
var exp = start.Add(time.Hour).Unix()

// issuer serves a revocation feed a test can change, and counts how often it is fetched.
type issuer struct {
	t      *testing.T
	server *httptest.Server

	mu      sync.Mutex
	status  int
	body    string
	fetches int
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	iss := &issuer{t: t, status: http.StatusOK, body: `{"revoked":[]}`}
	iss.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iss.mu.Lock()
		defer iss.mu.Unlock()
		iss.fetches++
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/revocations", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(iss.status)
		_, _ = io.WriteString(w, iss.body)
	}))
	t.Cleanup(iss.server.Close)
	return iss
}

func (iss *issuer) serve(status int, body string) {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	iss.status, iss.body = status, body
}

// revoke publishes a feed revoking ids, each expiring at exp.
func (iss *issuer) revoke(ids ...string) {
	entries := make([]string, len(ids))
	for i, id := range ids {
		entries[i] = `{"jti":"` + id + `","exp":` + strconv.FormatInt(exp, 10) + `}`
	}
	iss.serve(http.StatusOK, `{"revoked":[`+strings.Join(entries, ",")+`]}`)
}

func (iss *issuer) fetchCount() int {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	return iss.fetches
}

// feed returns the issuer's feed at path, read with a clock the test advances by hand, logging to
// the returned buffer.
func (iss *issuer) feed(path string) (*Feed, *time.Time, *bytes.Buffer) {
	u, err := url.Parse(iss.server.URL + path)
	if err != nil {
		iss.t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	f := NewFeed(u, iss.server.Client(), slog.New(slog.NewTextHandler(logs, nil)))
	now := start
	f.now = func() time.Time { return now }
	return f, &now, logs
}

func assertRevoked(t *testing.T, f *Feed, revoked bool, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if got := f.Revoked(id); got != revoked {
			t.Errorf("Revoked(%q) = %t, want %t", id, got, revoked)
		}
	}
}

func TestParseReadsEachRevocationUntilClockSkewPastItsExpiry(t *testing.T) {
	got, err := Parse([]byte(`{"revoked":[{"jti":"a","exp":1796230800},{"jti":"b","exp":0,"peer":"ignored"}],"next":"ignored"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]time.Time{
		"a": time.Unix(1796230800, 0).Add(lease.ClockSkew),
		"b": time.Unix(0, 0).Add(lease.ClockSkew),
	}
	if len(got) != len(want) {
		t.Fatalf("revocations = %v, want %v", got, want)
	}
	for id, until := range want {
		if !got[id].Equal(until) {
			t.Errorf("%s until %s, want %s", id, got[id], until)
		}
	}
}

func TestParseKeepsTheLatestExpiryOfARepeatedID(t *testing.T) {
	got, err := Parse([]byte(`{"revoked":[{"jti":"a","exp":20},{"jti":"a","exp":30},{"jti":"a","exp":10}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(30, 0).Add(lease.ClockSkew); !got["a"].Equal(want) {
		t.Errorf("until %s, want %s", got["a"], want)
	}
}

func TestParseAcceptsAnEmptyFeed(t *testing.T) {
	got, err := Parse([]byte(`{"revoked":[]}`))
	if err != nil || len(got) != 0 {
		t.Errorf("revocations = %v, error %v", got, err)
	}
}

func TestParseRefusesAnUnusableFeed(t *testing.T) {
	for _, body := range []string{
		``,
		`null`,
		`[]`,
		`{}`,
		`{"revoked":null}`,
		`{"revoked":{}}`,
		`{"revoked":["a"]}`,
		`{"revoked":[{"exp":1}]}`,
		`{"revoked":[{"jti":null,"exp":1}]}`,
		`{"revoked":[{"jti":"","exp":1}]}`,
		`{"revoked":[{"jti":1,"exp":1}]}`,
		`{"revoked":[{"jti":"` + strings.Repeat("a", maxLeaseID+1) + `","exp":1}]}`,
		`{"revoked":[{"jti":"a"}]}`,
		`{"revoked":[{"jti":"a","exp":null}]}`,
		`{"revoked":[{"jti":"a","exp":"1"}]}`,
		`{"revoked":[{"jti":"a","exp":1.5}]}`,
		`{"revoked":[{"jti":"a","exp":1e9}]}`,
		`{"revoked":[{"jti":"a","exp":-1}]}`,
		`{"revoked":[{"jti":"a","exp":253402300800}]}`,
		`{"revoked":[{"jti":"a","exp":1},{"jti":"","exp":1}]}`,
	} {
		if got, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: revocations = %v, want an error", body, got)
		}
	}
}

func TestParseAcceptsTheLongestLeaseID(t *testing.T) {
	id := strings.Repeat("a", maxLeaseID)
	got, err := Parse([]byte(`{"revoked":[{"jti":"` + id + `","exp":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[id]; !ok {
		t.Errorf("revocations = %v", got)
	}
}

func TestNothingIsRevokedBeforeTheFirstFetch(t *testing.T) {
	iss := newIssuer(t)
	iss.revoke("a")
	f, _, _ := iss.feed("/revocations")

	assertRevoked(t, f, false, "a")
}

func TestAFetchedRevocationIsHeld(t *testing.T) {
	iss := newIssuer(t)
	iss.revoke("a", "b")
	f, _, _ := iss.feed("/revocations")

	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}

	assertRevoked(t, f, true, "a", "b")
	assertRevoked(t, f, false, "c", "")
}

func TestARevocationOutlivesTheFeedDroppingIt(t *testing.T) {
	iss := newIssuer(t)
	iss.revoke("a")
	f, _, _ := iss.feed("/revocations")
	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}

	iss.revoke("b")
	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, f, true, "a", "b")

	iss.revoke()
	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, f, true, "a", "b")
}

func TestARevocationIsDroppedOnceItsLeaseHasExpired(t *testing.T) {
	iss := newIssuer(t)
	iss.revoke("a")
	f, now, _ := iss.feed("/revocations")
	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	iss.revoke()
	until := time.Unix(exp, 0).Add(lease.ClockSkew)

	*now = until.Add(-time.Nanosecond)
	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, f, true, "a")

	*now = until
	if err := f.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, f, false, "a")
	if n := len(f.revoked); n != 0 {
		t.Errorf("%d revocations held, want 0", n)
	}
}

func TestAFailedFetchKeepsTheRevocationsHeld(t *testing.T) {
	for name, fail := range map[string]func(*issuer){
		"error status": func(iss *issuer) { iss.serve(http.StatusInternalServerError, `{"revoked":[]}`) },
		"malformed":    func(iss *issuer) { iss.serve(http.StatusOK, `{"revoked":[{"jti":""}]}`) },
		"not JSON":     func(iss *issuer) { iss.serve(http.StatusOK, `<html>`) },
		"oversized": func(iss *issuer) {
			iss.serve(http.StatusOK, `{"revoked":[],"pad":"`+strings.Repeat("a", maxFeedSize)+`"}`)
		},
		"unreachable": func(iss *issuer) { iss.server.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			iss := newIssuer(t)
			iss.revoke("a")
			f, _, _ := iss.feed("/revocations")
			if err := f.refresh(t.Context()); err != nil {
				t.Fatal(err)
			}

			fail(iss)
			if err := f.refresh(t.Context()); err == nil {
				t.Fatal("the fetch succeeded")
			}

			assertRevoked(t, f, true, "a")
		})
	}
}

func TestAFailingFeedRevokesNothing(t *testing.T) {
	iss := newIssuer(t)
	iss.server.Close()
	f, _, _ := iss.feed("/revocations")

	if err := f.refresh(t.Context()); err == nil {
		t.Fatal("the fetch succeeded")
	}

	assertRevoked(t, f, false, "a")
}

func TestARedirectIsNotFollowed(t *testing.T) {
	iss := newIssuer(t)
	iss.revoke("a")
	f, _, _ := iss.feed("/redirect")

	if err := f.refresh(t.Context()); err == nil {
		t.Fatal("the fetch succeeded")
	}

	if n := iss.fetchCount(); n != 1 {
		t.Errorf("%d fetches, want 1", n)
	}
	assertRevoked(t, f, false, "a")
}

func TestAFailingFeedIsLoggedOnceUntilItRecovers(t *testing.T) {
	iss := newIssuer(t)
	f, _, logs := iss.feed("/revocations")
	iss.serve(http.StatusInternalServerError, ``)

	for range 3 {
		_ = f.refresh(t.Context())
	}
	if n := strings.Count(logs.String(), "could not fetch the revocation feed"); n != 1 {
		t.Errorf("the failure was logged %d times, want 1:\n%s", n, logs)
	}

	iss.revoke("a")
	_ = f.refresh(t.Context())
	_ = f.refresh(t.Context())
	if n := strings.Count(logs.String(), "fetched the revocation feed again"); n != 1 {
		t.Errorf("the recovery was logged %d times, want 1:\n%s", n, logs)
	}

	iss.serve(http.StatusInternalServerError, ``)
	_ = f.refresh(t.Context())
	if n := strings.Count(logs.String(), "could not fetch the revocation feed"); n != 2 {
		t.Errorf("a second failure was logged %d times in all, want 2:\n%s", n, logs)
	}
}

func TestRunFetchesAtOnceAndStopsWithItsContext(t *testing.T) {
	iss := newIssuer(t)
	iss.revoke("a")
	f, _, _ := iss.feed("/revocations")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for !f.Revoked("a") {
		if time.Now().After(deadline) {
			t.Fatal("Run did not fetch the feed")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
