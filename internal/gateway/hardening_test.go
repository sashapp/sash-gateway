package gateway

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/limits"
	"github.com/sashapp/sash-gateway/internal/proxy"
)

// switchable is a set of revoked lease ids a test can add to while requests are in flight.
type switchable struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (s *switchable) Revoked(jti string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ids[jti]
}

func (s *switchable) revoke(jti string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ids == nil {
		s.ids = map[string]bool{}
	}
	s.ids[jti] = true
}

// logText returns what the gateway has logged so far.
func (g *testGateway) logText() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.logs.String()
}

// eventuallyLogged waits up to 5 s for the gateway to log s, which a handler still finishing may do
// after its client has seen the response end.
func (g *testGateway) eventuallyLogged(s string) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if strings.Contains(g.logText(), s) {
			return true
		}
	}
	return false
}

// rawGet sends a GET for target with token over a new connection to srv, reads the response's
// status line and returns the connection unread beyond it.
func rawGet(t *testing.T, srv *httptest.Server, target, token string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, err = io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer "+token+"\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReaderSize(conn, 64)
	status, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("status line %q", status)
	}
	return conn, r
}

// TestAStalledStreamGivesUpItsSlot opens a stream and stops reading it. Once its writes have
// blocked for the idle timeout the gateway lets it go, and another lease may stream.
func TestAStalledStreamGivesUpItsSlot(t *testing.T) {
	g := newGatewayWith(t, func(c *Config) {
		c.MaxStreams = 1
		c.IdleWriteTimeout = 200 * time.Millisecond
	})
	g.body = bytes.Repeat([]byte("m"), 64<<20)
	srv := httptest.NewServer(g.handler)
	defer srv.Close()

	stalled, rest := rawGet(t, srv, streamPath, g.streamingLease("lease-stalled"))

	other := g.streamingLease("lease-other")
	deadline := time.Now().Add(10 * time.Second)
	for {
		req := get(t, srv.URL+streamPath, other)
		req.RequestURI = ""
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode == http.StatusOK && n == int64(len(g.body)) {
			break
		}
		if res.StatusCode != http.StatusServiceUnavailable || time.Now().After(deadline) {
			t.Fatalf("status %d after %d bytes; the stalled stream kept its slot", res.StatusCode, n)
		}
		time.Sleep(50 * time.Millisecond)
	}

	_ = stalled.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := io.Copy(io.Discard, rest)
	if n >= int64(len(g.body)) {
		t.Errorf("the stalled client still received the whole body")
	}
}

// TestAResponseIsCutOffWhenItsLeaseIsRevoked revokes a lease while StashApp is halfway through its
// response, and checks the viewer receives no more of it.
func TestAResponseIsCutOffWhenItsLeaseIsRevoked(t *testing.T) {
	revocations := &switchable{}
	half := bytes.Repeat([]byte("m"), 2*meteredChunk)
	wrote, revoked := make(chan struct{}), make(chan struct{})
	g := newGatewayWith(t, func(c *Config) {
		c.Revocations = revocations
		c.StashApp = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(half)
			_ = http.NewResponseController(w).Flush()
			close(wrote)
			<-revoked
			_, _ = w.Write(half)
		})
	})
	srv := httptest.NewServer(g.handler)
	defer srv.Close()

	result := make(chan error, 1)
	var got int64
	go func() {
		req := get(t, srv.URL+streamPath, g.sign(claims(allActions...)))
		req.RequestURI = ""
		res, err := srv.Client().Do(req)
		if err != nil {
			result <- err
			return
		}
		got, err = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		result <- err
	}()
	<-wrote
	revocations.revoke("lease-1")
	close(revoked)

	if err := <-result; !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reading the body ended with %v, want an unexpected EOF", err)
	}
	if got != int64(len(half)) {
		t.Errorf("received %d bytes, want the %d sent before the revocation", got, len(half))
	}
	if !g.eventuallyLogged(errLeaseRevoked.Error()) {
		t.Errorf("the cut was not logged:\n%s", g.logText())
	}
}

func TestAMeteredResponseStopsWhenItsLeaseExpiresOrIsRevoked(t *testing.T) {
	for name, tt := range map[string]struct {
		remaining func(int) time.Duration
		revoked   func(int) bool
		want      error
	}{
		"expired": {
			remaining: func(i int) time.Duration { return time.Duration(1-i) * time.Second },
			revoked:   func(int) bool { return false },
			want:      errLeaseExpired,
		},
		"revoked": {
			remaining: func(int) time.Duration { return time.Hour },
			revoked:   func(i int) bool { return i > 0 },
			want:      errLeaseRevoked,
		},
	} {
		t.Run(name, func(t *testing.T) {
			lim := limits.NewLimiter(0)
			ticket, err := lim.Acquire(limits.Lease{ID: "l", Bytes: 1 << 30, Requests: 1, Until: issued.Add(time.Hour)}, false, issued)
			if err != nil {
				t.Fatal(err)
			}
			calls, checks := 0, 0
			rec := httptest.NewRecorder()
			m := &meteredWriter{
				ResponseWriter: rec, ctx: t.Context(), ticket: ticket, idle: time.Minute,
				remaining: func() time.Duration { calls++; return tt.remaining(calls - 1) },
				revoked:   func() bool { checks++; return tt.revoked(checks - 1) },
			}

			n, err := m.Write(make([]byte, 3*meteredChunk))

			if !errors.Is(err, tt.want) || !errors.Is(m.cut, tt.want) {
				t.Errorf("error %v, cut %v; want %v", err, m.cut, tt.want)
			}
			if n != meteredChunk || rec.Body.Len() != meteredChunk {
				t.Errorf("wrote %d bytes (%d recorded), want the first chunk of %d", n, rec.Body.Len(), meteredChunk)
			}
		})
	}
}

// TestAClientThatNeverSendsItsBodyIsLetGo sends headers announcing a body and then nothing, on
// every path, and checks the gateway closes the connection after its read timeout.
func TestAClientThatNeverSendsItsBodyIsLetGo(t *testing.T) {
	g := newOwnerGateway(t, nil, func(c *Config) { c.ReadTimeout = 200 * time.Millisecond })
	srv := httptest.NewServer(g.handler)
	defer srv.Close()

	for _, head := range []string{
		"POST /graphql HTTP/1.1\r\nHost: gateway\r\nContent-Length: 1000\r\n\r\n",
		"POST /graphql HTTP/1.1\r\nHost: gateway\r\nApiKey: a-wrong-key\r\nContent-Length: 1000\r\n\r\n",
		"GET " + streamPath + " HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer " + g.sign(claims(allActions...)) + "\r\nContent-Length: 1000\r\n\r\n",
	} {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, head); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = io.ReadAll(conn)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("%q: the connection was still open after 5 s", head[:strings.IndexByte(head, '\r')])
		}
		_ = conn.Close()
	}
	if n := g.reached(); n != 0 {
		t.Errorf("%d requests reached StashApp", n)
	}
}

// TestAnAdmittedRequestOutlastsTheReadTimeout forwards a lease request and an owner request through
// the real proxy to a StashApp that takes longer to answer than the read timeout, which applies
// only until a request is admitted.
func TestAnAdmittedRequestOutlastsTheReadTimeout(t *testing.T) {
	stashApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = io.WriteString(w, "media")
	}))
	defer stashApp.Close()
	target, err := url.Parse(stashApp.URL)
	if err != nil {
		t.Fatal(err)
	}
	g := newOwnerGateway(t, nil, func(c *Config) {
		c.StashApp = proxy.New(target, ownerKey, slog.New(slog.DiscardHandler))
		c.ReadTimeout = 100 * time.Millisecond
	})
	srv := httptest.NewServer(g.handler)
	defer srv.Close()

	leased := get(t, srv.URL+streamPath, g.sign(claims(allActions...)))
	owned := get(t, srv.URL+"/graphql", "")
	owned.Header.Set("ApiKey", ownerKey)
	for _, req := range []*http.Request{leased, owned} {
		req.RequestURI = ""
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK || string(body) != "media" {
			t.Errorf("%s: status %d, body %q", req.URL.Path, res.StatusCode, body)
		}
	}
}

// TestAKeptAliveConnectionOutlastsTheIdleWriteTimeout reuses one connection for two leased
// requests further apart than the idle write timeout, so a deadline left over from the first
// would fail the second.
func TestAKeptAliveConnectionOutlastsTheIdleWriteTimeout(t *testing.T) {
	g := newGatewayWith(t, func(c *Config) { c.IdleWriteTimeout = 100 * time.Millisecond })
	srv := httptest.NewServer(g.handler)
	defer srv.Close()
	token := g.sign(claims(allActions...))

	for i := range 2 {
		reused := false
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+streamPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || string(body) != "media" {
			t.Errorf("request %d: body %q, error %v", i+1, body, err)
		}
		if i == 1 && !reused {
			t.Error("the second request did not reuse the connection, so this test proves nothing")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func TestALeaseWhoseKeyCannotBeFetchedIsRefusedForNow(t *testing.T) {
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer issuer.Close()
	u, err := url.Parse(issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	g := newGatewayWith(t, func(c *Config) {
		c.Verifier = lease.NewVerifier(lease.NewPublished(u, issuer.Client(), slog.New(slog.DiscardHandler)))
	})

	rec := g.serve(get(t, streamPath, g.sign(claims(allActions...))))

	g.assertRefused(rec, http.StatusServiceUnavailable, RefusalKeysUnavailable)
	if got := rec.Header().Get("Retry-After"); got != keysRetryAfter {
		t.Errorf("Retry-After = %q", got)
	}
}

func TestAMediaRequestWithABodyIsRefused(t *testing.T) {
	g := newGateway(t)
	for _, body := range []io.Reader{strings.NewReader("x"), io.NopCloser(strings.NewReader("chunked"))} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, streamPath, body)
		req.Header.Set("Authorization", "Bearer "+g.sign(claims(allActions...)))
		if _, ok := body.(*strings.Reader); !ok {
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
		}
		g.assertRefused(g.serve(req), http.StatusForbidden, RefusalOutOfScope)
	}
}

// TestStashAppRefusingTheGatewayIsReported answers permitted lease requests as a StashApp with
// credentials does when the gateway's api key is missing or stale, and checks the sharer is told
// once, not on every request.
func TestStashAppRefusingTheGatewayIsReported(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request){
		"login redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?returnURL=%2Fscene%2F42%2Fstream", http.StatusFound)
		},
		"401": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
	} {
		t.Run(name, func(t *testing.T) {
			g := newGatewayWith(t, func(c *Config) { c.StashApp = http.HandlerFunc(answer) })
			for range 3 {
				g.serve(get(t, streamPath, g.sign(claims(allActions...))))
			}
			if n := strings.Count(g.logs.String(), "StashApp refused the gateway"); n != 1 {
				t.Errorf("reported %d times, want once:\n%s", n, g.logs)
			}
		})
	}
	g := newGateway(t)
	g.serve(get(t, streamPath, g.sign(claims(allActions...))))
	if strings.Contains(g.logs.String(), "StashApp refused") {
		t.Errorf("a served request was reported:\n%s", g.logs)
	}
}
