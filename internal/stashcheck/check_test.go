package stashcheck

import (
	"bytes"
	"context"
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

const apiKey = "the-stashapp-api-key"

// stashApp stands in for StashApp: with credentials, it answers only requests carrying apiKey and
// sends others to its login page, as StashApp does.
type stashApp struct {
	credentials bool
	answer      func(http.ResponseWriter)

	mu       sync.Mutex
	received []*http.Request
	bodies   []string
}

func (s *stashApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.received = append(s.received, r)
	s.bodies = append(s.bodies, string(body))
	s.mu.Unlock()
	if s.credentials && r.Header.Get("ApiKey") != apiKey {
		http.Redirect(w, r, "/login?returnURL=%2Fgraphql", http.StatusFound)
		return
	}
	if s.answer != nil {
		s.answer(w)
		return
	}
	_, _ = io.WriteString(w, `{"data":{"version":{"version":"v0.32.0","hash":"abc"}}}`)
}

func check(t *testing.T, s http.Handler, key string) Result {
	t.Helper()
	srv := httptest.NewServer(s)
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return New(u, key, srv.Client(), slog.New(slog.DiscardHandler)).Check(t.Context())
}

func TestCheckReportsTheVersionOfAStashAppThatAnswers(t *testing.T) {
	for name, tt := range map[string]struct {
		credentials bool
		key         string
	}{
		"with credentials and the key":    {true, apiKey},
		"without credentials or a key":    {false, ""},
		"without credentials, with a key": {false, apiKey},
	} {
		t.Run(name, func(t *testing.T) {
			s := &stashApp{credentials: tt.credentials}
			r := check(t, s, tt.key)
			if !r.OK || r.Version != "v0.32.0" || r.Problem != "" {
				t.Errorf("result %+v", r)
			}
			req := s.received[0]
			if req.Method != http.MethodPost || req.URL.Path != "/graphql" || !strings.Contains(s.bodies[0], "version") {
				t.Errorf("StashApp was sent %s %s %q", req.Method, req.URL.Path, s.bodies[0])
			}
			if got := req.Header.Get("ApiKey"); got != tt.key {
				t.Errorf("ApiKey = %q, want %q", got, tt.key)
			}
		})
	}
}

func TestCheckExplainsWhatIsWrong(t *testing.T) {
	tests := []struct {
		name string
		s    http.Handler
		key  string
		want string
	}{
		{"credentials and no key", &stashApp{credentials: true}, "", "needs its api key; set SASH_GATEWAY_STASHAPP_API_KEY"},
		{"a stale key", &stashApp{credentials: true}, "an-old-key", "refused the api key"},
		{"a 401", &stashApp{answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) }}, apiKey, "refused the api key"},
		{"a 403 without a key", &stashApp{answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }}, "", "needs its api key"},
		{"another status", &stashApp{answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }}, apiKey, "answered 404 Not Found"},
		{"not StashApp", &stashApp{answer: func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<html>") }}, apiKey, "not as StashApp does"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := check(t, tt.s, tt.key)
			if r.OK || !strings.Contains(r.Problem, tt.want) {
				t.Errorf("result %+v, want a problem saying %q", r, tt.want)
			}
			if tt.key != "" && strings.Contains(r.Problem, tt.key) {
				t.Errorf("the problem contains the api key: %q", r.Problem)
			}
		})
	}
}

func TestCheckExplainsAnUnreachableStashApp(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()

	r := New(u, apiKey, nil, slog.New(slog.DiscardHandler)).Check(t.Context())

	if r.OK || !strings.Contains(r.Problem, "cannot be reached at "+u.String()) {
		t.Errorf("result %+v", r)
	}
}

// TestRunLogsTheFirstOutcomeAndEveryChange runs the check on a StashApp whose answer changes, with
// the interval shortened, and checks each change is logged once.
func TestRunLogsTheFirstOutcomeAndEveryChange(t *testing.T) {
	var mu sync.Mutex
	ok := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"version":{"version":"v0.32.0"}}}`)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	c := New(u, apiKey, srv.Client(), slog.New(slog.NewTextHandler(logs, nil)))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		c.runEvery(ctx, 20*time.Millisecond)
		close(done)
	}()

	waitFor(t, func() bool { return strings.Count(logs.String(), "refused the api key") == 1 })
	time.Sleep(100 * time.Millisecond)
	if n := strings.Count(logs.String(), "refused the api key"); n != 1 {
		t.Errorf("an unchanged problem was logged %d times", n)
	}
	mu.Lock()
	ok = true
	mu.Unlock()
	waitFor(t, func() bool { return strings.Contains(logs.String(), "StashApp answered the gateway") })
	cancel()
	<-done
	if strings.Contains(logs.String(), apiKey) {
		t.Errorf("the log contains the api key:\n%s", logs)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}
