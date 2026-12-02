package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sashapp/sash-gateway/internal/identity"
	"github.com/sashapp/sash-gateway/internal/lease"
)

const scene = "42"

// issued is when the test leases were issued, and where the test gateway's clock starts.
var issued = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// lifetime is how long after issued the test leases expire.
const lifetime = 4 * time.Hour

// allActions are the actions of every media route.
var allActions = []lease.Action{
	lease.ActionStream, lease.ActionPreview, lease.ActionAnimatedPreview, lease.ActionSprite,
	lease.ActionThumbnailTrack, lease.ActionChapterTrack, lease.ActionCaptions, lease.ActionCover,
}

// allowlisted is one request for each media route on scene, as a client playing and scrubbing it
// makes it, and the action that request needs. It is written out rather than taken from
// mediaRoutes, so that a wrong entry there fails these tests instead of being tested against itself.
var allowlisted = []struct {
	target string
	action lease.Action
}{
	{"/scene/" + scene + "/stream", lease.ActionStream},
	{"/scene/" + scene + "/preview", lease.ActionPreview},
	{"/scene/" + scene + "/webp", lease.ActionAnimatedPreview},
	{"/scene/" + scene + "/vtt/sprite", lease.ActionSprite},
	{"/scene/" + scene + "/vtt/thumbs", lease.ActionThumbnailTrack},
	{"/scene/" + scene + "/vtt/chapter", lease.ActionChapterTrack},
	{"/scene/" + scene + "/caption?lang=en&type=vtt", lease.ActionCaptions},
	{"/scene/" + scene + "/screenshot", lease.ActionCover},
}

// testGateway is the gateway's handler in front of a StashApp that records what reaches it,
// trusting one issuer key.
type testGateway struct {
	t        *testing.T
	handler  http.Handler
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	logs     *bytes.Buffer
	upstream []*http.Request
	now      time.Time

	// body is what StashApp answers every request with.
	body []byte

	// hold, when set, keeps every request StashApp receives in flight until it is closed, after
	// announcing the request on arrived.
	hold    chan struct{}
	arrived chan struct{}

	mu sync.Mutex
}

func newGateway(t *testing.T) *testGateway {
	t.Helper()
	return newGatewayWith(t, func(*Config) {})
}

// newGatewayWith is newGateway with its configuration changed by configure first.
func newGatewayWith(t *testing.T, configure func(*Config)) *testGateway {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := &testGateway{t: t, priv: priv, pub: pub, logs: &bytes.Buffer{}, now: issued, body: []byte("media")}
	stashApp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.upstream = append(g.upstream, r.Clone(r.Context()))
		hold, arrived := g.hold, g.arrived
		g.mu.Unlock()
		if hold != nil {
			arrived <- struct{}{}
			<-hold
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(g.body)))
		_, _ = w.Write(g.body)
	})
	cfg := Config{
		PairingSecret: pairingSecret,
		Version:       "v1.2.3",
		Verifier:      lease.NewVerifier(lease.Pinned(pub)),
		StashApp:      stashApp,
		Logger:        slog.New(slog.NewTextHandler(&lockedWriter{w: g.logs, mu: &g.mu}, nil)),
		Now:           func() time.Time { return g.now },
	}
	configure(&cfg)
	g.handler = New(cfg)
	return g
}

// lockedWriter serialises the writes of requests served at once.
type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// reached returns how many requests have reached StashApp.
func (g *testGateway) reached() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.upstream)
}

func (g *testGateway) serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, req)
	return rec
}

// sign returns a lease over claims, signed with the trusted issuer key.
func (g *testGateway) sign(claims map[string]any) string {
	return signWith(g.t, g.priv, g.pub, claims)
}

func signWith(t *testing.T, priv ed25519.PrivateKey, kidOf ed25519.PublicKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	input := enc([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"`+lease.Thumbprint(kidOf)+`"}`)) + "." + enc(payload)
	return input + "." + enc(ed25519.Sign(priv, []byte(input)))
}

// claims returns the claims of a lease for scene on this gateway, permitting actions.
func claims(actions ...lease.Action) map[string]any {
	return map[string]any{
		"jti":           "lease-1",
		"peer":          identity.PeerID(pairingSecret),
		"scene":         scene,
		"stashdb_scene": "7c6f3f0e-3f4c-4f4e-9a59-0d1f6a1d1b9e",
		"actions":       actions,
		"exp":           issued.Add(lifetime).Unix(),
		"limits":        map[string]any{"bytes": 1 << 30, "requests": 4},
	}
}

func get(t *testing.T, target, token string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// assertRefused checks that rec refused the request for reason and that nothing reached StashApp.
func (g *testGateway) assertRefused(rec *httptest.ResponseRecorder, status int, reason string) {
	g.t.Helper()
	if rec.Code != status {
		g.t.Errorf("status = %d, want %d", rec.Code, status)
	}
	if got := rec.Header().Get(RefusalHeader); got != reason {
		g.t.Errorf("%s = %q, want %q", RefusalHeader, got, reason)
	}
	challenge := rec.Header().Get("WWW-Authenticate")
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		if !strings.HasPrefix(challenge, "Bearer") {
			g.t.Errorf("WWW-Authenticate = %q, want a Bearer challenge", challenge)
		}
	default:
		if challenge != "" {
			g.t.Errorf("WWW-Authenticate = %q on a %d, want none", challenge, status)
		}
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		g.t.Errorf("Cache-Control = %q", got)
	}
	if n := g.reached(); n != 0 {
		g.t.Errorf("%d requests reached StashApp", n)
	}
}

func TestALeaseIsServedForEachActionItPermits(t *testing.T) {
	for _, tt := range allowlisted {
		t.Run(tt.target, func(t *testing.T) {
			g := newGateway(t)
			token := g.sign(claims(tt.action))

			rec := g.serve(get(t, tt.target, token))

			if rec.Code != http.StatusOK || rec.Body.String() != "media" {
				t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
			}
			if len(g.upstream) != 1 {
				t.Fatalf("%d requests reached StashApp, want 1", len(g.upstream))
			}
			if got := g.upstream[0].URL.RequestURI(); got != tt.target {
				t.Errorf("StashApp was asked for %q", got)
			}
			if got := g.upstream[0].Header.Get("Authorization"); got != "" {
				t.Errorf("the lease was forwarded to StashApp: %q", got)
			}
		})
	}
}

func TestALeaseIsServedWithEveryActionItPermits(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(allActions...))
	for _, tt := range allowlisted {
		rec := g.serve(get(t, tt.target, token))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d", tt.target, rec.Code)
		}
	}
	if len(g.upstream) != len(allowlisted) {
		t.Errorf("%d requests reached StashApp, want %d", len(g.upstream), len(allowlisted))
	}
}

func TestALeaseIsServedForHEADAndALowerCaseScheme(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(lease.ActionStream))
	head := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "/scene/"+scene+"/stream", nil)
	head.Header.Set("Authorization", "Bearer "+token)
	lower := get(t, "/scene/"+scene+"/stream", "")
	lower.Header.Set("Authorization", "bearer "+token)

	for _, req := range []*http.Request{head, lower} {
		if rec := g.serve(req); rec.Code != http.StatusOK {
			t.Errorf("%s with %q: status = %d", req.Method, req.Header.Get("Authorization")[:6], rec.Code)
		}
	}
}

func TestALeaseIsRefusedForAnotherScene(t *testing.T) {
	g := newGateway(t)
	token := g.sign(claims(allActions...))

	g.assertRefused(g.serve(get(t, "/scene/43/stream", token)), http.StatusForbidden, RefusalOutOfScope)
}

// TestALeaseIsRefusedForAnotherSpellingOfItsScene sends spellings StashApp would read as the
// leased scene, or that a path cleaner would turn into it. None is the scene as the lease names it.
func TestALeaseIsRefusedForAnotherSpellingOfItsScene(t *testing.T) {
	for _, target := range []string{
		"/scene/042/stream",
		"/scene/+42/stream",
		"/scene/%34%32/stream",
		"/scene/42%2Fstream",
		"/scene/42/stream/",
		"/scene/42//stream",
		"/scene//42/stream",
		"/scene/42/./stream",
		"/scene/43/../42/stream",
		"/scene/42/stream%2F",
		"/scene/42%20/stream",
		"/SCENE/42/stream",
		"/scene/42/STREAM",
	} {
		t.Run(target, func(t *testing.T) {
			g := newGateway(t)
			token := g.sign(claims(allActions...))

			g.assertRefused(g.serve(get(t, target, token)), http.StatusForbidden, RefusalOutOfScope)
		})
	}
}

func TestALeaseAddressedToAnotherPeerIsRefused(t *testing.T) {
	g := newGateway(t)
	c := claims(allActions...)
	c["peer"] = identity.PeerID("another-pairing-secret")
	token := g.sign(c)

	g.assertRefused(g.serve(get(t, "/scene/"+scene+"/stream", token)), http.StatusForbidden, RefusalOutOfScope)
}

func TestALeaseIsRefusedForAnActionItDoesNotPermit(t *testing.T) {
	for _, tt := range allowlisted {
		t.Run(tt.target, func(t *testing.T) {
			g := newGateway(t)
			var others []lease.Action
			for _, a := range allActions {
				if a != tt.action {
					others = append(others, a)
				}
			}
			token := g.sign(claims(others...))

			g.assertRefused(g.serve(get(t, tt.target, token)), http.StatusForbidden, RefusalOutOfScope)
		})
	}
}

func TestALeaseIsRefusedForAMethodOtherThanGETOrHEAD(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			g := newGateway(t)
			req := httptest.NewRequestWithContext(t.Context(), method, "/scene/"+scene+"/stream", nil)
			req.Header.Set("Authorization", "Bearer "+g.sign(claims(allActions...)))

			g.assertRefused(g.serve(req), http.StatusForbidden, RefusalOutOfScope)
		})
	}
}

func TestALeaseIsRefusedWithAnApiKeyAlongsideIt(t *testing.T) {
	g := newGateway(t)
	req := get(t, "/scene/"+scene+"/stream", g.sign(claims(allActions...)))
	req.Header.Set("ApiKey", "the-owner-api-key")

	g.assertRefused(g.serve(req), http.StatusUnauthorized, RefusalMissing)
}

func TestAnInvalidLeaseIsRefusedAsInvalid(t *testing.T) {
	stranger, strangerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		token func(g *testGateway) string
	}{
		{"signed by an unknown key", func(*testGateway) string {
			return signWith(t, strangerPriv, stranger, claims(allActions...))
		}},
		{"forged under the issuer's key id", func(g *testGateway) string {
			return signWith(t, strangerPriv, g.pub, claims(allActions...))
		}},
		{"not a lease", func(*testGateway) string { return "not-a-lease" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGateway(t)

			g.assertRefused(g.serve(get(t, "/scene/"+scene+"/stream", tt.token(g))), http.StatusUnauthorized, RefusalInvalid)
		})
	}
}

// TestALeaseWithoutUsableScopeClaimsIsRefusedAsInvalid covers genuine leases whose scope cannot
// be read: the issuer would never sign one, so it is refused as invalid rather than out of scope.
func TestALeaseWithoutUsableScopeClaimsIsRefusedAsInvalid(t *testing.T) {
	tests := []struct {
		name   string
		change func(map[string]any)
	}{
		{"no peer", func(c map[string]any) { delete(c, "peer") }},
		{"no scene", func(c map[string]any) { delete(c, "scene") }},
		{"a numeric scene", func(c map[string]any) { c["scene"] = 42 }},
		{"a scene with a leading zero", func(c map[string]any) { c["scene"] = "042" }},
		{"no actions", func(c map[string]any) { delete(c, "actions") }},
		{"actions that are not a list", func(c map[string]any) { c["actions"] = "stream" }},
		{"no expiry", func(c map[string]any) { delete(c, "exp") }},
		{"an expiry as a string", func(c map[string]any) { c["exp"] = "1796230800" }},
		{"a fractional expiry", func(c map[string]any) { c["exp"] = 1796230800.5 }},
		{"no limits", func(c map[string]any) { delete(c, "limits") }},
		{"no byte allowance", func(c map[string]any) { c["limits"] = map[string]any{"requests": 4} }},
		{"no request allowance", func(c map[string]any) { c["limits"] = map[string]any{"bytes": 1 << 30} }},
		{"a zero byte allowance", func(c map[string]any) { c["limits"] = map[string]any{"bytes": 0, "requests": 4} }},
		{"too many requests", func(c map[string]any) { c["limits"] = map[string]any{"bytes": 1 << 30, "requests": 65} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGateway(t)
			c := claims(allActions...)
			tt.change(c)

			g.assertRefused(g.serve(get(t, "/scene/"+scene+"/stream", g.sign(c))), http.StatusUnauthorized, RefusalInvalid)
		})
	}
}

// TestALeaseIsOnlyReadFromABearerAuthorizationHeader checks that a lease presented any other way
// is treated as no lease at all.
func TestALeaseIsOnlyReadFromABearerAuthorizationHeader(t *testing.T) {
	tests := []struct {
		name  string
		build func(r *http.Request, token string)
	}{
		{"in the query", func(r *http.Request, token string) { r.URL.RawQuery = "lease=" + token }},
		{"under another scheme", func(r *http.Request, token string) { r.Header.Set("Authorization", "Basic "+token) }},
		{"without a scheme", func(r *http.Request, token string) { r.Header.Set("Authorization", token) }},
		{"with an empty token", func(r *http.Request, _ string) { r.Header.Set("Authorization", "Bearer ") }},
		{"twice", func(r *http.Request, token string) {
			r.Header.Add("Authorization", "Bearer "+token)
			r.Header.Add("Authorization", "Bearer "+token)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGateway(t)
			req := get(t, "/scene/"+scene+"/stream", "")
			tt.build(req, g.sign(claims(allActions...)))

			g.assertRefused(g.serve(req), http.StatusUnauthorized, RefusalMissing)
		})
	}
}

func TestARefusalNeverLogsTheLease(t *testing.T) {
	g := newGateway(t)
	valid := g.sign(claims(lease.ActionStream))
	g.serve(get(t, "/scene/43/stream", valid))
	g.serve(get(t, "/scene/"+scene+"/stream", valid+"x"))

	for _, part := range strings.Split(valid, ".") {
		if strings.Contains(g.logs.String(), part) {
			t.Errorf("the log contains part of the lease: %s", g.logs)
		}
	}
	if g.logs.Len() == 0 {
		t.Error("the refusals were not logged")
	}
}
