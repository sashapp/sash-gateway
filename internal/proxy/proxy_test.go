package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"
)

// apiKey escapes differently in a query string and in a path, so every form the redactor
// searches for is exercised.
const apiKey = "stash+key/with=odd?chars&more"

// keyForms are every form in which the key could leave the gateway.
var keyForms = []string{apiKey, url.QueryEscape(apiKey), url.PathEscape(apiKey)}

type gateway struct {
	url      string
	stashURL string
	logs     *bytes.Buffer
	client   *http.Client
}

func newGateway(t *testing.T, key string, upstream http.Handler) gateway {
	t.Helper()
	stash := httptest.NewServer(upstream)
	t.Cleanup(stash.Close)
	return newGatewayTo(t, key, stash.URL)
}

func newGatewayTo(t *testing.T, key, stashURL string) gateway {
	t.Helper()
	return newGatewayWith(t, New, key, stashURL)
}

// newOwnerGateway is newGateway forwarding as ForOwner does.
func newOwnerGateway(t *testing.T, key string, upstream http.Handler) gateway {
	t.Helper()
	stash := httptest.NewServer(upstream)
	t.Cleanup(stash.Close)
	return newGatewayWith(t, ForOwner, key, stash.URL)
}

// newGatewayWith serves a gateway built by build in front of StashApp at stashURL.
func newGatewayWith(t *testing.T, build func(*url.URL, string, *slog.Logger) http.Handler, key, stashURL string) gateway {
	t.Helper()
	target, err := url.Parse(stashURL)
	if err != nil {
		t.Fatalf("parse StashApp URL: %v", err)
	}
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	gw := httptest.NewServer(build(target, key, logger))
	t.Cleanup(gw.Close)
	return gateway{
		url:      gw.URL,
		stashURL: stashURL,
		logs:     logs,
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Timeout:       10 * time.Second,
		},
	}
}

// reply is what a client received from the gateway, read in full.
type reply struct {
	status  int
	header  http.Header
	trailer http.Header
	length  int64
	body    []byte
	interim []http.Header
}

func (g gateway) do(t *testing.T, req *http.Request) reply {
	t.Helper()
	var interim []http.Header
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
			interim = append(interim, http.Header(header).Clone())
			return nil
		},
	}))
	res, err := g.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return reply{
		status: res.StatusCode, header: res.Header, trailer: res.Trailer,
		length: res.ContentLength, body: body, interim: interim,
	}
}

func (g gateway) get(t *testing.T, path string) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, g.url+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return g.do(t, req)
}

// assertKeyAbsent fails if any form of the key appears in any header name or value, the redirect
// target, any trailer, the body, or what the gateway logged.
func assertKeyAbsent(t *testing.T, g gateway, res reply) {
	t.Helper()
	check := func(where, s string) {
		t.Helper()
		for _, form := range keyForms {
			if strings.Contains(s, form) {
				t.Errorf("the api key (as %q) leaked through %s: %q", form, where, s)
			}
		}
	}
	for name, values := range res.header {
		check("a header name", name)
		for _, v := range values {
			check("header "+name, v)
		}
	}
	check("the redirect target", res.header.Get("Location"))
	for _, header := range res.interim {
		for name, values := range header {
			for _, v := range values {
				check("interim header "+name, v)
			}
		}
	}
	for name, values := range res.trailer {
		for _, v := range values {
			check("trailer "+name, v)
		}
	}
	check("the body", string(res.body))
	check("the log", g.logs.String())
}

// leakingStash answers like a StashApp that echoes its api key everywhere it can.
func leakingStash(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream response writer cannot flush")
			return
		}
		h := w.Header()
		h.Set("Link", "</scene/1/stream?apikey="+url.QueryEscape(apiKey)+">; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		h.Del("Link")

		h.Set("Trailer", "X-Echo-Trailer")
		h.Set("X-Echo", "key="+apiKey)
		h.Add("Set-Cookie", "session="+url.QueryEscape(apiKey)+"; Path=/")
		h.Set("Link", "</scene/"+url.PathEscape(apiKey)+"/preview>; rel=preload")
		h.Set("Location", "http://stash:9999/scene/1/stream?apikey="+url.QueryEscape(apiKey)+"&resolution=ORIGINAL")
		w.WriteHeader(http.StatusFound)

		_, _ = io.WriteString(w, `{"apiKey":"`+apiKey+`","paths":{"stream":"/scene/1/stream?apikey=`+url.QueryEscape(apiKey)+`"}}`)
		flusher.Flush()
		// The key split across two flushed writes, so it reaches the gateway in two reads.
		half := len(apiKey) / 2
		_, _ = io.WriteString(w, "\nsplit:"+apiKey[:half])
		flusher.Flush()
		_, _ = io.WriteString(w, apiKey[half:]+"\npath:/scene/"+url.PathEscape(apiKey)+"\n")
		flusher.Flush()

		h.Set("X-Echo-Trailer", apiKey)
	})
}

func TestKeyIsAbsentFromEveryPartOfTheResponse(t *testing.T) {
	g := newGateway(t, apiKey, leakingStash(t))

	res := g.get(t, "/scene/1/stream")

	if res.status != http.StatusFound {
		t.Fatalf("status = %d, want the upstream's 302", res.status)
	}
	assertKeyAbsent(t, g, res)

	location, err := url.Parse(res.header.Get("Location"))
	if err != nil {
		t.Fatalf("redirect target is not a URL: %v", err)
	}
	if location.Query().Has("apikey") {
		t.Errorf("redirect target kept the apikey parameter: %s", location)
	}
	if location.Path != "/scene/1/stream" || location.Query().Get("resolution") != "ORIGINAL" {
		t.Errorf("redirect target lost more than the api key: %s", location)
	}
	if len(res.interim) != 1 || res.interim[0].Get("Link") == "" {
		t.Errorf("interim responses = %v, want the 103 passed on so its redaction is exercised", res.interim)
	}
	if res.trailer.Get("X-Echo-Trailer") == "" {
		t.Errorf("trailer was not passed on at all, so its redaction was not exercised")
	}
	if !strings.Contains(string(res.body), "split:") {
		t.Errorf("body did not arrive: %q", res.body)
	}
}

func TestRedactionKeepsTheBodyLengthAndByteRanges(t *testing.T) {
	content := []byte(strings.Repeat("v", 40_000) + apiKey + strings.Repeat("v", 40_000))
	stash := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "scene.mp4", time.Time{}, bytes.NewReader(content))
	})
	g := newGateway(t, apiKey, stash)

	res := g.get(t, "/scene/1/stream")
	assertKeyAbsent(t, g, res)
	if res.length != int64(len(content)) || len(res.body) != len(content) {
		t.Errorf("length changed: Content-Length %d, body %d, upstream %d", res.length, len(res.body), len(content))
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, g.url+"/scene/1/stream", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Range", "bytes=39990-40100")
	res = g.do(t, req)
	assertKeyAbsent(t, g, res)
	if res.status != http.StatusPartialContent {
		t.Fatalf("status = %d, want 206", res.status)
	}
	want := strings.Repeat("v", 10) + strings.Repeat("*", len(apiKey)) + strings.Repeat("v", 111-10-len(apiKey))
	if string(res.body) != want {
		t.Errorf("range body = %q, want %q", res.body, want)
	}
	if got := res.header.Get("Content-Range"); got != "bytes 39990-40100/80029" {
		t.Errorf("Content-Range = %q", got)
	}
}

func TestKeyIsAbsentWhenStashAppCannotBeReached(t *testing.T) {
	stash := httptest.NewServer(http.NotFoundHandler())
	stashURL := stash.URL
	stash.Close()
	g := newGatewayTo(t, apiKey, stashURL)

	res := g.get(t, "/scene/"+url.PathEscape(apiKey)+"/stream?apikey="+url.QueryEscape(apiKey))

	if res.status != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", res.status)
	}
	if !strings.Contains(g.logs.String(), "forwarding to StashApp failed") {
		t.Errorf("the failure was not logged: %q", g.logs.String())
	}
	assertKeyAbsent(t, g, res)
}

func TestCompressedResponseIsRefused(t *testing.T) {
	stash := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, apiKey)
		_ = zw.Close()
	})
	g := newGateway(t, apiKey, stash)

	res := g.get(t, "/graphql")

	if res.status != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 for a body the gateway cannot search", res.status)
	}
	if res.header.Get("Content-Encoding") != "" {
		t.Errorf("the compressed body was passed on")
	}
	assertKeyAbsent(t, g, res)
}

func TestUpgradeIsRefusedWithoutForwarding(t *testing.T) {
	reached := false
	g := newGateway(t, apiKey, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, g.url+"/graphql", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	res := g.do(t, req)

	if res.status != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501", res.status)
	}
	if reached {
		t.Errorf("the upgrade request reached StashApp")
	}
	assertKeyAbsent(t, g, res)
}

// recordingStash remembers the last request it received.
type recordingStash struct {
	req *http.Request
}

func (s *recordingStash) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.req = r.Clone(r.Context())
	_, _ = io.WriteString(w, "ok")
}

func TestForwardedRequestCarriesOnlyTheConfiguredKey(t *testing.T) {
	stash := &recordingStash{}
	g := newGateway(t, apiKey, stash)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		g.url+"/scene/7/stream?apikey=forged&resolution=ORIGINAL", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set(APIKeyHeader, "forged")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("Range", "bytes=0-99")
	g.do(t, req)

	got := stash.req
	if got == nil {
		t.Fatal("the request did not reach StashApp")
	}
	if values := got.Header.Values(APIKeyHeader); len(values) != 1 || values[0] != apiKey {
		t.Errorf("ApiKey headers = %q, want only the configured key", values)
	}
	if got.URL.Query().Has("apikey") {
		t.Errorf("the client's apikey parameter was forwarded: %s", got.URL.RawQuery)
	}
	if got.URL.Path != "/scene/7/stream" || got.URL.Query().Get("resolution") != "ORIGINAL" {
		t.Errorf("forwarded %s?%s, want the client's path and other parameters", got.URL.Path, got.URL.RawQuery)
	}
	if got.Header.Get("Range") != "bytes=0-99" {
		t.Errorf("Range = %q, want it forwarded", got.Header.Get("Range"))
	}
	if ae := got.Header.Get("Accept-Encoding"); ae != "" {
		t.Errorf("Accept-Encoding = %q, want none so the response can be searched", ae)
	}
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
		if v := got.Header.Get(name); v != "" {
			t.Errorf("%s = %q, want the client kept from StashApp", name, v)
		}
	}
	if stashHost := strings.TrimPrefix(g.stashURL, "http://"); got.Host != stashHost {
		t.Errorf("Host = %q, want StashApp's own %q", got.Host, stashHost)
	}
}

// urlBuildingStash answers with the base URL StashApp would build its stream, preview and
// screenshot URLs from: the scheme from X-Forwarded-Proto and the host from Host. It echoes the
// X-Forwarded-Proto it received in Seen-Proto.
func urlBuildingStash() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Seen-Proto", r.Header.Get("X-Forwarded-Proto"))
		scheme := "http"
		if r.Header.Get("X-Forwarded-Proto") == "https" {
			scheme = "https"
		}
		_, _ = io.WriteString(w, scheme+"://"+r.Host+"/scene/478/stream") //nolint:gosec // G705: a test double echoing what it was sent
	})
}

func TestTheOwnersUrlsAddressTheGateway(t *testing.T) {
	tests := []struct {
		name, host, proto, want, wantProto string
	}{
		{"behind a TLS proxy", "sash-gateway.example.com", "https", "https://sash-gateway.example.com/scene/478/stream", "https"},
		{"behind a plain proxy", "gateway.lan:8080", "http", "http://gateway.lan:8080/scene/478/stream", "http"},
		{"reached directly", "gateway.lan:8080", "", "http://gateway.lan:8080/scene/478/stream", "http"},
		{"an unknown scheme stated", "gateway.lan:8080", "gopher", "http://gateway.lan:8080/scene/478/stream", "http"},
	}
	g := newOwnerGateway(t, apiKey, urlBuildingStash())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, g.url+"/graphql", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Host = tt.host
			if tt.proto != "" {
				req.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			res := g.do(t, req)

			if string(res.body) != tt.want {
				t.Errorf("StashApp built %q, want %q", res.body, tt.want)
			}
			if got := res.header.Get("Seen-Proto"); got != tt.wantProto {
				t.Errorf("X-Forwarded-Proto = %q, want %q", got, tt.wantProto)
			}
		})
	}
}

func TestTheOwnerIsOtherwiseForwardedAsByNew(t *testing.T) {
	stash := &recordingStash{}
	g := newOwnerGateway(t, apiKey, stash)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, g.url+"/scene/7/stream?apikey=forged", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set(APIKeyHeader, "forged")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Forwarded-Host", "elsewhere.example.com")
	g.do(t, req)

	got := stash.req
	if got == nil {
		t.Fatal("the request did not reach StashApp")
	}
	if values := got.Header.Values(APIKeyHeader); len(values) != 1 || values[0] != apiKey {
		t.Errorf("ApiKey headers = %q, want only the configured key", values)
	}
	if got.URL.Query().Has("apikey") {
		t.Errorf("the client's apikey parameter was forwarded: %s", got.URL.RawQuery)
	}
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "Forwarded"} {
		if v := got.Header.Get(name); v != "" {
			t.Errorf("%s = %q, want the client kept from StashApp", name, v)
		}
	}
}

func TestWithoutAKeyNothingIsAddedOrMasked(t *testing.T) {
	stash := &recordingStash{}
	g := newGateway(t, "", stash)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, g.url+"/scene/7/stream?apikey=forged", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set(APIKeyHeader, "forged")
	res := g.do(t, req)

	if res.status != http.StatusOK || string(res.body) != "ok" {
		t.Errorf("response = %d %q, want StashApp's", res.status, res.body)
	}
	if v := stash.req.Header.Values(APIKeyHeader); len(v) != 0 {
		t.Errorf("ApiKey headers = %q, want none", v)
	}
	if stash.req.URL.Query().Has("apikey") {
		t.Errorf("the client's apikey parameter was forwarded")
	}
}
