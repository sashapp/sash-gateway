package library

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const apiKey = "the-stashapp-api-key"

// stubStashApp is a StashApp that records every request and answers each with body.
type stubStashApp struct {
	server *httptest.Server
	status int
	body   string

	mu       sync.Mutex
	requests []recorded
}

type recorded struct {
	method string
	path   string
	query  string
	header http.Header
	body   []byte
}

func newStub(t *testing.T, body string) *stubStashApp {
	t.Helper()
	s := &stubStashApp{status: http.StatusOK, body: body}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), data})
		status, body := s.status, s.body
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *stubStashApp) handler(t *testing.T, key string) *Handler {
	t.Helper()
	base, err := url.Parse(s.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return New(base, key, s.server.Client(), slog.New(slog.DiscardHandler))
}

func (s *stubStashApp) reached() []recorded {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recorded(nil), s.requests...)
}

func serve(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, nil))
	return rec
}

// answer is what StashApp answers for a library of count scenes, holding scenes. Every scene
// carries what a library must never repeat: a path, a file name, a rating and activity counts.
func answer(count int, scenes ...string) string {
	return `{"data":{"findScenes":{"count":` + strconv.Itoa(count) + `,"scenes":[` + strings.Join(scenes, ",") + `]}}}`
}

const matched = `{"id":"42","title":"Holiday","date":"2024-05-01","rating100":80,"o_counter":3,"play_count":7,
  "path":"/media/holiday.mp4",
  "stash_ids":[{"endpoint":"https://theporndb.net/graphql","stash_id":"tpdb-1"},
               {"endpoint":"https://StashDB.org/graphql","stash_id":"5B0D1A7C-0000-4000-8000-000000000001"}],
  "files":[{"path":"/media/holiday.mp4","basename":"holiday.mp4","video_codec":"h264","audio_codec":"aac","format":"mp4",
            "width":1920,"height":1080,"duration":1834.5,"size":3000000000},
           {"path":"/media/holiday-2.mkv","video_codec":"hevc","audio_codec":"opus","format":"mkv","width":3840,"height":2160,"duration":1834.5,"size":9}],
  "studio":{"id":"3","name":"Studio","details":"private"},
  "performers":[{"id":"7","name":"Performer","rating100":100}],
  "tags":[{"id":"9","name":"Tag"}]}`

const unmatched = `{"id":"43","title":"Unmatched","stash_ids":[],"files":[{"video_codec":"h264","audio_codec":"aac","format":"mp4","width":1,"height":1,"duration":1,"size":1}],"performers":[],"tags":[]}`

const otherBox = `{"id":"44","stash_ids":[{"endpoint":"https://theporndb.net/graphql","stash_id":"tpdb-2"}],"files":[],"performers":[],"tags":[]}`

const noFile = `{"id":"45","stash_ids":[{"endpoint":"https://stashdb.org/graphql","stash_id":"5b0d1a7c-0000-4000-8000-000000000002"}],"files":[],"performers":[],"tags":[]}`

const silent = `{"id":"46","title":" ","date":null,"stash_ids":[{"endpoint":"https://stashdb.org/graphql","stash_id":"5b0d1a7c-0000-4000-8000-000000000003"}],
  "files":[{"video_codec":"h264","audio_codec":"","format":"mp4","width":640,"height":480,"duration":10,"size":5}],"studio":null,"performers":null,"tags":null}`

// share/library-manifest, "Library answered to the owner": the title, ids, file facts and labels of
// a scene, and no path, file name, rating or count. A scene matched to another stash-box only is
// unmatched, and a matched scene without a file is left out without being counted.
func TestTheLibraryHoldsWhatTheSelectionNeedsAndNothingElse(t *testing.T) {
	stub := newStub(t, answer(5, matched, unmatched, otherBox, noFile, silent))

	rec := serve(t, stub.handler(t, apiKey), http.MethodGet, "/.well-known/sash-gateway/library")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
	}
	want := `{"scenes":[` +
		`{"scene":"42","stashDbScene":"5b0d1a7c-0000-4000-8000-000000000001","videoCodec":"h264","audioCodec":"aac","container":"mp4",` +
		`"width":1920,"height":1080,"duration":1834.5,"size":3000000000,"title":"Holiday","date":"2024-05-01",` +
		`"studio":{"id":"3","name":"Studio"},"performers":[{"id":"7","name":"Performer"}],"tags":[{"id":"9","name":"Tag"}]},` +
		`{"scene":"46","stashDbScene":"5b0d1a7c-0000-4000-8000-000000000003","videoCodec":"h264","audioCodec":null,"container":"mp4",` +
		`"width":640,"height":480,"duration":10,"size":5,"title":null,"date":null,"studio":null,"performers":[],"tags":[]}` +
		`],"unmatched":2,"total":5,"next":null}`
	if got := rec.Body.String(); got != want {
		t.Errorf("body =\n%s\nwant\n%s", got, want)
	}
	for _, leaked := range []string{"/media", "holiday.mp4", "basename", "path", "rating", "o_counter", "play_count", "private", "tpdb", "hevc"} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Errorf("the library holds %q", leaked)
		}
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
}

// share/media-gateway, "Owner reads the library": nothing the request carries reaches StashApp but
// the page number, and StashApp is asked the one fixed query.
func TestNothingFromTheRequestReachesStashApp(t *testing.T) {
	stub := newStub(t, answer(0))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/sash-gateway/library?page=3", nil)
	req.Header.Set("Cookie", "session=viewer")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("Accept-Language", "de")
	req.Header.Set("X-Sash-Query", "{ configuration { general { apiKey } } }")

	stub.handler(t, apiKey).ServeHTTP(httptest.NewRecorder(), req)

	reached := stub.reached()
	if len(reached) != 1 {
		t.Fatalf("%d requests reached StashApp", len(reached))
	}
	got := reached[0]
	if got.method != http.MethodPost || got.path != "/graphql" || got.query != "" {
		t.Errorf("StashApp was asked %s %s?%s", got.method, got.path, got.query)
	}
	wantBody, _ := json.Marshal(map[string]any{"query": query, "variables": map[string]int{"page": 3}})
	if string(got.body) != string(wantBody) {
		t.Errorf("StashApp was sent %s", got.body)
	}
	for name := range got.header {
		switch name {
		case "Content-Type", "Content-Length", "Apikey", "User-Agent", "Accept-Encoding":
		default:
			t.Errorf("StashApp was sent the header %s: %q", name, got.header.Values(name))
		}
	}
	if got.header.Get("ApiKey") != apiKey {
		t.Errorf("ApiKey = %q, want the configured key", got.header.Get("ApiKey"))
	}
}

// The query asks StashApp for nothing a library must not hold, so StashApp never sends it.
func TestTheQueryAsksForNoPathRatingOrActivity(t *testing.T) {
	for _, field := range []string{"path", "basename", "rating", "o_counter", "play_count", "play_duration", "resume_time", "details", "url"} {
		if strings.Contains(query, field) {
			t.Errorf("the query asks for %q", field)
		}
	}
	if !strings.Contains(query, "per_page: "+strconv.Itoa(PageSize)+",") {
		t.Errorf("the query does not read PageSize scenes a page")
	}
}

func TestNoApiKeyIsSentWhenNoneIsConfigured(t *testing.T) {
	stub := newStub(t, answer(0))

	serve(t, stub.handler(t, ""), http.MethodGet, "/.well-known/sash-gateway/library")

	if got := stub.reached()[0].header.Values("ApiKey"); len(got) != 0 {
		t.Errorf("ApiKey = %q", got)
	}
}

func TestPagesNameTheNextUntilTheLast(t *testing.T) {
	stub := newStub(t, answer(2*PageSize+1))
	h := stub.handler(t, apiKey)

	for page, want := range map[string]string{"": `"next":2`, "?page=2": `"next":3`, "?page=3": `"next":null`, "?page=4": `"next":null`} {
		rec := serve(t, h, http.MethodGet, "/.well-known/sash-gateway/library"+page)
		if !strings.HasSuffix(rec.Body.String(), want+"}") {
			t.Errorf("page %q: body %q, want %s", page, rec.Body, want)
		}
	}
}

// A request the route does not take is refused without asking StashApp anything.
func TestARequestTheRouteDoesNotTakeIsRefused(t *testing.T) {
	stub := newStub(t, answer(0))
	h := stub.handler(t, apiKey)

	for _, q := range []string{"page=0", "page=01", "page=-1", "page=+1", "page=x", "page=", "page=1&page=2", "page=1&query=x", "query=x", "page=100001", "page=9999999999999999999999"} {
		if rec := serve(t, h, http.MethodGet, "/.well-known/sash-gateway/library?"+q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d", q, rec.Code)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if rec := serve(t, h, method, "/.well-known/sash-gateway/library"); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: status = %d", method, rec.Code)
		}
	}
	withBody := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/sash-gateway/library", strings.NewReader(`{"query":"{ version }"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, withBody)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("a body: status = %d", rec.Code)
	}
	if n := len(stub.reached()); n != 0 {
		t.Errorf("%d requests reached StashApp", n)
	}
	if rec := serve(t, h, http.MethodGet, "/.well-known/sash-gateway/library?page=100000"); rec.Code != http.StatusOK {
		t.Errorf("the last page: status = %d", rec.Code)
	}
}

// share/library-manifest, "Gateway cannot be reached": a StashApp that cannot be read is answered
// as a failure, never as an empty library.
func TestAnUnreadableStashAppIsABadGateway(t *testing.T) {
	for name, configure := range map[string]func(*stubStashApp){
		"refused":     func(s *stubStashApp) { s.status = http.StatusUnauthorized },
		"failing":     func(s *stubStashApp) { s.status = http.StatusInternalServerError },
		"errors":      func(s *stubStashApp) { s.body = `{"errors":[{"message":"no"}],"data":null}` },
		"no data":     func(s *stubStashApp) { s.body = `{}` },
		"not json":    func(s *stubStashApp) { s.body = `<html>` },
		"unreachable": func(s *stubStashApp) { s.server.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStub(t, answer(0))
			h := stub.handler(t, apiKey)
			configure(stub)

			rec := serve(t, h, http.MethodGet, "/.well-known/sash-gateway/library")

			if rec.Code != http.StatusBadGateway {
				t.Errorf("status = %d, body %q", rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), apiKey) {
				t.Error("the answer holds the api key")
			}
		})
	}
}

func TestAHeadIsAnsweredWithoutABody(t *testing.T) {
	stub := newStub(t, answer(1, matched))

	rec := serve(t, stub.handler(t, apiKey), http.MethodHead, "/.well-known/sash-gateway/library")

	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("status = %d, body %d bytes, Content-Length %q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Length"))
	}
}
