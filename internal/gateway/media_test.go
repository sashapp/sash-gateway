package gateway

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/sashapp/sash-gateway/internal/lease"
)

func TestEveryActionHasAnAllowlistedRequest(t *testing.T) {
	var covered []lease.Action
	for _, a := range allowlisted {
		covered = append(covered, a.action)
	}
	for _, action := range allActions {
		if !slices.Contains(covered, action) {
			t.Errorf("no allowlisted request for %q", action)
		}
	}
	if len(mediaRoutes) != len(allActions) {
		t.Errorf("%d media routes, but %d actions", len(mediaRoutes), len(allActions))
	}
}

// TestNoOtherRouteIsServedOnALease sends every other route StashApp has, on a lease for the scene
// that permits every action: GraphQL and its playground, the interface, the configuration and
// plugin routes, the transcoded and segmented streams, the scene routes outside the allowlist, the
// hash-addressed sprite routes and the other kinds of object. None of them is forwarded.
func TestNoOtherRouteIsServedOnALease(t *testing.T) {
	const hash = "1f2e3d4c5b6a7980"
	tests := []struct {
		method string
		target string
	}{
		{http.MethodPost, "/graphql"},
		{http.MethodGet, "/graphql"},
		{http.MethodGet, "/graphql?query=%7BfindScenes%7Bcount%7D%7D"},
		{http.MethodGet, "/graphql?query=%7Bconfiguration%7Bgeneral%7BapiKey%7D%7D%7D"},
		{http.MethodPost, "/graphql?query=mutation%7BsceneDestroy%7D"},
		{http.MethodGet, "/playground"},

		{http.MethodGet, "/"},
		{http.MethodGet, "/scenes"},
		{http.MethodGet, "/scenes/" + scene},
		{http.MethodGet, "/settings"},
		{http.MethodGet, "/favicon.ico"},
		{http.MethodGet, "/assets/index.js"},
		{http.MethodGet, "/login"},
		{http.MethodPost, "/login"},
		{http.MethodGet, "/logout"},

		{http.MethodGet, "/css"},
		{http.MethodGet, "/javascript"},
		{http.MethodGet, "/customlocales"},
		{http.MethodGet, "/custom/file"},
		{http.MethodGet, "/plugin/x/javascript"},
		{http.MethodGet, "/plugin/x/assets/file"},
		{http.MethodGet, "/downloads/token/file"},

		{http.MethodGet, "/scene/" + scene + "/stream.mp4"},
		{http.MethodGet, "/scene/" + scene + "/stream.mp4?resolution=ORIGINAL"},
		{http.MethodGet, "/scene/" + scene + "/stream.webm"},
		{http.MethodGet, "/scene/" + scene + "/stream.mkv"},
		{http.MethodGet, "/scene/" + scene + "/stream.m3u8"},
		{http.MethodGet, "/scene/" + scene + "/stream.m3u8/0.ts"},
		{http.MethodGet, "/scene/" + scene + "/stream.mpd"},
		{http.MethodGet, "/scene/" + scene + "/stream.mpd/0_v.webm"},
		{http.MethodGet, "/scene/" + scene + "/stream.mpd/0_a.webm"},

		{http.MethodGet, "/scene"},
		{http.MethodGet, "/scene/"},
		{http.MethodGet, "/scene/" + scene},
		{http.MethodGet, "/scene/" + scene + "/"},
		{http.MethodGet, "/scene/" + scene + "/vtt"},
		{http.MethodGet, "/scene/" + scene + "/funscript"},
		{http.MethodGet, "/scene/" + scene + "/interactive_csv"},
		{http.MethodGet, "/scene/" + scene + "/interactive_heatmap"},
		{http.MethodGet, "/scene/" + scene + "/scene_marker/1/stream"},
		{http.MethodGet, "/scene/" + scene + "/scene_marker/1/preview"},
		{http.MethodGet, "/scene/" + scene + "/scene_marker/1/screenshot"},
		{http.MethodGet, "/scene/" + hash + "_thumbs.vtt"},
		{http.MethodGet, "/scene/" + hash + "_sprite.jpg"},

		{http.MethodGet, "/performer/1/image"},
		{http.MethodGet, "/studio/1/image"},
		{http.MethodGet, "/tag/1/image"},
		{http.MethodGet, "/group/1/frontimage"},
		{http.MethodGet, "/image/1/image"},
		{http.MethodGet, "/image/1/thumbnail"},
		{http.MethodGet, "/gallery/1/cover"},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			g := newGateway(t)
			req := httptest.NewRequestWithContext(t.Context(), tt.method, tt.target, nil)
			req.Header.Set("Authorization", "Bearer "+g.sign(claims(allActions...)))

			g.assertRefused(g.serve(req), http.StatusForbidden, RefusalOutOfScope)
		})
	}
}

// TestAMediaRouteIsRefusedWithAQueryItDoesNotAccept covers parameters StashApp reads on other
// routes, parameters it reads on these routes but playback does not need, and unusable values,
// repetitions and spellings of the parameters that are accepted.
func TestAMediaRouteIsRefusedWithAQueryItDoesNotAccept(t *testing.T) {
	for _, target := range []string{
		"/stream?resolution=ORIGINAL",
		"/stream?start=10",
		"/stream?apikey=the-owner-api-key",
		"/stream?t=1700000000",
		"/preview?x=1",
		"/vtt/thumbs?lang=en",
		"/screenshot?default=true",
		"/screenshot?t=1700000000&default=true",
		"/screenshot?t=",
		"/screenshot?t",
		"/screenshot?t=abc",
		"/screenshot?t=-1",
		"/screenshot?t=123456789012345678901",
		"/screenshot?t=1&t=2",
		"/screenshot?T=1",
		"/caption",
		"/caption?lang=en",
		"/caption?type=vtt",
		"/caption?lang=en&type=ass",
		"/caption?lang=en&type=VTT",
		"/caption?lang=english&type=vtt",
		"/caption?lang=e&type=vtt",
		"/caption?lang=e1&type=vtt",
		"/caption?lang=../en&type=vtt",
		"/caption?lang=en&lang=de&type=vtt",
		"/caption?lang=en&type=vtt&type=srt",
		"/caption?lang=en&type=vtt&x=1",
		"/caption?lang=en;type=vtt",
		"/caption?lang=%zz&type=vtt",
		"/stream?x;y",
		"/screenshot?t=1&%zz",
		"/caption?lang=en&type=vtt&x;y",
	} {
		t.Run(target, func(t *testing.T) {
			g := newGateway(t)
			token := g.sign(claims(allActions...))

			g.assertRefused(g.serve(get(t, "/scene/"+scene+target, token)), http.StatusForbidden, RefusalOutOfScope)
		})
	}
}

// TestAnAcceptedQueryIsForwardedAsRebuilt checks that StashApp is sent the parameters the gateway
// checked, in one canonical spelling, rather than the query the client wrote.
func TestAnAcceptedQueryIsForwardedAsRebuilt(t *testing.T) {
	tests := []struct {
		target    string
		forwarded string
	}{
		{"/screenshot?t=1700000000", "/screenshot?t=1700000000"},
		{"/screenshot?", "/screenshot"},
		{"/stream?", "/stream"},
		{"/caption?lang=00&type=srt", "/caption?lang=00&type=srt"},
		{"/caption?type=vtt&lang=deu", "/caption?lang=deu&type=vtt"},
		{"/caption?l%61ng=EN&type=vtt", "/caption?lang=EN&type=vtt"},
		{"/caption?lang=en&&type=vtt&", "/caption?lang=en&type=vtt"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			g := newGateway(t)
			token := g.sign(claims(allActions...))

			rec := g.serve(get(t, "/scene/"+scene+tt.target, token))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
			}
			if len(g.upstream) != 1 {
				t.Fatalf("%d requests reached StashApp, want 1", len(g.upstream))
			}
			if got, want := g.upstream[0].URL.RequestURI(), "/scene/"+scene+tt.forwarded; got != want {
				t.Errorf("StashApp was asked for %q, want %q", got, want)
			}
		})
	}
}
