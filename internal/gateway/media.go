package gateway

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/sashapp/sash-gateway/internal/lease"
)

// scenePrefix starts every StashApp route that serves one scene's media.
const scenePrefix = "/scene/"

// mediaRoute is one StashApp route that serves a scene's media: the action a lease must permit for
// it, and the query parameters it may carry.
type mediaRoute struct {
	action lease.Action
	query  map[string]queryParam
}

// queryParam is a query parameter a media route accepts. It may appear at most once, and only with
// a value valid accepts.
type queryParam struct {
	required bool
	valid    func(string) bool
}

// mediaRoutes maps the path that follows a scene's id to its route. Each is a StashApp route that
// serves a stored file as it is, so none of them starts a transcode. A route accepts only the query
// parameters StashApp reads for it and that playback needs: anything else StashApp might come to
// read is never passed on.
var mediaRoutes = map[string]mediaRoute{
	"/stream":      {action: lease.ActionStream},
	"/preview":     {action: lease.ActionPreview},
	"/webp":        {action: lease.ActionAnimatedPreview},
	"/vtt/sprite":  {action: lease.ActionSprite},
	"/vtt/thumbs":  {action: lease.ActionThumbnailTrack},
	"/vtt/chapter": {action: lease.ActionChapterTrack},
	"/caption": {action: lease.ActionCaptions, query: map[string]queryParam{
		"lang": {required: true, valid: isCaptionLanguage},
		"type": {required: true, valid: isCaptionType},
	}},
	"/screenshot": {action: lease.ActionCover, query: map[string]queryParam{
		"t": {valid: isCacheBuster},
	}},
}

// mediaRequest is a request for one of the media routes.
type mediaRequest struct {
	// scene is the scene id as the path spells it, for the caller to compare with the lease.
	scene string

	action lease.Action

	// query is the request's query rebuilt from the parameters that were checked, which is what
	// is forwarded in place of the query as it was sent.
	query string
}

var (
	errNotMedia          = errors.New("the request is not one a lease can permit")
	errQueryNotPermitted = errors.New("the query is not one a lease can permit")
	errMediaBody         = errors.New("a media request has no body")
)

// parseMediaRequest returns the media request r makes, when it is a GET or HEAD of one of the
// media routes with a query that route accepts. The path is taken exactly as received, so a request
// whose path had to be unescaped is never recognised. A request with a body is refused, so that
// nothing a lease holder sends is ever passed on to StashApp but the request line and headers.
func parseMediaRequest(r *http.Request) (mediaRequest, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.URL.RawPath != "" {
		return mediaRequest{}, errNotMedia
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return mediaRequest{}, errMediaBody
	}
	rest, found := strings.CutPrefix(r.URL.Path, scenePrefix)
	if !found {
		return mediaRequest{}, errNotMedia
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return mediaRequest{}, errNotMedia
	}
	route, ok := mediaRoutes[rest[slash:]]
	if !ok {
		return mediaRequest{}, errNotMedia
	}
	query, ok := route.checkQuery(r.URL.RawQuery)
	if !ok {
		return mediaRequest{}, errQueryNotPermitted
	}
	return mediaRequest{scene: rest[:slash], action: route.action, query: query}, nil
}

// checkQuery returns raw rebuilt from its parameters, when every parameter is one the route
// accepts, appears once with a valid value, and every required one is present. A query that does
// not parse is refused rather than read the way some other parser might.
func (m mediaRoute) checkQuery(raw string) (string, bool) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", false
	}
	for name, vs := range values {
		param, ok := m.query[name]
		if !ok || len(vs) != 1 || !param.valid(vs[0]) {
			return "", false
		}
	}
	for name, param := range m.query {
		if _, ok := values[name]; param.required && !ok {
			return "", false
		}
	}
	return values.Encode(), true
}

// isCaptionLanguage accepts the language codes StashApp records for a caption file: "00" for an
// unknown language, otherwise the two- or three-letter ISO 639 code from the file's name.
func isCaptionLanguage(s string) bool {
	if s == "00" {
		return true
	}
	if len(s) < 2 || len(s) > 3 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// isCaptionType accepts the caption formats StashApp reads.
func isCaptionType(s string) bool {
	return s == "vtt" || s == "srt"
}

// isCacheBuster accepts the timestamp StashApp appends to a cover's address so that a changed cover
// is fetched afresh.
func isCacheBuster(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
