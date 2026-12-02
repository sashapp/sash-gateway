package gateway

import (
	"net/http"
	"strings"

	"github.com/sashapp/sash-gateway/internal/lease"
)

// scenePrefix starts every StashApp route that serves one scene's media.
const scenePrefix = "/scene/"

// mediaRoutes maps the path that follows a scene's id to the action it performs. Each is a
// StashApp route that serves a stored file as it is, so none of them starts a transcode.
var mediaRoutes = map[string]lease.Action{
	"/stream":      lease.ActionStream,
	"/preview":     lease.ActionPreview,
	"/webp":        lease.ActionAnimatedPreview,
	"/vtt/sprite":  lease.ActionSprite,
	"/vtt/thumbs":  lease.ActionThumbnailTrack,
	"/vtt/chapter": lease.ActionChapterTrack,
	"/caption":     lease.ActionCaptions,
	"/screenshot":  lease.ActionCover,
}

// mediaRequest returns the scene a request names and the action it asks for, when it is a GET or
// HEAD of one of the media routes. The path is taken exactly as received, so a request whose path
// had to be unescaped is never recognised; the scene id is returned as spelled, for the caller to
// compare with the lease.
func mediaRequest(r *http.Request) (scene string, action lease.Action, ok bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.URL.RawPath != "" {
		return "", "", false
	}
	rest, found := strings.CutPrefix(r.URL.Path, scenePrefix)
	if !found {
		return "", "", false
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", false
	}
	action, ok = mediaRoutes[rest[slash:]]
	if !ok {
		return "", "", false
	}
	return rest[:slash], action, true
}
