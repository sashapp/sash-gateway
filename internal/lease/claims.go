package lease

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Action is a kind of media request a lease can permit on its scene.
type Action string

// The actions a lease can permit: the media needed to play and scrub one scene, and nothing else.
const (
	ActionStream          Action = "stream"
	ActionPreview         Action = "preview"
	ActionAnimatedPreview Action = "animated-preview"
	ActionSprite          Action = "sprite"
	ActionThumbnailTrack  Action = "thumbnail-track"
	ActionChapterTrack    Action = "chapter-track"
	ActionCaptions        Action = "captions"
	ActionCover           Action = "cover"
)

// ErrOutOfScope is the cause of a refusal by Claims.Permit: the lease is genuine, but it was not
// issued for this peer, this scene or this action.
var ErrOutOfScope = errors.New("the request is outside the lease's scope")

// Claims are the claims of a verified lease that decide what it permits.
type Claims struct {
	// Peer is the peer id of the gateway the lease is addressed to.
	Peer string

	// Scene is the peer-local id of the one scene the lease covers, in StashApp's decimal form.
	Scene string

	// Actions are the actions the lease permits on Scene. A name this gateway does not know
	// permits nothing.
	Actions []Action
}

// claimsJSON is the wire form of the claims Claims holds. Every other claim is left to whoever
// checks it.
type claimsJSON struct {
	Peer    *string   `json:"peer"`
	Scene   *string   `json:"scene"`
	Actions *[]Action `json:"actions"`
}

// ParseClaims reads the scope claims of payload, the payload of a lease Verify accepted. A lease
// must name a peer, a scene whose id is a positive decimal without a sign or leading zeros, and an
// array of actions; a lease that does not is refused with an error wrapping ErrInvalid.
//
// The scene id is required in its one canonical spelling because it is compared with the request
// path character for character, and StashApp would read "042" or "+42" as scene 42.
func ParseClaims(payload []byte) (Claims, error) {
	var raw claimsJSON
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Claims{}, invalid("its scope claims are malformed")
	}
	switch {
	case raw.Peer == nil || *raw.Peer == "":
		return Claims{}, invalid("it names no peer")
	case raw.Scene == nil || !isSceneID(*raw.Scene):
		return Claims{}, invalid("it names no scene")
	case raw.Actions == nil:
		return Claims{}, invalid("it lists no actions")
	}
	return Claims{Peer: *raw.Peer, Scene: *raw.Scene, Actions: *raw.Actions}, nil
}

// Permit returns nil when the lease permits action on scene at the gateway whose peer id is peer,
// and an error wrapping ErrOutOfScope otherwise.
func (c Claims) Permit(peer, scene string, action Action) error {
	switch {
	case c.Peer != peer:
		return outOfScope("it is addressed to another peer")
	case c.Scene != scene:
		return outOfScope("it covers another scene")
	}
	for _, permitted := range c.Actions {
		if permitted == action {
			return nil
		}
	}
	return outOfScope("it does not permit this action")
}

// isSceneID reports whether s is a positive decimal integer without a sign or leading zeros.
func isSceneID(s string) bool {
	if s == "" || s[0] == '0' || len(s) > 19 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func outOfScope(reason string) error {
	return fmt.Errorf("%w: %s", ErrOutOfScope, reason)
}
