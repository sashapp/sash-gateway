package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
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

// ErrExpired is the cause of a refusal by Claims.CheckExpiry: the lease is genuine, but its expiry
// has passed, so a fresh lease would be served where this one is not.
var ErrExpired = errors.New("the lease has expired")

// ClockSkew is how long past its expiry a lease is still accepted. It keeps a gateway whose clock
// runs a little ahead of the issuer's from refusing leases that were only just issued.
const ClockSkew = time.Minute

// Claims are the claims of a verified lease that decide what it permits.
type Claims struct {
	// ID is the lease's unique id, the JWT "jti", which the issuer names it by when it revokes it.
	ID string

	// Peer is the peer id of the gateway the lease is addressed to.
	Peer string

	// Scene is the peer-local id of the one scene the lease covers, in StashApp's decimal form.
	Scene string

	// Actions are the actions the lease permits on Scene. A name this gateway does not know
	// permits nothing.
	Actions []Action

	// Expiry is the instant the issuer set for the lease to stop being served. CheckExpiry allows
	// ClockSkew past it.
	Expiry time.Time

	// Limits are the resources the lease may use at the gateway.
	Limits Limits
}

// Limits are the resources one lease may use at the gateway it is addressed to.
type Limits struct {
	// Bytes is how many response body bytes the lease may transfer, over all its requests.
	Bytes int64

	// Requests is how many of the lease's requests may be in flight at once.
	Requests int
}

// MaxRequests is the most simultaneous requests a lease may permit. A lease permitting more is
// refused, so that no lease can claim the whole gateway.
const MaxRequests = 64

// claimsJSON is the wire form of the claims Claims holds. Every other claim is left to whoever
// checks it.
type claimsJSON struct {
	Use     json.RawMessage `json:"use"`
	ID      *string         `json:"jti"`
	Peer    *string         `json:"peer"`
	Scene   *string         `json:"scene"`
	Actions *[]Action       `json:"actions"`
	Exp     json.RawMessage `json:"exp"`
	Limits  *limitsJSON     `json:"limits"`
}

// limitsJSON is the wire form of Limits.
type limitsJSON struct {
	Bytes    json.RawMessage `json:"bytes"`
	Requests json.RawMessage `json:"requests"`
}

// ParseClaims reads the scope and expiry claims of payload, the payload of a lease Verify accepted.
// A lease must carry an id, name a peer, a scene whose id is a positive decimal without a sign or leading zeros,
// an array of actions and an expiry; a lease that does not is refused with an error wrapping
// ErrInvalid.
//
// The expiry is the JWT "exp" claim, a NumericDate, in whole seconds since the Unix epoch: a
// fraction, an exponent, a sign or a quoted number is refused.
//
// The limits are the "limits" claim, an object holding "bytes" and "requests", each a positive
// integer written in plain decimal digits, the requests no more than MaxRequests. A lease without
// them is invalid rather than unlimited, because the issuer never signs one.
//
// The scene id is required in its one canonical spelling because it is compared with the request
// path character for character, and StashApp would read "042" or "+42" as scene 42.
//
// A lease states no "use". A token that states one, whatever it is and null included, is another kind of token the
// issuer signs, a library token among them, and is refused with an error wrapping ErrOutOfScope
// before any other claim is read, so that no such token is ever taken for a lease.
func ParseClaims(payload []byte) (Claims, error) {
	var raw claimsJSON
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Claims{}, invalid("its scope claims are malformed")
	}
	switch {
	case raw.Use != nil:
		return Claims{}, outOfScope("it states a use, so it is not a lease")
	case raw.ID == nil || *raw.ID == "":
		return Claims{}, invalid("it has no id")
	case raw.Peer == nil || *raw.Peer == "":
		return Claims{}, invalid("it names no peer")
	case raw.Scene == nil || !isSceneID(*raw.Scene):
		return Claims{}, invalid("it names no scene")
	case raw.Actions == nil:
		return Claims{}, invalid("it lists no actions")
	}
	expiry, ok := parseNumericDate(raw.Exp)
	if !ok {
		return Claims{}, invalid("it has no usable expiry")
	}
	limits, ok := parseLimits(raw.Limits)
	if !ok {
		return Claims{}, invalid("it has no usable limits")
	}
	return Claims{ID: *raw.ID, Peer: *raw.Peer, Scene: *raw.Scene, Actions: *raw.Actions, Expiry: expiry, Limits: limits}, nil
}

// parseLimits returns the limits of raw, whose byte allowance and simultaneous requests are both
// positive, the requests no more than MaxRequests.
func parseLimits(raw *limitsJSON) (Limits, bool) {
	if raw == nil {
		return Limits{}, false
	}
	bytes, ok := parsePositive(raw.Bytes)
	if !ok {
		return Limits{}, false
	}
	requests, ok := parsePositive(raw.Requests)
	if !ok || requests > MaxRequests {
		return Limits{}, false
	}
	return Limits{Bytes: bytes, Requests: int(requests)}, true
}

// parsePositive returns the value of raw, a JSON integer greater than zero written in plain
// decimal digits that fits an int64.
func parsePositive(raw json.RawMessage) (int64, bool) {
	if !isDigits(raw) {
		return 0, false
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// CheckExpiry returns nil while the lease is current at now, and an error wrapping ErrExpired once
// now is ClockSkew or more past its expiry.
//
// It is checked for each request as it arrives: a stream that began while the lease was current is
// not cut off when the lease expires.
func (c Claims) CheckExpiry(now time.Time) error {
	if now.Before(c.Expiry.Add(ClockSkew)) {
		return nil
	}
	return fmt.Errorf("%w: it expired at %s", ErrExpired, c.Expiry.UTC().Format(time.RFC3339))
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

// MaxNumericDate is the last second of the year 9999. A later expiry is refused, so that no
// arithmetic on it can overflow time.Time.
const MaxNumericDate = 253402300799

// parseNumericDate returns the instant of raw, a JSON integer of seconds since the Unix epoch
// written in plain decimal digits, no later than MaxNumericDate.
func parseNumericDate(raw json.RawMessage) (time.Time, bool) {
	if !isDigits(raw) {
		return time.Time{}, false
	}
	seconds, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || seconds > MaxNumericDate {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}

// isDigits reports whether raw is made of decimal digits only. An empty raw is not rejected here;
// strconv refuses it.
func isDigits(raw json.RawMessage) bool {
	for _, b := range raw {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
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
