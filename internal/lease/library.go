package lease

import (
	"encoding/json"
	"fmt"
	"time"
)

// LibraryUse is the "use" claim of a library token: a token the issuer signs for the owner of a
// peer, which reads that peer's library on the library route and permits nothing else.
const LibraryUse = "library"

// LibraryClaims are the claims of a verified library token that decide what it permits.
type LibraryClaims struct {
	// ID is the token's unique id, the JWT "jti", which the issuer names it by when it revokes it,
	// on the same feed as a lease.
	ID string

	// Peer is the peer id of the gateway the token is addressed to.
	Peer string

	// Expiry is the instant the issuer set for the token to stop being accepted. CheckExpiry
	// allows ClockSkew past it.
	Expiry time.Time
}

// libraryClaimsJSON is the wire form of the claims LibraryClaims holds, and of "use".
type libraryClaimsJSON struct {
	ID   *string         `json:"jti"`
	Peer *string         `json:"peer"`
	Use  *string         `json:"use"`
	Exp  json.RawMessage `json:"exp"`
}

// ParseLibraryClaims reads the claims of payload, the payload of a token Verify accepted, as a
// library token. A token whose "use" is not LibraryUse, a lease among them, is refused with an
// error wrapping ErrOutOfScope: it is genuine, but not for the library. A library token must carry
// an id, name a peer and an expiry; one that does not is refused with an error wrapping
// ErrInvalid.
func ParseLibraryClaims(payload []byte) (LibraryClaims, error) {
	var raw libraryClaimsJSON
	if err := json.Unmarshal(payload, &raw); err != nil {
		return LibraryClaims{}, invalid("its claims are malformed")
	}
	switch {
	case raw.Use == nil || *raw.Use != LibraryUse:
		return LibraryClaims{}, outOfScope("it is not a library token")
	case raw.ID == nil || *raw.ID == "":
		return LibraryClaims{}, invalid("it has no id")
	case raw.Peer == nil || *raw.Peer == "":
		return LibraryClaims{}, invalid("it names no peer")
	}
	expiry, ok := parseNumericDate(raw.Exp)
	if !ok {
		return LibraryClaims{}, invalid("it has no usable expiry")
	}
	return LibraryClaims{ID: *raw.ID, Peer: *raw.Peer, Expiry: expiry}, nil
}

// Permit returns nil when the token is addressed to the gateway whose peer id is peer, and an
// error wrapping ErrOutOfScope otherwise, so that one sharer's token cannot read another sharer's
// library.
func (c LibraryClaims) Permit(peer string) error {
	if c.Peer != peer {
		return outOfScope("it is addressed to another peer")
	}
	return nil
}

// CheckExpiry returns nil while the token is current at now, and an error wrapping ErrExpired once
// now is ClockSkew or more past its expiry, as a lease's does.
func (c LibraryClaims) CheckExpiry(now time.Time) error {
	if now.Before(c.Expiry.Add(ClockSkew)) {
		return nil
	}
	return fmt.Errorf("%w: it expired at %s", ErrExpired, c.Expiry.UTC().Format(time.RFC3339))
}
