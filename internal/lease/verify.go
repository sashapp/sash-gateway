package lease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MaxTokenSize is the longest lease the gateway reads. A lease carries a handful of claims, so
// anything longer is refused before any of it is decoded.
const MaxTokenSize = 4096

// ErrInvalid is the cause of every refusal by Verify: a lease that is malformed, names an
// unknown key, or whose signature does not verify is invalid, and nothing it claims is read.
var ErrInvalid = errors.New("the lease is invalid")

// The only header the issuer sends, and the only one accepted: EdDSA, a JWT, and the id of the key.
const (
	headerAlg = "EdDSA"
	headerTyp = "JWT"
)

var b64 = base64.RawURLEncoding.Strict()

// Verifier checks that a lease was signed by the issuer.
type Verifier struct {
	keys Keys
}

// NewVerifier returns a verifier that trusts exactly the keys in keys.
func NewVerifier(keys Keys) *Verifier {
	return &Verifier{keys: keys}
}

// Verify checks that token is a compact JWS whose header is exactly an "alg" of "EdDSA", an
// optional "typ" of "JWT" and a "kid", whose kid names a key in the verifier's keys, and whose
// signature verifies under that key. It returns the payload, which is a JSON object, and does not
// look at the claims in it: scope and expiry are the caller's to check.
//
// Every refusal wraps ErrInvalid, except ErrKeysUnavailable when the key it names could not be
// looked up. No error contains any part of the token.
func (v *Verifier) Verify(ctx context.Context, token string) ([]byte, error) {
	if len(token) > MaxTokenSize {
		return nil, invalid("it is longer than %d bytes", MaxTokenSize)
	}
	if !isTokenText(token) {
		return nil, invalid("it holds a character that is not base64url")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("it is not a compact JWS")
	}

	headerJSON, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, invalid("its header is not base64url")
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, invalid("its payload is not base64url")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, invalid("its signature is not base64url")
	}

	kid, err := parseHeader(headerJSON)
	if err != nil {
		return nil, err
	}
	key, err := v.keys.Key(ctx, kid)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, invalid("its signature does not verify")
	}

	if trimmed := bytes.TrimSpace(payload); len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, invalid("its payload is not a JSON object")
	}
	return payload, nil
}

// isTokenText reports whether token is made of the base64url alphabet and dots alone. Go's base64
// decoder skips line breaks even in strict mode, so without this one lease could be presented in
// many spellings.
func isTokenText(token string) bool {
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// parseHeader returns the kid of a JOSE header that holds nothing but the accepted members.
// Member names are matched exactly, so no other spelling, and no "crit", "jku", "jwk" or any other
// member that would change how the lease is verified, is ever accepted.
func parseHeader(data []byte) (string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil || members == nil {
		return "", invalid("its header is not a JSON object")
	}

	var alg, typ, kid string
	for name, raw := range members {
		var target *string
		switch name {
		case "alg":
			target = &alg
		case "typ":
			target = &typ
		case "kid":
			target = &kid
		default:
			return "", invalid("its header has an unsupported member")
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return "", invalid("its header member %q is not a string", name)
		}
	}

	switch {
	case alg != headerAlg:
		return "", invalid(`its algorithm is not "EdDSA"`)
	case typ != "" && typ != headerTyp:
		return "", invalid(`its type is not "JWT"`)
	case kid == "":
		return "", invalid("its header names no key")
	}
	return kid, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}
