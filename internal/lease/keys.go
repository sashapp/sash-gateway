// Package lease verifies the leases the Sash Server issues. A lease is a JSON Web Token signed
// with EdDSA over Ed25519 (RFC 8037), verified against the issuer's public keys, which are either
// fetched from the JSON Web Key Set the issuer publishes or pinned in the configuration. The
// gateway holds no key that can mint a lease.
package lease

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Keys answers which issuer key a lease names. A key it does not know is never trusted.
type Keys interface {
	// Key returns the issuer's public key with the key id kid. When there is none it returns an
	// error wrapping ErrInvalid, or ErrKeysUnavailable when the issuer's keys could not be fetched
	// and the key may yet turn out to be one of them.
	Key(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// ErrKeysUnavailable is the cause of a refusal by Verify when the lease names a key the gateway
// does not hold, and the gateway could not fetch the issuer's keys to find out whether it is one
// of them: before the first fetch succeeded, or while fetches are failing. The same lease may be
// accepted once a fetch succeeds.
var ErrKeysUnavailable = errors.New("the issuer's keys could not be fetched")

// KeySet is a set of issuer public keys, by key id.
type KeySet map[string]ed25519.PublicKey

// Key returns the key with the id kid, or an error wrapping ErrInvalid when the set holds none.
func (s KeySet) Key(_ context.Context, kid string) (ed25519.PublicKey, error) {
	if key, ok := s[kid]; ok {
		return key, nil
	}
	return nil, errUnknownKey
}

// errUnknownKey is the refusal of a lease naming a key the issuer does not publish.
var errUnknownKey = invalid("it names a key the issuer does not publish")

// Pinned returns the key set made of key alone, under its thumbprint as key id, so that a pinned
// key matches exactly the leases the issuer signs with it.
func Pinned(key ed25519.PublicKey) KeySet {
	return KeySet{Thumbprint(key): key}
}

// Thumbprint returns the RFC 7638 JWK thumbprint of key, which is the key id the issuer gives
// each of its keys. It is the base64url SHA-256 of the key's required JWK members, in
// lexicographic order and without whitespace.
func Thumbprint(key ed25519.PublicKey) string {
	canonical := `{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(key) + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// jwk is the part of a JSON Web Key the gateway reads.
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	D   string `json:"d"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

// ParseKeySet reads a JSON Web Key Set and returns its Ed25519 signing keys.
//
// Keys of another type or curve, and keys published for a use or algorithm other than EdDSA
// signatures, are skipped. The whole document is refused when an Ed25519 key is malformed, when
// its kid is not its thumbprint, when any key carries private material, or when no Ed25519 signing
// key is left: an issuer publishing such a set is misconfigured, and the gateway keeps trusting
// the set it had rather than this one.
func ParseKeySet(data []byte) (KeySet, error) {
	var doc struct {
		Keys *[]jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("the key set is not a JSON object")
	}
	if doc.Keys == nil {
		return nil, errors.New(`the key set has no "keys" member`)
	}

	set := KeySet{}
	for i, k := range *doc.Keys {
		if k.D != "" {
			return nil, fmt.Errorf("key %d carries private key material", i)
		}
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		if (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "EdDSA") {
			continue
		}
		x, err := base64.RawURLEncoding.Strict().DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %d is not a well-formed Ed25519 public key", i)
		}
		key := ed25519.PublicKey(x)
		kid := Thumbprint(key)
		if k.Kid != "" && k.Kid != kid {
			return nil, fmt.Errorf("key %d has a kid that is not its RFC 7638 thumbprint", i)
		}
		set[kid] = key
	}
	if len(set) == 0 {
		return nil, errors.New("the key set holds no Ed25519 signing key")
	}
	return set, nil
}
