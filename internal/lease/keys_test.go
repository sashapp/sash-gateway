package lease

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func jwkOf(key ed25519.PublicKey, extra string) string {
	return `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(key) + `"` + extra + `}`
}

func jwks(keys ...string) string {
	return `{"keys":[` + strings.Join(keys, ",") + `]}`
}

func TestParseKeySetReadsEd25519SigningKeys(t *testing.T) {
	a, _ := newKey(t)
	b, _ := newKey(t)
	c, _ := newKey(t)
	set, err := ParseKeySet([]byte(jwks(
		jwkOf(a, `,"kid":"`+Thumbprint(a)+`","use":"sig","alg":"EdDSA"`),
		jwkOf(b, ""),
		`{"kty":"RSA","n":"AQAB","e":"AQAB","kid":"rsa"}`,
		`{"kty":"OKP","crv":"X25519","x":"`+base64.RawURLEncoding.EncodeToString(c)+`"}`,
		jwkOf(c, `,"use":"enc"`),
	)))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	if len(set) != 2 {
		t.Fatalf("set holds %d keys, want 2", len(set))
	}
	for _, key := range []ed25519.PublicKey{a, b} {
		if got, ok := set[Thumbprint(key)]; !ok || !got.Equal(key) {
			t.Errorf("key %s missing", Thumbprint(key))
		}
	}
}

func TestParseKeySetRefusesAMisconfiguredSet(t *testing.T) {
	a, priv := newKey(t)
	b, _ := newKey(t)
	cases := map[string]string{
		"not JSON":                   `{"keys":`,
		"not an object":              `[]`,
		"no keys member":             `{"key":[]}`,
		"no keys":                    jwks(),
		"no Ed25519 signing key":     jwks(jwkOf(a, `,"use":"enc"`)),
		"private key material":       jwks(jwkOf(a, `,"d":"`+base64.RawURLEncoding.EncodeToString(priv.Seed())+`"`)),
		"kid not the thumbprint":     jwks(jwkOf(a, `,"kid":"`+Thumbprint(b)+`"`)),
		"key too short":              jwks(`{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(a[:31]) + `"}`),
		"key not base64url":          jwks(`{"kty":"OKP","crv":"Ed25519","x":"` + base64.StdEncoding.EncodeToString(a) + `"}`),
		"one bad key among good":     jwks(jwkOf(b, ""), `{"kty":"OKP","crv":"Ed25519","x":""}`),
		"private key on another key": jwks(jwkOf(b, ""), `{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}`),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if set, err := ParseKeySet([]byte(doc)); err == nil {
				t.Errorf("ParseKeySet accepted the set: %v", set)
			}
		})
	}
}
