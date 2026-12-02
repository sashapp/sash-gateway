package lease

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// Example key and thumbprint from RFC 8037, appendix A.3.
const (
	rfcX          = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	rfcThumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
)

const claims = `{"jti":"lease-1","peer":"peer-1","scene":"42"}`

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func enc(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// signRaw returns the compact JWS of the given header and payload JSON, signed with priv.
func signRaw(priv ed25519.PrivateKey, header, payload string) string {
	input := enc(header) + "." + enc(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

func header(kid string) string {
	return `{"alg":"EdDSA","typ":"JWT","kid":"` + kid + `"}`
}

// sign returns a lease over payload, signed with priv under the thumbprint of pub.
func sign(pub ed25519.PublicKey, priv ed25519.PrivateKey, payload string) string {
	return signRaw(priv, header(Thumbprint(pub)), payload)
}

// assertInvalid checks that err refuses token as invalid without echoing any of it.
func assertInvalid(t *testing.T, token string, err error) {
	t.Helper()
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("error = %v, want ErrInvalid", err)
	}
	for _, part := range strings.Split(token, ".") {
		if len(part) >= 8 && strings.Contains(err.Error(), part) {
			t.Errorf("error %q contains part of the token", err)
		}
	}
}

func TestThumbprintMatchesRFC8037(t *testing.T) {
	x, err := base64.RawURLEncoding.DecodeString(rfcX)
	if err != nil {
		t.Fatal(err)
	}
	if got := Thumbprint(x); got != rfcThumbprint {
		t.Errorf("Thumbprint = %q, want %q", got, rfcThumbprint)
	}
}

func TestVerifyAcceptsAValidLease(t *testing.T) {
	pub, priv := newKey(t)
	token := sign(pub, priv, claims)

	payload, err := NewVerifier(Pinned(pub)).Verify(t.Context(), token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(payload) != claims {
		t.Errorf("payload = %q, want %q", payload, claims)
	}
}

func TestVerifyAcceptsAHeaderWithoutTyp(t *testing.T) {
	pub, priv := newKey(t)
	token := signRaw(priv, `{"kid":"`+Thumbprint(pub)+`","alg":"EdDSA"}`, claims)

	if _, err := NewVerifier(Pinned(pub)).Verify(t.Context(), token); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyRefusesAForgedSignature(t *testing.T) {
	pub, priv := newKey(t)
	_, otherPriv := newKey(t)
	kid := Thumbprint(pub)
	valid := sign(pub, priv, claims)
	parts := strings.Split(valid, ".")

	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	flipped := append([]byte(nil), sig...)
	flipped[0] ^= 1

	mac := hmac.New(sha256.New, pub)
	hsInput := enc(`{"alg":"HS256","kid":"`+kid+`"}`) + "." + parts[1]
	mac.Write([]byte(hsInput))

	cases := map[string]string{
		"signed by another key under the issuer's kid": signRaw(otherPriv, header(kid), claims),
		"payload changed after signing":                parts[0] + "." + enc(`{"jti":"lease-1","peer":"peer-1","scene":"43"}`) + "." + parts[2],
		"header changed after signing":                 enc(`{"alg":"EdDSA","kid":"`+kid+`"}`) + "." + parts[1] + "." + parts[2],
		"signature with a flipped bit":                 parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(flipped),
		"truncated signature":                          parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig[:63]),
		"empty signature":                              parts[0] + "." + parts[1] + ".",
		"HMAC keyed with the public key":               hsInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
		"unsigned":                                     enc(`{"alg":"none","kid":"`+kid+`"}`) + "." + parts[1] + ".",
	}
	v := NewVerifier(Pinned(pub))
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			payload, err := v.Verify(t.Context(), token)
			assertInvalid(t, token, err)
			if payload != nil {
				t.Errorf("payload = %q, want none", payload)
			}
		})
	}
}

func TestVerifyRefusesAnUnknownKey(t *testing.T) {
	pub, _ := newKey(t)
	otherPub, otherPriv := newKey(t)
	v := NewVerifier(Pinned(pub))

	t.Run("signed by a key the issuer does not publish", func(t *testing.T) {
		token := sign(otherPub, otherPriv, claims)
		_, err := v.Verify(t.Context(), token)
		assertInvalid(t, token, err)
	})
	t.Run("kid that is no thumbprint", func(t *testing.T) {
		token := signRaw(otherPriv, header("issuer-key-1"), claims)
		_, err := v.Verify(t.Context(), token)
		assertInvalid(t, token, err)
	})
	t.Run("no kid", func(t *testing.T) {
		token := signRaw(otherPriv, `{"alg":"EdDSA","typ":"JWT"}`, claims)
		_, err := v.Verify(t.Context(), token)
		assertInvalid(t, token, err)
	})
}

func TestVerifyRefusesMalformedLeases(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, _ := newKey(t)
	kid := Thumbprint(pub)
	valid := sign(pub, priv, claims)
	parts := strings.Split(valid, ".")
	otherJWK := `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(otherPub) + `"}`

	cases := map[string]string{
		"empty":                       "",
		"two segments":                parts[0] + "." + parts[1],
		"four segments":               valid + "." + parts[2],
		"padded base64":               parts[0] + "." + parts[1] + "." + parts[2] + "==",
		"standard base64 alphabet":    strings.NewReplacer("-", "+", "_", "/").Replace(parts[0]) + "+." + parts[1] + "." + parts[2],
		"longer than the maximum":     sign(pub, priv, `{"pad":"`+strings.Repeat("a", MaxTokenSize)+`"}`),
		"header not an object":        signRaw(priv, `["EdDSA"]`, claims),
		"header null":                 signRaw(priv, `null`, claims),
		"another algorithm":           signRaw(priv, `{"alg":"ES256","kid":"`+kid+`"}`, claims),
		"algorithm in another case":   signRaw(priv, `{"alg":"eddsa","kid":"`+kid+`"}`, claims),
		"member name in another case": signRaw(priv, `{"ALG":"EdDSA","alg":"EdDSA","kid":"`+kid+`"}`, claims),
		"another type":                signRaw(priv, `{"alg":"EdDSA","typ":"JOSE+JSON","kid":"`+kid+`"}`, claims),
		"crit member":                 signRaw(priv, `{"alg":"EdDSA","kid":"`+kid+`","crit":["exp"]}`, claims),
		"embedded jwk":                signRaw(priv, `{"alg":"EdDSA","kid":"`+kid+`","jwk":`+otherJWK+`}`, claims),
		"jku member":                  signRaw(priv, `{"alg":"EdDSA","kid":"`+kid+`","jku":"https://example.com/keys"}`, claims),
		"kid not a string":            signRaw(priv, `{"alg":"EdDSA","kid":42}`, claims),
		"payload an array":            sign(pub, priv, `["lease"]`),
		"payload a string":            sign(pub, priv, `"lease"`),
		"payload not JSON":            sign(pub, priv, `{"jti":`),
		"payload empty":               sign(pub, priv, ``),
	}
	v := NewVerifier(Pinned(pub))
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			payload, err := v.Verify(t.Context(), token)
			assertInvalid(t, token, err)
			if payload != nil {
				t.Errorf("payload = %q, want none", payload)
			}
		})
	}
}

// TestVerifyRefusesALeaseSpelledWithOtherCharacters inserts what Go's base64 decoder would skip,
// and other characters outside base64url, into a valid lease.
func TestVerifyRefusesALeaseSpelledWithOtherCharacters(t *testing.T) {
	pub, priv := newKey(t)
	token := sign(pub, priv, claims)
	v := NewVerifier(Pinned(pub))
	last := strings.LastIndexByte(token, '.')
	for _, insert := range []string{"\n", "\r", "\r\n", " ", "=", "+", "/", "\t", "\x00", "é"} {
		variant := token[:last+3] + insert + token[last+3:]
		if _, err := v.Verify(t.Context(), variant); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q inserted: error %v, want ErrInvalid", insert, err)
		}
	}
}
