// Package identity answers the one question the gateway answers without a lease: which peer it is,
// whether it holds the pairing secret the Sash Server issued, and which release it runs. The Sash
// Server asks it when a sharer enrolls the gateway and whenever it re-probes the gateway's health.
package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
)

// Path is where the identity response is served.
const Path = "/.well-known/sash-gateway"

// ChallengeParameter is the query parameter the Sash Server sends its challenge in.
const ChallengeParameter = "challenge"

// A challenge is base64url text, at least 22 characters long so that it can carry 128 bits, and at
// most 128 characters long so that answering it stays cheap.
const (
	minChallengeLength = 22
	maxChallengeLength = 128
)

// The domain separators keep the peer id and the pairing proof from ever being the same value, and
// keep either from being reused as anything else derived from the pairing secret.
const (
	peerIDDomain = "sash-gateway peer\x00"
	proofDomain  = "sash-gateway pairing\x00"
)

// Response is the identity response.
type Response struct {
	// Peer is the gateway's peer id, see PeerID.
	Peer string `json:"peer"`

	// Proof answers the challenge, see Proof.
	Proof string `json:"proof"`

	// Version is the public tag the gateway was built from, or "dev" for a build made from
	// anything else.
	Version string `json:"version"`
}

// PeerID is the id a gateway configured with secret is known by: the unpadded base64url
// SHA-256 of "sash-gateway peer", a zero byte and the secret. A pairing secret enrolls one peer
// only, so the Sash Server derives the same id from the secret it issued, and a lease addressed to
// that id names this gateway and no other. Nothing about the secret can be learned from it.
func PeerID(secret string) string {
	sum := sha256.Sum256([]byte(peerIDDomain + secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Proof shows that the gateway holds secret without revealing it: the unpadded base64url
// HMAC-SHA256, keyed with the secret, of "sash-gateway pairing", a zero byte and the challenge.
// The Sash Server sends a fresh challenge with every probe, so a proof copied from one response
// does not answer the next.
func Proof(secret, challenge string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(proofDomain + challenge))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Handler serves the identity response of a gateway configured with secret and built as version.
// It answers GET and HEAD carrying exactly one query parameter, the challenge, and refuses
// anything else. The response is never cached, because each one answers its own challenge.
func Handler(secret, version string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "the identity endpoint answers GET only", http.StatusMethodNotAllowed)
			return
		}
		challenge, ok := challengeOf(r.URL)
		if !ok {
			http.Error(w, "the identity endpoint needs exactly one query parameter, "+ChallengeParameter+
				", of 22 to 128 base64url characters", http.StatusBadRequest)
			return
		}

		body, err := json.Marshal(Response{
			Peer:    PeerID(secret),
			Proof:   Proof(secret, challenge),
			Version: version,
		})
		if err != nil {
			http.Error(w, "the identity response could not be encoded", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(append(body, '\n'))
	})
}

// challengeOf returns the challenge when the query holds it and nothing else.
func challengeOf(u *url.URL) (string, bool) {
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) != 1 {
		return "", false
	}
	values := query[ChallengeParameter]
	if len(values) != 1 {
		return "", false
	}
	challenge := values[0]
	if len(challenge) < minChallengeLength || len(challenge) > maxChallengeLength {
		return "", false
	}
	for i := 0; i < len(challenge); i++ {
		if !isBase64URL(challenge[i]) {
			return "", false
		}
	}
	return challenge, true
}

func isBase64URL(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
