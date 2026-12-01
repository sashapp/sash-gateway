package identity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	secret    = "pairing-secret-value"
	challenge = "AAAAAAAAAAAAAAAAAAAAAA"
	version   = "v1.2.3"

	// Computed independently of this package, with Python's hashlib and hmac.
	wantPeerID = "NlPwgV5HcoqiNXlYat6wsZGengrLvRKo-Cmisf4d6BI"
	wantProof  = "SwLWiu5o76yToi3_9KbTRjQl6cK4Nij-05wM6ALCCCk"
)

func get(t *testing.T, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler(secret, version).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, nil))
	return rec
}

func TestPeerIDAndProofMatchTheDocumentedDerivation(t *testing.T) {
	if got := PeerID(secret); got != wantPeerID {
		t.Errorf("PeerID = %q, want %q", got, wantPeerID)
	}
	if got := Proof(secret, challenge); got != wantProof {
		t.Errorf("Proof = %q, want %q", got, wantProof)
	}
}

func TestProofDependsOnTheChallengeAndTheSecret(t *testing.T) {
	other := "BBBBBBBBBBBBBBBBBBBBBB"
	if Proof(secret, challenge) == Proof(secret, other) {
		t.Error("two challenges are answered with the same proof")
	}
	if Proof(secret, challenge) == Proof(secret+"x", challenge) {
		t.Error("two secrets answer a challenge with the same proof")
	}
	if PeerID(secret) == PeerID(secret+"x") {
		t.Error("two secrets have the same peer id")
	}
	if PeerID(secret) == Proof(secret, "") {
		t.Error("the peer id is a proof")
	}
}

func TestIdentityResponse(t *testing.T) {
	rec := get(t, http.MethodGet, Path+"?"+ChallengeParameter+"="+challenge)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Error("the response carries the pairing secret")
	}

	var fields map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body, err)
	}
	want := map[string]any{"peer": wantPeerID, "proof": wantProof, "version": version}
	if len(fields) != len(want) {
		t.Errorf("response has fields %v, want exactly %v", fields, want)
	}
	for name, value := range want {
		if fields[name] != value {
			t.Errorf("%s = %v, want %v", name, fields[name], value)
		}
	}
}

func TestHeadIsAnsweredWithoutABody(t *testing.T) {
	rec := get(t, http.MethodHead, Path+"?"+ChallengeParameter+"="+challenge)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d", rec.Code)
	}
}

func TestUnusableChallengesAreRefused(t *testing.T) {
	tests := map[string]string{
		"no query":             "",
		"no challenge":         "?other=" + challenge,
		"empty challenge":      "?challenge=",
		"short challenge":      "?challenge=" + challenge[:21],
		"long challenge":       "?challenge=" + strings.Repeat("A", 129),
		"padded challenge":     "?challenge=" + challenge + "%3D%3D",
		"non-base64url":        "?challenge=" + challenge + "%2B",
		"two challenges":       "?challenge=" + challenge + "&challenge=" + challenge,
		"an extra parameter":   "?challenge=" + challenge + "&apikey=x",
		"a malformed query":    "?challenge=" + challenge + "&%zz",
		"a space in challenge": "?challenge=" + challenge + "+A",
	}
	for name, query := range tests {
		t.Run(name, func(t *testing.T) {
			rec := get(t, http.MethodGet, Path+query)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", rec.Code)
			}
			if strings.Contains(rec.Body.String(), wantPeerID) {
				t.Error("a refused probe carries the peer id")
			}
		})
	}
}

func TestOnlyGetAndHeadAreAnswered(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			rec := get(t, method, Path+"?"+ChallengeParameter+"="+challenge)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want 405", rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
				t.Errorf("Allow = %q", got)
			}
		})
	}
}
