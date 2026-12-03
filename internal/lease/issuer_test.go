package lease

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// issuerFixture is testdata/issuer-lease.json: a lease minted by the Sash Server's LeaseMinter, the
// key set it was published with, and the values the issuer put into it. The server regenerates it
// (see LeaseMinterTest) and holds it to the shape it currently mints, so these tests are where a
// change to the issuer's lease is checked against the verifier that has to accept it.
type issuerFixture struct {
	Keys   json.RawMessage `json:"keys"`
	Lease  string          `json:"lease"`
	Expect struct {
		ID           string   `json:"jti"`
		Subject      string   `json:"sub"`
		Peer         string   `json:"peer"`
		Scene        string   `json:"scene"`
		StashDBScene string   `json:"stashdb_scene"`
		Actions      []Action `json:"actions"`
		Exp          int64    `json:"exp"`
		Limits       struct {
			Bytes    int64 `json:"bytes"`
			Requests int   `json:"requests"`
		} `json:"limits"`
	} `json:"expect"`
}

func readIssuerFixture(t *testing.T) issuerFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/issuer-lease.json")
	if err != nil {
		t.Fatal(err)
	}
	var f issuerFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// verifyIssuerLease runs the issuer's lease through what the gateway does with every lease: the
// published key set, the signature and the claims.
func verifyIssuerLease(t *testing.T, f issuerFixture) ([]byte, Claims) {
	t.Helper()
	keys, err := ParseKeySet(f.Keys)
	if err != nil {
		t.Fatalf("the issuer's key set is refused: %v", err)
	}
	payload, err := NewVerifier(keys).Verify(context.Background(), f.Lease)
	if err != nil {
		t.Fatalf("the issuer's lease is refused: %v", err)
	}
	claims, err := ParseClaims(payload)
	if err != nil {
		t.Fatalf("the issuer's claims are refused: %v", err)
	}
	return payload, claims
}

func TestIssuerLeaseIsAccepted(t *testing.T) {
	f := readIssuerFixture(t)

	_, c := verifyIssuerLease(t, f)

	if c.ID != f.Expect.ID || c.Peer != f.Expect.Peer || c.Scene != f.Expect.Scene {
		t.Errorf("claims = %+v, want jti %q, peer %q, scene %q", c, f.Expect.ID, f.Expect.Peer, f.Expect.Scene)
	}
	if want := time.Unix(f.Expect.Exp, 0); !c.Expiry.Equal(want) {
		t.Errorf("expiry = %s, want %s", c.Expiry, want)
	}
	if want := (Limits{Bytes: f.Expect.Limits.Bytes, Requests: f.Expect.Limits.Requests}); c.Limits != want {
		t.Errorf("limits = %+v, want %+v", c.Limits, want)
	}
	if err := c.CheckExpiry(time.Unix(f.Expect.Exp, 0)); err != nil {
		t.Errorf("the lease is refused at its own expiry: %v", err)
	}
}

func TestIssuerLeasePermitsEveryActionItLists(t *testing.T) {
	f := readIssuerFixture(t)

	_, c := verifyIssuerLease(t, f)

	if len(c.Actions) != len(f.Expect.Actions) {
		t.Fatalf("actions = %v, want %v", c.Actions, f.Expect.Actions)
	}
	for _, action := range f.Expect.Actions {
		if _, ok := mediaActions()[action]; !ok {
			t.Errorf("the issuer signs %q, which the gateway does not know", action)
		}
		if err := c.Permit(f.Expect.Peer, f.Expect.Scene, action); err != nil {
			t.Errorf("%q: %v", action, err)
		}
	}
}

// The claims the gateway does not read are still the issuer's to state: the holder and the StashDB
// scene the lease was granted for (share/lease-protocol).
func TestIssuerLeaseCarriesItsHolderAndStashDBScene(t *testing.T) {
	f := readIssuerFixture(t)

	payload, _ := verifyIssuerLease(t, f)

	var other struct {
		Subject      string `json:"sub"`
		StashDBScene string `json:"stashdb_scene"`
	}
	if err := json.Unmarshal(payload, &other); err != nil {
		t.Fatal(err)
	}
	if other.Subject != f.Expect.Subject || other.StashDBScene != f.Expect.StashDBScene {
		t.Errorf("sub %q, stashdb_scene %q, want %q, %q", other.Subject, other.StashDBScene, f.Expect.Subject, f.Expect.StashDBScene)
	}
}

// mediaActions is every action this gateway knows, so a fixture listing one it does not is caught
// rather than permitting nothing in silence.
func mediaActions() map[Action]struct{} {
	return map[Action]struct{}{
		ActionStream: {}, ActionPreview: {}, ActionAnimatedPreview: {}, ActionSprite: {},
		ActionThumbnailTrack: {}, ActionChapterTrack: {}, ActionCaptions: {}, ActionCover: {},
	}
}
