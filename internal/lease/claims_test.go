package lease

import (
	"errors"
	"testing"
)

const scopeClaims = `{"jti":"lease-1","peer":"peer-1","scene":"42","stashdb_scene":"s","actions":["stream","sprite"],"exp":1}`

func TestParseClaimsReadsTheScope(t *testing.T) {
	c, err := ParseClaims([]byte(scopeClaims))
	if err != nil {
		t.Fatal(err)
	}
	if c.Peer != "peer-1" || c.Scene != "42" || len(c.Actions) != 2 || c.Actions[0] != ActionStream || c.Actions[1] != ActionSprite {
		t.Errorf("claims = %+v", c)
	}
}

func TestParseClaimsRefusesAnUnusableScope(t *testing.T) {
	for _, payload := range []string{
		`{"scene":"42","actions":[]}`,
		`{"peer":"","scene":"42","actions":[]}`,
		`{"peer":1,"scene":"42","actions":[]}`,
		`{"peer":"p","actions":[]}`,
		`{"peer":"p","scene":42,"actions":[]}`,
		`{"peer":"p","scene":"","actions":[]}`,
		`{"peer":"p","scene":"0","actions":[]}`,
		`{"peer":"p","scene":"042","actions":[]}`,
		`{"peer":"p","scene":"+42","actions":[]}`,
		`{"peer":"p","scene":"-42","actions":[]}`,
		`{"peer":"p","scene":"4 2","actions":[]}`,
		`{"peer":"p","scene":"42/stream","actions":[]}`,
		`{"peer":"p","scene":"12345678901234567890","actions":[]}`,
		`{"peer":"p","scene":"42"}`,
		`{"peer":"p","scene":"42","actions":null}`,
		`{"peer":"p","scene":"42","actions":"stream"}`,
		`{"peer":"p","scene":"42","actions":[1]}`,
		`[]`,
	} {
		if _, err := ParseClaims([]byte(payload)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", payload, err)
		}
	}
}

func TestPermitAllowsOnlyTheLeasedPeerSceneAndActions(t *testing.T) {
	c := Claims{Peer: "peer-1", Scene: "42", Actions: []Action{ActionStream, "a-future-action"}}

	if err := c.Permit("peer-1", "42", ActionStream); err != nil {
		t.Errorf("the leased request was refused: %v", err)
	}
	for _, tt := range []struct {
		peer, scene string
		action      Action
	}{
		{"peer-2", "42", ActionStream},
		{"peer-1", "43", ActionStream},
		{"peer-1", "042", ActionStream},
		{"peer-1", "42", ActionSprite},
		{"peer-1", "42", ""},
	} {
		if err := c.Permit(tt.peer, tt.scene, tt.action); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%+v: error = %v, want ErrOutOfScope", tt, err)
		}
	}
}

func TestPermitAllowsNothingWithNoActions(t *testing.T) {
	c := Claims{Peer: "peer-1", Scene: "42", Actions: []Action{}}
	if err := c.Permit("peer-1", "42", ActionStream); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("error = %v, want ErrOutOfScope", err)
	}
}
