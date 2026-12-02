package lease

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const scopeClaims = `{"jti":"lease-1","peer":"peer-1","scene":"42","stashdb_scene":"s","actions":["stream","sprite"],"exp":1767225600,"limits":{"bytes":2147483648,"requests":4}}`

// limits are usable limits, for payloads testing other claims.
const limits = `,"limits":{"bytes":1,"requests":1}`

func TestParseClaimsReadsTheScope(t *testing.T) {
	c, err := ParseClaims([]byte(scopeClaims))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "lease-1" || c.Peer != "peer-1" || c.Scene != "42" || len(c.Actions) != 2 || c.Actions[0] != ActionStream || c.Actions[1] != ActionSprite {
		t.Errorf("claims = %+v", c)
	}
	if want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); !c.Expiry.Equal(want) {
		t.Errorf("expiry = %s, want %s", c.Expiry, want)
	}
	if want := (Limits{Bytes: 2147483648, Requests: 4}); c.Limits != want {
		t.Errorf("limits = %+v, want %+v", c.Limits, want)
	}
}

func TestParseClaimsRefusesAnUnusableScope(t *testing.T) {
	for _, payload := range []string{
		`{"jti":"j","scene":"42","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"","scene":"42","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":1,"scene":"42","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":42,"actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"0","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"042","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"+42","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"-42","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"4 2","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"42/stream","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"12345678901234567890","actions":[],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"42","exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"42","actions":null,"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"42","actions":"stream","exp":1,"limits":{"bytes":1,"requests":1}}`,
		`{"jti":"j","peer":"p","scene":"42","actions":[1],"exp":1,"limits":{"bytes":1,"requests":1}}`,
		`[]`,
	} {
		if _, err := ParseClaims([]byte(payload)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", payload, err)
		}
	}
}

func TestParseClaimsRequiresAnID(t *testing.T) {
	for _, id := range []string{``, `"jti":null,`, `"jti":"",`, `"jti":1,`, `"jti":["lease-1"],`} {
		payload := `{` + id + `"peer":"p","scene":"42","actions":[],"exp":1` + limits + `}`
		_, err := ParseClaims([]byte(payload))
		if !errors.Is(err, ErrInvalid) {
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

func TestParseClaimsRefusesAnUnusableExpiry(t *testing.T) {
	for _, exp := range []string{
		``,
		`,"exp":null`,
		`,"exp":"1767225600"`,
		`,"exp":1767225600.5`,
		`,"exp":1.7672256e9`,
		`,"exp":-1`,
		`,"exp":true`,
		`,"exp":[1767225600]`,
		`,"exp":253402300800`,
		`,"exp":99999999999999999999`,
	} {
		payload := `{"jti":"j","peer":"p","scene":"42","actions":[]` + exp + limits + `}`
		if _, err := ParseClaims([]byte(payload)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", payload, err)
		}
	}
}

func TestParseClaimsAcceptsTheEpochAndTheLastSecondOf9999(t *testing.T) {
	for exp, want := range map[string]time.Time{
		"0":            time.Unix(0, 0),
		"253402300799": time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		c, err := ParseClaims([]byte(`{"jti":"j","peer":"p","scene":"42","actions":[],"exp":` + exp + limits + `}`))
		if err != nil {
			t.Errorf("exp %s: %v", exp, err)
		} else if !c.Expiry.Equal(want) {
			t.Errorf("exp %s: expiry = %s, want %s", exp, c.Expiry, want)
		}
	}
}

func TestCheckExpiryAllowsClockSkewAndNoMore(t *testing.T) {
	expiry := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := Claims{Expiry: expiry}

	for _, now := range []time.Time{
		expiry.Add(-time.Hour),
		expiry,
		expiry.Add(ClockSkew - time.Nanosecond),
	} {
		if err := c.CheckExpiry(now); err != nil {
			t.Errorf("at %s: %v", now, err)
		}
	}
	for _, now := range []time.Time{
		expiry.Add(ClockSkew),
		expiry.Add(24 * time.Hour),
	} {
		err := c.CheckExpiry(now)
		if !errors.Is(err, ErrExpired) {
			t.Errorf("at %s: error = %v, want ErrExpired", now, err)
		}
		if errors.Is(err, ErrInvalid) || errors.Is(err, ErrOutOfScope) {
			t.Errorf("at %s: an expiry is reported as another refusal: %v", now, err)
		}
	}
}

func TestCheckExpiryNamesTheExpiryInUTC(t *testing.T) {
	c := Claims{Expiry: time.Date(2026, 1, 1, 1, 0, 0, 0, time.FixedZone("CET", 3600))}
	if err := c.CheckExpiry(c.Expiry.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "2026-01-01T00:00:00Z") {
		t.Errorf("error = %v", err)
	}
}

func TestParseClaimsRefusesUnusableLimits(t *testing.T) {
	for _, lim := range []string{
		``,
		`,"limits":null`,
		`,"limits":{}`,
		`,"limits":[1,1]`,
		`,"limits":{"bytes":1}`,
		`,"limits":{"requests":1}`,
		`,"limits":{"bytes":0,"requests":1}`,
		`,"limits":{"bytes":1,"requests":0}`,
		`,"limits":{"bytes":-1,"requests":1}`,
		`,"limits":{"bytes":"1","requests":1}`,
		`,"limits":{"bytes":1,"requests":"1"}`,
		`,"limits":{"bytes":1.5,"requests":1}`,
		`,"limits":{"bytes":1e9,"requests":1}`,
		`,"limits":{"bytes":null,"requests":1}`,
		`,"limits":{"bytes":9223372036854775808,"requests":1}`,
		`,"limits":{"bytes":1,"requests":65}`,
	} {
		payload := `{"jti":"j","peer":"p","scene":"42","actions":[],"exp":1` + lim + `}`
		if _, err := ParseClaims([]byte(payload)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", payload, err)
		}
	}
}

func TestParseClaimsAcceptsTheLargestLimits(t *testing.T) {
	c, err := ParseClaims([]byte(`{"jti":"j","peer":"p","scene":"42","actions":[],"exp":1,"limits":{"bytes":9223372036854775807,"requests":64}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Limits{Bytes: 9223372036854775807, Requests: MaxRequests}); c.Limits != want {
		t.Errorf("limits = %+v, want %+v", c.Limits, want)
	}
}
