package lease

import (
	"errors"
	"testing"
	"time"
)

const libraryClaims = `{"jti":"library-1","sub":"account-1","peer":"peer-1","use":"library","iat":1767225000,"exp":1767225600}`

func TestParseLibraryClaimsReadsTheToken(t *testing.T) {
	c, err := ParseLibraryClaims([]byte(libraryClaims))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "library-1" || c.Peer != "peer-1" {
		t.Errorf("claims = %+v", c)
	}
	if want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); !c.Expiry.Equal(want) {
		t.Errorf("expiry = %s, want %s", c.Expiry, want)
	}
}

// A lease, and a token stating any other use, is genuine but not for the library
// (share/lease-protocol, "A library token states what it is for and nothing more").
func TestParseLibraryClaimsRefusesALeaseAsOutOfScope(t *testing.T) {
	for _, payload := range []string{
		scopeClaims,
		`{"jti":"j","peer":"p","use":"stream","exp":1}`,
		`{"jti":"j","peer":"p","use":"Library","exp":1}`,
		`{"jti":"j","peer":"p","use":null,"exp":1}`,
		`{"jti":"j","peer":"p","exp":1}`,
	} {
		if _, err := ParseLibraryClaims([]byte(payload)); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: error = %v, want ErrOutOfScope", payload, err)
		}
	}
}

func TestParseLibraryClaimsRefusesAnUnusableToken(t *testing.T) {
	for _, payload := range []string{
		`{"peer":"p","use":"library","exp":1}`,
		`{"jti":"","peer":"p","use":"library","exp":1}`,
		`{"jti":"j","use":"library","exp":1}`,
		`{"jti":"j","peer":"","use":"library","exp":1}`,
		`{"jti":"j","peer":"p","use":"library"}`,
		`{"jti":"j","peer":"p","use":"library","exp":"1"}`,
		`{"jti":"j","peer":"p","use":"library","exp":1.5}`,
		`{"jti":"j","peer":"p","use":1,"exp":1}`,
		`[]`,
	} {
		if _, err := ParseLibraryClaims([]byte(payload)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", payload, err)
		}
	}
}

func TestALibraryTokenIsPermittedOnlyAtItsPeer(t *testing.T) {
	c := LibraryClaims{ID: "library-1", Peer: "peer-1"}

	if err := c.Permit("peer-1"); err != nil {
		t.Errorf("its own peer: %v", err)
	}
	if err := c.Permit("peer-2"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("another peer: error = %v, want ErrOutOfScope", err)
	}
}

func TestALibraryTokenExpiresAsALeaseDoes(t *testing.T) {
	expiry := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := LibraryClaims{ID: "library-1", Peer: "peer-1", Expiry: expiry}

	if err := c.CheckExpiry(expiry.Add(ClockSkew - time.Second)); err != nil {
		t.Errorf("within the skew: %v", err)
	}
	if err := c.CheckExpiry(expiry.Add(ClockSkew)); !errors.Is(err, ErrExpired) {
		t.Errorf("past the skew: error = %v, want ErrExpired", err)
	}
}

// A token stating a use is never read as a lease, whatever else it carries: a library token is
// refused on every media route (share/lease-protocol, "Library token presented as a lease").
func TestParseClaimsRefusesATokenStatingAUse(t *testing.T) {
	full := `"jti":"j","peer":"p","scene":"42","actions":["stream"],"exp":1767225600,"limits":{"bytes":1,"requests":1}`
	for _, payload := range []string{
		libraryClaims,
		`{` + full + `,"use":"library"}`,
		`{` + full + `,"use":"stream"}`,
		`{` + full + `,"use":""}`,
		`{` + full + `,"use":null}`,
	} {
		if _, err := ParseClaims([]byte(payload)); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: error = %v, want ErrOutOfScope", payload, err)
		}
	}
}
