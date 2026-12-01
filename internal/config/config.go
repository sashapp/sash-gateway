// Package config reads the gateway's configuration from its environment and refuses a
// configuration it could not run with.
package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
)

// The environment variables the gateway is configured through.
const (
	EnvStashAppURL    = "SASH_GATEWAY_STASHAPP_URL"
	EnvStashAppAPIKey = "SASH_GATEWAY_STASHAPP_API_KEY" //nolint:gosec // G101: a variable name, not a credential
	EnvIssuerKeysURL  = "SASH_GATEWAY_ISSUER_KEYS_URL"
	EnvIssuerKey      = "SASH_GATEWAY_ISSUER_KEY"
	EnvPairingSecret  = "SASH_GATEWAY_PAIRING_SECRET"
)

// Config is a configuration the gateway can run with. Load only ever returns one whose every
// value has been checked.
type Config struct {
	// StashAppURL is where the gateway reaches StashApp, over a connection the public internet
	// cannot use.
	StashAppURL *url.URL

	// StashAppAPIKey is StashApp's api key, or empty when StashApp has no credentials configured
	// and is reachable only by the gateway. It is root over the sharer's library and must never
	// appear in a response, a redirect, an error or a log line.
	StashAppAPIKey string

	// IssuerKeys is where the Sash Server's lease verification keys come from.
	IssuerKeys IssuerKeySource

	// PairingSecret is the single-use secret the sharer's app issued for enrolling this gateway,
	// presented back to the Sash Server when it probes the gateway.
	PairingSecret string
}

// IssuerKeySource is where the lease verification keys come from: either the URL the Sash
// Server publishes its current keys at, which follows key rotation without the sharer
// reconfiguring anything, or one key pinned in the configuration. Exactly one is set.
type IssuerKeySource struct {
	// URL is the https address of the published key set.
	URL *url.URL

	// Pinned is a single Ed25519 public key that is trusted instead of the published set.
	Pinned ed25519.PublicKey
}

// Load reads the configuration through getenv, normally os.Getenv. It returns every problem it
// finds at once, each naming the variable concerned. No error ever contains a configured value,
// because two of them are credentials.
func Load(getenv func(string) string) (Config, error) {
	var cfg Config
	var errs []error

	var err error
	if cfg.StashAppURL, err = stashAppURL(getenv(EnvStashAppURL)); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvStashAppURL, err))
	}
	if raw := getenv(EnvStashAppAPIKey); raw != "" {
		if cfg.StashAppAPIKey, err = credential(raw); err != nil {
			errs = append(errs, fmt.Errorf("%s %w", EnvStashAppAPIKey, err))
		}
	}
	if cfg.IssuerKeys, err = issuerKeySource(getenv(EnvIssuerKeysURL), getenv(EnvIssuerKey)); err != nil {
		errs = append(errs, err)
	}
	if cfg.PairingSecret, err = credential(getenv(EnvPairingSecret)); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvPairingSecret, err))
	}

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

var errMissing = errors.New("is not set")

// stashAppURL accepts an absolute http or https address with a host. Credentials in the URL are
// refused: the api key is the only credential the gateway sends to StashApp.
func stashAppURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errMissing
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("is not a URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("must be an http or https URL")
	case u.Host == "" || u.Hostname() == "":
		return nil, errors.New("must name a host")
	case u.User != nil:
		return nil, errors.New("must not contain credentials; the api key is configured separately")
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return nil, errors.New("must not have a query or fragment")
	}
	return u, nil
}

// credential accepts a value that can be sent verbatim in an HTTP header: printable ASCII and no
// whitespace, so that a stray newline or space from a pasted value fails at startup rather than
// on every request.
func credential(raw string) (string, error) {
	if raw == "" {
		return "", errMissing
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= ' ' || c > '~' {
			return "", errors.New("must be printable ASCII without whitespace")
		}
	}
	return raw, nil
}

func issuerKeySource(rawURL, rawKey string) (IssuerKeySource, error) {
	switch {
	case rawURL == "" && rawKey == "":
		return IssuerKeySource{}, fmt.Errorf("%s is not set (or pin a key with %s)", EnvIssuerKeysURL, EnvIssuerKey)
	case rawURL != "" && rawKey != "":
		return IssuerKeySource{}, fmt.Errorf("%s and %s are both set; set exactly one", EnvIssuerKeysURL, EnvIssuerKey)
	case rawURL != "":
		u, err := issuerKeysURL(rawURL)
		if err != nil {
			return IssuerKeySource{}, fmt.Errorf("%s %w", EnvIssuerKeysURL, err)
		}
		return IssuerKeySource{URL: u}, nil
	default:
		key, err := pinnedKey(rawKey)
		if err != nil {
			return IssuerKeySource{}, fmt.Errorf("%s %w", EnvIssuerKey, err)
		}
		return IssuerKeySource{Pinned: key}, nil
	}
}

// issuerKeysURL accepts only https, because whoever can answer for the key set can mint leases.
func issuerKeysURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("is not a URL")
	case u.Scheme != "https":
		return nil, errors.New("must be an https URL")
	case u.Host == "" || u.Hostname() == "":
		return nil, errors.New("must name a host")
	case u.User != nil:
		return nil, errors.New("must not contain credentials")
	case u.Fragment != "":
		return nil, errors.New("must not have a fragment")
	}
	return u, nil
}

// pinnedKey accepts exactly one PEM "PUBLIC KEY" block holding an Ed25519 key, and nothing else.
func pinnedKey(raw string) (ed25519.PublicKey, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("is not a PEM-encoded public key")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("must be a PEM \"PUBLIC KEY\" block, not %q", block.Type)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("must hold exactly one PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("is not a well-formed public key")
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("must be an Ed25519 public key")
	}
	return key, nil
}
