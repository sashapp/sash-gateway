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
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// The environment variables the gateway is configured through.
const (
	EnvStashAppURL      = "SASH_GATEWAY_STASHAPP_URL"
	EnvStashAppAPIKey   = "SASH_GATEWAY_STASHAPP_API_KEY" //nolint:gosec // G101: a variable name, not a credential
	EnvIssuerKeysURL    = "SASH_GATEWAY_ISSUER_KEYS_URL"
	EnvIssuerKey        = "SASH_GATEWAY_ISSUER_KEY"
	EnvRevocationsURL   = "SASH_GATEWAY_REVOCATIONS_URL"
	EnvPairingSecret    = "SASH_GATEWAY_PAIRING_SECRET"
	EnvListenAddr       = "SASH_GATEWAY_LISTEN_ADDR"
	EnvMaxStreams       = "SASH_GATEWAY_MAX_STREAMS"
	EnvMaxBandwidth     = "SASH_GATEWAY_MAX_BANDWIDTH_MBIT"
	EnvOwnerPassThrough = "SASH_GATEWAY_OWNER_PASSTHROUGH"
	EnvTrustedProxies   = "SASH_GATEWAY_TRUSTED_PROXIES"
)

// DefaultListenAddr is where the gateway listens when EnvListenAddr is not set.
const DefaultListenAddr = ":8080"

// The sharer's caps when they are not set: low enough that a gateway nobody tuned cannot fill a
// residential uplink.
const (
	DefaultMaxStreams       = 2
	DefaultMaxBandwidthMbit = 20
)

// Unlimited is the value that removes one of the sharer's caps.
const Unlimited = "unlimited"

// The largest values the sharer's caps accept, so that a typo cannot remove a cap by accident.
const (
	maxMaxStreams       = 1000
	maxMaxBandwidthMbit = 100000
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

	// RevocationsURL is the https address of the issuer's revocation feed, or nil when the issuer
	// key is pinned and no feed is configured, in which case leases are served until they expire.
	RevocationsURL *url.URL

	// PairingSecret is the single-use secret the sharer's app issued for enrolling this gateway,
	// presented back to the Sash Server when it probes the gateway.
	PairingSecret string

	// ListenAddr is the host and port the gateway serves plain HTTP on. TLS is terminated in front
	// of it, by the reverse proxy the sharer already exposes to the internet.
	ListenAddr string

	// MaxStreams is how many leases may stream at once, or 0 for any number.
	MaxStreams int

	// MaxBandwidth is the rate, in bytes per second, that the responses to every lease together
	// are held to, or 0 for no limit.
	MaxBandwidth int64

	// OwnerPassThrough is whether a request carrying StashAppAPIKey is forwarded to StashApp
	// unrestricted. It is off unless the sharer enables it, and Load refuses it without an api key.
	OwnerPassThrough bool

	// TrustedProxies are the reverse proxies in front of the gateway whose X-Forwarded-For is
	// believed when telling the owner pass-through's clients apart.
	TrustedProxies []netip.Prefix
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
	if raw := getenv(EnvRevocationsURL); raw != "" {
		if cfg.RevocationsURL, err = httpsURL(raw); err != nil {
			errs = append(errs, fmt.Errorf("%s %w", EnvRevocationsURL, err))
		}
	} else if getenv(EnvIssuerKeysURL) != "" {
		errs = append(errs, fmt.Errorf("%s is not set; it is required with %s", EnvRevocationsURL, EnvIssuerKeysURL))
	}
	if cfg.PairingSecret, err = credential(getenv(EnvPairingSecret)); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvPairingSecret, err))
	}

	if cfg.ListenAddr, err = listenAddr(getenv(EnvListenAddr)); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvListenAddr, err))
	}
	if cfg.MaxStreams, err = capValue(getenv(EnvMaxStreams), DefaultMaxStreams, maxMaxStreams); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvMaxStreams, err))
	}
	mbit, err := capValue(getenv(EnvMaxBandwidth), DefaultMaxBandwidthMbit, maxMaxBandwidthMbit)
	if err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvMaxBandwidth, err))
	}
	cfg.MaxBandwidth = int64(mbit) * 1_000_000 / 8

	if cfg.OwnerPassThrough, err = boolean(getenv(EnvOwnerPassThrough)); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvOwnerPassThrough, err))
	} else if cfg.OwnerPassThrough && getenv(EnvStashAppAPIKey) == "" {
		errs = append(errs, fmt.Errorf("%s is enabled, but %s is not set; the owner pass-through needs the api key, "+
			"because it is the pass-through's only credential", EnvOwnerPassThrough, EnvStashAppAPIKey))
	}
	if cfg.TrustedProxies, err = prefixes(getenv(EnvTrustedProxies)); err != nil {
		errs = append(errs, fmt.Errorf("%s %w", EnvTrustedProxies, err))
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

// listenAddr accepts a host and port, or a port alone as ":8080", and falls back to
// DefaultListenAddr when unset. The port must be given, because a port chosen by the system could
// not be put behind a reverse proxy.
func listenAddr(raw string) (string, error) {
	if raw == "" {
		return DefaultListenAddr, nil
	}
	_, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", errors.New(`must be a host and port, such as ":8080"`)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("must name a port from 1 to 65535")
	}
	return raw, nil
}

// capValue accepts a whole number from 1 to largest, or Unlimited, which it returns as 0, and falls
// back to def when unset.
func capValue(raw string, def, largest int) (int, error) {
	switch raw {
	case "":
		return def, nil
	case Unlimited:
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > largest || strconv.Itoa(n) != raw {
		return 0, fmt.Errorf("must be a whole number from 1 to %d, or %q", largest, Unlimited)
	}
	return n, nil
}

// boolean accepts "true" or "false", and falls back to false when unset.
func boolean(raw string) (bool, error) {
	switch raw {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, errors.New(`must be "true" or "false"`)
}

// prefixes accepts a comma-separated list of IP addresses and CIDR prefixes, such as
// "172.18.0.0/16, 10.0.0.1", and falls back to none when unset. The gateway compares them with
// client addresses it has unmapped, so an IPv4 address must be given in its IPv4 form. A prefix must not have bits set past
// its length, so that "172.18.0.1/16" is not silently read as the whole network.
func prefixes(raw string) ([]netip.Prefix, error) {
	if raw == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		var p netip.Prefix
		var err error
		if strings.Contains(item, "/") {
			p, err = netip.ParsePrefix(item)
			if err == nil && p != p.Masked() {
				return nil, fmt.Errorf("has a prefix with host bits set; write %s", p.Masked())
			}
		} else {
			var addr netip.Addr
			if addr, err = netip.ParseAddr(item); err == nil {
				if addr.Zone() != "" {
					err = errors.New("zoned")
				}
				p = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil {
			return nil, errors.New("must be a comma-separated list of IP addresses and CIDR prefixes")
		}
		if p.Addr().Is4In6() {
			return nil, errors.New("must give IPv4 addresses in their IPv4 form, not mapped into IPv6")
		}
		out = append(out, p)
	}
	return out, nil
}

func issuerKeySource(rawURL, rawKey string) (IssuerKeySource, error) {
	switch {
	case rawURL == "" && rawKey == "":
		return IssuerKeySource{}, fmt.Errorf("%s is not set (or pin a key with %s)", EnvIssuerKeysURL, EnvIssuerKey)
	case rawURL != "" && rawKey != "":
		return IssuerKeySource{}, fmt.Errorf("%s and %s are both set; set exactly one", EnvIssuerKeysURL, EnvIssuerKey)
	case rawURL != "":
		u, err := httpsURL(rawURL)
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

// httpsURL accepts only an https address of the issuer's, because whoever can answer for the key
// set can mint leases, and whoever can answer for the revocation feed can refuse them.
func httpsURL(raw string) (*url.URL, error) {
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
