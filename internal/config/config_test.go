package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

const (
	apiKey        = "stash-api-key-value"
	pairingSecret = "pairing-secret-value"
)

func publicKeyPEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func ed25519PEM(t *testing.T) (ed25519.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, publicKeyPEM(t, pub)
}

func validEnv() map[string]string {
	return map[string]string{
		EnvStashAppURL:    "http://stash:9999",
		EnvStashAppAPIKey: apiKey,
		EnvIssuerKeysURL:  "https://sash-server.example/v2/share/keys",
		EnvRevocationsURL: "https://sash-server.example/v2/share/revocations",
		EnvPairingSecret:  pairingSecret,
	}
}

func load(env map[string]string) (Config, error) {
	return Load(func(name string) string { return env[name] })
}

func TestLoadAcceptsPublishedKeySet(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.StashAppURL.String(); got != "http://stash:9999" {
		t.Errorf("StashAppURL = %q", got)
	}
	if cfg.StashAppAPIKey != apiKey {
		t.Errorf("StashAppAPIKey not carried through")
	}
	if got := cfg.IssuerKeys.URL.String(); got != "https://sash-server.example/v2/share/keys" {
		t.Errorf("IssuerKeys.URL = %q", got)
	}
	if cfg.IssuerKeys.Pinned != nil {
		t.Errorf("IssuerKeys.Pinned set alongside the URL")
	}
	if got := cfg.RevocationsURL.String(); got != "https://sash-server.example/v2/share/revocations" {
		t.Errorf("RevocationsURL = %q", got)
	}
	if cfg.PairingSecret != pairingSecret {
		t.Errorf("PairingSecret not carried through")
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr = %q, want the default %q", cfg.ListenAddr, DefaultListenAddr)
	}
}

func TestLoadAcceptsListenAddr(t *testing.T) {
	for _, addr := range []string{":9000", "0.0.0.0:443", "[::]:8080", "localhost:1"} {
		t.Run(addr, func(t *testing.T) {
			env := validEnv()
			env[EnvListenAddr] = addr

			cfg, err := load(env)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.ListenAddr != addr {
				t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, addr)
			}
		})
	}
}

func TestLoadDefaultsTheSharersCaps(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MaxStreams != 2 {
		t.Errorf("MaxStreams = %d, want 2", cfg.MaxStreams)
	}
	if cfg.MaxBandwidth != 2_500_000 {
		t.Errorf("MaxBandwidth = %d bytes per second, want 20 Mbit/s", cfg.MaxBandwidth)
	}
}

func TestLoadAcceptsTheSharersCaps(t *testing.T) {
	tests := []struct {
		streams, bandwidth string
		wantStreams        int
		wantBandwidth      int64
	}{
		{"1", "1", 1, 125_000},
		{"1000", "100000", 1000, 12_500_000_000},
		{"5", "50", 5, 6_250_000},
		{Unlimited, Unlimited, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.streams+"/"+tt.bandwidth, func(t *testing.T) {
			env := validEnv()
			env[EnvMaxStreams] = tt.streams
			env[EnvMaxBandwidth] = tt.bandwidth

			cfg, err := load(env)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.MaxStreams != tt.wantStreams || cfg.MaxBandwidth != tt.wantBandwidth {
				t.Errorf("caps = %d streams, %d bytes per second; want %d, %d",
					cfg.MaxStreams, cfg.MaxBandwidth, tt.wantStreams, tt.wantBandwidth)
			}
		})
	}
}

func TestLoadAcceptsPinnedKey(t *testing.T) {
	pub, pemKey := ed25519PEM(t)
	env := validEnv()
	delete(env, EnvIssuerKeysURL)
	env[EnvIssuerKey] = pemKey

	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !pub.Equal(cfg.IssuerKeys.Pinned) {
		t.Errorf("IssuerKeys.Pinned is not the configured key")
	}
	if cfg.IssuerKeys.URL != nil {
		t.Errorf("IssuerKeys.URL set alongside the pinned key")
	}
}

func TestLoadAcceptsPinnedKeyWithoutRevocationFeed(t *testing.T) {
	_, pemKey := ed25519PEM(t)
	env := validEnv()
	delete(env, EnvIssuerKeysURL)
	delete(env, EnvRevocationsURL)
	env[EnvIssuerKey] = pemKey

	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.RevocationsURL != nil {
		t.Errorf("RevocationsURL = %q, want none", cfg.RevocationsURL)
	}
}

func TestLoadRequiresTheRevocationFeedWithThePublishedKeySet(t *testing.T) {
	env := validEnv()
	delete(env, EnvRevocationsURL)

	_, err := load(env)
	if err == nil {
		t.Fatal("Load succeeded without a revocation feed")
	}
	if want := EnvRevocationsURL + " is not set; it is required with " + EnvIssuerKeysURL; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not say %q", err, want)
	}
}

func TestLoadLeavesTheOwnerPassThroughOffAndTrustsNoProxy(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OwnerPassThrough {
		t.Error("the owner pass-through is on by default")
	}
	if cfg.TrustedProxies != nil {
		t.Errorf("TrustedProxies = %v, want none", cfg.TrustedProxies)
	}
}

func TestLoadReadsTheOwnerPassThroughSwitch(t *testing.T) {
	for raw, want := range map[string]bool{"true": true, "false": false} {
		env := validEnv()
		env[EnvOwnerPassThrough] = raw
		cfg, err := load(env)
		if err != nil {
			t.Fatalf("%s: Load: %v", raw, err)
		}
		if cfg.OwnerPassThrough != want {
			t.Errorf("%s: OwnerPassThrough = %t", raw, cfg.OwnerPassThrough)
		}
	}
}

func TestLoadRefusesTheOwnerPassThroughWithoutAnAPIKey(t *testing.T) {
	env := validEnv()
	delete(env, EnvStashAppAPIKey)
	env[EnvOwnerPassThrough] = "true"

	_, err := load(env)
	if err == nil {
		t.Fatal("Load accepted the owner pass-through without an api key")
	}
	for _, want := range []string{EnvOwnerPassThrough, EnvStashAppAPIKey, "the owner pass-through needs the api key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}

	env[EnvOwnerPassThrough] = "false"
	if _, err := load(env); err != nil {
		t.Errorf("Load refused the pass-through switched off without an api key: %v", err)
	}
}

func TestLoadReadsTrustedProxies(t *testing.T) {
	env := validEnv()
	env[EnvTrustedProxies] = "172.18.0.0/16, 10.0.0.1,fd00::/8 ,::1"

	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"172.18.0.0/16", "10.0.0.1/32", "fd00::/8", "::1/128"}
	if len(cfg.TrustedProxies) != len(want) {
		t.Fatalf("TrustedProxies = %v, want %v", cfg.TrustedProxies, want)
	}
	for i, p := range cfg.TrustedProxies {
		if p.String() != want[i] {
			t.Errorf("TrustedProxies[%d] = %s, want %s", i, p, want[i])
		}
	}
}

func TestLoadAcceptsStashAppWithoutAPIKey(t *testing.T) {
	env := validEnv()
	delete(env, EnvStashAppAPIKey)

	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.StashAppAPIKey != "" {
		t.Errorf("StashAppAPIKey = %q, want none", cfg.StashAppAPIKey)
	}
}

func TestLoadRefusesMissingValues(t *testing.T) {
	for _, name := range []string{EnvStashAppURL, EnvIssuerKeysURL, EnvRevocationsURL, EnvPairingSecret} {
		t.Run(name, func(t *testing.T) {
			env := validEnv()
			delete(env, name)

			_, err := load(env)
			if err == nil {
				t.Fatalf("Load succeeded without %s", name)
			}
			if !strings.Contains(err.Error(), name+" is not set") {
				t.Errorf("error %q does not say %s is missing", err, name)
			}
		})
	}
}

func TestLoadReportsEveryMissingValueAtOnce(t *testing.T) {
	_, err := load(map[string]string{})
	if err == nil {
		t.Fatal("Load succeeded with an empty environment")
	}
	for _, name := range []string{EnvStashAppURL, EnvIssuerKeysURL, EnvPairingSecret} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name %s", err, name)
		}
	}
	if strings.Contains(err.Error(), EnvStashAppAPIKey) {
		t.Errorf("error %q reports the optional %s", err, EnvStashAppAPIKey)
	}
}

func TestLoadRefusesUnusableValues(t *testing.T) {
	_, ecdsaPub := mustECDSA(t)
	_, ed25519Key := ed25519PEM(t)

	tests := []struct {
		name  string
		env   string
		value string
		want  string
	}{
		{"stashapp url not a url", EnvStashAppURL, "http://[::1", "is not a URL"},
		{"stashapp url relative", EnvStashAppURL, "stash:9999", "must be an http or https URL"},
		{"stashapp url other scheme", EnvStashAppURL, "ftp://stash", "must be an http or https URL"},
		{"stashapp url without host", EnvStashAppURL, "http:///graphql", "must name a host"},
		{"stashapp url with credentials", EnvStashAppURL, "http://user:pw@stash:9999", "must not contain credentials"},
		{"stashapp url with query", EnvStashAppURL, "http://stash:9999/?apikey=x", "must not have a query"},
		{"api key with trailing newline", EnvStashAppAPIKey, apiKey + "\n", "must be printable ASCII"},
		{"api key with space", EnvStashAppAPIKey, "two words", "must be printable ASCII"},
		{"api key with non-ascii", EnvStashAppAPIKey, "schlüssel", "must be printable ASCII"},
		{"pairing secret with control character", EnvPairingSecret, "abc\x00def", "must be printable ASCII"},
		{"key set url over http", EnvIssuerKeysURL, "http://sash-server.example/keys", "must be an https URL"},
		{"key set url without host", EnvIssuerKeysURL, "https:///keys", "must name a host"},
		{"key set url with credentials", EnvIssuerKeysURL, "https://u:p@sash-server.example/keys", "must not contain credentials"},
		{"revocations url over http", EnvRevocationsURL, "http://sash-server.example/revocations", "must be an https URL"},
		{"revocations url not a url", EnvRevocationsURL, "https://[::1", "is not a URL"},
		{"revocations url without host", EnvRevocationsURL, "https:///revocations", "must name a host"},
		{"revocations url with credentials", EnvRevocationsURL, "https://u:p@sash-server.example/revocations", "must not contain credentials"},
		{"revocations url with fragment", EnvRevocationsURL, "https://sash-server.example/revocations#x", "must not have a fragment"},
		{"pinned key not pem", EnvIssuerKey, "MCowBQYDK2VwAyEA", "is not a PEM-encoded public key"},
		{"pinned key wrong block", EnvIssuerKey, strings.Replace(ed25519Key, "PUBLIC KEY", "PRIVATE KEY", 2), `not "PRIVATE KEY"`},
		{"pinned key garbled", EnvIssuerKey, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "is not a well-formed public key"},
		{"pinned key not ed25519", EnvIssuerKey, ecdsaPub, "must be an Ed25519 public key"},
		{"pinned key with a second block", EnvIssuerKey, ed25519Key + ed25519Key, "must hold exactly one PEM block"},
		{"listen addr without port", EnvListenAddr, "localhost", "must be a host and port"},
		{"listen addr with empty port", EnvListenAddr, "localhost:", "must name a port"},
		{"listen addr with port 0", EnvListenAddr, ":0", "must name a port"},
		{"listen addr with named port", EnvListenAddr, ":http", "must name a port"},
		{"listen addr with port out of range", EnvListenAddr, ":65536", "must name a port"},
		{"max streams zero", EnvMaxStreams, "0", "must be a whole number from 1 to 1000"},
		{"max streams negative", EnvMaxStreams, "-1", "must be a whole number"},
		{"max streams too large", EnvMaxStreams, "1001", "must be a whole number"},
		{"max streams with a sign", EnvMaxStreams, "+2", "must be a whole number"},
		{"max streams with a leading zero", EnvMaxStreams, "02", "must be a whole number"},
		{"max streams fractional", EnvMaxStreams, "1.5", "must be a whole number"},
		{"max streams with a space", EnvMaxStreams, " 2", "must be a whole number"},
		{"max streams in capitals", EnvMaxStreams, "UNLIMITED", "must be a whole number"},
		{"max bandwidth zero", EnvMaxBandwidth, "0", "must be a whole number from 1 to 100000"},
		{"max bandwidth too large", EnvMaxBandwidth, "100001", "must be a whole number"},
		{"max bandwidth with a unit", EnvMaxBandwidth, "20M", "must be a whole number"},
		{"max bandwidth fractional", EnvMaxBandwidth, "2.5", "must be a whole number"},
		{"pass-through yes", EnvOwnerPassThrough, "yes", `must be "true" or "false"`},
		{"pass-through 1", EnvOwnerPassThrough, "1", `must be "true" or "false"`},
		{"pass-through in capitals", EnvOwnerPassThrough, "TRUE", `must be "true" or "false"`},
		{"trusted proxy hostname", EnvTrustedProxies, "proxy", "must be a comma-separated list"},
		{"trusted proxy empty item", EnvTrustedProxies, "10.0.0.1,", "must be a comma-separated list"},
		{"trusted proxy bad length", EnvTrustedProxies, "10.0.0.0/33", "must be a comma-separated list"},
		{"trusted proxy with a port", EnvTrustedProxies, "10.0.0.1:80", "must be a comma-separated list"},
		{"trusted proxy with host bits", EnvTrustedProxies, "172.18.0.1/16", "write 172.18.0.0/16"},
		{"trusted proxy zoned", EnvTrustedProxies, "fe80::1%eth0", "must be a comma-separated list"},
		{"trusted proxy mapped", EnvTrustedProxies, "::ffff:10.0.0.1", "in their IPv4 form"},
		{"trusted proxy mapped prefix", EnvTrustedProxies, "::ffff:0:0/96", "in their IPv4 form"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			if tt.env == EnvIssuerKey {
				delete(env, EnvIssuerKeysURL)
			}
			env[tt.env] = tt.value

			_, err := load(env)
			if err == nil {
				t.Fatalf("Load accepted %s=%q", tt.env, tt.value)
			}
			if msg := err.Error(); !strings.Contains(msg, tt.env) || !strings.Contains(msg, tt.want) {
				t.Errorf("error %q does not name %s with %q", msg, tt.env, tt.want)
			}
		})
	}
}

func TestLoadRefusesBothIssuerKeySources(t *testing.T) {
	_, pemKey := ed25519PEM(t)
	env := validEnv()
	env[EnvIssuerKey] = pemKey

	_, err := load(env)
	if err == nil || !strings.Contains(err.Error(), "set exactly one") {
		t.Fatalf("Load error = %v, want both issuer key sources refused", err)
	}
}

func TestLoadNeverEchoesConfiguredValues(t *testing.T) {
	env := map[string]string{
		EnvStashAppURL:    "http://user:hunter2@stash:9999",
		EnvStashAppAPIKey: apiKey + " ",
		EnvIssuerKeysURL:  "http://issuer-secret-host/keys",
		EnvRevocationsURL: "http://u:revocation-secret@sash-server.example/revocations",
		EnvPairingSecret:  pairingSecret + "\n",
	}

	_, err := load(env)
	if err == nil {
		t.Fatal("Load accepted an unusable configuration")
	}
	for _, leaked := range []string{"hunter2", apiKey, pairingSecret, "issuer-secret-host", "revocation-secret"} {
		if strings.Contains(err.Error(), leaked) {
			t.Errorf("error %q contains the configured value %q", err, leaked)
		}
	}
}

func mustECDSA(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return key, publicKeyPEM(t, &key.PublicKey)
}
