// Package version reports which release of the gateway is running.
package version

// Version is the public tag this binary was built from, set at link time with
// -ldflags "-X github.com/sashapp/sash-gateway/internal/version.Version=<tag>".
// A build that was not made from a tag reports "dev".
var Version = "dev"
