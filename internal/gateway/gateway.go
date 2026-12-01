// Package gateway decides, for every request the gateway receives, whether it may be answered at
// all. It is the single entry point of the gateway's listener.
package gateway

import (
	"net/http"

	"github.com/sashapp/sash-gateway/internal/identity"
)

// New returns the gateway's handler for a gateway configured with pairingSecret and built as
// version. The identity endpoint is the one route it answers without credentials. Every other
// request is refused with 401 and reaches nothing behind the gateway.
//
// The path is matched exactly as received: a request is not cleaned or redirected towards the
// identity endpoint, so no other spelling of a path is ever answered by it.
func New(pairingSecret, version string) http.Handler {
	identityHandler := identity.Handler(pairingSecret, version)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == identity.Path && r.URL.RawPath == "" {
			identityHandler.ServeHTTP(w, r)
			return
		}
		http.Error(w, "a lease is required", http.StatusUnauthorized)
	})
}
