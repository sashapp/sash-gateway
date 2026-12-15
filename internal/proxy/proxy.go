// Package proxy forwards requests to StashApp. It is the one place the StashApp api key is added
// to a request, and the one place every response passes through on its way out, so it is where
// the key is kept from ever leaving the gateway.
package proxy

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
)

// APIKeyHeader is the header StashApp reads its api key from.
const APIKeyHeader = "ApiKey"

// apiKeyParameter is the query parameter StashApp also accepts its api key in. The gateway
// sends the key in the header only, so the parameter is never forwarded.
const apiKeyParameter = "apikey"

// New returns a handler that forwards every request it is given to StashApp at target. Deciding
// which requests may reach it is the caller's job; this handler forwards whatever it receives.
//
// When apiKey is not empty it is set as the ApiKey header of every forwarded request, replacing
// any the client sent, and is masked wherever it appears in a response: its headers, including
// those of interim responses, its redirect target, its body and its trailers. When apiKey is empty, StashApp has no credentials and the
// request is forwarded with no api key at all. Either way, an api key the client put in the query
// string is dropped.
//
// Nothing about the client is passed on: no Forwarded or X-Forwarded-* header is added, so
// StashApp sees each request as coming from the gateway. Responses StashApp compresses despite
// being asked not to, and protocol upgrades, are refused, because the key cannot be found in
// either. Failures are logged to logger without the request's headers, and answered with a
// plain 502.
func New(target *url.URL, apiKey string, logger *slog.Logger) http.Handler {
	return newProxy(target, apiKey, logger, false)
}

// ForOwner returns a handler that forwards like New, except that StashApp is told the address the
// client reached the gateway by: the client's Host is forwarded in place of target's, and
// X-Forwarded-Proto states the scheme. StashApp builds the URLs it hands out — streams, previews,
// screenshots — from those two, so they address the gateway rather than target, which the client
// may well not be able to reach.
//
// It is meant for the owner pass-through, whose client has proved it holds the api key before
// anything is forwarded, so a forged Host or scheme only gives that client wrong URLs.
func ForOwner(target *url.URL, apiKey string, logger *slog.Logger) http.Handler {
	return newProxy(target, apiKey, logger, true)
}

// newProxy builds the handler New and ForOwner describe, telling StashApp the client's address
// when asAddressed is set.
func newProxy(target *url.URL, apiKey string, logger *slog.Logger, asAddressed bool) http.Handler {
	redactor := newRedactor(apiKey)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			if asAddressed {
				r.Out.Host = r.In.Host
				r.Out.Header.Set(forwardedProtoHeader, scheme(r.In))
			}
			r.Out.Header.Del(APIKeyHeader)
			if apiKey != "" {
				r.Out.Header.Set(APIKeyHeader, apiKey)
			}
			if query := r.Out.URL.Query(); query.Has(apiKeyParameter) {
				query.Del(apiKeyParameter)
				r.Out.URL.RawQuery = query.Encode()
			}
			r.Out.Header.Del("Accept-Encoding")
		},
		Transport: transport(),
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errUpgrade
			}
			if encoding := res.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
				return errEncoded
			}
			redactor.response(res)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("forwarding to StashApp failed",
				"method", r.Method, "path", redactor.string(r.URL.Path), "error", redactor.string(err.Error()))
			http.Error(w, "the request could not be forwarded to StashApp", http.StatusBadGateway)
		},
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			http.Error(w, "protocol upgrades are not forwarded", http.StatusNotImplemented)
			return
		}
		proxy.ServeHTTP(&redactingWriter{ResponseWriter: w, redactor: redactor}, r)
	})
}

// redactingWriter masks the key in the headers of every status written through it. ReverseProxy
// copies the headers of an interim (1xx) response, such as 103 Early Hints, straight to the
// client without passing them through ModifyResponse; this is where those are masked.
type redactingWriter struct {
	http.ResponseWriter
	redactor *redactor
}

func (w *redactingWriter) WriteHeader(code int) {
	w.redactor.header(w.Header())
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer, which ReverseProxy flushes
// through.
func (w *redactingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// forwardedProtoHeader is the header StashApp reads the scheme of the URLs it builds from.
const forwardedProtoHeader = "X-Forwarded-Proto"

// scheme returns the scheme the client reached the gateway by: the one the proxy in front of the
// gateway stated, when it stated http or https, and otherwise the one of the gateway's own
// connection.
func scheme(r *http.Request) string {
	switch stated := r.Header.Get(forwardedProtoHeader); stated {
	case "http", "https":
		return stated
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

var (
	errUpgrade = errors.New("StashApp switched protocols, which the gateway does not forward")
	errEncoded = errors.New("StashApp compressed a response the gateway asked for uncompressed")
)

// transport talks to StashApp without asking for compression, so that every body the gateway
// passes on is one it can search for the api key.
func transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableCompression = true
	return t
}
