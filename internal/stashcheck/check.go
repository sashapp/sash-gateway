// Package stashcheck tells the sharer whether the gateway can reach StashApp with the api key it
// was given, so that a misconfiguration shows in the gateway's log rather than only as refusals
// a viewer sees.
package stashcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// Interval is how often StashApp is checked again after the check at startup.
	Interval = 5 * time.Minute

	// timeout bounds one check.
	timeout = 10 * time.Second

	// maxBody is the most of StashApp's answer a check reads.
	maxBody = 64 << 10

	apiKeyHeader = "ApiKey"
	apiKeyEnv    = "SASH_GATEWAY_STASHAPP_API_KEY" //nolint:gosec // G101: a variable name, not a credential
)

// Result is the outcome of one check.
type Result struct {
	// OK is whether StashApp answered the gateway with its version.
	OK bool

	// Version is the version StashApp reported, when OK.
	Version string

	// Problem says what is wrong and what the sharer can do about it, when not OK.
	Problem string
}

// Checker checks StashApp at a base URL with an api key, which may be empty.
type Checker struct {
	base   *url.URL
	apiKey string
	client *http.Client
	logger *slog.Logger
}

// New returns a checker of the StashApp at base, which sends apiKey when it is not empty. client
// may be nil. Redirects are never followed, because StashApp answers a request it does not
// accept with a redirect to its login page.
func New(base *url.URL, apiKey string, client *http.Client, logger *slog.Logger) *Checker {
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Checker{base: base, apiKey: apiKey, client: &c, logger: logger}
}

// Run checks StashApp at once and then every Interval until ctx is done, and logs the outcome of
// the first check and of every check whose outcome differs from the last one's. A failing check
// stops nothing: StashApp may simply be starting more slowly than the gateway.
func (c *Checker) Run(ctx context.Context) {
	c.runEvery(ctx, Interval)
}

func (c *Checker) runEvery(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var last *Result
	for {
		r := c.Check(ctx)
		if ctx.Err() != nil {
			return
		}
		if last == nil || r != *last {
			if r.OK {
				c.logger.Info("StashApp answered the gateway", "stashapp_version", r.Version)
			} else {
				c.logger.Error("the gateway cannot use StashApp; viewers will be refused until this is fixed",
					"problem", r.Problem)
			}
			last = &r
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Check asks StashApp for its version, as the gateway would ask it anything, and says what is
// wrong when it does not answer. No Problem ever contains the api key.
func (c *Checker) Check(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := c.base.JoinPath("graphql")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(),
		strings.NewReader(`{"query":"{ version { version } }"}`))
	if err != nil {
		return Result{Problem: "the StashApp URL cannot be requested"}
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set(apiKeyHeader, c.apiKey)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return Result{Problem: fmt.Sprintf("StashApp cannot be reached at %s (%s); check SASH_GATEWAY_STASHAPP_URL and that StashApp is running on a network the gateway shares",
			c.base.Redacted(), describe(err))}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))

	refused := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(resp.Header.Get("Location"), "/login")
	switch {
	case refused && c.apiKey == "":
		return Result{Problem: "StashApp has credentials configured, so the gateway needs its api key; set " + apiKeyEnv}
	case refused:
		return Result{Problem: "StashApp refused the api key; set " + apiKeyEnv + " to StashApp's current api key"}
	case resp.StatusCode != http.StatusOK:
		return Result{Problem: fmt.Sprintf("StashApp answered %s; check SASH_GATEWAY_STASHAPP_URL points at StashApp", resp.Status)}
	}

	var answer struct {
		Data struct {
			Version struct {
				Version string `json:"version"`
			} `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || answer.Data.Version.Version == "" {
		return Result{Problem: "the server at SASH_GATEWAY_STASHAPP_URL answered, but not as StashApp does; check it points at StashApp"}
	}
	return Result{OK: true, Version: answer.Data.Version.Version}
}

// describe returns the gist of a failed request without its URL, which net/http repeats in full.
func describe(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}
