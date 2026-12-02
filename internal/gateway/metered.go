package gateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/sashapp/sash-gateway/internal/limits"
)

// meteredChunk is the most a metered response writes at once, so that the leases streaming at
// the same time take turns at the sharer's bandwidth in small steps.
const meteredChunk = 32 << 10

// The reasons a meteredWriter cuts a response off.
var (
	errAllowanceSpent = errors.New("the lease has transferred all the bytes it allows")
	errLeaseRevoked   = errors.New("the lease was revoked while its response was being sent")
	errLeaseExpired   = errors.New("the lease expired while its response was being sent")
)

// meteredWriter writes a lease-path response body against the lease's byte allowance and through
// the sharer's bandwidth, and cuts it off once the lease is spent, revoked or expired. Headers are
// not metered.
type meteredWriter struct {
	http.ResponseWriter
	ctx       context.Context
	ticket    *limits.Ticket
	bandwidth *limits.Shaper

	// idle is how long one write may block on a client that has stopped reading.
	idle time.Duration

	// remaining tells how long the lease is still served for.
	remaining func() time.Duration

	// revoked tells whether the lease has been revoked since it was admitted.
	revoked func() bool

	// onStatus is told the status and headers of the response as they are written.
	onStatus func(status int, h http.Header)

	// cut is why the response was cut off, once a write was refused; the response is then
	// incomplete.
	cut error
}

// WriteHeader tells onStatus about the response before writing its header.
func (m *meteredWriter) WriteHeader(status int) {
	if m.onStatus != nil && status >= 200 {
		m.onStatus(status, m.Header())
	}
	m.ResponseWriter.WriteHeader(status)
}

// Write writes p up to what is left of the allowance, waiting for the bandwidth each chunk needs.
// When the allowance runs out within p, it writes the part the allowance covers and answers
// errAllowanceSpent. Before each chunk it checks that the lease is neither revoked nor expired,
// and gives the chunk until idle has passed, or the lease's expiry if that is sooner, to be
// written, so that a client that stops reading is let go.
func (m *meteredWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if m.revoked() {
			m.cut = errLeaseRevoked
			return written, m.cut
		}
		remaining := m.remaining()
		if remaining <= 0 {
			m.cut = errLeaseExpired
			return written, m.cut
		}

		chunk := p[:min(len(p), meteredChunk)]
		allowed := m.ticket.Take(len(chunk))
		if allowed > 0 && m.bandwidth != nil {
			if err := m.bandwidth.Wait(m.ctx, allowed); err != nil {
				return written, err
			}
		}
		_ = http.NewResponseController(m.ResponseWriter).SetWriteDeadline(time.Now().Add(min(m.idle, remaining)))
		n, err := m.ResponseWriter.Write(chunk[:allowed])
		written += n
		if err != nil {
			return written, err
		}
		if allowed < len(chunk) {
			m.cut = errAllowanceSpent
			return written, m.cut
		}
		p = p[len(chunk):]
	}
	return written, nil
}

// Unwrap lets http.ResponseController reach the writer underneath, so that a streamed response
// is still flushed as it arrives.
func (m *meteredWriter) Unwrap() http.ResponseWriter {
	return m.ResponseWriter
}
