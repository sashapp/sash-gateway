package gateway

import (
	"context"
	"errors"
	"net/http"

	"github.com/sashapp/sash-gateway/internal/limits"
)

// meteredChunk is the most a metered response writes at once, so that the leases streaming at
// the same time take turns at the sharer's bandwidth in small steps.
const meteredChunk = 32 << 10

// errAllowanceSpent is what a meteredWriter answers a write with once the lease's byte allowance
// has run out.
var errAllowanceSpent = errors.New("the lease has transferred all the bytes it allows")

// meteredWriter writes a lease-path response body against the lease's byte allowance and through
// the sharer's bandwidth. Headers are not metered.
type meteredWriter struct {
	http.ResponseWriter
	ctx       context.Context
	ticket    *limits.Ticket
	bandwidth *limits.Shaper

	// cut is set once a write ran past the allowance and was refused; the response is then
	// incomplete.
	cut bool
}

// Write writes p up to what is left of the allowance, waiting for the bandwidth each chunk needs.
// When the allowance runs out within p, it writes the part the allowance covers and answers
// errAllowanceSpent.
func (m *meteredWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), meteredChunk)]
		allowed := m.ticket.Take(len(chunk))
		if allowed > 0 && m.bandwidth != nil {
			if err := m.bandwidth.Wait(m.ctx, allowed); err != nil {
				return written, err
			}
		}
		n, err := m.ResponseWriter.Write(chunk[:allowed])
		written += n
		if err != nil {
			return written, err
		}
		if allowed < len(chunk) {
			m.cut = true
			return written, errAllowanceSpent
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
