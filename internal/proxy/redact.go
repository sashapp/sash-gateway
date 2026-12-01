package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
)

// mask replaces each byte of a found api key. A same-length replacement keeps Content-Length and
// byte ranges true, so a redacted media response still seeks.
const mask = '*'

// redactor finds the api key in what StashApp sends back and masks it: verbatim, and in the
// escaped forms it takes in a query string or a path.
type redactor struct {
	needles [][]byte
	longest int
}

func newRedactor(apiKey string) *redactor {
	r := &redactor{}
	if apiKey == "" {
		return r
	}
	seen := map[string]bool{}
	for _, form := range []string{apiKey, url.QueryEscape(apiKey), url.PathEscape(apiKey)} {
		if seen[form] {
			continue
		}
		seen[form] = true
		r.needles = append(r.needles, []byte(form))
		r.longest = max(r.longest, len(form))
	}
	return r
}

func (r *redactor) enabled() bool {
	return len(r.needles) > 0
}

// bytes masks every occurrence of the key in b, in place.
func (r *redactor) bytes(b []byte) {
	for _, needle := range r.needles {
		for from := 0; ; {
			i := bytes.Index(b[from:], needle)
			if i < 0 {
				break
			}
			start := from + i
			for j := start; j < start+len(needle); j++ {
				b[j] = mask
			}
			from = start + len(needle)
		}
	}
}

func (r *redactor) string(s string) string {
	if !r.enabled() {
		return s
	}
	b := []byte(s)
	r.bytes(b)
	return string(b)
}

func (r *redactor) header(h http.Header) {
	for _, values := range h {
		for i, v := range values {
			values[i] = r.string(v)
		}
	}
}

// response masks the key in res: its redirect target loses the api key query parameter outright,
// and its headers, body and trailers have every occurrence masked.
func (r *redactor) response(res *http.Response) {
	if !r.enabled() {
		return
	}
	if location := res.Header.Get("Location"); location != "" {
		res.Header.Set("Location", withoutAPIKeyParameter(location))
	}
	r.header(res.Header)
	if res.Body != nil && res.Body != http.NoBody {
		res.Body = &redactingBody{src: res.Body, redactor: r, atEOF: func() { r.header(res.Trailer) }}
	}
}

func withoutAPIKeyParameter(location string) string {
	u, err := url.Parse(location)
	if err != nil {
		return location
	}
	query := u.Query()
	if !query.Has(apiKeyParameter) {
		return location
	}
	query.Del(apiKeyParameter)
	u.RawQuery = query.Encode()
	return u.String()
}

// redactingBody masks the key in a body as it streams. It holds back one byte less than the
// longest form of the key until more arrives, so a key split across reads is still whole when it
// is searched for. Trailers only exist once the body is exhausted, so they are masked then.
type redactingBody struct {
	src      io.ReadCloser
	redactor *redactor
	atEOF    func()

	store []byte // backing array for buf, room for one chunk plus the held-back bytes
	buf   []byte // read from src, not yet handed out; buf[:ready] is already masked
	ready int
	err   error
}

const chunk = 32 << 10

func (b *redactingBody) Read(p []byte) (int, error) {
	for b.ready == 0 {
		if b.err != nil {
			return 0, b.err
		}
		b.fill()
	}
	n := copy(p, b.buf[:b.ready])
	b.buf = b.buf[n:]
	b.ready -= n
	return n, nil
}

// fill reads once from src and masks what can no longer be the start of a key cut short.
func (b *redactingBody) fill() {
	if b.store == nil {
		b.store = make([]byte, chunk+b.redactor.longest)
	}
	held := copy(b.store, b.buf)
	n, err := b.src.Read(b.store[held:])
	b.buf = b.store[:held+n]
	b.redactor.bytes(b.buf)
	if err != nil {
		if errors.Is(err, io.EOF) {
			b.atEOF()
		}
		b.err = err
		b.ready = len(b.buf)
		return
	}
	b.ready = max(0, len(b.buf)-(b.redactor.longest-1))
}

func (b *redactingBody) Close() error {
	return b.src.Close()
}
