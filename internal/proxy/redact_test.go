package proxy

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func redactAll(t *testing.T, key string, src io.Reader) (string, error) {
	t.Helper()
	trailersMasked := false
	body := &redactingBody{
		src:      io.NopCloser(src),
		redactor: newRedactor(key),
		atEOF:    func() { trailersMasked = true },
	}
	out, err := io.ReadAll(body)
	if err == nil && !trailersMasked {
		t.Errorf("trailers were not masked at the end of the body")
	}
	return string(out), err
}

func TestRedactingBodyMasksTheKeyWhereverReadsSplitIt(t *testing.T) {
	const key = "0123456789"
	stars := strings.Repeat("*", len(key))
	cases := map[string]struct{ in, want string }{
		"empty":         {"", ""},
		"no key":        {"nothing to see", "nothing to see"},
		"only the key":  {key, stars},
		"at the start":  {key + "tail", stars + "tail"},
		"at the end":    {"head" + key, "head" + stars},
		"back to back":  {key + key, stars + stars},
		"a key cut off": {"head" + key[:9], "head" + key[:9]},
		"overlapping":   {"01234" + key, "01234" + stars},
		"longer than a chunk": {
			strings.Repeat("x", chunk-3) + key + strings.Repeat("x", chunk),
			strings.Repeat("x", chunk-3) + stars + strings.Repeat("x", chunk),
		},
	}
	readers := map[string]func(string) io.Reader{
		"whole":        func(s string) io.Reader { return strings.NewReader(s) },
		"byte by byte": func(s string) io.Reader { return iotest.OneByteReader(strings.NewReader(s)) },
		"half reads":   func(s string) io.Reader { return iotest.HalfReader(strings.NewReader(s)) },
		"data with EOF": func(s string) io.Reader {
			return iotest.DataErrReader(strings.NewReader(s))
		},
	}
	for name, c := range cases {
		for readerName, reader := range readers {
			t.Run(name+"/"+readerName, func(t *testing.T) {
				got, err := redactAll(t, key, reader(c.in))
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				if got != c.want {
					t.Errorf("got %q, want %q", got, c.want)
				}
			})
		}
	}
}

func TestRedactingBodyPassesOnAReadError(t *testing.T) {
	const key = "0123456789"
	failure := errors.New("connection reset")
	src := io.MultiReader(strings.NewReader("head"+key+"0123"), iotest.ErrReader(failure))

	got, err := redactAll(t, key, src)

	if !errors.Is(err, failure) {
		t.Errorf("err = %v, want the upstream's", err)
	}
	if want := "head" + strings.Repeat("*", len(key)) + "0123"; got != want {
		t.Errorf("got %q before the error, want %q", got, want)
	}
}

func TestRedactorMasksEveryEscapedForm(t *testing.T) {
	r := newRedactor(apiKey)
	for _, form := range keyForms {
		if got := r.string("<" + form + ">"); got != "<"+strings.Repeat("*", len(form))+">" {
			t.Errorf("%q was redacted to %q", form, got)
		}
	}
	if got := newRedactor("").string(apiKey); got != apiKey {
		t.Errorf("a redactor without a key changed %q to %q", apiKey, got)
	}
}
