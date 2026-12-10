// Package library answers the library route: the sharer's library as their own Sash app chooses
// what to share from it and publishes it, read from StashApp with one fixed query and answered
// with nothing a selection does not need.
package library

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// PageSize is how many of StashApp's scenes one page of the library reads.
const PageSize = 250

// MaxPage is the highest page number answered. A library of PageSize times as many scenes is far
// past any real one; a larger number is refused rather than passed to StashApp.
const MaxPage = 100000

// PageParameter is the one query parameter the route reads: the page, counted from 1.
const PageParameter = "page"

// stashDBHost is the host of the StashDB endpoint whose scene ids other users address scenes by.
// StashApp holds the ids of every stash-box it is linked to; only StashDB's are shareable.
const stashDBHost = "stashdb.org"

const (
	// timeout bounds reading one page from StashApp.
	timeout = 30 * time.Second

	// maxBody is the most of StashApp's answer one page reads.
	maxBody = 32 << 20

	apiKeyHeader = "ApiKey"
)

// query is the one query the route sends StashApp, reading PageSize scenes a page. It names no path, file name, rating, play count
// or o-count, so StashApp never sends them, and its only variable is the page number. The order is
// the order scenes were added in, so that a scene added while pages are read lands on a later page.
const query = `query SashGatewayLibrary($page: Int!) {
  findScenes(filter: {page: $page, per_page: 250, sort: "created_at", direction: ASC}) {
    count
    scenes {
      id
      title
      date
      stash_ids { endpoint stash_id }
      files { video_codec audio_codec format width height duration size }
      studio { id name }
      performers { id name }
      tags { id name }
    }
  }
}`

// Page is one page of the library as the route answers it.
type Page struct {
	// Scenes are the page's scenes that are matched to StashDB and have a file, in the order they
	// were added to StashApp.
	Scenes []Scene `json:"scenes"`

	// Unmatched is how many of the page's scenes carry no StashDB scene id.
	Unmatched int `json:"unmatched"`

	// Total is how many scenes the library holds.
	Total int `json:"total"`

	// Next is the number of the page after this one, or nil where this one is the last.
	Next *int `json:"next"`
}

// Scene is one scene of the library: what a manifest entry carries, and the title, date, studio,
// performers and tags the sharer chooses by. It carries no path, file name, rating, play count or
// o-count.
type Scene struct {
	// Scene is StashApp's id of the scene.
	Scene string `json:"scene"`

	// StashDBScene is the scene's StashDB scene id, lowercased.
	StashDBScene string `json:"stashDbScene"`

	// The facts of the scene's primary file, its first, as StashApp states them.
	VideoCodec string  `json:"videoCodec"`
	AudioCodec *string `json:"audioCodec"`
	Container  string  `json:"container"`
	Width      int     `json:"width"`
	Height     int     `json:"height"`
	Duration   float64 `json:"duration"`
	Size       int64   `json:"size"`

	// Title and Date are the scene's own, or nil where it has none.
	Title *string `json:"title"`
	Date  *string `json:"date"`

	// Studio, Performers and Tags are what the sharer can leave out of sharing by.
	Studio     *Label  `json:"studio"`
	Performers []Label `json:"performers"`
	Tags       []Label `json:"tags"`
}

// Label is a studio, performer or tag of StashApp, by its id and its name.
type Label struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Handler answers the library route from the StashApp at base, sending apiKey when it is not
// empty.
type Handler struct {
	endpoint string
	apiKey   string
	client   *http.Client
	logger   *slog.Logger
}

// New returns the library route's handler. client may be nil. Redirects are never followed,
// because StashApp answers a request it does not accept with a redirect to its login page.
func New(base *url.URL, apiKey string, client *http.Client, logger *slog.Logger) *Handler {
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Handler{endpoint: base.JoinPath("graphql").String(), apiKey: apiKey, client: &c, logger: logger}
}

// ServeHTTP answers one page of the library to a GET or HEAD whose query is at most the page
// number, and refuses every other request with 400 or 405 without asking StashApp anything.
// Nothing the request carries but that number reaches StashApp. A StashApp that cannot be read is
// answered 502, so that the client tells an unreadable library from an empty one.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "the library is read with GET", http.StatusMethodNotAllowed)
		return
	}
	page, ok := parsePage(r.URL.RawQuery)
	if !ok || r.ContentLength > 0 {
		http.Error(w, "the library takes no parameter but a page from 1 to "+strconv.Itoa(MaxPage), http.StatusBadRequest)
		return
	}

	answer, err := h.read(r.Context(), page)
	if err != nil {
		h.logger.Warn("could not read the library from StashApp", "page", page, "error", err)
		http.Error(w, "StashApp could not be read", http.StatusBadGateway)
		return
	}
	body, err := json.Marshal(answer)
	if err != nil {
		h.logger.Error("could not write the library", "error", err)
		http.Error(w, "the library could not be written", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// parsePage returns the page a query names: 1 for an empty query, or the value of a single page
// parameter, a decimal from 1 to MaxPage without sign or leading zero. Any other query is refused.
func parsePage(rawQuery string) (int, bool) {
	if rawQuery == "" {
		return 1, true
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(values) != 1 || len(values[PageParameter]) != 1 {
		return 0, false
	}
	raw := values[PageParameter][0]
	if raw == "" || raw[0] == '0' || len(raw) > len(strconv.Itoa(MaxPage)) {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	page, err := strconv.Atoi(raw)
	if err != nil || page > MaxPage {
		return 0, false
	}
	return page, true
}

// stashAppAnswer is StashApp's answer to query, read into exactly what the route can answer.
type stashAppAnswer struct {
	Data *struct {
		FindScenes struct {
			Count  int `json:"count"`
			Scenes []struct {
				ID       string  `json:"id"`
				Title    *string `json:"title"`
				Date     *string `json:"date"`
				StashIDs []struct {
					Endpoint string `json:"endpoint"`
					StashID  string `json:"stash_id"`
				} `json:"stash_ids"`
				Files []struct {
					VideoCodec string      `json:"video_codec"`
					AudioCodec string      `json:"audio_codec"`
					Format     string      `json:"format"`
					Width      int         `json:"width"`
					Height     int         `json:"height"`
					Duration   float64     `json:"duration"`
					Size       json.Number `json:"size"`
				} `json:"files"`
				Studio     *Label  `json:"studio"`
				Performers []Label `json:"performers"`
				Tags       []Label `json:"tags"`
			} `json:"scenes"`
		} `json:"findScenes"`
	} `json:"data"`
	Errors []json.RawMessage `json:"errors"`
}

// read asks StashApp for page and answers it as the route does.
func (h *Handler) read(ctx context.Context, page int) (Page, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, err := json.Marshal(map[string]any{"query": query, "variables": map[string]int{"page": page}})
	if err != nil {
		return Page{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.endpoint, bytes.NewReader(body))
	if err != nil {
		return Page{}, errors.New("the StashApp URL cannot be requested")
	}
	req.Header.Set("Content-Type", "application/json")
	if h.apiKey != "" {
		req.Header.Set(apiKeyHeader, h.apiKey)
	}

	resp, err := h.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Page{}, fmt.Errorf("StashApp cannot be reached: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Page{}, fmt.Errorf("StashApp answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Page{}, fmt.Errorf("StashApp's answer could not be read: %w", err)
	}
	if len(data) > maxBody {
		return Page{}, errors.New("StashApp's answer is too long")
	}
	var answer stashAppAnswer
	if err := json.Unmarshal(data, &answer); err != nil {
		return Page{}, errors.New("StashApp's answer is not the library")
	}
	if len(answer.Errors) > 0 || answer.Data == nil {
		return Page{}, errors.New("StashApp answered the query with errors")
	}

	found := answer.Data.FindScenes
	result := Page{Scenes: []Scene{}, Total: found.Count}
	for _, s := range found.Scenes {
		stashDBScene, ok := stashDBSceneOf(s.StashIDs)
		if !ok {
			result.Unmatched++
			continue
		}
		if len(s.Files) == 0 {
			continue
		}
		file := s.Files[0]
		size, err := file.Size.Int64()
		if err != nil {
			continue
		}
		scene := Scene{
			Scene:        s.ID,
			StashDBScene: stashDBScene,
			VideoCodec:   file.VideoCodec,
			Container:    file.Format,
			Width:        file.Width,
			Height:       file.Height,
			Duration:     file.Duration,
			Size:         size,
			Title:        nonBlank(s.Title),
			Date:         nonBlank(s.Date),
			Studio:       s.Studio,
			Performers:   labels(s.Performers),
			Tags:         labels(s.Tags),
		}
		if file.AudioCodec != "" {
			audio := file.AudioCodec
			scene.AudioCodec = &audio
		}
		result.Scenes = append(result.Scenes, scene)
	}
	if page*PageSize < found.Count {
		next := page + 1
		result.Next = &next
	}
	return result, nil
}

// stashDBSceneOf returns the first StashDB scene id among ids, lowercased.
func stashDBSceneOf(ids []struct {
	Endpoint string `json:"endpoint"`
	StashID  string `json:"stash_id"`
},
) (string, bool) {
	for _, id := range ids {
		endpoint, err := url.Parse(strings.TrimSpace(id.Endpoint))
		if err != nil || !strings.EqualFold(endpoint.Hostname(), stashDBHost) || id.StashID == "" {
			continue
		}
		return strings.ToLower(id.StashID), true
	}
	return "", false
}

// nonBlank returns s, or nil where it is nil or blank.
func nonBlank(s *string) *string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil
	}
	return s
}

// labels returns l, or an empty list where it is nil, so that the answer always holds a list.
func labels(l []Label) []Label {
	if l == nil {
		return []Label{}
	}
	return l
}
