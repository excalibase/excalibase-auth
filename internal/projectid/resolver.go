// Package projectid turns a public database id (db-...) into the internal
// project key that pools, vault paths and token claims are keyed by.
package projectid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/excalibase/auth/internal/token"
)

var (
	// ErrNotFound means the id has a bad shape or provisioning does not know it.
	ErrNotFound = errors.New("project not found")
	// ErrUnavailable means the id could not be resolved right now; nothing is guessed.
	ErrUnavailable = errors.New("project lookup unavailable")
)

const (
	dbPrefix       = "db-"
	requestTimeout = 5 * time.Second
	maxInfoBytes   = 1 << 20
	// defaultMaxEntries bounds the cache; request-derived ids must not grow it without limit.
	defaultMaxEntries = 4096
)

var (
	dbIDShape = regexp.MustCompile(`^db-[A-Za-z0-9_-]{1,61}$`)
	keyShape  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// IsDBID reports whether id is in the public database id namespace.
func IsDBID(id string) bool { return strings.HasPrefix(id, dbPrefix) }

type entry struct {
	key       string // empty: provisioning answered that the id is unknown
	fetchedAt time.Time
}

// Resolver maps db- ids to internal keys through provisioning's
// GET {base}/projects/{id}/info. Only db- ids are ever cached, so an id and
// its key never share an entry. Internal keys pass through untouched.
type Resolver struct {
	baseURL    string
	tokens     token.Source
	ttl        time.Duration
	client     *http.Client
	now        func() time.Time
	maxEntries int

	mu    sync.RWMutex
	cache map[string]entry
}

// New builds a resolver; tokens is read on every fetch so a rotated token file
// is picked up without a restart.
func New(baseURL string, tokens token.Source, ttl time.Duration) *Resolver {
	return &Resolver{
		baseURL:    strings.TrimRight(baseURL, "/"),
		tokens:     tokens,
		ttl:        ttl,
		client:     &http.Client{Timeout: requestTimeout},
		now:        time.Now,
		maxEntries: defaultMaxEntries,
		cache:      make(map[string]entry),
	}
}

// Cached reports whether Resolve would answer without asking provisioning.
func (r *Resolver) Cached(id string) bool {
	_, ok := r.lookup(id)
	return ok
}

func (r *Resolver) lookup(id string) (entry, bool) {
	r.mu.RLock()
	e, ok := r.cache[id]
	r.mu.RUnlock()
	return e, ok && r.now().Sub(e.fetchedAt) < r.ttl
}

// Resolve returns the internal key for a db- id and any other id unchanged.
// A db- id that is malformed or unknown is ErrNotFound, one that cannot be
// answered now is ErrUnavailable; neither falls back to the id itself.
func (r *Resolver) Resolve(ctx context.Context, id string) (string, error) {
	if !IsDBID(id) {
		return id, nil
	}
	if !dbIDShape.MatchString(id) {
		return "", ErrNotFound
	}
	if e, ok := r.lookup(id); ok {
		return keyOrNotFound(e)
	}
	key, err := r.fetch(ctx, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	e := entry{key: key, fetchedAt: r.now()}
	r.store(id, e)
	return keyOrNotFound(e)
}

func keyOrNotFound(e entry) (string, error) {
	if e.key == "" {
		return "", ErrNotFound
	}
	return e.key, nil
}

func (r *Resolver) store(id string, e entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, held := r.cache[id]; !held && len(r.cache) >= r.maxEntries {
		for k, old := range r.cache {
			if e.fetchedAt.Sub(old.fetchedAt) >= r.ttl {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= r.maxEntries {
			return
		}
	}
	r.cache[id] = e
}

func (r *Resolver) fetch(ctx context.Context, id string) (string, error) {
	tok, err := r.tokens.Get()
	if err != nil {
		return "", fmt.Errorf("%w: provisioning token: %v", ErrUnavailable, err)
	}
	endpoint := r.baseURL + "/projects/" + url.PathEscape(id) + "/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return decodeKey(resp.Body)
	case http.StatusNotFound:
		return "", ErrNotFound
	}
	return "", fmt.Errorf("%w: provisioning returned %d", ErrUnavailable, resp.StatusCode)
}

// decodeKey reads projectId from the info body and refuses anything that is
// not an internal key: empty, malformed, or another db- id.
func decodeKey(body io.Reader) (string, error) {
	var info struct {
		ProjectID string `json:"projectId"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxInfoBytes)).Decode(&info); err != nil {
		return "", fmt.Errorf("%w: decode project info: %v", ErrUnavailable, err)
	}
	if !keyShape.MatchString(info.ProjectID) || IsDBID(info.ProjectID) {
		return "", fmt.Errorf("%w: project info carries no internal key", ErrUnavailable)
	}
	return info.ProjectID, nil
}
