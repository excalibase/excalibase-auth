// Package endedsessions writes ended sign-ins to the platform's revoked list.
package endedsessions

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/token"
	"github.com/google/uuid"
)

const (
	// batchSize is how many sign-ins one post carries.
	batchSize = 500
	// requestTimeout bounds one post: somebody waits for the action's answer.
	requestTimeout = 3 * time.Second
	// expiryMargin is how long past the access lifetime an entry stays.
	expiryMargin = 5 * time.Minute
	// maxKept is the longest the platform keeps an entry, less a clock's slack.
	maxKept = 24*time.Hour - time.Minute
)

// Client posts ended sign-ins to the platform.
type Client struct {
	url      string
	tokens   token.Source
	lifetime time.Duration
	http     *http.Client
}

// New builds a client for the platform API at baseURL; accessTTL is how long
// an access token lives.
func New(baseURL string, tokens token.Source, accessTTL time.Duration) *Client {
	return &Client{
		url:      baseURL + "/ended-sessions",
		tokens:   tokens,
		lifetime: accessTTL + expiryMargin,
		http: &http.Client{
			Timeout: requestTimeout,
			// A redirect is not the list's answer.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Lifetime is how long an ended sign-in stays on the list.
func (c *Client) Lifetime() time.Duration { return c.lifetime }

type endedSessions struct {
	ProjectID  string      `json:"projectId"`
	SessionIDs []uuid.UUID `json:"sessionIds"`
	ExpiresAt  time.Time   `json:"expiresAt"`
}

// List puts the sign-ins of one project on the list.
func (c *Client) List(ctx context.Context, projectID string, sessionIDs []uuid.UUID) error {
	expiresAt := time.Now().Add(min(c.lifetime, maxKept)).UTC()
	for batch := range slices.Chunk(sessionIDs, batchSize) {
		status, err := c.post(ctx, endedSessions{ProjectID: projectID, SessionIDs: batch, ExpiresAt: expiresAt})
		switch {
		case err != nil:
			return fmt.Errorf("list ended sign-ins: %w", err)
		case status == http.StatusNotFound:
			// An older platform has no such route, and no list to refuse from.
			metrics.EndedSessionsUnsupported.Inc()
			log.Printf("WARN: auth.sessions.no_list project=%q: the platform has no ended-sessions route", projectID)
			return nil
		case status != http.StatusNoContent:
			return fmt.Errorf("list ended sign-ins: the platform answered %d", status)
		}
	}
	return nil
}

func (c *Client) post(ctx context.Context, body endedSessions) (int, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(encoded))
	if err != nil {
		return 0, err
	}
	bearer, err := c.tokens.Get()
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, resp.Body.Close()
}
