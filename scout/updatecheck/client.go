// client.go is the request: POST /license/update-check to the licensing
// platform of this build's tier. It carries the hub's version, in the header
// that every request to the platform has, and whether the hub has a key.
// Nothing else is sent.
package updatecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/version"
)

const (
	requestTimeout = 15 * time.Second
	maxAnswerBytes = 64 << 10
)

// Client asks the platform.
type Client struct {
	baseURL string
	http    *http.Client
}

// NewClient returns a client of the platform at baseURL (licensing.PlatformURL).
func NewClient(baseURL string) *Client {
	return &Client{baseURL: baseURL, http: &http.Client{Timeout: requestTimeout}}
}

// Ask sends the request and returns the checked answer.
func (c *Client) Ask(ctx context.Context, hasKey bool) (Answer, error) {
	body, err := json.Marshal(map[string]bool{"hasKey": hasKey})
	if err != nil {
		return Answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/update-check", bytes.NewReader(body))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(licensing.HeaderVersion, version.Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return Answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("the platform answered %d", resp.StatusCode)
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes))
	if err != nil {
		return Answer{}, err
	}
	parsed, err := parseAnswer(answer)
	if err != nil {
		// Not quoted: a proxy's page would fill the log.
		return Answer{}, fmt.Errorf("the platform answered 200%w", licensing.ErrForeignAnswer)
	}
	return parsed, nil
}
