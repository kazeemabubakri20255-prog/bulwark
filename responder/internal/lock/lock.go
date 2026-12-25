package lock

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// HTTP locks accounts through the target app's admin endpoint
// (POST {"username": ...} with a bearer token).
type HTTP struct {
	LockURL   string
	UnlockURL string
	Token     string
	Client    *http.Client
}

func (h HTTP) Lock(ctx context.Context, user string) error   { return h.call(ctx, h.LockURL, user) }
func (h HTTP) Unlock(ctx context.Context, user string) error { return h.call(ctx, h.UnlockURL, user) }

func (h HTTP) call(ctx context.Context, url, user string) error {
	if url == "" {
		return fmt.Errorf("no account lock endpoint configured")
	}
	c := h.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second}
	}
	body, _ := json.Marshal(map[string]string{"username": user})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+h.Token)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("lock endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}
