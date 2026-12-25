package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

type Alert struct {
	Title    string
	Body     string
	Urgent   bool
	Tags     []string
	Category string // block, escalate, system
}

type Notifier interface {
	Name() string
	Notify(ctx context.Context, a Alert) error
}

var client = &http.Client{Timeout: 5 * time.Second}

func post(ctx context.Context, url, contentType string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// Ntfy posts to an ntfy topic URL, e.g. https://ntfy.sh/my-secret-topic
type Ntfy struct{ URL string }

func (n Ntfy) Name() string { return "ntfy" }

func (n Ntfy) Notify(ctx context.Context, a Alert) error {
	prio := "default"
	if a.Urgent {
		prio = "high"
	}
	return post(ctx, n.URL, "text/plain", []byte(a.Body), map[string]string{
		"Title":    a.Title,
		"Priority": prio,
		"Tags":     strings.Join(a.Tags, ","),
	})
}

type Discord struct{ WebhookURL string }

func (d Discord) Name() string { return "discord" }

func (d Discord) Notify(ctx context.Context, a Alert) error {
	content := fmt.Sprintf("**%s**\n```\n%s\n```", a.Title, a.Body)
	if len(content) > 1900 {
		content = content[:1900] + "\n```"
	}
	b, _ := json.Marshal(map[string]string{"content": content})
	return post(ctx, d.WebhookURL, "application/json", b, nil)
}

type Telegram struct {
	Token   string
	ChatID  string
	BaseURL string // override for tests
}

func (t Telegram) Name() string { return "telegram" }

func (t Telegram) Notify(ctx context.Context, a Alert) error {
	base := t.BaseURL
	if base == "" {
		base = "https://api.telegram.org"
	}
	b, _ := json.Marshal(map[string]string{"chat_id": t.ChatID, "text": a.Title + "\n\n" + a.Body})
	return post(ctx, base+"/bot"+t.Token+"/sendMessage", "application/json", b, nil)
}

// Fanout sends to every notifier and logs each alert. One channel failing
// doesn't stop the others.
type Fanout struct {
	Notifiers []Notifier
	Log       *slog.Logger
}

func (f Fanout) Notify(ctx context.Context, a Alert) error {
	f.Log.Info("alert", "title", a.Title, "category", a.Category)
	var errs []error
	for _, n := range f.Notifiers {
		if err := n.Notify(ctx, a); err != nil {
			f.Log.Warn("notify failed", "channel", n.Name(), "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func (f Fanout) Channels() []string {
	var names []string
	for _, n := range f.Notifiers {
		names = append(names, n.Name())
	}
	return names
}
