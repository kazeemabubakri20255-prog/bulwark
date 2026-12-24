package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type captured struct {
	path, body string
	header     http.Header
}

func server(t *testing.T, status int) (*httptest.Server, *[]captured) {
	var got []captured
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, captured{r.URL.Path, string(b), r.Header.Clone()})
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	return s, &got
}

var alert = Alert{Title: "Blocked 203.0.113.9 (score 95)", Body: "+40  R1 fired", Urgent: true, Tags: []string{"no_entry"}}

func TestNtfy(t *testing.T) {
	s, got := server(t, 200)
	if err := (Ntfy{URL: s.URL + "/bulwark-alerts"}).Notify(context.Background(), alert); err != nil {
		t.Fatal(err)
	}
	c := (*got)[0]
	if c.path != "/bulwark-alerts" || c.body != "+40  R1 fired" || c.header.Get("Title") != alert.Title ||
		c.header.Get("Priority") != "high" || c.header.Get("Tags") != "no_entry" {
		t.Fatalf("got %+v", c)
	}
}

func TestDiscord(t *testing.T) {
	s, got := server(t, 204)
	if err := (Discord{WebhookURL: s.URL}).Notify(context.Background(), alert); err != nil {
		t.Fatal(err)
	}
	var msg map[string]string
	_ = json.Unmarshal([]byte((*got)[0].body), &msg)
	if !strings.Contains(msg["content"], alert.Title) {
		t.Fatalf("got %q", msg["content"])
	}
}

func TestTelegram(t *testing.T) {
	s, got := server(t, 200)
	tg := Telegram{Token: "123:abc", ChatID: "42", BaseURL: s.URL}
	if err := tg.Notify(context.Background(), alert); err != nil {
		t.Fatal(err)
	}
	var msg map[string]string
	_ = json.Unmarshal([]byte((*got)[0].body), &msg)
	if (*got)[0].path != "/bot123:abc/sendMessage" || msg["chat_id"] != "42" {
		t.Fatalf("got %+v", (*got)[0])
	}
}

func TestFanoutKeepsGoingWhenOneChannelFails(t *testing.T) {
	bad, _ := server(t, 500)
	good, got := server(t, 200)
	f := Fanout{
		Notifiers: []Notifier{Ntfy{URL: bad.URL}, Ntfy{URL: good.URL}},
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	err := f.Notify(context.Background(), alert)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("want the failure reported, got %v", err)
	}
	if len(*got) != 1 {
		t.Fatal("second channel was skipped after the first failed")
	}
}
