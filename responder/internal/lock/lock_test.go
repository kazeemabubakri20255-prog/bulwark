package lock

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLockSendsUserAndToken(t *testing.T) {
	var auth, body string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	defer s.Close()
	h := HTTP{LockURL: s.URL + "/admin/lock", Token: "t0ken"}
	if err := h.Lock(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer t0ken" || body != `{"username":"alice"}` {
		t.Fatalf("auth=%q body=%q", auth, body)
	}
}

func TestLockErrors(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer s.Close()
	if err := (HTTP{LockURL: s.URL}).Lock(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("got %v", err)
	}
	if err := (HTTP{}).Lock(context.Background(), "alice"); err == nil {
		t.Fatal("missing URL accepted")
	}
}
