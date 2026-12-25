package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// needs BULWARK_TEST_REDIS, e.g. redis://localhost:6379/15
func testRedis(t *testing.T) *Redis {
	url := os.Getenv("BULWARK_TEST_REDIS")
	if url == "" {
		t.Skip("BULWARK_TEST_REDIS not set")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	r := redis.NewClient(opt)
	ctx := context.Background()
	r.FlushDB(ctx)
	t.Cleanup(func() { r.FlushDB(ctx); r.Close() })
	return &Redis{R: r, DefaultMode: DryRun}
}

func TestRedisModeDefaultsAndSets(t *testing.T) {
	s := testRedis(t)
	ctx := context.Background()
	if m, _ := s.Mode(ctx); m != DryRun {
		t.Fatalf("default mode %s", m)
	}
	_ = s.SetMode(ctx, Paused)
	if m, _ := s.Mode(ctx); m != Paused {
		t.Fatalf("mode %s", m)
	}
}

func TestRedisBanHistory(t *testing.T) {
	s := testRedis(t)
	ctx := context.Background()
	t0 := time.Now()
	for i := 0; i < 3; i++ {
		if err := s.RecordBan(ctx, "8.8.4.4", t0.Add(time.Duration(i)*time.Hour), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := s.PriorBans(ctx, "8.8.4.4", t0.Add(90*time.Minute)); n != 1 {
		t.Fatalf("bans since +90m = %d, want 1", n)
	}
	if n, _ := s.PriorBans(ctx, "8.8.4.4", t0.Add(-time.Minute)); n != 3 {
		t.Fatalf("all bans = %d, want 3", n)
	}
	if v, _ := s.R.HGet(ctx, KeyActiveBans, "8.8.4.4").Result(); v == "" {
		t.Fatal("active ban not recorded")
	}
	_ = s.ClearBan(ctx, "8.8.4.4")
	if n, _ := s.R.HLen(ctx, KeyActiveBans).Result(); n != 0 {
		t.Fatal("ban not cleared")
	}
}

func TestRedisAudit(t *testing.T) {
	s := testRedis(t)
	ctx := context.Background()
	_ = s.Audit(ctx, Action{Type: "block_ip", Target: "8.8.4.4", Result: "applied", Actor: "auto"})
	msgs, _ := s.R.XRange(ctx, StreamActions, "-", "+").Result()
	if len(msgs) != 1 {
		t.Fatalf("%d audit entries", len(msgs))
	}
}

func TestRedisActiveBans(t *testing.T) {
	s := testRedis(t)
	ctx := context.Background()
	at := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	if err := s.RecordBan(ctx, "8.8.4.4", at, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordBan(ctx, "8.8.8.8", at, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	s.R.HSet(ctx, KeyActiveBans, "9.9.9.9", "not a time")
	bans, err := s.ActiveBans(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(bans) != 2 || !bans["8.8.4.4"].Equal(at.Add(time.Hour)) || !bans["8.8.8.8"].Equal(at.Add(24*time.Hour)) {
		t.Fatalf("got %v", bans)
	}
}
