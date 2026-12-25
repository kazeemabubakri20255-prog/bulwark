package policy

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func guard(t *testing.T, allow string, private bool) *Guard {
	t.Helper()
	cfg := DefaultConfig()
	p, err := ParsePrefixes(allow)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Allowlist = p
	cfg.AllowPrivate = private
	return NewGuard(cfg)
}

func TestCheckTarget(t *testing.T) {
	g := guard(t, "198.51.100.0/24, 2001:db8::/32, 203.0.113.7", false)
	cases := []struct {
		in   string
		want error
	}{
		{"8.8.8.8", nil},
		{" 8.8.8.8 ", nil},
		{"2606:4700::1111", nil},
		{"::ffff:8.8.8.8", nil}, // v4-mapped is unmapped first
		{"198.51.100.20", ErrAllowlisted},
		{"203.0.113.7", ErrAllowlisted},
		{"2001:db8::5", ErrAllowlisted},
		{"10.1.2.3", ErrPrivate},
		{"192.168.0.10", ErrPrivate},
		{"fd00::1", ErrPrivate},
		{"127.0.0.1", ErrReserved},
		{"0.0.0.0", ErrReserved},
		{"fe80::1", ErrReserved},
		{"224.0.0.1", ErrReserved},
		{"not-an-ip", ErrInvalid},
		{"1.2.3.4/24", ErrInvalid},
		{"", ErrInvalid},
		{"fe80::1%eth0", ErrInvalid},
	}
	for _, c := range cases {
		_, err := g.CheckTarget(c.in)
		if !errors.Is(err, c.want) {
			t.Errorf("CheckTarget(%q) = %v, want %v", c.in, err, c.want)
		}
	}
}

func TestLabModeAllowsPrivateButNotAllowlisted(t *testing.T) {
	g := guard(t, "172.31.0.0/24", true)
	if _, err := g.CheckTarget("172.30.0.5"); err != nil {
		t.Fatalf("lab attacker IP refused: %v", err)
	}
	if _, err := g.CheckTarget("172.31.0.10"); !errors.Is(err, ErrAllowlisted) {
		t.Fatalf("target network must stay protected in lab mode, got %v", err)
	}
	if _, err := g.CheckTarget("127.0.0.1"); !errors.Is(err, ErrReserved) {
		t.Fatalf("loopback must never be banned, got %v", err)
	}
}

func TestLadder(t *testing.T) {
	g := guard(t, "", false)
	want := []time.Duration{time.Hour, 24 * time.Hour, 168 * time.Hour, 168 * time.Hour, 168 * time.Hour}
	for prior, w := range want {
		if got := g.TTL(prior); got != w {
			t.Errorf("TTL(%d) = %s, want %s", prior, got, w)
		}
	}
}

func TestCircuitBreaker(t *testing.T) {
	g := guard(t, "", false)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	for i := 0; i < 30; i++ {
		if !g.AllowBan() {
			t.Fatalf("ban %d refused, limit is 30", i+1)
		}
	}
	if g.AllowBan() {
		t.Fatal("31st ban in a minute allowed")
	}
	now = now.Add(61 * time.Second)
	if !g.AllowBan() {
		t.Fatal("breaker should reset after a minute")
	}
}

func TestParse(t *testing.T) {
	p, err := ParsePrefixes("10.0.0.1, 192.168.1.77/24,,")
	if err != nil || len(p) != 2 || p[0] != netip.MustParsePrefix("10.0.0.1/32") || p[1] != netip.MustParsePrefix("192.168.1.0/24") {
		t.Fatalf("got %v %v", p, err)
	}
	if _, err := ParsePrefixes("10.0.0.300"); err == nil {
		t.Fatal("bad allowlist accepted")
	}
	l, err := ParseLadder("30s, 5m,1h")
	if err != nil || len(l) != 3 || l[0] != 30*time.Second {
		t.Fatalf("got %v %v", l, err)
	}
	for _, bad := range []string{"", "1h,soon", "500ms"} {
		if _, err := ParseLadder(bad); err == nil {
			t.Errorf("ParseLadder(%q) accepted", bad)
		}
	}
}
